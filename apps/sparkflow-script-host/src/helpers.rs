use super::*;
use crate::transport::HostStream;

const IDLE_POLL_SLICE: Duration = Duration::from_millis(50);

pub(super) fn write_frame<T: Serialize>(
    stream: &mut impl Write,
    max: usize,
    value: &T,
) -> Result<(), HostError> {
    let data = serde_json::to_vec(value)?;
    if data.len() > max || data.len() > u32::MAX as usize {
        return Err(HostError::FrameTooLarge);
    }
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    stream.write_all(&data)?;
    stream.flush()?;
    Ok(())
}

pub(super) fn read_frame<T: for<'de> Deserialize<'de>>(
    stream: &mut impl Read,
    max: usize,
) -> Result<T, HostError> {
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length)?;
    let size = u32::from_be_bytes(length) as usize;
    if size > max {
        return Err(HostError::FrameTooLarge);
    }
    let mut data = vec![0_u8; size];
    stream.read_exact(&mut data)?;
    serde_json::from_slice(&data).map_err(HostError::Json)
}

/// Reads an authenticated request without treating an idle connection as
/// closed, while waking promptly when `shutdown` is requested or the peer
/// disconnects. Once a prefix byte has arrived, all remaining frame bytes are
/// deadline-bound so a slowloris cannot hold the connection forever.
pub(super) fn read_request_frame(
    stream: &mut HostStream,
    max: usize,
    shutdown: &AtomicBool,
) -> Result<Option<Request>, HostError> {
    stream.set_read_timeout(Some(IDLE_POLL_SLICE))?;
    let mut first = [0_u8; 1];
    loop {
        if shutdown.load(Ordering::Acquire) {
            return Ok(None);
        }
        match stream.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(1) => break,
            Ok(_) => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        }
    }
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut length = [0_u8; 4];
    length[0] = first[0];
    read_deadline(stream, &mut length[1..], deadline)?;
    let size = u32::from_be_bytes(length) as usize;
    if size > max {
        return Err(HostError::FrameTooLarge);
    }
    let mut data = vec![0_u8; size];
    read_deadline(stream, &mut data, deadline)?;
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    serde_json::from_slice(&data)
        .map(Some)
        .map_err(HostError::Json)
}

fn read_deadline(
    stream: &mut HostStream,
    data: &mut [u8],
    deadline: Instant,
) -> Result<(), HostError> {
    let mut offset = 0;
    while offset < data.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HostError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "frame read deadline exceeded",
            )));
        }
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(&mut data[offset..]) {
            Ok(0) => {
                return Err(HostError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated frame",
                )));
            }
            Ok(count) => offset += count,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().min(u64::MAX as u128) as u64
        })
}

pub(super) fn unique_suffix() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos())
}

pub(super) fn script_resource(program: &str) -> Result<String, HostError> {
    let trimmed = program.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(HostError::CapabilityDenied("invalid script path".into()));
    }
    // Strip Windows verbatim prefix (`\\?\` / `\\?\UNC\`) before normalizing to
    // a `script://` URI so `ResourceScope::exact` does not reject canonical
    // Windows paths as `?` globs while still rejecting literal `?` elsewhere.
    let without_verbatim = trimmed
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| trimmed.strip_prefix(r"\\?\unc\"))
        .map(|rest| format!("unc/{rest}"))
        .unwrap_or_else(|| trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed).to_owned());
    let normalized = without_verbatim.replace('\\', "/");
    let body = normalized.trim_start_matches('/');
    if body.is_empty() {
        return Err(HostError::CapabilityDenied("invalid script path".into()));
    }
    Ok(format!("script://{body}"))
}

pub(crate) fn build_process_spec(
    spec: &ScriptSpec,
    authorized: &AuthorizedExecutionSpec,
    read_only_sandbox: bool,
) -> ProcessSpec {
    let mut process = ProcessSpec::new(authorized.resolved_program.clone());
    process.args = spec.args.clone();
    if let Some(query) = &spec.query {
        process.args.push(query.clone());
    }
    process.env = spec.env.clone();
    process.read_only_sandbox = read_only_sandbox;
    process.expected_program_identity = Some(authorized.program_identity);
    process.expected_program_sha256 = Some(authorized.program_digest.clone());
    process.verified_program_file = Some(Arc::clone(&authorized.verified_program_file));
    if let (Some(script_path), Some(script_identity)) =
        (&authorized.script_path, authorized.script_identity)
    {
        process.expected_script_path = Some(script_path.clone());
        process.expected_script_identity = Some(script_identity);
        process.expected_script_sha256 = Some(authorized.script_digest.clone());
        process.verified_script_file = authorized.verified_script_file.as_ref().map(Arc::clone);
    }
    process
}

pub(crate) fn build_runner_config(
    spec: &ScriptSpec,
    timeout: Duration,
    max_output: usize,
    controlled_path: &str,
    read_only_sandbox: bool,
) -> RunnerConfig {
    RunnerConfig {
        timeout,
        max_stdout_bytes: max_output,
        max_stderr_bytes: max_output,
        controlled_path: controlled_path.to_owned(),
        allowed_sensitive_env: allowed_plugin_runtime_env_keys(&spec.env),
        require_absolute_program: true,
        read_only_sandbox,
        ..RunnerConfig::default()
    }
}

pub(crate) fn build_persistent_worker_config(
    resolved_program: String,
    spec: &ScriptSpec,
    authorized: &AuthorizedExecutionSpec,
    max_frame_bytes: usize,
    controlled_path: String,
    read_only_sandbox: bool,
) -> PersistentWorkerConfig {
    PersistentWorkerConfig {
        program: resolved_program,
        args: spec.args.clone(),
        mode: FrameMode::Ndjson,
        max_frame_bytes,
        controlled_path,
        allowed_sensitive_env: allowed_plugin_runtime_env_keys(&spec.env),
        require_absolute_program: true,
        read_only_sandbox,
        expected_program_identity: Some(authorized.program_identity),
        expected_program_sha256: Some(authorized.program_digest.clone()),
        verified_program_file: Some(Arc::clone(&authorized.verified_program_file)),
    }
}

pub(super) fn execute(
    spec: &ScriptSpec,
    authorized: &AuthorizedExecutionSpec,
    deadline: Instant,
    max_output: usize,
    controlled_path: &str,
    read_only_sandbox: bool,
    cancellation: Option<&CancellationToken>,
) -> Result<ScriptOutput, HostError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(HostError::Timeout("script timed out before spawn".into()));
    }
    let process = build_process_spec(spec, authorized, read_only_sandbox);
    let runner = ScriptProcessRunner::new(build_runner_config(
        spec,
        remaining,
        max_output,
        controlled_path,
        read_only_sandbox,
    ));
    let output = runner
        .run(&process, cancellation)
        .map_err(|error| match error {
            sparkflow_script_runtime::ProcessError::TimedOut(d) => {
                HostError::Timeout(format!("script timed out after {d:?}"))
            }
            other => HostError::Execution(other.to_string()),
        })?;
    Ok(ScriptOutput {
        stdout: output.stdout,
        stderr: output.stderr,
        status: output.status.and_then(|status| status.code()),
        timed_out: output.timed_out,
    })
}

#[cfg(test)]
mod tests {
    use super::script_resource;
    use sparkflow_core_capability::ResourceScope;

    #[test]
    fn script_resource_strips_windows_verbatim_prefix_and_passes_exact_scope() {
        let win = script_resource(r"\\?\C:\Users\runneradmin\AppData\Local\Temp\sf-sc-1\run.py")
            .expect("win verbatim");
        assert_eq!(
            win,
            "script://C:/Users/runneradmin/AppData/Local/Temp/sf-sc-1/run.py"
        );
        ResourceScope::exact([win.as_str()]).expect("windows verbatim path passes ResourceScope");

        let unc = script_resource(r"\\?\UNC\server\share\run.py").expect("win unc");
        assert_eq!(unc, "script://unc/server/share/run.py");
        ResourceScope::exact([unc.as_str()]).expect("windows UNC path passes ResourceScope");

        let unix = script_resource("/tmp/sf-sc-1/run.py").expect("unix");
        assert_eq!(unix, "script://tmp/sf-sc-1/run.py");
        ResourceScope::exact([unix.as_str()]).expect("unix path passes ResourceScope");

        // Literal `?` outside the `\\?\` prefix MUST still be rejected as a glob!
        let bad = script_resource("/tmp/evil?.py").expect("literal glob string");
        assert!(ResourceScope::exact([bad.as_str()]).is_err());
    }
}
