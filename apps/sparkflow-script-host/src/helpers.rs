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
#[cfg(not(windows))]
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

/// Windows implementation using a single persistent overlapped `ReadFile` IRP
/// via `NamedPipeStream::read_interruptible_until` across `IDLE_POLL_SLICE`
/// without cancelling/reissuing IRPs on idle poll slices (`P1-7`).
#[cfg(windows)]
pub(super) fn read_request_frame(
    stream: &mut HostStream,
    max: usize,
    shutdown: &AtomicBool,
) -> Result<Option<Request>, HostError> {
    let mut length = [0_u8; 4];
    let filled = match stream.read_interruptible_until(&mut length, IDLE_POLL_SLICE, None, || {
        shutdown.load(Ordering::Acquire)
    }) {
        Ok(0) => return Ok(None),
        Ok(count) => count,
        Err(error)
            if error.kind() == std::io::ErrorKind::Interrupted
                && shutdown.load(Ordering::Acquire) =>
        {
            return Ok(None);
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
    };
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    if filled < length.len() {
        match read_deadline_windows(stream, &mut length[filled..], deadline, shutdown) {
            Ok(()) => {}
            Err(HostError::Io(ref err))
                if err.kind() == std::io::ErrorKind::Interrupted
                    && shutdown.load(Ordering::Acquire) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err),
        }
    }
    let size = u32::from_be_bytes(length) as usize;
    if size > max {
        return Err(HostError::FrameTooLarge);
    }
    let mut data = vec![0_u8; size];
    if !data.is_empty() {
        match read_deadline_windows(stream, &mut data, deadline, shutdown) {
            Ok(()) => {}
            Err(HostError::Io(ref err))
                if err.kind() == std::io::ErrorKind::Interrupted
                    && shutdown.load(Ordering::Acquire) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err),
        }
    }
    serde_json::from_slice(&data)
        .map(Some)
        .map_err(HostError::Json)
}

#[cfg(not(windows))]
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

#[cfg(windows)]
fn read_deadline_windows(
    stream: &HostStream,
    data: &mut [u8],
    deadline: Instant,
    shutdown: &AtomicBool,
) -> Result<(), HostError> {
    let mut offset = 0;
    while offset < data.len() {
        if shutdown.load(Ordering::Acquire) {
            return Err(HostError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "frame read interrupted by shutdown",
            )));
        }
        if Instant::now() >= deadline {
            return Err(HostError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "frame read deadline exceeded",
            )));
        }
        match stream.read_interruptible_until(
            &mut data[offset..],
            IDLE_POLL_SLICE,
            Some(deadline),
            || shutdown.load(Ordering::Acquire),
        ) {
            Ok(0) => {
                return Err(HostError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated frame",
                )));
            }
            Ok(count) => offset += count,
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

#[cfg(unix)]
pub(super) fn unique_suffix() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos())
}

/// Generates a 128-bit OS-CSPRNG Windows Named Pipe endpoint under
/// `\\.\pipe\sparkflow-script-host-<pid>-<32-hex>` (`P1-8`). Never derives
/// predictable names from `SystemTime::now()` or deterministic `parent_dir` hashes.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn windows_pipe_endpoint(parent_dir: Option<&Path>) -> Result<PathBuf, HostError> {
    if let Some(parent) = parent_dir {
        let raw = parent
            .to_str()
            .ok_or_else(|| HostError::Protocol("pipe parent path must be valid UTF-8".into()))?;
        if raw.trim().is_empty() || raw.contains('\0') {
            return Err(HostError::Protocol(
                "pipe parent path must not be empty or contain NUL".into(),
            ));
        }
        if raw.starts_with(r"\\") {
            sparkflow_script_runtime::windows_pipe::validate_windows_pipe_name(parent)
                .map_err(|err| HostError::Protocol(err.to_string()))?;
        }
    }
    let prefix = format!("script-host-{}", std::process::id());
    let name = sparkflow_script_runtime::windows_pipe::generate_random_pipe_name(&prefix)
        .map_err(|err| HostError::Protocol(err.to_string()))?;
    Ok(PathBuf::from(name))
}

/// Validates that `raw` is a local filesystem path (never a Windows UNC share,
/// Win32/NT device path, root-relative `\...` path, drive-relative `C:foo`
/// path, or NTFS Alternate Data Stream) and strips `\\?\` strictly for local
/// drive paths matching `\\?\[A-Za-z]:\` (`P1-1`, `P1-9`).
pub(crate) fn validate_and_strip_local_path(raw: &str) -> Result<&str, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("invalid script path");
    }
    if trimmed.starts_with(r"\??\")
        || trimmed.starts_with("/??/")
        || trimmed.starts_with(r"/??\")
        || trimmed.starts_with(r"\??/")
    {
        return Err("Windows UNC and Win32 device paths are forbidden");
    }
    if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            if bytes[2..].contains(&b':') {
                return Err("Windows NTFS alternate data streams are forbidden");
            }
            return Ok(rest);
        }
        return Err("Windows UNC and Win32 device paths are forbidden");
    }
    let bytes = trimmed.as_bytes();
    if bytes[0] == b'\\'
        || (bytes.len() >= 2 && bytes[0] == b'/' && matches!(bytes[1], b'/' | b'\\'))
    {
        return Err("Windows UNC, device, and root-relative paths are forbidden");
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() < 3 || !matches!(bytes[2], b'\\' | b'/') {
            return Err("Windows drive-relative paths are forbidden");
        }
        if bytes[2..].contains(&b':') {
            return Err("Windows NTFS alternate data streams are forbidden");
        }
        return Ok(trimmed);
    }
    if bytes.contains(&b':') {
        return Err("Windows NTFS alternate data streams are forbidden");
    }
    Ok(trimmed)
}

pub(super) fn script_resource(program: &str) -> Result<String, HostError> {
    let stripped = validate_and_strip_local_path(program)
        .map_err(|msg| HostError::CapabilityDenied(msg.into()))?;
    let normalized = stripped.replace('\\', "/");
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
    use super::{script_resource, windows_pipe_endpoint};
    use sparkflow_core_capability::ResourceScope;
    use std::path::Path;

    #[test]
    fn script_resource_strips_local_windows_verbatim_and_rejects_unc_and_device_paths() {
        let win = script_resource(r"\\?\C:\Users\dev\run.py").expect("win local verbatim");
        assert_eq!(win, "script://C:/Users/dev/run.py");
        ResourceScope::exact([win.as_str()]).expect("windows verbatim path passes ResourceScope");

        let unix = script_resource("/tmp/sf-sc-1/run.py").expect("unix");
        assert_eq!(unix, "script://tmp/sf-sc-1/run.py");
        ResourceScope::exact([unix.as_str()]).expect("unix path passes ResourceScope");

        for forbidden in [
            r"\\?\UNC\srv\share\run.py",
            r"\\?\unc\srv\share\run.py",
            r"\\srv\share\run.py",
            "//srv/share/run.py",
            "//attacker/share/evil.py",
            r"/\attacker\share\evil.py",
            r"\/attacker/share/evil.py",
            "  //attacker/share/evil.py  ",
            r"  \\attacker\share\evil.py  ",
            r"\\.\PhysicalDrive0",
            r"\\.\pipe\sparkflow-x",
            r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\run.py",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\run.py",
            r"\\?\Pipe\sparkflow-x",
            r"\??\C:\Users\dev\run.py",
            "/??/C:/evil.py",
            r"\\?\C:",
            r"\\?\C:/Users/dev/run.py",
            r"\\?\C:\dir\run.py:evil",
            r"C:\dir\run.py:evil",
            "C:/dir/run.py:evil",
            r"C:\dir\evil.bat::$DATA",
            "C:run.py",
            "C:",
            r"\run.py",
            "run.py:evil",
            "/tmp/run.py:evil",
        ] {
            assert!(
                script_resource(forbidden).is_err(),
                "expected UNC/device/ADS/relative path `{forbidden}` to fail closed"
            );
        }

        // Literal `?` outside the `\\?\` prefix MUST still be rejected as a glob!
        let bad = script_resource("/tmp/evil?.py").expect("literal glob string");
        assert!(ResourceScope::exact([bad.as_str()]).is_err());
    }

    #[test]
    fn windows_pipe_endpoint_uses_csprng_and_never_hashes_parent_dir_deterministically() {
        let dir = Path::new(r"C:\Temp\MyHost");
        let a = windows_pipe_endpoint(Some(dir)).expect("pipe a");
        let b = windows_pipe_endpoint(Some(dir)).expect("pipe b");
        let c = windows_pipe_endpoint(None).expect("pipe c");
        assert_ne!(
            a, b,
            "same parent_dir must produce distinct CSPRNG pipe names"
        );
        assert_ne!(a, c);
        for p in [&a, &b, &c] {
            let s = p.to_string_lossy();
            let prefix = format!(r"\\.\pipe\sparkflow-script-host-{}-", std::process::id());
            let hex_suffix = s
                .strip_prefix(&prefix)
                .expect("expected \\\\.\\pipe\\sparkflow-script-host-<pid>-<32hex>");
            assert_eq!(hex_suffix.len(), 32);
            assert!(hex_suffix.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        assert!(windows_pipe_endpoint(Some(Path::new(r"\\.\pipe\squatter"))).is_err());
        assert!(windows_pipe_endpoint(Some(Path::new(r"\\evil\pipe\sparkflow-x"))).is_err());
        assert!(windows_pipe_endpoint(Some(Path::new("   "))).is_err());
    }
}
