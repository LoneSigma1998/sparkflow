use super::*;

#[cfg(unix)]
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

#[cfg(unix)]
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
/// closed. Once a prefix byte has arrived, all remaining frame bytes are
/// deadline-bound so a slowloris cannot hold the connection forever.
#[cfg(unix)]
pub(super) fn read_request_frame(
    stream: &mut UnixStream,
    max: usize,
) -> Result<Option<Request>, HostError> {
    let mut first = [0_u8; 1];
    loop {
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
                std::thread::sleep(Duration::from_millis(5));
                continue;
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

#[cfg(unix)]
fn read_deadline(
    stream: &mut UnixStream,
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

#[cfg(unix)]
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

#[cfg(unix)]
pub(super) fn script_resource(program: &str) -> Result<String, HostError> {
    let normalized = program.trim().replace('\\', "/");
    if normalized.is_empty() || normalized.contains('\0') {
        return Err(HostError::CapabilityDenied("invalid script path".into()));
    }
    Ok(format!("script://{}", normalized.trim_start_matches('/')))
}

#[cfg(unix)]
pub(super) fn remove_stale_socket(path: &Path) -> Result<(), HostError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.file_type().is_socket() {
                return Err(HostError::Protocol(
                    "socket path is not a stale Unix socket".into(),
                ));
            }
            match UnixStream::connect(path) {
                Ok(_) => {
                    return Err(HostError::Protocol(
                        "an active script host already owns the socket".into(),
                    ));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::NotFound
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    ) => {}
                Err(error) => return Err(error.into()),
            }
            fs::remove_file(path)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn remove_stale_socket(_path: &Path) -> Result<(), HostError> {
    Err(HostError::UnsupportedPlatform)
}

#[cfg(unix)]
pub(crate) fn build_process_spec(
    spec: &ScriptSpec,
    authorized: &AuthorizedExecutionSpec,
) -> ProcessSpec {
    let mut process = ProcessSpec::new(authorized.resolved_program.clone());
    process.args = spec.args.clone();
    if let Some(query) = &spec.query {
        process.args.push(query.clone());
    }
    process.env = spec.env.clone();
    process
}

#[cfg(unix)]
pub(super) fn execute(
    spec: &ScriptSpec,
    authorized: &AuthorizedExecutionSpec,
    default_timeout: Duration,
    max_output: usize,
    controlled_path: &str,
    cancellation: Option<&CancellationToken>,
) -> Result<ScriptOutput, HostError> {
    let timeout = spec
        .timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(default_timeout)
        .min(default_timeout);
    let process = build_process_spec(spec, authorized);
    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout,
        max_stdout_bytes: max_output,
        max_stderr_bytes: max_output,
        controlled_path: controlled_path.to_owned(),
        require_absolute_program: true,
        ..RunnerConfig::default()
    });
    let output = runner
        .run(&process, cancellation)
        .map_err(|error| HostError::Execution(error.to_string()))?;
    Ok(ScriptOutput {
        stdout: output.stdout,
        stderr: output.stderr,
        status: output.status.and_then(|status| status.code()),
        timed_out: output.timed_out,
    })
}
