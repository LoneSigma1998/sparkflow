use super::*;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::sync::atomic::AtomicBool;

#[cfg(unix)]
const IDLE_POLL_SLICE: Duration = Duration::from_millis(50);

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
/// closed, while waking promptly when `shutdown` is requested or the peer
/// disconnects. Once a prefix byte has arrived, all remaining frame bytes are
/// deadline-bound so a slowloris cannot hold the connection forever.
#[cfg(unix)]
pub(super) fn read_request_frame(
    stream: &mut UnixStream,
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
pub(super) fn ensure_private_socket_dir(parent: &Path) -> Result<PathBuf, HostError> {
    let normalized: PathBuf = parent.components().collect();
    if normalized.as_os_str().is_empty() {
        return Err(HostError::Protocol(
            "socket parent must be a real directory".into(),
        ));
    }
    match fs::symlink_metadata(&normalized) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(HostError::Protocol(
                    "socket parent must be a real directory".into(),
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&normalized)
            {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(create_err) => return Err(create_err.into()),
            }
        }
        Err(error) => return Err(error.into()),
    }

    // Re-open with O_NOFOLLOW | O_DIRECTORY so a symlink swap or racing creator
    // cannot bypass ownership/mode checks, and tighten mode via fchmod on the fd.
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(&normalized)
        .map_err(|error| {
            if matches!(
                error.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::ENOTDIR)
            ) {
                HostError::Protocol("socket parent must be a real directory".into())
            } else {
                HostError::Io(error)
            }
        })?;
    let metadata = dir.metadata()?;
    if !metadata.is_dir() {
        return Err(HostError::Protocol(
            "socket parent must be a real directory".into(),
        ));
    }
    // SAFETY: geteuid only reads the current process credentials.
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(HostError::Protocol("socket parent owner mismatch".into()));
    }
    if (metadata.mode() & 0o777) != 0o700 {
        // SAFETY: `dir` is a valid open directory fd verified with O_NOFOLLOW | O_DIRECTORY.
        if unsafe { libc::fchmod(dir.as_raw_fd(), 0o700) } != 0 {
            return Err(HostError::Io(std::io::Error::last_os_error()));
        }
    }
    Ok(normalized)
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

#[cfg(unix)]
pub(crate) fn build_runner_config(
    spec: &ScriptSpec,
    timeout: Duration,
    max_output: usize,
    controlled_path: &str,
) -> RunnerConfig {
    RunnerConfig {
        timeout,
        max_stdout_bytes: max_output,
        max_stderr_bytes: max_output,
        controlled_path: controlled_path.to_owned(),
        allowed_sensitive_env: allowed_plugin_runtime_env_keys(&spec.env),
        require_absolute_program: true,
        ..RunnerConfig::default()
    }
}

#[cfg(unix)]
pub(crate) fn build_persistent_worker_config(
    resolved_program: String,
    spec: &ScriptSpec,
    authorized: &AuthorizedExecutionSpec,
    max_frame_bytes: usize,
    controlled_path: String,
) -> PersistentWorkerConfig {
    PersistentWorkerConfig {
        program: resolved_program,
        args: spec.args.clone(),
        mode: FrameMode::Ndjson,
        max_frame_bytes,
        controlled_path,
        allowed_sensitive_env: allowed_plugin_runtime_env_keys(&spec.env),
        require_absolute_program: true,
        expected_program_identity: Some(authorized.program_identity),
        expected_program_sha256: Some(authorized.program_digest.clone()),
        verified_program_file: Some(Arc::clone(&authorized.verified_program_file)),
    }
}

#[cfg(unix)]
pub(super) fn execute(
    spec: &ScriptSpec,
    authorized: &AuthorizedExecutionSpec,
    deadline: Instant,
    max_output: usize,
    controlled_path: &str,
    cancellation: Option<&CancellationToken>,
) -> Result<ScriptOutput, HostError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(HostError::Execution("script timed out before spawn".into()));
    }
    let process = build_process_spec(spec, authorized);
    let runner = ScriptProcessRunner::new(build_runner_config(
        spec,
        remaining,
        max_output,
        controlled_path,
    ));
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
