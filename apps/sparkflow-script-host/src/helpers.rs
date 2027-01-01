use super::*;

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

pub(super) fn execute(
    spec: &ScriptSpec,
    default_timeout: Duration,
    max_output: usize,
    cancellation: Option<&CancellationToken>,
) -> Result<ScriptOutput, HostError> {
    let timeout = spec
        .timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(default_timeout)
        .min(default_timeout);
    let mut process = ProcessSpec::new(spec.program.clone());
    process.args = spec.args.clone();
    if let Some(query) = &spec.query {
        process.args.push(query.clone());
    }
    process.env = spec.env.clone();
    let runner = ScriptProcessRunner::new(RunnerConfig {
        timeout,
        max_stdout_bytes: max_output,
        max_stderr_bytes: max_output,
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
