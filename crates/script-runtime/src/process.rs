//! Bounded process-group execution for untrusted scripts.
use crate::env::{default_controlled_path, sanitized_environment};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read},
    path::{Component, Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use thiserror::Error;

pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(120);
pub const DEFAULT_GRACE_PERIOD: Duration = Duration::from_millis(40);
pub const DEFAULT_OUTPUT_LIMIT: usize = 256 * 1024;

/// Windows Job Object policy reserved for the native host implementation.
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` is deliberately kept here so the
/// process contract remains identical when the Windows backend is introduced.
#[cfg(windows)]
pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsJobObjectReservation {
    pub kill_on_close_limit: u32,
}

#[cfg(windows)]
impl Default for WindowsJobObjectReservation {
    fn default() -> Self {
        Self {
            kill_on_close_limit: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        }
    }
}

#[derive(Debug, Error)]
pub enum ProcessError {
    #[error("script command is empty")]
    EmptyCommand,
    #[error("script program path must be an absolute executable path: {0}")]
    InvalidProgram(String),
    #[error("failed to spawn script: {0}")]
    Spawn(#[source] io::Error),
    #[error("script output exceeded the configured limit")]
    OutputLimitExceeded,
    #[error("script timed out after {0:?}")]
    TimedOut(Duration),
    #[error("script was cancelled")]
    Cancelled,
    #[error("failed to read script output: {0}")]
    Read(#[source] io::Error),
    #[error("failed to wait for script: {0}")]
    Wait(#[source] io::Error),
}

#[derive(Clone, Debug)]
pub struct RunnerConfig {
    pub timeout: Duration,
    pub grace_period: Duration,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
    pub controlled_path: String,
    pub allowed_sensitive_env: BTreeSet<String>,
    pub require_absolute_program: bool,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            grace_period: DEFAULT_GRACE_PERIOD,
            max_stdout_bytes: DEFAULT_OUTPUT_LIMIT,
            max_stderr_bytes: DEFAULT_OUTPUT_LIMIT,
            controlled_path: default_controlled_path(),
            allowed_sensitive_env: BTreeSet::new(),
            require_absolute_program: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProcessSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub current_dir: Option<PathBuf>,
}

impl ProcessSpec {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            current_dir: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct ProcessOutput {
    pub status: Option<ExitStatus>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub cancelled: bool,
}

#[derive(Clone, Debug, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Clone, Debug)]
pub struct ScriptProcessRunner {
    config: RunnerConfig,
}

impl ScriptProcessRunner {
    pub fn new(config: RunnerConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &RunnerConfig {
        &self.config
    }

    pub fn run(
        &self,
        spec: &ProcessSpec,
        cancellation: Option<&CancellationToken>,
    ) -> Result<ProcessOutput, ProcessError> {
        if spec.program.as_os_str().is_empty()
            || spec.program.to_str().is_some_and(|s| s.trim().is_empty())
        {
            return Err(ProcessError::EmptyCommand);
        }
        if self.config.require_absolute_program {
            validate_absolute_program(&spec.program)?;
        }
        let mut command = Command::new(&spec.program);
        command
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(directory) = &spec.current_dir {
            command.current_dir(directory);
        }
        command.env_clear();
        for (key, value) in sanitized_environment(
            &self.config.controlled_path,
            &spec.env,
            &self.config.allowed_sensitive_env,
        ) {
            command.env(key, value);
        }
        configure_process_group(&mut command);
        let mut child = command.spawn().map_err(ProcessError::Spawn)?;
        #[cfg(windows)]
        let job = crate::windows_job::WindowsJobObject::attach(&child).map_err(|error| {
            let _ = child.kill();
            let _ = child.wait();
            ProcessError::Spawn(error)
        })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ProcessError::Read(io::Error::other("stdout pipe unavailable")))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| ProcessError::Read(io::Error::other("stderr pipe unavailable")))?;
        let overflow = Arc::new(AtomicBool::new(false));
        let stdout_thread =
            spawn_reader(stdout, self.config.max_stdout_bytes, Arc::clone(&overflow));
        let stderr_thread =
            spawn_reader(stderr, self.config.max_stderr_bytes, Arc::clone(&overflow));
        let started = Instant::now();
        let mut timed_out = false;
        let mut cancelled = false;
        let status = loop {
            match child.try_wait().map_err(ProcessError::Wait)? {
                Some(status) => break status,
                None => {
                    if overflow.load(Ordering::Acquire) {
                        #[cfg(windows)]
                        job.terminate(1);
                        terminate_process_group(&mut child, self.config.grace_period);
                        let _ = child.wait();
                        join_output(stdout_thread)?;
                        join_output(stderr_thread)?;
                        return Err(ProcessError::OutputLimitExceeded);
                    }
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        cancelled = true;
                        #[cfg(windows)]
                        job.terminate(1);
                        terminate_process_group(&mut child, self.config.grace_period);
                        break child.wait().map_err(ProcessError::Wait)?;
                    }
                    if started.elapsed() >= self.config.timeout {
                        timed_out = true;
                        #[cfg(windows)]
                        job.terminate(1);
                        terminate_process_group(&mut child, self.config.grace_period);
                        break child.wait().map_err(ProcessError::Wait)?;
                    }
                    thread::sleep(Duration::from_millis(2));
                }
            }
        };
        if !timed_out && !cancelled {
            // A shell can exit while a background descendant retains the pipes.
            // A final group sweep closes that inheritance before joining readers.
            terminate_descendants(child.id(), self.config.grace_period);
        }
        #[cfg(windows)]
        job.terminate(0);
        let stdout = join_output(stdout_thread)?;
        let stderr = join_output(stderr_thread)?;
        if overflow.load(Ordering::Acquire) {
            return Err(ProcessError::OutputLimitExceeded);
        }
        if timed_out {
            return Err(ProcessError::TimedOut(self.config.timeout));
        }
        if cancelled {
            return Err(ProcessError::Cancelled);
        }
        Ok(ProcessOutput {
            status: Some(status),
            stdout,
            stderr,
            timed_out,
            cancelled,
        })
    }
}

pub(crate) fn validate_absolute_program(program: &Path) -> Result<(), ProcessError> {
    if program.as_os_str().is_empty() || program.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(ProcessError::EmptyCommand);
    }
    if program.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(ProcessError::InvalidProgram(
            "program path contains NUL byte".into(),
        ));
    }
    if !program.is_absolute() {
        return Err(ProcessError::InvalidProgram(format!(
            "`{}` is not an absolute path",
            program.display()
        )));
    }
    if program
        .components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(ProcessError::InvalidProgram(format!(
            "`{}` contains unnormalized path segments",
            program.display()
        )));
    }
    let metadata = fs::metadata(program).map_err(|error| {
        ProcessError::InvalidProgram(format!(
            "`{}` is not accessible: {error}",
            program.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(ProcessError::InvalidProgram(format!(
            "`{}` is not a regular file",
            program.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (metadata.permissions().mode() & 0o111) == 0 {
            return Err(ProcessError::InvalidProgram(format!(
                "`{}` is not executable",
                program.display()
            )));
        }
    }
    Ok(())
}

fn spawn_reader<R: Read + Send + 'static>(
    reader: R,
    limit: usize,
    overflow: Arc<AtomicBool>,
) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || read_bounded(reader, limit, overflow))
}

fn join_output(handle: thread::JoinHandle<io::Result<Vec<u8>>>) -> Result<Vec<u8>, ProcessError> {
    match handle.join() {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(error)) => Err(ProcessError::Read(error)),
        Err(_) => Err(ProcessError::Read(io::Error::other(
            "output reader panicked",
        ))),
    }
}

fn read_bounded<R: Read>(
    mut reader: R,
    limit: usize,
    overflow: Arc<AtomicBool>,
) -> io::Result<Vec<u8>> {
    let mut output = Vec::with_capacity(limit.min(8192));
    let mut buffer = [0_u8; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            return Ok(output);
        }
        let keep = read.min(limit.saturating_sub(output.len()));
        output.extend_from_slice(&buffer[..keep]);
        if keep < read || output.len() == limit && limit == 0 {
            overflow.store(true, Ordering::Release);
        }
    }
}

#[cfg(unix)]
fn configure_process_group(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: setpgid runs in the child before exec and does not touch Rust state.
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
}

#[cfg(not(unix))]
fn configure_process_group(_command: &mut Command) {
    // Windows reserves a Job Object implementation for the Windows host. The
    // process API still remains valid for non-tree-kill fallback callers.
}

#[cfg(unix)]
fn terminate_process_group(child: &mut Child, grace: Duration) {
    let pid = child.id() as i32;
    if pid <= 0 {
        return;
    }
    // SAFETY: the child was made the leader of its private process group.
    unsafe {
        let _ = libc::kill(-pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
            _ => break,
        }
    }
    let group_alive = unsafe { libc::kill(-pid, 0) == 0 };
    if child.try_wait().ok().flatten().is_none() || group_alive {
        // SAFETY: same private process group as above.
        unsafe {
            let _ = libc::kill(-pid, libc::SIGKILL);
        }
    }
}

#[cfg(unix)]
fn terminate_descendants(pid: u32, grace: Duration) {
    let pid = pid as i32;
    if pid <= 0 {
        return;
    }
    // A group can outlive its leader. TERM then KILL closes inherited pipes and
    // prevents successful-but-detached shell descendants from becoming orphans.
    // SAFETY: process group was created by this runner and has a positive id.
    let terminated = unsafe { libc::kill(-pid, libc::SIGTERM) };
    if terminated == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        return;
    }
    let deadline = Instant::now() + grace;
    while Instant::now() < deadline {
        // SAFETY: signal 0 only probes the private process group.
        let alive = unsafe { libc::kill(-pid, 0) } == 0;
        if !alive && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return;
        }
        thread::sleep(Duration::from_millis(1));
    }
    // SAFETY: same private group, ESRCH is harmless if it exited in the race.
    unsafe {
        let _ = libc::kill(-pid, libc::SIGKILL);
    }
}

#[cfg(not(unix))]
fn terminate_process_group(child: &mut Child, grace: Duration) {
    let _ = child.kill();
    let deadline = Instant::now() + grace;
    while Instant::now() < deadline && child.try_wait().ok().flatten().is_none() {
        thread::sleep(Duration::from_millis(2));
    }
    let _ = child.kill();
}

#[cfg(not(unix))]
fn terminate_descendants(_pid: u32, _grace: Duration) {}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[cfg(unix)]
    fn process_exists(pid: i32) -> bool {
        // SAFETY: kill(pid, 0) only probes existence and sends no signal.
        let result = unsafe { libc::kill(pid, 0) };
        result == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }

    #[test]
    fn timeout_kills_real_parent_and_grandchild_processes() {
        let directory = tempdir().expect("tempdir");
        let pid_file = directory.path().join("child.pid");
        let command = format!("sleep 30 & echo $! > {}; wait", pid_file.display());
        let runner = ScriptProcessRunner::new(RunnerConfig {
            timeout: Duration::from_millis(120),
            grace_period: Duration::from_millis(30),
            ..RunnerConfig::default()
        });
        let mut spec = ProcessSpec::new("/bin/sh");
        spec.args = vec!["-c".into(), command];
        assert!(matches!(
            runner.run(&spec, None),
            Err(ProcessError::TimedOut(_))
        ));
        let child_pid = fs::read_to_string(pid_file)
            .expect("pid file")
            .trim()
            .parse::<i32>()
            .expect("pid");
        assert!(
            !process_exists(child_pid),
            "grandchild process {child_pid} survived"
        );
    }

    #[test]
    fn cancellation_kills_the_process_group_and_sensitive_env_is_absent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let started_file = dir.path().join("started");
        let token = CancellationToken::new();
        let runner = ScriptProcessRunner::new(RunnerConfig {
            timeout: Duration::from_secs(5),
            ..RunnerConfig::default()
        });
        let mut spec = ProcessSpec::new("/bin/sh");
        spec.args = vec![
            "-c".into(),
            format!(
                "printf '%s' \"${{OPENAI_API_KEY-unset}}\" > \"{}\"; sleep 30",
                started_file.display()
            ),
        ];
        spec.env.insert("OPENAI_API_KEY".into(), "secret".into());
        let cancellation = token.clone();
        let handle = thread::spawn(move || runner.run(&spec, Some(&cancellation)));
        let deadline = Instant::now() + Duration::from_secs(2);
        while !started_file.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(started_file.exists(), "script did not start before cancel");
        token.cancel();
        let outcome = handle.join().expect("runner thread");
        assert!(
            matches!(outcome, Err(ProcessError::Cancelled)),
            "expected Cancelled, got {outcome:?}"
        );
        assert_eq!(
            fs::read_to_string(&started_file).expect("started file"),
            "unset"
        );
    }

    #[test]
    fn broad_secret_environment_patterns_are_removed() {
        let runner = ScriptProcessRunner::new(RunnerConfig::default());
        let mut spec = ProcessSpec::new("/bin/sh");
        spec.args = vec![
            "-c".into(),
            "printf '%s|%s|%s' \"${SPARKFLOW_SECRET-unset}\" \"${SERVICE_TOKEN-unset}\" \"${SAFE_VALUE-unset}\"".into(),
        ];
        spec.env.insert("SPARKFLOW_SECRET".into(), "a".into());
        spec.env.insert("SERVICE_TOKEN".into(), "b".into());
        spec.env.insert("SAFE_VALUE".into(), "c".into());
        let output = runner.run(&spec, None).expect("script");
        assert_eq!(String::from_utf8_lossy(&output.stdout), "unset|unset|c");
    }

    #[test]
    fn bounded_output_is_rejected() {
        let runner = ScriptProcessRunner::new(RunnerConfig {
            max_stdout_bytes: 8,
            ..RunnerConfig::default()
        });
        let mut spec = ProcessSpec::new("/bin/sh");
        spec.args = vec!["-c".into(), "printf 123456789".into()];
        assert!(matches!(
            runner.run(&spec, None),
            Err(ProcessError::OutputLimitExceeded)
        ));
    }

    #[test]
    fn successful_output_is_returned() {
        let runner = ScriptProcessRunner::new(RunnerConfig::default());
        let mut spec = ProcessSpec::new("/bin/sh");
        spec.args = vec!["-c".into(), "printf ok".into()];
        let output = runner.run(&spec, None).expect("script");
        assert_eq!(output.stdout, b"ok");
        assert!(output.status.is_some_and(|status| status.success()));
    }

    #[test]
    fn fast_exit_does_not_pay_the_termination_grace_period() {
        let config = RunnerConfig {
            grace_period: Duration::from_millis(300),
            ..RunnerConfig::default()
        };
        let runner = ScriptProcessRunner::new(config);
        let mut spec = ProcessSpec::new("/bin/sh");
        spec.args = vec!["-c".into(), "printf ok".into()];
        let started = Instant::now();
        runner.run(&spec, None).expect("script");
        assert!(started.elapsed() < Duration::from_millis(200));
    }

    #[test]
    fn require_absolute_program_fails_closed_on_non_absolute_or_invalid_paths() {
        use std::os::unix::fs::PermissionsExt;

        let runner = ScriptProcessRunner::new(RunnerConfig {
            require_absolute_program: true,
            ..RunnerConfig::default()
        });

        for rejected in [
            "sh",
            "./sh",
            "../bin/sh",
            "/bin/../bin/sh",
            "/nonexistent/bin",
        ] {
            let spec = ProcessSpec::new(rejected);
            assert!(
                matches!(
                    runner.run(&spec, None),
                    Err(ProcessError::InvalidProgram(_))
                ),
                "expected InvalidProgram for {rejected}"
            );
        }

        let dir = tempdir().expect("tempdir");
        let non_exec = dir.path().join("plain.sh");
        fs::write(&non_exec, "#!/bin/sh\necho nope\n").expect("write non_exec");
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).expect("chmod 644");
        assert!(matches!(
            runner.run(&ProcessSpec::new(&non_exec), None),
            Err(ProcessError::InvalidProgram(_))
        ));

        let mut ok_spec = ProcessSpec::new("/bin/sh");
        ok_spec.args = vec!["-c".into(), "printf exact".into()];
        let output = runner
            .run(&ok_spec, None)
            .expect("absolute executable must run");
        assert_eq!(output.stdout, b"exact");
    }
}
