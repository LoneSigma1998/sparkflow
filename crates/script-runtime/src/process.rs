//! Bounded process-group execution for untrusted scripts.
use crate::env::{
    ScriptRuntimeError, default_controlled_path, sanitized_environment, try_default_controlled_path,
};
use crate::file_identity::{FileIdentity, verify_path_matches_identity};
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
const MAX_VERIFY_PROGRAM_BYTES: u64 = 128 * 1024 * 1024;
const MAX_VERIFY_SCRIPT_BYTES: u64 = 4 * 1024 * 1024;
#[cfg(unix)]
const PGID_REAP_WAIT_LIMIT: Duration = Duration::from_millis(200);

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
    #[error(transparent)]
    ControlledPath(#[from] ScriptRuntimeError),
    #[error("script file identity verification failed: {0}")]
    ProgramIdentityMismatch(String),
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

impl RunnerConfig {
    /// Builds a default runner configuration using a verified controlled PATH,
    /// failing closed if the platform system root cannot be validated.
    pub fn try_default() -> Result<Self, ScriptRuntimeError> {
        Ok(Self {
            timeout: DEFAULT_TIMEOUT,
            grace_period: DEFAULT_GRACE_PERIOD,
            max_stdout_bytes: DEFAULT_OUTPUT_LIMIT,
            max_stderr_bytes: DEFAULT_OUTPUT_LIMIT,
            controlled_path: try_default_controlled_path()?,
            allowed_sensitive_env: BTreeSet::new(),
            require_absolute_program: false,
        })
    }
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
    pub expected_program_identity: Option<FileIdentity>,
    pub expected_program_sha256: Option<String>,
    pub verified_program_file: Option<Arc<fs::File>>,
    pub expected_script_path: Option<PathBuf>,
    pub expected_script_identity: Option<FileIdentity>,
    pub expected_script_sha256: Option<String>,
    pub verified_script_file: Option<Arc<fs::File>>,
}

impl ProcessSpec {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            current_dir: None,
            expected_program_identity: None,
            expected_program_sha256: None,
            verified_program_file: None,
            expected_script_path: None,
            expected_script_identity: None,
            expected_script_sha256: None,
            verified_script_file: None,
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

#[cfg(unix)]
#[derive(Clone)]
struct PreExecIdentityCheck {
    path_cstr: std::ffi::CString,
    dev: u64,
    ino: u64,
}

struct SupervisedChild {
    child: Child,
    #[cfg(windows)]
    job: crate::windows_job::WindowsJobObject,
    reaped: bool,
}

impl SupervisedChild {
    #[cfg_attr(not(windows), allow(unused_mut))]
    fn new(mut child: Child) -> Result<Self, ProcessError> {
        #[cfg(windows)]
        let job = crate::windows_job::WindowsJobObject::attach(&child).map_err(|error| {
            let _ = child.kill();
            let _ = child.wait();
            ProcessError::Spawn(error)
        })?;
        Ok(Self {
            child,
            #[cfg(windows)]
            job,
            reaped: false,
        })
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.reaped = true;
        }
        Ok(status)
    }

    fn terminate_and_reap(&mut self, grace: Duration) -> io::Result<ExitStatus> {
        #[cfg(windows)]
        self.job.terminate(1);
        terminate_process_group(&mut self.child, grace);
        let status = self.child.wait()?;
        self.reaped = true;
        #[cfg(unix)]
        kill_group_and_wait_gone(self.child.id() as i32);
        Ok(status)
    }

    fn finish_normal_exit(&mut self, grace: Duration) {
        self.reaped = true;
        terminate_descendants(self.child.id(), grace);
        #[cfg(windows)]
        self.job.terminate(0);
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        if !self.reaped {
            #[cfg(windows)]
            self.job.terminate(1);
            terminate_process_group(&mut self.child, Duration::ZERO);
            let _ = self.child.wait();
            self.reaped = true;
            #[cfg(unix)]
            kill_group_and_wait_gone(self.child.id() as i32);
        }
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
        self.run_with_path_resolver(spec, cancellation, try_default_controlled_path)
    }

    fn run_with_path_resolver<F>(
        &self,
        spec: &ProcessSpec,
        cancellation: Option<&CancellationToken>,
        resolve_default_path: F,
    ) -> Result<ProcessOutput, ProcessError>
    where
        F: FnOnce() -> Result<String, ScriptRuntimeError>,
    {
        // Start the deadline clock at the very top so path resolution,
        // verification, and spawn time are all bounded by `self.config.timeout`.
        let deadline = Instant::now() + self.config.timeout;
        if self.config.timeout.is_zero() {
            return Err(ProcessError::TimedOut(Duration::ZERO));
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(ProcessError::Cancelled);
        }
        let controlled_path = if self.config.controlled_path.trim().is_empty() {
            resolve_default_path()?
        } else {
            self.config.controlled_path.clone()
        };
        if spec.program.as_os_str().is_empty()
            || spec.program.to_str().is_some_and(|s| s.trim().is_empty())
        {
            return Err(ProcessError::EmptyCommand);
        }
        if self.config.require_absolute_program {
            validate_absolute_program(&spec.program)?;
        }

        // Hold verified open handles alive through `command.spawn()` so Windows
        // `FILE_SHARE_READ` locks out writers/renamers and Unix validates exact
        // `(dev, ino)` and digest right before spawn.
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut spawn_program = spec.program.clone();
        #[cfg(target_os = "linux")]
        let mut spawned_via_proc_fd = false;
        let mut _held_program_file: Option<fs::File> = None;
        let mut _held_script_file: Option<fs::File> = None;
        #[cfg(unix)]
        let mut pre_exec_checks = Vec::new();

        if let Some(expected_id) = spec.expected_program_identity {
            let fresh = verify_path_matches_identity(
                &spec.program,
                expected_id,
                spec.expected_program_sha256.as_deref(),
                true,
                MAX_VERIFY_PROGRAM_BYTES,
                spec.verified_program_file.as_deref(),
            )
            .map_err(|error| ProcessError::ProgramIdentityMismatch(error.to_string()))?;

            #[cfg(target_os = "linux")]
            {
                use std::os::unix::io::AsRawFd;
                let mut fresh_for_magic = fresh;
                if !crate::file_identity::is_shebang_file(&mut fresh_for_magic) {
                    spawn_program =
                        PathBuf::from(format!("/proc/self/fd/{}", fresh_for_magic.as_raw_fd()));
                    spawned_via_proc_fd = true;
                }
                _held_program_file = Some(fresh_for_magic);
            }
            #[cfg(not(target_os = "linux"))]
            {
                _held_program_file = Some(fresh);
            }

            #[cfg(unix)]
            if let FileIdentity::Unix { dev, ino } = expected_id {
                pre_exec_checks.push(build_pre_exec_check(&spec.program, dev, ino)?);
            }
        }

        if let (Some(script_path), Some(expected_script_id)) = (
            spec.expected_script_path.as_deref(),
            spec.expected_script_identity,
        ) {
            let fresh_script = verify_path_matches_identity(
                script_path,
                expected_script_id,
                spec.expected_script_sha256.as_deref(),
                false,
                MAX_VERIFY_SCRIPT_BYTES,
                spec.verified_script_file.as_deref(),
            )
            .map_err(|error| ProcessError::ProgramIdentityMismatch(error.to_string()))?;
            _held_script_file = Some(fresh_script);

            #[cfg(unix)]
            if let FileIdentity::Unix { dev, ino } = expected_script_id {
                pre_exec_checks.push(build_pre_exec_check(script_path, dev, ino)?);
            }
        }

        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(ProcessError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(ProcessError::TimedOut(self.config.timeout));
        }

        let mut command = Command::new(&spawn_program);
        #[cfg(target_os = "linux")]
        if spawned_via_proc_fd {
            use std::os::unix::process::CommandExt;
            command.arg0(&spec.program);
        }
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
            &controlled_path,
            &spec.env,
            &self.config.allowed_sensitive_env,
        ) {
            command.env(key, value);
        }
        #[cfg(unix)]
        configure_process_group_with_checks(&mut command, pre_exec_checks);
        #[cfg(not(unix))]
        configure_process_group(&mut command);

        let spawned = command.spawn().map_err(ProcessError::Spawn)?;
        let mut child = SupervisedChild::new(spawned)?;
        drop(_held_program_file);
        drop(_held_script_file);

        let stdout = child
            .child
            .stdout
            .take()
            .ok_or_else(|| ProcessError::Read(io::Error::other("stdout pipe unavailable")))?;
        let stderr = child
            .child
            .stderr
            .take()
            .ok_or_else(|| ProcessError::Read(io::Error::other("stderr pipe unavailable")))?;
        let overflow = Arc::new(AtomicBool::new(false));
        let stdout_thread =
            spawn_reader(stdout, self.config.max_stdout_bytes, Arc::clone(&overflow));
        let stderr_thread =
            spawn_reader(stderr, self.config.max_stderr_bytes, Arc::clone(&overflow));

        let mut timed_out = false;
        let mut cancelled = false;
        let status = loop {
            match child.try_wait().map_err(ProcessError::Wait)? {
                Some(status) => break status,
                None => {
                    if overflow.load(Ordering::Acquire) {
                        let _ = child.terminate_and_reap(Duration::ZERO);
                        join_output(stdout_thread)?;
                        join_output(stderr_thread)?;
                        return Err(ProcessError::OutputLimitExceeded);
                    }
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        cancelled = true;
                        break child
                            .terminate_and_reap(Duration::ZERO)
                            .map_err(ProcessError::Wait)?;
                    }
                    if Instant::now() >= deadline {
                        timed_out = true;
                        break child
                            .terminate_and_reap(self.config.grace_period)
                            .map_err(ProcessError::Wait)?;
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    thread::sleep(remaining.min(Duration::from_millis(2)));
                }
            }
        };
        if !timed_out && !cancelled {
            // A shell can exit while a background descendant retains the pipes.
            // A final group sweep closes that inheritance before joining readers.
            child.finish_normal_exit(self.config.grace_period);
        }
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

#[cfg(unix)]
fn build_pre_exec_check(
    path: &Path,
    dev: u64,
    ino: u64,
) -> Result<PreExecIdentityCheck, ProcessError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let path_cstr = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        ProcessError::ProgramIdentityMismatch("path contains interior NUL byte".into())
    })?;
    Ok(PreExecIdentityCheck {
        path_cstr,
        dev,
        ino,
    })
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
pub(crate) fn configure_process_group(command: &mut Command) {
    configure_process_group_with_checks(command, Vec::new());
}

#[cfg(unix)]
fn configure_process_group_with_checks(command: &mut Command, checks: Vec<PreExecIdentityCheck>) {
    use std::os::unix::process::CommandExt;
    #[cfg(target_os = "linux")]
    // SAFETY: getpid is always safe and returns the parent process id before fork.
    let parent_pid = unsafe { libc::getpid() };
    // SAFETY: pre_exec runs in the child before exec using async-signal-safe syscalls only.
    unsafe {
        command.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            #[cfg(target_os = "linux")]
            {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    libc::_exit(128 + libc::SIGKILL);
                }
            }
            for check in &checks {
                let mut st: libc::stat = std::mem::zeroed();
                if libc::lstat(check.path_cstr.as_ptr(), &mut st) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || (st.st_dev as u64) != check.dev
                    || (st.st_ino as u64) != check.ino
                {
                    return Err(io::Error::from_raw_os_error(libc::EACCES));
                }
            }
            Ok(())
        });
    }
}

#[cfg(not(unix))]
pub(crate) fn configure_process_group(_command: &mut Command) {
    // Windows attaches spawned children to a Job Object with
    // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE immediately after spawn.
}

#[cfg(unix)]
pub(crate) fn kill_group_and_wait_gone(pid: i32) {
    if pid <= 0 {
        return;
    }
    // SAFETY: pid is the leader of the private process group created by this runner.
    unsafe {
        let _ = libc::kill(-pid, libc::SIGKILL);
    }
    let deadline = Instant::now() + PGID_REAP_WAIT_LIMIT;
    while Instant::now() < deadline {
        // SAFETY: signal 0 only probes whether any member of `-pid` still exists.
        let alive = unsafe { libc::kill(-pid, 0) };
        if alive == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return;
        }
        unsafe {
            let _ = libc::kill(-pid, libc::SIGKILL);
        }
        thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(unix)]
fn terminate_process_group(child: &mut Child, grace: Duration) {
    let pid = child.id() as i32;
    if pid <= 0 {
        return;
    }
    if !grace.is_zero() {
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
    }
    let group_alive = unsafe { libc::kill(-pid, 0) == 0 };
    if grace.is_zero() || child.try_wait().ok().flatten().is_none() || group_alive {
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
    kill_group_and_wait_gone(pid);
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
    use crate::file_identity::open_verified_file;
    use std::fs;
    use tempfile::tempdir;

    fn process_exists(pid: i32) -> bool {
        // SAFETY: kill(pid, 0) only probes existence and sends no signal.
        let result = unsafe { libc::kill(pid, 0) };
        result == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }

    #[test]
    fn simulated_windows_root_failure_fails_closed_in_runner() {
        let runner = ScriptProcessRunner::new(RunnerConfig {
            controlled_path: String::new(),
            ..RunnerConfig::default()
        });
        let mut spec = ProcessSpec::new("/bin/sh");
        spec.args = vec!["-c".into(), "printf should-not-run".into()];
        let err = runner
            .run_with_path_resolver(&spec, None, || {
                Err(ScriptRuntimeError::ControlledPathUnavailable(
                    "simulated GetSystemWindowsDirectoryW failure".into(),
                ))
            })
            .expect_err("runner must fail closed when controlled PATH cannot be resolved");
        assert!(matches!(err, ProcessError::ControlledPath(_)));
    }

    #[test]
    fn zero_timeout_rejects_before_spawning_child() {
        let dir = tempdir().expect("tempdir");
        let marker = dir.path().join("spawned");
        let runner = ScriptProcessRunner::new(RunnerConfig {
            timeout: Duration::ZERO,
            ..RunnerConfig::default()
        });
        let mut spec = ProcessSpec::new("/bin/sh");
        spec.args = vec![
            "-c".into(),
            format!("printf ran > \"{}\"", marker.display()),
        ];
        assert!(matches!(
            runner.run(&spec, None),
            Err(ProcessError::TimedOut(_))
        ));
        assert!(
            !marker.exists(),
            "zero-timeout request must fail before spawning child"
        );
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
        let pid_file = dir.path().join("grandchild.pid");
        let token = CancellationToken::new();
        let runner = ScriptProcessRunner::new(RunnerConfig {
            timeout: Duration::from_secs(5),
            ..RunnerConfig::default()
        });
        let mut spec = ProcessSpec::new("/bin/sh");
        spec.args = vec![
            "-c".into(),
            format!(
                "sleep 30 & echo $! > \"{}\"; printf '%s' \"${{OPENAI_API_KEY-unset}}\" > \"{}\"; wait",
                pid_file.display(),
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
        let grandchild_pid = fs::read_to_string(&pid_file)
            .expect("pid file")
            .trim()
            .parse::<i32>()
            .expect("grandchild pid");
        assert!(
            !process_exists(grandchild_pid),
            "grandchild {grandchild_pid} must be dead after cancel"
        );
    }

    #[test]
    fn swapped_program_between_verify_and_spawn_is_rejected() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().expect("tempdir");
        let tool = dir.path().join("tool.sh");
        let evil = dir.path().join("evil.sh");
        let marker = dir.path().join("pwned");
        fs::write(&tool, "#!/bin/sh\nprintf safe\n").expect("write tool");
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).expect("chmod tool");
        let verified = open_verified_file(&tool, true, MAX_VERIFY_PROGRAM_BYTES).expect("verify");

        // Replace file via atomic rename before spawn.
        fs::write(
            &evil,
            format!("#!/bin/sh\nprintf pwn > \"{}\"\n", marker.display()),
        )
        .expect("write evil");
        fs::set_permissions(&evil, fs::Permissions::from_mode(0o755)).expect("chmod evil");
        fs::rename(&evil, &tool).expect("swap tool");

        let runner = ScriptProcessRunner::new(RunnerConfig {
            require_absolute_program: true,
            ..RunnerConfig::default()
        });
        let mut spec = ProcessSpec::new(&tool);
        spec.expected_program_identity = Some(verified.identity);
        spec.expected_program_sha256 = Some(verified.sha256);
        spec.verified_program_file = Some(verified.handle);

        let err = runner
            .run(&spec, None)
            .expect_err("swapped program must be rejected");
        assert!(matches!(err, ProcessError::ProgramIdentityMismatch(_)));
        assert!(!marker.exists(), "swapped binary must never execute");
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

    #[test]
    fn verified_binary_spawn_preserves_program_argv0() {
        let sh_path = fs::canonicalize("/bin/sh").expect("canonical /bin/sh");
        let verified =
            open_verified_file(&sh_path, true, MAX_VERIFY_PROGRAM_BYTES).expect("verify /bin/sh");
        let runner = ScriptProcessRunner::new(RunnerConfig {
            require_absolute_program: true,
            ..RunnerConfig::default()
        });
        let mut spec = ProcessSpec::new(&sh_path);
        spec.args = vec!["-c".into(), "printf '%s' \"$0\"".into()];
        spec.expected_program_identity = Some(verified.identity);
        spec.expected_program_sha256 = Some(verified.sha256);
        spec.verified_program_file = Some(verified.handle);

        let output = runner.run(&spec, None).expect("verified shell must run");
        let argv0 = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            argv0,
            sh_path.to_string_lossy(),
            "argv[0] must match spec.program rather than /proc/self/fd/<fd>"
        );
    }
}
