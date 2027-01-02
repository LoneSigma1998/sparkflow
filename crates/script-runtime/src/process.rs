//! Bounded process-group / Windows Job Object execution for untrusted scripts.
use crate::env::{
    ScriptRuntimeError, default_controlled_path, sanitized_environment_with_sandbox,
    try_default_controlled_path,
};
#[cfg(unix)]
use crate::file_identity::SealedScriptSnapshot;
use crate::file_identity::{
    FileIdentity, verify_path_and_read_bytes, verify_path_matches_identity,
};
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
const MAX_INLINE_VERIFIED_SCRIPT_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const PGID_REAP_WAIT_LIMIT: Duration = Duration::from_millis(200);
#[cfg(target_os = "macos")]
const MACOS_SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";
#[cfg(target_os = "macos")]
pub(crate) const MACOS_READ_ONLY_SEATBELT_PROFILE: &str = r#"(version 1)(allow default)(deny file-write*)(allow file-write* (literal "/dev/null"))(deny network*)"#;

/// Windows Job Object policy reserved for the native host implementation.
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
    pub read_only_sandbox: bool,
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
            read_only_sandbox: false,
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
            read_only_sandbox: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProcessSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub current_dir: Option<PathBuf>,
    pub read_only_sandbox: bool,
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
            read_only_sandbox: false,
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

#[cfg(windows)]
enum ChildHandle {
    Std(Child),
    Restricted(crate::windows_sandbox::RestrictedWindowsChild),
}

#[cfg(windows)]
impl ChildHandle {
    fn id(&self) -> u32 {
        match self {
            Self::Std(c) => c.id(),
            Self::Restricted(c) => c.id(),
        }
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match self {
            Self::Std(c) => c.try_wait(),
            Self::Restricted(c) => c.try_wait(),
        }
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        match self {
            Self::Std(c) => c.wait(),
            Self::Restricted(c) => c.wait(),
        }
    }

    fn kill(&mut self) -> io::Result<()> {
        match self {
            Self::Std(c) => c.kill(),
            Self::Restricted(c) => c.kill(),
        }
    }

    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        match self {
            Self::Std(c) => c.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>),
            Self::Restricted(c) => c.take_stdout().map(|s| Box::new(s) as Box<dyn Read + Send>),
        }
    }

    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        match self {
            Self::Std(c) => c.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>),
            Self::Restricted(c) => c.take_stderr().map(|s| Box::new(s) as Box<dyn Read + Send>),
        }
    }
}

struct HeldExecutionResources {
    _program_file: Option<fs::File>,
    _script_file: Option<fs::File>,
    #[cfg(unix)]
    _sealed_script: Option<SealedScriptSnapshot>,
}

struct SupervisedChild {
    #[cfg(unix)]
    child: Child,
    #[cfg(windows)]
    child: ChildHandle,
    #[cfg(windows)]
    job: crate::windows_job::WindowsJobObject,
    _held: HeldExecutionResources,
    reaped: bool,
}

impl SupervisedChild {
    #[cfg(unix)]
    fn new(child: Child, held: HeldExecutionResources) -> Self {
        Self {
            child,
            _held: held,
            reaped: false,
        }
    }

    #[cfg(windows)]
    fn new_suspended_std(
        mut child: Child,
        read_only_sandbox: bool,
        held: HeldExecutionResources,
    ) -> Result<Self, ProcessError> {
        let job =
            crate::windows_job::WindowsJobObject::attach_suspended_child(&child, read_only_sandbox)
                .map_err(|error| {
                    let _ = child.kill();
                    let _ = child.wait();
                    ProcessError::Spawn(error)
                })?;
        Ok(Self {
            child: ChildHandle::Std(child),
            job,
            _held: held,
            reaped: false,
        })
    }

    #[cfg(windows)]
    fn new_restricted(
        child: crate::windows_sandbox::RestrictedWindowsChild,
        job: crate::windows_job::WindowsJobObject,
        held: HeldExecutionResources,
    ) -> Self {
        Self {
            child: ChildHandle::Restricted(child),
            job,
            _held: held,
            reaped: false,
        }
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
        self.job.terminate_and_close(1);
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
        self.job.terminate_and_close(0);
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        if !self.reaped {
            #[cfg(windows)]
            self.job.terminate_and_close(1);
            terminate_process_group(&mut self.child, Duration::ZERO);
            let _ = self.child.wait();
            self.reaped = true;
            #[cfg(unix)]
            kill_group_and_wait_gone(self.child.id() as i32);
        } else {
            #[cfg(windows)]
            self.job.terminate_and_close(0);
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
        self.run_internal(spec, cancellation, try_default_controlled_path, || {})
    }

    #[cfg(all(test, unix))]
    pub(crate) fn run_with_path_resolver<F>(
        &self,
        spec: &ProcessSpec,
        cancellation: Option<&CancellationToken>,
        resolve_default_path: F,
    ) -> Result<ProcessOutput, ProcessError>
    where
        F: FnOnce() -> Result<String, ScriptRuntimeError>,
    {
        self.run_internal(spec, cancellation, resolve_default_path, || {})
    }

    #[cfg(all(test, unix))]
    pub(crate) fn run_with_post_verify_hook<H>(
        &self,
        spec: &ProcessSpec,
        cancellation: Option<&CancellationToken>,
        after_verify: H,
    ) -> Result<ProcessOutput, ProcessError>
    where
        H: FnOnce(),
    {
        self.run_internal(
            spec,
            cancellation,
            try_default_controlled_path,
            after_verify,
        )
    }

    fn run_internal<F, H>(
        &self,
        spec: &ProcessSpec,
        cancellation: Option<&CancellationToken>,
        resolve_default_path: F,
        after_verify: H,
    ) -> Result<ProcessOutput, ProcessError>
    where
        F: FnOnce() -> Result<String, ScriptRuntimeError>,
        H: FnOnce(),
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
        let read_only = self.config.read_only_sandbox || spec.read_only_sandbox;

        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut spawn_program = spec.program.clone();
        #[cfg(target_os = "linux")]
        let mut spawned_via_proc_fd = false;
        let mut effective_args = spec.args.clone();
        let mut held_program_file: Option<fs::File> = None;
        let mut held_script_file: Option<fs::File> = None;
        #[cfg(unix)]
        let mut sealed_script: Option<SealedScriptSnapshot> = None;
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
                held_program_file = Some(fresh_for_magic);
            }
            #[cfg(not(target_os = "linux"))]
            {
                held_program_file = Some(fresh);
            }

            #[cfg(unix)]
            if let FileIdentity::Unix { dev, ino } = expected_id {
                pre_exec_checks.push(build_pre_exec_check(&spec.program, dev, ino)?);
            }
        }

        if let Some(script_path) = spec.expected_script_path.as_deref() {
            let expected_script_id = spec.expected_script_identity.ok_or_else(|| {
                ProcessError::ProgramIdentityMismatch(format!(
                    "expected_script_path `{}` requires expected_script_identity",
                    script_path.display()
                ))
            })?;
            let (fresh_script, verified_bytes) = verify_path_and_read_bytes(
                script_path,
                expected_script_id,
                spec.expected_script_sha256.as_deref(),
                false,
                MAX_VERIFY_SCRIPT_BYTES,
                spec.verified_script_file.as_deref(),
            )
            .map_err(|error| ProcessError::ProgramIdentityMismatch(error.to_string()))?;
            held_script_file = Some(fresh_script);

            // Fail closed (CARBON-P1-9): if an expected script path was verified, it MUST
            // bind to an exact argument slot rather than silently passing raw arguments.
            let script_arg_idx =
                locate_script_arg_index(&effective_args, script_path).ok_or_else(|| {
                    ProcessError::ProgramIdentityMismatch(format!(
                        "expected script path `{}` could not be bound to any argument",
                        script_path.display()
                    ))
                })?;

            #[cfg(unix)]
            {
                if let Some(rewritten) = bind_unix_inline_script_args(
                    &spec.program,
                    &effective_args,
                    script_arg_idx,
                    &verified_bytes,
                ) {
                    effective_args = rewritten;
                } else {
                    let snapshot = SealedScriptSnapshot::create(&verified_bytes, Some(script_path))
                        .map_err(ProcessError::Spawn)?;
                    if let FileIdentity::Unix { dev, ino } = snapshot.identity() {
                        pre_exec_checks.push(build_pre_exec_check(snapshot.path(), dev, ino)?);
                    }
                    effective_args[script_arg_idx] = snapshot.path().to_string_lossy().into_owned();
                    sealed_script = Some(snapshot);
                }
            }
            #[cfg(not(unix))]
            {
                let _ = verified_bytes;
                effective_args[script_arg_idx] = canonical_non_verbatim_windows_path(script_path);
            }
        }

        after_verify();

        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(ProcessError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(ProcessError::TimedOut(self.config.timeout));
        }

        let env_map = sanitized_environment_with_sandbox(
            &controlled_path,
            &spec.env,
            &self.config.allowed_sensitive_env,
            read_only,
        );

        let held = HeldExecutionResources {
            _program_file: held_program_file,
            _script_file: held_script_file,
            #[cfg(unix)]
            _sealed_script: sealed_script,
        };

        let mut child = spawn_supervised_child(
            &spawn_program,
            &spec.program,
            &effective_args,
            &env_map,
            spec.current_dir.as_deref(),
            &controlled_path,
            read_only,
            #[cfg(target_os = "linux")]
            spawned_via_proc_fd,
            #[cfg(unix)]
            pre_exec_checks,
            held,
        )?;

        #[cfg(unix)]
        let (stdout, stderr) =
            {
                let stdout = child.child.stdout.take().ok_or_else(|| {
                    ProcessError::Read(io::Error::other("stdout pipe unavailable"))
                })?;
                let stderr = child.child.stderr.take().ok_or_else(|| {
                    ProcessError::Read(io::Error::other("stderr pipe unavailable"))
                })?;
                (stdout, stderr)
            };
        #[cfg(windows)]
        let (stdout, stderr) =
            {
                let stdout = child.child.take_stdout().ok_or_else(|| {
                    ProcessError::Read(io::Error::other("stdout pipe unavailable"))
                })?;
                let stderr = child.child.take_stderr().ok_or_else(|| {
                    ProcessError::Read(io::Error::other("stderr pipe unavailable"))
                })?;
                (stdout, stderr)
            };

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
            // A parent can exit while a background descendant still holds stdout/stderr.
            // Kill the process group / Windows Job Object before joining readers.
            child.finish_normal_exit(self.config.grace_period);
        }
        let stdout = join_output(stdout_thread)?;
        let stderr = join_output(stderr_thread)?;
        drop(child);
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

#[allow(clippy::too_many_arguments)]
fn spawn_supervised_child(
    spawn_program: &Path,
    original_program: &Path,
    effective_args: &[String],
    env_map: &BTreeMap<String, String>,
    current_dir: Option<&Path>,
    controlled_path: &str,
    read_only: bool,
    #[cfg(target_os = "linux")] spawned_via_proc_fd: bool,
    #[cfg(unix)] pre_exec_checks: Vec<PreExecIdentityCheck>,
    held: HeldExecutionResources,
) -> Result<SupervisedChild, ProcessError> {
    #[cfg(windows)]
    {
        if read_only {
            let (restricted, job) = crate::windows_sandbox::spawn_low_integrity_child(
                spawn_program,
                effective_args,
                env_map,
                current_dir,
                false,
                true,
            )
            .map_err(ProcessError::Spawn)?;
            return Ok(SupervisedChild::new_restricted(restricted, job, held));
        }
        let _ = (original_program, controlled_path);
        let clean_program = canonical_non_verbatim_windows_path(spawn_program);
        let mut command = Command::new(&clean_program);
        command
            .args(effective_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(directory) = current_dir {
            command.current_dir(directory);
        }
        command.env_clear();
        for (key, value) in env_map {
            command.env(key, value);
        }
        configure_process_group(&mut command);
        let spawned = command.spawn().map_err(ProcessError::Spawn)?;
        SupervisedChild::new_suspended_std(spawned, false, held)
    }

    #[cfg(unix)]
    {
        let _ = controlled_path;
        let mut command = build_unix_command(
            spawn_program,
            original_program,
            effective_args,
            read_only,
            #[cfg(target_os = "linux")]
            spawned_via_proc_fd,
        )?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(directory) = current_dir {
            command.current_dir(directory);
        }
        command.env_clear();
        for (key, value) in env_map {
            command.env(key, value);
        }
        configure_process_group_with_checks(&mut command, pre_exec_checks, read_only);
        let spawned = command.spawn().map_err(ProcessError::Spawn)?;
        Ok(SupervisedChild::new(spawned, held))
    }
}

#[cfg(unix)]
fn build_unix_command(
    spawn_program: &Path,
    original_program: &Path,
    effective_args: &[String],
    read_only: bool,
    #[cfg(target_os = "linux")] spawned_via_proc_fd: bool,
) -> Result<Command, ProcessError> {
    #[cfg(target_os = "macos")]
    {
        let _ = original_program;
        if read_only {
            let sandbox_exec = Path::new(MACOS_SANDBOX_EXEC_PATH);
            if !sandbox_exec.is_file() {
                return Err(ProcessError::Spawn(io::Error::new(
                    io::ErrorKind::NotFound,
                    "macOS Seatbelt /usr/bin/sandbox-exec is unavailable for read-only query",
                )));
            }
            let mut command = Command::new(sandbox_exec);
            command
                .arg("-p")
                .arg(MACOS_READ_ONLY_SEATBELT_PROFILE)
                .arg("--")
                .arg(spawn_program)
                .args(effective_args);
            return Ok(command);
        }
        let mut command = Command::new(spawn_program);
        command.args(effective_args);
        Ok(command)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = read_only;
        let mut command = Command::new(spawn_program);
        #[cfg(target_os = "linux")]
        if spawned_via_proc_fd {
            use std::os::unix::process::CommandExt;
            command.arg0(original_program);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = original_program;
        command.args(effective_args);
        Ok(command)
    }
}

fn is_inline_flag(arg: &str) -> bool {
    matches!(arg, "-c" | "-e" | "--eval")
        || arg.eq_ignore_ascii_case("-command")
        || arg.eq_ignore_ascii_case("-encodedcommand")
}

#[cfg(any(not(unix), test))]
fn canonical_non_verbatim_windows_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    raw.strip_prefix(r"\\?\")
        .filter(|r| {
            let b = r.as_bytes();
            b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
        })
        .unwrap_or(raw.as_ref())
        .to_owned()
}

#[cfg(any(not(unix), test))]
fn strip_windows_ads_suffix(trimmed: &str) -> Option<&str> {
    if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            return rest[2..].find(':').map(|pos| &trimmed[..6 + pos]);
        }
    }
    let b = trimmed.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return trimmed[2..].find(':').map(|pos| &trimmed[..2 + pos]);
    }
    trimmed.split_once(':').map(|(base, _)| base)
}

fn locate_script_arg_index(args: &[String], script_path: &Path) -> Option<usize> {
    let mut index = 0;
    let mut after_double_dash = false;
    while index < args.len() {
        let arg = &args[index];
        if !after_double_dash {
            if arg == "--" {
                after_double_dash = true;
                index += 1;
                continue;
            }
            if is_inline_flag(arg) {
                index += 2;
                continue;
            }
            if arg.starts_with('-') {
                index += 1;
                continue;
            }
        }
        let candidate = Path::new(arg);
        if candidate == script_path
            || fs::canonicalize(candidate).ok().as_deref() == Some(script_path)
        {
            return Some(index);
        }
        #[cfg(not(unix))]
        if arg == arg.trim() {
            let base = strip_windows_ads_suffix(arg).unwrap_or(arg);
            let base_path = Path::new(base);
            if base_path == script_path
                || fs::canonicalize(base_path).ok().as_deref() == Some(script_path)
            {
                return Some(index);
            }
        }
        index += 1;
    }
    None
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InlineInterpreterKind {
    PosixShell,
    Python,
}

#[cfg(unix)]
fn classify_inline_interpreter(program: &Path) -> Option<InlineInterpreterKind> {
    let name = program.file_name()?.to_str()?;
    match name {
        "sh" | "bash" | "dash" | "zsh" => Some(InlineInterpreterKind::PosixShell),
        "python" | "python3" => Some(InlineInterpreterKind::Python),
        other if other.starts_with("python3.") => Some(InlineInterpreterKind::Python),
        _ => None,
    }
}

#[cfg(unix)]
fn bind_unix_inline_script_args(
    program: &Path,
    args: &[String],
    script_arg_idx: usize,
    verified_bytes: &[u8],
) -> Option<Vec<String>> {
    if verified_bytes.len() > MAX_INLINE_VERIFIED_SCRIPT_BYTES || verified_bytes.contains(&0) {
        return None;
    }
    let kind = classify_inline_interpreter(program)?;
    let prefix = &args[..script_arg_idx];
    if prefix.iter().any(|flag| {
        flag == "--" || flag == "-c" || (kind == InlineInterpreterKind::Python && flag == "-m")
    }) {
        return None;
    }
    let source = std::str::from_utf8(verified_bytes).ok()?;
    let mut rewritten = Vec::with_capacity(args.len() + 2);
    rewritten.extend(prefix.iter().cloned());
    rewritten.push(String::from("-c"));
    rewritten.push(source.to_owned());
    if kind == InlineInterpreterKind::PosixShell {
        // Preserve `$0` as the original script path while passing `$1..` untouched.
        rewritten.push(args[script_arg_idx].clone());
    }
    rewritten.extend(args[script_arg_idx + 1..].iter().cloned());
    Some(rewritten)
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
pub(crate) fn configure_process_group_sandboxed(command: &mut Command, read_only_sandbox: bool) {
    configure_process_group_with_checks(command, Vec::new(), read_only_sandbox);
}

#[cfg(unix)]
fn configure_process_group_with_checks(
    command: &mut Command,
    checks: Vec<PreExecIdentityCheck>,
    read_only_sandbox: bool,
) {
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
                if read_only_sandbox {
                    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    crate::linux_sandbox::apply_read_only_sandbox()?;
                }
            }
            if read_only_sandbox {
                // RLIMIT_FSIZE = 0 prevents writing any bytes to any regular file
                // while leaving stdout/stderr pipes and /dev/null unaffected.
                let fsize = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &fsize) != 0 {
                    return Err(io::Error::last_os_error());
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

#[cfg(windows)]
pub(crate) fn configure_process_group(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED};
    // Spawn suspended so the Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
    // is ALWAYS attached BEFORE the child executes a single instruction.
    command.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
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

#[cfg(windows)]
fn terminate_process_group(child: &mut ChildHandle, grace: Duration) {
    let _ = child.kill();
    let deadline = Instant::now() + grace;
    while Instant::now() < deadline && child.try_wait().ok().flatten().is_none() {
        thread::sleep(Duration::from_millis(2));
    }
    let _ = child.kill();
}

#[cfg(windows)]
fn terminate_descendants(_pid: u32, _grace: Duration) {}

#[cfg(test)]
#[test]
fn canonical_windows_path_strips_local_verbatim_and_ads_helper_extracts_base() {
    assert_eq!(
        canonical_non_verbatim_windows_path(Path::new(r"\\?\C:\Users\dev\run.py")),
        r"C:\Users\dev\run.py"
    );
    assert_eq!(
        canonical_non_verbatim_windows_path(Path::new(r"\\?\UNC\srv\share\run.py")),
        r"\\?\UNC\srv\share\run.py"
    );
    assert_eq!(
        strip_windows_ads_suffix(r"C:\dir\run.py:evil"),
        Some(r"C:\dir\run.py")
    );
    assert_eq!(
        strip_windows_ads_suffix(r"\\?\C:\dir\run.py:evil"),
        Some(r"\\?\C:\dir\run.py")
    );
    assert_eq!(strip_windows_ads_suffix(r"C:\dir\run.py"), None);
}

#[cfg(test)]
#[path = "process_tests.rs"]
mod tests;
