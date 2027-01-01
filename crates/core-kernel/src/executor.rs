//! Pluggable, parameterized action execution with zero shell interpolation.

use serde::{Deserialize, Serialize};
use std::{
    io::{ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Component as PathComponent, Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

const MAX_PATH_BYTES: usize = 4_096;
const MAX_URL_BYTES: usize = 4_096;
const MAX_CLIPBOARD_BYTES: usize = 256 * 1024;
const MAX_STDERR_BYTES: usize = 4_096;
const STDERR_CHUNK_SIZE: usize = 512;
const STDERR_DRAIN_GRACE: Duration = Duration::from_millis(50);
const STDERR_POST_KILL_GRACE: Duration = Duration::from_millis(250);
const SYNC_POLL_INTERVAL: Duration = Duration::from_millis(10);
pub const DEFAULT_SYNC_TIMEOUT: Duration = Duration::from_secs(5);

const DEFAULT_WINDOWS_SYSTEM_ROOT: &str = "C:\\Windows";
const WINDOWS_POWERSHELL_SUBPATH: &str = "System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const WINDOWS_EXPLORER_SUBPATH: &str = "explorer.exe";
const WINDOWS_RUNDLL32_SUBPATH: &str = "System32\\rundll32.exe";
#[allow(dead_code)]
const WINDOWS_SHUTDOWN_SUBPATH: &str = "System32\\shutdown.exe";
const WINDOWS_CLIP_SUBPATH: &str = "System32\\clip.exe";
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_TASKKILL_SUBPATH: &str = "System32\\taskkill.exe";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEffect {
    Pure,
    Reversible,
    Compensable,
    Irreversible,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionOutcome {
    pub executed: bool,
    pub should_hide_panel: bool,
    pub open_studio: bool,
    #[serde(default)]
    pub paste_to_frontmost: bool,
    pub message: String,
}

impl ExecutionOutcome {
    pub fn hidden(message: impl Into<String>) -> Self {
        Self {
            executed: true,
            should_hide_panel: true,
            open_studio: false,
            paste_to_frontmost: false,
            message: message.into(),
        }
    }

    pub fn hidden_and_paste(message: impl Into<String>) -> Self {
        Self {
            executed: true,
            should_hide_panel: true,
            open_studio: false,
            paste_to_frontmost: true,
            message: message.into(),
        }
    }

    pub fn keep_open(executed: bool, message: impl Into<String>) -> Self {
        Self {
            executed,
            should_hide_panel: false,
            open_studio: false,
            paste_to_frontmost: false,
            message: message.into(),
        }
    }

    pub fn studio() -> Self {
        Self {
            executed: true,
            should_hide_panel: true,
            open_studio: true,
            paste_to_frontmost: false,
            message: "正在打开 Sparkflow Studio".into(),
        }
    }
}

#[derive(Debug, Error)]
pub enum ActionError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("unsupported command: {0}")]
    UnsupportedCommand(String),
    #[error("clipboard payload exceeds limit")]
    PayloadTooLarge,
    #[error("action I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("action failed: {0}")]
    ExecutionFailed(String),
    #[error("executor lock poisoned")]
    LockPoisoned,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActionKind {
    OpenApp { path: String },
    OpenFile { path: String },
    QuickLook { path: String },
    RevealFile { path: String },
    OpenTerminal { dir: String },
    TrashFile { path: String },
    CopyText { text: String, label: String },
    OpenUrl { url: String },
    SystemCommand { command: String },
    DeleteClipboardRecord { record_id: String },
    OpenStudio,
    Workflow { workflow_id: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRequest {
    pub workflow_id: String,
    pub kind: ActionKind,
    pub effect: ExecutionEffect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "timeout", rename_all = "snake_case")]
pub enum LaunchMode {
    WaitWithTimeout(Duration),
    Detached,
}

impl Default for LaunchMode {
    fn default() -> Self {
        Self::WaitWithTimeout(DEFAULT_SYNC_TIMEOUT)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub current_dir: Option<String>,
    #[serde(default)]
    pub launch_mode: LaunchMode,
}

impl CommandSpec {
    fn detached(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
            stdin: None,
            env: Vec::new(),
            current_dir: None,
            launch_mode: LaunchMode::Detached,
        }
    }

    fn sync(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
            stdin: None,
            env: Vec::new(),
            current_dir: None,
            launch_mode: LaunchMode::WaitWithTimeout(DEFAULT_SYNC_TIMEOUT),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetPlatform {
    MacOs,
    Windows,
    Linux,
}

impl TargetPlatform {
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Linux
        }
    }
}

pub trait ActionExecutor: Send + Sync {
    fn execute(&self, request: &ActionRequest) -> Result<ExecutionOutcome, ActionError>;
}

/// Production executor that invokes parameterized native OS executables without any shell string interpolation.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsActionExecutor;

impl OsActionExecutor {
    pub const fn new() -> Self {
        Self
    }
}

impl ActionExecutor for OsActionExecutor {
    fn execute(&self, request: &ActionRequest) -> Result<ExecutionOutcome, ActionError> {
        let Some(spec) = build_command_spec(request)? else {
            return Ok(default_outcome(request));
        };
        run_command_spec(&spec)?;
        Ok(default_outcome(request))
    }
}

/// Deterministic no-op executor used when `KernelConfig.execute_os_actions == false`.
/// Still validates all URLs, paths, and system commands so security invariants fail closed in tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopExecutor;

impl ActionExecutor for NoopExecutor {
    fn execute(&self, request: &ActionRequest) -> Result<ExecutionOutcome, ActionError> {
        let _ = build_command_spec(request)?;
        Ok(default_outcome(request))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedAction {
    pub request: ActionRequest,
    pub command: Option<CommandSpec>,
    pub outcome: ExecutionOutcome,
}

/// Deterministic recording executor for offline tests verifying parameterized argv and outcomes.
#[derive(Debug, Default)]
pub struct RecordingExecutor {
    records: Mutex<Vec<RecordedAction>>,
}

impl RecordingExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recorded(&self) -> Vec<RecordedAction> {
        self.records
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn requests(&self) -> Vec<ActionRequest> {
        self.recorded()
            .into_iter()
            .map(|entry| entry.request)
            .collect()
    }

    pub fn len(&self) -> usize {
        self.records.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.records.lock() {
            guard.clear();
        }
    }
}

impl ActionExecutor for RecordingExecutor {
    fn execute(&self, request: &ActionRequest) -> Result<ExecutionOutcome, ActionError> {
        let command = build_command_spec(request)?;
        let outcome = default_outcome(request);
        let mut guard = self.records.lock().map_err(|_| ActionError::LockPoisoned)?;
        guard.push(RecordedAction {
            request: request.clone(),
            command,
            outcome: outcome.clone(),
        });
        Ok(outcome)
    }
}

pub fn build_command_spec(request: &ActionRequest) -> Result<Option<CommandSpec>, ActionError> {
    build_command_spec_for_platform(request, TargetPlatform::current())
}

pub fn build_command_spec_for_platform(
    request: &ActionRequest,
    platform: TargetPlatform,
) -> Result<Option<CommandSpec>, ActionError> {
    match &request.kind {
        ActionKind::OpenApp { path } => {
            let clean = validate_path(path, platform == TargetPlatform::Windows)?;
            let spec = match platform {
                TargetPlatform::MacOs => {
                    if clean.ends_with(".app") || !clean.contains('/') {
                        CommandSpec::detached("open", vec!["-a".into(), clean])
                    } else {
                        CommandSpec::detached("open", vec![clean])
                    }
                }
                TargetPlatform::Windows => {
                    let lower = clean.to_ascii_lowercase();
                    if lower.ends_with(".exe") || lower.ends_with(".com") {
                        if !is_windows_absolute_path(&clean) {
                            return Err(ActionError::InvalidPath(
                                "Windows executable path must be absolute".into(),
                            ));
                        }
                        CommandSpec::detached(clean, Vec::new())
                    } else {
                        CommandSpec::detached(
                            trusted_windows_system_exe(WINDOWS_EXPLORER_SUBPATH),
                            vec![clean],
                        )
                    }
                }
                TargetPlatform::Linux => CommandSpec::detached("xdg-open", vec![clean]),
            };
            Ok(Some(spec))
        }
        ActionKind::OpenFile { path } => {
            let clean = validate_path(path, platform == TargetPlatform::Windows)?;
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec::detached("open", vec![clean]),
                TargetPlatform::Windows => CommandSpec::detached(
                    trusted_windows_system_exe(WINDOWS_EXPLORER_SUBPATH),
                    vec![clean],
                ),
                TargetPlatform::Linux => CommandSpec::detached("xdg-open", vec![clean]),
            };
            Ok(Some(spec))
        }
        ActionKind::QuickLook { path } => {
            let clean = validate_path(path, platform == TargetPlatform::Windows)?;
            let spec = match platform {
                TargetPlatform::MacOs => {
                    CommandSpec::detached("qlmanage", vec!["-p".into(), clean])
                }
                TargetPlatform::Windows => CommandSpec::detached(
                    trusted_windows_system_exe(WINDOWS_EXPLORER_SUBPATH),
                    vec![clean],
                ),
                TargetPlatform::Linux => CommandSpec::detached("xdg-open", vec![clean]),
            };
            Ok(Some(spec))
        }
        ActionKind::RevealFile { path } => {
            let clean = validate_path(path, platform == TargetPlatform::Windows)?;
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec::detached("open", vec!["-R".into(), clean]),
                TargetPlatform::Windows => CommandSpec::detached(
                    trusted_windows_system_exe(WINDOWS_EXPLORER_SUBPATH),
                    vec![format!("/select,{clean}")],
                ),
                TargetPlatform::Linux => {
                    let parent = Path::new(&clean)
                        .parent()
                        .map(|p| p.to_string_lossy().into_owned())
                        .filter(|p| !p.is_empty())
                        .unwrap_or_else(|| clean.clone());
                    CommandSpec::detached("xdg-open", vec![parent])
                }
            };
            Ok(Some(spec))
        }
        ActionKind::OpenTerminal { dir } => {
            let clean = validate_path(dir, platform == TargetPlatform::Windows)?;
            let target_dir = resolve_terminal_dir(&clean);
            let spec = match platform {
                TargetPlatform::MacOs => {
                    CommandSpec::detached("open", vec!["-a".into(), "Terminal".into(), target_dir])
                }
                TargetPlatform::Windows => CommandSpec {
                    program: trusted_windows_system_exe(WINDOWS_POWERSHELL_SUBPATH),
                    args: vec!["-NoLogo".into(), "-NoExit".into(), "-NoProfile".into()],
                    stdin: None,
                    env: Vec::new(),
                    current_dir: Some(target_dir),
                    launch_mode: LaunchMode::Detached,
                },
                TargetPlatform::Linux => CommandSpec::detached("xdg-open", vec![target_dir]),
            };
            Ok(Some(spec))
        }
        ActionKind::TrashFile { path } => {
            let clean = validate_path(path, platform == TargetPlatform::Windows)?;
            let spec = match platform {
                TargetPlatform::MacOs => {
                    let dest = trash_destination(&clean, ".Trash")?;
                    CommandSpec::sync("mv", vec!["-n".into(), "--".into(), clean, dest])
                }
                TargetPlatform::Linux => {
                    let dest = trash_destination(&clean, ".local/share/Trash/files")?;
                    CommandSpec::sync("mv", vec!["-n".into(), "--".into(), clean, dest])
                }
                TargetPlatform::Windows => CommandSpec {
                    program: trusted_windows_system_exe(WINDOWS_POWERSHELL_SUBPATH),
                    args: vec![
                        "-NoProfile".into(),
                        "-NonInteractive".into(),
                        "-Command".into(),
                        "Add-Type -AssemblyName Microsoft.VisualBasic; $p = $env:SPARKFLOW_TRASH_PATH; if (Test-Path -LiteralPath $p -PathType Container) { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($p, 'OnlyErrorDialogs', 'SendToRecycleBin') } else { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($p, 'OnlyErrorDialogs', 'SendToRecycleBin') }".into(),
                    ],
                    stdin: None,
                    env: vec![("SPARKFLOW_TRASH_PATH".into(), clean)],
                    current_dir: None,
                    launch_mode: LaunchMode::WaitWithTimeout(DEFAULT_SYNC_TIMEOUT),
                },
            };
            Ok(Some(spec))
        }
        ActionKind::CopyText { text, .. } => {
            if text.len() > MAX_CLIPBOARD_BYTES {
                return Err(ActionError::PayloadTooLarge);
            }
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec {
                    stdin: Some(text.clone()),
                    ..CommandSpec::sync("pbcopy", Vec::new())
                },
                TargetPlatform::Windows => CommandSpec {
                    stdin: Some(text.clone()),
                    ..CommandSpec::sync(
                        trusted_windows_system_exe(WINDOWS_CLIP_SUBPATH),
                        Vec::new(),
                    )
                },
                TargetPlatform::Linux => CommandSpec {
                    stdin: Some(text.clone()),
                    ..CommandSpec::sync("xclip", vec!["-selection".into(), "clipboard".into()])
                },
            };
            Ok(Some(spec))
        }
        ActionKind::OpenUrl { url } => {
            let clean = validate_https_url(url)?;
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec::detached("open", vec![clean]),
                TargetPlatform::Windows => CommandSpec::detached(
                    trusted_windows_system_exe(WINDOWS_EXPLORER_SUBPATH),
                    vec![clean],
                ),
                TargetPlatform::Linux => CommandSpec::detached("xdg-open", vec![clean]),
            };
            Ok(Some(spec))
        }
        ActionKind::SystemCommand { command } => {
            build_system_command_spec(command, platform).map(Some)
        }
        ActionKind::DeleteClipboardRecord { .. } | ActionKind::OpenStudio => Ok(None),
        ActionKind::Workflow { workflow_id } => {
            if workflow_id.trim().starts_with("plugin:") {
                return Err(ActionError::UnsupportedCommand(format!(
                    "external plugin workflow '{workflow_id}' must execute via isolated plugin host after external authorization"
                )));
            }
            Ok(None)
        }
    }
}

fn build_system_command_spec(
    command: &str,
    platform: TargetPlatform,
) -> Result<CommandSpec, ActionError> {
    let normalized = command
        .strip_prefix("system.")
        .or_else(|| command.strip_prefix("system:"))
        .unwrap_or(command);
    let spec = match (normalized, platform) {
        ("lock_screen", TargetPlatform::MacOs) => {
            CommandSpec::sync("pmset", vec!["displaysleepnow".into()])
        }
        ("lock_screen", TargetPlatform::Windows) => CommandSpec::sync(
            trusted_windows_system_exe(WINDOWS_RUNDLL32_SUBPATH),
            vec!["user32.dll,LockWorkStation".into()],
        ),
        ("lock_screen", TargetPlatform::Linux) => {
            CommandSpec::sync("loginctl", vec!["lock-session".into()])
        }
        ("sleep", TargetPlatform::MacOs) => CommandSpec::sync("pmset", vec!["sleepnow".into()]),
        ("sleep", TargetPlatform::Windows) => CommandSpec::sync(
            trusted_windows_system_exe(WINDOWS_RUNDLL32_SUBPATH),
            vec!["powrprof.dll,SetSuspendState".into(), "0,1,0".into()],
        ),
        ("sleep", TargetPlatform::Linux) => CommandSpec::sync("systemctl", vec!["suspend".into()]),
        ("toggle_mute", TargetPlatform::MacOs) => CommandSpec::sync(
            "osascript",
            vec![
                "-e".into(),
                "set volume output muted not (output muted of (get volume settings))".into(),
            ],
        ),
        ("toggle_mute", TargetPlatform::Windows) => CommandSpec::sync(
            trusted_windows_system_exe(WINDOWS_POWERSHELL_SUBPATH),
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "(New-Object -ComObject WScript.Shell).SendKeys([char]173)".into(),
            ],
        ),
        ("toggle_mute", TargetPlatform::Linux) => CommandSpec::sync(
            "pactl",
            vec![
                "set-sink-mute".into(),
                "@DEFAULT_SINK@".into(),
                "toggle".into(),
            ],
        ),
        ("empty_trash", TargetPlatform::MacOs) => CommandSpec::sync(
            "osascript",
            vec![
                "-e".into(),
                "tell application \"Finder\" to empty the trash".into(),
            ],
        ),
        ("empty_trash", TargetPlatform::Windows) => CommandSpec::sync(
            trusted_windows_system_exe(WINDOWS_POWERSHELL_SUBPATH),
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "Clear-RecycleBin -Force".into(),
            ],
        ),
        ("empty_trash", TargetPlatform::Linux) => {
            CommandSpec::sync("gio", vec!["trash".into(), "--empty".into()])
        }
        ("quit_application", TargetPlatform::MacOs) => CommandSpec::sync(
            "osascript",
            vec![
                "-e".into(),
                "tell application \"System Events\" to set frontApp to name of first application process whose frontmost is true".into(),
                "-e".into(),
                "tell application frontApp to quit".into(),
            ],
        ),
        ("quit_application", TargetPlatform::Windows) => CommandSpec::sync(
            trusted_windows_system_exe(WINDOWS_POWERSHELL_SUBPATH),
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('%{F4}')".into(),
            ],
        ),
        ("quit_application", TargetPlatform::Linux) => {
            CommandSpec::sync("wmctrl", vec!["-c".into(), ":ACTIVE:".into()])
        }
        _ => return Err(ActionError::UnsupportedCommand(command.to_owned())),
    };
    Ok(spec)
}

pub fn execute_command_spec(spec: &CommandSpec) -> Result<(), ActionError> {
    run_command_spec(spec)
}

/// Resolves an absolute, `%SystemRoot%`-anchored Windows system executable path
/// (falling back to `C:\Windows` if `%SystemRoot%` is unset, non-absolute, or contains `..`).
pub fn trusted_windows_system_exe(rel_subpath: &str) -> String {
    let env_val = std::env::var("SystemRoot")
        .ok()
        .or_else(|| std::env::var("SYSTEMROOT").ok());
    let root = resolve_windows_system_root_from(env_val.as_deref());
    let clean_subpath = rel_subpath
        .trim_start_matches(['\\', '/'])
        .replace('/', "\\");
    format!("{root}\\{clean_subpath}")
}

pub(crate) fn resolve_windows_system_root_from(env_value: Option<&str>) -> String {
    match env_value {
        Some(raw) if is_valid_windows_system_root(raw) => {
            raw.trim().trim_end_matches('\\').to_owned()
        }
        _ => DEFAULT_WINDOWS_SYSTEM_ROOT.to_owned(),
    }
}

fn is_valid_windows_system_root(raw: &str) -> bool {
    let trimmed = raw.trim();
    let without_trailing = trimmed.trim_end_matches('\\');
    let bytes = without_trailing.as_bytes();
    if bytes.len() <= 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\'
    {
        return false;
    }
    if without_trailing.bytes().any(|b| {
        b == 0
            || b == b'\r'
            || b == b'\n'
            || b == b'/'
            || matches!(
                b,
                b'&' | b'|' | b';' | b'<' | b'>' | b'^' | b'%' | b'"' | b'`'
            )
    }) {
        return false;
    }
    !without_trailing
        .split('\\')
        .skip(1)
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
}

fn is_windows_absolute_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    let is_drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    let is_unc = path.starts_with("\\\\") && path.len() > 2;
    is_drive || is_unc
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn is_under_windows_system_root(program: &str, system_root: &str) -> bool {
    let norm_root = format!(
        "{}\\",
        system_root
            .trim_end_matches(['\\', '/'])
            .replace('/', "\\")
            .to_ascii_lowercase()
    );
    let norm_prog = program.replace('/', "\\").to_ascii_lowercase();
    norm_prog.starts_with(&norm_root)
}

/// Validates that a resolved Windows system executable path exists, is not a symlink,
/// and refers to a regular file before execution.
pub fn validate_windows_system_executable(path: &Path) -> Result<(), ActionError> {
    validate_system_executable_path(path)
}

pub(crate) fn validate_system_executable_path(path: &Path) -> Result<(), ActionError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|err| {
        ActionError::ExecutionFailed(format!(
            "cannot inspect system executable {}: {err}",
            path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() {
        return Err(ActionError::ExecutionFailed(format!(
            "refusing to execute symlinked system executable: {}",
            path.display()
        )));
    }
    if !metadata.file_type().is_file() {
        return Err(ActionError::ExecutionFailed(format!(
            "system executable is not a regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

fn kill_process_tree_by_pid(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(unix)]
    {
        let pgid_arg = format!("-{pid}");
        let primary = Command::new("/bin/kill")
            .args(["-s", "KILL", "--", &pgid_arg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if primary.is_err() {
            let _ = Command::new("kill")
                .args(["-s", "KILL", "--", &pgid_arg])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(windows)]
    {
        let taskkill = trusted_windows_system_exe(WINDOWS_TASKKILL_SUBPATH);
        if validate_windows_system_executable(Path::new(&taskkill)).is_ok() {
            let _ = Command::new(&taskkill)
                .args(["/T", "/F", "/PID", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn kill_command_process_tree(child: &mut Child) {
    kill_process_tree_by_pid(child.id());
    let _ = child.kill();
    let _ = child.wait();
}

pub(crate) fn finish_stderr_drainer(
    cancel: &AtomicBool,
    rx: mpsc::Receiver<String>,
    handle: thread::JoinHandle<()>,
    child_pid: u32,
) -> String {
    match rx.recv_timeout(STDERR_DRAIN_GRACE) {
        Ok(text) => {
            cancel.store(true, Ordering::Release);
            let _ = handle.join();
            text
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            cancel.store(true, Ordering::Release);
            let _ = handle.join();
            String::new()
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            cancel.store(true, Ordering::Release);
            kill_process_tree_by_pid(child_pid);
            match rx.recv_timeout(STDERR_POST_KILL_GRACE) {
                Ok(text) => {
                    let _ = handle.join();
                    text
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = handle.join();
                    String::new()
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if handle.is_finished() {
                        let _ = handle.join();
                    }
                    String::new()
                }
            }
        }
    }
}

fn run_command_spec(spec: &CommandSpec) -> Result<(), ActionError> {
    #[cfg(windows)]
    {
        let env_val = std::env::var("SystemRoot")
            .ok()
            .or_else(|| std::env::var("SYSTEMROOT").ok());
        let root = resolve_windows_system_root_from(env_val.as_deref());
        if is_under_windows_system_root(&spec.program, &root) {
            validate_system_executable_path(Path::new(&spec.program))?;
        }
    }

    let mut command = Command::new(&spec.program);
    command.args(&spec.args).stdout(Stdio::null());
    if let Some(dir) = &spec.current_dir {
        command.current_dir(dir);
    }
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    match spec.launch_mode {
        LaunchMode::WaitWithTimeout(timeout) => {
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                command.process_group(0);
            }
            command.stderr(Stdio::piped());
            let mut child = if let Some(stdin_payload) = &spec.stdin {
                command.stdin(Stdio::piped());
                let mut child = command.spawn()?;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(stdin_payload.as_bytes())?;
                }
                child
            } else {
                command.stdin(Stdio::null());
                command.spawn()?
            };
            let child_pid = child.id();
            // Drain stderr concurrently with bounded chunks and cancellation so neither
            // a verbose child nor an escaped grandchild holding stderr can deadlock/hang.
            let cancel = Arc::new(AtomicBool::new(false));
            let stderr_drainer = child.stderr.take().and_then(|mut stderr| {
                let (tx, rx) = mpsc::sync_channel::<String>(1);
                let cancel_flag = Arc::clone(&cancel);
                let handle = thread::Builder::new()
                    .name("sparkflow-cmd-stderr".into())
                    .spawn(move || {
                        let mut buf = Vec::new();
                        let mut chunk = [0_u8; STDERR_CHUNK_SIZE];
                        while !cancel_flag.load(Ordering::Acquire) {
                            match stderr.read(&mut chunk) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if buf.len() < MAX_STDERR_BYTES {
                                        let remaining = MAX_STDERR_BYTES - buf.len();
                                        buf.extend_from_slice(&chunk[..n.min(remaining)]);
                                    }
                                }
                                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                                Err(_) => break,
                            }
                        }
                        let _ = tx.try_send(String::from_utf8_lossy(&buf).trim().to_owned());
                    })
                    .ok()?;
                Some((rx, handle))
            });
            let deadline = Instant::now() + timeout;
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let stderr_text = stderr_drainer
                            .map(|(rx, handle)| {
                                finish_stderr_drainer(&cancel, rx, handle, child_pid)
                            })
                            .unwrap_or_default();
                        if status.success() {
                            return Ok(());
                        }
                        let detail = if stderr_text.is_empty() {
                            format!("{} exited with status {}", spec.program, status)
                        } else {
                            format!(
                                "{} exited with status {}: {}",
                                spec.program, status, stderr_text
                            )
                        };
                        return Err(ActionError::ExecutionFailed(detail));
                    }
                    Ok(None) => {}
                    Err(err) => {
                        cancel.store(true, Ordering::Release);
                        kill_command_process_tree(&mut child);
                        if let Some((rx, handle)) = stderr_drainer {
                            let _ = finish_stderr_drainer(&cancel, rx, handle, child_pid);
                        }
                        return Err(err.into());
                    }
                }
                if Instant::now() >= deadline {
                    cancel.store(true, Ordering::Release);
                    kill_command_process_tree(&mut child);
                    if let Some((rx, handle)) = stderr_drainer {
                        let _ = finish_stderr_drainer(&cancel, rx, handle, child_pid);
                    }
                    return Err(ActionError::ExecutionFailed(format!(
                        "{} timed out after {}ms",
                        spec.program,
                        timeout.as_millis()
                    )));
                }
                thread::sleep(SYNC_POLL_INTERVAL);
            }
        }
        LaunchMode::Detached => {
            command.stdin(Stdio::null()).stderr(Stdio::null());
            let mut child = command.spawn()?;
            if let Some(status) = child.try_wait()?
                && !status.success()
            {
                return Err(ActionError::ExecutionFailed(format!(
                    "{} exited immediately with status {}",
                    spec.program, status
                )));
            }
            Ok(())
        }
    }
}

pub fn default_outcome(request: &ActionRequest) -> ExecutionOutcome {
    match &request.kind {
        ActionKind::OpenApp { path } => ExecutionOutcome::hidden(format!("已启动应用 {path}")),
        ActionKind::OpenFile { path } => ExecutionOutcome::hidden(format!("已打开 {path}")),
        ActionKind::QuickLook { path } => {
            ExecutionOutcome::keep_open(true, format!("正在 QuickLook 预览 {path}"))
        }
        ActionKind::RevealFile { path } => {
            ExecutionOutcome::hidden(format!("已在文件管理器中显示 {path}"))
        }
        ActionKind::OpenTerminal { dir } => ExecutionOutcome::hidden(format!("已在终端打开 {dir}")),
        ActionKind::TrashFile { path } => ExecutionOutcome::hidden(format!("已移到废纸篓 {path}")),
        ActionKind::CopyText { label, .. } => {
            ExecutionOutcome::hidden(format!("已复制{label}到剪贴板"))
        }
        ActionKind::OpenUrl { url } => ExecutionOutcome::hidden(format!("已在浏览器打开 {url}")),
        ActionKind::SystemCommand { command } => {
            ExecutionOutcome::hidden(format!("已执行系统命令 {command}"))
        }
        ActionKind::DeleteClipboardRecord { record_id } => {
            ExecutionOutcome::keep_open(true, format!("已删除剪贴板条目 {record_id}"))
        }
        ActionKind::OpenStudio => ExecutionOutcome::studio(),
        ActionKind::Workflow { workflow_id } => {
            ExecutionOutcome::hidden(format!("已执行工作流 {workflow_id}"))
        }
    }
}

/// Validates that a URL uses strict `https://` and does not target loopback,
/// private networks, link-local metadata endpoints, or credential-bearing authorities.
pub fn validate_https_url(raw: &str) -> Result<String, ActionError> {
    if raw.is_empty() || raw.len() > MAX_URL_BYTES {
        return Err(ActionError::InvalidUrl("URL length out of bounds".into()));
    }
    if raw.bytes().any(|b| {
        b <= 0x1f
            || b == 0x7f
            || b.is_ascii_whitespace()
            || matches!(b, b'<' | b'>' | b'"' | b'`' | b'^' | b'|' | b'\\')
    }) {
        return Err(ActionError::InvalidUrl(
            "URL contains forbidden control or shell characters".into(),
        ));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(ActionError::InvalidUrl(
            "only https:// URLs are permitted".into(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(ActionError::InvalidUrl(
            "URL authority is empty or contains credentials".into(),
        ));
    }
    let host = extract_host(authority)?;
    if is_disallowed_host(host) {
        return Err(ActionError::InvalidUrl(format!(
            "URL host {host} is not allowed"
        )));
    }
    Ok(raw.to_owned())
}

fn extract_host(authority: &str) -> Result<&str, ActionError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((addr, remainder)) = after_open.split_once(']') else {
            return Err(ActionError::InvalidUrl("malformed IPv6 host".into()));
        };
        if !remainder.is_empty() && !remainder.starts_with(':') {
            return Err(ActionError::InvalidUrl("malformed IPv6 port".into()));
        }
        return Ok(addr);
    }
    let host = authority
        .split_once(':')
        .map_or(authority, |(host, _)| host);
    if host.is_empty() {
        return Err(ActionError::InvalidUrl("empty host".into()));
    }
    Ok(host)
}

fn is_disallowed_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower.contains("..")
        || lower.starts_with('.')
        || lower.ends_with('.')
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return is_private_or_special_ip(ip);
    }
    if !lower.contains('.') {
        return true;
    }
    !lower
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
}

fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_special_v4(v4),
        IpAddr::V6(v6) => is_private_or_special_v6(v6),
    }
}

fn is_private_or_special_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (a == 100 && (64..=127).contains(&b))
}

fn is_private_or_special_v6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_private_or_special_v4(v4);
    }
    let first = v6.segments()[0];
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
}

pub fn validate_path(raw: &str, reject_windows_shell_meta: bool) -> Result<String, ActionError> {
    if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
        return Err(ActionError::InvalidPath("path length out of bounds".into()));
    }
    if raw.starts_with('-') {
        return Err(ActionError::InvalidPath(
            "path must not start with '-'".into(),
        ));
    }
    if raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(ActionError::InvalidPath(
            "path contains forbidden control characters".into(),
        ));
    }
    if reject_windows_shell_meta
        && raw.bytes().any(|b| {
            matches!(
                b,
                b'&' | b'|' | b';' | b'<' | b'>' | b'^' | b'%' | b'"' | b'`'
            )
        })
    {
        return Err(ActionError::InvalidPath(
            "path contains Windows shell metacharacters".into(),
        ));
    }
    if Path::new(raw)
        .components()
        .any(|component| matches!(component, PathComponent::ParentDir))
    {
        return Err(ActionError::InvalidPath(
            "path traversal ('..') is forbidden".into(),
        ));
    }
    Ok(raw.to_owned())
}

fn resolve_terminal_dir(path: &str) -> String {
    let candidate = Path::new(path);
    if candidate.is_file() {
        candidate
            .parent()
            .map(|parent| parent.to_string_lossy().into_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| path.to_owned())
    } else {
        path.to_owned()
    }
}

fn trash_destination(path: &str, trash_subpath: &str) -> Result<String, ActionError> {
    let file_name = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && !name.contains('/') && !name.contains('\0'))
        .ok_or_else(|| ActionError::InvalidPath("missing file name for trash target".into()))?;
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    Ok(home
        .join(trash_subpath)
        .join(format!("{stamp}-{file_name}"))
        .to_string_lossy()
        .into_owned())
}
