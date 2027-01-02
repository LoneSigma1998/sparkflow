//! Pluggable, parameterized action execution with zero shell interpolation.

use serde::{Deserialize, Serialize};
use std::{
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

pub(crate) use crate::executor_reaper::{
    PIPE_TEARDOWN_TOTAL_BUDGET, PipeTeardownReaper, StdinWriteReport,
    finish_stderr_drainer_with_deadline, finish_stdin_writer_with_deadline,
    handoff_async_command_teardown,
};
#[cfg(test)]
pub(crate) use crate::executor_reaper::{finish_stderr_drainer, finish_stdin_writer};
pub use crate::executor_validation::{
    MAX_TERMINAL_COMMAND_BYTES, validate_bookmark_url, validate_https_url, validate_path,
    validate_system_settings_url, validate_terminal_command,
};
#[cfg(any(windows, test))]
pub(crate) use crate::executor_win_root::is_under_windows_system_root;
pub use crate::executor_win_root::{
    immutable_windows_system_root, set_verified_windows_system_root, trusted_windows_system_exe,
    try_trusted_windows_system_exe, validate_windows_system_executable,
    verified_windows_system_root,
};
use crate::executor_win_root::{is_windows_absolute_path, resolve_windows_system_exe_for_platform};

const MAX_CLIPBOARD_BYTES: usize = 256 * 1024;
const MAX_STDERR_BYTES: usize = 4_096;
const STDERR_CHUNK_SIZE: usize = 512;
const STDIN_CHUNK_SIZE: usize = 4_096;
const SYNC_POLL_INTERVAL: Duration = Duration::from_millis(10);
pub const DEFAULT_SYNC_TIMEOUT: Duration = Duration::from_secs(5);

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
    OpenBookmarkUrl { url: String },
    OpenSystemSettings { url: String },
    RunTerminalCommand { command: String },
    SystemCommand { command: String },
    QuitApp { name: String, force: bool },
    HideApp { name: String },
    EjectVolume { path: String },
    ClearClipboard { scope: String },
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
                            resolve_windows_system_exe_for_platform(WINDOWS_EXPLORER_SUBPATH)?,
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
                    resolve_windows_system_exe_for_platform(WINDOWS_EXPLORER_SUBPATH)?,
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
                TargetPlatform::Windows => {
                    if !is_safe_windows_quicklook_path(&clean) {
                        return Err(ActionError::UnsupportedCommand(format!(
                            "Windows QuickLook refuses non-previewable or potentially executable file: {clean}"
                        )));
                    }
                    CommandSpec::detached(
                        resolve_windows_system_exe_for_platform(WINDOWS_EXPLORER_SUBPATH)?,
                        vec![clean],
                    )
                }
                TargetPlatform::Linux => CommandSpec::detached("xdg-open", vec![clean]),
            };
            Ok(Some(spec))
        }
        ActionKind::RevealFile { path } => {
            let clean = validate_path(path, platform == TargetPlatform::Windows)?;
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec::detached("open", vec!["-R".into(), clean]),
                TargetPlatform::Windows => CommandSpec::detached(
                    resolve_windows_system_exe_for_platform(WINDOWS_EXPLORER_SUBPATH)?,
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
                    program: resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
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
                    program: resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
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
                        resolve_windows_system_exe_for_platform(WINDOWS_CLIP_SUBPATH)?,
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
                    resolve_windows_system_exe_for_platform(WINDOWS_EXPLORER_SUBPATH)?,
                    vec![clean],
                ),
                TargetPlatform::Linux => CommandSpec::detached("xdg-open", vec![clean]),
            };
            Ok(Some(spec))
        }
        ActionKind::OpenBookmarkUrl { url } => {
            let clean = validate_bookmark_url(url)?;
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec::detached("open", vec![clean]),
                TargetPlatform::Windows => CommandSpec::detached(
                    resolve_windows_system_exe_for_platform(WINDOWS_EXPLORER_SUBPATH)?,
                    vec![clean],
                ),
                TargetPlatform::Linux => CommandSpec::detached("xdg-open", vec![clean]),
            };
            Ok(Some(spec))
        }
        ActionKind::OpenSystemSettings { url } => {
            let clean = validate_system_settings_url(url)?;
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec::detached("/usr/bin/open", vec![clean]),
                TargetPlatform::Windows => CommandSpec::detached(
                    resolve_windows_system_exe_for_platform(WINDOWS_EXPLORER_SUBPATH)?,
                    vec!["ms-settings:".into()],
                ),
                TargetPlatform::Linux => CommandSpec::detached("xdg-open", vec![clean]),
            };
            Ok(Some(spec))
        }
        ActionKind::RunTerminalCommand { command } => {
            let clean = validate_terminal_command(command)?;
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec::detached(
                    "/usr/bin/osascript",
                    vec![
                        "-e".into(),
                        "on run argv".into(),
                        "-e".into(),
                        "tell application \"Terminal\"".into(),
                        "-e".into(),
                        "activate".into(),
                        "-e".into(),
                        "do script (item 1 of argv)".into(),
                        "-e".into(),
                        "end tell".into(),
                        "-e".into(),
                        "end run".into(),
                        "--".into(),
                        clean,
                    ],
                ),
                TargetPlatform::Windows => CommandSpec {
                    program: resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
                    args: vec![
                        "-NoLogo".into(),
                        "-NoExit".into(),
                        "-NoProfile".into(),
                        "-Command".into(),
                        "& { Invoke-Expression $env:SPARKFLOW_TERMINAL_CMD }".into(),
                    ],
                    stdin: None,
                    env: vec![("SPARKFLOW_TERMINAL_CMD".into(), clean)],
                    current_dir: None,
                    launch_mode: LaunchMode::Detached,
                },
                TargetPlatform::Linux => CommandSpec::detached(
                    "x-terminal-emulator",
                    vec!["-e".into(), "sh".into(), "-c".into(), clean],
                ),
            };
            Ok(Some(spec))
        }
        ActionKind::SystemCommand { command } => {
            build_system_command_spec(command, platform).map(Some)
        }
        ActionKind::QuitApp { name, force } => {
            let clean = crate::dynamic_commands::validate_app_process_name(name)
                .map_err(|err| ActionError::UnsupportedCommand(err.into()))?;
            let spec = match (platform, *force) {
                (TargetPlatform::MacOs, false) => CommandSpec::sync(
                    "/usr/bin/osascript",
                    vec![
                        "-e".into(),
                        "on run argv".into(),
                        "-e".into(),
                        "tell application (item 1 of argv) to quit".into(),
                        "-e".into(),
                        "end run".into(),
                        "--".into(),
                        clean,
                    ],
                ),
                (TargetPlatform::MacOs, true) => {
                    CommandSpec::sync("/usr/bin/killall", vec!["-9".into(), "--".into(), clean])
                }
                (TargetPlatform::Windows, true) => CommandSpec::sync(
                    resolve_windows_system_exe_for_platform(WINDOWS_TASKKILL_SUBPATH)?,
                    vec!["/F".into(), "/IM".into(), clean],
                ),
                (TargetPlatform::Windows, false) => CommandSpec::sync(
                    resolve_windows_system_exe_for_platform(WINDOWS_TASKKILL_SUBPATH)?,
                    vec!["/IM".into(), clean],
                ),
                (TargetPlatform::Linux, true) => {
                    CommandSpec::sync("pkill", vec!["-9".into(), "-x".into(), "--".into(), clean])
                }
                (TargetPlatform::Linux, false) => {
                    CommandSpec::sync("pkill", vec!["-x".into(), "--".into(), clean])
                }
            };
            Ok(Some(spec))
        }
        ActionKind::HideApp { name } => {
            let clean = crate::dynamic_commands::validate_app_process_name(name)
                .map_err(|err| ActionError::UnsupportedCommand(err.into()))?;
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec::sync(
                    "/usr/bin/osascript",
                    vec![
                        "-e".into(),
                        "on run argv".into(),
                        "-e".into(),
                        "tell application \"System Events\" to set visible of process (item 1 of argv) to false".into(),
                        "-e".into(),
                        "end run".into(),
                        "--".into(),
                        clean,
                    ],
                ),
                TargetPlatform::Windows => CommandSpec::sync(
                    resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
                    vec![
                        "-NoProfile".into(),
                        "-NonInteractive".into(),
                        "-Command".into(),
                        "(New-Object -ComObject Shell.Application).MinimizeAll()".into(),
                    ],
                ),
                TargetPlatform::Linux => {
                    CommandSpec::sync("wmctrl", vec!["-k".into(), "on".into()])
                }
            };
            Ok(Some(spec))
        }
        ActionKind::EjectVolume { path } => {
            let clean = crate::dynamic_commands::validate_eject_volume_path(path)
                .map_err(|err| ActionError::InvalidPath(err.into()))?;
            let spec = match platform {
                TargetPlatform::MacOs => {
                    CommandSpec::sync("/usr/sbin/diskutil", vec!["eject".into(), clean])
                }
                TargetPlatform::Windows => CommandSpec::sync(
                    resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
                    vec![
                        "-NoProfile".into(),
                        "-NonInteractive".into(),
                        "-Command".into(),
                        "$s = New-Object -ComObject Shell.Application; $s.Namespace(17).Items() | Where-Object { $_.InvokeVerb('Eject') }".into(),
                    ],
                ),
                TargetPlatform::Linux => CommandSpec::sync("eject", vec![clean]),
            };
            Ok(Some(spec))
        }
        ActionKind::ClearClipboard { .. }
        | ActionKind::DeleteClipboardRecord { .. }
        | ActionKind::OpenStudio => Ok(None),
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
            resolve_windows_system_exe_for_platform(WINDOWS_RUNDLL32_SUBPATH)?,
            vec!["user32.dll,LockWorkStation".into()],
        ),
        ("lock_screen", TargetPlatform::Linux) => {
            CommandSpec::sync("loginctl", vec!["lock-session".into()])
        }
        ("sleep", TargetPlatform::MacOs) => CommandSpec::sync("pmset", vec!["sleepnow".into()]),
        ("sleep", TargetPlatform::Windows) => CommandSpec::sync(
            resolve_windows_system_exe_for_platform(WINDOWS_RUNDLL32_SUBPATH)?,
            vec!["powrprof.dll,SetSuspendState".into(), "0,1,0".into()],
        ),
        ("sleep", TargetPlatform::Linux) => CommandSpec::sync("systemctl", vec!["suspend".into()]),
        ("sleep_displays", TargetPlatform::MacOs) => {
            CommandSpec::sync("pmset", vec!["displaysleepnow".into()])
        }
        ("sleep_displays", TargetPlatform::Windows) => CommandSpec::sync(
            resolve_windows_system_exe_for_platform(WINDOWS_RUNDLL32_SUBPATH)?,
            vec!["user32.dll,LockWorkStation".into()],
        ),
        ("sleep_displays", TargetPlatform::Linux) => {
            CommandSpec::sync("xset", vec!["dpms".into(), "force".into(), "off".into()])
        }
        ("open_trash", TargetPlatform::MacOs) => CommandSpec::detached(
            "/usr/bin/osascript",
            vec![
                "-e".into(),
                "tell application \"Finder\" to open trash".into(),
                "-e".into(),
                "tell application \"Finder\" to activate".into(),
            ],
        ),
        ("open_trash", TargetPlatform::Windows) => CommandSpec::detached(
            resolve_windows_system_exe_for_platform(WINDOWS_EXPLORER_SUBPATH)?,
            vec!["shell:RecycleBinFolder".into()],
        ),
        ("open_trash", TargetPlatform::Linux) => {
            CommandSpec::detached("xdg-open", vec!["trash:///".into()])
        }
        ("volume_up", TargetPlatform::MacOs) => CommandSpec::sync(
            "osascript",
            vec![
                "-e".into(),
                "set volume output volume ((output volume of (get volume settings)) + 10)".into(),
            ],
        ),
        ("volume_up", TargetPlatform::Windows) => CommandSpec::sync(
            resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "(New-Object -ComObject WScript.Shell).SendKeys([char]175)".into(),
            ],
        ),
        ("volume_up", TargetPlatform::Linux) => CommandSpec::sync(
            "pactl",
            vec![
                "set-sink-volume".into(),
                "@DEFAULT_SINK@".into(),
                "+10%".into(),
            ],
        ),
        ("volume_down", TargetPlatform::MacOs) => CommandSpec::sync(
            "osascript",
            vec![
                "-e".into(),
                "set volume output volume ((output volume of (get volume settings)) - 10)".into(),
            ],
        ),
        ("volume_down", TargetPlatform::Windows) => CommandSpec::sync(
            resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "(New-Object -ComObject WScript.Shell).SendKeys([char]174)".into(),
            ],
        ),
        ("volume_down", TargetPlatform::Linux) => CommandSpec::sync(
            "pactl",
            vec![
                "set-sink-volume".into(),
                "@DEFAULT_SINK@".into(),
                "-10%".into(),
            ],
        ),
        ("quit_all", TargetPlatform::MacOs) => CommandSpec::sync(
            "osascript",
            vec![
                "-e".into(),
                "tell application \"System Events\" to set appList to name of every application process whose background only is false and name is not \"Finder\"".into(),
                "-e".into(),
                "repeat with appName in appList\ntell application appName to quit\nend repeat".into(),
            ],
        ),
        ("quit_all", TargetPlatform::Windows) => CommandSpec::sync(
            resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "Get-Process | Where-Object { $_.MainWindowHandle -ne 0 } | ForEach-Object { $_.CloseMainWindow() | Out-Null }".into(),
            ],
        ),
        ("quit_all", TargetPlatform::Linux) => {
            CommandSpec::sync("wmctrl", vec!["-c".into(), ":ACTIVE:".into()])
        }
        ("toggle_mute", TargetPlatform::MacOs) => CommandSpec::sync(
            "osascript",
            vec![
                "-e".into(),
                "set volume output muted not (output muted of (get volume settings))".into(),
            ],
        ),
        ("toggle_mute", TargetPlatform::Windows) => CommandSpec::sync(
            resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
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
            resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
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
            resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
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
        ("screensaver", TargetPlatform::MacOs) => {
            CommandSpec::detached("open", vec!["-a".into(), "ScreenSaverEngine".into()])
        }
        ("screensaver", TargetPlatform::Windows) => CommandSpec::sync(
            resolve_windows_system_exe_for_platform(WINDOWS_RUNDLL32_SUBPATH)?,
            vec!["user32.dll,LockWorkStation".into()],
        ),
        ("screensaver", TargetPlatform::Linux) => {
            CommandSpec::sync("xdg-screensaver", vec!["activate".into()])
        }
        ("restart", TargetPlatform::MacOs) => CommandSpec::sync(
            "osascript",
            vec![
                "-e".into(),
                "tell application \"System Events\" to restart".into(),
            ],
        ),
        ("restart", TargetPlatform::Windows) => CommandSpec::sync(
            resolve_windows_system_exe_for_platform(WINDOWS_SHUTDOWN_SUBPATH)?,
            vec!["/r".into(), "/t".into(), "0".into()],
        ),
        ("restart", TargetPlatform::Linux) => CommandSpec::sync("systemctl", vec!["reboot".into()]),
        ("shutdown", TargetPlatform::MacOs) => CommandSpec::sync(
            "osascript",
            vec![
                "-e".into(),
                "tell application \"System Events\" to shut down".into(),
            ],
        ),
        ("shutdown", TargetPlatform::Windows) => CommandSpec::sync(
            resolve_windows_system_exe_for_platform(WINDOWS_SHUTDOWN_SUBPATH)?,
            vec!["/s".into(), "/t".into(), "0".into()],
        ),
        ("shutdown", TargetPlatform::Linux) => {
            CommandSpec::sync("systemctl", vec!["poweroff".into()])
        }
        ("logout", TargetPlatform::MacOs) => CommandSpec::sync(
            "osascript",
            vec![
                "-e".into(),
                "tell application \"System Events\" to log out".into(),
            ],
        ),
        ("logout", TargetPlatform::Windows) => CommandSpec::sync(
            resolve_windows_system_exe_for_platform(WINDOWS_SHUTDOWN_SUBPATH)?,
            vec!["/l".into()],
        ),
        ("logout", TargetPlatform::Linux) => CommandSpec::sync(
            "loginctl",
            vec!["terminate-session".into(), "self".into()],
        ),
        ("eject_all" | "eject", TargetPlatform::MacOs) => CommandSpec::sync(
            "osascript",
            vec![
                "-e".into(),
                "tell application \"Finder\" to eject (every disk whose ejectable is true)".into(),
            ],
        ),
        ("eject_all" | "eject", TargetPlatform::Windows) => CommandSpec::sync(
            resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "$s = New-Object -ComObject Shell.Application; $s.Namespace(17).Items() | Where-Object { $_.InvokeVerb('Eject') }".into(),
            ],
        ),
        ("eject_all" | "eject", TargetPlatform::Linux) => {
            CommandSpec::sync("eject", vec!["-a".into(), "off".into()])
        }
        ("hide_all" | "hide", TargetPlatform::MacOs) => CommandSpec::sync(
            "osascript",
            vec![
                "-e".into(),
                "tell application \"System Events\" to set visible of every process whose visible is true and frontmost is false to false".into(),
            ],
        ),
        ("hide_all" | "hide", TargetPlatform::Windows) => CommandSpec::sync(
            resolve_windows_system_exe_for_platform(WINDOWS_POWERSHELL_SUBPATH)?,
            vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "(New-Object -ComObject Shell.Application).MinimizeAll()".into(),
            ],
        ),
        ("hide_all" | "hide", TargetPlatform::Linux) => {
            CommandSpec::sync("wmctrl", vec!["-k".into(), "on".into()])
        }
        _ => return Err(ActionError::UnsupportedCommand(command.to_owned())),
    };
    Ok(spec)
}

pub fn execute_command_spec(spec: &CommandSpec) -> Result<(), ActionError> {
    run_command_spec(spec)
}

pub(crate) fn kill_process_tree_by_pid(pid: u32) {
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
        if let Ok(taskkill) = try_trusted_windows_system_exe(WINDOWS_TASKKILL_SUBPATH)
            && validate_windows_system_executable(Path::new(&taskkill)).is_ok()
        {
            let _ = Command::new(&taskkill)
                .args(["/T", "/F", "/PID", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn spawn_stdin_writer(
    mut stdin: std::process::ChildStdin,
    payload: Vec<u8>,
    deadline: Instant,
    cancel: &Arc<AtomicBool>,
) -> Result<(mpsc::Receiver<StdinWriteReport>, thread::JoinHandle<()>), std::io::Error> {
    let (tx, rx) = mpsc::sync_channel::<StdinWriteReport>(1);
    let cancel_flag = Arc::clone(cancel);
    let expected_bytes = payload.len();
    let handle = thread::Builder::new()
        .name("sf-cmd-stdin".into())
        .spawn(move || {
            let mut bytes_written = 0_usize;
            let mut cancelled_or_timed_out = false;
            let mut io_result = Ok(());
            'chunks: for chunk in payload.chunks(STDIN_CHUNK_SIZE) {
                let mut offset = 0;
                while offset < chunk.len() {
                    if cancel_flag.load(Ordering::Acquire) || Instant::now() >= deadline {
                        cancelled_or_timed_out = true;
                        io_result = Err(std::io::Error::new(
                            ErrorKind::TimedOut,
                            "stdin writer cancelled or deadline exceeded",
                        ));
                        break 'chunks;
                    }
                    match stdin.write(&chunk[offset..]) {
                        Ok(0) => {
                            io_result = Err(std::io::Error::new(
                                ErrorKind::WriteZero,
                                "failed to write stdin payload chunk",
                            ));
                            break 'chunks;
                        }
                        Ok(n) => {
                            offset += n;
                            bytes_written += n;
                        }
                        Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                        Err(err) => {
                            io_result = Err(err);
                            break 'chunks;
                        }
                    }
                }
            }
            if io_result.is_ok()
                && !cancelled_or_timed_out
                && let Err(err) = stdin.flush()
            {
                io_result = Err(err);
            }
            drop(stdin);
            let _ = tx.try_send(StdinWriteReport {
                bytes_written,
                expected_bytes,
                cancelled_or_timed_out,
                io_result,
            });
        })?;
    Ok((rx, handle))
}

fn spawn_stderr_drainer(
    mut stderr: std::process::ChildStderr,
    cancel: &Arc<AtomicBool>,
) -> Result<(mpsc::Receiver<String>, thread::JoinHandle<()>), std::io::Error> {
    let (tx, rx) = mpsc::sync_channel::<String>(1);
    let cancel_flag = Arc::clone(cancel);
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
                        if cancel_flag.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            drop(stderr);
            let _ = tx.try_send(String::from_utf8_lossy(&buf).trim().to_owned());
        })?;
    Ok((rx, handle))
}

fn run_command_spec(spec: &CommandSpec) -> Result<(), ActionError> {
    #[cfg(windows)]
    {
        let root = verified_windows_system_root()?;
        let root_str = root.to_string_lossy();
        if is_under_windows_system_root(&spec.program, &root_str) {
            validate_windows_system_executable(Path::new(&spec.program))?;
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
            let reaper = PipeTeardownReaper::global()?;
            let required_slots = if spec.stdin.is_some() { 3 } else { 2 };
            let mut reservation = reaper.reserve_slots(required_slots)?;
            let deadline = Instant::now() + timeout;
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                command.process_group(0);
            }
            command.stderr(Stdio::piped());
            if spec.stdin.is_some() {
                command.stdin(Stdio::piped());
            } else {
                command.stdin(Stdio::null());
            }
            let mut child = command.spawn()?;
            let child_pid = child.id();
            let cancel_stdin = Arc::new(AtomicBool::new(false));
            let expected_stdin_bytes = spec.stdin.as_ref().map_or(0, String::len);
            let stdin_writer = if let Some(stdin_payload) = &spec.stdin {
                let Some(stdin) = child.stdin.take() else {
                    handoff_async_command_teardown(child, child_pid, None, None, &mut reservation);
                    return Err(ActionError::ExecutionFailed(
                        "failed to acquire child stdin pipe".into(),
                    ));
                };
                match spawn_stdin_writer(
                    stdin,
                    stdin_payload.as_bytes().to_vec(),
                    deadline,
                    &cancel_stdin,
                ) {
                    Ok(pair) => Some(pair),
                    Err(err) => {
                        handoff_async_command_teardown(
                            child,
                            child_pid,
                            None,
                            None,
                            &mut reservation,
                        );
                        return Err(err.into());
                    }
                }
            } else {
                None
            };

            let cancel_stderr = Arc::new(AtomicBool::new(false));
            let stderr_drainer = if let Some(stderr) = child.stderr.take() {
                match spawn_stderr_drainer(stderr, &cancel_stderr) {
                    Ok(pair) => Some(pair),
                    Err(err) => {
                        handoff_async_command_teardown(
                            child,
                            child_pid,
                            stdin_writer.map(|(_, h)| (&cancel_stdin, h)),
                            None,
                            &mut reservation,
                        );
                        return Err(err.into());
                    }
                }
            } else {
                None
            };

            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let teardown_deadline = Instant::now() + PIPE_TEARDOWN_TOTAL_BUDGET;
                        let mut kill_dispatched = false;
                        let mut pending_child = Some(child);
                        let stdin_result = if let Some((rx, handle)) = stdin_writer {
                            Some(finish_stdin_writer_with_deadline(
                                &cancel_stdin,
                                rx,
                                handle,
                                &mut pending_child,
                                child_pid,
                                expected_stdin_bytes,
                                teardown_deadline,
                                &mut kill_dispatched,
                                &mut reservation,
                            ))
                        } else {
                            None
                        };
                        let stderr_text = stderr_drainer
                            .map(|(rx, handle)| {
                                finish_stderr_drainer_with_deadline(
                                    &cancel_stderr,
                                    rx,
                                    handle,
                                    &mut pending_child,
                                    child_pid,
                                    teardown_deadline,
                                    &mut kill_dispatched,
                                    &mut reservation,
                                )
                            })
                            .unwrap_or_default();

                        if status.success() {
                            if let Some(Err(stdin_err)) = stdin_result {
                                return Err(stdin_err);
                            }
                            return Ok(());
                        }
                        let mut detail = if stderr_text.is_empty() {
                            format!("{} exited with status {}", spec.program, status)
                        } else {
                            format!(
                                "{} exited with status {}: {}",
                                spec.program, status, stderr_text
                            )
                        };
                        if let Some(Err(stdin_err)) = stdin_result {
                            detail.push_str(&format!(" ({stdin_err})"));
                        }
                        return Err(ActionError::ExecutionFailed(detail));
                    }
                    Ok(None) => {}
                    Err(err) => {
                        handoff_async_command_teardown(
                            child,
                            child_pid,
                            stdin_writer.map(|(_, h)| (&cancel_stdin, h)),
                            stderr_drainer.map(|(_, h)| (&cancel_stderr, h)),
                            &mut reservation,
                        );
                        return Err(err.into());
                    }
                }
                if Instant::now() >= deadline {
                    handoff_async_command_teardown(
                        child,
                        child_pid,
                        stdin_writer.map(|(_, h)| (&cancel_stdin, h)),
                        stderr_drainer.map(|(_, h)| (&cancel_stderr, h)),
                        &mut reservation,
                    );
                    return Err(ActionError::ExecutionFailed(format!(
                        "{} timed out after {}ms",
                        spec.program,
                        timeout.as_millis()
                    )));
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(SYNC_POLL_INTERVAL.min(remaining));
            }
        }
        LaunchMode::Detached => {
            let reaper = PipeTeardownReaper::global()?;
            let reservation = reaper.reserve_detached_slot()?;
            command.stdin(Stdio::null()).stderr(Stdio::null());
            let mut child = command.spawn()?;
            match child.try_wait()? {
                Some(status) => {
                    drop(reservation);
                    if !status.success() {
                        return Err(ActionError::ExecutionFailed(format!(
                            "{} exited immediately with status {}",
                            spec.program, status
                        )));
                    }
                }
                None => {
                    reservation.enqueue_detached(child);
                }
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
        ActionKind::OpenUrl { url } => {
            let safe_url = url.split(['?', '#']).next().unwrap_or(url);
            ExecutionOutcome::hidden(format!("已在浏览器打开 {safe_url}"))
        }
        ActionKind::OpenBookmarkUrl { url } => {
            let safe_url = url.split(['?', '#']).next().unwrap_or(url);
            ExecutionOutcome::hidden(format!("已在浏览器打开书签 {safe_url}"))
        }
        ActionKind::OpenSystemSettings { url } => {
            ExecutionOutcome::hidden(format!("已打开系统设置 {url}"))
        }
        ActionKind::RunTerminalCommand { command } => {
            ExecutionOutcome::hidden(format!("已在终端执行命令 {command}"))
        }
        ActionKind::SystemCommand { command } => {
            ExecutionOutcome::hidden(format!("已执行系统命令 {command}"))
        }
        ActionKind::QuitApp { name, force } => ExecutionOutcome::hidden(if *force {
            format!("已强制退出应用 {name}")
        } else {
            format!("已退出应用 {name}")
        }),
        ActionKind::HideApp { name } => ExecutionOutcome::hidden(format!("已隐藏应用 {name}")),
        ActionKind::EjectVolume { path } => {
            ExecutionOutcome::hidden(format!("已安全推出卷 {path}"))
        }
        ActionKind::ClearClipboard { scope } => {
            ExecutionOutcome::keep_open(true, format!("已清理剪贴板 ({scope})"))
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

const WINDOWS_SAFE_QUICKLOOK_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "tif", "tiff", "heic", "txt", "md",
    "markdown", "json", "toml", "yaml", "yml", "csv", "log", "pdf", "mp4", "mov", "webm", "m4v",
    "mkv", "mp3", "wav", "m4a", "flac", "ogg",
];

fn is_safe_windows_quicklook_path(clean: &str) -> bool {
    let file_name = clean.rsplit(['\\', '/']).next().unwrap_or_default();
    if file_name.is_empty()
        || file_name.ends_with('.')
        || file_name.ends_with(' ')
        || file_name.contains(':')
    {
        return false;
    }
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    if ext.is_empty() {
        return false;
    }
    let lower = ext.to_ascii_lowercase();
    WINDOWS_SAFE_QUICKLOOK_EXTENSIONS.contains(&lower.as_str())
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
    use std::sync::atomic::AtomicU64;
    static TRASH_COUNTER: AtomicU64 = AtomicU64::new(1);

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
    let seq = TRASH_COUNTER.fetch_add(1, Ordering::Relaxed);
    Ok(home
        .join(trash_subpath)
        .join(format!("{stamp}-{seq}-{file_name}"))
        .to_string_lossy()
        .into_owned())
}
