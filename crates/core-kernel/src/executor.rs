//! Pluggable, parameterized action execution with zero shell interpolation.

use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Component as PathComponent, Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

const MAX_PATH_BYTES: usize = 4_096;
const MAX_URL_BYTES: usize = 4_096;
const MAX_CLIPBOARD_BYTES: usize = 256 * 1024;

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
    OpenStudio,
    Workflow { workflow_id: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRequest {
    pub workflow_id: String,
    pub kind: ActionKind,
    pub effect: ExecutionEffect,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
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
                        CommandSpec {
                            program: "open".into(),
                            args: vec!["-a".into(), clean],
                            stdin: None,
                            env: Vec::new(),
                        }
                    } else {
                        CommandSpec {
                            program: "open".into(),
                            args: vec![clean],
                            stdin: None,
                            env: Vec::new(),
                        }
                    }
                }
                TargetPlatform::Windows => CommandSpec {
                    program: "cmd".into(),
                    args: vec!["/C".into(), "start".into(), String::new(), clean],
                    stdin: None,
                    env: Vec::new(),
                },
                TargetPlatform::Linux => CommandSpec {
                    program: "xdg-open".into(),
                    args: vec![clean],
                    stdin: None,
                    env: Vec::new(),
                },
            };
            Ok(Some(spec))
        }
        ActionKind::OpenFile { path } => {
            let clean = validate_path(path, platform == TargetPlatform::Windows)?;
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec {
                    program: "open".into(),
                    args: vec![clean],
                    stdin: None,
                    env: Vec::new(),
                },
                TargetPlatform::Windows => CommandSpec {
                    program: "cmd".into(),
                    args: vec!["/C".into(), "start".into(), String::new(), clean],
                    stdin: None,
                    env: Vec::new(),
                },
                TargetPlatform::Linux => CommandSpec {
                    program: "xdg-open".into(),
                    args: vec![clean],
                    stdin: None,
                    env: Vec::new(),
                },
            };
            Ok(Some(spec))
        }
        ActionKind::QuickLook { path } => {
            let clean = validate_path(path, platform == TargetPlatform::Windows)?;
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec {
                    program: "qlmanage".into(),
                    args: vec!["-p".into(), clean],
                    stdin: None,
                    env: Vec::new(),
                },
                TargetPlatform::Windows => CommandSpec {
                    program: "cmd".into(),
                    args: vec!["/C".into(), "start".into(), String::new(), clean],
                    stdin: None,
                    env: Vec::new(),
                },
                TargetPlatform::Linux => CommandSpec {
                    program: "xdg-open".into(),
                    args: vec![clean],
                    stdin: None,
                    env: Vec::new(),
                },
            };
            Ok(Some(spec))
        }
        ActionKind::RevealFile { path } => {
            let clean = validate_path(path, false)?;
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec {
                    program: "open".into(),
                    args: vec!["-R".into(), clean],
                    stdin: None,
                    env: Vec::new(),
                },
                TargetPlatform::Windows => CommandSpec {
                    program: "explorer".into(),
                    args: vec![format!("/select,{clean}")],
                    stdin: None,
                    env: Vec::new(),
                },
                TargetPlatform::Linux => {
                    let parent = Path::new(&clean)
                        .parent()
                        .map(|p| p.to_string_lossy().into_owned())
                        .filter(|p| !p.is_empty())
                        .unwrap_or_else(|| clean.clone());
                    CommandSpec {
                        program: "xdg-open".into(),
                        args: vec![parent],
                        stdin: None,
                        env: Vec::new(),
                    }
                }
            };
            Ok(Some(spec))
        }
        ActionKind::OpenTerminal { dir } => {
            let clean = validate_path(dir, platform == TargetPlatform::Windows)?;
            let target_dir = resolve_terminal_dir(&clean);
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec {
                    program: "open".into(),
                    args: vec!["-a".into(), "Terminal".into(), target_dir],
                    stdin: None,
                    env: Vec::new(),
                },
                TargetPlatform::Windows => CommandSpec {
                    program: "cmd".into(),
                    args: vec![
                        "/C".into(),
                        "start".into(),
                        String::new(),
                        "cmd".into(),
                        "/K".into(),
                        "cd".into(),
                        "/D".into(),
                        target_dir,
                    ],
                    stdin: None,
                    env: Vec::new(),
                },
                TargetPlatform::Linux => CommandSpec {
                    program: "xdg-open".into(),
                    args: vec![target_dir],
                    stdin: None,
                    env: Vec::new(),
                },
            };
            Ok(Some(spec))
        }
        ActionKind::TrashFile { path } => {
            let clean = validate_path(path, false)?;
            let spec = match platform {
                TargetPlatform::MacOs => {
                    let dest = trash_destination(&clean, ".Trash")?;
                    CommandSpec {
                        program: "mv".into(),
                        args: vec!["-n".into(), "--".into(), clean, dest],
                        stdin: None,
                        env: Vec::new(),
                    }
                }
                TargetPlatform::Linux => {
                    let dest = trash_destination(&clean, ".local/share/Trash/files")?;
                    CommandSpec {
                        program: "mv".into(),
                        args: vec!["-n".into(), "--".into(), clean, dest],
                        stdin: None,
                        env: Vec::new(),
                    }
                }
                TargetPlatform::Windows => CommandSpec {
                    program: "powershell".into(),
                    args: vec![
                        "-NoProfile".into(),
                        "-NonInteractive".into(),
                        "-Command".into(),
                        "Add-Type -AssemblyName Microsoft.VisualBasic; $p = $env:SPARKFLOW_TRASH_PATH; if (Test-Path -LiteralPath $p -PathType Container) { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($p, 'OnlyErrorDialogs', 'SendToRecycleBin') } else { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($p, 'OnlyErrorDialogs', 'SendToRecycleBin') }".into(),
                    ],
                    stdin: None,
                    env: vec![("SPARKFLOW_TRASH_PATH".into(), clean)],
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
                    program: "pbcopy".into(),
                    args: Vec::new(),
                    stdin: Some(text.clone()),
                    env: Vec::new(),
                },
                TargetPlatform::Windows => CommandSpec {
                    program: "clip".into(),
                    args: Vec::new(),
                    stdin: Some(text.clone()),
                    env: Vec::new(),
                },
                TargetPlatform::Linux => CommandSpec {
                    program: "xclip".into(),
                    args: vec!["-selection".into(), "clipboard".into()],
                    stdin: Some(text.clone()),
                    env: Vec::new(),
                },
            };
            Ok(Some(spec))
        }
        ActionKind::OpenUrl { url } => {
            let clean = validate_https_url(url)?;
            let spec = match platform {
                TargetPlatform::MacOs => CommandSpec {
                    program: "open".into(),
                    args: vec![clean],
                    stdin: None,
                    env: Vec::new(),
                },
                TargetPlatform::Windows => CommandSpec {
                    program: "rundll32.exe".into(),
                    args: vec!["url.dll,FileProtocolHandler".into(), clean],
                    stdin: None,
                    env: Vec::new(),
                },
                TargetPlatform::Linux => CommandSpec {
                    program: "xdg-open".into(),
                    args: vec![clean],
                    stdin: None,
                    env: Vec::new(),
                },
            };
            Ok(Some(spec))
        }
        ActionKind::SystemCommand { command } => {
            build_system_command_spec(command, platform).map(Some)
        }
        ActionKind::OpenStudio | ActionKind::Workflow { .. } => Ok(None),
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
        ("lock_screen", TargetPlatform::MacOs) => CommandSpec {
            program: "pmset".into(),
            args: vec!["displaysleepnow".into()],
            stdin: None,
            env: Vec::new(),
        },
        ("lock_screen", TargetPlatform::Windows) => CommandSpec {
            program: "rundll32.exe".into(),
            args: vec!["user32.dll,LockWorkStation".into()],
            stdin: None,
            env: Vec::new(),
        },
        ("lock_screen", TargetPlatform::Linux) => CommandSpec {
            program: "loginctl".into(),
            args: vec!["lock-session".into()],
            stdin: None,
            env: Vec::new(),
        },
        ("sleep", TargetPlatform::MacOs) => CommandSpec {
            program: "pmset".into(),
            args: vec!["sleepnow".into()],
            stdin: None,
            env: Vec::new(),
        },
        ("sleep", TargetPlatform::Windows) => CommandSpec {
            program: "rundll32.exe".into(),
            args: vec!["powrprof.dll,SetSuspendState".into(), "0,1,0".into()],
            stdin: None,
            env: Vec::new(),
        },
        ("sleep", TargetPlatform::Linux) => CommandSpec {
            program: "systemctl".into(),
            args: vec!["suspend".into()],
            stdin: None,
            env: Vec::new(),
        },
        ("toggle_mute", TargetPlatform::MacOs) => CommandSpec {
            program: "osascript".into(),
            args: vec![
                "-e".into(),
                "set volume output muted not (output muted of (get volume settings))".into(),
            ],
            stdin: None,
            env: Vec::new(),
        },
        ("toggle_mute", TargetPlatform::Windows) => CommandSpec {
            program: "powershell".into(),
            args: vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "(New-Object -ComObject WScript.Shell).SendKeys([char]173)".into(),
            ],
            stdin: None,
            env: Vec::new(),
        },
        ("toggle_mute", TargetPlatform::Linux) => CommandSpec {
            program: "pactl".into(),
            args: vec![
                "set-sink-mute".into(),
                "@DEFAULT_SINK@".into(),
                "toggle".into(),
            ],
            stdin: None,
            env: Vec::new(),
        },
        ("empty_trash", TargetPlatform::MacOs) => CommandSpec {
            program: "osascript".into(),
            args: vec![
                "-e".into(),
                "tell application \"Finder\" to empty the trash".into(),
            ],
            stdin: None,
            env: Vec::new(),
        },
        ("empty_trash", TargetPlatform::Windows) => CommandSpec {
            program: "powershell".into(),
            args: vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "Clear-RecycleBin -Force".into(),
            ],
            stdin: None,
            env: Vec::new(),
        },
        ("empty_trash", TargetPlatform::Linux) => CommandSpec {
            program: "gio".into(),
            args: vec!["trash".into(), "--empty".into()],
            stdin: None,
            env: Vec::new(),
        },
        ("quit_application", TargetPlatform::MacOs) => CommandSpec {
            program: "osascript".into(),
            args: vec![
                "-e".into(),
                "tell application \"System Events\" to set frontApp to name of first application process whose frontmost is true".into(),
                "-e".into(),
                "tell application frontApp to quit".into(),
            ],
            stdin: None,
            env: Vec::new(),
        },
        ("quit_application", TargetPlatform::Windows) => CommandSpec {
            program: "powershell".into(),
            args: vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('%{F4}')".into(),
            ],
            stdin: None,
            env: Vec::new(),
        },
        ("quit_application", TargetPlatform::Linux) => CommandSpec {
            program: "wmctrl".into(),
            args: vec!["-c".into(), ":ACTIVE:".into()],
            stdin: None,
            env: Vec::new(),
        },
        _ => return Err(ActionError::UnsupportedCommand(command.to_owned())),
    };
    Ok(spec)
}

fn run_command_spec(spec: &CommandSpec) -> Result<(), ActionError> {
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    if let Some(stdin_payload) = &spec.stdin {
        command.stdin(Stdio::piped());
        let mut child = command.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(stdin_payload.as_bytes())?;
        }
        let status = child.wait()?;
        if !status.success() {
            return Err(ActionError::ExecutionFailed(format!(
                "{} exited with status {}",
                spec.program, status
            )));
        }
    } else {
        command.stdin(Stdio::null());
        let _child = command.spawn()?;
    }
    Ok(())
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
