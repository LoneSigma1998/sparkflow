//! Application bundle discovery and built-in system commands.

use sparkflow_core_search::SearchItem;
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppEntry {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub modified_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectLevel {
    Pure,
    Reversible,
    Compensable,
    Irreversible,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SystemCommand {
    LockScreen,
    Sleep,
    EmptyTrash,
    ToggleMute,
    QuitApplication,
    OpenClipboardHistory,
    OpenSnippets,
}
impl SystemCommand {
    pub fn id(self) -> &'static str {
        match self {
            Self::LockScreen => "system.lock_screen",
            Self::Sleep => "system.sleep",
            Self::EmptyTrash => "system.empty_trash",
            Self::ToggleMute => "system.toggle_mute",
            Self::QuitApplication => "system.quit_application",
            Self::OpenClipboardHistory => "system.open_clipboard_history",
            Self::OpenSnippets => "system.open_snippets",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            Self::LockScreen => "锁定屏幕",
            Self::Sleep => "休眠",
            Self::EmptyTrash => "清空废纸篓",
            Self::ToggleMute => "切换静音",
            Self::QuitApplication => "退出应用",
            Self::OpenClipboardHistory => "打开剪贴板历史",
            Self::OpenSnippets => "打开 Snippets",
        }
    }
    pub fn effect(self) -> EffectLevel {
        match self {
            Self::EmptyTrash | Self::QuitApplication => EffectLevel::Irreversible,
            Self::LockScreen | Self::Sleep | Self::ToggleMute => EffectLevel::Reversible,
            Self::OpenClipboardHistory | Self::OpenSnippets => EffectLevel::Pure,
        }
    }
    pub fn all() -> [Self; 7] {
        [
            Self::LockScreen,
            Self::Sleep,
            Self::EmptyTrash,
            Self::ToggleMute,
            Self::QuitApplication,
            Self::OpenClipboardHistory,
            Self::OpenSnippets,
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandResult {
    pub command: SystemCommand,
    pub executed: bool,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct AppScanner {
    pub roots: Vec<PathBuf>,
    pub max_depth: usize,
    pub max_entries: usize,
}
impl AppScanner {
    pub fn new(roots: Vec<PathBuf>) -> Self {
        Self {
            roots,
            max_depth: 3,
            max_entries: 4096,
        }
    }
    pub fn scan(&self) -> Vec<AppEntry> {
        scan_app_bundles(&self.roots, self.max_depth, self.max_entries)
    }
}
pub fn default_app_roots() -> Vec<PathBuf> {
    let mut roots = vec![
        PathBuf::from("/Applications"),
        PathBuf::from("/System/Applications"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(PathBuf::from(home).join("Applications"));
    }
    roots
}
pub fn scan_app_bundles(roots: &[PathBuf], max_depth: usize, max_entries: usize) -> Vec<AppEntry> {
    let mut output = Vec::new();
    for root in roots {
        scan_dir(root, 0, max_depth, max_entries, &mut output);
        if output.len() >= max_entries {
            break;
        }
    }
    output.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.path.cmp(&b.path))
    });
    output
}
fn scan_dir(
    path: &Path,
    depth: usize,
    max_depth: usize,
    max_entries: usize,
    output: &mut Vec<AppEntry>,
) {
    if depth > max_depth || output.len() >= max_entries {
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        if output.len() >= max_entries {
            break;
        }
        let candidate = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir()
            && candidate
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
        {
            let name = candidate
                .file_stem()
                .and_then(|v| v.to_str())
                .unwrap_or("Application")
                .to_owned();
            let modified_at = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(unix_seconds)
                .unwrap_or(0);
            output.push(AppEntry {
                id: format!("app:{}", candidate.display()),
                name,
                path: candidate,
                modified_at,
            });
        } else if file_type.is_dir() {
            scan_dir(
                &candidate,
                depth.saturating_add(1),
                max_depth,
                max_entries,
                output,
            );
        }
    }
}
fn unix_seconds(value: SystemTime) -> Option<u64> {
    value.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

pub fn app_search_items(entries: &[AppEntry]) -> Vec<SearchItem> {
    entries
        .iter()
        .map(|entry| {
            let mut item = SearchItem::new(
                entry.id.clone(),
                entry.name.clone(),
                entry.path.to_string_lossy(),
            );
            item.source = "applications".into();
            item.last_used_unix_ms = entry.modified_at.saturating_mul(1000);
            item
        })
        .collect()
}
pub fn system_search_items() -> Vec<SearchItem> {
    SystemCommand::all()
        .iter()
        .map(|command| {
            let mut item = SearchItem::new(command.id(), command.title(), command.title());
            item.source = "system".into();
            item
        })
        .collect()
}

/// Returns a deterministic local action description. Platform shells can map the command to native APIs.
pub fn describe_command(command: SystemCommand) -> CommandResult {
    CommandResult {
        command,
        executed: false,
        message: format!("{} is ready for the platform helper", command.title()),
    }
}
