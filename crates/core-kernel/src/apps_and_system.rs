//! Application bundle discovery and built-in system commands.

use crate::app_localization::resolve_bundle_localization;
use sparkflow_core_search::SearchItem;
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppEntry {
    pub id: String,
    pub name: String,
    pub localized_name: Option<String>,
    pub aliases: Vec<String>,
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
    SleepDisplays,
    OpenTrash,
    EmptyTrash,
    ToggleMute,
    VolumeUp,
    VolumeDown,
    QuitApplication,
    QuitAll,
    OpenClipboardHistory,
    OpenSnippets,
    ScreenSaver,
    Restart,
    Shutdown,
    Logout,
    EjectAll,
    HideAll,
}

impl SystemCommand {
    pub fn id(self) -> &'static str {
        match self {
            Self::LockScreen => "system.lock_screen",
            Self::Sleep => "system.sleep",
            Self::SleepDisplays => "system.sleep_displays",
            Self::OpenTrash => "system.open_trash",
            Self::EmptyTrash => "system.empty_trash",
            Self::ToggleMute => "system.toggle_mute",
            Self::VolumeUp => "system.volume_up",
            Self::VolumeDown => "system.volume_down",
            Self::QuitApplication => "system.quit_application",
            Self::QuitAll => "system.quit_all",
            Self::OpenClipboardHistory => "system.open_clipboard_history",
            Self::OpenSnippets => "system.open_snippets",
            Self::ScreenSaver => "system.screensaver",
            Self::Restart => "system.restart",
            Self::Shutdown => "system.shutdown",
            Self::Logout => "system.logout",
            Self::EjectAll => "system.eject_all",
            Self::HideAll => "system.hide_all",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::LockScreen => "锁定屏幕",
            Self::Sleep => "休眠",
            Self::SleepDisplays => "关闭显示器",
            Self::OpenTrash => "打开废纸篓",
            Self::EmptyTrash => "清空废纸篓",
            Self::ToggleMute => "切换静音",
            Self::VolumeUp => "增大音量",
            Self::VolumeDown => "减小音量",
            Self::QuitApplication => "退出应用",
            Self::QuitAll => "退出所有应用",
            Self::OpenClipboardHistory => "打开剪贴板历史",
            Self::OpenSnippets => "打开 Snippets",
            Self::ScreenSaver => "屏幕保护",
            Self::Restart => "重启",
            Self::Shutdown => "关机",
            Self::Logout => "注销",
            Self::EjectAll => "推出所有磁盘",
            Self::HideAll => "隐藏其他应用",
        }
    }

    pub fn keywords(self) -> &'static str {
        match self {
            Self::LockScreen => "锁定屏幕 lock screen lockscreen suoping sdpm",
            Self::Sleep => "休眠 sleep xiumian xm",
            Self::SleepDisplays => "关闭显示器 sleepdisplays sleep displays screen off gbxsq",
            Self::OpenTrash => "打开废纸篓 trash open trash feizhilou dkfzl",
            Self::EmptyTrash => "清空废纸篓 empty trash emptytrash qingkongfeizhilou qkfzl",
            Self::ToggleMute => "切换静音 mute unmute volume toggle jingyin qhjy",
            Self::VolumeUp => "增大音量 volup volume up louder yinliang zdyl",
            Self::VolumeDown => "减小音量 voldown volume down quieter yinliang jxyl",
            Self::QuitApplication => "退出应用 quit app application close tuichu tcyy",
            Self::QuitAll => "退出所有应用 quitall quit all apps close all tuichu tcsyyy",
            Self::OpenClipboardHistory => "打开剪贴板历史 clipboard history cb jianqieban",
            Self::OpenSnippets => "打开 Snippets snippets text expander sn",
            Self::ScreenSaver => "屏幕保护 screensaver screen saver pingbao pmbh",
            Self::Restart => "重启 restart reboot chongqi cq",
            Self::Shutdown => "关机 shutdown poweroff power off guanji gj",
            Self::Logout => "注销 logout log out sign out zhuxiao zx",
            Self::EjectAll => "推出所有磁盘 eject ejectall unmount disk volume tuichu tcsycp",
            Self::HideAll => "隐藏其他应用 hide hideall hide others yincang ycqtyy",
        }
    }

    /// Clean human-facing Chinese subtitle for `ListItem.subtitle` (never leaks raw
    /// pinyin or alias index tokens into the UI).
    pub fn subtitle(self) -> &'static str {
        match self {
            Self::LockScreen => "系统命令 · 立即锁定屏幕",
            Self::Sleep => "系统命令 · 使设备进入休眠状态",
            Self::SleepDisplays => "系统命令 · 关闭显示器并保持后台运行",
            Self::OpenTrash => "系统命令 · 在访达中打开废纸篓",
            Self::EmptyTrash => "系统命令 · 永久清空废纸篓（需确认）",
            Self::ToggleMute => "系统命令 · 切换系统静音状态",
            Self::VolumeUp => "系统命令 · 调高系统输出音量",
            Self::VolumeDown => "系统命令 · 调低系统输出音量",
            Self::QuitApplication => "系统命令 · 退出当前前台应用（需确认）",
            Self::QuitAll => "系统命令 · 退出全部运行中应用（需确认）",
            Self::OpenClipboardHistory => "内置功能 · 打开智能剪贴板历史",
            Self::OpenSnippets => "内置功能 · 打开动态文本片段",
            Self::ScreenSaver => "系统命令 · 启动屏幕保护程序",
            Self::Restart => "系统命令 · 重新启动计算机（需确认）",
            Self::Shutdown => "系统命令 · 关闭计算机电源（需确认）",
            Self::Logout => "系统命令 · 注销当前登录会话（需确认）",
            Self::EjectAll => "系统命令 · 安全推出所有可移除磁盘",
            Self::HideAll => "系统命令 · 隐藏其他运行中的应用窗口",
        }
    }

    pub fn effect(self) -> EffectLevel {
        match self {
            Self::EmptyTrash
            | Self::QuitApplication
            | Self::QuitAll
            | Self::Restart
            | Self::Shutdown
            | Self::Logout => EffectLevel::Irreversible,
            Self::LockScreen
            | Self::Sleep
            | Self::SleepDisplays
            | Self::OpenTrash
            | Self::ToggleMute
            | Self::VolumeUp
            | Self::VolumeDown
            | Self::ScreenSaver
            | Self::EjectAll
            | Self::HideAll => EffectLevel::Reversible,
            Self::OpenClipboardHistory | Self::OpenSnippets => EffectLevel::Pure,
        }
    }

    pub fn all() -> [Self; 18] {
        [
            Self::LockScreen,
            Self::Sleep,
            Self::SleepDisplays,
            Self::OpenTrash,
            Self::EmptyTrash,
            Self::ToggleMute,
            Self::VolumeUp,
            Self::VolumeDown,
            Self::QuitApplication,
            Self::QuitAll,
            Self::OpenClipboardHistory,
            Self::OpenSnippets,
            Self::ScreenSaver,
            Self::Restart,
            Self::Shutdown,
            Self::Logout,
            Self::EjectAll,
            Self::HideAll,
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
        PathBuf::from("/System/Library/CoreServices/Finder.app"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(PathBuf::from(home).join("Applications"));
    }
    roots
}

pub fn scan_app_bundles(roots: &[PathBuf], max_depth: usize, max_entries: usize) -> Vec<AppEntry> {
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    for root in roots {
        if output.len() >= max_entries {
            break;
        }
        if is_app_or_prefpane_bundle(root) && root.is_dir() {
            let modified_at = fs::metadata(root)
                .and_then(|m| m.modified())
                .ok()
                .and_then(unix_seconds)
                .unwrap_or(0);
            push_bundle_entry(root.clone(), modified_at, &mut seen, &mut output);
        } else {
            scan_dir(root, 0, max_depth, max_entries, &mut seen, &mut output);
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

fn is_app_or_prefpane_bundle(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app") || ext.eq_ignore_ascii_case("prefpane"))
}

fn push_bundle_entry(
    candidate: PathBuf,
    modified_at: u64,
    seen: &mut HashSet<PathBuf>,
    output: &mut Vec<AppEntry>,
) {
    let dedup_key = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
    if !seen.insert(dedup_key) {
        return;
    }
    let name = candidate
        .file_stem()
        .and_then(|v| v.to_str())
        .unwrap_or("Application")
        .to_owned();
    let localization = resolve_bundle_localization(&candidate, &name);
    output.push(AppEntry {
        id: format!("app:{}", candidate.display()),
        name,
        localized_name: localization.localized_name,
        aliases: localization.aliases,
        path: candidate,
        modified_at,
    });
}

fn scan_dir(
    path: &Path,
    depth: usize,
    max_depth: usize,
    max_entries: usize,
    seen: &mut HashSet<PathBuf>,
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
        // macOS 13-26 Cryptexes (e.g. `/Applications/Safari.app`) place `.app`
        // bundles behind symlinks. Follow symlinks ONLY for `.app` / `.prefPane`
        // bundle leaves so regular directory symlinks can never cause scan loops.
        let is_bundle_dir = is_app_or_prefpane_bundle(&candidate)
            && (file_type.is_dir()
                || (file_type.is_symlink()
                    && fs::metadata(&candidate).is_ok_and(|meta| meta.is_dir())));
        if is_bundle_dir {
            let modified_at = fs::metadata(&candidate)
                .and_then(|m| m.modified())
                .ok()
                .and_then(unix_seconds)
                .unwrap_or(0);
            push_bundle_entry(candidate, modified_at, seen, output);
        } else if file_type.is_dir() {
            scan_dir(
                &candidate,
                depth.saturating_add(1),
                max_depth,
                max_entries,
                seen,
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
            let title = match entry.localized_name.as_deref() {
                Some(localized)
                    if !localized.is_empty() && !localized.eq_ignore_ascii_case(&entry.name) =>
                {
                    format!("{} · {localized}", entry.name)
                }
                _ => entry.name.clone(),
            };
            let content = if entry.aliases.is_empty() {
                entry.path.to_string_lossy().into_owned()
            } else {
                format!("{} · {}", entry.path.display(), entry.aliases.join(" "))
            };
            let mut item = SearchItem::new(entry.id.clone(), title, content);
            item.source = if entry
                .path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("prefpane"))
            {
                "settings".into()
            } else {
                "applications".into()
            };
            item.last_used_unix_ms = entry.modified_at.saturating_mul(1000);
            item
        })
        .collect()
}

pub fn system_search_items() -> Vec<SearchItem> {
    SystemCommand::all()
        .iter()
        .map(|command| {
            let mut item = SearchItem::new(command.id(), command.title(), command.keywords());
            item.source = "system".into();
            item.last_used_unix_ms = 0;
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
