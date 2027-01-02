//! Dynamic Alfred 6 system modes:
//! - Running GUI applications (`quit <q>`, `forcequit <q>`, `hide <q>`)
//! - Mounted removable volumes (`eject <q>`) with strict system / Time Machine protection
//! - Clipboard quick-clear mode (`clear` -> 5m / 15m / all with confirmation)

use sparkflow_core_search::SearchItem;
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
use std::{
    fs,
    io::Read,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

pub const MAX_DYNAMIC_ITEMS: usize = 24;
pub const MAX_APP_NAME_BYTES: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningApp {
    pub name: String,
    pub bundle_id: Option<String>,
    pub pid: Option<u32>,
}

impl RunningApp {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            bundle_id: None,
            pid: None,
        }
    }
}

/// Pluggable provider for currently running GUI applications (`quit` / `forcequit` / `hide`).
pub trait RunningAppsProvider: Send + Sync {
    fn running_apps(&self) -> Vec<RunningApp>;
}

/// Deterministic no-op provider for offline tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopRunningAppsProvider;

impl RunningAppsProvider for NoopRunningAppsProvider {
    fn running_apps(&self) -> Vec<RunningApp> {
        Vec::new()
    }
}

/// Injectable mock provider for cross-platform tests.
#[derive(Clone, Debug, Default)]
pub struct StaticRunningAppsProvider {
    apps: Vec<RunningApp>,
}

impl StaticRunningAppsProvider {
    pub fn new(apps: Vec<RunningApp>) -> Self {
        Self { apps }
    }
}

impl RunningAppsProvider for StaticRunningAppsProvider {
    fn running_apps(&self) -> Vec<RunningApp> {
        self.apps.clone()
    }
}

/// Production macOS provider reading regular foreground-capable GUI apps via
/// parameterized `/usr/bin/osascript` with a bounded timeout.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRunningAppsProvider;

impl RunningAppsProvider for OsRunningAppsProvider {
    fn running_apps(&self) -> Vec<RunningApp> {
        query_os_running_apps()
    }
}

#[cfg(target_os = "macos")]
fn query_os_running_apps() -> Vec<RunningApp> {
    let mut cmd = Command::new("/usr/bin/osascript");
    cmd.args([
        "-e",
        "tell application \"System Events\" to get name of every application process whose background only is false",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return Vec::new();
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Vec::new();
    };
    let (tx, rx) = mpsc::sync_channel::<String>(1);
    let handle = thread::Builder::new()
        .name("sf-running-apps".into())
        .spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.by_ref().take(32 * 1024).read_to_end(&mut buf);
            let _ = tx.try_send(String::from_utf8_lossy(&buf).into_owned());
        });
    let output = rx
        .recv_timeout(Duration::from_millis(120))
        .unwrap_or_default();
    match child.try_wait() {
        Ok(Some(_)) => {}
        _ => {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    if let Ok(h) = handle {
        let _ = h.join();
    }
    let mut apps = Vec::new();
    for raw in output.split(',') {
        let name = raw.trim();
        if !name.is_empty()
            && !name.eq_ignore_ascii_case("Finder")
            && validate_app_process_name(name).is_ok()
        {
            apps.push(RunningApp::new(name));
        }
    }
    apps.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    apps.dedup_by(|a, b| a.name.eq_ignore_ascii_case(&b.name));
    apps
}

#[cfg(not(target_os = "macos"))]
fn query_os_running_apps() -> Vec<RunningApp> {
    Vec::new()
}

/// Validates a target app process name for `quit` / `forcequit` / `hide`.
pub fn validate_app_process_name(name: &str) -> Result<String, &'static str> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_APP_NAME_BYTES {
        return Err("application name must be 1..=128 bytes");
    }
    if trimmed.starts_with('-')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(|ch| ch == '\0' || ch.is_control())
    {
        return Err("application name contains forbidden path or control characters");
    }
    Ok(trimmed.to_owned())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountedVolume {
    pub name: String,
    pub path: PathBuf,
}

impl MountedVolume {
    pub fn new(name: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            path: path.into(),
        }
    }
}

/// Pluggable provider for mounted removable volumes (`/Volumes/*`).
pub trait VolumesProvider: Send + Sync {
    fn mounted_volumes(&self) -> Vec<MountedVolume>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopVolumesProvider;

impl VolumesProvider for NoopVolumesProvider {
    fn mounted_volumes(&self) -> Vec<MountedVolume> {
        Vec::new()
    }
}

#[derive(Clone, Debug, Default)]
pub struct StaticVolumesProvider {
    volumes: Vec<MountedVolume>,
}

impl StaticVolumesProvider {
    pub fn new(volumes: Vec<MountedVolume>) -> Self {
        Self { volumes }
    }
}

impl VolumesProvider for StaticVolumesProvider {
    fn mounted_volumes(&self) -> Vec<MountedVolume> {
        self.volumes.clone()
    }
}

/// Production macOS provider enumerating ejectable `/Volumes/*` mount points while
/// strictly excluding system root (`Macintosh HD`) and Time Machine volumes.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsVolumesProvider;

impl VolumesProvider for OsVolumesProvider {
    fn mounted_volumes(&self) -> Vec<MountedVolume> {
        scan_os_volumes()
    }
}

#[cfg(target_os = "macos")]
fn scan_os_volumes() -> Vec<MountedVolume> {
    let Ok(read_dir) = fs::read_dir("/Volumes") else {
        return Vec::new();
    };
    let mut volumes = Vec::new();
    for entry in read_dir.flatten().take(64) {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        // Symlink to `/` (e.g. Macintosh HD) is the boot volume — never ejectable.
        if let Ok(canon) = fs::canonicalize(&path)
            && canon == Path::new("/")
        {
            continue;
        }
        if is_protected_volume(&name, &path) {
            continue;
        }
        volumes.push(MountedVolume { name, path });
    }
    volumes.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    volumes
}

#[cfg(not(target_os = "macos"))]
fn scan_os_volumes() -> Vec<MountedVolume> {
    Vec::new()
}

/// Returns `true` if the volume is a protected macOS boot, APFS system, or
/// Time Machine volume that MUST NEVER be ejected.
pub fn is_protected_volume(name: &str, path: &Path) -> bool {
    let lower_name = name.trim().to_ascii_lowercase();
    let lower_path = path.to_string_lossy().to_ascii_lowercase();
    if lower_name.is_empty()
        || lower_name.starts_with('.')
        || matches!(
            lower_name.as_str(),
            "macintosh hd"
                | "macintosh hd - data"
                | "preboot"
                | "recovery"
                | "vm"
                | "update"
                | "xart"
                | "iscpreboot"
                | "hardware"
                | "com.apple.timemachine.localsnapshots"
        )
    {
        return true;
    }
    if lower_name.contains("macintosh hd")
        || lower_name.contains("time machine")
        || lower_name.contains("timemachine")
        || lower_name.contains("backups.backupdb")
        || lower_path.contains("timemachine")
        || lower_path.contains("time machine")
        || lower_path.contains("backups.backupdb")
    {
        return true;
    }
    // Check if the directory itself looks like a Time Machine backup volume.
    if path.join("Backups.backupdb").exists()
        || path.join(".com.apple.timemachine.donotpresent").exists()
    {
        return true;
    }
    false
}

/// Validates a `/Volumes/<name>` target path before issuing `diskutil eject`.
pub fn validate_eject_volume_path(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
        || trimmed.contains("..")
    {
        return Err("invalid volume path");
    }
    let rest = trimmed
        .strip_prefix("/Volumes/")
        .ok_or("volume path must live directly under /Volumes/")?;
    if rest.is_empty() || rest.contains('/') || rest.contains('\\') {
        return Err("volume path must be a direct child of /Volumes/");
    }
    let path = Path::new(trimmed);
    if is_protected_volume(rest, path) {
        return Err("refusing to eject protected system or Time Machine volume");
    }
    Ok(trimmed.to_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DynamicAppMode {
    Quit,
    ForceQuit,
    Hide,
}

/// Parses `quit <q>`, `forcequit <q>`, `hide <q>` (requires trailing space after
/// keyword so bare `quit` still ranks standard system commands).
pub fn parse_dynamic_app_query(query: &str) -> Option<(DynamicAppMode, &str)> {
    let trimmed_start = query.trim_start();
    if let Some(rest) = strip_prefix_space_ascii_case(trimmed_start, "forcequit") {
        return Some((DynamicAppMode::ForceQuit, rest.trim()));
    }
    if let Some(rest) = strip_prefix_space_ascii_case(trimmed_start, "quit") {
        return Some((DynamicAppMode::Quit, rest.trim()));
    }
    if let Some(rest) = strip_prefix_space_ascii_case(trimmed_start, "hide") {
        return Some((DynamicAppMode::Hide, rest.trim()));
    }
    None
}

/// Parses `eject <q>` (requires trailing space so bare `eject` still matches `ejectall`).
pub fn parse_eject_query(query: &str) -> Option<&str> {
    let trimmed_start = query.trim_start();
    strip_prefix_space_ascii_case(trimmed_start, "eject").map(str::trim)
}

/// Parses `clear` or `clear <filter>` for clipboard quick-clear mode.
pub fn parse_clipboard_clear_query(query: &str) -> Option<&str> {
    let trimmed = query.trim();
    if trimmed.eq_ignore_ascii_case("clear") {
        return Some("");
    }
    strip_prefix_space_ascii_case(trimmed, "clear").map(str::trim)
}

pub fn dynamic_app_mode_items(
    mode: DynamicAppMode,
    filter: &str,
    provider: &dyn RunningAppsProvider,
) -> Vec<SearchItem> {
    let needle = filter.to_ascii_lowercase();
    let mut items = Vec::new();
    for app in provider.running_apps() {
        let Ok(clean_name) = validate_app_process_name(&app.name) else {
            continue;
        };
        if !needle.is_empty()
            && !clean_name.to_ascii_lowercase().contains(&needle)
            && !app
                .bundle_id
                .as_deref()
                .is_some_and(|b| b.to_ascii_lowercase().contains(&needle))
        {
            continue;
        }
        let (id, title, content, source) = match mode {
            DynamicAppMode::Quit => (
                format!("app:quit:{clean_name}"),
                format!("退出 {clean_name}"),
                format!("安全退出运行中应用 {clean_name} (quit)"),
                "running_app:quit",
            ),
            DynamicAppMode::ForceQuit => (
                format!("app:forcequit:{clean_name}"),
                format!("强制退出 {clean_name}"),
                format!("不可逆强杀进程 {clean_name} · 需四按钮确认后执行 (forcequit)"),
                "running_app:forcequit",
            ),
            DynamicAppMode::Hide => (
                format!("app:hide:{clean_name}"),
                format!("隐藏 {clean_name}"),
                format!("隐藏运行中应用窗口 {clean_name} (hide)"),
                "running_app:hide",
            ),
        };
        let mut item = SearchItem::new(id, title, content);
        item.source = source.into();
        items.push(item);
        if items.len() >= MAX_DYNAMIC_ITEMS {
            break;
        }
    }
    if items.is_empty() {
        let verb = match mode {
            DynamicAppMode::Quit => "退出",
            DynamicAppMode::ForceQuit => "强制退出",
            DynamicAppMode::Hide => "隐藏",
        };
        let mut empty = SearchItem::new(
            "dynamic:empty",
            format!("未找到可{verb}的运行中应用"),
            "当前没有匹配的运行中普通 GUI 应用",
        );
        empty.source = "running_app".into();
        items.push(empty);
    }
    items
}

pub fn dynamic_eject_mode_items(filter: &str, provider: &dyn VolumesProvider) -> Vec<SearchItem> {
    let needle = filter.to_ascii_lowercase();
    let mut items = Vec::new();
    for vol in provider.mounted_volumes() {
        if is_protected_volume(&vol.name, &vol.path) {
            continue;
        }
        let path_str = vol.path.to_string_lossy().into_owned();
        if validate_eject_volume_path(&path_str).is_err() {
            continue;
        }
        if !needle.is_empty()
            && !vol.name.to_ascii_lowercase().contains(&needle)
            && !path_str.to_ascii_lowercase().contains(&needle)
        {
            continue;
        }
        let mut item = SearchItem::new(
            format!("volume:eject:{path_str}"),
            format!("推出卷 · {}", vol.name),
            format!("安全弹出外接磁盘 {path_str} (diskutil eject)"),
        );
        item.source = "volume".into();
        items.push(item);
        if items.len() >= MAX_DYNAMIC_ITEMS {
            break;
        }
    }
    if items.is_empty() {
        let mut empty = SearchItem::new(
            "dynamic:empty",
            "无可推出的外接卷",
            "已自动保护系统卷（Macintosh HD）与 Time Machine 备份卷",
        );
        empty.source = "volume".into();
        items.push(empty);
    }
    items
}

pub fn clipboard_clear_mode_items(filter: &str) -> Vec<SearchItem> {
    let needle = filter.to_ascii_lowercase();
    let all_options = [
        (
            "clipboard:clear:5m",
            "清空最近 5 分钟剪贴板",
            "删除最近 5 分钟内采集的剪贴板记录及对应加密 Blob (clear 5m)",
            "5 5m 5min minutes 分钟 最近",
        ),
        (
            "clipboard:clear:15m",
            "清空最近 15 分钟剪贴板",
            "删除最近 15 分钟内采集的剪贴板记录及对应加密 Blob (clear 15m)",
            "15 15m 15min minutes 分钟 最近",
        ),
        (
            "clipboard:clear:all",
            "清空全部剪贴板历史",
            "不可逆操作 · 销毁全部剪贴板记录与加密 Blob，需四按钮确认 (clear all)",
            "all 全部 清空",
        ),
    ];
    let mut items = Vec::new();
    for (id, title, content, keywords) in all_options {
        if !needle.is_empty()
            && !title.to_ascii_lowercase().contains(&needle)
            && !keywords.to_ascii_lowercase().contains(&needle)
        {
            continue;
        }
        let mut item = SearchItem::new(id, title, content);
        item.source = "clipboard:clear".into();
        items.push(item);
    }
    items
}

fn strip_prefix_space_ascii_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() > prefix.len()
        && input.is_char_boundary(prefix.len())
        && input[..prefix.len()].eq_ignore_ascii_case(prefix)
        && input.as_bytes()[prefix.len()] == b' '
    {
        Some(&input[prefix.len() + 1..])
    } else {
        None
    }
}
