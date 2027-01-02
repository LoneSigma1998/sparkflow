//! Pure-Rust Windows safe launch validator and bounded icon path cache.
//!
//! Enforces parameterized zero-shell launching (rejecting `cmd.exe` shell
//! metacharacter injection, non-`https://` URL schemes, UNC/device paths,
//! NTFS alternate data streams, and path traversal) alongside a bounded
//! 256-entry LRU icon cache supporting `.exe`, `.lnk`, `.appref-ms`, and
//! directory fallback classification.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Hard upper bound for cached Windows icon path resolutions.
pub const MAX_ICON_CACHE_ENTRIES: usize = 256;

/// Logical icon container size (18×18 px per `design.md`).
pub const ROW_ICON_SIZE_LOGICAL: i32 = 18;

/// Logical leading padding between a list row's left edge and its 18×18 icon slot.
pub const ROW_ICON_LEADING_PAD_LOGICAL: i32 = 8;

/// Logical horizontal gap between the 18×18 row icon slot and the row title text.
pub const ROW_ICON_TEXT_GAP_LOGICAL: i32 = 8;

/// Maximum length of a single launch target or argument string.
const MAX_LAUNCH_INPUT_BYTES: usize = 2_048;

/// Maximum number of extra arguments permitted in a parameterized launch.
const MAX_LAUNCH_ARGS: usize = 32;

/// Characters rejected as `cmd.exe` / shell metacharacters in local paths and arguments.
const SHELL_METACHARS: &[char] = &[
    '&', '|', ';', '<', '>', '^', '%', '!', '`', '$', '"', '\'', '\r', '\n', '\0',
];

/// Shell interpreters blocked from direct unbrokered launcher execution.
const BLOCKED_SHELL_BINARIES: &[&str] = &[
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "wscript",
    "wscript.exe",
    "cscript",
    "cscript.exe",
    "mshta",
    "mshta.exe",
];

/// Fallback icon classification for Windows filesystem and URL targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IconFallbackKind {
    Executable,
    Shortcut,
    ClickOnceApp,
    Directory,
    Document,
    WebLink,
    Generic,
}

impl IconFallbackKind {
    /// Returns the deterministic fallback icon resource identifier for this kind.
    #[must_use]
    pub const fn fallback_resource(self) -> &'static str {
        match self {
            Self::Executable => "icon://windows/executable",
            Self::Shortcut => "icon://windows/shortcut",
            Self::ClickOnceApp => "icon://windows/clickonce",
            Self::Directory => "icon://windows/directory",
            Self::Document => "icon://windows/document",
            Self::WebLink => "icon://windows/web-link",
            Self::Generic => "icon://windows/generic",
        }
    }
}

/// Cached icon lookup metadata for a Windows target path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IconEntry {
    pub normalized_key: String,
    pub source_path: String,
    pub fallback_kind: IconFallbackKind,
    pub icon_resource: String,
}

/// Non-blocking row icon resolution combining [`IconPathCache`] classification
/// with an optional validated local image path for off-UI-thread [`crate::WinMediaCache`]
/// decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRowIcon {
    pub entry: IconEntry,
    /// Safe local filesystem image path (`.png`/`.jpg`/`.jpeg`/`.gif`/`.webp`/`.bmp`)
    /// validated fail-closed before enqueueing on `sf-win-media`, if applicable.
    pub media_path: Option<String>,
    /// Monochrome rounded fallback glyph name rendered whenever no decoded bitmap
    /// is cached yet.
    pub fallback_icon_name: &'static str,
}

/// Maps an [`IconFallbackKind`] to its deterministic monochrome row-icon draw name.
#[must_use]
pub const fn row_icon_fallback_name(kind: IconFallbackKind) -> &'static str {
    match kind {
        IconFallbackKind::Executable => "row-icon-executable",
        IconFallbackKind::Shortcut => "row-icon-shortcut",
        IconFallbackKind::ClickOnceApp => "row-icon-clickonce",
        IconFallbackKind::Directory => "row-icon-directory",
        IconFallbackKind::Document => "row-icon-document",
        IconFallbackKind::WebLink => "row-icon-web-link",
        IconFallbackKind::Generic => "row-icon-generic",
    }
}

/// Resolves a visible list row's icon metadata strictly in-memory (ZERO disk I/O
/// on the UI thread) through [`IconPathCache`].
///
/// If the row references a safe local image file, [`ResolvedRowIcon::media_path`]
/// carries the validated path for non-blocking [`crate::WinMediaCache`] lookup;
/// otherwise (or while the bitmap is decoding off-thread), callers render
/// [`ResolvedRowIcon::fallback_icon_name`] inside the aligned 18×18 logical slot.
pub fn resolve_row_icon(
    cache: &mut IconPathCache,
    title: &str,
    subtitle: Option<&str>,
    status: Option<&str>,
) -> ResolvedRowIcon {
    let (candidate, is_directory) = extract_row_icon_candidate(title, subtitle, status);
    let entry = cache.resolve_or_insert(&candidate, is_directory);
    let media_path = if !is_directory && is_decodable_icon_image_path(&candidate) {
        crate::preview::validate_local_media_path(&candidate).ok()
    } else {
        None
    };
    let fallback_icon_name = row_icon_fallback_name(entry.fallback_kind);
    ResolvedRowIcon {
        entry,
        media_path,
        fallback_icon_name,
    }
}

fn extract_row_icon_candidate(
    title: &str,
    subtitle: Option<&str>,
    status: Option<&str>,
) -> (String, bool) {
    if let Some(sub) = subtitle.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(path) = normalize_file_uri_or_path(sub) {
            let is_dir = path.ends_with('\\') || path.ends_with('/');
            return (path, is_dir);
        }
        if starts_with_ignore_ascii_case(sub, "https://")
            || starts_with_ignore_ascii_case(sub, "http://")
        {
            return (sub.to_owned(), false);
        }
    }

    let trimmed_title = title.trim();
    if let Some(path) = normalize_file_uri_or_path(trimmed_title) {
        let is_dir = path.ends_with('\\') || path.ends_with('/');
        return (path, is_dir);
    }
    if starts_with_ignore_ascii_case(trimmed_title, "https://")
        || starts_with_ignore_ascii_case(trimmed_title, "http://")
    {
        return (trimmed_title.to_owned(), false);
    }
    if has_known_file_extension(trimmed_title) {
        return (trimmed_title.to_owned(), false);
    }

    if let Some(st) = status.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = st.to_ascii_lowercase();
        if let Some(after_dot) = st.rsplit('·').next().map(str::trim)
            && has_known_file_extension(after_dot)
        {
            return (after_dot.to_owned(), false);
        }
        if matches!(lower.as_str(), "app" | "application" | "apps") {
            return (format!("{trimmed_title}.exe"), false);
        }
        if matches!(lower.as_str(), "dir" | "directory" | "folder" | "folders") {
            return (format!("{trimmed_title}\\"), true);
        }
        if matches!(lower.as_str(), "web" | "url" | "link" | "bookmark") {
            return ("https://sparkflow.local".to_owned(), false);
        }
        if matches!(lower.as_str(), "file" | "files" | "document" | "doc") {
            return (format!("{trimmed_title}.txt"), false);
        }
    }

    (trimmed_title.to_owned(), false)
}

fn normalize_file_uri_or_path(value: &str) -> Option<String> {
    if starts_with_ignore_ascii_case(value, "file:///") {
        let rest = &value[8..];
        let b = rest.as_bytes();
        if b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'/' | b'\\')
        {
            return Some(rest.to_owned());
        }
        return Some(format!("/{rest}"));
    }
    let b = value.as_bytes();
    let is_windows_drive =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    let is_posix_abs = value.starts_with('/') && value.len() > 1 && !value.starts_with("//");
    if is_windows_drive || is_posix_abs {
        Some(value.to_owned())
    } else {
        None
    }
}

fn has_known_file_extension(name: &str) -> bool {
    let file_name = name.rsplit(['\\', '/']).next().unwrap_or(name);
    let Some((stem, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() || ext.is_empty() || ext.len() > 10 || ext.contains(char::is_whitespace) {
        return false;
    }
    ext.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_decodable_icon_image_path(path: &str) -> bool {
    let lower = path.trim().to_ascii_lowercase();
    [".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Classifies a Windows target path into its deterministic fallback icon category.
#[must_use]
pub fn classify_icon_fallback(path: &str, is_directory: bool) -> IconFallbackKind {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return IconFallbackKind::Generic;
    }
    if is_directory || trimmed.ends_with('\\') || trimmed.ends_with('/') {
        return IconFallbackKind::Directory;
    }
    if starts_with_ignore_ascii_case(trimmed, "https://") {
        return IconFallbackKind::WebLink;
    }
    let file_name = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        return IconFallbackKind::Generic;
    };
    if ext.is_empty() {
        return IconFallbackKind::Generic;
    }
    match ext.to_ascii_lowercase().as_str() {
        "exe" | "msi" | "com" => IconFallbackKind::Executable,
        "lnk" => IconFallbackKind::Shortcut,
        "appref-ms" => IconFallbackKind::ClickOnceApp,
        _ => IconFallbackKind::Document,
    }
}

/// Bounded LRU cache (hard cap: 256 entries) for Windows icon path lookups.
#[derive(Debug, Clone)]
pub struct IconPathCache {
    capacity: usize,
    tick: u64,
    entries: BTreeMap<String, (u64, IconEntry)>,
}

impl Default for IconPathCache {
    fn default() -> Self {
        Self::new()
    }
}

impl IconPathCache {
    /// Creates a cache using the default `256`-entry cap.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(MAX_ICON_CACHE_ENTRIES)
    }

    /// Creates a cache whose capacity is clamped to `1..=MAX_ICON_CACHE_ENTRIES`.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.clamp(1, MAX_ICON_CACHE_ENTRIES),
            tick: 0,
            entries: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.tick = 0;
    }

    /// Looks up a cached entry by case-insensitive normalized path and refreshes its recency.
    pub fn get(&mut self, path: &str) -> Option<&IconEntry> {
        let key = normalize_cache_key(path);
        if key.is_empty() {
            return None;
        }
        let next_tick = self.next_tick();
        let record = self.entries.get_mut(&key)?;
        record.0 = next_tick;
        Some(&record.1)
    }

    /// Inserts or updates a path entry, evicting the least-recently-used entry
    /// whenever the cache has reached its bounded capacity.
    pub fn insert(
        &mut self,
        path: &str,
        is_directory: bool,
        custom_icon_resource: Option<String>,
    ) -> IconEntry {
        let trimmed = path.trim();
        let key = normalize_cache_key(trimmed);
        let fallback_kind = classify_icon_fallback(trimmed, is_directory);
        let icon_resource = custom_icon_resource
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| fallback_kind.fallback_resource().to_owned());
        let entry = IconEntry {
            normalized_key: key.clone(),
            source_path: trimmed.to_owned(),
            fallback_kind,
            icon_resource,
        };
        if key.is_empty() {
            return entry;
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            self.evict_lru();
        }
        let tick = self.next_tick();
        self.entries.insert(key, (tick, entry.clone()));
        entry
    }

    /// Returns an existing cached entry or classifies and caches a new fallback entry.
    pub fn resolve_or_insert(&mut self, path: &str, is_directory: bool) -> IconEntry {
        if let Some(existing) = self.get(path).cloned() {
            return existing;
        }
        self.insert(path, is_directory, None)
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.saturating_add(1);
        self.tick
    }

    fn evict_lru(&mut self) {
        if let Some(oldest_key) = self
            .entries
            .iter()
            .min_by_key(|(_, (tick, _))| *tick)
            .map(|(key, _)| key.clone())
        {
            self.entries.remove(&oldest_key);
        }
    }
}

/// Errors returned when validating a Windows launch request.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LaunchError {
    #[error("launch target must not be empty")]
    EmptyTarget,
    #[error("launch input exceeds maximum length of {MAX_LAUNCH_INPUT_BYTES} bytes")]
    InputTooLong,
    #[error("launch argument count exceeds maximum of {MAX_LAUNCH_ARGS}")]
    TooManyArguments,
    #[error("launch input contains forbidden control character")]
    ControlCharacter,
    #[error("launch input contains shell metacharacter '{0}'")]
    ShellMetacharacter(char),
    #[error("only https:// URLs are permitted for browser launch")]
    UnsupportedUrlScheme,
    #[error("https:// URL must contain a valid non-empty host")]
    InvalidHttpsUrl,
    #[error("UNC and Windows device paths are forbidden")]
    ForbiddenUncOrDevicePath,
    #[error("path traversal segments ('..') are forbidden")]
    PathTraversal,
    #[error("NTFS alternate data streams are forbidden")]
    AlternateDataStream,
    #[error("local launch target must be an absolute Windows drive path")]
    InvalidLocalPath,
    #[error("direct shell interpreter '{0}' cannot be launched directly")]
    BlockedShellInterpreter(String),
    #[error("arguments are not permitted for browser URL launches")]
    UnexpectedUrlArguments,
}

/// Safe Win32 dispatch mechanism (strictly zero `cmd.exe` shell invocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchMethod {
    /// Direct `CreateProcessW` / `Command::new(program).args(args)` for executables.
    DirectProcess,
    /// Direct Win32 `ShellExecuteW(..., "open", target, ...)` for `.lnk`,
    /// `.appref-ms`, documents, directories, and `https://` URLs.
    ShellExecuteOpen,
}

/// Validated launch target classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LaunchTarget {
    HttpsUrl {
        url: String,
    },
    LocalPath {
        path: String,
        icon_kind: IconFallbackKind,
    },
}

/// Parameterized, shell-free Windows launch plan produced after strict validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParameterizedLaunch {
    pub target: LaunchTarget,
    pub method: LaunchMethod,
    pub program: String,
    pub args: Vec<String>,
    /// Always `false`; Sparkflow never executes launches through `cmd.exe /c`.
    pub uses_shell: bool,
}

/// Validates a Windows launch target (allowing only `https://` URLs or valid
/// absolute Windows local paths) with no extra arguments.
pub fn validate_launch_target(target: &str) -> Result<ParameterizedLaunch, LaunchError> {
    validate_launch_with_args(target, &[])
}

/// Validates a Windows launch target together with parameterized arguments,
/// rejecting `cmd.exe` shell metacharacters, unsafe URL schemes, UNC paths,
/// NTFS alternate data streams, traversal segments, and shell interpreters.
pub fn validate_launch_with_args(
    target: &str,
    args: &[&str],
) -> Result<ParameterizedLaunch, LaunchError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(LaunchError::EmptyTarget);
    }
    if trimmed.len() > MAX_LAUNCH_INPUT_BYTES {
        return Err(LaunchError::InputTooLong);
    }
    if args.len() > MAX_LAUNCH_ARGS {
        return Err(LaunchError::TooManyArguments);
    }
    reject_control_chars(trimmed)?;

    if looks_like_url_scheme(trimmed) {
        if !args.is_empty() {
            return Err(LaunchError::UnexpectedUrlArguments);
        }
        let validated_url = validate_https_url(trimmed)?;
        return Ok(ParameterizedLaunch {
            target: LaunchTarget::HttpsUrl {
                url: validated_url.clone(),
            },
            method: LaunchMethod::ShellExecuteOpen,
            program: validated_url,
            args: Vec::new(),
            uses_shell: false,
        });
    }

    let validated_path = validate_local_windows_path(trimmed)?;
    let mut validated_args = Vec::with_capacity(args.len());
    for arg in args {
        if arg.len() > MAX_LAUNCH_INPUT_BYTES {
            return Err(LaunchError::InputTooLong);
        }
        reject_control_chars(arg)?;
        reject_shell_metachars(arg)?;
        validated_args.push((*arg).to_owned());
    }

    let is_dir = validated_path.ends_with('\\');
    let icon_kind = classify_icon_fallback(&validated_path, is_dir);
    let method = match icon_kind {
        IconFallbackKind::Executable => LaunchMethod::DirectProcess,
        _ => LaunchMethod::ShellExecuteOpen,
    };

    Ok(ParameterizedLaunch {
        target: LaunchTarget::LocalPath {
            path: validated_path.clone(),
            icon_kind,
        },
        method,
        program: validated_path,
        args: validated_args,
        uses_shell: false,
    })
}

fn validate_https_url(input: &str) -> Result<String, LaunchError> {
    if !starts_with_ignore_ascii_case(input, "https://") {
        return Err(LaunchError::UnsupportedUrlScheme);
    }
    let rest = &input[8..];
    if rest.is_empty() {
        return Err(LaunchError::InvalidHttpsUrl);
    }
    if rest.chars().any(char::is_whitespace) {
        return Err(LaunchError::InvalidHttpsUrl);
    }
    // Reject shell injection tokens and backslash tricks in URLs.
    for ch in rest.chars() {
        if matches!(
            ch,
            '|' | ';' | '<' | '>' | '^' | '`' | '"' | '\'' | '\\' | '$'
        ) {
            return Err(LaunchError::ShellMetacharacter(ch));
        }
    }
    if rest.contains("&&") || rest.contains("||") {
        return Err(LaunchError::ShellMetacharacter('&'));
    }
    let lower_rest = rest.to_ascii_lowercase();
    if lower_rest.contains("%00") || lower_rest.contains("%0a") || lower_rest.contains("%0d") {
        return Err(LaunchError::ControlCharacter);
    }

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('&') {
        return Err(LaunchError::InvalidHttpsUrl);
    }
    // Path segment before query string must not contain '&' command chaining.
    let path_and_more = &rest[authority_end..];
    let before_query = path_and_more.split('?').next().unwrap_or("");
    if before_query.contains('&') {
        return Err(LaunchError::ShellMetacharacter('&'));
    }

    // Validate host portion (optional `:port`).
    let host = if let Some((h, port)) = authority.rsplit_once(':') {
        if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
            return Err(LaunchError::InvalidHttpsUrl);
        }
        h
    } else {
        authority
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(LaunchError::InvalidHttpsUrl);
    }

    Ok(format!("https://{rest}"))
}

fn validate_local_windows_path(input: &str) -> Result<String, LaunchError> {
    reject_shell_metachars(input)?;

    if input.starts_with("\\\\") || input.starts_with("//") {
        return Err(LaunchError::ForbiddenUncOrDevicePath);
    }

    let bytes = input.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
    {
        return Err(LaunchError::InvalidLocalPath);
    }

    // Reject extra colons after drive prefix (blocks NTFS Alternate Data Streams like `file.txt:evil.exe`).
    if input[2..].contains(':') {
        return Err(LaunchError::AlternateDataStream);
    }

    let normalized = input.replace('/', "\\");
    for segment in normalized[3..].split('\\') {
        if segment == ".." {
            return Err(LaunchError::PathTraversal);
        }
    }

    let file_name = normalized
        .trim_end_matches('\\')
        .rsplit('\\')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if BLOCKED_SHELL_BINARIES.contains(&file_name.as_str()) {
        return Err(LaunchError::BlockedShellInterpreter(file_name));
    }

    Ok(normalized)
}

fn reject_control_chars(value: &str) -> Result<(), LaunchError> {
    if value.chars().any(char::is_control) {
        return Err(LaunchError::ControlCharacter);
    }
    Ok(())
}

fn reject_shell_metachars(value: &str) -> Result<(), LaunchError> {
    for ch in value.chars() {
        if SHELL_METACHARS.contains(&ch) {
            return Err(LaunchError::ShellMetacharacter(ch));
        }
    }
    Ok(())
}

fn looks_like_url_scheme(value: &str) -> bool {
    let Some((prefix, _)) = value.split_once(':') else {
        return false;
    };
    // Drive letters are single ASCII letters (`C:\...`), whereas URL schemes have >= 2 chars.
    prefix.len() >= 2
        && prefix
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn normalize_cache_key(path: &str) -> String {
    path.trim().replace('/', "\\").to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_fallback_classifies_exe_lnk_appref_ms_and_directories() {
        assert_eq!(
            classify_icon_fallback(r"C:\Program Files\App\Sparkflow.exe", false),
            IconFallbackKind::Executable
        );
        assert_eq!(
            classify_icon_fallback(r"C:\Users\Alice\Desktop\App.lnk", false),
            IconFallbackKind::Shortcut
        );
        assert_eq!(
            classify_icon_fallback(r"C:\Users\Alice\Desktop\Tool.appref-ms", false),
            IconFallbackKind::ClickOnceApp
        );
        assert_eq!(
            classify_icon_fallback(r"C:\Users\Alice\Documents\", false),
            IconFallbackKind::Directory
        );
        assert_eq!(
            classify_icon_fallback(r"C:\Users\Alice\Documents", true),
            IconFallbackKind::Directory
        );
        assert_eq!(
            classify_icon_fallback(r"C:\Users\Alice\Notes\plan.md", false),
            IconFallbackKind::Document
        );
        assert_eq!(
            classify_icon_fallback("https://sparkflow.dev/docs", false),
            IconFallbackKind::WebLink
        );
    }

    #[test]
    fn icon_cache_enforces_256_entry_cap_and_case_insensitive_hits() {
        let mut cache = IconPathCache::with_capacity(10_000);
        assert_eq!(cache.capacity(), MAX_ICON_CACHE_ENTRIES);

        let first = cache.resolve_or_insert(r"C:\Apps\Alpha.EXE", false);
        assert_eq!(first.fallback_kind, IconFallbackKind::Executable);
        assert!(cache.get(r"c:\apps\alpha.exe").is_some());

        for idx in 0..300_usize {
            let path = format!(r"C:\Apps\Tool{idx}.lnk");
            let entry = cache.resolve_or_insert(&path, false);
            assert_eq!(entry.fallback_kind, IconFallbackKind::Shortcut);
        }
        assert_eq!(cache.len(), MAX_ICON_CACHE_ENTRIES);
        // Oldest entries beyond 256 were evicted.
        assert!(cache.get(r"C:\Apps\Alpha.EXE").is_none());
        assert!(cache.get(r"C:\Apps\Tool299.lnk").is_some());
    }

    #[test]
    fn launch_validator_allows_https_and_valid_local_paths_without_shell() {
        let https = validate_launch_target("HTTPS://docs.sparkflow.dev/guide?lang=en&v=1")
            .expect("https url is allowed");
        assert!(!https.uses_shell);
        assert_eq!(https.method, LaunchMethod::ShellExecuteOpen);
        assert_eq!(
            https.program,
            "https://docs.sparkflow.dev/guide?lang=en&v=1"
        );

        let exe = validate_launch_with_args(
            r"C:\Program Files\Notepad\notepad.exe",
            &[r"C:\Users\Alice\readme.txt"],
        )
        .expect("exe launch is allowed");
        assert!(!exe.uses_shell);
        assert_eq!(exe.method, LaunchMethod::DirectProcess);
        assert_eq!(
            exe.target,
            LaunchTarget::LocalPath {
                path: r"C:\Program Files\Notepad\notepad.exe".into(),
                icon_kind: IconFallbackKind::Executable,
            }
        );

        let lnk = validate_launch_target(r"C:\Users\Alice\Desktop\Editor.lnk")
            .expect("lnk launch is allowed");
        assert!(!lnk.uses_shell);
        assert_eq!(lnk.method, LaunchMethod::ShellExecuteOpen);

        let appref = validate_launch_target(r"C:\Users\Alice\Desktop\Suite.appref-ms")
            .expect("appref-ms launch is allowed");
        assert!(!appref.uses_shell);
        assert_eq!(
            appref.target,
            LaunchTarget::LocalPath {
                path: r"C:\Users\Alice\Desktop\Suite.appref-ms".into(),
                icon_kind: IconFallbackKind::ClickOnceApp,
            }
        );
    }

    #[test]
    fn launch_validator_blocks_shell_injection_unsafe_schemes_unc_and_traversal() {
        let blocked_targets = [
            "",
            "   ",
            "http://example.com",
            "file:///C:/Windows/System32/calc.exe",
            "javascript:alert(1)",
            "ms-msdt:/id PCWDiagnostic",
            "https://example.com & calc.exe",
            "https://example.com|whoami",
            "https://example.com;calc.exe",
            "https://user:pass@example.com",
            "https://",
            r"C:\Apps\tool.exe & calc.exe",
            r"C:\Apps\tool.exe | whoami",
            r"C:\Apps\tool.exe;calc.exe",
            r"C:\Apps\tool.exe > C:\out.txt",
            r"C:\Apps\%COMSPEC%",
            r"C:\Apps\tool.exe^&calc",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"\\attacker\share\payload.exe",
            r"\\?\C:\Windows\System32\calc.exe",
            r"C:\Users\Alice\..\..\Windows\System32\calc.exe",
            r"C:\Users\Alice\notes.txt:hidden.exe",
            r"relative\path\app.exe",
            "C:drive-relative.exe",
        ];

        for target in blocked_targets {
            assert!(
                validate_launch_target(target).is_err(),
                "malicious or invalid launch target was unexpectedly allowed: {target:?}"
            );
        }

        // Arguments containing shell metacharacters or control bytes must fail closed.
        assert!(
            validate_launch_with_args(r"C:\Apps\app.exe", &["--open", "file.txt & calc.exe"])
                .is_err()
        );
        assert!(validate_launch_with_args(r"C:\Apps\app.exe", &["--line\ncalc.exe"]).is_err());
        assert!(validate_launch_with_args("https://sparkflow.dev", &["--extra"]).is_err());
    }
}
