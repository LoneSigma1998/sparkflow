//! Bounded multi-file staging buffer (Alfred 6 File Buffer parity).
//!
//! Stores up to 64 normalized local paths for multi-file batch operations:
//! - `⌥↑` (`alt+up`): toggle currently selected file in/out of buffer
//! - `⌥↓` (`alt+down`): add currently selected file and advance selection down by 1
//! - `⌥←` (`alt+left`): LIFO pop last added file from buffer
//! - `⌥→` (`alt+right`): open batch Universal Actions for all buffered paths
//! - `⌥⌫` (`alt+backspace`): clear buffer

use crate::universal_actions::ContextualAction;
use sparkflow_core_search::SearchItem;
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

/// Hard upper bound on staged paths in the session File Buffer.
pub const MAX_FILE_BUFFER_ITEMS: usize = 64;

/// Multi-file staging buffer holding up to 64 normalized local paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileBuffer {
    paths: Vec<PathBuf>,
    clear_after_action: bool,
}

impl Default for FileBuffer {
    fn default() -> Self {
        Self::new()
    }
}

/// Alias exported at crate root alongside legacy `files::FileBuffer`.
pub type MultiFileBuffer = FileBuffer;

impl FileBuffer {
    pub fn new() -> Self {
        Self {
            paths: Vec::new(),
            clear_after_action: true,
        }
    }

    pub fn clear_after_action(&self) -> bool {
        self.clear_after_action
    }

    pub fn set_clear_after_action(&mut self, clear: bool) {
        self.clear_after_action = clear;
    }

    /// Normalizes and appends a local path to the buffer.
    ///
    /// Returns `Ok(true)` if newly added, `Ok(false)` if already present,
    /// or `Err` if invalid (null byte / parent traversal / empty) or full (> 64).
    pub fn add(&mut self, path: impl AsRef<Path>) -> Result<bool, &'static str> {
        let normalized = normalize_local_path(path.as_ref())?;
        if self.paths.iter().any(|existing| existing == &normalized) {
            return Ok(false);
        }
        if self.paths.len() >= MAX_FILE_BUFFER_ITEMS {
            return Err("file buffer is full (max 64 paths)");
        }
        self.paths.push(normalized);
        Ok(true)
    }

    /// Toggles a normalized local path in the buffer (`⌥↑` Alfred 6 semantics).
    ///
    /// Returns `Ok(true)` if added, `Ok(false)` if removed, or `Err` if invalid/full.
    pub fn toggle(&mut self, path: impl AsRef<Path>) -> Result<bool, &'static str> {
        let normalized = normalize_local_path(path.as_ref())?;
        if let Some(pos) = self
            .paths
            .iter()
            .position(|existing| existing == &normalized)
        {
            self.paths.remove(pos);
            return Ok(false);
        }
        if self.paths.len() >= MAX_FILE_BUFFER_ITEMS {
            return Err("file buffer is full (max 64 paths)");
        }
        self.paths.push(normalized);
        Ok(true)
    }

    /// Removes and returns the most recently added path.
    pub fn remove_last(&mut self) -> Option<PathBuf> {
        self.paths.pop()
    }

    /// Removes all paths from the buffer and returns the previous count.
    pub fn clear(&mut self) -> usize {
        let count = self.paths.len();
        self.paths.clear();
        count
    }

    /// Removes any staged paths matching `removed`.
    pub fn remove_paths(&mut self, removed: &[PathBuf]) {
        self.paths
            .retain(|path| !removed.iter().any(|target| target == path));
    }

    /// Returns all currently staged normalized paths in insertion order.
    pub fn list(&self) -> &[PathBuf] {
        &self.paths
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Returns the left-column `Component::Chip` label when non-empty.
    pub fn chip_label(&self) -> Option<String> {
        if self.paths.is_empty() {
            None
        } else {
            Some(format!("File Buffer · {} 项", self.paths.len()))
        }
    }

    /// Builds a synthetic `SearchItem` representing the current multi-file buffer
    /// as the target of batch Universal Actions.
    pub fn summary_item(&self) -> SearchItem {
        let count = self.paths.len();
        let preview = self
            .paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        let mut item = SearchItem::new(
            "file_buffer:batch",
            format!("File Buffer · {count} 项"),
            preview,
        );
        item.source = "file_buffer".into();
        item
    }

    /// Builds batch Universal Actions for the staged files.
    pub fn batch_actions(&self) -> Vec<ContextualAction> {
        let count = self.paths.len();
        if count == 0 {
            return Vec::new();
        }
        vec![
            ContextualAction {
                id: "batch-open".into(),
                title: "批量打开".into(),
                subtitle: format!("使用默认应用打开全部 {count} 个文件 (open)"),
                workflow_id: "file_buffer:open".into(),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "batch-reveal".into(),
                title: "在访达中显示".into(),
                subtitle: format!("在访达中定位全部 {count} 个文件 (reveal finder)"),
                workflow_id: "file_buffer:reveal".into(),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "batch-copy-paths".into(),
                title: "复制全部路径".into(),
                subtitle: format!("复制全部 {count} 个路径到剪贴板 (copy paths)"),
                workflow_id: "file_buffer:copy_paths".into(),
                requires_confirmation: false,
            },
            ContextualAction {
                id: "batch-trash".into(),
                title: "批量移到废纸篓".into(),
                subtitle: format!("不可逆批量操作 ({count} 项) · 需四按钮确认后执行 (trash)"),
                workflow_id: "file_buffer:trash".into(),
                requires_confirmation: true,
            },
        ]
    }
}

/// Normalizes a local filesystem path without dereferencing leaf symlinks,
/// and rejects empty paths, NUL bytes, or `..` traversal.
///
/// Only the existing `parent()` directory is canonicalized (when present) while
/// preserving the exact leaf filename, so `file_buffer:trash` on a symlink
/// removes ONLY the symlink and never its target file (`CARBON-P1-7`).
pub fn normalize_local_path(path: &Path) -> Result<PathBuf, &'static str> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("invalid empty or NUL file path");
    }
    let candidate = Path::new(trimmed);
    let mut lexical = PathBuf::new();
    for component in candidate.components() {
        match component {
            Component::ParentDir => {
                return Err("parent traversal '..' is forbidden in file buffer");
            }
            Component::CurDir => continue,
            other => lexical.push(other.as_os_str()),
        }
    }
    if lexical.as_os_str().is_empty() {
        return Err("invalid empty normalized path");
    }
    if let (Some(parent), Some(file_name)) = (lexical.parent(), lexical.file_name())
        && !parent.as_os_str().is_empty()
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return Ok(canon_parent.join(file_name));
    }
    Ok(lexical)
}

/// Extracts a local filesystem path from a `SearchItem` if it represents a file or app bundle.
pub fn extract_item_file_path(item: &SearchItem) -> Option<&str> {
    item.id
        .strip_prefix("file:reveal:")
        .or_else(|| item.id.strip_prefix("file:open:"))
        .or_else(|| item.id.strip_prefix("file:"))
        .or_else(|| item.id.strip_prefix("app:"))
        .filter(|path| !path.trim().is_empty())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileBufferHotkey {
    Toggle,
    AddAndAdvance,
    RemoveLast,
    Clear,
    BatchActions,
}

/// Parses Alfred 6 File Buffer hotkeys (`⌥↑`, `⌥↓`, `⌥←`, `⌥→`, `⌥⌫`).
pub(crate) fn parse_file_buffer_hotkey(key: &str) -> Option<FileBufferHotkey> {
    let trimmed = key.trim();
    match trimmed {
        "⌥↑" | "⌥Up" | "⌥up" => return Some(FileBufferHotkey::Toggle),
        "⌥↓" | "⌥Down" | "⌥down" => return Some(FileBufferHotkey::AddAndAdvance),
        "⌥←" | "⌥Left" | "⌥left" => return Some(FileBufferHotkey::RemoveLast),
        "⌥⌫" | "⌥Backspace" | "⌥backspace" | "⌥Delete" | "⌥delete" => {
            return Some(FileBufferHotkey::Clear);
        }
        "⌥→" | "⌥Right" | "⌥right" => return Some(FileBufferHotkey::BatchActions),
        _ => {}
    }
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "alt+up" | "option+up" | "opt+up" | "alt+arrowup" | "option+arrowup" | "opt+arrowup" => {
            Some(FileBufferHotkey::Toggle)
        }
        "alt+down" | "option+down" | "opt+down" | "alt+arrowdown" | "option+arrowdown"
        | "opt+arrowdown" => Some(FileBufferHotkey::AddAndAdvance),
        "alt+left" | "option+left" | "opt+left" | "alt+arrowleft" | "option+arrowleft"
        | "opt+arrowleft" => Some(FileBufferHotkey::RemoveLast),
        "alt+backspace" | "option+backspace" | "opt+backspace" | "alt+delete" | "option+delete"
        | "opt+delete" => Some(FileBufferHotkey::Clear),
        "alt+right" | "option+right" | "opt+right" | "alt+arrowright" | "option+arrowright"
        | "opt+arrowright" => Some(FileBufferHotkey::BatchActions),
        _ => None,
    }
}
