//! Safe macOS Quick Look preview bridge (`⌘Y` / non-conflicting bare `Shift`)
//! with strict path validation, deterministic lifecycle state machine, and
//! zero-leak managed `qlmanage -p` subprocess teardown.
//!
//! Path validation, snapshot target extraction, bare-`Shift` tap detection, and
//! toggle state transitions are pure Rust so both macOS and non-macOS CI verify
//! security boundaries and lifecycle invariants deterministically.

use std::fs;
use std::path::{Component as PathComponent, Path, PathBuf};

use sparkflow_ui_protocol::{Component, KeyboardMode, ListItem, SemanticNode, UiStateSnapshot};

use crate::icons::extract_candidate_path;
use crate::preview::{has_disallowed_symlink, is_blocked_special_path};
use crate::shortcuts::{CursorState, KeyModifiers};

/// Fail-closed validation errors returned when a Quick Look target path is
/// rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickLookPathError {
    Empty,
    ContainsControlOrNull,
    RemoteScheme,
    NotAbsolute,
    ParentTraversal,
    BlockedSpecialPath,
    DisallowedSymlink,
    NotFoundOrUnsupportedType,
}

/// Validates a candidate local file or directory path before launching macOS
/// Quick Look (`qlmanage -p`).
///
/// Security invariants:
/// - Rejects empty paths, NUL bytes, control characters, and remote URL schemes.
/// - Strips optional `file://` prefix and expands leading `~/`.
/// - Requires an absolute path with zero `..` traversal components.
/// - Rejects `/net`, `/Network`, and `/dev` special roots.
/// - Rejects symlinks (other than macOS system roots `/var`, `/tmp`, `/etc`).
/// - Allows only existing regular files or directories (never FIFOs/sockets/devices).
pub fn validate_quicklook_path(raw: &str) -> Result<PathBuf, QuickLookPathError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(QuickLookPathError::Empty);
    }
    if trimmed.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return Err(QuickLookPathError::ContainsControlOrNull);
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("data:")
        || lower.starts_with("javascript:")
        || lower.starts_with("smb://")
        || lower.starts_with("afp://")
    {
        return Err(QuickLookPathError::RemoteScheme);
    }

    let normalized = trimmed.strip_prefix("file://").unwrap_or(trimmed);
    let expanded = if let Some(rest) = normalized.strip_prefix("~/") {
        let home = std::env::var("HOME").map_err(|_| QuickLookPathError::NotAbsolute)?;
        if home.is_empty() || home.chars().any(|ch| ch == '\0' || ch.is_control()) {
            return Err(QuickLookPathError::ContainsControlOrNull);
        }
        format!("{}/{rest}", home.trim_end_matches('/'))
    } else if normalized == "~" {
        let home = std::env::var("HOME").map_err(|_| QuickLookPathError::NotAbsolute)?;
        if home.is_empty() || home.chars().any(|ch| ch == '\0' || ch.is_control()) {
            return Err(QuickLookPathError::ContainsControlOrNull);
        }
        home
    } else {
        normalized.to_owned()
    };

    let path = Path::new(&expanded);
    if !path.is_absolute() {
        return Err(QuickLookPathError::NotAbsolute);
    }
    if path
        .components()
        .any(|component| matches!(component, PathComponent::ParentDir))
    {
        return Err(QuickLookPathError::ParentTraversal);
    }
    if is_blocked_special_path(path) {
        return Err(QuickLookPathError::BlockedSpecialPath);
    }
    let meta =
        fs::symlink_metadata(path).map_err(|_| QuickLookPathError::NotFoundOrUnsupportedType)?;
    let ft = meta.file_type();
    if ft.is_symlink() || has_disallowed_symlink(path) {
        return Err(QuickLookPathError::DisallowedSymlink);
    }
    if !ft.is_file() && !ft.is_dir() {
        return Err(QuickLookPathError::NotFoundOrUnsupportedType);
    }

    let canonical =
        fs::canonicalize(path).map_err(|_| QuickLookPathError::NotFoundOrUnsupportedType)?;
    if is_blocked_special_path(&canonical) {
        return Err(QuickLookPathError::BlockedSpecialPath);
    }
    Ok(canonical)
}

/// Extracts the candidate local file/directory path for the currently selected
/// list item in `snapshot` without performing disk I/O.
#[must_use]
pub fn extract_quicklook_target_path(snapshot: &UiStateSnapshot) -> Option<String> {
    if snapshot.keyboard.mode != KeyboardMode::List {
        return None;
    }
    let mut nodes = Vec::new();
    collect_nodes(&snapshot.root, &mut nodes);

    let list = nodes
        .iter()
        .find_map(|node| match &node.component {
            Component::List(list) if list.common.id == "results" => Some(list),
            _ => None,
        })
        .or_else(|| {
            nodes.iter().find_map(|node| match &node.component {
                Component::List(list) if list.common.id != "buttons" => Some(list),
                _ => None,
            })
        })?;
    if list.items.is_empty() {
        return None;
    }
    let selected = list.selected_index.min(list.items.len() - 1);
    let title = &list.items[selected];
    let list_items: Vec<&ListItem> = nodes
        .iter()
        .filter_map(|node| match &node.component {
            Component::ListItem(item) => Some(item),
            _ => None,
        })
        .collect();
    let detail = list_items
        .get(selected)
        .copied()
        .filter(|item| item.title == *title)
        .or_else(|| list_items.iter().copied().find(|item| item.title == *title))?;

    extract_candidate_path(Some(&detail.common.id), detail.subtitle.as_deref())
}

fn collect_nodes<'a>(node: &'a SemanticNode, out: &mut Vec<&'a SemanticNode>) {
    out.push(node);
    for child in &node.children {
        collect_nodes(child, out);
    }
}

/// Action requested by [`QuickLookStateMachine`] when toggling a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickLookTransition {
    /// Launch Quick Look for the canonical path.
    Open(PathBuf),
    /// Close the active Quick Look preview.
    Close,
    /// Replace the active preview with a different canonical path.
    Replace(PathBuf),
    /// No state change (e.g. close requested while already closed).
    Noop,
}

/// Pure Rust Quick Look lifecycle state machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuickLookStateMachine {
    active_path: Option<PathBuf>,
}

impl QuickLookStateMachine {
    #[must_use]
    pub const fn new() -> Self {
        Self { active_path: None }
    }

    #[must_use]
    pub fn is_visible(&self) -> bool {
        self.active_path.is_some()
    }

    #[must_use]
    pub fn active_path(&self) -> Option<&Path> {
        self.active_path.as_deref()
    }

    /// Toggles Quick Look for `canonical_path`:
    /// - Closed -> `Open(path)`
    /// - Open on same path -> `Close`
    /// - Open on different path -> `Replace(new_path)`
    pub fn toggle(&mut self, canonical_path: PathBuf) -> QuickLookTransition {
        match self.active_path.as_ref() {
            None => {
                self.active_path = Some(canonical_path.clone());
                QuickLookTransition::Open(canonical_path)
            }
            Some(current) if current == &canonical_path => {
                self.active_path = None;
                QuickLookTransition::Close
            }
            Some(_) => {
                self.active_path = Some(canonical_path.clone());
                QuickLookTransition::Replace(canonical_path)
            }
        }
    }

    /// Explicitly closes any active preview (e.g. `Esc`, panel hide, or Drop).
    pub fn close(&mut self) -> QuickLookTransition {
        if self.active_path.take().is_some() {
            QuickLookTransition::Close
        } else {
            QuickLookTransition::Noop
        }
    }

    /// Synchronizes state when the OS preview process exited externally (user
    /// closed the Quick Look window directly).
    pub fn mark_exited_externally(&mut self) {
        self.active_path = None;
    }
}

/// Detects a clean, non-conflicting bare `Shift` tap (press `Shift` alone and
/// release without pressing any key) when the search field is not actively
/// accepting text input (`!cursor.focused || cursor.text_len == 0`) and CJK IME
/// composition is inactive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShiftQuickLookTapDetector {
    armed: bool,
}

impl ShiftQuickLookTapDetector {
    #[must_use]
    pub const fn new() -> Self {
        Self { armed: false }
    }

    /// Updates the detector on `FlagsChanged`. Returns `true` ONLY when a clean
    /// bare `Shift` press-and-release completes with zero text-input conflict.
    pub fn on_flags_changed(
        &mut self,
        modifiers: KeyModifiers,
        cursor: CursorState,
        mode: KeyboardMode,
    ) -> bool {
        if cursor.has_marked_text || mode != KeyboardMode::List {
            self.armed = false;
            return false;
        }
        let text_input_conflict = cursor.focused && cursor.text_len > 0;
        if text_input_conflict {
            self.armed = false;
            return false;
        }
        if modifiers == KeyModifiers::shift() {
            self.armed = true;
            return false;
        }
        if modifiers == KeyModifiers::none() && self.armed {
            self.armed = false;
            return true;
        }
        self.armed = false;
        false
    }

    /// Cancels an armed tap whenever any physical key is pressed (e.g. `Shift+A`
    /// or `Shift+Enter`).
    pub fn on_key_down(&mut self) {
        self.armed = false;
    }

    /// Resets detector state on panel hide or resign key.
    pub fn reset(&mut self) {
        self.armed = false;
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod native {
    use std::cell::RefCell;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};

    use super::{QuickLookStateMachine, QuickLookTransition, validate_quicklook_path};

    const QLMANAGE_BIN: &str = "/usr/bin/qlmanage";

    struct QuickLookInner {
        machine: QuickLookStateMachine,
        child: Option<Child>,
    }

    impl QuickLookInner {
        fn poll_liveness(&mut self) {
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => {
                        self.child = None;
                        self.machine.mark_exited_externally();
                    }
                    Ok(None) => {}
                }
            } else if self.machine.is_visible() {
                self.machine.mark_exited_externally();
            }
        }

        fn terminate_child(&mut self) {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }

        fn spawn_preview(&mut self, canonical_path: &Path) -> bool {
            self.terminate_child();
            match Command::new(QLMANAGE_BIN)
                .arg("-p")
                .arg(canonical_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(child) => {
                    self.child = Some(child);
                    true
                }
                Err(_) => {
                    self.machine.mark_exited_externally();
                    false
                }
            }
        }
    }

    impl Drop for QuickLookInner {
        fn drop(&mut self) {
            self.terminate_child();
            self.machine.close();
        }
    }

    /// Managed macOS Quick Look controller owned by `RenderState`.
    ///
    /// Guarantees zero leaked `qlmanage` child processes on toggle, `Esc`,
    /// panel hide, or session teardown (`Drop`).
    pub(crate) struct QuickLookSlot {
        inner: RefCell<QuickLookInner>,
    }

    impl Default for QuickLookSlot {
        fn default() -> Self {
            Self::new()
        }
    }

    impl QuickLookSlot {
        #[must_use]
        pub(crate) fn new() -> Self {
            Self {
                inner: RefCell::new(QuickLookInner {
                    machine: QuickLookStateMachine::new(),
                    child: None,
                }),
            }
        }

        /// Returns `true` while a managed Quick Look preview process is alive.
        /// Used by `PanelWindowDelegate::windowDidResignKey` to exempt the main
        /// launcher panel from auto-hiding while Quick Look is open.
        pub(crate) fn is_visible(&self) -> bool {
            let mut inner = self.inner.borrow_mut();
            inner.poll_liveness();
            inner.machine.is_visible()
        }

        /// Closes any active Quick Look preview cleanly. Returns `true` if a
        /// preview was actually open and closed.
        pub(crate) fn close(&self) -> bool {
            let mut inner = self.inner.borrow_mut();
            inner.poll_liveness();
            let was_open = matches!(inner.machine.close(), QuickLookTransition::Close);
            inner.terminate_child();
            was_open
        }

        /// Validates `raw_path` and toggles Quick Look preview for it.
        /// Returns `true` when Quick Look handled the request (opened, replaced,
        /// or toggled closed); returns `false` if `raw_path` is not a valid
        /// local file/directory (allowing callers to fall back to Core `cmd+y`).
        pub(crate) fn toggle_path(&self, raw_path: &str) -> bool {
            let mut inner = self.inner.borrow_mut();
            inner.poll_liveness();

            let Ok(canonical) = validate_quicklook_path(raw_path) else {
                return false;
            };
            match inner.machine.toggle(canonical) {
                QuickLookTransition::Open(path) | QuickLookTransition::Replace(path) => {
                    inner.spawn_preview(&path)
                }
                QuickLookTransition::Close => {
                    inner.terminate_child();
                    true
                }
                QuickLookTransition::Noop => false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparkflow_ui_protocol::{KeyboardState, List, PrimitiveCommon, UiCapabilities};

    #[test]
    fn path_validation_accepts_regular_files_and_dirs_and_rejects_unsafe_inputs() {
        assert_eq!(validate_quicklook_path(""), Err(QuickLookPathError::Empty));
        assert_eq!(
            validate_quicklook_path("   "),
            Err(QuickLookPathError::Empty)
        );
        assert_eq!(
            validate_quicklook_path("/tmp/bad\0file"),
            Err(QuickLookPathError::ContainsControlOrNull)
        );
        assert_eq!(
            validate_quicklook_path("/tmp/bad\nfile"),
            Err(QuickLookPathError::ContainsControlOrNull)
        );
        assert_eq!(
            validate_quicklook_path("https://example.com/a.pdf"),
            Err(QuickLookPathError::RemoteScheme)
        );
        assert_eq!(
            validate_quicklook_path("relative/path.txt"),
            Err(QuickLookPathError::NotAbsolute)
        );
        assert_eq!(
            validate_quicklook_path("/tmp/../etc/passwd"),
            Err(QuickLookPathError::ParentTraversal)
        );
        assert_eq!(
            validate_quicklook_path("/dev/zero"),
            Err(QuickLookPathError::BlockedSpecialPath)
        );
        assert_eq!(
            validate_quicklook_path("/net/host/file.txt"),
            Err(QuickLookPathError::BlockedSpecialPath)
        );
        assert_eq!(
            validate_quicklook_path("/Network/Servers/a.txt"),
            Err(QuickLookPathError::BlockedSpecialPath)
        );
        assert_eq!(
            validate_quicklook_path("/tmp/definitely-missing-sparkflow-ql-target-99999"),
            Err(QuickLookPathError::NotFoundOrUnsupportedType)
        );

        let dir =
            std::env::temp_dir().join(format!("sparkflow-quicklook-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let file = dir.join("preview.txt");
        fs::write(&file, "hello quicklook").expect("write temp file");

        assert!(validate_quicklook_path(dir.to_str().unwrap()).is_ok());
        assert!(validate_quicklook_path(file.to_str().unwrap()).is_ok());
        assert!(validate_quicklook_path(&format!("file://{}", file.display())).is_ok());

        #[cfg(unix)]
        {
            let link = dir.join("escape.txt");
            std::os::unix::fs::symlink(&file, &link).expect("create symlink");
            assert_eq!(
                validate_quicklook_path(link.to_str().unwrap()),
                Err(QuickLookPathError::DisallowedSymlink)
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_machine_handles_open_replace_close_and_external_exit() {
        let mut machine = QuickLookStateMachine::new();
        assert!(!machine.is_visible());
        assert_eq!(machine.close(), QuickLookTransition::Noop);

        let path_a = PathBuf::from("/tmp/a.pdf");
        let path_b = PathBuf::from("/tmp/b.pdf");

        assert_eq!(
            machine.toggle(path_a.clone()),
            QuickLookTransition::Open(path_a.clone())
        );
        assert!(machine.is_visible());
        assert_eq!(machine.active_path(), Some(path_a.as_path()));

        // Toggling a different path replaces the active preview.
        assert_eq!(
            machine.toggle(path_b.clone()),
            QuickLookTransition::Replace(path_b.clone())
        );
        assert_eq!(machine.active_path(), Some(path_b.as_path()));

        // Toggling the same path closes Quick Look.
        assert_eq!(machine.toggle(path_b), QuickLookTransition::Close);
        assert!(!machine.is_visible());

        // External close synchronizes cleanly.
        assert_eq!(
            machine.toggle(path_a.clone()),
            QuickLookTransition::Open(path_a)
        );
        machine.mark_exited_externally();
        assert!(!machine.is_visible());
        assert_eq!(machine.close(), QuickLookTransition::Noop);
    }

    #[test]
    fn shift_tap_detector_requires_bare_tap_and_respects_ime_and_text_input() {
        let mut detector = ShiftQuickLookTapDetector::new();
        let empty_cursor = CursorState {
            focused: true,
            text_len: 0,
            cursor_pos: 0,
            selection_len: 0,
            has_marked_text: false,
        };
        let typing_cursor = CursorState {
            focused: true,
            text_len: 4,
            cursor_pos: 4,
            selection_len: 0,
            has_marked_text: false,
        };
        let ime_cursor = CursorState {
            has_marked_text: true,
            ..empty_cursor
        };

        // Clean bare Shift press + release with empty search triggers Quick Look.
        assert!(!detector.on_flags_changed(
            KeyModifiers::shift(),
            empty_cursor,
            KeyboardMode::List
        ));
        assert!(detector.on_flags_changed(KeyModifiers::none(), empty_cursor, KeyboardMode::List));

        // Shift + keydown cancels the tap (never triggers when typing Shift+A / Shift+Enter).
        assert!(!detector.on_flags_changed(
            KeyModifiers::shift(),
            empty_cursor,
            KeyboardMode::List
        ));
        detector.on_key_down();
        assert!(!detector.on_flags_changed(KeyModifiers::none(), empty_cursor, KeyboardMode::List));

        // Active text in focused search box suppresses Shift tap.
        assert!(!detector.on_flags_changed(
            KeyModifiers::shift(),
            typing_cursor,
            KeyboardMode::List
        ));
        assert!(!detector.on_flags_changed(
            KeyModifiers::none(),
            typing_cursor,
            KeyboardMode::List
        ));

        // IME marked text suppresses Shift tap.
        assert!(!detector.on_flags_changed(KeyModifiers::shift(), ime_cursor, KeyboardMode::List));
        assert!(!detector.on_flags_changed(KeyModifiers::none(), ime_cursor, KeyboardMode::List));
    }

    #[test]
    fn extracts_selected_item_path_from_snapshot_only_in_list_mode() {
        let snap = UiStateSnapshot {
            protocol_version: 1,
            sequence: 1,
            keyboard: KeyboardState::new(KeyboardMode::List, 2, 1),
            capabilities: UiCapabilities::default(),
            root: SemanticNode::new(
                "results",
                "Results",
                Component::List(List {
                    common: PrimitiveCommon::new("results", "Results"),
                    items: vec!["Web".into(), "Notes".into()],
                    selected_index: 1,
                    empty_label: String::new(),
                }),
            )
            .with_children(vec![
                SemanticNode::new(
                    "web:google",
                    "Web",
                    Component::ListItem(ListItem {
                        common: PrimitiveCommon::new("web:google", "Web"),
                        title: "Web".into(),
                        subtitle: Some("https://google.com".into()),
                        status: None,
                    }),
                ),
                SemanticNode::new(
                    "file:/Users/dev/notes.md",
                    "Notes",
                    Component::ListItem(ListItem {
                        common: PrimitiveCommon::new("file:/Users/dev/notes.md", "Notes"),
                        title: "Notes".into(),
                        subtitle: Some("/Users/dev/notes.md".into()),
                        status: None,
                    }),
                ),
            ]),
            execution: None,
        };
        assert_eq!(
            extract_quicklook_target_path(&snap).as_deref(),
            Some("/Users/dev/notes.md")
        );

        let mut confirm = snap;
        confirm.keyboard.mode = KeyboardMode::PermissionConfirm;
        assert_eq!(extract_quicklook_target_path(&confirm), None);
    }
}
