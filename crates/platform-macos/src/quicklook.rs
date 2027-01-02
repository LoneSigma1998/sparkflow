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

/// Strips an optional `file://` URL prefix, also normalizing Windows-style
/// `file:///C:/...` into `C:/...`.
fn strip_file_url_prefix(raw: &str) -> &str {
    let Some(rest) = raw.strip_prefix("file://") else {
        return raw;
    };
    let bytes = rest.as_bytes();
    if bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b':' {
        &rest[1..]
    } else {
        rest
    }
}

/// Pure syntactic validation of a Quick Look candidate path (ZERO disk I/O;
/// safe to call on the Hot Path UI thread).
pub fn validate_quicklook_path_syntax(raw: &str) -> Result<PathBuf, QuickLookPathError> {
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

    let normalized = strip_file_url_prefix(trimmed);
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
    // Check traversal (`..`) and blocked special roots (`/net`, `/Network`, `/dev`)
    // BEFORE `is_absolute()` so security checks stay consistent across Unix and Windows.
    if path
        .components()
        .any(|component| matches!(component, PathComponent::ParentDir))
    {
        return Err(QuickLookPathError::ParentTraversal);
    }
    if is_blocked_special_path(path) {
        return Err(QuickLookPathError::BlockedSpecialPath);
    }
    if !path.is_absolute() {
        return Err(QuickLookPathError::NotAbsolute);
    }
    Ok(path.to_path_buf())
}

/// Validates a candidate local file or directory path before launching macOS
/// Quick Look (`qlmanage -p`).
///
/// MUST be invoked off the AppKit UI thread (performs `symlink_metadata` and
/// `canonicalize`).
///
/// Security invariants:
/// - Rejects empty paths, NUL bytes, control characters, and remote URL schemes.
/// - Strips optional `file://` prefix (including Windows `file:///C:/...`) and expands leading `~/`.
/// - Rejects `..` traversal components and `/net`, `/Network`, and `/dev` special roots.
/// - Requires an absolute path.
/// - Rejects symlinks (other than macOS system roots `/var`, `/tmp`, `/etc`).
/// - Allows only existing regular files or directories (never FIFOs/sockets/devices).
pub fn validate_quicklook_path(raw: &str) -> Result<PathBuf, QuickLookPathError> {
    let path = validate_quicklook_path_syntax(raw)?;
    let meta =
        fs::symlink_metadata(&path).map_err(|_| QuickLookPathError::NotFoundOrUnsupportedType)?;
    let ft = meta.file_type();
    if ft.is_symlink() || has_disallowed_symlink(&path) {
        return Err(QuickLookPathError::DisallowedSymlink);
    }
    if !ft.is_file() && !ft.is_dir() {
        return Err(QuickLookPathError::NotFoundOrUnsupportedType);
    }

    let canonical =
        fs::canonicalize(&path).map_err(|_| QuickLookPathError::NotFoundOrUnsupportedType)?;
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
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use super::{
        QuickLookStateMachine, QuickLookTransition, validate_quicklook_path,
        validate_quicklook_path_syntax,
    };

    const QLMANAGE_BIN: &str = "/usr/bin/qlmanage";
    const QUICKLOOK_QUEUE_CAPACITY: usize = 16;
    const QUICKLOOK_REAP_POLL_INTERVAL: Duration = Duration::from_millis(60);

    pub(crate) type ExternalExitCallback = Arc<dyn Fn() + Send + Sync>;

    enum QuickLookCommand {
        Toggle(String),
        Close,
    }

    struct WorkerState {
        machine: QuickLookStateMachine,
        child: Option<Child>,
        visible: Arc<AtomicBool>,
        ql_pid: Arc<AtomicI32>,
        on_external_exit: Arc<Mutex<Option<ExternalExitCallback>>>,
    }

    impl WorkerState {
        fn terminate_child(&mut self) {
            self.ql_pid.store(0, Ordering::Release);
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }

        fn sync_child_exit(&mut self, notify_external: bool) {
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => {
                        self.child = None;
                        self.ql_pid.store(0, Ordering::Release);
                        let was_visible = self.machine.is_visible();
                        self.machine.mark_exited_externally();
                        self.visible.store(false, Ordering::Release);
                        if notify_external && was_visible {
                            let cb = self
                                .on_external_exit
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .clone();
                            if let Some(callback) = cb {
                                callback();
                            }
                        }
                    }
                    Ok(None) => {}
                }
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
                    let pid = i32::try_from(child.id()).unwrap_or(0);
                    self.ql_pid.store(pid, Ordering::Release);
                    self.visible.store(true, Ordering::Release);
                    self.child = Some(child);
                    true
                }
                Err(_) => {
                    self.ql_pid.store(0, Ordering::Release);
                    self.visible.store(false, Ordering::Release);
                    self.machine.mark_exited_externally();
                    false
                }
            }
        }

        fn handle_command(&mut self, command: QuickLookCommand) {
            self.sync_child_exit(false);
            match command {
                QuickLookCommand::Close => {
                    let _ = self.machine.close();
                    self.terminate_child();
                    self.visible.store(false, Ordering::Release);
                }
                QuickLookCommand::Toggle(raw_path) => {
                    let Ok(canonical) = validate_quicklook_path(&raw_path) else {
                        if self.child.is_none() {
                            self.visible.store(false, Ordering::Release);
                        }
                        return;
                    };
                    match self.machine.toggle(canonical) {
                        QuickLookTransition::Open(path) | QuickLookTransition::Replace(path) => {
                            let _ = self.spawn_preview(&path);
                        }
                        QuickLookTransition::Close => {
                            self.terminate_child();
                            self.visible.store(false, Ordering::Release);
                        }
                        QuickLookTransition::Noop => {
                            if self.child.is_none() {
                                self.visible.store(false, Ordering::Release);
                            }
                        }
                    }
                }
            }
        }
    }

    impl Drop for WorkerState {
        fn drop(&mut self) {
            self.terminate_child();
            self.machine.close();
            self.visible.store(false, Ordering::Release);
        }
    }

    /// Non-blocking, zero-IO-on-UI-thread macOS Quick Look controller owned by
    /// `RenderState`.
    ///
    /// All path `stat`/`canonicalize`, `qlmanage -p` process spawning, and
    /// `kill`+`wait` reaping run strictly on a dedicated bounded background
    /// worker/reaper thread. The AppKit UI thread performs only syntactic
    /// validation, atomic state updates, and non-blocking `try_send`.
    pub(crate) struct QuickLookSlot {
        visible: Arc<AtomicBool>,
        ql_pid: Arc<AtomicI32>,
        stop: Arc<AtomicBool>,
        sender: Mutex<Option<SyncSender<QuickLookCommand>>>,
        on_external_exit: Arc<Mutex<Option<ExternalExitCallback>>>,
        last_requested_raw: RefCell<Option<String>>,
    }

    impl Default for QuickLookSlot {
        fn default() -> Self {
            Self::new()
        }
    }

    impl QuickLookSlot {
        #[must_use]
        pub(crate) fn new() -> Self {
            let visible = Arc::new(AtomicBool::new(false));
            let ql_pid = Arc::new(AtomicI32::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let on_external_exit: Arc<Mutex<Option<ExternalExitCallback>>> =
                Arc::new(Mutex::new(None));
            let (tx, rx) = mpsc::sync_channel::<QuickLookCommand>(QUICKLOOK_QUEUE_CAPACITY);

            let worker_visible = Arc::clone(&visible);
            let worker_pid = Arc::clone(&ql_pid);
            let worker_stop = Arc::clone(&stop);
            let worker_exit_cb = Arc::clone(&on_external_exit);

            let spawned = thread::Builder::new()
                .name("sparkflow-quicklook-worker".to_owned())
                .spawn(move || {
                    let mut state = WorkerState {
                        machine: QuickLookStateMachine::new(),
                        child: None,
                        visible: worker_visible,
                        ql_pid: worker_pid,
                        on_external_exit: worker_exit_cb,
                    };
                    loop {
                        if worker_stop.load(Ordering::Acquire) {
                            break;
                        }
                        if state.child.is_some() {
                            match rx.recv_timeout(QUICKLOOK_REAP_POLL_INTERVAL) {
                                Ok(cmd) => {
                                    if worker_stop.load(Ordering::Acquire) {
                                        break;
                                    }
                                    state.handle_command(cmd);
                                }
                                Err(RecvTimeoutError::Timeout) => {
                                    state.sync_child_exit(true);
                                }
                                Err(RecvTimeoutError::Disconnected) => break,
                            }
                        } else {
                            match rx.recv() {
                                Ok(cmd) => {
                                    if worker_stop.load(Ordering::Acquire) {
                                        break;
                                    }
                                    state.handle_command(cmd);
                                }
                                Err(_) => break,
                            }
                        }
                    }
                });

            let sender = match spawned {
                Ok(_handle) => Some(tx),
                Err(error) => {
                    eprintln!(
                        "sparkflow-platform-macos: failed to spawn quicklook worker: {error}"
                    );
                    None
                }
            };

            Self {
                visible,
                ql_pid,
                stop,
                sender: Mutex::new(sender),
                on_external_exit,
                last_requested_raw: RefCell::new(None),
            }
        }

        /// Registers a callback fired when `qlmanage` exits on its own (e.g.
        /// user closed the preview window), used to restore launcher focus.
        pub(crate) fn set_on_external_exit(&self, callback: Option<ExternalExitCallback>) {
            *self
                .on_external_exit
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = callback;
        }

        /// Returns `true` while a managed Quick Look preview is active or opening.
        /// Pure atomic read: zero syscalls, zero blocking.
        pub(crate) fn is_visible(&self) -> bool {
            let visible = self.visible.load(Ordering::Acquire);
            if !visible {
                self.last_requested_raw.borrow_mut().take();
            }
            visible
        }

        /// Returns the active `qlmanage` child PID if currently running.
        pub(crate) fn active_pid(&self) -> Option<i32> {
            let pid = self.ql_pid.load(Ordering::Acquire);
            (pid > 0).then_some(pid)
        }

        /// Non-blocking close request to the background reaper thread.
        /// Returns `true` if a preview was visible when called.
        pub(crate) fn close(&self) -> bool {
            let was_open = self.visible.swap(false, Ordering::AcqRel);
            self.last_requested_raw.borrow_mut().take();
            self.try_send(QuickLookCommand::Close);
            was_open
        }

        /// Validates `raw_path` syntactically on the UI thread (zero disk I/O)
        /// and sends a non-blocking toggle request to the background worker.
        /// Returns `true` when Quick Look accepted the request; returns `false`
        /// if `raw_path` is syntactically ineligible (allowing Core fallback).
        pub(crate) fn toggle_path(&self, raw_path: &str) -> bool {
            let Ok(parsed) = validate_quicklook_path_syntax(raw_path) else {
                return false;
            };
            let normalized = parsed.to_string_lossy().into_owned();
            let currently_visible = self.visible.load(Ordering::Acquire);
            let same_target = currently_visible
                && self
                    .last_requested_raw
                    .borrow()
                    .as_deref()
                    .is_some_and(|prev| prev == normalized);

            if same_target {
                self.visible.store(false, Ordering::Release);
                self.last_requested_raw.borrow_mut().take();
                self.try_send(QuickLookCommand::Close);
                return true;
            }

            if !self.try_send(QuickLookCommand::Toggle(raw_path.to_owned())) {
                return false;
            }
            *self.last_requested_raw.borrow_mut() = Some(normalized);
            self.visible.store(true, Ordering::Release);
            true
        }

        fn try_send(&self, cmd: QuickLookCommand) -> bool {
            let guard = self
                .sender
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.as_ref().is_some_and(|tx| tx.try_send(cmd).is_ok())
        }
    }

    impl Drop for QuickLookSlot {
        fn drop(&mut self) {
            self.visible.store(false, Ordering::Release);
            self.stop.store(true, Ordering::Release);
            *self
                .on_external_exit
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            let mut guard = self
                .sender
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(tx) = guard.take() {
                let _ = tx.try_send(QuickLookCommand::Close);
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
        #[cfg(unix)]
        assert_eq!(
            validate_quicklook_path("/tmp/definitely-missing-sparkflow-ql-target-99999"),
            Err(QuickLookPathError::NotFoundOrUnsupportedType)
        );
        #[cfg(windows)]
        {
            assert_eq!(
                validate_quicklook_path(r"C:\definitely-missing-sparkflow-ql-target-99999"),
                Err(QuickLookPathError::NotFoundOrUnsupportedType)
            );
            assert_eq!(
                validate_quicklook_path("file:///C:/definitely-missing-sparkflow-ql-target-99999"),
                Err(QuickLookPathError::NotFoundOrUnsupportedType)
            );
        }
        assert_eq!(
            strip_file_url_prefix("file:///C:/Users/demo.txt"),
            "C:/Users/demo.txt"
        );
        assert_eq!(
            strip_file_url_prefix("file:///tmp/demo.txt"),
            "/tmp/demo.txt"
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
        #[cfg(windows)]
        {
            let slash_path = file.to_string_lossy().replace('\\', "/");
            assert!(validate_quicklook_path(&format!("file:///{slash_path}")).is_ok());
        }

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
