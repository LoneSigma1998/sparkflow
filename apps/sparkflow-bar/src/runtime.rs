use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::SystemTime;

use arc_swap::ArcSwap;
use sparkflow_core_kernel::{
    ActionExecutor, ClipboardCapture, ClipboardOutcome, KernelConfig, KernelError, NoopExecutor,
    OsActionExecutor, PermissionChoice, SparkflowKernel,
};
use sparkflow_ui_protocol::{
    Component, Key, KeyboardMode, SemanticNode, ThemeTokens, UiIntent, UiIntentKind,
    UiStateSnapshot,
};

use crate::plugins::WarmPluginBridge;
use crate::runtime_worker::{
    QueuedIntent, SYNC_DISPATCH_TIMEOUT, SharedRuntimeState, WorkerCommand, enqueue_non_blocking,
    resolve_non_plugin_copy_payload, spawn_kernel_worker,
};

/// Immutable state and intent boundary shared by native shells.
///
/// Implementations must keep shell-facing operations free of blocking IO. A shell calls
/// [`BarRuntime::snapshot`] on its render thread and emits intents from event handlers.
pub trait BarRuntime: Send + Sync {
    fn snapshot(&self) -> Arc<UiStateSnapshot>;
    fn dispatch(&self, intent: UiIntent);
    fn dispatch_with_refresh(&self, intent: UiIntent, completion: RuntimeCompletion) {
        self.dispatch(intent);
        completion();
    }
    fn theme(&self) -> ThemeTokens;
    fn dispatch_decision(&self, index: usize) {
        let next = self.snapshot().sequence.saturating_add(1);
        let allowed = index != 3;
        self.dispatch(UiIntent::new(
            next,
            UiIntentKind::PermissionDecision { allowed },
        ));
    }
    fn dispatch_decision_with_refresh(&self, index: usize, completion: RuntimeCompletion) {
        self.dispatch_decision(index);
        completion();
    }
    fn should_hide_after_action(&self) -> bool {
        false
    }
    fn should_hide_for_sequence(&self, _sequence: u64) -> bool {
        self.should_hide_after_action()
    }
    fn consume_open_studio_request(&self) -> bool {
        false
    }
    fn consume_paste_to_frontmost_text(&self) -> Option<String> {
        None
    }
    fn consume_paste_to_frontmost_text_for_sequence(&self, _sequence: u64) -> Option<String> {
        self.consume_paste_to_frontmost_text()
    }
    fn report_paste_delivery_notice(&self, title: String, body: String) {
        self.report_paste_delivery_notice_with_refresh(title, body, None);
    }
    fn report_paste_delivery_notice_with_refresh(
        &self,
        _title: String,
        _body: String,
        completion: Option<RuntimeCompletion>,
    ) {
        if let Some(done) = completion {
            done();
        }
    }
}

pub type RuntimeCompletion = Arc<dyn Fn() + Send + Sync + 'static>;

/// Production adapter for the hot-path launcher shell.
///
/// All `SparkflowKernel` work (search, SQLite queries, directory browsing, clipboard blobs,
/// snippet expansion, plugin execution, and audit writes) runs on a dedicated single-owner
/// background worker thread. The UI thread only performs lock-free `ArcSwap` snapshot reads
/// and non-blocking bounded channel enqueues.
pub struct KernelRuntime {
    kernel: Arc<SparkflowKernel>,
    bridge: Arc<WarmPluginBridge>,
    shared: Arc<SharedRuntimeState>,
    paste_notice_completions: Arc<Mutex<VecDeque<RuntimeCompletion>>>,
    last_refresh_callback: Arc<Mutex<Option<RuntimeCompletion>>>,
    worker_handle: Option<JoinHandle<()>>,
    next_sequence: AtomicU64,
}

impl Drop for KernelRuntime {
    fn drop(&mut self) {
        self.shared.rerun_generation.fetch_add(1, Ordering::AcqRel);
        let cb = {
            let _q = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            self.shared.notify_shutdown();
            self.last_refresh_callback
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
        };
        drop(cb);
        if let Some(handle) = self.worker_handle.take()
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

impl std::fmt::Debug for KernelRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelRuntime")
            .field("kernel", &self.kernel)
            .field("bridge", &self.bridge)
            .finish_non_exhaustive()
    }
}

impl KernelRuntime {
    pub fn open(config: KernelConfig) -> Result<Self, KernelError> {
        let plugins = config.data_dir.join("plugins");
        Self::open_with_plugins_dir(config, plugins)
    }

    pub fn open_with_plugins_dir(
        config: KernelConfig,
        plugins_dir: impl AsRef<Path>,
    ) -> Result<Self, KernelError> {
        Self::open_with_bridge(
            config,
            Arc::new(WarmPluginBridge::from_dir(plugins_dir.as_ref())),
        )
    }

    pub fn open_with_bridge(
        config: KernelConfig,
        bridge: Arc<WarmPluginBridge>,
    ) -> Result<Self, KernelError> {
        let exec: Arc<dyn ActionExecutor> = if config.execute_os_actions {
            Arc::new(OsActionExecutor::new())
        } else {
            Arc::new(NoopExecutor)
        };
        Self::open_with_executor_and_bridge(config, exec, bridge)
    }

    pub fn open_with_executor_and_bridge(
        config: KernelConfig,
        executor: Arc<dyn ActionExecutor>,
        bridge: Arc<WarmPluginBridge>,
    ) -> Result<Self, KernelError> {
        #[cfg(target_os = "windows")]
        verify_windows_system_root_with(
            config.execute_os_actions,
            sparkflow_platform_windows::trusted_roots::system_windows_dir,
            sparkflow_core_kernel::set_verified_windows_system_root,
            sparkflow_core_kernel::verified_windows_system_root,
        )?;
        let kernel = Arc::new(SparkflowKernel::open_with_executor(
            config,
            Arc::clone(&executor),
        )?);
        let initial = kernel.snapshot();
        let initial_seq = initial.sequence;
        let shared = Arc::new(SharedRuntimeState::new(initial));
        let paste_notice_completions = Arc::new(Mutex::new(VecDeque::new()));
        let last_refresh_callback = Arc::new(Mutex::new(None));
        let worker_handle = spawn_kernel_worker(
            Arc::clone(&kernel),
            Arc::clone(&executor),
            Arc::clone(&bridge),
            Arc::clone(&shared),
            Arc::clone(&paste_notice_completions),
            Arc::clone(&last_refresh_callback),
        )?;
        Ok(Self {
            kernel,
            bridge,
            shared,
            paste_notice_completions,
            last_refresh_callback,
            worker_handle: Some(worker_handle),
            next_sequence: AtomicU64::new(initial_seq),
        })
    }

    #[must_use]
    pub fn kernel(&self) -> Arc<SparkflowKernel> {
        Arc::clone(&self.kernel)
    }

    #[must_use]
    pub fn plugin_bridge(&self) -> Arc<WarmPluginBridge> {
        Arc::clone(&self.bridge)
    }

    #[cfg(test)]
    pub(crate) fn max_observed_queue_len(&self) -> usize {
        self.shared.max_observed_queue_len()
    }

    #[cfg(test)]
    pub(crate) fn saturated_drop_count(&self) -> u64 {
        self.shared.saturated_drop_count()
    }

    pub fn ingest_clipboard_capture(
        &self,
        capture: ClipboardCapture,
    ) -> Result<ClipboardOutcome, KernelError> {
        self.ingest_clipboard_capture_at(capture, SystemTime::now())
    }

    pub fn ingest_clipboard_capture_at(
        &self,
        capture: ClipboardCapture,
        now: SystemTime,
    ) -> Result<ClipboardOutcome, KernelError> {
        let (reply_tx, reply_rx) = sync_channel(1);
        enqueue_non_blocking(
            &self.shared,
            WorkerCommand::ClipboardCaptureAt {
                capture,
                now,
                reply: reply_tx,
            },
        );
        reply_rx
            .recv_timeout(SYNC_DISPATCH_TIMEOUT)
            .map_err(|_| KernelError::Poisoned)?
    }

    pub fn enqueue_clipboard_capture(&self, capture: ClipboardCapture) {
        enqueue_non_blocking(&self.shared, WorkerCommand::ClipboardCapture(capture));
    }

    fn accept_sequence(&self, requested: u64) -> Option<u64> {
        let mut cur = self.next_sequence.load(Ordering::Acquire);
        while requested > cur {
            match self.next_sequence.compare_exchange_weak(
                cur,
                requested,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(requested),
                Err(obs) => cur = obs,
            }
        }
        None
    }

    pub(crate) fn alloc_sequence(&self) -> u64 {
        self.next_sequence
            .fetch_max(self.snapshot().sequence, Ordering::AcqRel);
        let mut cur = self.next_sequence.load(Ordering::Acquire);
        loop {
            let next = cur.max(self.snapshot().sequence).saturating_add(1);
            match self.next_sequence.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(obs) => cur = obs,
            }
        }
    }

    fn remember_refresh_callback(&self, completion: &RuntimeCompletion) {
        if let Ok(mut slot) = self.last_refresh_callback.lock() {
            *slot = Some(Arc::clone(completion));
        }
    }
}

impl BarRuntime for KernelRuntime {
    fn snapshot(&self) -> Arc<UiStateSnapshot> {
        self.shared.snapshot.load_full()
    }

    fn dispatch(&self, intent: UiIntent) {
        let Some(sequence) = self.accept_sequence(intent.sequence) else {
            return;
        };
        let (done_tx, done_rx) = sync_channel(1);
        let cmd = WorkerCommand::Intent(QueuedIntent::new(
            UiIntent::new(sequence, intent.kind),
            Arc::new(|| {}),
            Some(done_tx),
        ));
        enqueue_non_blocking(&self.shared, cmd);
        let _ = done_rx.recv_timeout(SYNC_DISPATCH_TIMEOUT);
    }

    fn dispatch_with_refresh(&self, intent: UiIntent, completion: RuntimeCompletion) {
        self.remember_refresh_callback(&completion);
        let Some(sequence) = self.accept_sequence(intent.sequence) else {
            completion();
            return;
        };
        let cmd = WorkerCommand::Intent(QueuedIntent::new(
            UiIntent::new(sequence, intent.kind),
            completion,
            None,
        ));
        enqueue_non_blocking(&self.shared, cmd);
    }

    fn dispatch_decision(&self, index: usize) {
        let sequence = self.alloc_sequence();
        let (done_tx, done_rx) = sync_channel(1);
        enqueue_non_blocking(
            &self.shared,
            WorkerCommand::Confirm {
                choice: decision_choice(index),
                sequence,
                completion: Arc::new(|| {}),
                sync_done: Some(done_tx),
            },
        );
        let _ = done_rx.recv_timeout(SYNC_DISPATCH_TIMEOUT);
    }

    fn dispatch_decision_with_refresh(&self, index: usize, completion: RuntimeCompletion) {
        self.remember_refresh_callback(&completion);
        let sequence = self.alloc_sequence();
        enqueue_non_blocking(
            &self.shared,
            WorkerCommand::Confirm {
                choice: decision_choice(index),
                sequence,
                completion,
                sync_done: None,
            },
        );
    }

    fn theme(&self) -> ThemeTokens {
        self.kernel.theme()
    }

    fn should_hide_after_action(&self) -> bool {
        self.should_hide_for_sequence(self.snapshot().sequence)
    }

    fn should_hide_for_sequence(&self, sequence: u64) -> bool {
        self.shared.should_hide_for_sequence(sequence)
    }

    fn consume_open_studio_request(&self) -> bool {
        self.shared
            .pending_open_studio
            .swap(false, Ordering::AcqRel)
    }

    fn consume_paste_to_frontmost_text(&self) -> Option<String> {
        self.consume_paste_to_frontmost_text_for_sequence(self.snapshot().sequence)
    }

    fn consume_paste_to_frontmost_text_for_sequence(&self, sequence: u64) -> Option<String> {
        self.shared.consume_paste_for_sequence(sequence)
    }

    fn report_paste_delivery_notice(&self, title: String, body: String) {
        self.report_paste_delivery_notice_with_refresh(title, body, None);
    }

    fn report_paste_delivery_notice_with_refresh(
        &self,
        title: String,
        body: String,
        completion: Option<RuntimeCompletion>,
    ) {
        if let Some(done) = completion {
            self.remember_refresh_callback(&done);
            if self.shared.shutting_down.load(Ordering::Acquire) {
                done();
            } else if let Ok(mut queue) = self.paste_notice_completions.lock() {
                if queue.len() >= 16 {
                    queue.pop_front();
                }
                queue.push_back(done);
            }
        }
        enqueue_non_blocking(
            &self.shared,
            WorkerCommand::PasteDeliveryNotice { title, body },
        );
    }
}

/// In-process snapshot adapter used by the native shells before Core is connected.
#[derive(Debug)]
pub struct LocalSnapshotRuntime {
    snapshot: ArcSwap<UiStateSnapshot>,
    latest_sequence: AtomicU64,
    update_lock: Mutex<()>,
}

impl LocalSnapshotRuntime {
    #[must_use]
    pub fn new(snapshot: UiStateSnapshot) -> Self {
        let latest_sequence = snapshot.sequence;
        Self {
            snapshot: ArcSwap::from_pointee(snapshot),
            latest_sequence: AtomicU64::new(latest_sequence),
            update_lock: Mutex::new(()),
        }
    }

    fn update_snapshot(&self, intent: &UiIntent) {
        let _guard = self.update_lock.lock().expect("runtime mutex poisoned");
        if intent.sequence <= self.latest_sequence.load(Ordering::Acquire) {
            return;
        }
        self.latest_sequence
            .store(intent.sequence, Ordering::Release);
        let mut snapshot = (*self.snapshot.load_full()).clone();
        snapshot.sequence = intent.sequence;
        match &intent.kind {
            UiIntentKind::SearchChanged { query } => {
                snapshot.keyboard.search_query = query.clone();
                set_search_query(&mut snapshot.root, query);
            }
            UiIntentKind::Select { index } => {
                let mut bounded = *index;
                update_tree(&mut snapshot.root, &mut |c| {
                    if let Component::List(list) = c {
                        bounded = (*index).min(list.items.len().saturating_sub(1));
                        list.selected_index = bounded;
                    }
                });
                snapshot.keyboard.selected_index = bounded;
            }
            UiIntentKind::KeyPress { key } => {
                let kl = key.trim().to_ascii_lowercase();
                if parse_plugin_copy_key(&kl).is_some_and(|m| m.is_none()) {
                    if let Some((_, text, _)) = resolve_non_plugin_copy_payload(&snapshot) {
                        let preview = truncate_preview(&text, 200);
                        update_tree(&mut snapshot.root, &mut |c| {
                            if let Component::Notice(n) = c {
                                n.body = format!("已复制: {preview}");
                            }
                        });
                    }
                } else if let Some(key) = parse_key(key) {
                    snapshot.keyboard = snapshot.keyboard.reduce(key).state;
                    let query = snapshot.keyboard.search_query.clone();
                    set_search_query(&mut snapshot.root, &query);
                }
            }
            UiIntentKind::PermissionDecision { allowed } => {
                snapshot.keyboard.mode = KeyboardMode::List;
                let msg = if *allowed {
                    "已确认，可继续执行"
                } else {
                    "已拒绝，操作未执行"
                };
                update_tree(&mut snapshot.root, &mut |c| {
                    if let Component::Notice(n) = c {
                        n.body = msg.into();
                    }
                });
            }
            UiIntentKind::Dismiss => snapshot.keyboard.mode = KeyboardMode::List,
            UiIntentKind::Execute { .. }
            | UiIntentKind::OpenPopover { .. }
            | UiIntentKind::OpenStudio { .. }
            | UiIntentKind::CancelExecution { .. } => {}
        }
        self.snapshot.store(Arc::new(snapshot));
    }
}

fn set_search_query(root: &mut SemanticNode, query: &str) {
    update_tree(root, &mut |c| {
        if let Component::SearchField(f) = c {
            f.query = query.to_owned();
        }
    });
}

impl BarRuntime for LocalSnapshotRuntime {
    fn snapshot(&self) -> Arc<UiStateSnapshot> {
        self.snapshot.load_full()
    }
    fn dispatch(&self, intent: UiIntent) {
        self.update_snapshot(&intent);
    }
    fn theme(&self) -> ThemeTokens {
        self.snapshot().capabilities.theme.clone()
    }
}

fn truncate_preview(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

fn update_tree<F: FnMut(&mut Component)>(node: &mut SemanticNode, update: &mut F) {
    update(&mut node.component);
    for child in &mut node.children {
        update_tree(child, update);
    }
}

fn parse_key(value: &str) -> Option<Key> {
    match value.trim().to_ascii_lowercase().as_str() {
        "up" | "arrowup" | "↑" => Some(Key::Up),
        "down" | "arrowdown" | "↓" => Some(Key::Down),
        "enter" | "return" => Some(Key::Enter),
        "shift+enter" | "shiftenter" => Some(Key::ShiftEnter),
        "right" | "arrowright" | "→" => Some(Key::Right),
        "escape" | "esc" => Some(Key::Escape),
        "tab" => Some(Key::Tab),
        _ => None,
    }
}

fn is_primary_mod(token: &str) -> bool {
    matches!(
        token,
        "cmd" | "command" | "super" | "meta" | "ctrl" | "control"
    )
}

pub(crate) fn has_primary_shift_plus(kl: &str, suffix: &str) -> bool {
    let Some(prefix) = kl.strip_suffix(suffix) else {
        return false;
    };
    let mut parts = prefix.split('+');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some("shift"), Some(m), None) | (Some(m), Some("shift"), None) if is_primary_mod(m)
    )
}

#[cfg(any(target_os = "windows", test))]
fn verify_windows_system_root_with<FDir, FSet, FVerify>(
    execute_os_actions: bool,
    discover_dir: FDir,
    register_root: FSet,
    verify_registered: FVerify,
) -> Result<(), KernelError>
where
    FDir: FnOnce() -> Option<std::path::PathBuf>,
    FSet: FnOnce(std::path::PathBuf) -> Result<(), sparkflow_core_kernel::ActionError>,
    FVerify: FnOnce() -> Result<std::path::PathBuf, sparkflow_core_kernel::ActionError>,
{
    let registration_err = match discover_dir() {
        Some(dir) => match register_root(dir) {
            Ok(()) => None,
            Err(err) => {
                eprintln!("sparkflow-bar: failed to register verified Windows system root: {err}");
                Some(err)
            }
        },
        None => {
            let err = sparkflow_core_kernel::ActionError::ExecutionFailed(
                "GetSystemWindowsDirectoryW returned None; refusing unverified Windows system root"
                    .into(),
            );
            eprintln!("sparkflow-bar: {err}");
            Some(err)
        }
    };

    if !execute_os_actions {
        return Ok(());
    }

    if let Some(err) = registration_err {
        return Err(KernelError::Action(err));
    }

    verify_registered().map(|_| ()).map_err(|err| {
        eprintln!("sparkflow-bar: verified Windows system root check failed: {err}");
        KernelError::Action(err)
    })
}

pub(crate) fn is_quicklook_key(kl: &str) -> bool {
    matches!(kl, "⌘p" | "⌘y" | "quicklook" | "quick_look")
        || kl.strip_suffix("+p").is_some_and(is_primary_mod)
        || kl.strip_suffix("+y").is_some_and(is_primary_mod)
}

pub(crate) fn is_open_smart_clipboard_key(kl: &str) -> bool {
    matches!(
        kl,
        "open-smart-clipboard"
            | "smart-clipboard-toggle"
            | "open_smart_clipboard"
            | "smart_clipboard_toggle"
            | "⌘⇧v"
            | "⇧⌘v"
    ) || has_primary_shift_plus(kl, "+v")
}

pub(crate) fn parse_plugin_exec_modifier(kl: &str) -> Option<String> {
    match kl {
        "⌘↩" => return Some("cmd".into()),
        "⌥↩" => return Some("alt".into()),
        "⌃↩" => return Some("ctrl".into()),
        "🌐↩" => return Some("fn".into()),
        _ => {}
    }
    if matches!(kl, "shift+enter" | "shift+return" | "shiftenter") {
        return None;
    }
    let has_enter = kl.ends_with("+enter") || kl.ends_with("+return") || kl.ends_with("+↩");
    if !has_enter {
        return None;
    }
    crate::plugin_merge::normalize_modifier_key(kl)
}

pub(crate) fn parse_plugin_copy_key(kl: &str) -> Option<Option<String>> {
    if matches!(kl, "⇧⌘c" | "⌘⇧c" | "⌘c")
        || has_primary_shift_plus(kl, "+c")
        || kl.strip_suffix("+c").is_some_and(is_primary_mod)
    {
        return Some(None);
    }
    let prefix = kl.strip_suffix("+c")?;
    let norm = crate::plugin_merge::normalize_modifier_key(prefix)?;
    norm.split('+').any(|t| t == "fn").then_some(Some(norm))
}

pub(crate) fn parse_largetype_key(kl: &str) -> Option<Option<String>> {
    if matches!(kl, "largetype" | "large_type" | "⌘l") {
        return Some(None);
    }
    let prefix = kl.strip_suffix("+l")?;
    let norm = crate::plugin_merge::normalize_modifier_key(prefix)?;
    if matches!(norm.as_str(), "cmd" | "ctrl") {
        Some(None)
    } else {
        Some(Some(norm))
    }
}

pub(crate) fn translate_smart_clipboard_chip_key(kl: &str) -> Option<&'static str> {
    match kl {
        "chip:sc-filter-all" => Some("cmd+1"),
        "chip:sc-filter-text" => Some("cmd+2"),
        "chip:sc-filter-image" => Some("cmd+3"),
        "chip:sc-filter-video" => Some("cmd+4"),
        "chip:sc-filter-snippet" => Some("cmd+5"),
        "chip:sc-date-chip" => Some("cmd+d"),
        "chip:sc-semantic-chip" => Some("cmd+k"),
        "ctrl+y" | "control+y" => Some("cmd+y"),
        "cmd+c" | "command+c" | "super+c" | "meta+c" | "ctrl+c" | "control+c" | "⌘c" => {
            Some("shift+cmd+c")
        }
        _ => None,
    }
}

pub(crate) fn decision_choice(index: usize) -> PermissionChoice {
    match index {
        0 => PermissionChoice::AllowOnce,
        1 => PermissionChoice::SessionTtl,
        2 => PermissionChoice::ScopedTrust,
        _ => PermissionChoice::Reject,
    }
}

pub(crate) fn parse_quick_select_index(value: &str) -> Option<usize> {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    let digit = trimmed.strip_prefix('⌘').or_else(|| {
        [
            "cmd+", "command+", "super+", "meta+", "alt+", "option+", "opt+",
        ]
        .iter()
        .find_map(|p| lower.strip_prefix(p))
    })?;
    (digit.len() == 1 && (b'1'..=b'9').contains(&digit.as_bytes()[0]))
        .then(|| usize::from(digit.as_bytes()[0] - b'1'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ScreenshotMode;
    use crate::demo::demo_snapshot;
    use crate::plugins::PluginRegistry;
    use sparkflow_core_kernel::{ActionError, ActionRequest, ExecutionOutcome};
    use sparkflow_ui_protocol::{KeyboardState, UiLimits, validate_snapshot};
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::time::{Duration, Instant};

    fn search(seq: u64, q: &str) -> UiIntent {
        UiIntent::new(seq, UiIntentKind::SearchChanged { query: q.into() })
    }

    fn key(seq: u64, k: &str) -> UiIntent {
        UiIntent::new(seq, UiIntentKind::KeyPress { key: k.into() })
    }

    struct BlockingExecutor {
        delay: Duration,
        started: Arc<AtomicBool>,
    }

    impl ActionExecutor for BlockingExecutor {
        fn execute(&self, _request: &ActionRequest) -> Result<ExecutionOutcome, ActionError> {
            self.started.store(true, Ordering::Release);
            thread::sleep(self.delay);
            Ok(ExecutionOutcome::hidden("slow action done"))
        }
    }

    #[test]
    fn stale_intents_do_not_replace_snapshot() {
        let runtime = LocalSnapshotRuntime::new(demo_snapshot(ScreenshotMode::List));
        runtime.dispatch(search(2, "new"));
        runtime.dispatch(search(1, "old"));
        assert_eq!(runtime.snapshot().sequence, 2);
        assert_eq!(runtime.snapshot().keyboard.search_query, "new");
    }

    #[test]
    fn search_intent_updates_nested_search_component() {
        let runtime = LocalSnapshotRuntime::new(demo_snapshot(ScreenshotMode::List));
        runtime.dispatch(search(1, "clipboard"));
        assert_eq!(
            find_search_query(&runtime.snapshot().root),
            Some("clipboard")
        );
    }

    #[test]
    fn keyboard_intents_use_protocol_reducer() {
        let mut snapshot = demo_snapshot(ScreenshotMode::List);
        snapshot.keyboard = KeyboardState::new(KeyboardMode::List, 4, 0);
        let runtime = LocalSnapshotRuntime::new(snapshot);
        runtime.dispatch(key(1, "down"));
        assert_eq!(runtime.snapshot().keyboard.selected_index, 1);
    }

    #[test]
    fn local_escape_clears_keyboard_and_search_field_queries() {
        let runtime = LocalSnapshotRuntime::new(demo_snapshot(ScreenshotMode::List));
        runtime.dispatch(search(1, "clipboard"));
        runtime.dispatch(key(2, "escape"));
        let snapshot = runtime.snapshot();
        assert!(snapshot.keyboard.search_query.is_empty());
        assert_eq!(find_search_query(&snapshot.root), Some(""));
    }

    #[test]
    fn kernel_runtime_uses_the_real_kernel_snapshot() {
        let data_dir = tempfile::tempdir().expect("tempdir");
        let runtime =
            KernelRuntime::open(KernelConfig::new(data_dir.path())).expect("kernel opens");
        assert_eq!(
            runtime.snapshot().protocol_version,
            sparkflow_ui_protocol::UI_PROTOCOL_VERSION
        );
        runtime.dispatch(search(1, "sqrt(9)"));
        let snapshot = runtime.snapshot();
        assert_eq!(snapshot.sequence, 1);
        assert_eq!(find_metric(&snapshot.root), Some("3"));
    }

    fn wait_for(mut pred: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !pred() {
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn audit_work_is_async_and_calls_completion_after_publish() {
        let data_dir = tempfile::tempdir().expect("tempdir");
        let runtime =
            KernelRuntime::open(KernelConfig::new(data_dir.path())).expect("kernel opens");
        let done = Arc::new(AtomicBool::new(false));
        let marker = Arc::clone(&done);
        runtime.dispatch_with_refresh(
            UiIntent::new(
                1,
                UiIntentKind::Execute {
                    workflow_id: "system.empty_trash".into(),
                },
            ),
            Arc::new(move || marker.store(true, Ordering::Release)),
        );
        wait_for(|| {
            done.load(Ordering::Acquire)
                && runtime.snapshot().keyboard.mode == KeyboardMode::PermissionConfirm
        });
        assert!(done.load(Ordering::Acquire));
        assert_eq!(
            runtime.snapshot().keyboard.mode,
            KeyboardMode::PermissionConfirm
        );
        assert!(!runtime.should_hide_after_action());

        let decision_done = Arc::new(AtomicBool::new(false));
        let decision_marker = Arc::clone(&decision_done);
        let t0 = Instant::now();
        runtime.dispatch_decision_with_refresh(
            3,
            Arc::new(move || decision_marker.store(true, Ordering::Release)),
        );
        assert!(
            t0.elapsed() < Duration::from_millis(20),
            "dispatch_decision_with_refresh must return without blocking"
        );
        wait_for(|| decision_done.load(Ordering::Acquire));
        assert_eq!(runtime.snapshot().keyboard.mode, KeyboardMode::List);
    }

    #[test]
    fn studio_intent_sets_open_studio_and_should_hide_flags() {
        let data_dir = tempfile::tempdir().expect("tempdir");
        let runtime =
            KernelRuntime::open(KernelConfig::new(data_dir.path())).expect("kernel opens");
        let done = Arc::new(AtomicBool::new(false));
        let marker = Arc::clone(&done);
        runtime.dispatch_with_refresh(
            UiIntent::new(
                1,
                UiIntentKind::OpenStudio {
                    workflow_id: "studio:open".into(),
                },
            ),
            Arc::new(move || marker.store(true, Ordering::Release)),
        );
        wait_for(|| done.load(Ordering::Acquire));
        assert!(done.load(Ordering::Acquire));
        assert!(runtime.should_hide_after_action());
        assert!(runtime.consume_open_studio_request());
        assert!(!runtime.consume_open_studio_request());
    }

    #[test]
    fn dispatch_with_refresh_is_non_blocking_while_slow_action_runs_and_publishes_before_completion()
     {
        let data_dir = tempfile::tempdir().expect("tempdir");
        let started = Arc::new(AtomicBool::new(false));
        let executor = Arc::new(BlockingExecutor {
            delay: Duration::from_millis(120),
            started: Arc::clone(&started),
        });
        let bridge = Arc::new(WarmPluginBridge::with_options(
            PluginRegistry::default(),
            1,
            None,
        ));
        let runtime = Arc::new(
            KernelRuntime::open_with_executor_and_bridge(
                KernelConfig::new(data_dir.path()),
                executor,
                bridge,
            )
            .expect("kernel opens"),
        );

        let slow_done = Arc::new(AtomicBool::new(false));
        let slow_marker = Arc::clone(&slow_done);
        let t0 = Instant::now();
        runtime.dispatch_with_refresh(
            UiIntent::new(
                1,
                UiIntentKind::Execute {
                    workflow_id: "text:copy:slow".into(),
                },
            ),
            Arc::new(move || slow_marker.store(true, Ordering::Release)),
        );
        assert!(
            t0.elapsed() < Duration::from_millis(20),
            "dispatch_with_refresh must return immediately without blocking on slow execution"
        );
        wait_for(|| started.load(Ordering::Acquire));

        let search_done = Arc::new(AtomicBool::new(false));
        let observed_seq = Arc::new(AtomicU64::new(0));
        let runtime_ref = Arc::clone(&runtime);
        let search_marker = Arc::clone(&search_done);
        let seq_ref = Arc::clone(&observed_seq);
        let t1 = Instant::now();
        runtime.dispatch_with_refresh(
            search(2, "sqrt(16)"),
            Arc::new(move || {
                seq_ref.store(runtime_ref.snapshot().sequence, Ordering::Release);
                search_marker.store(true, Ordering::Release);
            }),
        );
        assert!(
            t1.elapsed() < Duration::from_millis(20),
            "dispatch_with_refresh must not block even while worker is busy on slow action"
        );
        assert!(
            !search_done.load(Ordering::Acquire),
            "completion must run asynchronously after worker finishes"
        );

        wait_for(|| search_done.load(Ordering::Acquire));
        assert!(slow_done.load(Ordering::Acquire));
        assert_eq!(
            observed_seq.load(Ordering::Acquire),
            2,
            "new ArcSwap snapshot must be published before completion is invoked"
        );
        assert_eq!(find_metric(&runtime.snapshot().root), Some("4"));
    }

    #[test]
    fn rapid_search_burst_coalesces_stale_sequences_and_never_regresses() {
        let data_dir = tempfile::tempdir().expect("tempdir");
        let started = Arc::new(AtomicBool::new(false));
        let executor = Arc::new(BlockingExecutor {
            delay: Duration::from_millis(80),
            started: Arc::clone(&started),
        });
        let bridge = Arc::new(WarmPluginBridge::with_options(
            PluginRegistry::default(),
            1,
            None,
        ));
        let runtime = KernelRuntime::open_with_executor_and_bridge(
            KernelConfig::new(data_dir.path()),
            executor,
            bridge,
        )
        .expect("kernel opens");

        // Occupy the worker briefly so a burst of 120 searches queues up (exceeding capacity 64).
        runtime.dispatch_with_refresh(
            UiIntent::new(
                1,
                UiIntentKind::Execute {
                    workflow_id: "text:copy:hold".into(),
                },
            ),
            Arc::new(|| {}),
        );
        wait_for(|| started.load(Ordering::Acquire));

        let completions = Arc::new(AtomicUsize::new(0));
        let burst_start = Instant::now();
        for seq in 2..=121u64 {
            let counter = Arc::clone(&completions);
            let query = if seq == 121 {
                "sqrt(81)".to_owned()
            } else {
                format!("sqrt({seq})")
            };
            runtime.dispatch_with_refresh(
                search(seq, &query),
                Arc::new(move || {
                    counter.fetch_add(1, Ordering::AcqRel);
                }),
            );
        }
        assert!(
            burst_start.elapsed() < Duration::from_millis(50),
            "120 rapid non-blocking dispatches must never stall the UI thread"
        );

        // Send a stale sequence after the burst and ensure it is rejected immediately.
        runtime.dispatch_with_refresh(search(50, "sqrt(25)"), Arc::new(|| {}));

        wait_for(|| runtime.snapshot().sequence == 121);
        let final_snap = runtime.snapshot();
        assert_eq!(final_snap.sequence, 121);
        assert_eq!(final_snap.keyboard.search_query, "sqrt(81)");
        assert_eq!(find_metric(&final_snap.root), Some("9"));
        assert!(
            completions.load(Ordering::Acquire) < 20,
            "coalescing must drop superseded SearchChanged intents instead of running all 120 (got {})",
            completions.load(Ordering::Acquire)
        );
    }

    #[test]
    fn snapshot_is_lock_free_and_always_valid_under_concurrent_updates() {
        let data_dir = tempfile::tempdir().expect("tempdir");
        let runtime = Arc::new(
            KernelRuntime::open(KernelConfig::new(data_dir.path())).expect("kernel opens"),
        );
        let stop = Arc::new(AtomicBool::new(false));
        let reader_rt = Arc::clone(&runtime);
        let reader_stop = Arc::clone(&stop);
        let reader = thread::spawn(move || {
            let mut max_seen = 0u64;
            let mut reads = 0usize;
            while !reader_stop.load(Ordering::Acquire) || reads < 64 {
                let snap = reader_rt.snapshot();
                assert!(
                    snap.sequence >= max_seen,
                    "published snapshot sequence regressed from {max_seen} to {}",
                    snap.sequence
                );
                max_seen = snap.sequence;
                validate_snapshot(&snap, &UiLimits::default()).expect("snapshot remains valid");
                reads += 1;
            }
            reads
        });

        for seq in 1..=25u64 {
            runtime.dispatch_with_refresh(
                search(seq, &format!("sqrt({})", seq * seq)),
                Arc::new(|| {}),
            );
        }
        wait_for(|| runtime.snapshot().sequence == 25);
        stop.store(true, Ordering::Release);
        let total_reads = reader.join().expect("reader thread finishes");
        assert!(total_reads >= 64);
    }

    #[test]
    fn drop_shuts_down_worker_thread_cleanly() {
        let data_dir = tempfile::tempdir().expect("tempdir");
        let mut runtime =
            KernelRuntime::open(KernelConfig::new(data_dir.path())).expect("kernel opens");
        runtime.dispatch(search(1, "sqrt(4)"));
        assert_eq!(runtime.snapshot().sequence, 1);

        // Take handle to observe deterministic worker exit on drop of channel + shutdown flag.
        let handle = runtime
            .worker_handle
            .take()
            .expect("worker handle must be present");
        let drop_start = Instant::now();
        drop(runtime);
        handle
            .join()
            .expect("background worker thread must exit cleanly without panicking");
        assert!(
            drop_start.elapsed() < Duration::from_secs(3),
            "worker thread shutdown should complete promptly"
        );
    }

    #[test]
    fn parses_alfred_v2_fn_chords_copy_and_largetype_shortcuts() {
        assert_eq!(
            parse_plugin_exec_modifier("fn+enter").as_deref(),
            Some("fn")
        );
        assert_eq!(
            parse_plugin_exec_modifier("fn+return").as_deref(),
            Some("fn")
        );
        assert_eq!(
            parse_plugin_exec_modifier("fn+shift+enter").as_deref(),
            Some("fn+shift")
        );
        assert_eq!(
            parse_plugin_exec_modifier("shift+cmd+enter").as_deref(),
            Some("cmd+shift")
        );
        assert_eq!(
            parse_plugin_exec_modifier("cmd+shift+enter").as_deref(),
            Some("cmd+shift")
        );
        assert_eq!(
            parse_plugin_exec_modifier("ctrl+shift+enter").as_deref(),
            Some("ctrl+shift")
        );
        assert_eq!(
            parse_plugin_exec_modifier("alt+cmd+enter").as_deref(),
            Some("alt+cmd")
        );
        assert_eq!(
            parse_plugin_exec_modifier("alt+ctrl+enter").as_deref(),
            Some("alt+ctrl")
        );
        assert_eq!(parse_plugin_exec_modifier("shift+enter"), None);
        assert_eq!(parse_plugin_copy_key("cmd+c"), Some(None));
        assert_eq!(parse_plugin_copy_key("ctrl+c"), Some(None));
        assert_eq!(parse_plugin_copy_key("shift+cmd+c"), Some(None));
        assert_eq!(parse_plugin_copy_key("fn+c"), Some(Some("fn".into())));
        assert!(is_quicklook_key("cmd+y"));
        assert!(is_quicklook_key("ctrl+y"));
        assert!(is_quicklook_key("ctrl+p"));
        assert_eq!(parse_largetype_key("cmd+l"), Some(None));
        assert_eq!(parse_largetype_key("ctrl+l"), Some(None));
        assert_eq!(parse_largetype_key("largetype"), Some(None));
        assert_eq!(parse_largetype_key("fn+l"), Some(Some("fn".into())));
        assert_eq!(parse_largetype_key("l"), None);
        assert_eq!(translate_smart_clipboard_chip_key("ctrl+y"), Some("cmd+y"));
        assert_eq!(
            translate_smart_clipboard_chip_key("cmd+c"),
            Some("shift+cmd+c")
        );
        assert_eq!(
            translate_smart_clipboard_chip_key("ctrl+c"),
            Some("shift+cmd+c")
        );
        assert_eq!(parse_quick_select_index("cmd+1"), Some(0));
        assert_eq!(parse_quick_select_index("alt+2"), Some(1));
        assert_eq!(parse_quick_select_index("⌘3"), Some(2));
        assert_eq!(parse_quick_select_index("ctrl+1"), None);
        assert_eq!(parse_quick_select_index("ctrl+5"), None);

        let demo_rt = LocalSnapshotRuntime::new(demo_snapshot(ScreenshotMode::Calc));
        demo_rt.dispatch(key(1, "cmd+c"));
        assert!(!demo_rt.should_hide_after_action());
        assert_eq!(demo_rt.snapshot().sequence, 1);
        demo_rt.dispatch(key(2, "shift+cmd+c"));
        assert!(!demo_rt.should_hide_after_action());
        assert_eq!(demo_rt.snapshot().sequence, 2);
    }

    #[test]
    fn windows_system_root_registration_fails_closed_when_os_actions_enabled() {
        use std::path::PathBuf;

        // Missing directory fails closed when execute_os_actions=true.
        assert!(
            verify_windows_system_root_with(
                true,
                || None,
                |_| Ok(()),
                || Ok(PathBuf::from(r"C:\Windows")),
            )
            .is_err()
        );

        // Registration error fails closed when execute_os_actions=true.
        assert!(
            verify_windows_system_root_with(
                true,
                || Some(PathBuf::from(r"C:\Windows")),
                |_| Err(ActionError::ExecutionFailed("invalid root".into())),
                || Ok(PathBuf::from(r"C:\Windows")),
            )
            .is_err()
        );

        // Post-registration verification failure fails closed when execute_os_actions=true.
        assert!(
            verify_windows_system_root_with(
                true,
                || Some(PathBuf::from(r"C:\Windows")),
                |_| Ok(()),
                || Err(ActionError::ExecutionFailed("unverified".into())),
            )
            .is_err()
        );

        // Succeeds only when discovery, registration, and verification all pass.
        let win = || PathBuf::from(r"C:\Windows");
        assert!(
            verify_windows_system_root_with(true, || Some(win()), |_| Ok(()), || Ok(win())).is_ok()
        );

        // Non-OS-action test mode logs but does not fail closed.
        assert!(
            verify_windows_system_root_with(
                false,
                || None,
                |_| Ok(()),
                || Err(ActionError::ExecutionFailed("unverified".into())),
            )
            .is_ok()
        );
    }

    fn find_metric(node: &SemanticNode) -> Option<&str> {
        if let Component::Metric(metric) = &node.component {
            return Some(metric.value.as_str());
        }
        node.children.iter().find_map(find_metric)
    }

    fn find_search_query(node: &SemanticNode) -> Option<&str> {
        if let Component::SearchField(search) = &node.component {
            return Some(search.query.as_str());
        }
        node.children.iter().find_map(find_search_query)
    }
}
