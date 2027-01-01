use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;

use arc_swap::ArcSwap;
use sparkflow_core_kernel::{KernelConfig, KernelError, PermissionChoice, SparkflowKernel};

use sparkflow_ui_protocol::{
    Component, Key, KeyboardMode, SemanticNode, ThemeTokens, UiIntent, UiIntentKind,
    UiStateSnapshot,
};

/// Immutable state and intent boundary shared by native shells.
///
/// Implementations must keep shell-facing operations free of blocking IO.  A shell calls
/// [`BarRuntime::snapshot`] on its render thread and emits intents from event handlers.
pub trait BarRuntime: Send + Sync {
    /// Returns the latest immutable state using an atomic reference-counted handle.
    fn snapshot(&self) -> Arc<UiStateSnapshot>;

    /// Sends an intent to the runtime.  Stale sequence numbers are ignored.
    fn dispatch(&self, intent: UiIntent);

    /// Dispatches an intent and invokes `completion` after asynchronous work has published
    /// its snapshot. Native shells use this hook to schedule a main-thread repaint.
    fn dispatch_with_refresh(&self, intent: UiIntent, completion: RuntimeCompletion) {
        self.dispatch(intent);
        completion();
    }

    /// Returns the token-only theme used by the current snapshot.
    fn theme(&self) -> ThemeTokens;

    /// Dispatches one of the four permission choices exposed by confirmation cards.
    fn dispatch_decision(&self, index: usize) {
        self.dispatch(UiIntent::new(
            self.snapshot().sequence.saturating_add(1),
            UiIntentKind::PermissionDecision {
                allowed: index != 3,
            },
        ));
    }

    /// Dispatches a permission choice and invokes `completion` after the decision is settled.
    fn dispatch_decision_with_refresh(&self, index: usize, completion: RuntimeCompletion) {
        self.dispatch_decision(index);
        completion();
    }
}

pub type RuntimeCompletion = Arc<dyn Fn() + Send + Sync + 'static>;

/// Production adapter for the in-process hot-path kernel.
///
/// The native shell only performs an atomic snapshot load. Pure reducer/search
/// transitions stay synchronous, while audit-bearing work is isolated on one
/// bounded worker and reports completion through a shell-owned callback.
pub struct KernelRuntime {
    kernel: Arc<SparkflowKernel>,
    work: SyncSender<KernelWork>,
    next_sequence: AtomicU64,
}

struct KernelWork {
    operation: KernelOperation,
    completion: RuntimeCompletion,
}

enum KernelOperation {
    Intent(UiIntent),
    Confirm(PermissionChoice, u64),
}

impl std::fmt::Debug for KernelRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KernelRuntime")
            .field("kernel", &self.kernel)
            .finish_non_exhaustive()
    }
}

impl KernelRuntime {
    pub fn open(config: KernelConfig) -> Result<Self, KernelError> {
        let kernel = Arc::new(SparkflowKernel::open(config)?);
        let initial_sequence = kernel.snapshot().sequence;
        let (work, receiver) = sync_channel::<KernelWork>(64);
        let worker_kernel = Arc::clone(&kernel);
        thread::Builder::new()
            .name("sparkflow-kernel-audit-worker".into())
            .spawn(move || {
                while let Ok(work) = receiver.recv() {
                    match work.operation {
                        KernelOperation::Intent(intent) => {
                            let _ = worker_kernel.dispatch(intent);
                        }
                        KernelOperation::Confirm(choice, sequence) => {
                            let _ = worker_kernel.confirm_pending(sequence, choice);
                        }
                    }
                    (work.completion)();
                }
            })
            .map_err(KernelError::Io)?;
        Ok(Self {
            kernel,
            work,
            next_sequence: AtomicU64::new(initial_sequence),
        })
    }

    #[must_use]
    pub fn kernel(&self) -> Arc<SparkflowKernel> {
        Arc::clone(&self.kernel)
    }

    fn sequence(&self, requested: u64) -> u64 {
        let current = self.next_sequence.load(Ordering::Acquire);
        let next = requested.max(current.saturating_add(1));
        self.next_sequence.store(next, Ordering::Release);
        next
    }

    fn selected_workflow_id(snapshot: &UiStateSnapshot) -> String {
        let mut rows = Vec::new();
        collect_list_items(&snapshot.root, &mut rows);
        rows.get(snapshot.keyboard.selected_index)
            .map(|(_, id)| id.clone())
            .unwrap_or_else(|| "daily_workflow".into())
    }
}

impl BarRuntime for KernelRuntime {
    fn snapshot(&self) -> Arc<UiStateSnapshot> {
        self.kernel.snapshot()
    }

    fn dispatch(&self, intent: UiIntent) {
        self.dispatch_with_refresh(intent, Arc::new(|| {}));
    }

    fn dispatch_with_refresh(&self, intent: UiIntent, completion: RuntimeCompletion) {
        let snapshot = self.kernel.snapshot();
        let sequence = self.sequence(intent.sequence);
        match intent.kind {
            UiIntentKind::KeyPress { ref key }
                if key.eq_ignore_ascii_case("enter")
                    && snapshot.keyboard.mode == KeyboardMode::List =>
            {
                self.enqueue(
                    KernelOperation::Intent(UiIntent::new(
                        sequence,
                        UiIntentKind::Execute {
                            workflow_id: Self::selected_workflow_id(&snapshot),
                        },
                    )),
                    completion,
                );
            }
            UiIntentKind::KeyPress { ref key }
                if key.eq_ignore_ascii_case("enter")
                    && snapshot.keyboard.mode == KeyboardMode::PermissionConfirm =>
            {
                self.enqueue(
                    KernelOperation::Confirm(
                        decision_choice(snapshot.keyboard.decision_index),
                        sequence,
                    ),
                    completion,
                );
            }
            UiIntentKind::KeyPress { ref key }
                if key.eq_ignore_ascii_case("escape")
                    && snapshot.keyboard.mode == KeyboardMode::PermissionConfirm =>
            {
                self.enqueue(
                    KernelOperation::Confirm(PermissionChoice::Reject, sequence),
                    completion,
                );
            }
            UiIntentKind::PermissionDecision { .. }
            | UiIntentKind::CancelExecution { .. }
            | UiIntentKind::Execute { .. } => {
                self.enqueue(
                    KernelOperation::Intent(UiIntent::new(sequence, intent.kind)),
                    completion,
                );
            }
            kind => {
                let _ = self.kernel.dispatch(UiIntent::new(sequence, kind));
                completion();
            }
        }
    }

    fn dispatch_decision(&self, index: usize) {
        self.dispatch_decision_with_refresh(index, Arc::new(|| {}));
    }

    fn dispatch_decision_with_refresh(&self, index: usize, completion: RuntimeCompletion) {
        let sequence = self.sequence(self.snapshot().sequence.saturating_add(1));
        self.enqueue(
            KernelOperation::Confirm(decision_choice(index), sequence),
            completion,
        );
    }

    fn theme(&self) -> ThemeTokens {
        self.kernel.theme()
    }
}

impl KernelRuntime {
    fn enqueue(&self, operation: KernelOperation, completion: RuntimeCompletion) {
        if let Err(error) = self.work.try_send(KernelWork {
            operation,
            completion,
        }) {
            // The bounded queue is fail-fast. Still wake the shell so it can observe the
            // unchanged snapshot and remain responsive to the next user action.
            let work = match error {
                std::sync::mpsc::TrySendError::Full(work)
                | std::sync::mpsc::TrySendError::Disconnected(work) => work,
            };
            (work.completion)();
        }
    }
}

fn decision_choice(index: usize) -> PermissionChoice {
    match index {
        0 => PermissionChoice::AllowOnce,
        1 => PermissionChoice::SessionTtl,
        2 => PermissionChoice::ScopedTrust,
        _ => PermissionChoice::Reject,
    }
}

fn collect_list_items(node: &SemanticNode, rows: &mut Vec<(String, String)>) {
    if let Component::ListItem(item) = &node.component {
        rows.push((item.title.clone(), node.id.clone()));
    }
    for child in &node.children {
        collect_list_items(child, rows);
    }
}

#[derive(Debug)]
struct RuntimeState {
    snapshot: ArcSwap<UiStateSnapshot>,
    latest_sequence: AtomicU64,
    update_lock: Mutex<()>,
}

/// In-process snapshot adapter used by the native shells before Core is connected.
#[derive(Debug)]
pub struct LocalSnapshotRuntime {
    state: RuntimeState,
}

impl LocalSnapshotRuntime {
    #[must_use]
    pub fn new(snapshot: UiStateSnapshot) -> Self {
        let latest_sequence = snapshot.sequence;
        Self {
            state: RuntimeState {
                snapshot: ArcSwap::from_pointee(snapshot),
                latest_sequence: AtomicU64::new(latest_sequence),
                update_lock: Mutex::new(()),
            },
        }
    }

    fn update_snapshot(&self, intent: &UiIntent) {
        let _guard = self
            .state
            .update_lock
            .lock()
            .expect("runtime mutex poisoned");
        let latest = self.state.latest_sequence.load(Ordering::Acquire);
        if intent.sequence <= latest {
            return;
        }
        self.state
            .latest_sequence
            .store(intent.sequence, Ordering::Release);
        let mut snapshot = (*self.state.snapshot.load_full()).clone();
        snapshot.sequence = intent.sequence;
        match &intent.kind {
            UiIntentKind::SearchChanged { query } => {
                snapshot.keyboard.search_query = query.clone();
                let mut apply = |component: &mut Component| {
                    if let Component::SearchField(field) = component {
                        field.query = query.clone();
                    }
                };
                update_tree(&mut snapshot.root, &mut apply);
            }
            UiIntentKind::Select { index } => {
                let mut bounded_index = *index;
                let mut apply = |component: &mut Component| {
                    if let Component::List(list) = component {
                        bounded_index = (*index).min(list.items.len().saturating_sub(1));
                        list.selected_index = bounded_index;
                    }
                };
                update_tree(&mut snapshot.root, &mut apply);
                snapshot.keyboard.selected_index = bounded_index;
            }
            UiIntentKind::KeyPress { key } => {
                if let Some(key) = parse_key(key) {
                    let transition = snapshot.keyboard.reduce(key);
                    snapshot.keyboard = transition.state;
                    let query = snapshot.keyboard.search_query.clone();
                    let mut apply = |component: &mut Component| {
                        if let Component::SearchField(field) = component {
                            field.query = query.clone();
                        }
                    };
                    update_tree(&mut snapshot.root, &mut apply);
                }
            }
            UiIntentKind::PermissionDecision { allowed } => {
                snapshot.keyboard.mode = KeyboardMode::List;
                let mut apply = |component: &mut Component| {
                    if let Component::Notice(notice) = component {
                        notice.body = if *allowed {
                            "已确认，可继续执行".into()
                        } else {
                            "已拒绝，操作未执行".into()
                        };
                    }
                };
                update_tree(&mut snapshot.root, &mut apply);
            }
            UiIntentKind::Dismiss => snapshot.keyboard.mode = KeyboardMode::List,
            UiIntentKind::Execute { .. }
            | UiIntentKind::OpenPopover { .. }
            | UiIntentKind::OpenStudio { .. }
            | UiIntentKind::CancelExecution { .. } => {}
        }
        self.state.snapshot.store(Arc::new(snapshot));
    }
}

impl BarRuntime for LocalSnapshotRuntime {
    fn snapshot(&self) -> Arc<UiStateSnapshot> {
        self.state.snapshot.load_full()
    }

    fn dispatch(&self, intent: UiIntent) {
        self.update_snapshot(&intent);
    }

    fn dispatch_decision(&self, index: usize) {
        self.dispatch(UiIntent::new(
            self.snapshot().sequence.saturating_add(1),
            UiIntentKind::PermissionDecision {
                allowed: index != 3,
            },
        ));
    }

    fn theme(&self) -> ThemeTokens {
        self.snapshot().capabilities.theme.clone()
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ScreenshotMode;
    use crate::demo::demo_snapshot;
    use sparkflow_ui_protocol::KeyboardState;

    #[test]
    fn stale_intents_do_not_replace_snapshot() {
        let runtime = LocalSnapshotRuntime::new(demo_snapshot(ScreenshotMode::List));
        runtime.dispatch(UiIntent::new(
            2,
            UiIntentKind::SearchChanged {
                query: "new".into(),
            },
        ));
        runtime.dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "old".into(),
            },
        ));
        assert_eq!(runtime.snapshot().sequence, 2);
        assert_eq!(runtime.snapshot().keyboard.search_query, "new");
    }

    #[test]
    fn search_intent_updates_nested_search_component() {
        let runtime = LocalSnapshotRuntime::new(demo_snapshot(ScreenshotMode::List));
        runtime.dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "clipboard".into(),
            },
        ));
        let snapshot = runtime.snapshot();
        let search = snapshot
            .root
            .children
            .iter()
            .find_map(|child| match &child.component {
                Component::SearchField(field) => Some(field),
                _ => None,
            })
            .expect("demo includes search");
        assert_eq!(search.query, "clipboard");
    }

    #[test]
    fn keyboard_intents_use_protocol_reducer() {
        let mut snapshot = demo_snapshot(ScreenshotMode::List);
        snapshot.keyboard = KeyboardState::new(KeyboardMode::List, 4, 0);
        let runtime = LocalSnapshotRuntime::new(snapshot);
        runtime.dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress { key: "down".into() },
        ));
        assert_eq!(runtime.snapshot().keyboard.selected_index, 1);
    }

    #[test]
    fn local_escape_clears_keyboard_and_search_field_queries() {
        let runtime = LocalSnapshotRuntime::new(demo_snapshot(ScreenshotMode::List));
        runtime.dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "clipboard".into(),
            },
        ));
        runtime.dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "escape".into(),
            },
        ));
        let snapshot = runtime.snapshot();
        assert!(snapshot.keyboard.search_query.is_empty());
        assert_eq!(find_search_query(&snapshot.root), Some(""));
    }

    #[test]
    fn kernel_runtime_uses_the_real_kernel_snapshot() {
        let data_dir = std::env::temp_dir().join(format!(
            "sparkflow-bar-kernel-runtime-{}",
            std::process::id()
        ));
        let runtime = KernelRuntime::open(KernelConfig::new(&data_dir)).expect("kernel opens");
        let initial = runtime.snapshot();
        assert_eq!(
            initial.protocol_version,
            sparkflow_ui_protocol::UI_PROTOCOL_VERSION
        );
        runtime.dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "sqrt(9)".into(),
            },
        ));
        let snapshot = runtime.snapshot();
        assert_eq!(snapshot.sequence, 1);
        assert_eq!(find_metric(&snapshot.root), Some("3"));
        drop(runtime);
        let _ = std::fs::remove_dir_all(data_dir);
    }

    #[test]
    fn audit_work_is_async_and_calls_completion_after_publish() {
        use std::sync::atomic::AtomicBool;
        use std::time::{Duration, Instant};

        let data_dir =
            std::env::temp_dir().join(format!("sparkflow-bar-kernel-async-{}", std::process::id()));
        let runtime = KernelRuntime::open(KernelConfig::new(&data_dir)).expect("kernel opens");
        let completed = Arc::new(AtomicBool::new(false));
        let marker = Arc::clone(&completed);
        runtime.dispatch_with_refresh(
            UiIntent::new(
                1,
                UiIntentKind::Execute {
                    workflow_id: "system.empty_trash".into(),
                },
            ),
            Arc::new(move || marker.store(true, Ordering::Release)),
        );
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline
            && (!completed.load(Ordering::Acquire)
                || runtime.snapshot().keyboard.mode != KeyboardMode::PermissionConfirm)
        {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(completed.load(Ordering::Acquire));
        assert_eq!(
            runtime.snapshot().keyboard.mode,
            KeyboardMode::PermissionConfirm
        );
        drop(runtime);
        let _ = std::fs::remove_dir_all(data_dir);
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
