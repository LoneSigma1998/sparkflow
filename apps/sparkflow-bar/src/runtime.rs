use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;

use arc_swap::ArcSwap;
use sparkflow_core_kernel::{
    ActionExecutor, ExecutionOutcome, KernelConfig, KernelError, PermissionChoice, SparkflowKernel,
};
use sparkflow_core_search::SearchItem;
use sparkflow_ui_protocol::{
    Component, Key, KeyboardMode, SemanticNode, ThemeTokens, UiIntent, UiIntentKind,
    UiStateSnapshot,
};

use crate::plugin_merge::{
    PluginExecutionPlan, collect_result_items, count_result_items, deduplicate_plugin_items,
    merge_plugin_items, resolve_plugin_execution,
};
use crate::plugins::WarmPluginBridge;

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

    /// Returns whether the latest completed action requests hiding the launcher panel.
    fn should_hide_after_action(&self) -> bool {
        false
    }

    /// Consumes a pending request to launch Sparkflow Studio on demand.
    fn consume_open_studio_request(&self) -> bool {
        false
    }
}

pub type RuntimeCompletion = Arc<dyn Fn() + Send + Sync + 'static>;

/// Production adapter for the in-process hot-path kernel with asynchronous warm-path
/// plugin merging.
///
/// The native shell only performs an atomic snapshot load. Pure reducer/search
/// transitions stay synchronous, warm plugin queries run asynchronously inside
/// [`WarmPluginBridge`], and audit-bearing work is isolated on one bounded worker.
pub struct KernelRuntime {
    kernel: Arc<SparkflowKernel>,
    bridge: Arc<WarmPluginBridge>,
    overlay: Arc<PluginOverlay>,
    work: SyncSender<KernelWork>,
    next_sequence: AtomicU64,
}

struct PluginOverlay {
    snapshot: ArcSwap<UiStateSnapshot>,
    has_overlay: AtomicBool,
    pending_hide: AtomicBool,
    pending_open_studio: AtomicBool,
    lock: Mutex<OverlayState>,
}

struct OverlayState {
    active_search_sequence: Option<u64>,
    published_sequence: u64,
    local_count: usize,
    selected_index: usize,
    plugin_items: Vec<SearchItem>,
}

impl PluginOverlay {
    fn new(initial: Arc<UiStateSnapshot>) -> Self {
        let published_sequence = initial.sequence;
        let local_count = count_result_items(&initial);
        let selected_index = initial.keyboard.selected_index;
        Self {
            snapshot: ArcSwap::from(initial),
            has_overlay: AtomicBool::new(false),
            pending_hide: AtomicBool::new(false),
            pending_open_studio: AtomicBool::new(false),
            lock: Mutex::new(OverlayState {
                active_search_sequence: None,
                published_sequence,
                local_count,
                selected_index,
                plugin_items: Vec::new(),
            }),
        }
    }

    fn sync_outcome(&self, outcome: Option<ExecutionOutcome>) {
        match outcome {
            Some(outcome) => {
                self.pending_hide
                    .store(outcome.should_hide_panel, Ordering::Release);
                if outcome.open_studio {
                    self.pending_open_studio.store(true, Ordering::Release);
                }
            }
            None => {
                self.pending_hide.store(false, Ordering::Release);
            }
        }
    }

    fn reset_from_kernel(
        &self,
        kernel: &SparkflowKernel,
        active_search_sequence: Option<u64>,
        sequence: u64,
    ) {
        let snapshot = kernel.snapshot();
        if let Ok(mut state) = self.lock.lock() {
            state.active_search_sequence = active_search_sequence;
            state.published_sequence = state
                .published_sequence
                .max(sequence.max(snapshot.sequence));
            state.local_count = count_result_items(&snapshot);
            state.selected_index = snapshot.keyboard.selected_index;
            state.plugin_items.clear();
            self.has_overlay.store(false, Ordering::Release);
            self.snapshot.store(snapshot);
        }
    }

    fn find_plugin_item(&self, workflow_id: &str) -> Option<SearchItem> {
        self.lock.lock().ok().and_then(|state| {
            state
                .plugin_items
                .iter()
                .find(|item| item.id == workflow_id)
                .cloned()
        })
    }
}

struct KernelWork {
    operation: KernelOperation,
    completion: RuntimeCompletion,
}

enum KernelOperation {
    Intent(UiIntent),
    Confirm(PermissionChoice, u64),
    PluginExecute {
        sequence: u64,
        plan: PluginExecutionPlan,
    },
}

impl std::fmt::Debug for KernelRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KernelRuntime")
            .field("kernel", &self.kernel)
            .field("bridge", &self.bridge)
            .finish_non_exhaustive()
    }
}

impl KernelRuntime {
    /// Opens the kernel with default `<data_dir>/plugins` warm-path discovery.
    pub fn open(config: KernelConfig) -> Result<Self, KernelError> {
        let plugins_dir = config.data_dir.join("plugins");
        Self::open_with_plugins_dir(config, plugins_dir)
    }

    /// Opens the kernel and scans `plugins_dir` for warm-path plugins.
    pub fn open_with_plugins_dir(
        config: KernelConfig,
        plugins_dir: impl AsRef<Path>,
    ) -> Result<Self, KernelError> {
        let bridge = Arc::new(WarmPluginBridge::from_dir(plugins_dir.as_ref()));
        Self::open_with_bridge(config, bridge)
    }

    /// Opens the kernel wired to a caller-supplied [`WarmPluginBridge`].
    pub fn open_with_bridge(
        config: KernelConfig,
        bridge: Arc<WarmPluginBridge>,
    ) -> Result<Self, KernelError> {
        let kernel = Arc::new(SparkflowKernel::open(config)?);
        Self::from_parts(kernel, bridge)
    }

    /// Opens the kernel with an explicit [`ActionExecutor`] and [`WarmPluginBridge`].
    pub fn open_with_executor_and_bridge(
        config: KernelConfig,
        executor: Arc<dyn ActionExecutor>,
        bridge: Arc<WarmPluginBridge>,
    ) -> Result<Self, KernelError> {
        let kernel = Arc::new(SparkflowKernel::open_with_executor(config, executor)?);
        Self::from_parts(kernel, bridge)
    }

    fn from_parts(
        kernel: Arc<SparkflowKernel>,
        bridge: Arc<WarmPluginBridge>,
    ) -> Result<Self, KernelError> {
        let initial_snapshot = kernel.snapshot();
        let initial_sequence = initial_snapshot.sequence;
        let overlay = Arc::new(PluginOverlay::new(initial_snapshot));
        let (work, receiver) = sync_channel::<KernelWork>(64);
        let worker_kernel = Arc::clone(&kernel);
        let worker_overlay = Arc::clone(&overlay);
        thread::Builder::new()
            .name("sparkflow-kernel-audit-worker".into())
            .spawn(move || {
                while let Ok(work) = receiver.recv() {
                    match work.operation {
                        KernelOperation::Intent(intent) => {
                            let seq = intent.sequence;
                            let _ = worker_kernel.dispatch(intent);
                            worker_overlay.reset_from_kernel(&worker_kernel, None, seq);
                            worker_overlay.sync_outcome(worker_kernel.last_outcome());
                        }
                        KernelOperation::Confirm(choice, sequence) => {
                            let _ = worker_kernel.confirm_pending(sequence, choice);
                            worker_overlay.reset_from_kernel(&worker_kernel, None, sequence);
                            worker_overlay.sync_outcome(worker_kernel.last_outcome());
                        }
                        KernelOperation::PluginExecute { sequence, plan } => match plan {
                            PluginExecutionPlan::CopyText(text) => {
                                let _ = worker_kernel.dispatch(UiIntent::new(
                                    sequence,
                                    UiIntentKind::Execute {
                                        workflow_id: format!("text:copy:{text}"),
                                    },
                                ));
                                worker_overlay.reset_from_kernel(&worker_kernel, None, sequence);
                                worker_overlay.sync_outcome(worker_kernel.last_outcome());
                            }
                            PluginExecutionPlan::Workflow(workflow_id) => {
                                let _ = worker_kernel.dispatch(UiIntent::new(
                                    sequence,
                                    UiIntentKind::Execute { workflow_id },
                                ));
                                worker_overlay.reset_from_kernel(&worker_kernel, None, sequence);
                                worker_overlay.sync_outcome(worker_kernel.last_outcome());
                            }
                            PluginExecutionPlan::Autocomplete(query) => {
                                let _ = worker_kernel.dispatch(UiIntent::new(
                                    sequence,
                                    UiIntentKind::SearchChanged { query },
                                ));
                                worker_overlay.reset_from_kernel(
                                    &worker_kernel,
                                    Some(sequence),
                                    sequence,
                                );
                                worker_overlay.sync_outcome(Some(ExecutionOutcome::keep_open(
                                    false,
                                    "已补全插件搜索词",
                                )));
                            }
                        },
                    }
                    (work.completion)();
                }
            })
            .map_err(KernelError::Io)?;
        Ok(Self {
            kernel,
            bridge,
            overlay,
            work,
            next_sequence: AtomicU64::new(initial_sequence),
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

    fn accept_sequence(&self, requested: u64) -> Option<u64> {
        let mut current = self.next_sequence.load(Ordering::Acquire);
        loop {
            if requested <= current {
                return None;
            }
            match self.next_sequence.compare_exchange_weak(
                current,
                requested,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(requested),
                Err(observed) => current = observed,
            }
        }
    }

    fn alloc_sequence(&self) -> u64 {
        self.next_sequence
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    fn selected_workflow_id(snapshot: &UiStateSnapshot) -> String {
        let rows = collect_result_items(snapshot);
        rows.get(snapshot.keyboard.selected_index)
            .map(|(_, id)| id.clone())
            .unwrap_or_else(|| "daily_workflow".into())
    }

    fn workflow_id_at(snapshot: &UiStateSnapshot, index: usize) -> Option<String> {
        let rows = collect_result_items(snapshot);
        rows.get(index).map(|(_, id)| id.clone())
    }

    fn enqueue(&self, operation: KernelOperation, completion: RuntimeCompletion) {
        if let Err(error) = self.work.try_send(KernelWork {
            operation,
            completion,
        }) {
            let work = match error {
                std::sync::mpsc::TrySendError::Full(work)
                | std::sync::mpsc::TrySendError::Disconnected(work) => work,
            };
            (work.completion)();
        }
    }

    fn enqueue_execute(&self, sequence: u64, workflow_id: String, completion: RuntimeCompletion) {
        if workflow_id.starts_with("plugin:") {
            let item = self.overlay.find_plugin_item(&workflow_id);
            let plan =
                resolve_plugin_execution(&workflow_id, item.as_ref(), self.bridge.registry());
            self.enqueue(
                KernelOperation::PluginExecute { sequence, plan },
                completion,
            );
        } else {
            self.enqueue(
                KernelOperation::Intent(UiIntent::new(
                    sequence,
                    UiIntentKind::Execute { workflow_id },
                )),
                completion,
            );
        }
    }

    fn handle_search_changed(&self, sequence: u64, query: String, completion: RuntimeCompletion) {
        let _ = self.kernel.dispatch(UiIntent::new(
            sequence,
            UiIntentKind::SearchChanged {
                query: query.clone(),
            },
        ));
        self.overlay
            .reset_from_kernel(&self.kernel, Some(sequence), sequence);
        self.overlay.sync_outcome(self.kernel.last_outcome());
        completion();

        if query.trim().is_empty() || self.bridge.registry().is_empty() {
            return;
        }
        let overlay = Arc::clone(&self.overlay);
        let kernel = Arc::clone(&self.kernel);
        let refresh = Arc::clone(&completion);
        self.bridge.query_async(
            &query,
            sequence,
            Arc::new(move |result_seq, items| {
                if items.is_empty() {
                    return;
                }
                let updated = {
                    let Ok(mut state) = overlay.lock.lock() else {
                        return;
                    };
                    if state.active_search_sequence != Some(result_seq) {
                        return;
                    }
                    let base = kernel.snapshot();
                    if base.keyboard.mode != KeyboardMode::List {
                        return;
                    }
                    let filtered = deduplicate_plugin_items(&base, items);
                    if filtered.is_empty() {
                        return;
                    }
                    state.local_count = count_result_items(&base);
                    state.plugin_items = filtered;
                    let target_seq = state.published_sequence.max(base.sequence);
                    if let Some(merged) = merge_plugin_items(
                        &base,
                        &state.plugin_items,
                        state.selected_index,
                        target_seq,
                    ) {
                        state.selected_index = merged.keyboard.selected_index;
                        overlay.snapshot.store(merged);
                        overlay.has_overlay.store(true, Ordering::Release);
                        true
                    } else {
                        false
                    }
                };
                if updated {
                    refresh();
                }
            }),
        );
    }

    fn try_move_merged_selection(
        &self,
        sequence: u64,
        target: SelectionMove,
        completion: &RuntimeCompletion,
    ) -> bool {
        if !self.overlay.has_overlay.load(Ordering::Acquire) {
            return false;
        }
        let (next_index, local_count) = {
            let Ok(state) = self.overlay.lock.lock() else {
                return false;
            };
            if state.plugin_items.is_empty() {
                return false;
            }
            let total = state.local_count.saturating_add(state.plugin_items.len());
            if total == 0 {
                return false;
            }
            let next = match target {
                SelectionMove::Up => state.selected_index.saturating_sub(1),
                SelectionMove::Down => (state.selected_index.saturating_add(1)).min(total - 1),
                SelectionMove::Absolute(index) => index.min(total - 1),
            };
            (next, state.local_count)
        };
        if next_index < local_count {
            let _ = self.kernel.dispatch(UiIntent::new(
                sequence,
                UiIntentKind::Select { index: next_index },
            ));
        }
        let base = self.kernel.snapshot();
        if let Ok(mut state) = self.overlay.lock.lock() {
            if state.plugin_items.is_empty() {
                return false;
            }
            state.selected_index = next_index;
            state.published_sequence = state.published_sequence.max(sequence);
            if let Some(merged) = merge_plugin_items(
                &base,
                &state.plugin_items,
                next_index,
                state.published_sequence,
            ) {
                self.overlay.snapshot.store(merged);
                self.overlay.has_overlay.store(true, Ordering::Release);
                self.overlay.pending_hide.store(false, Ordering::Release);
            }
        }
        completion();
        true
    }
}

#[derive(Clone, Copy)]
enum SelectionMove {
    Up,
    Down,
    Absolute(usize),
}

impl BarRuntime for KernelRuntime {
    fn snapshot(&self) -> Arc<UiStateSnapshot> {
        if self.overlay.has_overlay.load(Ordering::Acquire) {
            return self.overlay.snapshot.load_full();
        }
        self.kernel.snapshot()
    }

    fn dispatch(&self, intent: UiIntent) {
        self.dispatch_with_refresh(intent, Arc::new(|| {}));
    }

    fn dispatch_with_refresh(&self, intent: UiIntent, completion: RuntimeCompletion) {
        let Some(sequence) = self.accept_sequence(intent.sequence) else {
            completion();
            return;
        };
        let snapshot = self.snapshot();
        match intent.kind {
            UiIntentKind::SearchChanged { query } => {
                self.handle_search_changed(sequence, query, completion);
            }
            UiIntentKind::Select { index } if snapshot.keyboard.mode == KeyboardMode::List => {
                if !self.try_move_merged_selection(
                    sequence,
                    SelectionMove::Absolute(index),
                    &completion,
                ) {
                    let _ = self
                        .kernel
                        .dispatch(UiIntent::new(sequence, UiIntentKind::Select { index }));
                    self.overlay.sync_outcome(self.kernel.last_outcome());
                    completion();
                }
            }
            UiIntentKind::KeyPress { ref key }
                if snapshot.keyboard.mode == KeyboardMode::List
                    && matches!(
                        key.trim().to_ascii_lowercase().as_str(),
                        "up" | "arrowup" | "ctrl+p"
                    ) =>
            {
                if !self.try_move_merged_selection(sequence, SelectionMove::Up, &completion) {
                    let _ = self.kernel.dispatch(UiIntent::new(sequence, intent.kind));
                    self.overlay.sync_outcome(self.kernel.last_outcome());
                    completion();
                }
            }
            UiIntentKind::KeyPress { ref key }
                if snapshot.keyboard.mode == KeyboardMode::List
                    && matches!(
                        key.trim().to_ascii_lowercase().as_str(),
                        "down" | "arrowdown" | "ctrl+n"
                    ) =>
            {
                if !self.try_move_merged_selection(sequence, SelectionMove::Down, &completion) {
                    let _ = self.kernel.dispatch(UiIntent::new(sequence, intent.kind));
                    self.overlay.sync_outcome(self.kernel.last_outcome());
                    completion();
                }
            }
            UiIntentKind::KeyPress { ref key }
                if snapshot.keyboard.mode == KeyboardMode::List
                    && parse_quick_select_index(key).is_some() =>
            {
                let index = parse_quick_select_index(key).unwrap_or(0);
                if let Some(workflow_id) = Self::workflow_id_at(&snapshot, index) {
                    self.enqueue_execute(sequence, workflow_id, completion);
                } else {
                    completion();
                }
            }
            UiIntentKind::KeyPress { ref key }
                if key.eq_ignore_ascii_case("enter")
                    && snapshot.keyboard.mode == KeyboardMode::List =>
            {
                let workflow_id = Self::selected_workflow_id(&snapshot);
                self.enqueue_execute(sequence, workflow_id, completion);
            }
            UiIntentKind::KeyPress { ref key }
                if key.eq_ignore_ascii_case("enter")
                    && snapshot.keyboard.mode == KeyboardMode::PopoverForm =>
            {
                self.enqueue(
                    KernelOperation::Intent(UiIntent::new(sequence, intent.kind)),
                    completion,
                );
            }
            UiIntentKind::KeyPress { ref key }
                if matches!(
                    key.trim().to_ascii_lowercase().as_str(),
                    "shift+enter" | "shiftenter"
                ) =>
            {
                self.enqueue(
                    KernelOperation::Intent(UiIntent::new(sequence, intent.kind)),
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
            UiIntentKind::Execute { workflow_id } => {
                self.enqueue_execute(sequence, workflow_id, completion);
            }
            UiIntentKind::PermissionDecision { .. }
            | UiIntentKind::CancelExecution { .. }
            | UiIntentKind::OpenStudio { .. } => {
                self.enqueue(
                    KernelOperation::Intent(UiIntent::new(sequence, intent.kind)),
                    completion,
                );
            }
            kind => {
                let clears_overlay = matches!(
                    kind,
                    UiIntentKind::Dismiss | UiIntentKind::OpenPopover { .. }
                ) || matches!(&kind, UiIntentKind::KeyPress { key } if matches!(
                    key.trim().to_ascii_lowercase().as_str(),
                    "escape" | "esc" | "right" | "arrowright" | "tab"
                ));
                let _ = self.kernel.dispatch(UiIntent::new(sequence, kind));
                if clears_overlay {
                    self.overlay.reset_from_kernel(&self.kernel, None, sequence);
                }
                self.overlay.sync_outcome(self.kernel.last_outcome());
                completion();
            }
        }
    }

    fn dispatch_decision(&self, index: usize) {
        self.dispatch_decision_with_refresh(index, Arc::new(|| {}));
    }

    fn dispatch_decision_with_refresh(&self, index: usize, completion: RuntimeCompletion) {
        let sequence = self.alloc_sequence();
        self.enqueue(
            KernelOperation::Confirm(decision_choice(index), sequence),
            completion,
        );
    }

    fn theme(&self) -> ThemeTokens {
        self.kernel.theme()
    }

    fn should_hide_after_action(&self) -> bool {
        self.overlay.pending_hide.load(Ordering::Acquire)
            || self
                .kernel
                .last_outcome()
                .is_some_and(|outcome| outcome.should_hide_panel)
    }

    fn consume_open_studio_request(&self) -> bool {
        self.overlay
            .pending_open_studio
            .swap(false, Ordering::AcqRel)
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

fn parse_quick_select_index(value: &str) -> Option<usize> {
    let trimmed = value.trim();
    if let Some(digit) = trimmed.strip_prefix('⌘') {
        return parse_shortcut_digit(digit);
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "cmd+", "command+", "super+", "meta+", "alt+", "option+", "opt+", "ctrl+",
    ] {
        if let Some(digit) = lower.strip_prefix(prefix) {
            return parse_shortcut_digit(digit);
        }
    }
    None
}

fn parse_shortcut_digit(value: &str) -> Option<usize> {
    if value.len() == 1 {
        let byte = value.as_bytes()[0];
        if (b'1'..=b'9').contains(&byte) {
            return Some(usize::from(byte - b'1'));
        }
    }
    None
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
        let data_dir = tempfile::tempdir().expect("tempdir");
        let runtime =
            KernelRuntime::open(KernelConfig::new(data_dir.path())).expect("kernel opens");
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
    }

    #[test]
    fn audit_work_is_async_and_calls_completion_after_publish() {
        use std::time::{Duration, Instant};

        let data_dir = tempfile::tempdir().expect("tempdir");
        let runtime =
            KernelRuntime::open(KernelConfig::new(data_dir.path())).expect("kernel opens");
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
        assert!(!runtime.should_hide_after_action());
    }

    #[test]
    fn studio_intent_sets_open_studio_and_should_hide_flags() {
        use std::time::{Duration, Instant};

        let data_dir = tempfile::tempdir().expect("tempdir");
        let runtime =
            KernelRuntime::open(KernelConfig::new(data_dir.path())).expect("kernel opens");
        let completed = Arc::new(AtomicBool::new(false));
        let marker = Arc::clone(&completed);
        runtime.dispatch_with_refresh(
            UiIntent::new(
                1,
                UiIntentKind::OpenStudio {
                    workflow_id: "studio:open".into(),
                },
            ),
            Arc::new(move || marker.store(true, Ordering::Release)),
        );
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline && !completed.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(completed.load(Ordering::Acquire));
        assert!(runtime.should_hide_after_action());
        assert!(runtime.consume_open_studio_request());
        assert!(!runtime.consume_open_studio_request());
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
