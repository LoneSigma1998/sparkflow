use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::SystemTime;

use arc_swap::ArcSwap;
use sparkflow_core_kernel::{
    ActionExecutor, ActionKind, ActionRequest, ClipboardCapture, ClipboardOutcome, ExecutionEffect,
    ExecutionOutcome, KernelConfig, KernelError, NoopExecutor, OsActionExecutor, PermissionChoice,
    SparkflowKernel,
};
use sparkflow_core_search::SearchItem;
use sparkflow_ui_protocol::{
    Component, Key, KeyboardMode, SemanticNode, ThemeTokens, UiIntent, UiIntentKind,
    UiStateSnapshot,
};

use crate::plugin_merge::{
    PluginExecutionPlan, PluginMetaAction, collect_result_items, count_result_items,
    deduplicate_plugin_items, merge_plugin_items, merge_plugin_items_with_meta,
    resolve_plugin_autocomplete, resolve_plugin_copy, resolve_plugin_execution,
    resolve_plugin_meta_execution, resolve_plugin_quicklook,
};
use crate::plugins::{PluginItemMeta, PluginKind, WarmPluginBridge};

/// Immutable state and intent boundary shared by native shells.
///
/// Implementations must keep shell-facing operations free of blocking IO.  A shell calls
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
    fn consume_open_studio_request(&self) -> bool {
        false
    }
    fn consume_paste_to_frontmost_text(&self) -> Option<String> {
        None
    }
}

pub type RuntimeCompletion = Arc<dyn Fn() + Send + Sync + 'static>;

/// Production adapter for the in-process hot-path kernel with asynchronous warm-path
/// plugin merging.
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
    pending_paste_text: Mutex<Option<String>>,
    lock: Mutex<OverlayState>,
}

#[derive(Default)]
struct OverlayState {
    active_search_sequence: Option<u64>,
    published_sequence: u64,
    local_count: usize,
    selected_index: usize,
    plugin_items: Vec<SearchItem>,
    plugin_metas: BTreeMap<String, PluginItemMeta>,
}

impl PluginOverlay {
    fn new(initial: Arc<UiStateSnapshot>) -> Self {
        let state = OverlayState {
            published_sequence: initial.sequence,
            local_count: count_result_items(&initial),
            selected_index: initial.keyboard.selected_index,
            ..OverlayState::default()
        };
        Self {
            snapshot: ArcSwap::from(initial),
            has_overlay: AtomicBool::new(false),
            pending_hide: AtomicBool::new(false),
            pending_open_studio: AtomicBool::new(false),
            pending_paste_text: Mutex::new(None),
            lock: Mutex::new(state),
        }
    }

    fn publish_merged(&self, s: &mut OverlayState, base: &UiStateSnapshot, index: usize) -> bool {
        let seq = s.published_sequence.max(base.sequence);
        let merged = if s.plugin_metas.is_empty() {
            merge_plugin_items(base, &s.plugin_items, index, seq)
        } else {
            merge_plugin_items_with_meta(base, &s.plugin_items, &s.plugin_metas, index, seq)
        };
        let Some(merged) = merged else { return false };
        s.selected_index = merged.keyboard.selected_index;
        self.snapshot.store(merged);
        self.has_overlay.store(true, Ordering::Release);
        true
    }

    fn sync_outcome(&self, outcome: Option<ExecutionOutcome>, paste_text: Option<String>) {
        let Some(outcome) = outcome else {
            return self.set_keep_open();
        };
        self.pending_hide
            .store(outcome.should_hide_panel, Ordering::Release);
        if outcome.open_studio {
            self.pending_open_studio.store(true, Ordering::Release);
        }
        if let Ok(mut g) = self.pending_paste_text.lock() {
            *g = outcome.paste_to_frontmost.then_some(paste_text).flatten();
        }
    }

    fn set_keep_open(&self) {
        self.pending_hide.store(false, Ordering::Release);
        if let Ok(mut g) = self.pending_paste_text.lock() {
            *g = None;
        }
    }

    fn reset_from_kernel(&self, kernel: &SparkflowKernel, active_seq: Option<u64>, seq: u64) {
        let snap = kernel.snapshot();
        if let Ok(mut s) = self.lock.lock() {
            s.active_search_sequence = active_seq;
            s.published_sequence = s.published_sequence.max(seq.max(snap.sequence));
            s.local_count = count_result_items(&snap);
            s.selected_index = snap.keyboard.selected_index;
            s.plugin_items.clear();
            s.plugin_metas.clear();
            self.has_overlay.store(false, Ordering::Release);
            self.snapshot.store(snap);
        }
    }

    fn find_plugin_item(&self, id: &str) -> Option<SearchItem> {
        self.lock
            .lock()
            .ok()?
            .plugin_items
            .iter()
            .find(|i| i.id == id)
            .cloned()
    }

    fn find_plugin_meta(&self, id: &str) -> Option<PluginItemMeta> {
        self.lock.lock().ok()?.plugin_metas.get(id).cloned()
    }
}

type KernelWork = (KernelOperation, RuntimeCompletion);

enum KernelOperation {
    Intent(UiIntent),
    Confirm(PermissionChoice, u64),
    PluginExecute(u64, PluginExecutionPlan),
    PluginKeepOpen(ActionRequest, &'static str),
    ClipboardCapture(ClipboardCapture),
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
        let kernel = Arc::new(SparkflowKernel::open_with_executor(
            config,
            Arc::clone(&executor),
        )?);
        let initial = kernel.snapshot();
        let initial_seq = initial.sequence;
        let overlay = Arc::new(PluginOverlay::new(initial));
        let (work, rx) = sync_channel::<KernelWork>(64);
        let (wk, we, wo) = (
            Arc::clone(&kernel),
            Arc::clone(&executor),
            Arc::clone(&overlay),
        );
        thread::Builder::new()
            .name("sparkflow-kernel-audit-worker".into())
            .spawn(move || {
                while let Ok((op, done)) = rx.recv() {
                    run_worker_operation(op, &wk, &we, &wo);
                    done();
                }
            })
            .map_err(KernelError::Io)?;
        Ok(Self {
            kernel,
            bridge,
            overlay,
            work,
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
        let outcome = self.kernel.ingest_clipboard_capture_at(capture, now)?;
        if self.kernel.is_smart_clipboard_active() {
            self.overlay
                .reset_from_kernel(&self.kernel, None, self.kernel.snapshot().sequence);
        }
        Ok(outcome)
    }

    pub fn enqueue_clipboard_capture(&self, capture: ClipboardCapture) {
        self.enqueue(KernelOperation::ClipboardCapture(capture), Arc::new(|| {}));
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

    fn alloc_sequence(&self) -> u64 {
        self.next_sequence
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    fn workflow_id_at(snapshot: &UiStateSnapshot, index: usize) -> Option<String> {
        collect_result_items(snapshot)
            .get(index)
            .map(|(_, id)| id.clone())
    }

    fn selected_plugin_meta(&self, snapshot: &UiStateSnapshot) -> Option<(String, PluginItemMeta)> {
        if snapshot.keyboard.mode != KeyboardMode::List || self.kernel.is_smart_clipboard_active() {
            return None;
        }
        let id = Self::workflow_id_at(snapshot, snapshot.keyboard.selected_index)?;
        let meta = id.starts_with("plugin:").then(|| {
            self.overlay
                .find_plugin_meta(&id)
                .or_else(|| self.bridge.item_meta(&id))
        })??;
        Some((id, meta))
    }

    fn is_workflow_plugin(&self, workflow_id: &str, plugin_id: &str) -> bool {
        self.bridge.registry().plugins().iter().any(|p| {
            matches!(p.kind, PluginKind::Workflow { .. })
                && (p.id == plugin_id
                    || workflow_id == format!("plugin:{}", p.id)
                    || workflow_id.starts_with(&format!("plugin:{}:", p.id)))
        })
    }

    fn resolve_quicklook_target(&self, meta: &PluginItemMeta, raw: String) -> String {
        if is_https_url(&raw) || Path::new(&raw).is_absolute() {
            return raw;
        }
        self.bridge
            .registry()
            .plugins()
            .iter()
            .find(|p| p.id == meta.plugin_id)
            .map(|p| p.root_dir.join(&raw).to_string_lossy().into_owned())
            .unwrap_or(raw)
    }

    fn enqueue(&self, op: KernelOperation, done: RuntimeCompletion) {
        if let Err(err) = self.work.try_send((op, done)) {
            match err {
                std::sync::mpsc::TrySendError::Full((_, f))
                | std::sync::mpsc::TrySendError::Disconnected((_, f)) => f(),
            }
        }
    }

    fn enqueue_intent(&self, seq: u64, kind: UiIntentKind, done: RuntimeCompletion) {
        self.enqueue(KernelOperation::Intent(UiIntent::new(seq, kind)), done);
    }

    fn enqueue_execute(&self, seq: u64, workflow_id: String, done: RuntimeCompletion) {
        if workflow_id.starts_with("plugin:") {
            self.enqueue_plugin_execute(seq, workflow_id, None, done);
        } else {
            self.enqueue_intent(seq, UiIntentKind::Execute { workflow_id }, done);
        }
    }

    fn enqueue_plugin_execute(
        &self,
        seq: u64,
        workflow_id: String,
        modifier: Option<&str>,
        done: RuntimeCompletion,
    ) {
        let meta = self
            .overlay
            .find_plugin_meta(&workflow_id)
            .or_else(|| self.bridge.item_meta(&workflow_id));
        if let Some(meta) = meta {
            return match resolve_plugin_meta_execution(&meta, modifier) {
                PluginMetaAction::Execute { arg, .. } => {
                    let is_wf = modifier.is_none()
                        && self.is_workflow_plugin(&workflow_id, &meta.plugin_id);
                    let plan = if is_wf || arg.is_empty() {
                        PluginExecutionPlan::Workflow(workflow_id)
                    } else {
                        PluginExecutionPlan::CopyText(arg)
                    };
                    self.enqueue(KernelOperation::PluginExecute(seq, plan), done);
                }
                PluginMetaAction::Autocomplete { query, .. } => {
                    self.handle_search_changed(seq, query, done);
                }
                PluginMetaAction::Disabled { .. } => {
                    self.overlay.set_keep_open();
                    done();
                }
            };
        }
        let item = self.overlay.find_plugin_item(&workflow_id);
        let plan = resolve_plugin_execution(&workflow_id, item.as_ref(), self.bridge.registry());
        self.enqueue(KernelOperation::PluginExecute(seq, plan), done);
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
        self.overlay.sync_outcome(self.kernel.last_outcome(), None);
        completion();
        if self.kernel.is_smart_clipboard_active()
            || query.trim().is_empty()
            || self.bridge.registry().is_empty()
        {
            return;
        }
        let (overlay, kernel, refresh) = (
            Arc::clone(&self.overlay),
            Arc::clone(&self.kernel),
            Arc::clone(&completion),
        );
        self.bridge.query_batch_async(
            &query,
            sequence,
            Arc::new(move |result_seq, batch| {
                if batch.items.is_empty() {
                    return;
                }
                let (metas, items) = (batch.meta_map(), batch.into_search_items());
                let updated = overlay.lock.lock().ok().is_some_and(|mut state| {
                    let base = kernel.snapshot();
                    if state.active_search_sequence != Some(result_seq)
                        || base.keyboard.mode != KeyboardMode::List
                        || kernel.is_smart_clipboard_active()
                    {
                        return false;
                    }
                    let filtered = deduplicate_plugin_items(&base, items);
                    if filtered.is_empty() {
                        return false;
                    }
                    state.local_count = count_result_items(&base);
                    state.plugin_metas = filtered
                        .iter()
                        .filter_map(|it| metas.get(&it.id).map(|m| (it.id.clone(), m.clone())))
                        .collect();
                    state.plugin_items = filtered;
                    let selected = state.selected_index;
                    overlay.publish_merged(&mut state, &base, selected)
                });
                if updated {
                    refresh();
                }
            }),
        );
    }

    fn try_move_merged_selection(
        &self,
        seq: u64,
        target: SelectionMove,
        done: &RuntimeCompletion,
    ) -> bool {
        if !self.overlay.has_overlay.load(Ordering::Acquire) {
            return false;
        }
        let Some((next, local)) = self.overlay.lock.lock().ok().and_then(|s| {
            let total = s.local_count.saturating_add(s.plugin_items.len());
            if s.plugin_items.is_empty() || total == 0 {
                return None;
            }
            let idx = match target {
                SelectionMove::Up => s.selected_index.saturating_sub(1),
                SelectionMove::Down => s.selected_index.saturating_add(1).min(total - 1),
                SelectionMove::Absolute(i) => i.min(total - 1),
            };
            Some((idx, s.local_count))
        }) else {
            return false;
        };
        if next < local {
            let _ = self
                .kernel
                .dispatch(UiIntent::new(seq, UiIntentKind::Select { index: next }));
        }
        let base = self.kernel.snapshot();
        if let Ok(mut s) = self.overlay.lock.lock() {
            if s.plugin_items.is_empty() {
                return false;
            }
            s.published_sequence = s.published_sequence.max(seq);
            if self.overlay.publish_merged(&mut s, &base, next) {
                self.overlay.set_keep_open();
            }
        }
        done();
        true
    }

    fn enqueue_keep_open(
        &self,
        workflow_id: String,
        kind: ActionKind,
        audit_event: &'static str,
        done: RuntimeCompletion,
    ) {
        let req = ActionRequest {
            workflow_id,
            kind,
            effect: ExecutionEffect::Pure,
        };
        self.enqueue(KernelOperation::PluginKeepOpen(req, audit_event), done);
    }

    fn dispatch_sync(
        &self,
        sequence: u64,
        kind: UiIntentKind,
        reset_overlay: bool,
        completion: RuntimeCompletion,
    ) {
        dispatch_and_sync(
            &self.kernel,
            &self.overlay,
            UiIntent::new(sequence, kind),
            reset_overlay,
        );
        completion();
    }

    fn handle_key_press(
        &self,
        sequence: u64,
        snapshot: &UiStateSnapshot,
        key: String,
        completion: RuntimeCompletion,
    ) {
        let kl = key.trim().to_ascii_lowercase();
        if is_open_smart_clipboard_key(&kl) {
            return self.dispatch_sync(sequence, UiIntentKind::KeyPress { key }, true, completion);
        }
        let is_submit = matches!(
            kl.as_str(),
            "enter" | "return" | "shift+enter" | "shiftenter"
        );
        match snapshot.keyboard.mode {
            KeyboardMode::PermissionConfirm => match kl.as_str() {
                "enter" | "return" => self.enqueue(
                    KernelOperation::Confirm(
                        decision_choice(snapshot.keyboard.decision_index),
                        sequence,
                    ),
                    completion,
                ),
                "escape" | "esc" => self.enqueue(
                    KernelOperation::Confirm(PermissionChoice::Reject, sequence),
                    completion,
                ),
                _ => {
                    self.dispatch_sync(sequence, UiIntentKind::KeyPress { key }, false, completion)
                }
            },
            KeyboardMode::PopoverForm if is_submit => {
                self.enqueue_intent(sequence, UiIntentKind::KeyPress { key }, completion);
            }
            KeyboardMode::PopoverForm => {
                let reset = matches!(kl.as_str(), "escape" | "esc");
                self.dispatch_sync(sequence, UiIntentKind::KeyPress { key }, reset, completion);
            }
            KeyboardMode::List if self.kernel.is_smart_clipboard_active() => {
                let routed = translate_smart_clipboard_chip_key(&kl)
                    .map(str::to_owned)
                    .unwrap_or(key);
                let kind = UiIntentKind::KeyPress { key: routed };
                if is_submit {
                    self.enqueue_intent(sequence, kind, completion);
                } else {
                    self.dispatch_sync(sequence, kind, true, completion);
                }
            }
            KeyboardMode::List => self.handle_list_key(sequence, snapshot, key, &kl, completion),
        }
    }

    fn handle_list_key(
        &self,
        seq: u64,
        snap: &UiStateSnapshot,
        key: String,
        kl: &str,
        done: RuntimeCompletion,
    ) {
        if matches!(kl, "shift+enter" | "shiftenter") {
            return self.enqueue_intent(seq, UiIntentKind::KeyPress { key }, done);
        }
        if let Some(m) = parse_plugin_exec_modifier(kl)
            && let Some(id) = Self::workflow_id_at(snap, snap.keyboard.selected_index)
            && id.starts_with("plugin:")
        {
            return self.enqueue_plugin_execute(seq, id, Some(m), done);
        }
        if kl == "tab"
            && let Some((_, meta)) = self.selected_plugin_meta(snap)
            && let Some(query) = resolve_plugin_autocomplete(&meta)
        {
            return self.handle_search_changed(seq, query, done);
        }
        if is_quicklook_key(kl) {
            if let Some((wf, meta)) = self.selected_plugin_meta(snap)
                && let Some(raw) = resolve_plugin_quicklook(&meta)
            {
                let target = self.resolve_quicklook_target(&meta, raw);
                let kind = if is_https_url(&target) {
                    ActionKind::OpenUrl { url: target }
                } else {
                    ActionKind::QuickLook { path: target }
                };
                return self.enqueue_keep_open(
                    format!("plugin:quicklook:{wf}"),
                    kind,
                    "plugin.quicklook",
                    done,
                );
            }
            if matches!(kl, "ctrl+p" | "control+p")
                && self.try_move_merged_selection(seq, SelectionMove::Up, &done)
            {
                return;
            }
        }
        if (matches!(kl, "⇧⌘c" | "⌘⇧c") || has_primary_shift_plus(kl, "+c"))
            && let Some((wf, meta)) = self.selected_plugin_meta(snap)
            && let Some(text) = resolve_plugin_copy(&meta)
        {
            let kind = ActionKind::CopyText {
                text,
                label: "插件结果".into(),
            };
            return self.enqueue_keep_open(wf, kind, "plugin.copy_keep_open", done);
        }
        if matches!(kl, "up" | "arrowup")
            && self.try_move_merged_selection(seq, SelectionMove::Up, &done)
        {
            return;
        }
        if matches!(kl, "down" | "arrowdown" | "ctrl+n")
            && self.try_move_merged_selection(seq, SelectionMove::Down, &done)
        {
            return;
        }
        if let Some(index) = parse_quick_select_index(&key) {
            return match Self::workflow_id_at(snap, index) {
                Some(id) => self.enqueue_execute(seq, id, done),
                None => done(),
            };
        }
        if matches!(kl, "enter" | "return") {
            let id = Self::workflow_id_at(snap, snap.keyboard.selected_index)
                .unwrap_or_else(|| "daily_workflow".into());
            return self.enqueue_execute(seq, id, done);
        }
        let reset = matches!(kl, "escape" | "esc" | "right" | "arrowright" | "tab");
        self.dispatch_sync(seq, UiIntentKind::KeyPress { key }, reset, done);
    }
}

fn dispatch_and_sync(
    kernel: &SparkflowKernel,
    overlay: &PluginOverlay,
    intent: UiIntent,
    reset_overlay: bool,
) {
    let seq = intent.sequence;
    let paste_candidate = capture_smart_clipboard_paste_text(kernel);
    let _ = kernel.dispatch(intent);
    if reset_overlay || kernel.is_smart_clipboard_active() {
        overlay.reset_from_kernel(kernel, None, seq);
    }
    let outcome = kernel.last_outcome();
    let paste = outcome
        .as_ref()
        .filter(|o| o.paste_to_frontmost)
        .and(paste_candidate);
    overlay.sync_outcome(outcome, paste);
}

fn run_worker_operation(
    operation: KernelOperation,
    kernel: &SparkflowKernel,
    executor: &Arc<dyn ActionExecutor>,
    overlay: &PluginOverlay,
) {
    match operation {
        KernelOperation::Intent(intent) => dispatch_and_sync(kernel, overlay, intent, true),
        KernelOperation::Confirm(choice, seq) => {
            let _ = kernel.confirm_pending(seq, choice);
            overlay.reset_from_kernel(kernel, None, seq);
            overlay.sync_outcome(kernel.last_outcome(), None);
        }
        KernelOperation::PluginExecute(seq, PluginExecutionPlan::Autocomplete(query)) => {
            let _ = kernel.dispatch(UiIntent::new(seq, UiIntentKind::SearchChanged { query }));
            overlay.reset_from_kernel(kernel, Some(seq), seq);
            overlay.sync_outcome(
                Some(ExecutionOutcome::keep_open(false, "已补全插件搜索词")),
                None,
            );
        }
        KernelOperation::PluginExecute(seq, plan) => {
            let workflow_id = match plan {
                PluginExecutionPlan::CopyText(text) => format!("text:copy:{text}"),
                PluginExecutionPlan::Workflow(id) => id,
                PluginExecutionPlan::Autocomplete(_) => unreachable!(),
            };
            dispatch_and_sync(
                kernel,
                overlay,
                UiIntent::new(seq, UiIntentKind::Execute { workflow_id }),
                true,
            );
        }
        KernelOperation::PluginKeepOpen(request, audit_event) => {
            if executor.execute(&request).is_ok() {
                let _ = kernel.audit_log().append_value(
                    audit_event,
                    serde_json::json!({ "workflow_id": request.workflow_id }),
                );
            }
            overlay.set_keep_open();
        }
        KernelOperation::ClipboardCapture(capture) => {
            let _ = kernel.ingest_clipboard_capture(capture);
            if kernel.is_smart_clipboard_active() {
                overlay.reset_from_kernel(kernel, None, kernel.snapshot().sequence);
            }
        }
    }
}

fn capture_smart_clipboard_paste_text(kernel: &SparkflowKernel) -> Option<String> {
    if !kernel.is_smart_clipboard_active() {
        return None;
    }
    let snap = kernel.snapshot();
    let id = KernelRuntime::workflow_id_at(&snap, snap.keyboard.selected_index)?;
    if let Some(clip_id) = id.strip_prefix("clipboard:") {
        return kernel.clipboard().paste_plain_text(clip_id).ok();
    }
    let snippet_id = id.strip_prefix("snippet:")?;
    let latest = kernel.clipboard().latest_plain_text();
    kernel
        .snippets()
        .ok()?
        .expand(snippet_id, latest.as_deref(), None)
        .map(|e| e.text)
}

fn is_https_url(value: &str) -> bool {
    value.len() >= 8 && value[..8].eq_ignore_ascii_case("https://")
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
            return completion();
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
                    self.dispatch_sync(sequence, UiIntentKind::Select { index }, false, completion);
                }
            }
            UiIntentKind::KeyPress { key } => {
                self.handle_key_press(sequence, &snapshot, key, completion);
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
                let reset = matches!(
                    kind,
                    UiIntentKind::Dismiss | UiIntentKind::OpenPopover { .. }
                );
                self.dispatch_sync(sequence, kind, reset, completion);
            }
        }
    }

    fn dispatch_decision(&self, index: usize) {
        self.dispatch_decision_with_refresh(index, Arc::new(|| {}));
    }

    fn dispatch_decision_with_refresh(&self, index: usize, completion: RuntimeCompletion) {
        let seq = self.alloc_sequence();
        self.enqueue(
            KernelOperation::Confirm(decision_choice(index), seq),
            completion,
        );
    }

    fn theme(&self) -> ThemeTokens {
        self.kernel.theme()
    }

    fn should_hide_after_action(&self) -> bool {
        self.overlay.pending_hide.load(Ordering::Acquire)
    }

    fn consume_open_studio_request(&self) -> bool {
        self.overlay
            .pending_open_studio
            .swap(false, Ordering::AcqRel)
    }

    fn consume_paste_to_frontmost_text(&self) -> Option<String> {
        self.overlay.pending_paste_text.lock().ok()?.take()
    }
}

fn is_primary_mod(token: &str) -> bool {
    matches!(
        token,
        "cmd" | "command" | "super" | "meta" | "ctrl" | "control"
    )
}

fn has_primary_shift_plus(kl: &str, suffix: &str) -> bool {
    let Some(prefix) = kl.strip_suffix(suffix) else {
        return false;
    };
    let mut parts = prefix.split('+');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some("shift"), Some(m), None) | (Some(m), Some("shift"), None) if is_primary_mod(m)
    )
}

fn is_quicklook_key(kl: &str) -> bool {
    matches!(kl, "⌘p" | "⌘y" | "quicklook" | "quick_look")
        || kl.strip_suffix("+p").is_some_and(is_primary_mod)
        || matches!(kl, "cmd+y" | "command+y" | "super+y" | "meta+y")
}

fn is_open_smart_clipboard_key(kl: &str) -> bool {
    matches!(kl, "⌘⇧v" | "⇧⌘v") || has_primary_shift_plus(kl, "+v")
}

fn parse_plugin_exec_modifier(kl: &str) -> Option<&'static str> {
    match kl {
        "cmd+enter" | "command+enter" | "super+enter" | "meta+enter" | "cmd+return" | "⌘↩" => {
            Some("cmd")
        }
        "alt+enter" | "option+enter" | "opt+enter" | "alt+return" | "⌥↩" => Some("alt"),
        "ctrl+enter" | "control+enter" | "ctrl+return" | "⌃↩" => Some("ctrl"),
        _ => None,
    }
}

fn translate_smart_clipboard_chip_key(kl: &str) -> Option<&'static str> {
    match kl {
        "chip:sc-filter-all" => Some("cmd+1"),
        "chip:sc-filter-text" => Some("cmd+2"),
        "chip:sc-filter-image" => Some("cmd+3"),
        "chip:sc-filter-video" => Some("cmd+4"),
        "chip:sc-filter-snippet" => Some("cmd+5"),
        "chip:sc-date-chip" => Some("cmd+d"),
        "chip:sc-semantic-chip" => Some("cmd+k"),
        _ => None,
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
    let lower = trimmed.to_ascii_lowercase();
    let digit = trimmed.strip_prefix('⌘').or_else(|| {
        [
            "cmd+", "command+", "super+", "meta+", "alt+", "option+", "opt+", "ctrl+",
        ]
        .iter()
        .find_map(|p| lower.strip_prefix(p))
    })?;
    (digit.len() == 1 && (b'1'..=b'9').contains(&digit.as_bytes()[0]))
        .then(|| usize::from(digit.as_bytes()[0] - b'1'))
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
                if let Some(key) = parse_key(key) {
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
    use std::time::{Duration, Instant};

    fn search(seq: u64, q: &str) -> UiIntent {
        UiIntent::new(seq, UiIntentKind::SearchChanged { query: q.into() })
    }

    fn key(seq: u64, k: &str) -> UiIntent {
        UiIntent::new(seq, UiIntentKind::KeyPress { key: k.into() })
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
        let deadline = Instant::now() + Duration::from_secs(1);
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
