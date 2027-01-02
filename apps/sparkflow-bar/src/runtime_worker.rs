#[path = "runtime_plugin_exec.rs"]
mod runtime_plugin_exec;

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use sparkflow_core_kernel::{
    ActionExecutor, ActionKind, ActionRequest, ClipboardCapture, ClipboardOutcome, ExecutionEffect,
    ExecutionOutcome, KernelError, PermissionChoice, SparkflowKernel,
};
use sparkflow_core_search::SearchItem;
use sparkflow_ui_protocol::{KeyboardMode, UiIntent, UiIntentKind, UiStateSnapshot};

use crate::plugin_merge::{
    collect_result_items, count_result_items, deduplicate_plugin_items, merge_plugin_items,
    merge_plugin_items_with_meta, resolve_plugin_autocomplete,
};
use crate::plugins::{PluginItemMeta, PluginQueryBatch, WarmPluginBridge};
use crate::runtime::{
    RuntimeCompletion, decision_choice, is_open_smart_clipboard_key, is_quicklook_key,
    parse_largetype_key, parse_plugin_copy_key, parse_plugin_exec_modifier,
    parse_quick_select_index, translate_smart_clipboard_chip_key,
};
use runtime_plugin_exec::{
    ExternalDispatchResult, PLUGIN_INVOKE_TIMEOUT, PendingPluginInvocation, PreparedPluginAction,
    ScheduledRerun, authorize_and_execute_plugin, clamp_rerun_duration, execute_authorized_plugin,
    execute_plugin_quicklook, prepare_largetype_overlay, prepare_plugin_invocation,
    record_rejected_quicklooks, resolve_copy_for_modifier,
};

pub(crate) const WORKER_QUEUE_CAPACITY: usize = 64;
const MAX_OVERFLOW_ACTIONS: usize = 16;
pub(crate) const SYNC_DISPATCH_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct SharedRuntimeState {
    pub(crate) snapshot: ArcSwap<UiStateSnapshot>,
    pub(crate) pending_hide: AtomicBool,
    pub(crate) pending_open_studio: AtomicBool,
    pub(crate) pending_paste_text: Mutex<Option<String>>,
    pub(crate) shutting_down: AtomicBool,
    pub(crate) rerun_generation: AtomicU64,
    pub(crate) overflow: Mutex<OverflowBuffer>,
}

#[derive(Default)]
pub(crate) struct OverflowBuffer {
    pub(crate) latest_search: Option<QueuedIntent>,
    pub(crate) actions: VecDeque<WorkerCommand>,
    pub(crate) latest_clipboard: Option<ClipboardCapture>,
    pub(crate) latest_plugin_batch: Option<PendingPluginBatch>,
}

pub(crate) struct PendingPluginBatch {
    pub(crate) sequence: u64,
    pub(crate) rerun_generation: u64,
    pub(crate) batch: PluginQueryBatch,
    pub(crate) completion: RuntimeCompletion,
}

pub(crate) struct QueuedIntent {
    pub(crate) intent: UiIntent,
    pub(crate) completion: RuntimeCompletion,
    pub(crate) sync_done: Option<SyncSender<()>>,
    pub(crate) extra_waiters: Vec<SyncSender<()>>,
}

impl QueuedIntent {
    pub(crate) fn new(
        intent: UiIntent,
        completion: RuntimeCompletion,
        sync_done: Option<SyncSender<()>>,
    ) -> Self {
        Self {
            intent,
            completion,
            sync_done,
            extra_waiters: Vec::new(),
        }
    }

    pub(crate) fn is_search_changed(&self) -> bool {
        matches!(self.intent.kind, UiIntentKind::SearchChanged { .. })
    }

    pub(crate) fn absorb_waiters_from(&mut self, mut other: Self) {
        if let Some(tx) = other.sync_done.take() {
            self.extra_waiters.push(tx);
        }
        self.extra_waiters.append(&mut other.extra_waiters);
    }

    pub(crate) fn signal_sync_waiters(&mut self) {
        signal_waiters(
            self.sync_done.take(),
            std::mem::take(&mut self.extra_waiters),
        );
    }
}

fn signal_waiters(sync_done: Option<SyncSender<()>>, extra_waiters: Vec<SyncSender<()>>) {
    if let Some(tx) = sync_done {
        let _ = tx.try_send(());
    }
    for tx in extra_waiters {
        let _ = tx.try_send(());
    }
}

pub(crate) enum WorkerCommand {
    Intent(QueuedIntent),
    Confirm {
        choice: PermissionChoice,
        sequence: u64,
        completion: RuntimeCompletion,
        sync_done: Option<SyncSender<()>>,
    },
    ClipboardCapture(ClipboardCapture),
    ClipboardCaptureAt {
        capture: ClipboardCapture,
        now: SystemTime,
        reply: SyncSender<Result<ClipboardOutcome, KernelError>>,
    },
    PluginBatch(PendingPluginBatch),
    WakeOverflow,
    Shutdown,
}

impl SharedRuntimeState {
    pub(crate) fn new(initial: Arc<UiStateSnapshot>) -> Self {
        Self {
            snapshot: ArcSwap::from(initial),
            pending_hide: AtomicBool::new(false),
            pending_open_studio: AtomicBool::new(false),
            pending_paste_text: Mutex::new(None),
            shutting_down: AtomicBool::new(false),
            rerun_generation: AtomicU64::new(0),
            overflow: Mutex::new(OverflowBuffer::default()),
        }
    }

    pub(crate) fn sync_outcome(
        &self,
        outcome: Option<ExecutionOutcome>,
        paste_text: Option<String>,
    ) {
        let Some(outcome) = outcome else {
            self.set_keep_open();
            return;
        };
        self.pending_hide
            .store(outcome.should_hide_panel, Ordering::Release);
        if outcome.open_studio {
            self.pending_open_studio.store(true, Ordering::Release);
        }
        if let Ok(mut guard) = self.pending_paste_text.lock() {
            *guard = outcome.paste_to_frontmost.then_some(paste_text).flatten();
        }
    }

    pub(crate) fn set_keep_open(&self) {
        self.pending_hide.store(false, Ordering::Release);
        if let Ok(mut guard) = self.pending_paste_text.lock() {
            *guard = None;
        }
    }

    pub(crate) fn stash_overflow_command(&self, cmd: WorkerCommand) {
        let Ok(mut overflow) = self.overflow.lock() else {
            return;
        };
        match cmd {
            WorkerCommand::Intent(mut queued) if queued.is_search_changed() => {
                if let Some(mut prev) = overflow.latest_search.take() {
                    if prev.intent.sequence > queued.intent.sequence {
                        prev.absorb_waiters_from(queued);
                        overflow.latest_search = Some(prev);
                    } else {
                        queued.absorb_waiters_from(prev);
                        overflow.latest_search = Some(queued);
                    }
                } else {
                    overflow.latest_search = Some(queued);
                }
            }
            WorkerCommand::ClipboardCapture(capture) => {
                overflow.latest_clipboard = Some(capture);
            }
            WorkerCommand::PluginBatch(batch) => {
                let keep_new = overflow.latest_plugin_batch.as_ref().is_none_or(|prev| {
                    batch.sequence > prev.sequence
                        || (batch.sequence == prev.sequence
                            && batch.rerun_generation >= prev.rerun_generation)
                });
                if keep_new {
                    overflow.latest_plugin_batch = Some(batch);
                }
            }
            WorkerCommand::WakeOverflow | WorkerCommand::Shutdown => {}
            other => {
                if overflow.actions.len() >= MAX_OVERFLOW_ACTIONS
                    && let Some(evicted) = overflow.actions.pop_front()
                {
                    complete_on_disconnect(evicted);
                }
                overflow.actions.push_back(other);
            }
        }
    }
}

pub(crate) fn enqueue_non_blocking(
    tx: Option<&Arc<SyncSender<WorkerCommand>>>,
    shared: &SharedRuntimeState,
    cmd: WorkerCommand,
) {
    let Some(tx) = tx else {
        complete_on_disconnect(cmd);
        return;
    };
    match tx.try_send(cmd) {
        Ok(()) => {}
        Err(TrySendError::Full(cmd)) => {
            shared.stash_overflow_command(cmd);
            let _ = tx.try_send(WorkerCommand::WakeOverflow);
        }
        Err(TrySendError::Disconnected(cmd)) => {
            complete_on_disconnect(cmd);
        }
    }
}

fn complete_on_disconnect(cmd: WorkerCommand) {
    match cmd {
        WorkerCommand::Intent(mut queued) => {
            queued.signal_sync_waiters();
            (queued.completion)();
        }
        WorkerCommand::Confirm {
            completion,
            sync_done,
            ..
        } => {
            if let Some(tx) = sync_done {
                let _ = tx.try_send(());
            }
            completion();
        }
        WorkerCommand::ClipboardCaptureAt { reply, .. } => {
            let _ = reply.try_send(Err(KernelError::Poisoned));
        }
        WorkerCommand::ClipboardCapture(_)
        | WorkerCommand::PluginBatch(_)
        | WorkerCommand::WakeOverflow
        | WorkerCommand::Shutdown => {}
    }
}

pub(crate) fn spawn_kernel_worker(
    kernel: Arc<SparkflowKernel>,
    executor: Arc<dyn ActionExecutor>,
    bridge: Arc<WarmPluginBridge>,
    shared: Arc<SharedRuntimeState>,
    wake_tx: Weak<SyncSender<WorkerCommand>>,
    rx: Receiver<WorkerCommand>,
) -> Result<JoinHandle<()>, KernelError> {
    let initial = shared.snapshot.load_full();
    let initial_seq = initial.sequence;
    let initial_local = count_result_items(&initial);
    let initial_selected = initial.keyboard.selected_index;
    thread::Builder::new()
        .name("sparkflow-kernel-worker".into())
        .spawn(move || {
            let mut worker = KernelWorker {
                kernel,
                executor,
                bridge,
                shared,
                wake_tx,
                active_search_sequence: None,
                active_query: None,
                published_sequence: initial_seq,
                local_count: initial_local,
                selected_index: initial_selected,
                plugin_items: Vec::new(),
                plugin_metas: BTreeMap::new(),
                rejected_quicklooks: BTreeMap::new(),
                pending_rerun: None,
                pending_plugin_invocation: None,
                largetype_restore: None,
            };
            worker.run(rx);
        })
        .map_err(KernelError::Io)
}

struct KernelWorker {
    kernel: Arc<SparkflowKernel>,
    executor: Arc<dyn ActionExecutor>,
    bridge: Arc<WarmPluginBridge>,
    shared: Arc<SharedRuntimeState>,
    wake_tx: Weak<SyncSender<WorkerCommand>>,
    active_search_sequence: Option<u64>,
    active_query: Option<String>,
    published_sequence: u64,
    local_count: usize,
    selected_index: usize,
    plugin_items: Vec<SearchItem>,
    plugin_metas: BTreeMap<String, PluginItemMeta>,
    rejected_quicklooks: BTreeMap<String, String>,
    pending_rerun: Option<ScheduledRerun>,
    pending_plugin_invocation: Option<Box<PendingPluginInvocation>>,
    largetype_restore: Option<Arc<UiStateSnapshot>>,
}

impl KernelWorker {
    fn run(&mut self, rx: Receiver<WorkerCommand>) {
        let mut queue: VecDeque<WorkerCommand> = VecDeque::with_capacity(WORKER_QUEUE_CAPACITY);
        loop {
            if self.shared.shutting_down.load(Ordering::Acquire) {
                break;
            }
            if queue.is_empty() && !self.drain_overflow(&mut queue) {
                if let Some(due_at) = self.pending_rerun.as_ref().map(|r| r.due_at) {
                    let now = Instant::now();
                    if now >= due_at {
                        if let Some(due) = self.pending_rerun.take() {
                            self.fire_scheduled_rerun(due);
                        }
                        continue;
                    }
                    match rx.recv_timeout(due_at.saturating_duration_since(now)) {
                        Ok(cmd) => queue.push_back(cmd),
                        Err(RecvTimeoutError::Timeout) => {
                            if let Some(due) = self.pending_rerun.take() {
                                self.fire_scheduled_rerun(due);
                            }
                            continue;
                        }
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                } else {
                    match rx.recv() {
                        Ok(cmd) => queue.push_back(cmd),
                        Err(_) => break,
                    }
                }
            }
            while let Ok(cmd) = rx.try_recv() {
                queue.push_back(cmd);
            }
            self.drain_overflow(&mut queue);

            if self.shared.shutting_down.load(Ordering::Acquire) {
                break;
            }
            let Some(cmd) = pop_coalesced(&mut queue) else {
                continue;
            };
            if matches!(cmd, WorkerCommand::Shutdown) {
                break;
            }
            self.handle_command(cmd);
        }
        self.cancel_rerun();
        while let Some(cmd) = queue.pop_front() {
            if let WorkerCommand::Intent(mut q) = cmd {
                q.signal_sync_waiters();
            } else if let WorkerCommand::Confirm {
                sync_done: Some(tx),
                ..
            } = cmd
            {
                let _ = tx.try_send(());
            } else if let WorkerCommand::ClipboardCaptureAt { reply, .. } = cmd {
                let _ = reply.try_send(Err(KernelError::Poisoned));
            }
        }
    }

    fn drain_overflow(&mut self, queue: &mut VecDeque<WorkerCommand>) -> bool {
        let Ok(mut overflow) = self.shared.overflow.lock() else {
            return false;
        };
        let mut drained = false;
        if let Some(search) = overflow.latest_search.take() {
            queue.push_back(WorkerCommand::Intent(search));
            drained = true;
        }
        while let Some(action) = overflow.actions.pop_front() {
            queue.push_back(action);
            drained = true;
        }
        if let Some(capture) = overflow.latest_clipboard.take() {
            queue.push_back(WorkerCommand::ClipboardCapture(capture));
            drained = true;
        }
        if let Some(batch) = overflow.latest_plugin_batch.take() {
            queue.push_back(WorkerCommand::PluginBatch(batch));
            drained = true;
        }
        drained
    }

    fn cancel_rerun(&mut self) {
        self.pending_rerun = None;
        self.shared.rerun_generation.fetch_add(1, Ordering::AcqRel);
    }

    fn handle_command(&mut self, cmd: WorkerCommand) {
        match cmd {
            WorkerCommand::Intent(mut queued) => {
                let seq = queued.intent.sequence;
                if seq <= self.published_sequence {
                    queued.signal_sync_waiters();
                    (queued.completion)();
                    return;
                }
                let QueuedIntent {
                    intent,
                    completion,
                    sync_done,
                    extra_waiters,
                } = queued;
                self.handle_intent(intent, completion);
                signal_waiters(sync_done, extra_waiters);
            }
            WorkerCommand::Confirm {
                choice,
                sequence,
                completion,
                sync_done,
            } => {
                if sequence > self.published_sequence {
                    self.confirm_pending_and_sync(sequence, choice, completion);
                } else {
                    completion();
                }
                if let Some(tx) = sync_done {
                    let _ = tx.try_send(());
                }
            }
            WorkerCommand::ClipboardCapture(capture) => {
                let _ = self.kernel.ingest_clipboard_capture(capture);
                if self.kernel.is_smart_clipboard_active() {
                    let seq = self.kernel.snapshot().sequence;
                    self.reset_from_kernel(None, seq);
                }
            }
            WorkerCommand::ClipboardCaptureAt {
                capture,
                now,
                reply,
            } => {
                let outcome = self.kernel.ingest_clipboard_capture_at(capture, now);
                if outcome.is_ok() && self.kernel.is_smart_clipboard_active() {
                    let seq = self.kernel.snapshot().sequence;
                    self.reset_from_kernel(None, seq);
                }
                let _ = reply.try_send(outcome);
            }
            WorkerCommand::PluginBatch(batch) => {
                self.handle_plugin_batch(batch);
            }
            WorkerCommand::WakeOverflow | WorkerCommand::Shutdown => {}
        }
    }

    fn handle_intent(&mut self, intent: UiIntent, completion: RuntimeCompletion) {
        let sequence = intent.sequence;
        let snapshot = self.shared.snapshot.load_full();
        match intent.kind {
            UiIntentKind::SearchChanged { query } => {
                self.handle_search_changed(sequence, query, completion);
            }
            UiIntentKind::Select { index } if snapshot.keyboard.mode == KeyboardMode::List => {
                self.largetype_restore = None;
                if !self.try_move_merged_selection(
                    sequence,
                    SelectionMove::Absolute(index),
                    &completion,
                ) {
                    self.dispatch_and_sync(
                        UiIntent::new(sequence, UiIntentKind::Select { index }),
                        false,
                    );
                    completion();
                }
            }
            UiIntentKind::KeyPress { key } => {
                self.handle_key_press(sequence, &snapshot, key, completion);
            }
            UiIntentKind::Execute { workflow_id } => {
                self.execute_item(sequence, workflow_id, completion);
            }
            UiIntentKind::PermissionDecision { allowed } => {
                let choice = if allowed {
                    PermissionChoice::AllowOnce
                } else {
                    PermissionChoice::Reject
                };
                self.confirm_pending_and_sync(sequence, choice, completion);
            }
            UiIntentKind::CancelExecution { .. } | UiIntentKind::OpenStudio { .. } => {
                self.cancel_rerun();
                self.pending_plugin_invocation = None;
                self.largetype_restore = None;
                self.dispatch_and_sync(UiIntent::new(sequence, intent.kind), true);
                completion();
            }
            kind => {
                let reset = matches!(
                    kind,
                    UiIntentKind::Dismiss | UiIntentKind::OpenPopover { .. }
                );
                if reset {
                    self.cancel_rerun();
                    self.pending_plugin_invocation = None;
                    self.largetype_restore = None;
                }
                self.dispatch_and_sync(UiIntent::new(sequence, kind), reset);
                completion();
            }
        }
    }

    fn dispatch_plugin_query(
        &self,
        query: &str,
        sequence: u64,
        rerun_generation: u64,
        completion: RuntimeCompletion,
    ) {
        let shared = Arc::clone(&self.shared);
        let wake_tx = Weak::clone(&self.wake_tx);
        self.bridge.query_batch_async(
            query,
            sequence,
            Arc::new(move |result_seq, batch| {
                if batch.items.is_empty() && batch.rerun_secs.is_none() {
                    return;
                }
                shared.stash_overflow_command(WorkerCommand::PluginBatch(PendingPluginBatch {
                    sequence: result_seq,
                    rerun_generation,
                    batch,
                    completion: Arc::clone(&completion),
                }));
                if let Some(tx) = wake_tx.upgrade() {
                    let _ = tx.try_send(WorkerCommand::WakeOverflow);
                }
            }),
        );
    }

    fn handle_search_changed(
        &mut self,
        sequence: u64,
        query: String,
        completion: RuntimeCompletion,
    ) {
        self.cancel_rerun();
        self.pending_plugin_invocation = None;
        self.largetype_restore = None;
        let _ = self.kernel.dispatch(UiIntent::new(
            sequence,
            UiIntentKind::SearchChanged {
                query: query.clone(),
            },
        ));
        self.reset_from_kernel(Some(sequence), sequence);
        self.active_query = Some(query.clone());
        self.shared.sync_outcome(self.kernel.last_outcome(), None);
        completion();
        if self.kernel.is_smart_clipboard_active()
            || query.trim().is_empty()
            || self.bridge.registry().is_empty()
        {
            return;
        }
        let generation = self.shared.rerun_generation.load(Ordering::Acquire);
        self.dispatch_plugin_query(&query, sequence, generation, completion);
    }

    fn fire_scheduled_rerun(&mut self, due: ScheduledRerun) {
        if self.shared.shutting_down.load(Ordering::Acquire)
            || self.active_search_sequence != Some(due.sequence)
            || due.generation != self.shared.rerun_generation.load(Ordering::Acquire)
            || self.kernel.is_smart_clipboard_active()
            || self.largetype_restore.is_some()
            || self.bridge.registry().is_empty()
        {
            return;
        }
        self.dispatch_plugin_query(&due.query, due.sequence, due.generation, due.completion);
    }

    fn handle_plugin_batch(&mut self, pending: PendingPluginBatch) {
        let current_gen = self.shared.rerun_generation.load(Ordering::Acquire);
        if self.active_search_sequence != Some(pending.sequence)
            || pending.rerun_generation != current_gen
            || self.kernel.is_smart_clipboard_active()
            || self.largetype_restore.is_some()
        {
            return;
        }
        let base = self.kernel.snapshot();
        if base.keyboard.mode != KeyboardMode::List {
            return;
        }
        record_rejected_quicklooks(&mut self.rejected_quicklooks, &pending.batch.warnings);
        let rerun_secs = pending.batch.rerun_secs;
        let metas = pending.batch.meta_map();
        let items = pending.batch.into_search_items();
        let filtered = deduplicate_plugin_items(&base, items);
        if !filtered.is_empty() {
            self.local_count = count_result_items(&base);
            self.plugin_metas = filtered
                .iter()
                .filter_map(|it| metas.get(&it.id).map(|m| (it.id.clone(), m.clone())))
                .collect();
            self.plugin_items = filtered;
            let selected = self.selected_index;
            if self.publish_merged(&base, selected) {
                (pending.completion)();
            }
        }
        if let Some(secs) = rerun_secs
            && let Some(query) = self.active_query.clone()
            && !query.trim().is_empty()
        {
            self.pending_rerun = Some(ScheduledRerun {
                due_at: Instant::now() + clamp_rerun_duration(secs),
                generation: current_gen,
                sequence: pending.sequence,
                query,
                completion: pending.completion,
            });
        }
    }

    fn try_move_merged_selection(
        &mut self,
        seq: u64,
        target: SelectionMove,
        done: &RuntimeCompletion,
    ) -> bool {
        if self.plugin_items.is_empty() {
            return false;
        }
        let total = self.local_count.saturating_add(self.plugin_items.len());
        if total == 0 {
            return false;
        }
        let next = match target {
            SelectionMove::Up => self.selected_index.saturating_sub(1),
            SelectionMove::Down => self.selected_index.saturating_add(1).min(total - 1),
            SelectionMove::Absolute(i) => i.min(total - 1),
        };
        if next < self.local_count {
            let _ = self
                .kernel
                .dispatch(UiIntent::new(seq, UiIntentKind::Select { index: next }));
        }
        let base = self.kernel.snapshot();
        self.published_sequence = self.published_sequence.max(seq);
        if self.publish_merged(&base, next) {
            self.shared.set_keep_open();
        }
        done();
        true
    }

    fn confirm_pending_and_sync(
        &mut self,
        sequence: u64,
        choice: PermissionChoice,
        completion: RuntimeCompletion,
    ) {
        let eff_seq = sequence.max(self.kernel.snapshot().sequence.saturating_add(1));
        let _ = self.kernel.confirm_pending(eff_seq, choice);
        if let Some(approved) = self.kernel.take_approved_external_workflow()
            && let Some(pending) = self.pending_plugin_invocation.take()
            && pending.workflow_id == approved.workflow_id
        {
            let exec_deadline = Instant::now() + PLUGIN_INVOKE_TIMEOUT;
            let outcome = execute_authorized_plugin(
                &self.kernel,
                self.executor.as_ref(),
                &self.bridge,
                &pending,
                &approved.grant_id,
                exec_deadline,
            );
            self.reset_from_kernel(None, eff_seq);
            self.shared.sync_outcome(Some(outcome), None);
            completion();
            return;
        }
        self.pending_plugin_invocation = None;
        self.reset_from_kernel(None, eff_seq);
        self.shared.sync_outcome(self.kernel.last_outcome(), None);
        completion();
    }

    fn dispatch_and_complete(
        &mut self,
        sequence: u64,
        kind: UiIntentKind,
        reset_overlay: bool,
        completion: RuntimeCompletion,
    ) {
        self.dispatch_and_sync(UiIntent::new(sequence, kind), reset_overlay);
        completion();
    }

    fn handle_key_press(
        &mut self,
        sequence: u64,
        snapshot: &UiStateSnapshot,
        key: String,
        completion: RuntimeCompletion,
    ) {
        let kl = key.trim().to_ascii_lowercase();
        if is_open_smart_clipboard_key(&kl) {
            self.cancel_rerun();
            self.pending_plugin_invocation = None;
            self.largetype_restore = None;
            return self.dispatch_and_complete(
                sequence,
                UiIntentKind::KeyPress { key },
                true,
                completion,
            );
        }
        if self.largetype_restore.is_some()
            && (matches!(kl.as_str(), "escape" | "esc") || parse_largetype_key(&kl).is_some())
        {
            self.dismiss_largetype(sequence, completion);
            return;
        }
        let is_submit = matches!(
            kl.as_str(),
            "enter" | "return" | "shift+enter" | "shiftenter"
        );
        match snapshot.keyboard.mode {
            KeyboardMode::PermissionConfirm => match kl.as_str() {
                "enter" | "return" => self.confirm_pending_and_sync(
                    sequence,
                    decision_choice(snapshot.keyboard.decision_index),
                    completion,
                ),
                "escape" | "esc" => {
                    self.confirm_pending_and_sync(sequence, PermissionChoice::Reject, completion)
                }
                _ => self.dispatch_and_complete(
                    sequence,
                    UiIntentKind::KeyPress { key },
                    false,
                    completion,
                ),
            },
            KeyboardMode::PopoverForm => {
                let reset = is_submit || matches!(kl.as_str(), "escape" | "esc");
                if reset {
                    self.cancel_rerun();
                }
                self.dispatch_and_complete(
                    sequence,
                    UiIntentKind::KeyPress { key },
                    reset,
                    completion,
                );
            }
            KeyboardMode::List if self.kernel.is_smart_clipboard_active() => {
                let routed = translate_smart_clipboard_chip_key(&kl)
                    .map(str::to_owned)
                    .unwrap_or(key);
                self.dispatch_and_complete(
                    sequence,
                    UiIntentKind::KeyPress { key: routed },
                    true,
                    completion,
                );
            }
            KeyboardMode::List => self.handle_list_key(sequence, snapshot, key, &kl, completion),
        }
    }

    fn dismiss_largetype(&mut self, seq: u64, done: RuntimeCompletion) {
        if let Some(prev) = self.largetype_restore.take() {
            let mut restored = (*prev).clone();
            restored.sequence = seq.max(self.published_sequence);
            self.published_sequence = self.published_sequence.max(restored.sequence);
            self.shared.snapshot.store(Arc::new(restored));
        }
        self.shared.sync_outcome(
            Some(ExecutionOutcome::keep_open(false, "已关闭大字预览")),
            None,
        );
        done();
    }

    fn show_largetype(
        &mut self,
        seq: u64,
        snap: &UiStateSnapshot,
        modifier: Option<String>,
        done: RuntimeCompletion,
    ) {
        let selected = self.selected_plugin_meta(snap);
        if let Some(overlay) =
            prepare_largetype_overlay(&self.kernel, snap, seq, selected, modifier)
        {
            self.largetype_restore = Some(Arc::new(snap.clone()));
            self.published_sequence = self.published_sequence.max(overlay.sequence);
            self.shared.snapshot.store(overlay);
            self.shared.sync_outcome(
                Some(ExecutionOutcome::keep_open(
                    false,
                    "已显示大字预览 (Large Type)",
                )),
                None,
            );
        } else {
            self.shared.set_keep_open();
        }
        done();
    }

    fn handle_list_key(
        &mut self,
        seq: u64,
        snap: &UiStateSnapshot,
        key: String,
        kl: &str,
        done: RuntimeCompletion,
    ) {
        if matches!(kl, "shift+enter" | "shiftenter") {
            self.cancel_rerun();
            self.largetype_restore = None;
            self.dispatch_and_sync(UiIntent::new(seq, UiIntentKind::KeyPress { key }), true);
            done();
            return;
        }
        if let Some(modifier) = parse_largetype_key(kl) {
            self.show_largetype(seq, snap, modifier, done);
            return;
        }
        if let Some(m) = parse_plugin_exec_modifier(kl)
            && let Some(id) = workflow_id_at(snap, snap.keyboard.selected_index)
            && id.starts_with("plugin:")
        {
            self.execute_plugin(seq, id, Some(&m), done);
            return;
        }
        if kl == "tab"
            && let Some((_, meta)) = self.selected_plugin_meta(snap)
            && let Some(query) = resolve_plugin_autocomplete(&meta)
        {
            self.handle_search_changed(seq, query, done);
            return;
        }
        if is_quicklook_key(kl) {
            if let Some((wf, meta)) = self.selected_plugin_meta(snap) {
                let rejected = self.rejected_quicklooks.get(&wf).map(String::as_str);
                if let Some(outcome) = execute_plugin_quicklook(
                    &self.kernel,
                    self.executor.as_ref(),
                    &self.bridge,
                    &wf,
                    &meta,
                    rejected,
                ) {
                    self.shared.sync_outcome(Some(outcome), None);
                    done();
                    return;
                }
            }
            if matches!(kl, "ctrl+p" | "control+p")
                && self.try_move_merged_selection(seq, SelectionMove::Up, &done)
            {
                return;
            }
        }
        if let Some(copy_mod) = parse_plugin_copy_key(kl)
            && let Some((wf, meta)) = self.selected_plugin_meta(snap)
            && let Some(text) = resolve_copy_for_modifier(&meta, copy_mod.as_deref())
        {
            let kind = ActionKind::CopyText {
                text,
                label: "插件结果".into(),
            };
            self.execute_keep_open(wf, kind, "plugin.copy_keep_open", done);
            return;
        }
        if matches!(kl, "up" | "arrowup") {
            self.largetype_restore = None;
            if self.try_move_merged_selection(seq, SelectionMove::Up, &done) {
                return;
            }
        }
        if matches!(kl, "down" | "arrowdown" | "ctrl+n") {
            self.largetype_restore = None;
            if self.try_move_merged_selection(seq, SelectionMove::Down, &done) {
                return;
            }
        }
        if let Some(index) = parse_quick_select_index(&key) {
            match workflow_id_at(snap, index) {
                Some(id) => self.execute_item(seq, id, done),
                None => done(),
            }
            return;
        }
        if matches!(kl, "enter" | "return") {
            let id = workflow_id_at(snap, snap.keyboard.selected_index)
                .unwrap_or_else(|| "daily_workflow".into());
            self.execute_item(seq, id, done);
            return;
        }
        let reset = matches!(kl, "escape" | "esc" | "right" | "arrowright" | "tab");
        if reset {
            self.cancel_rerun();
            self.largetype_restore = None;
        }
        self.dispatch_and_sync(UiIntent::new(seq, UiIntentKind::KeyPress { key }), reset);
        done();
    }

    fn execute_item(&mut self, seq: u64, workflow_id: String, done: RuntimeCompletion) {
        self.cancel_rerun();
        self.largetype_restore = None;
        if workflow_id.starts_with("plugin:") {
            self.execute_plugin(seq, workflow_id, None, done);
        } else {
            self.pending_plugin_invocation = None;
            self.dispatch_and_sync(
                UiIntent::new(seq, UiIntentKind::Execute { workflow_id }),
                true,
            );
            done();
        }
    }

    fn execute_plugin(
        &mut self,
        seq: u64,
        workflow_id: String,
        modifier: Option<&str>,
        done: RuntimeCompletion,
    ) {
        let exec_deadline = Instant::now() + PLUGIN_INVOKE_TIMEOUT;
        self.cancel_rerun();
        self.largetype_restore = None;
        self.pending_plugin_invocation = None;

        let meta = self
            .plugin_metas
            .get(&workflow_id)
            .cloned()
            .or_else(|| self.bridge.item_meta(&workflow_id));
        let item = self.plugin_items.iter().find(|i| i.id == workflow_id);
        let current_query = self.active_query.clone().unwrap_or_else(|| {
            self.shared
                .snapshot
                .load_full()
                .keyboard
                .search_query
                .clone()
        });
        let inv = match prepare_plugin_invocation(
            &self.kernel,
            &self.bridge,
            &workflow_id,
            meta.as_ref(),
            item,
            &current_query,
            modifier,
        ) {
            PreparedPluginAction::Autocomplete(query) => {
                self.handle_search_changed(seq, query, done);
                return;
            }
            PreparedPluginAction::Disabled(msg) | PreparedPluginAction::Denied(msg) => {
                self.shared
                    .sync_outcome(Some(ExecutionOutcome::keep_open(false, msg)), None);
                done();
                return;
            }
            PreparedPluginAction::Invoke(inv) => inv,
        };

        match authorize_and_execute_plugin(
            &self.kernel,
            self.executor.as_ref(),
            &self.bridge,
            seq,
            inv,
            exec_deadline,
        ) {
            ExternalDispatchResult::ConfirmationRequired { pending, snapshot } => {
                self.pending_plugin_invocation = Some(pending);
                self.active_search_sequence = None;
                self.active_query = None;
                self.plugin_items.clear();
                self.plugin_metas.clear();
                self.rejected_quicklooks.clear();
                self.published_sequence = self.published_sequence.max(snapshot.sequence);
                self.selected_index = snapshot.keyboard.selected_index;
                self.shared.snapshot.store(Arc::new(*snapshot));
                self.shared.sync_outcome(self.kernel.last_outcome(), None);
            }
            ExternalDispatchResult::Executed { outcome, auth_seq } => {
                self.reset_from_kernel(None, auth_seq);
                self.shared.sync_outcome(Some(outcome), None);
            }
            ExternalDispatchResult::Denied(outcome) => {
                self.shared.sync_outcome(Some(outcome), None);
            }
        }
        done();
    }

    fn execute_keep_open(
        &mut self,
        workflow_id: String,
        kind: ActionKind,
        audit_event: &'static str,
        done: RuntimeCompletion,
    ) {
        let request = ActionRequest {
            workflow_id,
            kind,
            effect: ExecutionEffect::Pure,
        };
        if self.executor.execute(&request).is_ok() {
            let _ = self.kernel.audit_log().append_value(
                audit_event,
                serde_json::json!({ "workflow_id": request.workflow_id }),
            );
        }
        self.shared.set_keep_open();
        done();
    }

    fn dispatch_and_sync(&mut self, intent: UiIntent, reset_overlay: bool) {
        let seq = intent.sequence;
        let paste_candidate = matches!(
            intent.kind,
            UiIntentKind::Execute { .. } | UiIntentKind::KeyPress { .. }
        )
        .then(|| capture_smart_clipboard_paste_text(&self.kernel))
        .flatten();
        let _ = self.kernel.dispatch(intent);
        let snap = self.kernel.snapshot();
        if reset_overlay
            || self.kernel.is_smart_clipboard_active()
            || self.plugin_items.is_empty()
            || snap.keyboard.mode != KeyboardMode::List
        {
            self.reset_from_kernel(None, seq);
        } else {
            self.published_sequence = self.published_sequence.max(seq.max(snap.sequence));
            let selected = self.selected_index;
            if !self.publish_merged(&snap, selected) {
                self.reset_from_kernel(None, seq);
            }
        }
        let outcome = self.kernel.last_outcome();
        let paste = outcome
            .as_ref()
            .filter(|o| o.paste_to_frontmost)
            .and(paste_candidate);
        self.shared.sync_outcome(outcome, paste);
    }

    fn reset_from_kernel(&mut self, active_seq: Option<u64>, seq: u64) {
        let snap = self.kernel.snapshot();
        self.active_search_sequence = active_seq;
        if active_seq.is_none() {
            self.active_query = None;
        }
        self.published_sequence = self.published_sequence.max(seq.max(snap.sequence));
        self.local_count = count_result_items(&snap);
        self.selected_index = snap.keyboard.selected_index;
        self.plugin_items.clear();
        self.plugin_metas.clear();
        self.rejected_quicklooks.clear();
        self.shared.snapshot.store(snap);
    }

    fn publish_merged(&mut self, base: &UiStateSnapshot, index: usize) -> bool {
        let seq = self.published_sequence.max(base.sequence);
        let merged = if self.plugin_metas.is_empty() {
            merge_plugin_items(base, &self.plugin_items, index, seq)
        } else {
            merge_plugin_items_with_meta(base, &self.plugin_items, &self.plugin_metas, index, seq)
        };
        let Some(merged) = merged else {
            return false;
        };
        self.selected_index = merged.keyboard.selected_index;
        self.published_sequence = self.published_sequence.max(merged.sequence);
        self.shared.snapshot.store(merged);
        true
    }

    fn selected_plugin_meta(&self, snapshot: &UiStateSnapshot) -> Option<(String, PluginItemMeta)> {
        if snapshot.keyboard.mode != KeyboardMode::List || self.kernel.is_smart_clipboard_active() {
            return None;
        }
        let id = workflow_id_at(snapshot, snapshot.keyboard.selected_index)?;
        let meta = id.starts_with("plugin:").then(|| {
            self.plugin_metas
                .get(&id)
                .cloned()
                .or_else(|| self.bridge.item_meta(&id))
        })??;
        Some((id, meta))
    }
}

fn pop_coalesced(queue: &mut VecDeque<WorkerCommand>) -> Option<WorkerCommand> {
    while let Some(front) = queue.pop_front() {
        if matches!(front, WorkerCommand::WakeOverflow) {
            continue;
        }
        let WorkerCommand::Intent(mut current) = front else {
            return Some(front);
        };
        if !current.is_search_changed() {
            return Some(WorkerCommand::Intent(current));
        }
        while is_queued_search(queue.front()) {
            let next_cmd = queue.pop_front().expect("checked front");
            if let WorkerCommand::Intent(mut newer) = next_cmd {
                if newer.intent.sequence >= current.intent.sequence {
                    newer.absorb_waiters_from(current);
                    current = newer;
                } else {
                    current.absorb_waiters_from(newer);
                }
            }
        }
        return Some(WorkerCommand::Intent(current));
    }
    None
}

fn is_queued_search(cmd: Option<&WorkerCommand>) -> bool {
    match cmd {
        Some(WorkerCommand::WakeOverflow) => true,
        Some(WorkerCommand::Intent(q)) => q.is_search_changed(),
        _ => false,
    }
}

fn workflow_id_at(snapshot: &UiStateSnapshot, index: usize) -> Option<String> {
    collect_result_items(snapshot)
        .get(index)
        .map(|(_, id)| id.clone())
}

fn capture_smart_clipboard_paste_text(kernel: &SparkflowKernel) -> Option<String> {
    if !kernel.is_smart_clipboard_active() {
        return None;
    }
    let snap = kernel.snapshot();
    let id = workflow_id_at(&snap, snap.keyboard.selected_index)?;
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

#[derive(Clone, Copy)]
enum SelectionMove {
    Up,
    Down,
    Absolute(usize),
}
