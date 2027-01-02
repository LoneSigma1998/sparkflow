#[path = "runtime_plugin_exec.rs"]
mod runtime_plugin_exec;
#[path = "runtime_queue.rs"]
mod runtime_queue;

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use sparkflow_core_kernel::{
    ActionExecutor, ActionKind, ActionRequest, ExecutionEffect, ExecutionOutcome, KernelError,
    PermissionChoice, SparkflowKernel,
};
use sparkflow_core_search::SearchItem;
use sparkflow_ui_protocol::{
    Component, KeyboardMode, SemanticNode, UiIntent, UiIntentKind, UiStateSnapshot,
};

use crate::plugin_merge::{
    collect_result_items, count_result_items, deduplicate_plugin_items, merge_plugin_items,
    merge_plugin_items_with_meta, resolve_plugin_autocomplete,
};
use crate::plugins::{PluginItemMeta, WarmPluginBridge};
use crate::runtime::{
    RuntimeCompletion, decision_choice, is_open_smart_clipboard_key, is_quicklook_key,
    parse_largetype_key, parse_plugin_copy_key, parse_plugin_exec_modifier,
    parse_quick_select_index, translate_smart_clipboard_chip_key,
};
use runtime_plugin_exec::{
    ExternalDispatchResult, PLUGIN_INVOKE_TIMEOUT, PendingPluginInvocation, PreparedPluginAction,
    ScheduledRerun, authorize_and_execute_plugin, build_paste_delivery_notice_snapshot,
    clamp_rerun_duration, execute_authorized_plugin, execute_plugin_quicklook, find_owning_plugin,
    is_direct_builtin_workflow_id, prepare_largetype_overlay, prepare_plugin_invocation,
    record_rejected_quicklooks, resolve_copy_for_modifier,
};
use runtime_queue::{PendingPluginBatch, pop_coalesced, signal_waiters};
pub(crate) use runtime_queue::{
    QueuedIntent, SYNC_DISPATCH_TIMEOUT, SharedRuntimeState, WORKER_QUEUE_CAPACITY, WorkerCommand,
    enqueue_non_blocking,
};

pub(crate) fn spawn_kernel_worker(
    kernel: Arc<SparkflowKernel>,
    executor: Arc<dyn ActionExecutor>,
    bridge: Arc<WarmPluginBridge>,
    shared: Arc<SharedRuntimeState>,
    paste_notice_completions: Arc<Mutex<VecDeque<RuntimeCompletion>>>,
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
                paste_notice_completions,
                wake_tx,
                active_search_sequence: None,
                active_query: None,
                published_sequence: initial_seq,
                published_snapshot_sequence: initial_seq,
                notice_seq_bump_pending: false,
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
    paste_notice_completions: Arc<Mutex<VecDeque<RuntimeCompletion>>>,
    wake_tx: Weak<SyncSender<WorkerCommand>>,
    active_search_sequence: Option<u64>,
    active_query: Option<String>,
    published_sequence: u64,
    published_snapshot_sequence: u64,
    notice_seq_bump_pending: bool,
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
        self.flush_paste_notice_completions();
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
            WorkerCommand::PasteDeliveryNotice { title, body } => {
                let current = self.shared.snapshot.load_full();
                let next_seq = self
                    .published_snapshot_sequence
                    .max(current.sequence)
                    .saturating_add(1);
                if let Some(updated) =
                    build_paste_delivery_notice_snapshot(&current, next_seq, &title, &body)
                {
                    self.published_snapshot_sequence =
                        self.published_snapshot_sequence.max(updated.sequence);
                    self.notice_seq_bump_pending = true;
                    self.shared.snapshot.store(updated);
                }
                self.shared.set_keep_open();
                let _ = self.kernel.audit_log().append_value(
                    "smart_clipboard.paste_delivery",
                    serde_json::json!({ "title": title, "body": body }),
                );
                self.flush_paste_notice_completions();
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
        let paste = self.kernel.take_pending_paste_text();
        self.shared.sync_outcome(self.kernel.last_outcome(), paste);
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
                if let Some(modifier) = parse_largetype_key(&kl) {
                    self.show_largetype(sequence, snapshot, modifier, completion);
                    return;
                }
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
            self.store_snapshot(Arc::new(restored));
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
            self.store_snapshot(overlay);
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
        if let Some(copy_mod) = parse_plugin_copy_key(kl) {
            if let Some((wf, meta)) = self.selected_plugin_meta(snap) {
                if let Some(text) = resolve_copy_for_modifier(&meta, copy_mod.as_deref()) {
                    let kind = ActionKind::CopyText {
                        text,
                        label: "插件结果".into(),
                    };
                    self.execute_keep_open(wf, kind, "plugin.copy_keep_open", done);
                    return;
                }
            } else if copy_mod.is_none() {
                if let Some((wf, text, label)) = resolve_non_plugin_copy_payload(snap) {
                    let kind = ActionKind::CopyText {
                        text,
                        label: label.into(),
                    };
                    self.execute_keep_open(wf, kind, "list.copy_keep_open", done);
                } else {
                    self.shared.set_keep_open();
                    done();
                }
                return;
            }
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
        if is_ctrl_digit_key(kl) {
            self.shared.set_keep_open();
            done();
            return;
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
        let trimmed = workflow_id.trim();
        if trimmed.is_empty() {
            self.shared.sync_outcome(
                Some(ExecutionOutcome::keep_open(false, "无效条目 ID")),
                None,
            );
            done();
            return;
        }
        if trimmed.starts_with("plugin:") {
            self.execute_plugin(seq, trimmed.to_owned(), None, done);
            return;
        }
        let snap = self.shared.snapshot.load_full();
        if !snapshot_contains_workflow_id(&snap, trimmed) && !is_direct_builtin_workflow_id(trimmed)
        {
            self.pending_plugin_invocation = None;
            self.shared.sync_outcome(
                Some(ExecutionOutcome::keep_open(
                    false,
                    format!("条目已失效或不存在: {trimmed}"),
                )),
                None,
            );
            done();
            return;
        }
        self.pending_plugin_invocation = None;
        self.dispatch_and_sync(
            UiIntent::new(
                seq,
                UiIntentKind::Execute {
                    workflow_id: trimmed.to_owned(),
                },
            ),
            true,
        );
        done();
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

        let snap = self.shared.snapshot.load_full();
        let in_current_snapshot = snapshot_contains_workflow_id(&snap, &workflow_id);
        let meta = self.plugin_metas.get(&workflow_id).cloned().or_else(|| {
            in_current_snapshot
                .then(|| self.bridge.item_meta(&workflow_id))
                .flatten()
        });
        let item = self.plugin_items.iter().find(|i| i.id == workflow_id);
        if let Some(owning) =
            find_owning_plugin(self.bridge.registry(), &workflow_id, meta.as_ref())
        {
            let is_bare_plugin = workflow_id == format!("plugin:{}", owning.id);
            if !is_bare_plugin && !in_current_snapshot && meta.is_none() && item.is_none() {
                self.shared.sync_outcome(
                    Some(ExecutionOutcome::keep_open(
                        false,
                        format!("条目已失效或不存在: {workflow_id}"),
                    )),
                    None,
                );
                done();
                return;
            }
        }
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
                self.store_snapshot(Arc::new(*snapshot));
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
        let dispatch_result = self.kernel.dispatch(intent);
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
        match dispatch_result {
            Ok(_) => {
                let outcome = self.kernel.last_outcome();
                let paste = self.kernel.take_pending_paste_text();
                self.shared.sync_outcome(outcome, paste);
            }
            Err(err) => {
                let _ = self.kernel.take_pending_paste_text();
                self.shared.sync_outcome(
                    Some(ExecutionOutcome::keep_open(
                        false,
                        format!("操作未执行: {err}"),
                    )),
                    None,
                );
            }
        }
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
        self.store_snapshot(snap);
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
        self.store_snapshot(merged);
        true
    }

    fn store_snapshot(&mut self, snap: Arc<UiStateSnapshot>) {
        if snap.sequence < self.published_snapshot_sequence
            || (self.notice_seq_bump_pending && snap.sequence == self.published_snapshot_sequence)
        {
            let mut bumped = (*snap).clone();
            bumped.sequence = self.published_snapshot_sequence.saturating_add(1);
            self.published_snapshot_sequence = bumped.sequence;
            self.notice_seq_bump_pending = false;
            self.shared.snapshot.store(Arc::new(bumped));
        } else {
            if snap.sequence > self.published_snapshot_sequence {
                self.published_snapshot_sequence = snap.sequence;
                self.notice_seq_bump_pending = false;
            }
            self.shared.snapshot.store(snap);
        }
    }

    fn flush_paste_notice_completions(&self) {
        let callbacks: Vec<RuntimeCompletion> = self
            .paste_notice_completions
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default();
        for done in callbacks {
            done();
        }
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

/// Extracts the best copyable payload from a non-plugin snapshot (Calculator, File, App,
/// Web, Snippet, Demo, or general ListItem) for keep-open copy shortcuts (`⌘C`/`⇧⌘C`/`Ctrl+C`).
pub(crate) fn resolve_non_plugin_copy_payload(
    snapshot: &UiStateSnapshot,
) -> Option<(String, String, &'static str)> {
    let selected = selected_list_item(snapshot);
    if let Some((ref id, _, _)) = selected {
        if let Some(val) = id
            .strip_prefix("calc:")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some((id.clone(), val.to_owned(), "计算结果"));
        }
        if let Some(path) = id
            .strip_prefix("file:")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some((id.clone(), path.to_owned(), "文件路径"));
        }
        if let Some(path) = id
            .strip_prefix("app:")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some((id.clone(), path.to_owned(), "应用路径"));
        }
        if let Some(url) = id.strip_prefix("web:").map(str::trim)
            && (url.starts_with("https://") || url.starts_with("http://"))
        {
            return Some((id.clone(), url.to_owned(), "链接"));
        }
    }
    let fallback_id = selected
        .as_ref()
        .map(|(id, _, _)| id.clone())
        .unwrap_or_else(|| "list:copy".into());
    if let Some(code) = find_code_block_text(&snapshot.root, Some("detail-code")) {
        return Some((fallback_id, code, "条目内容"));
    }
    if let Some(metric) = find_metric_text(&snapshot.root) {
        return Some((fallback_id, metric, "计算结果"));
    }
    if let Some(code) = find_code_block_text(&snapshot.root, None) {
        return Some((fallback_id, code, "条目内容"));
    }
    let (id, title, subtitle) = selected?;
    let text = subtitle
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let t = title.trim();
            (!t.is_empty()).then_some(t)
        })?;
    Some((id, text.to_owned(), "搜索结果"))
}

fn selected_list_item(snapshot: &UiStateSnapshot) -> Option<(String, String, Option<String>)> {
    let mut items = Vec::new();
    if let Some(results) = snapshot.root.children.iter().find(|n| n.id == "results") {
        collect_list_item_rows(results, &mut items);
    }
    if items.is_empty() {
        collect_list_item_rows(&snapshot.root, &mut items);
    }
    items
        .get(snapshot.keyboard.selected_index)
        .or_else(|| items.first())
        .cloned()
}

fn collect_list_item_rows(node: &SemanticNode, out: &mut Vec<(String, String, Option<String>)>) {
    if let Component::ListItem(item) = &node.component {
        out.push((node.id.clone(), item.title.clone(), item.subtitle.clone()));
    }
    for child in &node.children {
        collect_list_item_rows(child, out);
    }
}

fn find_code_block_text(node: &SemanticNode, target_id: Option<&str>) -> Option<String> {
    if let Component::CodeBlock(cb) = &node.component
        && target_id.is_none_or(|id| node.id == id)
        && !cb.code.trim().is_empty()
    {
        return Some(cb.code.trim().to_owned());
    }
    node.children
        .iter()
        .find_map(|child| find_code_block_text(child, target_id))
}

fn find_metric_text(node: &SemanticNode) -> Option<String> {
    if let Component::Metric(metric) = &node.component
        && !metric.value.trim().is_empty()
    {
        return Some(metric.value.trim().to_owned());
    }
    node.children.iter().find_map(find_metric_text)
}

fn is_ctrl_digit_key(kl: &str) -> bool {
    ["ctrl+", "control+"]
        .iter()
        .find_map(|p| kl.strip_prefix(p))
        .is_some_and(|d| d.len() == 1 && (b'1'..=b'9').contains(&d.as_bytes()[0]))
}

fn workflow_id_at(snapshot: &UiStateSnapshot, index: usize) -> Option<String> {
    collect_result_items(snapshot)
        .get(index)
        .map(|(_, id)| id.clone())
}

fn snapshot_contains_workflow_id(snapshot: &UiStateSnapshot, workflow_id: &str) -> bool {
    collect_result_items(snapshot)
        .iter()
        .any(|(_, id)| id == workflow_id)
}

#[derive(Clone, Copy)]
enum SelectionMove {
    Up,
    Down,
    Absolute(usize),
}

#[cfg(test)]
#[path = "runtime_worker_tests.rs"]
mod tests;
