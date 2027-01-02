//! Strictly bounded FIFO worker queue, adjacent-only search coalescing (`P1-5`),
//! and sequence-bound lock-free/atomic runtime state (`P1-10`) for `KernelRuntime`
//! (`#![forbid(unsafe_code)]`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use sparkflow_core_kernel::{
    ClipboardCapture, ClipboardOutcome, ExecutionOutcome, KernelError, PermissionChoice,
};
use sparkflow_ui_protocol::{UiIntent, UiIntentKind, UiStateSnapshot};

use crate::plugins::PluginQueryBatch;
use crate::runtime::RuntimeCompletion;

/// Hard upper bound on total pending commands across the entire `KernelWorker` queue (`P1-5`).
pub(crate) const MAX_WORKER_DEQUE_LEN: usize = 128;
pub(crate) const SYNC_DISPATCH_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct SharedRuntimeState {
    pub(crate) snapshot: ArcSwap<UiStateSnapshot>,
    pub(crate) pending_hide_seq: AtomicU64,
    pub(crate) pending_open_studio: AtomicBool,
    pub(crate) pending_paste: Mutex<Option<(u64, String)>>,
    pub(crate) last_effect_seq: AtomicU64,
    pub(crate) shutting_down: AtomicBool,
    pub(crate) rerun_generation: AtomicU64,
    pub(crate) pending_saturation_notice: AtomicBool,
    pub(crate) saturated_count: AtomicU64,
    pub(crate) queue: Mutex<BoundedWorkQueue>,
    pub(crate) queue_cv: Condvar,
}

#[derive(Default)]
pub(crate) struct BoundedWorkQueue {
    entries: VecDeque<WorkerCommand>,
    latest_plugin_batch: Option<PendingPluginBatch>,
    max_observed_len: usize,
}

impl BoundedWorkQueue {
    pub(crate) fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_WORKER_DEQUE_LEN.min(64)),
            latest_plugin_batch: None,
            max_observed_len: 0,
        }
    }

    pub(crate) fn push(&mut self, cmd: WorkerCommand) -> Result<(), Box<WorkerCommand>> {
        match cmd {
            WorkerCommand::PluginBatch(batch) => {
                let keep_new = self.latest_plugin_batch.as_ref().is_none_or(|prev| {
                    batch.sequence > prev.sequence
                        || (batch.sequence == prev.sequence
                            && batch.rerun_generation >= prev.rerun_generation)
                });
                if keep_new {
                    self.latest_plugin_batch = Some(batch);
                }
                Ok(())
            }
            WorkerCommand::Intent(queued) if queued.is_search_changed() => {
                // Coalesce ONLY with an immediately preceding adjacent SearchChanged at the tail;
                // never reorder a newer SearchChanged ahead of an earlier non-search action.
                if let Some(WorkerCommand::Intent(prev)) = self.entries.back_mut()
                    && prev.is_search_changed()
                {
                    if queued.intent.sequence >= prev.intent.sequence {
                        let old = std::mem::replace(prev, queued);
                        prev.absorb_waiters_from(old);
                    } else {
                        prev.absorb_waiters_from(queued);
                    }
                    return Ok(());
                }
                if self.entries.len() >= MAX_WORKER_DEQUE_LEN {
                    return Err(Box::new(WorkerCommand::Intent(queued)));
                }
                self.entries.push_back(WorkerCommand::Intent(queued));
                self.max_observed_len = self.max_observed_len.max(self.entries.len());
                Ok(())
            }
            WorkerCommand::FlushSaturationNotice => Ok(()),
            other => {
                if self.entries.len() >= MAX_WORKER_DEQUE_LEN {
                    return Err(Box::new(other));
                }
                self.entries.push_back(other);
                self.max_observed_len = self.max_observed_len.max(self.entries.len());
                Ok(())
            }
        }
    }

    pub(crate) fn pop_next(&mut self) -> Option<WorkerCommand> {
        if let Some(cmd) = pop_coalesced(&mut self.entries) {
            return Some(cmd);
        }
        self.latest_plugin_batch
            .take()
            .map(WorkerCommand::PluginBatch)
    }

    pub(crate) fn drain_remaining(&mut self) -> Vec<WorkerCommand> {
        let mut drained: Vec<WorkerCommand> = self.entries.drain(..).collect();
        if let Some(batch) = self.latest_plugin_batch.take() {
            drained.push(WorkerCommand::PluginBatch(batch));
        }
        drained
    }

    #[cfg(test)]
    pub(crate) fn max_observed_len(&self) -> usize {
        self.max_observed_len
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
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

pub(super) fn signal_waiters(
    sync_done: Option<SyncSender<()>>,
    extra_waiters: Vec<SyncSender<()>>,
) {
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
    PasteDeliveryNotice {
        title: String,
        body: String,
    },
    FlushSaturationNotice,
}

impl SharedRuntimeState {
    pub(crate) fn new(initial: Arc<UiStateSnapshot>) -> Self {
        Self {
            snapshot: ArcSwap::from(initial),
            pending_hide_seq: AtomicU64::new(0),
            pending_open_studio: AtomicBool::new(false),
            pending_paste: Mutex::new(None),
            last_effect_seq: AtomicU64::new(0),
            shutting_down: AtomicBool::new(false),
            rerun_generation: AtomicU64::new(0),
            pending_saturation_notice: AtomicBool::new(false),
            saturated_count: AtomicU64::new(0),
            queue: Mutex::new(BoundedWorkQueue::new()),
            queue_cv: Condvar::new(),
        }
    }

    /// Binds `pending_hide_seq` and `pending_paste` atomically to the producing action's
    /// snapshot `sequence`. Stale sequences (`sequence < last_effect_seq`) are ignored so
    /// delayed or unrelated refreshes can never clobber a newer action's state (`P1-10`).
    pub(crate) fn sync_outcome_for_sequence(
        &self,
        sequence: u64,
        outcome: Option<ExecutionOutcome>,
        paste_text: Option<String>,
    ) {
        let Ok(mut paste_guard) = self.pending_paste.lock() else {
            return;
        };
        if sequence < self.last_effect_seq.load(Ordering::Acquire) {
            return;
        }
        self.last_effect_seq.store(sequence, Ordering::Release);
        let Some(outcome) = outcome else {
            self.pending_hide_seq.store(0, Ordering::Release);
            *paste_guard = None;
            return;
        };
        let hide_seq = if outcome.should_hide_panel && sequence > 0 {
            sequence
        } else {
            0
        };
        self.pending_hide_seq.store(hide_seq, Ordering::Release);
        if outcome.open_studio {
            self.pending_open_studio.store(true, Ordering::Release);
        }
        *paste_guard = outcome
            .paste_to_frontmost
            .then_some(paste_text)
            .flatten()
            .filter(|_| sequence > 0)
            .map(|text| (sequence, text));
    }

    pub(crate) fn set_keep_open_for_sequence(&self, sequence: u64) {
        self.sync_outcome_for_sequence(sequence, None, None);
    }

    pub(crate) fn should_hide_for_sequence(&self, sequence: u64) -> bool {
        sequence > 0 && self.pending_hide_seq.load(Ordering::Acquire) == sequence
    }

    /// Consumes the pending paste payload iff it was produced by `sequence` (`P1-10`).
    /// Never consumes or clobbers a newer action's payload (`paste_seq > sequence`).
    pub(crate) fn consume_paste_for_sequence(&self, sequence: u64) -> Option<String> {
        if sequence == 0 {
            return None;
        }
        let mut guard = self.pending_paste.lock().ok()?;
        match guard.as_ref() {
            Some((paste_seq, _)) if *paste_seq == sequence => guard.take().map(|(_, text)| text),
            Some((paste_seq, _)) if *paste_seq < sequence => {
                *guard = None;
                None
            }
            _ => None,
        }
    }

    pub(crate) fn notify_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.queue_cv.notify_all();
    }

    /// Blocks the single worker thread until the next queued command arrives, `due_at`
    /// elapses for a scheduled rerun, a saturation notice is pending, or shutdown begins.
    pub(crate) fn wait_next_command(&self, due_at: Option<Instant>) -> Option<WorkerCommand> {
        let mut guard = self.queue.lock().ok()?;
        loop {
            if self.shutting_down.load(Ordering::Acquire) {
                return None;
            }
            if let Some(cmd) = guard.pop_next() {
                return Some(cmd);
            }
            if self.pending_saturation_notice.load(Ordering::Acquire) {
                return Some(WorkerCommand::FlushSaturationNotice);
            }
            if let Some(deadline) = due_at {
                let now = Instant::now();
                if now >= deadline {
                    return None;
                }
                let (next_guard, res) = self
                    .queue_cv
                    .wait_timeout(guard, deadline.saturating_duration_since(now))
                    .ok()?;
                guard = next_guard;
                if res.timed_out() {
                    return None;
                }
            } else {
                guard = self.queue_cv.wait(guard).ok()?;
            }
        }
    }

    pub(crate) fn drain_on_shutdown(&self) {
        let remaining = self
            .queue
            .lock()
            .map(|mut q| q.drain_remaining())
            .unwrap_or_default();
        for cmd in remaining {
            complete_on_disconnect(cmd, false);
        }
    }

    #[cfg(test)]
    pub(crate) fn max_observed_queue_len(&self) -> usize {
        self.queue.lock().map(|q| q.max_observed_len()).unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn saturated_drop_count(&self) -> u64 {
        self.saturated_count.load(Ordering::Acquire)
    }
}

pub(crate) fn enqueue_non_blocking(shared: &SharedRuntimeState, cmd: WorkerCommand) -> bool {
    if shared.shutting_down.load(Ordering::Acquire) {
        complete_on_disconnect(cmd, false);
        return false;
    }
    let pushed = {
        let Ok(mut queue) = shared.queue.lock() else {
            complete_on_disconnect(cmd, false);
            return false;
        };
        if shared.shutting_down.load(Ordering::Acquire) {
            drop(queue);
            complete_on_disconnect(cmd, false);
            return false;
        }
        queue.push(cmd)
    };
    match pushed {
        Ok(()) => {
            shared.queue_cv.notify_one();
            true
        }
        Err(rejected) => {
            shared.saturated_count.fetch_add(1, Ordering::AcqRel);
            shared
                .pending_saturation_notice
                .store(true, Ordering::Release);
            shared.queue_cv.notify_one();
            complete_on_disconnect(*rejected, true);
            false
        }
    }
}

pub(super) fn complete_on_disconnect(cmd: WorkerCommand, saturated: bool) {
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
            let err = if saturated {
                KernelError::Snapshot("操作队列已满，已拒绝该剪贴板写入".into())
            } else {
                KernelError::Poisoned
            };
            let _ = reply.try_send(Err(err));
        }
        WorkerCommand::ClipboardCapture(_)
        | WorkerCommand::PluginBatch(_)
        | WorkerCommand::PasteDeliveryNotice { .. }
        | WorkerCommand::FlushSaturationNotice => {}
    }
}

/// Pops the next command from `queue`, coalescing ONLY immediately adjacent
/// `SearchChanged` intents at the front and strictly preserving order across all
/// non-search actions (`P1-5`).
pub(super) fn pop_coalesced(queue: &mut VecDeque<WorkerCommand>) -> Option<WorkerCommand> {
    let front = queue.pop_front()?;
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
    Some(WorkerCommand::Intent(current))
}

fn is_queued_search(cmd: Option<&WorkerCommand>) -> bool {
    matches!(cmd, Some(WorkerCommand::Intent(q)) if q.is_search_changed())
}
