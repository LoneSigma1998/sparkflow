//! Bounded non-blocking worker queue, overflow coalescing, and lock-free shared runtime
//! state for `KernelRuntime` (`#![forbid(unsafe_code)]`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use sparkflow_core_kernel::{
    ClipboardCapture, ClipboardOutcome, ExecutionOutcome, KernelError, PermissionChoice,
};
use sparkflow_ui_protocol::{UiIntent, UiIntentKind, UiStateSnapshot};

use crate::plugins::PluginQueryBatch;
use crate::runtime::RuntimeCompletion;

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
        | WorkerCommand::PasteDeliveryNotice { .. }
        | WorkerCommand::WakeOverflow
        | WorkerCommand::Shutdown => {}
    }
}

pub(super) fn pop_coalesced(queue: &mut VecDeque<WorkerCommand>) -> Option<WorkerCommand> {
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
