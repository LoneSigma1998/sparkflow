//! Bounded pipe teardown, atomic slot reservation, and async process-tree reaper
//! (R5-P1-5 / R6-P1-2 / R6-P1-3 / R6-P1-16).
//!
//! When an external child times out or spawns a detached descendant (e.g. via
//! `setsid`) that inherits stdin/stderr pipe descriptors, waiting unconditionally
//! on `handle.join()` or calling blocking `kill_process_tree` / `child.wait()` on
//! the caller thread would stall the action path, while dropping `JoinHandle`
//! would silently detach the worker thread.
//!
//! [`PipeTeardownReaper`] maintains two verified background workers:
//! - `sf-pipe-reaper`: polls transferred pipe `JoinHandle`s with head-of-line
//!   immunity and joins each handle in O(1) once `is_finished()` is true.
//! - `sf-proc-killer`: performs asynchronous process-tree termination and
//!   non-blocking `child.try_wait()` reaping so caller threads never block on
//!   kill/wait syscalls.
//!
//! Callers atomically reserve worst-case slots before spawning a child via
//! [`PipeTeardownReaper::reserve_slots`]. Unused slots are released on `Drop`;
//! transferred slots are released ONLY after the reaped `JoinHandle` or child
//! teardown actually completes.

use crate::executor::{ActionError, kill_process_tree_by_pid};
use std::{
    collections::VecDeque,
    io,
    process::Child,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

pub(crate) const PIPE_DRAIN_INITIAL_GRACE: Duration = Duration::from_millis(50);
pub(crate) const PIPE_TEARDOWN_TOTAL_BUDGET: Duration = Duration::from_millis(250);
const REAPER_POLL_INTERVAL: Duration = Duration::from_millis(20);
const KILLER_POLL_INTERVAL: Duration = Duration::from_millis(10);
const DETACHED_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const KILLER_RETRY_INTERVAL: Duration = Duration::from_millis(50);
pub(crate) const MAX_PENDING_PIPE_TEARDOWNS: usize = 256;
pub(crate) const MAX_PENDING_DETACHED_WAIT: usize = 256;

/// Result reported by the chunked stdin writer thread so callers can strictly
/// verify full-payload delivery (R6-P1-16).
#[derive(Debug)]
pub(crate) struct StdinWriteReport {
    pub(crate) bytes_written: usize,
    pub(crate) expected_bytes: usize,
    pub(crate) cancelled_or_timed_out: bool,
    pub(crate) io_result: io::Result<()>,
}

/// Owned teardown record transferred by value to [`PipeTeardownReaper`] when a
/// pipe worker remains blocked past the bounded action-path wait window.
pub(crate) struct PendingPipeTeardown {
    pub(crate) handle: thread::JoinHandle<()>,
    pub(crate) child_pid: u32,
    pub(crate) cancel: Arc<AtomicBool>,
}

struct PendingProcessKill {
    child: Option<Child>,
    child_pid: u32,
    killed_once: bool,
    retry_at: Option<Instant>,
}

struct QueueInner {
    pipe_queue: VecDeque<PendingPipeTeardown>,
    kill_queue: VecDeque<PendingProcessKill>,
    detached_wait_queue: VecDeque<Child>,
    reserved_slots: usize,
    joining_slots: usize,
    detached_reserved_slots: usize,
    detached_checking_slots: usize,
}

impl QueueInner {
    fn new() -> Self {
        Self {
            pipe_queue: VecDeque::with_capacity(16),
            kill_queue: VecDeque::with_capacity(8),
            detached_wait_queue: VecDeque::with_capacity(16),
            reserved_slots: 0,
            joining_slots: 0,
            detached_reserved_slots: 0,
            detached_checking_slots: 0,
        }
    }

    fn occupied(&self) -> usize {
        self.pipe_queue.len() + self.kill_queue.len() + self.reserved_slots + self.joining_slots
    }

    fn active_teardowns(&self) -> usize {
        self.pipe_queue.len() + self.kill_queue.len() + self.joining_slots
    }

    fn detached_occupied(&self) -> usize {
        self.detached_wait_queue.len() + self.detached_reserved_slots + self.detached_checking_slots
    }

    fn detached_active(&self) -> usize {
        self.detached_wait_queue.len() + self.detached_checking_slots
    }
}

struct ReaperState {
    inner: Mutex<QueueInner>,
    pipe_cvar: Condvar,
    killer_cvar: Condvar,
    shutdown: AtomicBool,
    pipe_worker_alive: AtomicBool,
    killer_worker_alive: AtomicBool,
    occupied_slots: AtomicUsize,
    pending: AtomicUsize,
    detached_occupied: AtomicUsize,
    detached_pending: AtomicUsize,
    enqueued_total: AtomicU64,
    joined_total: AtomicU64,
    detached_reaped_total: AtomicU64,
    last_reaped_pid: AtomicU32,
}

impl ReaperState {
    fn new() -> Self {
        Self {
            inner: Mutex::new(QueueInner::new()),
            pipe_cvar: Condvar::new(),
            killer_cvar: Condvar::new(),
            shutdown: AtomicBool::new(false),
            pipe_worker_alive: AtomicBool::new(false),
            killer_worker_alive: AtomicBool::new(false),
            occupied_slots: AtomicUsize::new(0),
            pending: AtomicUsize::new(0),
            detached_occupied: AtomicUsize::new(0),
            detached_pending: AtomicUsize::new(0),
            enqueued_total: AtomicU64::new(0),
            joined_total: AtomicU64::new(0),
            detached_reaped_total: AtomicU64::new(0),
            last_reaped_pid: AtomicU32::new(0),
        }
    }

    fn sync_counters_locked(&self, inner: &QueueInner) {
        self.occupied_slots
            .store(inner.occupied(), Ordering::Release);
        self.pending
            .store(inner.active_teardowns(), Ordering::Release);
        self.detached_occupied
            .store(inner.detached_occupied(), Ordering::Release);
        self.detached_pending
            .store(inner.detached_active(), Ordering::Release);
    }

    fn finish_ready_pipe_batch(&self, ready: Vec<PendingPipeTeardown>) {
        if ready.is_empty() {
            return;
        }
        let batch_len = ready.len();
        let mut last_pid = 0_u32;
        for item in ready {
            debug_assert!(
                item.handle.is_finished(),
                "finish_ready_pipe_batch must only join already-finished JoinHandles"
            );
            last_pid = item.child_pid;
            let _ = item.handle.join();
        }
        if last_pid != 0 {
            self.last_reaped_pid.store(last_pid, Ordering::Release);
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.joining_slots = guard.joining_slots.saturating_sub(batch_len);
        self.joined_total
            .fetch_add(batch_len as u64, Ordering::AcqRel);
        self.sync_counters_locked(&guard);
    }
}

struct WorkerAliveGuard {
    state: Arc<ReaperState>,
    is_killer: bool,
}

impl Drop for WorkerAliveGuard {
    fn drop(&mut self) {
        if self.is_killer {
            self.state
                .killer_worker_alive
                .store(false, Ordering::Release);
        } else {
            self.state.pipe_worker_alive.store(false, Ordering::Release);
        }
    }
}

/// Retryable registry managing a verified [`PipeTeardownReaper`] instance.
///
/// Unlike `OnceLock`, thread spawn failures are never cached or poisoned: the
/// call returns `Err(ActionError::ExecutionFailed(...))` fail-closed and a
/// subsequent invocation retries spawning cleanly.
pub(crate) struct ReaperRegistry {
    slot: Mutex<Option<Arc<PipeTeardownReaper>>>,
    max_pending: usize,
}

impl ReaperRegistry {
    pub(crate) const fn new(max_pending: usize) -> Self {
        Self {
            slot: Mutex::new(None),
            max_pending,
        }
    }

    pub(crate) fn get_or_spawn(&self) -> Result<Arc<PipeTeardownReaper>, ActionError> {
        self.get_or_spawn_with(|name, task| thread::Builder::new().name(name.into()).spawn(task))
    }

    pub(crate) fn get_or_spawn_with<F>(
        &self,
        mut spawner: F,
    ) -> Result<Arc<PipeTeardownReaper>, ActionError>
    where
        F: FnMut(&str, Box<dyn FnOnce() + Send + 'static>) -> io::Result<thread::JoinHandle<()>>,
    {
        let mut guard = self
            .slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = guard.as_ref()
            && existing.is_worker_alive()
        {
            return Ok(Arc::clone(existing));
        }
        let spawned = Arc::new(PipeTeardownReaper::try_spawn_with(
            self.max_pending,
            &mut spawner,
        )?);
        *guard = Some(Arc::clone(&spawned));
        Ok(spawned)
    }
}

static GLOBAL_PIPE_TEARDOWN_REAPER: ReaperRegistry =
    ReaperRegistry::new(MAX_PENDING_PIPE_TEARDOWNS);

/// Atomic capacity reservation held by a command execution from before
/// `Command::spawn()` through teardown completion.
///
/// Unused slots are released automatically on `Drop`; transferred slots remain
/// charged against [`PipeTeardownReaper::max_pending`] until the reaped
/// `JoinHandle` or process-tree teardown finishes.
pub(crate) struct ReaperSlotReservation {
    reaper: Arc<PipeTeardownReaper>,
    remaining: usize,
}

impl ReaperSlotReservation {
    #[cfg(test)]
    pub(crate) fn remaining_slots(&self) -> usize {
        self.remaining
    }

    /// Atomically transfers one reserved slot into a pending pipe `JoinHandle`
    /// reaper entry.
    pub(crate) fn enqueue_pipe(&mut self, item: PendingPipeTeardown) {
        item.cancel.store(true, Ordering::Release);
        debug_assert!(
            self.remaining > 0,
            "ReaperSlotReservation exhausted before enqueue_pipe"
        );
        let consume_reserved = if self.remaining > 0 {
            self.remaining -= 1;
            true
        } else {
            false
        };
        self.reaper.enqueue_pipe_internal(item, consume_reserved);
    }

    /// Atomically transfers one reserved slot into an asynchronous process-tree
    /// kill & reap task executed on the dedicated `sf-proc-killer` worker.
    pub(crate) fn enqueue_process_kill(&mut self, child: Option<Child>, child_pid: u32) {
        if child.is_none() && child_pid == 0 {
            return;
        }
        debug_assert!(
            self.remaining > 0,
            "ReaperSlotReservation exhausted before enqueue_process_kill"
        );
        let consume_reserved = if self.remaining > 0 {
            self.remaining -= 1;
            true
        } else {
            false
        };
        self.reaper
            .enqueue_process_kill_internal(child, child_pid, consume_reserved);
    }
}

impl Drop for ReaperSlotReservation {
    fn drop(&mut self) {
        if self.remaining > 0 {
            let release = self.remaining;
            self.remaining = 0;
            let mut guard = self
                .reaper
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.reserved_slots = guard.reserved_slots.saturating_sub(release);
            self.reaper.state.sync_counters_locked(&guard);
        }
    }
}

/// Atomic capacity reservation held by a `LaunchMode::Detached` command from
/// before `Command::spawn()` until the live child either exits immediately or
/// is transferred into the bounded wait-only reaper queue (`P2-14`).
///
/// Unused reservations (e.g. if `spawn()` fails or the child exits immediately)
/// are automatically released on `Drop` so slots never leak and live unwaited
/// `Child` handles are never evicted.
pub(crate) struct DetachedWaitSlotReservation {
    reaper: Arc<PipeTeardownReaper>,
    active: bool,
}

impl DetachedWaitSlotReservation {
    /// Transfers a running detached child into the bounded wait-only reaper
    /// queue, consuming this pre-reserved slot.
    pub(crate) fn enqueue_detached(mut self, child: Child) {
        if self.active {
            self.active = false;
            self.reaper.enqueue_detached_with_reservation(child);
        }
    }
}

impl Drop for DetachedWaitSlotReservation {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            let mut guard = self
                .reaper
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.detached_reserved_slots = guard.detached_reserved_slots.saturating_sub(1);
            self.reaper.state.sync_counters_locked(&guard);
        }
    }
}

/// Process-wide bounded background reaper for pipe drainer/writer threads and
/// asynchronous process-tree termination.
pub(crate) struct PipeTeardownReaper {
    state: Arc<ReaperState>,
    max_pending: usize,
}

impl PipeTeardownReaper {
    /// Returns a verified live process-wide [`PipeTeardownReaper`], failing
    /// closed (without poisoning future retries) if worker thread creation fails.
    pub(crate) fn global() -> Result<Arc<Self>, ActionError> {
        GLOBAL_PIPE_TEARDOWN_REAPER.get_or_spawn()
    }

    #[cfg(test)]
    pub(crate) fn with_capacity(max_pending: usize) -> Result<Arc<Self>, ActionError> {
        let mut spawner = |name: &str, task: Box<dyn FnOnce() + Send + 'static>| {
            thread::Builder::new().name(name.into()).spawn(task)
        };
        Ok(Arc::new(Self::try_spawn_with(max_pending, &mut spawner)?))
    }

    fn try_spawn_with<F>(max_pending: usize, spawner: &mut F) -> Result<Self, ActionError>
    where
        F: FnMut(&str, Box<dyn FnOnce() + Send + 'static>) -> io::Result<thread::JoinHandle<()>>,
    {
        let state = Arc::new(ReaperState::new());
        state.pipe_worker_alive.store(true, Ordering::Release);
        let pipe_state = Arc::clone(&state);
        let pipe_handle = match spawner(
            "sf-pipe-reaper",
            Box::new(move || {
                let _alive = WorkerAliveGuard {
                    state: Arc::clone(&pipe_state),
                    is_killer: false,
                };
                reaper_loop(pipe_state);
            }),
        ) {
            Ok(handle) => handle,
            Err(err) => {
                state.pipe_worker_alive.store(false, Ordering::Release);
                state.shutdown.store(true, Ordering::Release);
                return Err(ActionError::ExecutionFailed(format!(
                    "failed to spawn pipe teardown reaper worker: {err}"
                )));
            }
        };

        state.killer_worker_alive.store(true, Ordering::Release);
        let killer_state = Arc::clone(&state);
        if let Err(err) = spawner(
            "sf-proc-killer",
            Box::new(move || {
                let _alive = WorkerAliveGuard {
                    state: Arc::clone(&killer_state),
                    is_killer: true,
                };
                process_killer_loop(killer_state);
            }),
        ) {
            state.killer_worker_alive.store(false, Ordering::Release);
            {
                let _guard = state
                    .inner
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.shutdown.store(true, Ordering::Release);
            }
            state.pipe_cvar.notify_all();
            let _ = pipe_handle.join();
            return Err(ActionError::ExecutionFailed(format!(
                "failed to spawn async process-tree killer worker: {err}"
            )));
        }

        Ok(Self { state, max_pending })
    }

    pub(crate) fn is_worker_alive(&self) -> bool {
        self.state.pipe_worker_alive.load(Ordering::Acquire)
            && self.state.killer_worker_alive.load(Ordering::Acquire)
    }

    /// Atomically reserves `count` worst-case teardown slots before a child
    /// process is spawned. Fails closed if the reaper workers are dead or if
    /// `occupied + count > max_pending`.
    pub(crate) fn reserve_slots(
        self: &Arc<Self>,
        count: usize,
    ) -> Result<ReaperSlotReservation, ActionError> {
        if !self.is_worker_alive() {
            return Err(ActionError::ExecutionFailed(
                "pipe teardown reaper worker is not alive; refusing command".into(),
            ));
        }
        let cap = self.max_pending.min(MAX_PENDING_PIPE_TEARDOWNS);
        if count > cap {
            return Err(ActionError::ExecutionFailed(format!(
                "requested {count} reaper slots exceeds capacity {cap}"
            )));
        }

        for attempt in 0..2 {
            let mut ready = Vec::new();
            {
                let mut guard = self
                    .state
                    .inner
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if guard.occupied().saturating_add(count) <= cap {
                    guard.reserved_slots = guard.reserved_slots.saturating_add(count);
                    self.state.sync_counters_locked(&guard);
                    return Ok(ReaperSlotReservation {
                        reaper: Arc::clone(self),
                        remaining: count,
                    });
                }
                if attempt == 0 {
                    extract_finished(&mut guard.pipe_queue, &mut ready);
                    guard.joining_slots = guard.joining_slots.saturating_add(ready.len());
                    self.state.sync_counters_locked(&guard);
                }
            }
            if ready.is_empty() {
                break;
            }
            self.state.finish_ready_pipe_batch(ready);
        }

        Err(ActionError::ExecutionFailed(
            "pipe teardown reaper at capacity; refusing new wait-with-timeout command".into(),
        ))
    }

    fn enqueue_pipe_internal(&self, item: PendingPipeTeardown, consume_reserved: bool) {
        let mut ready = Vec::new();
        {
            let mut guard = self
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            extract_finished(&mut guard.pipe_queue, &mut ready);
            guard.joining_slots = guard.joining_slots.saturating_add(ready.len());
            if consume_reserved {
                guard.reserved_slots = guard.reserved_slots.saturating_sub(1);
            }
            guard.pipe_queue.push_back(item);
            self.state.enqueued_total.fetch_add(1, Ordering::AcqRel);
            self.state.sync_counters_locked(&guard);
            self.state.pipe_cvar.notify_one();
        }
        self.state.finish_ready_pipe_batch(ready);
    }

    fn enqueue_process_kill_internal(
        &self,
        child: Option<Child>,
        child_pid: u32,
        consume_reserved: bool,
    ) {
        let mut guard = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if consume_reserved {
            guard.reserved_slots = guard.reserved_slots.saturating_sub(1);
        }
        guard.kill_queue.push_back(PendingProcessKill {
            child,
            child_pid,
            killed_once: false,
            retry_at: None,
        });
        self.state.enqueued_total.fetch_add(1, Ordering::AcqRel);
        self.state.sync_counters_locked(&guard);
        self.state.killer_cvar.notify_one();
    }

    /// Atomically reserves a bounded detached-wait slot BEFORE spawning a
    /// `LaunchMode::Detached` child process (`P2-14`).
    ///
    /// First reaps any already-exited children in the detached queue via
    /// non-blocking `try_wait()`. If all capacity slots remain occupied by
    /// live, checking, or reserved detached processes, returns a clean bounded
    /// capacity error instead of evicting unwaited live `Child` handles.
    pub(crate) fn reserve_detached_slot(
        self: &Arc<Self>,
    ) -> Result<DetachedWaitSlotReservation, ActionError> {
        if !self.is_worker_alive() {
            return Err(ActionError::ExecutionFailed(
                "pipe teardown reaper worker is not alive; refusing detached command".into(),
            ));
        }
        let cap = self.max_pending.clamp(1, MAX_PENDING_DETACHED_WAIT);
        let mut guard = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut reaped = 0_u64;
        let mut idx = 0;
        while idx < guard.detached_wait_queue.len() {
            if matches!(guard.detached_wait_queue[idx].try_wait(), Ok(None)) {
                idx += 1;
            } else {
                let _ = guard.detached_wait_queue.remove(idx);
                reaped += 1;
            }
        }
        if reaped > 0 {
            self.state
                .detached_reaped_total
                .fetch_add(reaped, Ordering::AcqRel);
        }
        if guard.detached_occupied() >= cap {
            self.state.sync_counters_locked(&guard);
            return Err(ActionError::ExecutionFailed(format!(
                "detached wait reaper at capacity ({cap}); refusing new detached command"
            )));
        }
        guard.detached_reserved_slots = guard.detached_reserved_slots.saturating_add(1);
        self.state.sync_counters_locked(&guard);
        Ok(DetachedWaitSlotReservation {
            reaper: Arc::clone(self),
            active: true,
        })
    }

    /// Transfers a detached desktop child (`open`, `qlmanage`, `xdg-open`) into
    /// the bounded wait-only reaper queue using a pre-reserved slot so exited
    /// children are reaped via non-blocking `try_wait()` with zero zombies and
    /// without EVER killing still-running desktop apps or evicting live handles
    /// (`P1-7`, `P2-14`).
    fn enqueue_detached_with_reservation(&self, mut child: Child) {
        if !matches!(child.try_wait(), Ok(None)) {
            let mut guard = self
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.detached_reserved_slots = guard.detached_reserved_slots.saturating_sub(1);
            self.state
                .detached_reaped_total
                .fetch_add(1, Ordering::AcqRel);
            self.state.sync_counters_locked(&guard);
            return;
        }
        let mut guard = self
            .state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.detached_reserved_slots = guard.detached_reserved_slots.saturating_sub(1);
        guard.detached_wait_queue.push_back(child);
        self.state.sync_counters_locked(&guard);
        self.state.killer_cvar.notify_one();
    }

    #[cfg(test)]
    pub(crate) fn pending_count(&self) -> usize {
        self.state.pending.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn occupied_slot_count(&self) -> usize {
        self.state.occupied_slots.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn enqueued_count(&self) -> u64 {
        self.state.enqueued_total.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn joined_count(&self) -> u64 {
        self.state.joined_total.load(Ordering::Acquire)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn detached_occupied_count(&self) -> usize {
        self.state.detached_occupied.load(Ordering::Acquire)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn detached_pending_count(&self) -> usize {
        self.state.detached_pending.load(Ordering::Acquire)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn detached_reaped_count(&self) -> u64 {
        self.state.detached_reaped_total.load(Ordering::Acquire)
    }
}

impl Drop for PipeTeardownReaper {
    fn drop(&mut self) {
        {
            let _guard = self
                .state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.state.shutdown.store(true, Ordering::Release);
        }
        self.state.pipe_cvar.notify_all();
        self.state.killer_cvar.notify_all();
    }
}

fn extract_finished(
    queue: &mut VecDeque<PendingPipeTeardown>,
    ready: &mut Vec<PendingPipeTeardown>,
) {
    let mut idx = 0;
    while idx < queue.len() {
        if queue[idx].handle.is_finished() {
            if let Some(item) = queue.remove(idx) {
                ready.push(item);
            }
        } else {
            idx += 1;
        }
    }
}

fn reaper_loop(state: Arc<ReaperState>) {
    loop {
        let mut ready = Vec::new();
        {
            let mut guard = state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            while guard.pipe_queue.is_empty() {
                if state.shutdown.load(Ordering::Acquire) {
                    return;
                }
                guard = state
                    .pipe_cvar
                    .wait(guard)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            extract_finished(&mut guard.pipe_queue, &mut ready);
            if ready.is_empty() {
                let (mut next_guard, _) = state
                    .pipe_cvar
                    .wait_timeout(guard, REAPER_POLL_INTERVAL)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                extract_finished(&mut next_guard.pipe_queue, &mut ready);
                next_guard.joining_slots = next_guard.joining_slots.saturating_add(ready.len());
                state.sync_counters_locked(&next_guard);
            } else {
                guard.joining_slots = guard.joining_slots.saturating_add(ready.len());
                state.sync_counters_locked(&guard);
            }
        }
        state.finish_ready_pipe_batch(ready);
    }
}

fn process_killer_loop(state: Arc<ReaperState>) {
    loop {
        let (batch, detached_batch): (Vec<PendingProcessKill>, Vec<Child>) = {
            let mut guard = state
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            while guard.kill_queue.is_empty() && guard.detached_wait_queue.is_empty() {
                if state.shutdown.load(Ordering::Acquire) {
                    return;
                }
                guard = state
                    .killer_cvar
                    .wait(guard)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            let drained: Vec<PendingProcessKill> = guard.kill_queue.drain(..).collect();
            let detached: Vec<Child> = guard.detached_wait_queue.drain(..).collect();
            guard.joining_slots = guard.joining_slots.saturating_add(drained.len());
            guard.detached_checking_slots =
                guard.detached_checking_slots.saturating_add(detached.len());
            state.sync_counters_locked(&guard);
            (drained, detached)
        };

        let batch_len = batch.len();
        let detached_batch_len = detached_batch.len();
        let mut still_alive = Vec::new();
        let mut completed = 0_u64;
        let now = Instant::now();

        for mut item in batch {
            let should_signal =
                !item.killed_once || item.retry_at.is_some_and(|retry_at| now >= retry_at);
            if should_signal {
                kill_process_tree_by_pid(item.child_pid);
                if let Some(child) = item.child.as_mut() {
                    let _ = child.kill();
                }
                item.killed_once = true;
                item.retry_at = Some(Instant::now() + KILLER_RETRY_INTERVAL);
            }

            match item.child.as_mut() {
                None => {
                    completed += 1;
                }
                Some(child) => match child.try_wait() {
                    Ok(Some(_)) | Err(_) => {
                        completed += 1;
                    }
                    Ok(None) => {
                        still_alive.push(item);
                    }
                },
            }
        }

        // Wait-only reaping for detached desktop commands: NEVER kill still-running apps.
        let mut still_running_detached = Vec::new();
        let mut detached_reaped = 0_u64;
        for mut child in detached_batch {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => {
                    detached_reaped += 1;
                }
                Ok(None) => {
                    still_running_detached.push(child);
                }
            }
        }

        let mut guard = state
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.joining_slots = guard.joining_slots.saturating_sub(batch_len);
        guard.detached_checking_slots = guard
            .detached_checking_slots
            .saturating_sub(detached_batch_len);
        let had_new_arrivals =
            !guard.kill_queue.is_empty() || !guard.detached_wait_queue.is_empty();
        for item in still_alive {
            guard.kill_queue.push_back(item);
        }
        for child in still_running_detached {
            guard.detached_wait_queue.push_back(child);
        }
        if completed > 0 {
            state.joined_total.fetch_add(completed, Ordering::AcqRel);
        }
        if detached_reaped > 0 {
            state
                .detached_reaped_total
                .fetch_add(detached_reaped, Ordering::AcqRel);
        }
        state.sync_counters_locked(&guard);
        if !had_new_arrivals {
            if !guard.kill_queue.is_empty() {
                let _ = state
                    .killer_cvar
                    .wait_timeout(guard, KILLER_POLL_INTERVAL)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            } else if !guard.detached_wait_queue.is_empty() {
                let _ = state
                    .killer_cvar
                    .wait_timeout(guard, DETACHED_WAIT_POLL_INTERVAL)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }
    }
}

/// Hands off a timed-out or failed child process plus any active pipe worker
/// threads asynchronously to the verified background reaper using pre-reserved
/// slots, without blocking the caller thread on `kill_process_tree` or `wait()`.
pub(crate) fn handoff_async_command_teardown(
    child: Child,
    child_pid: u32,
    stdin_writer: Option<(&Arc<AtomicBool>, thread::JoinHandle<()>)>,
    stderr_drainer: Option<(&Arc<AtomicBool>, thread::JoinHandle<()>)>,
    reservation: &mut ReaperSlotReservation,
) {
    reservation.enqueue_process_kill(Some(child), child_pid);
    if let Some((cancel, handle)) = stdin_writer {
        cancel.store(true, Ordering::Release);
        if handle.is_finished() {
            let _ = handle.join();
        } else {
            reservation.enqueue_pipe(PendingPipeTeardown {
                handle,
                child_pid,
                cancel: Arc::clone(cancel),
            });
        }
    }
    if let Some((cancel, handle)) = stderr_drainer {
        cancel.store(true, Ordering::Release);
        if handle.is_finished() {
            let _ = handle.join();
        } else {
            reservation.enqueue_pipe(PendingPipeTeardown {
                handle,
                child_pid,
                cancel: Arc::clone(cancel),
            });
        }
    }
}

/// Waits for the stdin writer up to the shared `teardown_deadline`, verifying
/// full-payload delivery (`bytes_written == expected_bytes`, `io_result.is_ok()`,
/// not cancelled/timed out). If the writer remains blocked past the initial grace
/// window, dispatches asynchronous process-tree teardown once (never blocking
/// the caller thread) and hands off the handle to the reaper if still blocked at
/// `teardown_deadline`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_stdin_writer_with_deadline(
    cancel: &Arc<AtomicBool>,
    rx: mpsc::Receiver<StdinWriteReport>,
    handle: thread::JoinHandle<()>,
    child: &mut Option<Child>,
    child_pid: u32,
    expected_bytes: usize,
    teardown_deadline: Instant,
    kill_dispatched: &mut bool,
    reservation: &mut ReaperSlotReservation,
) -> Result<(), ActionError> {
    let initial_wait =
        PIPE_DRAIN_INITIAL_GRACE.min(teardown_deadline.saturating_duration_since(Instant::now()));
    match rx.recv_timeout(initial_wait) {
        Ok(report) => {
            let _ = handle.join();
            return verify_stdin_write_report(report, expected_bytes);
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = handle.join();
            return Err(ActionError::ExecutionFailed(format!(
                "stdin writer terminated without reporting completion (expected {expected_bytes} bytes)"
            )));
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {}
    }

    cancel.store(true, Ordering::Release);
    if !*kill_dispatched && child_pid != 0 {
        *kill_dispatched = true;
        reservation.enqueue_process_kill(child.take(), child_pid);
    }

    let remaining = teardown_deadline.saturating_duration_since(Instant::now());
    if !remaining.is_zero() {
        match rx.recv_timeout(remaining) {
            Ok(report) => {
                let _ = handle.join();
                return verify_stdin_write_report(report, expected_bytes);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = handle.join();
                return Err(ActionError::ExecutionFailed(format!(
                    "stdin writer disconnected after cancellation (expected {expected_bytes} bytes)"
                )));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }

    if handle.is_finished() {
        let _ = handle.join();
        if let Ok(report) = rx.try_recv() {
            return verify_stdin_write_report(report, expected_bytes);
        }
        return Err(ActionError::ExecutionFailed(format!(
            "stdin writer finished without reporting completion (expected {expected_bytes} bytes)"
        )));
    }

    reservation.enqueue_pipe(PendingPipeTeardown {
        handle,
        child_pid,
        cancel: Arc::clone(cancel),
    });
    Err(ActionError::ExecutionFailed(format!(
        "stdin writer timed out before writing all {expected_bytes} bytes; handed off to reaper"
    )))
}

fn verify_stdin_write_report(
    report: StdinWriteReport,
    expected_bytes: usize,
) -> Result<(), ActionError> {
    if let Err(err) = report.io_result {
        return Err(ActionError::ExecutionFailed(format!(
            "stdin write failed after {}/{} bytes: {err}",
            report.bytes_written, expected_bytes
        )));
    }
    if report.cancelled_or_timed_out {
        return Err(ActionError::ExecutionFailed(format!(
            "stdin write cancelled or timed out after {}/{} bytes",
            report.bytes_written, expected_bytes
        )));
    }
    if report.bytes_written != expected_bytes || report.expected_bytes != expected_bytes {
        return Err(ActionError::ExecutionFailed(format!(
            "incomplete stdin write: wrote {} of {} bytes",
            report.bytes_written, expected_bytes
        )));
    }
    Ok(())
}

/// Waits for the stderr drainer up to the shared `teardown_deadline`. If the
/// drainer remains blocked past the initial grace window, dispatches asynchronous
/// process-tree teardown once (never blocking the caller thread) and hands off
/// any still-blocked handle to the reaper when `teardown_deadline` expires.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_stderr_drainer_with_deadline(
    cancel: &Arc<AtomicBool>,
    rx: mpsc::Receiver<String>,
    handle: thread::JoinHandle<()>,
    child: &mut Option<Child>,
    child_pid: u32,
    teardown_deadline: Instant,
    kill_dispatched: &mut bool,
    reservation: &mut ReaperSlotReservation,
) -> String {
    let initial_wait =
        PIPE_DRAIN_INITIAL_GRACE.min(teardown_deadline.saturating_duration_since(Instant::now()));
    match rx.recv_timeout(initial_wait) {
        Ok(text) => {
            cancel.store(true, Ordering::Release);
            let _ = handle.join();
            return text;
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            cancel.store(true, Ordering::Release);
            let _ = handle.join();
            return String::new();
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {}
    }

    cancel.store(true, Ordering::Release);
    if !*kill_dispatched && child_pid != 0 {
        *kill_dispatched = true;
        reservation.enqueue_process_kill(child.take(), child_pid);
    }

    let remaining = teardown_deadline.saturating_duration_since(Instant::now());
    if !remaining.is_zero() {
        match rx.recv_timeout(remaining) {
            Ok(text) => {
                let _ = handle.join();
                return text;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = handle.join();
                return String::new();
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }

    if handle.is_finished() {
        let _ = handle.join();
        return rx.try_recv().unwrap_or_default();
    }

    reservation.enqueue_pipe(PendingPipeTeardown {
        handle,
        child_pid,
        cancel: Arc::clone(cancel),
    });
    String::new()
}

#[cfg(test)]
pub(crate) fn finish_stdin_writer(
    cancel: &Arc<AtomicBool>,
    rx: mpsc::Receiver<StdinWriteReport>,
    handle: thread::JoinHandle<()>,
    child_pid: u32,
    expected_bytes: usize,
) -> Result<(), ActionError> {
    let reaper = PipeTeardownReaper::global()?;
    let mut reservation = reaper.reserve_slots(2)?;
    let mut kill_dispatched = false;
    let mut child = None;
    let teardown_deadline = Instant::now() + PIPE_TEARDOWN_TOTAL_BUDGET;
    finish_stdin_writer_with_deadline(
        cancel,
        rx,
        handle,
        &mut child,
        child_pid,
        expected_bytes,
        teardown_deadline,
        &mut kill_dispatched,
        &mut reservation,
    )
}

#[cfg(test)]
pub(crate) fn finish_stderr_drainer(
    cancel: &Arc<AtomicBool>,
    rx: mpsc::Receiver<String>,
    handle: thread::JoinHandle<()>,
    child_pid: u32,
) -> String {
    let Ok(reaper) = PipeTeardownReaper::global() else {
        cancel.store(true, Ordering::Release);
        return String::new();
    };
    let Ok(mut reservation) = reaper.reserve_slots(2) else {
        cancel.store(true, Ordering::Release);
        return String::new();
    };
    let mut kill_dispatched = false;
    let mut child = None;
    let teardown_deadline = Instant::now() + PIPE_TEARDOWN_TOTAL_BUDGET;
    finish_stderr_drainer_with_deadline(
        cancel,
        rx,
        handle,
        &mut child,
        child_pid,
        teardown_deadline,
        &mut kill_dispatched,
        &mut reservation,
    )
}
