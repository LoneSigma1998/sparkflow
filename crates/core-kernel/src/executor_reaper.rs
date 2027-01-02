//! Bounded pipe teardown and ownership-transferring background reaper (R5-P1-5).
//!
//! When an external child spawns a detached descendant (e.g. via `setsid`) that
//! inherits stdin/stderr pipe descriptors, waiting unconditionally on `handle.join()`
//! would block the hot action path indefinitely, while dropping `JoinHandle` would
//! silently detach the worker thread.
//!
//! [`PipeTeardownReaper`] uses a single lazily initialized background thread to
//! retain ownership of any still-blocked pipe worker `JoinHandle` past the bounded
//! action-path wait window and join it cleanly in O(1) as soon as the fd closes.

use crate::executor::kill_process_tree_by_pid;
use std::{
    collections::VecDeque,
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

pub(crate) const PIPE_DRAIN_INITIAL_GRACE: Duration = Duration::from_millis(50);
pub(crate) const PIPE_DRAIN_FIRST_KILL_GRACE: Duration = Duration::from_millis(150);
pub(crate) const PIPE_DRAIN_SECOND_KILL_GRACE: Duration = Duration::from_millis(50);
const REAPER_POLL_INTERVAL: Duration = Duration::from_millis(20);
pub(crate) const MAX_PENDING_PIPE_TEARDOWNS: usize = 256;

/// Owned teardown record transferred by value to [`PipeTeardownReaper`] when a
/// pipe worker remains blocked past the bounded action-path wait window.
pub(crate) struct PendingPipeTeardown {
    pub(crate) handle: thread::JoinHandle<()>,
    pub(crate) child_pid: u32,
    pub(crate) cancel: Arc<AtomicBool>,
}

struct ReaperState {
    queue: Mutex<VecDeque<PendingPipeTeardown>>,
    cvar: Condvar,
    shutdown: AtomicBool,
    pending: AtomicUsize,
    enqueued_total: AtomicU64,
    joined_total: AtomicU64,
    last_reaped_pid: AtomicU32,
}

impl ReaperState {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::with_capacity(16)),
            cvar: Condvar::new(),
            shutdown: AtomicBool::new(false),
            pending: AtomicUsize::new(0),
            enqueued_total: AtomicU64::new(0),
            joined_total: AtomicU64::new(0),
            last_reaped_pid: AtomicU32::new(0),
        }
    }

    fn join_ready_batch(&self, ready: Vec<PendingPipeTeardown>) {
        for item in ready {
            debug_assert!(
                item.handle.is_finished(),
                "join_ready_batch must only join already-finished JoinHandles"
            );
            let pid = item.child_pid;
            let _ = item.handle.join();
            self.last_reaped_pid.store(pid, Ordering::Release);
            self.pending.fetch_sub(1, Ordering::AcqRel);
            self.joined_total.fetch_add(1, Ordering::AcqRel);
        }
    }
}

/// Process-wide bounded background reaper for pipe drainer/writer threads whose
/// descriptors are still held open by escaped descendants.
pub(crate) struct PipeTeardownReaper {
    state: Arc<ReaperState>,
    max_pending: usize,
}

static GLOBAL_PIPE_TEARDOWN_REAPER: OnceLock<PipeTeardownReaper> = OnceLock::new();

impl PipeTeardownReaper {
    /// Returns the lazily initialized process-wide [`PipeTeardownReaper`].
    pub(crate) fn global() -> &'static Self {
        GLOBAL_PIPE_TEARDOWN_REAPER.get_or_init(Self::spawn)
    }

    fn spawn() -> Self {
        Self::spawn_with_capacity(MAX_PENDING_PIPE_TEARDOWNS)
    }

    #[cfg(test)]
    pub(crate) fn with_capacity(max_pending: usize) -> Self {
        Self::spawn_with_capacity(max_pending)
    }

    fn spawn_with_capacity(max_pending: usize) -> Self {
        let state = Arc::new(ReaperState::new());
        let worker_state = Arc::clone(&state);
        // Best-effort single background reaper thread; if OS thread creation fails,
        // `enqueue` and `sweep_finished` still retain `JoinHandle` ownership and
        // join finished items without blocking.
        let _ = thread::Builder::new()
            .name("sf-pipe-reaper".into())
            .spawn(move || reaper_loop(worker_state));
        Self { state, max_pending }
    }

    /// Transfers ownership of `item` into the background reaper queue without
    /// ever blocking on an unbounded `join()` or silently detaching the `JoinHandle`.
    ///
    /// Only already-finished handles (`handle.is_finished() == true`) are joined
    /// synchronously in O(1); all still-running handles remain owned in
    /// `ReaperState` until `reaper_loop` observes `is_finished() == true`.
    pub(crate) fn enqueue(&self, item: PendingPipeTeardown) {
        item.cancel.store(true, Ordering::Release);
        let mut ready = Vec::new();
        {
            let mut guard = self
                .state
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            extract_finished(&mut guard, &mut ready);
            guard.push_back(item);
            self.state.pending.fetch_add(1, Ordering::AcqRel);
            self.state.enqueued_total.fetch_add(1, Ordering::AcqRel);
            self.state.cvar.notify_one();
        }
        if !ready.is_empty() {
            self.state.join_ready_batch(ready);
        }
    }

    /// Performs a non-blocking sweep of any already-finished handles in the queue.
    pub(crate) fn sweep_finished(&self) {
        let mut ready = Vec::new();
        {
            let mut guard = self
                .state
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            extract_finished(&mut guard, &mut ready);
        }
        if !ready.is_empty() {
            self.state.join_ready_batch(ready);
        }
    }

    pub(crate) fn max_pending(&self) -> usize {
        self.max_pending
    }

    pub(crate) fn pending_count(&self) -> usize {
        self.state.pending.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn enqueued_count(&self) -> u64 {
        self.state.enqueued_total.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn joined_count(&self) -> u64 {
        self.state.joined_total.load(Ordering::Acquire)
    }
}

impl Drop for PipeTeardownReaper {
    fn drop(&mut self) {
        {
            let _guard = self
                .state
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.state.shutdown.store(true, Ordering::Release);
        }
        self.state.cvar.notify_all();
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
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            while guard.is_empty() {
                if state.shutdown.load(Ordering::Acquire) {
                    return;
                }
                guard = state
                    .cvar
                    .wait(guard)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            extract_finished(&mut guard, &mut ready);
            if ready.is_empty() {
                let (mut next_guard, _) = state
                    .cvar
                    .wait_timeout(guard, REAPER_POLL_INTERVAL)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                extract_finished(&mut next_guard, &mut ready);
            }
        }
        if !ready.is_empty() {
            state.join_ready_batch(ready);
        }
    }
}

pub(crate) fn finish_stdin_writer(
    cancel: &Arc<AtomicBool>,
    rx: mpsc::Receiver<std::io::Result<()>>,
    handle: thread::JoinHandle<()>,
    child_pid: u32,
) -> Option<std::io::Error> {
    cancel.store(true, Ordering::Release);

    match rx.recv_timeout(PIPE_DRAIN_INITIAL_GRACE) {
        Ok(res) => {
            let _ = handle.join();
            return res.err();
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = handle.join();
            return None;
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {}
    }

    kill_process_tree_by_pid(child_pid);

    match rx.recv_timeout(PIPE_DRAIN_FIRST_KILL_GRACE) {
        Ok(res) => {
            let _ = handle.join();
            return res.err();
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = handle.join();
            return None;
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {}
    }

    if !handle.is_finished() {
        kill_process_tree_by_pid(child_pid);
    }

    match rx.recv_timeout(PIPE_DRAIN_SECOND_KILL_GRACE) {
        Ok(res) => {
            let _ = handle.join();
            return res.err();
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = handle.join();
            return None;
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {}
    }

    if handle.is_finished() {
        let _ = handle.join();
        return rx.try_recv().ok().and_then(Result::err);
    }

    PipeTeardownReaper::global().enqueue(PendingPipeTeardown {
        handle,
        child_pid,
        cancel: Arc::clone(cancel),
    });
    None
}

pub(crate) fn finish_stderr_drainer(
    cancel: &Arc<AtomicBool>,
    rx: mpsc::Receiver<String>,
    handle: thread::JoinHandle<()>,
    child_pid: u32,
) -> String {
    match rx.recv_timeout(PIPE_DRAIN_INITIAL_GRACE) {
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
    kill_process_tree_by_pid(child_pid);

    match rx.recv_timeout(PIPE_DRAIN_FIRST_KILL_GRACE) {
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

    if !handle.is_finished() {
        kill_process_tree_by_pid(child_pid);
    }

    match rx.recv_timeout(PIPE_DRAIN_SECOND_KILL_GRACE) {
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

    if handle.is_finished() {
        let _ = handle.join();
        return rx.try_recv().unwrap_or_default();
    }

    PipeTeardownReaper::global().enqueue(PendingPipeTeardown {
        handle,
        child_pid,
        cancel: Arc::clone(cancel),
    });
    String::new()
}
