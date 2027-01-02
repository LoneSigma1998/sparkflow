//! Process-wide bounded background reaper for timed-out macOS clipboard worker
//! threads.
//!
//! When [`crate::clipboard_monitor::ClipboardWorker::shutdown_bounded`] hits its
//! UI-thread teardown deadline because an AppKit / `NSPasteboard` call is
//! temporarily stalled, ownership of the unfinished [`JoinHandle`] is transferred
//! here instead of being dropped/detached. A single lazily initialized reaper
//! thread sweeps queued handles every 20 ms via non-blocking `is_finished()`
//! checks and joins ONLY finished handles outside the lock — preventing both
//! UI-thread blocking and head-of-line blocking when one worker wedges.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::Duration;

/// OS thread name for the single lazily initialized clipboard worker reaper.
const CLIPBOARD_REAPER_THREAD_NAME: &str = "sparkflow-macos-clipboard-reaper";
/// Hard upper bound on simultaneously pending timed-out clipboard workers.
pub(crate) const CLIPBOARD_REAPER_QUEUE_CAPACITY: usize = 64;
/// Non-blocking sweep cadence while pending handles are waiting to finish.
const CLIPBOARD_REAPER_SWEEP_INTERVAL: Duration = Duration::from_millis(20);

static CLIPBOARD_WORKER_REAPER: OnceLock<ClipboardWorkerReaper> = OnceLock::new();

struct ReaperState {
    queue: VecDeque<JoinHandle<()>>,
    joining: usize,
    reaped: usize,
    worker_alive: bool,
    #[cfg(test)]
    shutdown: bool,
}

/// Process-wide bounded reaper that owns and joins timed-out clipboard worker
/// [`JoinHandle`] instances so teardown never blocks the UI thread, never
/// suffers head-of-line blocking, and never detaches OS threads.
pub(crate) struct ClipboardWorkerReaper {
    state: Arc<(Mutex<ReaperState>, Condvar)>,
    capacity: usize,
}

impl ClipboardWorkerReaper {
    /// Returns the lazily initialized process-wide reaper instance.
    pub(crate) fn global() -> &'static Self {
        CLIPBOARD_WORKER_REAPER
            .get_or_init(|| Self::spawn_with_capacity(CLIPBOARD_REAPER_QUEUE_CAPACITY))
    }

    fn spawn_with_capacity(capacity: usize) -> Self {
        let state = Arc::new((
            Mutex::new(ReaperState {
                queue: VecDeque::with_capacity(8),
                joining: 0,
                reaped: 0,
                worker_alive: true,
                #[cfg(test)]
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let worker_state = Arc::clone(&state);
        if let Err(error) = thread::Builder::new()
            .name(CLIPBOARD_REAPER_THREAD_NAME.to_owned())
            .spawn(move || reaper_loop(worker_state))
        {
            let (lock, cvar) = &*state;
            let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.worker_alive = false;
            cvar.notify_all();
            eprintln!("sparkflow-platform-macos: failed to spawn clipboard reaper thread: {error}");
        }
        Self { state, capacity }
    }

    #[cfg(test)]
    fn spawn_without_worker(capacity: usize) -> Self {
        let state = Arc::new((
            Mutex::new(ReaperState {
                queue: VecDeque::with_capacity(8),
                joining: 0,
                reaped: 0,
                worker_alive: false,
                shutdown: false,
            }),
            Condvar::new(),
        ));
        Self { state, capacity }
    }

    /// Transfers ownership of an unfinished clipboard worker [`JoinHandle`] to
    /// the reaper so it is joined cleanly once its native call completes.
    ///
    /// Strictly non-blocking: NEVER waits on a condvar and NEVER calls blocking
    /// `JoinHandle::join()` on an unfinished thread. Ownership is always retained
    /// inside the reaper's queue so zero handles are detached; if the reaper
    /// thread failed to spawn, finished handles are swept non-blockingly on
    /// future calls.
    pub(crate) fn enqueue(&self, handle: JoinHandle<()>) {
        let (lock, cvar) = &*self.state;
        let current_id = thread::current().id();
        let is_self_thread = handle.thread().id() == current_id;

        if !is_self_thread && handle.is_finished() {
            let _ = handle.join();
            let mut finished_to_join = Vec::new();
            {
                let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.reaped = guard.reaped.saturating_add(1);
                if !guard.worker_alive {
                    Self::extract_finished(&mut guard.queue, current_id, &mut finished_to_join);
                    guard.joining = guard.joining.saturating_add(finished_to_join.len());
                }
                cvar.notify_all();
            }
            self.join_finished_batch(finished_to_join);
            return;
        }

        let mut finished_to_join = Vec::new();
        {
            let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if !guard.worker_alive || guard.queue.len() >= self.capacity {
                Self::extract_finished(&mut guard.queue, current_id, &mut finished_to_join);
                guard.joining = guard.joining.saturating_add(finished_to_join.len());
            }
            guard.queue.push_back(handle);
            if guard.worker_alive {
                cvar.notify_all();
            }
        }
        self.join_finished_batch(finished_to_join);
    }

    fn extract_finished(
        queue: &mut VecDeque<JoinHandle<()>>,
        current_id: ThreadId,
        out: &mut Vec<JoinHandle<()>>,
    ) {
        let mut remaining = VecDeque::with_capacity(queue.len());
        while let Some(queued) = queue.pop_front() {
            if queued.thread().id() != current_id && queued.is_finished() {
                out.push(queued);
            } else {
                remaining.push_back(queued);
            }
        }
        *queue = remaining;
    }

    fn join_finished_batch(&self, finished: Vec<JoinHandle<()>>) {
        if finished.is_empty() {
            return;
        }
        let reaped_now = finished.len();
        for done in finished {
            let _ = done.join();
        }
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.joining = guard.joining.saturating_sub(reaped_now);
        guard.reaped = guard.reaped.saturating_add(reaped_now);
        cvar.notify_all();
    }

    /// Number of unfinished handles currently queued or actively being joined.
    pub(crate) fn pending_count(&self) -> usize {
        let (lock, _) = &*self.state;
        let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.queue.len() + guard.joining
    }

    /// Returns `true` when pending timed-out workers have reached capacity
    /// (`64` on the global reaper), gating new `ClipboardWorker` spawns so
    /// wedged pasteboard threads cannot grow unboundedly.
    pub(crate) fn is_at_capacity(&self) -> bool {
        self.pending_count() >= self.capacity
    }

    /// Total number of handles joined cleanly by this reaper.
    #[cfg(test)]
    pub(crate) fn total_reaped(&self) -> usize {
        let (lock, _) = &*self.state;
        let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.reaped
    }

    /// Waits up to `timeout` until all queued and in-flight handles are joined.
    #[cfg(test)]
    pub(crate) fn wait_until_idle(&self, timeout: Duration) -> bool {
        let (lock, cvar) = &*self.state;
        let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (guard, _) = cvar
            .wait_timeout_while(guard, timeout, |state| {
                !state.queue.is_empty() || state.joining > 0
            })
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.queue.is_empty() && guard.joining == 0
    }

    /// Waits up to `timeout` until at least `target_reaped` handles have been joined.
    #[cfg(test)]
    fn wait_for_reaped(&self, target_reaped: usize, timeout: Duration) -> bool {
        let (lock, cvar) = &*self.state;
        let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (guard, _) = cvar
            .wait_timeout_while(guard, timeout, |state| state.reaped < target_reaped)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.reaped >= target_reaped
    }
}

#[cfg(test)]
impl Drop for ClipboardWorkerReaper {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.shutdown = true;
        cvar.notify_all();
    }
}

fn reaper_loop(worker_state: Arc<(Mutex<ReaperState>, Condvar)>) {
    let (lock, cvar) = &*worker_state;
    loop {
        let finished_batch = {
            let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            while guard.queue.is_empty() {
                #[cfg(test)]
                if guard.shutdown {
                    guard.worker_alive = false;
                    cvar.notify_all();
                    return;
                }
                guard = cvar
                    .wait(guard)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }

            let mut finished = Vec::new();
            let mut remaining = VecDeque::with_capacity(guard.queue.len());
            while let Some(handle) = guard.queue.pop_front() {
                if handle.is_finished() {
                    finished.push(handle);
                } else {
                    remaining.push_back(handle);
                }
            }
            guard.queue = remaining;

            if finished.is_empty() {
                #[cfg(test)]
                if guard.shutdown {
                    guard.worker_alive = false;
                    cvar.notify_all();
                    return;
                }
                let (_guard, _) = cvar
                    .wait_timeout(guard, CLIPBOARD_REAPER_SWEEP_INTERVAL)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                continue;
            }
            guard.joining = guard.joining.saturating_add(finished.len());
            finished
        };

        // Join ONLY already-finished handles outside the lock — zero head-of-line blocking!
        let reaped_now = finished_batch.len();
        for handle in finished_batch {
            let _ = handle.join();
        }
        let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.joining = guard.joining.saturating_sub(reaped_now);
        guard.reaped = guard.reaped.saturating_add(reaped_now);
        cvar.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use super::*;
    use crate::clipboard_monitor::ClipboardWorker;

    fn spawn_gated_thread(gate: Arc<(Mutex<bool>, Condvar)>) -> JoinHandle<()> {
        thread::spawn(move || {
            let (lock, cvar) = &*gate;
            let guard = lock.lock().expect("lock");
            let _ = cvar
                .wait_timeout_while(guard, Duration::from_secs(5), |done| !*done)
                .expect("wait");
        })
    }

    fn release_gate(gate: &Arc<(Mutex<bool>, Condvar)>) {
        let (lock, cvar) = &**gate;
        *lock.lock().expect("lock") = true;
        cvar.notify_all();
    }

    #[test]
    fn head_of_line_stalled_worker_does_not_block_joining_finished_workers() {
        let reaper = ClipboardWorkerReaper::spawn_with_capacity(8);
        let stall_gate = Arc::new((Mutex::new(false), Condvar::new()));

        // Worker #1 wedges until explicitly released.
        let stalled_worker_1 = spawn_gated_thread(Arc::clone(&stall_gate));
        reaper.enqueue(stalled_worker_1);
        assert_eq!(reaper.pending_count(), 1);

        // Worker #2 finishes in ~10ms while Worker #1 remains blocked.
        let worker_2_exited = Arc::new(AtomicBool::new(false));
        let worker_2_flag = Arc::clone(&worker_2_exited);
        let fast_worker_2 = thread::spawn(move || {
            thread::sleep(Duration::from_millis(10));
            worker_2_flag.store(true, Ordering::Release);
        });
        let started = Instant::now();
        reaper.enqueue(fast_worker_2);

        // Worker #2 must be reaped promptly (< 200ms) while Worker #1 stays pending.
        assert!(
            reaper.wait_for_reaped(1, Duration::from_millis(200)),
            "fast Worker #2 was blocked behind stalled Worker #1"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(200),
            "fast Worker #2 took {elapsed:?} to be joined (expected < 200ms)"
        );
        assert!(worker_2_exited.load(Ordering::Acquire));
        assert_eq!(reaper.total_reaped(), 1);
        assert_eq!(reaper.pending_count(), 1);

        // Releasing Worker #1 drains the reaper cleanly to 0 pending / 2 reaped.
        release_gate(&stall_gate);
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        assert_eq!(reaper.pending_count(), 0);
        assert_eq!(reaper.total_reaped(), 2);
    }

    #[test]
    fn enqueue_past_capacity_returns_immediately_without_blocking_or_detaching() {
        let reaper = ClipboardWorkerReaper::spawn_with_capacity(2);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));

        // Fill reaper to capacity (2 stalled workers).
        reaper.enqueue(spawn_gated_thread(Arc::clone(&gate)));
        reaper.enqueue(spawn_gated_thread(Arc::clone(&gate)));
        assert!(reaper.is_at_capacity());
        assert_eq!(reaper.pending_count(), 2);

        // Enqueue a 3rd stalled worker PAST capacity: caller MUST return immediately
        // (< 50ms) and retain ownership of all 3 handles (zero detachment).
        let started = Instant::now();
        reaper.enqueue(spawn_gated_thread(Arc::clone(&gate)));
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(50),
            "enqueue past capacity blocked caller for {elapsed:?} (expected < 50ms)"
        );
        assert!(reaper.is_at_capacity());
        assert_eq!(reaper.pending_count(), 3);
        assert_eq!(reaper.total_reaped(), 0);

        // Unblock all 3 workers and verify every single handle was retained and joined.
        release_gate(&gate);
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        assert!(!reaper.is_at_capacity());
        assert_eq!(reaper.pending_count(), 0);
        assert_eq!(reaper.total_reaped(), 3);
    }

    #[test]
    fn dead_reaper_fallback_never_blocks_and_sweeps_finished_handles_later() {
        let reaper = ClipboardWorkerReaper::spawn_without_worker(2);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));

        let started = Instant::now();
        reaper.enqueue(spawn_gated_thread(Arc::clone(&gate)));
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "enqueue without live reaper thread must never call blocking join()"
        );
        assert_eq!(reaper.pending_count(), 1);
        assert_eq!(reaper.total_reaped(), 0);

        // Release Worker #1 and wait briefly for it to finish, then enqueue an
        // already-finished Worker #2 -> both get swept without blocking.
        release_gate(&gate);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let probe = thread::spawn(|| {});
            let _ = probe.join();
            // Spin lightly until the queued handle is marked finished.
            let done = {
                let (lock, _) = &*reaper.state;
                let guard = lock.lock().expect("lock");
                guard.queue.front().is_some_and(JoinHandle::is_finished)
            };
            if done {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let fast = thread::spawn(|| {});
        while !fast.is_finished() {
            thread::yield_now();
        }
        reaper.enqueue(fast);
        assert_eq!(reaper.pending_count(), 0);
        assert_eq!(reaper.total_reaped(), 2);
    }

    #[test]
    fn clipboard_worker_spawn_is_gated_when_reaper_reaches_capacity() {
        let reaper = ClipboardWorkerReaper::spawn_with_capacity(2);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));

        assert!(!reaper.is_at_capacity());
        reaper.enqueue(spawn_gated_thread(Arc::clone(&gate)));
        assert!(!reaper.is_at_capacity());
        reaper.enqueue(spawn_gated_thread(Arc::clone(&gate)));
        assert!(reaper.is_at_capacity());

        // Attempting to spawn a new ClipboardWorker while at capacity fails cleanly.
        let spawn_result = ClipboardWorker::spawn_with_stop_and_reaper(
            |_count, _stop| None,
            Arc::new(|_event| {}),
            &reaper,
        );
        let error = spawn_result
            .err()
            .expect("spawn must fail when at capacity");
        assert!(
            error.contains("capacity"),
            "unexpected capacity error message: {error}"
        );

        // Once pending workers finish and are reaped, spawning succeeds again.
        release_gate(&gate);
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        assert!(!reaper.is_at_capacity());
        let worker = ClipboardWorker::spawn_with_stop_and_reaper(
            |_count, _stop| None,
            Arc::new(|_event| {}),
            &reaper,
        )
        .expect("spawn succeeds once reaper drops below capacity");
        drop(worker);
    }
}
