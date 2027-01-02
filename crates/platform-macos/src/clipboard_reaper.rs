//! Process-wide bounded background reaper for macOS clipboard worker threads.
//!
//! When a [`crate::clipboard_monitor::ClipboardWorker`] drops or shuts down on
//! the AppKit UI thread, it NEVER calls `cvar.wait()`, `thread::sleep()`, or
//! `JoinHandle::join()` on the UI thread. Instead:
//! 1. Before spawning a clipboard worker, the caller atomically calls
//!    [`ClipboardWorkerReaper::reserve_slot`], which verifies the reaper thread
//!    is alive (failing closed and allowing retry if spawning the reaper fails)
//!    and atomically reserves a capacity slot.
//! 2. On UI-thread shutdown / `Drop`, the caller unconditionally hands
//!    `(reservation, handle)` to [`ClipboardWorkerReaper::enqueue_reserved`]
//!    without waiting or joining.
//! 3. The single background reaper thread sweeps queued handles every 20 ms via
//!    non-blocking `is_finished()` checks, joins ONLY finished handles outside
//!    the lock (zero head-of-line blocking), and releases each reserved slot
//!    ONLY AFTER `handle.join()` completes.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// OS thread name for the single lazily initialized clipboard worker reaper.
const CLIPBOARD_REAPER_THREAD_NAME: &str = "sparkflow-macos-clipboard-reaper";
/// Hard upper bound on simultaneously active + pending clipboard workers.
pub(crate) const CLIPBOARD_REAPER_QUEUE_CAPACITY: usize = 64;
/// Non-blocking sweep cadence while pending handles are waiting to finish.
const CLIPBOARD_REAPER_SWEEP_INTERVAL: Duration = Duration::from_millis(20);

static CLIPBOARD_WORKER_REAPER: OnceLock<ClipboardWorkerReaper> = OnceLock::new();

type ReaperThreadSpawner =
    Arc<dyn Fn(Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> + Send + Sync>;

struct QueuedHandle {
    handle: JoinHandle<()>,
    from_reservation: bool,
}

struct ReaperState {
    queue: VecDeque<QueuedHandle>,
    /// Slots atomically reserved before worker spawn and held until the reaper
    /// finishes joining the handle (or until an unconsumed reservation drops).
    reserved: usize,
    /// Unreserved handles queued directly (used only by unit tests).
    unreserved_pending: usize,
    /// Number of finished handles currently being joined outside the lock.
    joining: usize,
    /// Total handles joined cleanly.
    reaped: usize,
    /// Whether the background reaper thread is confirmed running.
    worker_alive: bool,
    #[cfg(test)]
    shutdown: bool,
}

impl ReaperState {
    const fn occupied_slots(&self) -> usize {
        self.reserved.saturating_add(self.unreserved_pending)
    }
}

/// Atomic capacity slot reservation acquired BEFORE spawning a clipboard worker.
///
/// If dropped without being transferred to
/// [`ClipboardWorkerReaper::enqueue_reserved`] (for example, if spawning the
/// clipboard worker thread itself fails), the reserved slot is released
/// automatically.
pub(crate) struct ReaperSlotReservation {
    state: Arc<(Mutex<ReaperState>, Condvar)>,
    consumed: bool,
}

impl ReaperSlotReservation {
    fn defuse(mut self) -> Arc<(Mutex<ReaperState>, Condvar)> {
        self.consumed = true;
        Arc::clone(&self.state)
    }
}

impl Drop for ReaperSlotReservation {
    fn drop(&mut self) {
        if !self.consumed {
            let (lock, cvar) = &*self.state;
            let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.reserved = guard.reserved.saturating_sub(1);
            cvar.notify_all();
        }
    }
}

/// Process-wide bounded reaper that owns and joins clipboard worker
/// [`JoinHandle`] instances off the UI thread so teardown never blocks AppKit,
/// never suffers head-of-line blocking, and never exceeds capacity.
pub(crate) struct ClipboardWorkerReaper {
    state: Arc<(Mutex<ReaperState>, Condvar)>,
    capacity: usize,
    spawner: ReaperThreadSpawner,
}

fn default_reaper_spawner() -> ReaperThreadSpawner {
    Arc::new(|task| {
        thread::Builder::new()
            .name(CLIPBOARD_REAPER_THREAD_NAME.to_owned())
            .spawn(task)
            .map(|_handle| ())
    })
}

impl ClipboardWorkerReaper {
    /// Returns the lazily initialized process-wide reaper instance.
    pub(crate) fn global() -> &'static Self {
        CLIPBOARD_WORKER_REAPER
            .get_or_init(|| Self::new_with_capacity(CLIPBOARD_REAPER_QUEUE_CAPACITY))
    }

    #[cfg(test)]
    pub(crate) fn new_with_capacity(capacity: usize) -> Self {
        Self::new_with_spawner(capacity, default_reaper_spawner())
    }

    #[cfg(not(test))]
    fn new_with_capacity(capacity: usize) -> Self {
        Self::new_with_spawner(capacity, default_reaper_spawner())
    }

    fn new_with_spawner(capacity: usize, spawner: ReaperThreadSpawner) -> Self {
        let state = Arc::new((
            Mutex::new(ReaperState {
                queue: VecDeque::with_capacity(8),
                reserved: 0,
                unreserved_pending: 0,
                joining: 0,
                reaped: 0,
                worker_alive: false,
                #[cfg(test)]
                shutdown: false,
            }),
            Condvar::new(),
        ));
        Self {
            state,
            capacity: capacity.max(1),
            spawner,
        }
    }

    fn ensure_reaper_started_locked(&self, guard: &mut ReaperState) -> Result<(), String> {
        if guard.worker_alive {
            return Ok(());
        }
        #[cfg(test)]
        if guard.shutdown {
            return Err("clipboard worker reaper has been shut down".to_owned());
        }
        let worker_state = Arc::clone(&self.state);
        (self.spawner)(Box::new(move || reaper_loop(worker_state)))
            .map_err(|error| format!("failed to spawn clipboard worker reaper thread: {error}"))?;
        guard.worker_alive = true;
        Ok(())
    }

    /// Verifies that the reaper thread is running (spawning it on demand and
    /// failing closed while allowing future retries if spawn fails) and
    /// atomically reserves one capacity slot BEFORE spawning a clipboard worker.
    pub(crate) fn reserve_slot(&self) -> Result<ReaperSlotReservation, String> {
        let (lock, _) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.ensure_reaper_started_locked(&mut guard)?;
        if guard.occupied_slots() >= self.capacity {
            return Err(format!(
                "clipboard worker reaper at capacity ({}/{} slots occupied); refusing to spawn worker",
                guard.occupied_slots(),
                self.capacity
            ));
        }
        guard.reserved = guard.reserved.saturating_add(1);
        Ok(ReaperSlotReservation {
            state: Arc::clone(&self.state),
            consumed: false,
        })
    }

    /// Unconditionally transfers ownership of a clipboard worker [`JoinHandle`]
    /// along with its pre-acquired [`ReaperSlotReservation`] to the background
    /// reaper.
    ///
    /// Strictly non-blocking: ZERO `cvar.wait()`, ZERO `thread::sleep()`, and
    /// ZERO `JoinHandle::join()` on the caller (UI) thread. The reserved slot
    /// remains held until the reaper thread finishes joining `handle`.
    pub(crate) fn enqueue_reserved(reservation: ReaperSlotReservation, handle: JoinHandle<()>) {
        let state = reservation.defuse();
        let (lock, cvar) = &*state;
        let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.queue.push_back(QueuedHandle {
            handle,
            from_reservation: true,
        });
        cvar.notify_all();
    }

    /// Number of handles currently queued or actively being joined.
    #[cfg(test)]
    pub(crate) fn pending_count(&self) -> usize {
        let (lock, _) = &*self.state;
        let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.queue.len() + guard.joining
    }

    /// Number of currently occupied capacity slots (active + queued + joining).
    #[cfg(test)]
    pub(crate) fn occupied_slots(&self) -> usize {
        let (lock, _) = &*self.state;
        let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.occupied_slots()
    }

    /// Returns `true` when occupied slots have reached capacity.
    #[cfg(test)]
    pub(crate) fn is_at_capacity(&self) -> bool {
        self.occupied_slots() >= self.capacity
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
            while let Some(entry) = guard.queue.pop_front() {
                if entry.handle.is_finished() {
                    finished.push(entry);
                } else {
                    remaining.push_back(entry);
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
        let mut reserved_released = 0usize;
        let mut unreserved_released = 0usize;
        for entry in finished_batch {
            let _ = entry.handle.join();
            if entry.from_reservation {
                reserved_released += 1;
            } else {
                unreserved_released += 1;
            }
        }
        let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.joining = guard.joining.saturating_sub(reaped_now);
        guard.reserved = guard.reserved.saturating_sub(reserved_released);
        guard.unreserved_pending = guard.unreserved_pending.saturating_sub(unreserved_released);
        guard.reaped = guard.reaped.saturating_add(reaped_now);
        cvar.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
        let reaper = ClipboardWorkerReaper::new_with_capacity(8);
        let stall_gate = Arc::new((Mutex::new(false), Condvar::new()));

        let res1 = reaper.reserve_slot().expect("slot 1");
        let stalled_worker_1 = spawn_gated_thread(Arc::clone(&stall_gate));
        ClipboardWorkerReaper::enqueue_reserved(res1, stalled_worker_1);
        assert_eq!(reaper.pending_count(), 1);
        assert_eq!(reaper.occupied_slots(), 1);

        let worker_2_exited = Arc::new(AtomicBool::new(false));
        let worker_2_flag = Arc::clone(&worker_2_exited);
        let res2 = reaper.reserve_slot().expect("slot 2");
        let fast_worker_2 = thread::spawn(move || {
            thread::sleep(Duration::from_millis(10));
            worker_2_flag.store(true, Ordering::Release);
        });
        let started = Instant::now();
        ClipboardWorkerReaper::enqueue_reserved(res2, fast_worker_2);

        assert!(
            reaper.wait_for_reaped(1, Duration::from_millis(250)),
            "fast Worker #2 was blocked behind stalled Worker #1"
        );
        assert!(started.elapsed() < Duration::from_millis(250));
        assert!(worker_2_exited.load(Ordering::Acquire));
        assert_eq!(reaper.total_reaped(), 1);
        assert_eq!(reaper.pending_count(), 1);
        assert_eq!(reaper.occupied_slots(), 1);

        release_gate(&stall_gate);
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        assert_eq!(reaper.pending_count(), 0);
        assert_eq!(reaper.occupied_slots(), 0);
        assert_eq!(reaper.total_reaped(), 2);
    }

    #[test]
    fn reaper_spawn_failure_fails_closed_and_allows_clean_retry() {
        let should_fail = Arc::new(AtomicBool::new(true));
        let attempts = Arc::new(AtomicUsize::new(0));
        let fail_flag = Arc::clone(&should_fail);
        let attempt_counter = Arc::clone(&attempts);
        let spawner: ReaperThreadSpawner = Arc::new(move |task| {
            attempt_counter.fetch_add(1, Ordering::AcqRel);
            if fail_flag.load(Ordering::Acquire) {
                return Err(io::Error::other("injected thread spawn failure"));
            }
            thread::Builder::new()
                .name("test-reaper-retry".to_owned())
                .spawn(task)
                .map(|_| ())
        });

        let reaper = ClipboardWorkerReaper::new_with_spawner(4, spawner);
        let err = reaper
            .reserve_slot()
            .err()
            .expect("must fail closed when reaper thread spawn fails");
        assert!(err.contains("reaper thread"), "unexpected error: {err}");
        assert_eq!(reaper.occupied_slots(), 0);
        assert_eq!(attempts.load(Ordering::Acquire), 1);

        // Allow spawn to succeed on retry.
        should_fail.store(false, Ordering::Release);
        let reservation = reaper.reserve_slot().expect("retry must succeed");
        assert_eq!(attempts.load(Ordering::Acquire), 2);
        assert_eq!(reaper.occupied_slots(), 1);

        // Dropping an unused reservation releases the slot immediately.
        drop(reservation);
        assert_eq!(reaper.occupied_slots(), 0);
    }

    #[test]
    fn concurrent_capacity_reservation_never_exceeds_cap() {
        const CAP: usize = 4;
        const CONTENDERS: usize = 24;

        let reaper = Arc::new(ClipboardWorkerReaper::new_with_capacity(CAP));
        let barrier = Arc::new(Barrier::new(CONTENDERS));
        let successes = Arc::new(AtomicUsize::new(0));
        let held_reservations = Arc::new(Mutex::new(Vec::<ReaperSlotReservation>::new()));

        let mut threads = Vec::with_capacity(CONTENDERS);
        for _ in 0..CONTENDERS {
            let r = Arc::clone(&reaper);
            let b = Arc::clone(&barrier);
            let s = Arc::clone(&successes);
            let h = Arc::clone(&held_reservations);
            threads.push(thread::spawn(move || {
                b.wait();
                if let Ok(res) = r.reserve_slot() {
                    s.fetch_add(1, Ordering::AcqRel);
                    h.lock().expect("lock").push(res);
                }
            }));
        }
        for t in threads {
            t.join().expect("contender join");
        }

        assert_eq!(successes.load(Ordering::Acquire), CAP);
        assert_eq!(reaper.occupied_slots(), CAP);
        assert!(reaper.is_at_capacity());
        assert!(reaper.reserve_slot().is_err());

        // Hand all 4 reservations over with gated threads; slots stay occupied until joined!
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let reservations: Vec<_> = held_reservations.lock().expect("lock").drain(..).collect();
        for res in reservations {
            ClipboardWorkerReaper::enqueue_reserved(res, spawn_gated_thread(Arc::clone(&gate)));
        }
        assert_eq!(reaper.occupied_slots(), CAP);
        assert!(reaper.reserve_slot().is_err());

        // Unblock and wait for reaper join -> all slots released cleanly.
        release_gate(&gate);
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        assert_eq!(reaper.occupied_slots(), 0);
        assert_eq!(reaper.total_reaped(), CAP);
        assert!(!reaper.is_at_capacity());
    }

    #[test]
    fn clipboard_worker_spawn_is_gated_when_reaper_reaches_capacity() {
        let reaper = ClipboardWorkerReaper::new_with_capacity(2);
        let gate = Arc::new((Mutex::new(false), Condvar::new()));

        let r1 = reaper.reserve_slot().expect("slot 1");
        let r2 = reaper.reserve_slot().expect("slot 2");
        ClipboardWorkerReaper::enqueue_reserved(r1, spawn_gated_thread(Arc::clone(&gate)));
        ClipboardWorkerReaper::enqueue_reserved(r2, spawn_gated_thread(Arc::clone(&gate)));
        assert!(reaper.is_at_capacity());

        let spawn_result = ClipboardWorker::spawn_with_stop_and_reaper(
            |_count, _stop| None,
            Arc::new(|_event| {}),
            &reaper,
        );
        let error = spawn_result
            .err()
            .expect("spawn must fail when at capacity");
        assert!(error.contains("capacity"), "unexpected error: {error}");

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
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        assert_eq!(reaper.occupied_slots(), 0);
    }
}
