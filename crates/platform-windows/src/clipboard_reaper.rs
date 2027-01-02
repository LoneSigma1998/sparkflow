//! Process-wide bounded background reaper for Windows clipboard worker threads.
//!
//! Architecture & UI-thread non-blocking guarantee:
//! - Before spawning a `WindowsClipboardWorker`, callers atomically reserve a
//!   slot via [`ClipboardWorkerReaper::reserve_slot`], which verifies that the
//!   background reaper thread actually spawned (failing closed & retryable if
//!   OS thread creation fails) and bounds total live + pending workers to
//!   [`MAX_REAPER_PENDING_HANDLES`].
//! - On `WM_DESTROY` / `Drop`, the UI thread NEVER waits on a condvar and NEVER
//!   calls `JoinHandle::join()`. It sets the stop flag, drops the channel
//!   sender, and transfers `(reservation, handle)` unconditionally to
//!   [`ClipboardWorkerReaper::enqueue_reserved`].
//! - The reserved slot is released ONLY when the reaper thread finishes joining
//!   the worker handle (or if the worker failed to spawn and the reservation is
//!   dropped unused).

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Dedicated OS thread name for the lazily initialized clipboard handle reaper.
pub(crate) const CLIPBOARD_REAPER_THREAD_NAME: &str = "sparkflow-windows-clipboard-reaper";

/// Hard upper bound on reserved + pending handles before
/// [`crate::WindowsClipboardWorker`] refuses spawning additional workers until
/// pending OS calls unblock and finish joining.
pub(crate) const MAX_REAPER_PENDING_HANDLES: usize = 64;

/// Polling cadence used by [`reaper_loop`] to sweep finished handles without
/// blocking behind a stalled head-of-line worker.
const REAPER_SWEEP_INTERVAL: Duration = Duration::from_millis(20);

type ReaperSpawner = Box<dyn Fn(Arc<ReaperShared>) -> Result<(), String> + Send + Sync>;

#[derive(Default)]
struct ReaperState {
    reaper_running: bool,
    reserved: usize,
    queue: VecDeque<JoinHandle<()>>,
    joining: usize,
    reaped_total: u64,
}

impl ReaperState {
    fn pending_count(&self) -> usize {
        self.queue.len().saturating_add(self.joining)
    }

    fn active_slots(&self) -> usize {
        self.reserved.saturating_add(self.pending_count())
    }

    /// Opportunistically extracts any already-finished handles so they can be
    /// joined off-lock by `reaper_loop` without head-of-line blocking.
    fn drain_finished(&mut self) -> Vec<JoinHandle<()>> {
        let mut finished = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.queue.len());
        while let Some(handle) = self.queue.pop_front() {
            if handle.is_finished() {
                finished.push(handle);
            } else {
                remaining.push_back(handle);
            }
        }
        self.queue = remaining;
        finished
    }
}

struct ReaperShared {
    state: Mutex<ReaperState>,
    work_ready: Condvar,
    idle_changed: Condvar,
    max_slots: usize,
}

/// Atomic capacity reservation held from before spawning a clipboard worker
/// until [`ClipboardWorkerReaper::enqueue_reserved`] hands the worker's
/// [`JoinHandle`] to the reaper.
///
/// If dropped before being passed to `enqueue_reserved` (for example, if
/// spawning the clipboard worker thread itself fails), the reserved slot is
/// released automatically.
pub struct ReaperSlotReservation {
    shared: Arc<ReaperShared>,
    active: bool,
}

impl fmt::Debug for ReaperSlotReservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReaperSlotReservation")
            .field("active", &self.active)
            .finish()
    }
}

impl Drop for ReaperSlotReservation {
    fn drop(&mut self) {
        if self.active {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.reserved = state.reserved.saturating_sub(1);
            self.shared.idle_changed.notify_all();
        }
    }
}

/// Process-wide bounded reaper that owns clipboard worker [`JoinHandle`]s and
/// joins them strictly off the UI thread once their OS calls finish.
pub struct ClipboardWorkerReaper {
    shared: Arc<ReaperShared>,
    spawner: ReaperSpawner,
}

static GLOBAL_CLIPBOARD_REAPER: OnceLock<ClipboardWorkerReaper> = OnceLock::new();

impl ClipboardWorkerReaper {
    /// Returns the process-wide [`ClipboardWorkerReaper`]. The background
    /// reaper thread is started and verified fallibly on first [`Self::reserve_slot`].
    #[must_use]
    pub fn global() -> &'static Self {
        GLOBAL_CLIPBOARD_REAPER.get_or_init(|| {
            Self::new_with_spawner(MAX_REAPER_PENDING_HANDLES, default_spawn_reaper)
        })
    }

    fn new_with_spawner<F>(max_slots: usize, spawner: F) -> Self
    where
        F: Fn(Arc<ReaperShared>) -> Result<(), String> + Send + Sync + 'static,
    {
        Self {
            shared: Arc::new(ReaperShared {
                state: Mutex::new(ReaperState::default()),
                work_ready: Condvar::new(),
                idle_changed: Condvar::new(),
                max_slots: max_slots.max(1),
            }),
            spawner: Box::new(spawner),
        }
    }

    /// Atomically verifies that the reaper thread is running (spawning it if
    /// needed, failing closed & retryable on error) and reserves one capacity
    /// slot BEFORE spawning a clipboard worker.
    pub fn reserve_slot(&self) -> Result<ReaperSlotReservation, String> {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if !state.reaper_running {
            (self.spawner)(Arc::clone(&self.shared))?;
            state.reaper_running = true;
        }

        if state.active_slots() >= self.shared.max_slots {
            return Err(format!(
                "refusing to spawn Windows clipboard worker: reaper at capacity ({}/{} active slots)",
                state.active_slots(),
                self.shared.max_slots
            ));
        }

        state.reserved = state.reserved.saturating_add(1);
        Ok(ReaperSlotReservation {
            shared: Arc::clone(&self.shared),
            active: true,
        })
    }

    /// Unconditionally transfers ownership of a worker [`JoinHandle`] together
    /// with its pre-acquired [`ReaperSlotReservation`] into the background
    /// reaper without EVER blocking or calling `.join()` on the caller thread.
    ///
    /// The slot transitions atomically from `reserved` to `queued` and is
    /// released ONLY when the reaper finishes joining `handle`.
    pub fn enqueue_reserved(&self, mut reservation: ReaperSlotReservation, handle: JoinHandle<()>) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if reservation.active && Arc::ptr_eq(&reservation.shared, &self.shared) {
            reservation.active = false;
            state.reserved = state.reserved.saturating_sub(1);
        }
        state.queue.push_back(handle);
        self.shared.work_ready.notify_one();
    }

    /// Transfers an unreserved [`JoinHandle`] into the background reaper
    /// without blocking or joining on the caller thread.
    pub fn enqueue(&self, handle: JoinHandle<()>) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !state.reaper_running && (self.spawner)(Arc::clone(&self.shared)).is_ok() {
            state.reaper_running = true;
        }
        state.queue.push_back(handle);
        self.shared.work_ready.notify_one();
    }

    /// Returns `true` when reserved + pending handles have reached capacity.
    #[must_use]
    pub fn is_at_capacity(&self) -> bool {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active_slots() >= self.shared.max_slots
    }

    /// Returns the number of currently reserved (live worker) slots.
    #[must_use]
    pub fn reserved_count(&self) -> usize {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.reserved
    }

    /// Returns the number of handles currently owned by the reaper (both queued
    /// and actively being joined).
    #[must_use]
    pub fn pending_count(&self) -> usize {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.pending_count()
    }

    /// Returns total active slots (`reserved + queued + joining`).
    #[must_use]
    pub fn active_slots(&self) -> usize {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active_slots()
    }

    /// Returns the cumulative count of handles joined by this reaper.
    #[must_use]
    pub fn reaped_count(&self) -> u64 {
        let state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.reaped_total
    }

    /// Waits up to `timeout` until all handles currently owned by the reaper
    /// have been joined cleanly (`pending_count() == 0`).
    #[must_use]
    pub fn wait_until_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while state.pending_count() > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, wait_result) = self
                .shared
                .idle_changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
            if wait_result.timed_out() && state.pending_count() > 0 {
                return false;
            }
        }
        true
    }

    #[cfg(test)]
    fn wait_until_reaped_at_least(&self, target: u64, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while state.reaped_total < target {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (next, wait_result) = self
                .shared
                .idle_changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
            if wait_result.timed_out() && state.reaped_total < target {
                return false;
            }
        }
        true
    }
}

fn default_spawn_reaper(shared: Arc<ReaperShared>) -> Result<(), String> {
    thread::Builder::new()
        .name(CLIPBOARD_REAPER_THREAD_NAME.to_owned())
        .spawn(move || reaper_loop(&shared))
        .map(|_| ())
        .map_err(|err| format!("failed to spawn {CLIPBOARD_REAPER_THREAD_NAME} thread: {err}"))
}

fn reaper_loop(shared: &ReaperShared) {
    loop {
        let finished = {
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            loop {
                if state.queue.is_empty() {
                    state = shared
                        .work_ready
                        .wait(state)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    continue;
                }
                let drained = state.drain_finished();
                if !drained.is_empty() {
                    state.joining = state.joining.saturating_add(drained.len());
                    break drained;
                }
                // Sweep every 20ms so a stalled head-of-line worker never
                // blocks reaping later workers that have already exited.
                let (next, _) = shared
                    .work_ready
                    .wait_timeout(state, REAPER_SWEEP_INTERVAL)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state = next;
            }
        };

        // Join ONLY already-finished handles outside the mutex so `reaper_loop`
        // never blocks on an unfinished worker and `enqueue_reserved` stays O(1).
        let count = finished.len();
        for handle in finished {
            let _ = handle.join();
        }

        let mut state = shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.joining = state.joining.saturating_sub(count);
        state.reaped_total = state.reaped_total.saturating_add(count as u64);
        shared.idle_changed.notify_all();
    }
}

#[cfg(test)]
pub(crate) static REAPER_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::types::build_clipboard_event;
    use crate::win32_clipboard::{TickDispatch, WindowsClipboardWorker};

    #[test]
    fn ui_drop_with_delayed_worker_returns_under_5ms_without_ui_wait_or_join() {
        let _reaper_guard = REAPER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let reaper = ClipboardWorkerReaper::global();
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        let reaped_before = reaper.reaped_count();

        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let saw_stop = Arc::new(AtomicBool::new(false));
        let sink_called = Arc::new(AtomicBool::new(false));

        let (entered_w, release_w) = (Arc::clone(&entered), Arc::clone(&release));
        let (saw_stop_w, sink_called_cb) = (Arc::clone(&saw_stop), Arc::clone(&sink_called));
        let stalled_worker = WindowsClipboardWorker::spawn_with_stop(
            move |seq, stop| {
                *entered_w.0.lock().expect("lock") = true;
                entered_w.1.notify_all();
                let released = release_w.0.lock().expect("lock");
                let _ = release_w
                    .1
                    .wait_timeout_while(released, Duration::from_secs(5), |done| !*done)
                    .expect("wait");
                saw_stop_w.store(stop.load(Ordering::Acquire), Ordering::Release);
                Some(build_clipboard_event(
                    "notepad.exe",
                    None,
                    &["CF_UNICODETEXT"],
                    Some(format!("stalled-{seq}")),
                    None,
                ))
            },
            Arc::new(move |_| sink_called_cb.store(true, Ordering::Release)),
        )
        .expect("spawn stalled worker");

        assert_eq!(reaper.reserved_count(), 1);
        let sender = stalled_worker.tick_sender();
        assert_eq!(sender.try_notify(1), TickDispatch::Queued);
        let (guard, timeout) = entered
            .1
            .wait_timeout_while(
                entered.0.lock().expect("lock"),
                Duration::from_secs(2),
                |started| !*started,
            )
            .expect("wait");
        assert!(!timeout.timed_out() && *guard);
        drop(guard);

        // UI Drop MUST NOT wait on any condvar or call JoinHandle::join() (< 5ms).
        let started = Instant::now();
        drop(stalled_worker);
        let drop_elapsed = started.elapsed();
        assert!(
            drop_elapsed < Duration::from_millis(5),
            "UI Drop blocked for {drop_elapsed:?} waiting/joining delayed worker"
        );
        assert_eq!(sender.try_notify(2), TickDispatch::Closed);

        // Slot transitioned atomically from reserved -> pending (never freed early!).
        assert_eq!(reaper.reserved_count(), 0);
        assert_eq!(reaper.pending_count(), 1);
        assert_eq!(reaper.active_slots(), 1);

        // Once released, the reaper joins it off the UI thread and releases the slot.
        *release.0.lock().expect("lock") = true;
        release.1.notify_all();
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        assert_eq!(reaper.pending_count(), 0);
        assert_eq!(reaper.active_slots(), 0);
        assert!(reaper.reaped_count() > reaped_before);
        assert!(saw_stop.load(Ordering::Acquire));
        assert!(!sink_called.load(Ordering::Acquire));
    }

    #[test]
    fn reaper_spawn_failure_fails_closed_and_is_retryable() {
        let should_fail = Arc::new(AtomicBool::new(true));
        let attempts = Arc::new(AtomicUsize::new(0));
        let fail_flag = Arc::clone(&should_fail);
        let attempts_cb = Arc::clone(&attempts);

        let reaper = ClipboardWorkerReaper::new_with_spawner(4, move |shared| {
            attempts_cb.fetch_add(1, Ordering::AcqRel);
            if fail_flag.load(Ordering::Acquire) {
                return Err("simulated OS thread exhaustion".to_owned());
            }
            default_spawn_reaper(shared)
        });

        let err = reaper
            .reserve_slot()
            .expect_err("failed reaper spawn must fail closed");
        assert!(err.contains("simulated OS thread exhaustion"));
        assert_eq!(reaper.active_slots(), 0);
        assert_eq!(attempts.load(Ordering::Acquire), 1);

        // Once thread creation recovers, reserve_slot retries and succeeds.
        should_fail.store(false, Ordering::Release);
        let reservation = reaper
            .reserve_slot()
            .expect("retry succeeds once reaper spawns");
        assert_eq!(attempts.load(Ordering::Acquire), 2);
        assert_eq!(reaper.reserved_count(), 1);

        // Dropping an unused reservation releases the slot cleanly.
        drop(reservation);
        assert_eq!(reaper.reserved_count(), 0);
        assert_eq!(reaper.active_slots(), 0);
    }

    #[test]
    fn concurrent_slot_reservations_never_exceed_capacity_until_reaped() {
        let cap = 8usize;
        let reaper = Arc::new(ClipboardWorkerReaper::new_with_spawner(
            cap,
            default_spawn_reaper,
        ));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let granted = Arc::new(AtomicUsize::new(0));
        let rejected = Arc::new(AtomicUsize::new(0));

        let mut threads = Vec::new();
        for _ in 0..24 {
            let r = Arc::clone(&reaper);
            let rel = Arc::clone(&release);
            let g = Arc::clone(&granted);
            let rej = Arc::clone(&rejected);
            threads.push(thread::spawn(move || match r.reserve_slot() {
                Ok(reservation) => {
                    g.fetch_add(1, Ordering::AcqRel);
                    assert!(r.active_slots() <= cap);
                    let rel_w = Arc::clone(&rel);
                    let h = thread::spawn(move || {
                        let guard = rel_w.0.lock().expect("lock");
                        let _ = rel_w
                            .1
                            .wait_timeout_while(guard, Duration::from_secs(5), |done| !*done)
                            .expect("wait");
                    });
                    r.enqueue_reserved(reservation, h);
                }
                Err(_) => {
                    rej.fetch_add(1, Ordering::AcqRel);
                }
            }));
        }

        for t in threads {
            t.join().expect("contender join");
        }

        assert_eq!(granted.load(Ordering::Acquire), cap);
        assert_eq!(rejected.load(Ordering::Acquire), 16);
        assert_eq!(reaper.active_slots(), cap);
        assert!(reaper.is_at_capacity());

        // Release blocked handles -> reaper joins all and releases every slot.
        *release.0.lock().expect("lock") = true;
        release.1.notify_all();
        assert!(reaper.wait_until_idle(Duration::from_secs(3)));
        assert_eq!(reaper.active_slots(), 0);
        assert!(!reaper.is_at_capacity());
        assert_eq!(reaper.reaped_count(), cap as u64);
    }

    #[test]
    fn reaper_has_zero_head_of_line_blocking_when_first_worker_stays_stalled() {
        let _reaper_guard = REAPER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let reaper = ClipboardWorkerReaper::global();
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        let reaped_before = reaper.reaped_count();

        let release_first = Arc::new((Mutex::new(false), Condvar::new()));
        let release_second = Arc::new((Mutex::new(false), Condvar::new()));
        let entered_first = Arc::new((Mutex::new(false), Condvar::new()));
        let entered_second = Arc::new((Mutex::new(false), Condvar::new()));

        let spawn_and_drop_stalled =
            |entered: &Arc<(Mutex<bool>, Condvar)>, release: &Arc<(Mutex<bool>, Condvar)>| {
                let e = Arc::clone(entered);
                let r = Arc::clone(release);
                let worker = WindowsClipboardWorker::spawn_with_stop(
                    move |_seq, _stop| {
                        *e.0.lock().expect("lock") = true;
                        e.1.notify_all();
                        let guard = r.0.lock().expect("lock");
                        let _ =
                            r.1.wait_timeout_while(guard, Duration::from_secs(5), |done| !*done)
                                .expect("wait");
                        None
                    },
                    Arc::new(|_| {}),
                )
                .expect("spawn stalled worker");
                assert_eq!(worker.tick_sender().try_notify(1), TickDispatch::Queued);
                let (guard, timeout) = entered
                    .1
                    .wait_timeout_while(
                        entered.0.lock().expect("lock"),
                        Duration::from_secs(2),
                        |started| !*started,
                    )
                    .expect("wait entered");
                assert!(!timeout.timed_out() && *guard);
                drop(guard);
                drop(worker);
            };

        spawn_and_drop_stalled(&entered_first, &release_first);
        spawn_and_drop_stalled(&entered_second, &release_second);
        assert_eq!(reaper.pending_count(), 2);

        // Unblock ONLY Worker #2 while Worker #1 stays blocked at head-of-line.
        let started = Instant::now();
        *release_second.0.lock().expect("lock") = true;
        release_second.1.notify_all();

        assert!(
            reaper.wait_until_reaped_at_least(reaped_before + 1, Duration::from_millis(200)),
            "Worker #2 was blocked behind stalled Worker #1 (elapsed {:?})",
            started.elapsed()
        );
        assert_eq!(reaper.pending_count(), 1);
        assert_eq!(reaper.reaped_count(), reaped_before + 1);

        // Now release Worker #1 and confirm exact accounting back to idle.
        *release_first.0.lock().expect("lock") = true;
        release_first.1.notify_all();
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        assert_eq!(reaper.pending_count(), 0);
        assert_eq!(reaper.reaped_count(), reaped_before + 2);
    }
}
