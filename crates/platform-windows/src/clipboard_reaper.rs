//! Process-wide bounded background reaper for timed-out Windows clipboard worker
//! threads.
//!
//! When `WM_DESTROY` invokes `WindowsClipboardWorker::shutdown_bounded(50ms)`
//! while a Win32 clipboard API call (`OpenClipboard` / `GetClipboardData`) is
//! transiently stalled in kernel, ownership of the unfinished `JoinHandle<()>`
//! is transferred here instead of being dropped/detached. A single lazily
//! initialized background thread joins each transferred handle cleanly as soon
//! as the OS call unblocks.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Dedicated OS thread name for the lazily initialized clipboard handle reaper.
pub(crate) const CLIPBOARD_REAPER_THREAD_NAME: &str = "sparkflow-windows-clipboard-reaper";

/// Hard upper bound on queued timed-out handles before [`WindowsClipboardWorker`]
/// refuses spawning additional workers until pending OS calls unblock.
pub(crate) const MAX_REAPER_PENDING_HANDLES: usize = 64;

/// Polling cadence used by [`reaper_loop`] to sweep finished handles without
/// blocking behind a stalled head-of-line worker.
const REAPER_SWEEP_INTERVAL: Duration = Duration::from_millis(20);

#[derive(Default)]
struct ReaperState {
    queue: VecDeque<JoinHandle<()>>,
    joining: usize,
    reaped_total: u64,
}

impl ReaperState {
    fn pending_count(&self) -> usize {
        self.queue.len().saturating_add(self.joining)
    }

    /// Opportunistically extracts any already-finished handles so they can be
    /// joined without blocking if the bounded queue is under pressure.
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
}

/// Process-wide bounded reaper that owns timed-out `WindowsClipboardWorker`
/// [`JoinHandle`]s and joins them off the UI thread once their stalled OS call
/// finishes.
pub struct ClipboardWorkerReaper {
    shared: Arc<ReaperShared>,
}

static GLOBAL_CLIPBOARD_REAPER: OnceLock<ClipboardWorkerReaper> = OnceLock::new();

impl ClipboardWorkerReaper {
    /// Returns the process-wide lazily initialized [`ClipboardWorkerReaper`].
    #[must_use]
    pub fn global() -> &'static Self {
        GLOBAL_CLIPBOARD_REAPER.get_or_init(Self::spawn_reaper_thread)
    }

    fn spawn_reaper_thread() -> Self {
        let shared = Arc::new(ReaperShared {
            state: Mutex::new(ReaperState::default()),
            work_ready: Condvar::new(),
            idle_changed: Condvar::new(),
        });

        let worker_shared = Arc::clone(&shared);
        let _ = thread::Builder::new()
            .name(CLIPBOARD_REAPER_THREAD_NAME.to_owned())
            .spawn(move || reaper_loop(&worker_shared));

        Self { shared }
    }

    /// Transfers ownership of a timed-out worker [`JoinHandle`] into the
    /// bounded background reaper without blocking the caller (e.g. `WM_DESTROY`).
    ///
    /// If the handle has already finished, it is joined immediately without
    /// consuming queue capacity.
    pub fn enqueue(&self, handle: JoinHandle<()>) {
        if handle.is_finished() {
            let _ = handle.join();
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.reaped_total = state.reaped_total.saturating_add(1);
            self.shared.idle_changed.notify_all();
            return;
        }

        let finished_to_join = {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut finished = Vec::new();
            if state.queue.len() >= MAX_REAPER_PENDING_HANDLES {
                finished = state.drain_finished();
                state.joining = state.joining.saturating_add(finished.len());
            }
            // Never drop/detach an unfinished JoinHandle even at or above
            // capacity; retain ownership so `pending_count` and `reaped_total`
            // remain strictly consistent while `is_at_capacity()` prevents new
            // worker spawns until pending handles drain.
            state.queue.push_back(handle);
            self.shared.work_ready.notify_one();
            finished
        };

        if !finished_to_join.is_empty() {
            let reaped = finished_to_join.len();
            for finished_handle in finished_to_join {
                let _ = finished_handle.join();
            }
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.joining = state.joining.saturating_sub(reaped);
            state.reaped_total = state.reaped_total.saturating_add(reaped as u64);
            self.shared.idle_changed.notify_all();
        }
    }

    /// Returns `true` when pending timed-out handles have reached
    /// [`MAX_REAPER_PENDING_HANDLES`], signalling [`crate::WindowsClipboardWorker::spawn`]
    /// to refuse spawning additional workers until existing handles drain.
    #[must_use]
    pub fn is_at_capacity(&self) -> bool {
        self.pending_count() >= MAX_REAPER_PENDING_HANDLES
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
        // never blocks on an unfinished worker and `enqueue` stays non-blocking.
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
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use super::*;
    use crate::types::{NativeClipboardEvent, build_clipboard_event};
    use crate::win32_clipboard::{TickDispatch, WindowsClipboardWorker};

    #[test]
    fn shutdown_bounded_transfers_stalled_handle_to_reaper_and_joins_when_unblocked() {
        let _reaper_guard = REAPER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let reaper = ClipboardWorkerReaper::global();
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        assert_eq!(reaper.pending_count(), 0);
        let reaped_before = reaper.reaped_count();

        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let saw_stop = Arc::new(AtomicBool::new(false));
        let sink_called = Arc::new(AtomicBool::new(false));

        let (entered_w, release_w) = (Arc::clone(&entered), Arc::clone(&release));
        let (saw_stop_w, sink_called_cb) = (Arc::clone(&saw_stop), Arc::clone(&sink_called));
        let mut stalled_worker = WindowsClipboardWorker::spawn_with_stop(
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
        assert!(
            !timeout.timed_out() && *guard,
            "worker never entered capture"
        );
        drop(guard);

        // 1. shutdown_bounded(50ms) returns false promptly (< 150ms) without blocking WM_DESTROY.
        let started = Instant::now();
        assert!(!stalled_worker.shutdown_bounded(Duration::from_millis(50)));
        assert!(
            started.elapsed() < Duration::from_millis(150),
            "shutdown_bounded stalled for {:?}",
            started.elapsed()
        );
        assert_eq!(sender.try_notify(2), TickDispatch::Closed);

        // 2. Ownership of the unfinished JoinHandle was transferred to the reaper (not detached).
        assert!(stalled_worker.join_handle.is_none());
        assert_eq!(reaper.pending_count(), 1);
        let drop_started = Instant::now();
        drop(stalled_worker);
        assert!(drop_started.elapsed() < Duration::from_millis(20));
        assert_eq!(reaper.pending_count(), 1);

        // 3. Once released, the reaper joins it cleanly and pending count drops to 0.
        *release.0.lock().expect("lock") = true;
        release.1.notify_all();
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        assert_eq!(reaper.pending_count(), 0);
        assert!(reaper.reaped_count() > reaped_before);
        assert!(saw_stop.load(Ordering::Acquire));
        assert!(!sink_called.load(Ordering::Acquire));

        // 4. Normal unblocked workers still join synchronously without touching the reaper.
        let (normal_tx, normal_rx) = mpsc::channel::<NativeClipboardEvent>();
        let mut normal_worker = WindowsClipboardWorker::spawn(
            move |seq| {
                Some(build_clipboard_event(
                    "Code.exe",
                    None,
                    &["CF_UNICODETEXT"],
                    Some(format!("normal-{seq}")),
                    None,
                ))
            },
            Arc::new(move |event| {
                let _ = normal_tx.send(event);
            }),
        )
        .expect("spawn normal worker");
        let normal_sender = normal_worker.tick_sender();
        assert_eq!(normal_sender.try_notify(1), TickDispatch::Queued);
        assert_eq!(
            normal_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("event")
                .text
                .as_deref(),
            Some("normal-1")
        );
        assert!(normal_worker.shutdown_bounded(Duration::from_millis(100)));
        assert_eq!(normal_sender.try_notify(2), TickDispatch::Closed);
        assert_eq!(reaper.pending_count(), 0);
    }

    #[test]
    fn reaper_has_zero_head_of_line_blocking_when_first_worker_stays_stalled() {
        let _reaper_guard = REAPER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let reaper = ClipboardWorkerReaper::global();
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        assert_eq!(reaper.pending_count(), 0);
        let reaped_before = reaper.reaped_count();

        let release_first = Arc::new((Mutex::new(false), Condvar::new()));
        let release_second = Arc::new((Mutex::new(false), Condvar::new()));
        let entered_first = Arc::new((Mutex::new(false), Condvar::new()));
        let entered_second = Arc::new((Mutex::new(false), Condvar::new()));

        let spawn_stalled = |entered: &Arc<(Mutex<bool>, Condvar)>,
                             release: &Arc<(Mutex<bool>, Condvar)>| {
            let e = Arc::clone(entered);
            let r = Arc::clone(release);
            let mut worker = WindowsClipboardWorker::spawn_with_stop(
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
            assert!(!worker.shutdown_bounded(Duration::from_millis(25)));
            worker
        };

        let worker1 = spawn_stalled(&entered_first, &release_first);
        let worker2 = spawn_stalled(&entered_second, &release_second);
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
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "reaping Worker #2 took {:?}",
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
        drop(worker1);
        drop(worker2);
    }

    #[test]
    fn reaper_retains_all_handles_on_overflow_and_blocks_spawns_at_capacity() {
        use std::sync::atomic::AtomicUsize;

        let _reaper_guard = REAPER_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let reaper = ClipboardWorkerReaper::global();
        assert!(reaper.wait_until_idle(Duration::from_secs(2)));
        assert_eq!(reaper.pending_count(), 0);
        assert!(!reaper.is_at_capacity());
        let reaped_before = reaper.reaped_count();

        let total = MAX_REAPER_PENDING_HANDLES + 2;
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let exited = Arc::new(AtomicUsize::new(0));

        for idx in 0..total {
            let r = Arc::clone(&release);
            let exited_ref = Arc::clone(&exited);
            let handle = thread::Builder::new()
                .name(format!("reaper-overflow-test-{idx}"))
                .spawn(move || {
                    let guard = r.0.lock().expect("lock");
                    let _ =
                        r.1.wait_timeout_while(guard, Duration::from_secs(5), |done| !*done)
                            .expect("wait");
                    exited_ref.fetch_add(1, Ordering::AcqRel);
                })
                .expect("spawn blocked handle");
            reaper.enqueue(handle);
        }

        // Zero dropped/detached handles even beyond MAX_REAPER_PENDING_HANDLES.
        assert_eq!(reaper.pending_count(), total);
        assert!(reaper.is_at_capacity());
        assert_eq!(reaper.reaped_count(), reaped_before);

        // WindowsClipboardWorker::spawn refuses cleanly while reaper is at capacity.
        let spawn_err = WindowsClipboardWorker::spawn(|_| None, Arc::new(|_| {}))
            .expect_err("spawn must be refused while reaper is at capacity");
        assert!(
            spawn_err.contains("capacity"),
            "unexpected err: {spawn_err}"
        );

        // Release all blocked threads and verify every single handle is joined.
        *release.0.lock().expect("lock") = true;
        release.1.notify_all();
        assert!(reaper.wait_until_idle(Duration::from_secs(5)));
        assert_eq!(reaper.pending_count(), 0);
        assert!(!reaper.is_at_capacity());
        assert_eq!(reaper.reaped_count(), reaped_before + total as u64);
        assert_eq!(exited.load(Ordering::Acquire), total);

        // Spawning works again once capacity drains.
        let mut recovered = WindowsClipboardWorker::spawn(|_| None, Arc::new(|_| {}))
            .expect("spawn succeeds after reaper drains");
        assert!(recovered.shutdown_bounded(Duration::from_millis(100)));
    }
}
