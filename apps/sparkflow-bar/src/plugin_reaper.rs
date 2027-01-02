//! Bounded asynchronous cleanup coordinator (`#![forbid(unsafe_code)]`) for
//! `sparkflow-bar` warm-path host sessions, timed-out children, busy session
//! slots, and unfinished teardown `JoinHandle`s.
//!
//! Architecture (`CARBON-R6-P1-3`):
//! - Dedicated closure workers (`sf-cleanup-0`, `sf-cleanup-1`) execute ONLY
//!   finite active cleanup closures (`kill_process_tree`, `remove_dir_all`,
//!   `drop(WasmHostSession)`, `drop(ScriptHostSession)`). They NEVER block on
//!   `handle.join()` or `slot.lock()`.
//! - Dedicated non-blocking poller thread (`sf-reap-poll`) owns a separate
//!   `VecDeque<PollEntry>` and sweeps every 15ms (`wait_timeout`): it joins
//!   ONLY already-finished `JoinHandle`s in O(1) and polls `FnMut() -> bool`
//!   closures (e.g. `slot.try_lock()`) until ready.
//! - Callers check `is_reaper_overloaded()` (`pending >= 256`) before spawning
//!   additional children so backlog stays bounded without ever dropping
//!   ownership or blocking 120ms warm-path callers.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const REAPER_WORKERS: usize = 2;
const POLL_INTERVAL: Duration = Duration::from_millis(15);
pub(crate) const MAX_PENDING_CLEANUP_TASKS: usize = 256;

type CleanupClosure = Box<dyn FnOnce() + Send + 'static>;
type PollClosure = Box<dyn FnMut() -> bool + Send + 'static>;

enum PollEntry {
    Join(JoinHandle<()>),
    Poll(PollClosure),
}

struct CleanupCoordinator {
    closures: Mutex<VecDeque<CleanupClosure>>,
    closures_cv: Condvar,
    polls: Mutex<VecDeque<PollEntry>>,
    polls_cv: Condvar,
    pending: AtomicUsize,
}

impl CleanupCoordinator {
    fn new() -> Self {
        Self {
            closures: Mutex::new(VecDeque::with_capacity(32)),
            closures_cv: Condvar::new(),
            polls: Mutex::new(VecDeque::with_capacity(32)),
            polls_cv: Condvar::new(),
            pending: AtomicUsize::new(0),
        }
    }

    fn is_overloaded(&self) -> bool {
        self.pending.load(Ordering::Acquire) >= MAX_PENDING_CLEANUP_TASKS
    }

    fn enqueue_closure(&self, task: CleanupClosure) {
        let mut queue = self.closures.lock().unwrap_or_else(|e| e.into_inner());
        let overloaded =
            self.pending.fetch_add(1, Ordering::AcqRel) + 1 >= MAX_PENDING_CLEANUP_TASKS;
        // Never drop ownership obligations and never block the 120ms caller;
        // backpressure is enforced upstream via `is_reaper_overloaded()`.
        queue.push_back(task);
        if overloaded {
            self.closures_cv.notify_all();
        } else {
            self.closures_cv.notify_one();
        }
    }

    fn pop_closure_blocking(&self) -> CleanupClosure {
        let mut queue = self.closures.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(task) = queue.pop_front() {
                return task;
            }
            queue = self
                .closures_cv
                .wait(queue)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    fn enqueue_poll(&self, entry: PollEntry) {
        let mut queue = self.polls.lock().unwrap_or_else(|e| e.into_inner());
        self.pending.fetch_add(1, Ordering::AcqRel);
        queue.push_back(entry);
        self.polls_cv.notify_one();
    }

    fn sweep_polls_once(&self, local: &mut VecDeque<PollEntry>) -> usize {
        let mut completed = 0usize;
        let count = local.len();
        for _ in 0..count {
            let Some(entry) = local.pop_front() else {
                break;
            };
            let done = match entry {
                PollEntry::Join(handle) => {
                    if handle.is_finished() {
                        let _ = handle.join();
                        true
                    } else {
                        local.push_back(PollEntry::Join(handle));
                        false
                    }
                }
                PollEntry::Poll(mut poll_fn) => {
                    if poll_fn() {
                        true
                    } else {
                        local.push_back(PollEntry::Poll(poll_fn));
                        false
                    }
                }
            };
            if done {
                completed += 1;
                self.pending.fetch_sub(1, Ordering::AcqRel);
            }
        }
        completed
    }

    fn run_poll_loop(&self) {
        let mut local = VecDeque::with_capacity(32);
        loop {
            {
                let mut queue = self.polls.lock().unwrap_or_else(|e| e.into_inner());
                while local.is_empty() && queue.is_empty() {
                    queue = self.polls_cv.wait(queue).unwrap_or_else(|e| e.into_inner());
                }
                local.append(&mut queue);
            }
            self.sweep_polls_once(&mut local);
            if !local.is_empty() {
                let mut queue = self.polls.lock().unwrap_or_else(|e| e.into_inner());
                if queue.is_empty() {
                    let (g, _) = self
                        .polls_cv
                        .wait_timeout(queue, POLL_INTERVAL)
                        .unwrap_or_else(|e| e.into_inner());
                    queue = g;
                }
                local.append(&mut queue);
            }
        }
    }
}

static COORDINATOR: OnceLock<&'static CleanupCoordinator> = OnceLock::new();

fn coordinator() -> &'static CleanupCoordinator {
    COORDINATOR.get_or_init(|| {
        let coord: &'static CleanupCoordinator = Box::leak(Box::new(CleanupCoordinator::new()));
        for idx in 0..REAPER_WORKERS {
            let name = format!("sf-cleanup-{idx}");
            let _ = thread::Builder::new().name(name).spawn(move || {
                loop {
                    let task = coord.pop_closure_blocking();
                    task();
                    coord.pending.fetch_sub(1, Ordering::AcqRel);
                }
            });
        }
        let _ = thread::Builder::new()
            .name("sf-reap-poll".into())
            .spawn(move || coord.run_poll_loop());
        coord
    })
}

/// Transfers a finite active cleanup closure (host teardown, process-tree kill,
/// socket-dir removal) to the dedicated `sf-cleanup-*` workers. Never blocks
/// the caller thread and is isolated from wedged `JoinHandle` / busy-slot polls.
pub(crate) fn submit_cleanup(task: impl FnOnce() + Send + 'static) {
    coordinator().enqueue_closure(Box::new(task));
}

/// Transfers ownership of an unfinished `JoinHandle` to the non-blocking
/// `sf-reap-poll` thread, which joins it in O(1) only after `is_finished()`.
pub(crate) fn submit_join_handle(handle: JoinHandle<()>) {
    coordinator().enqueue_poll(PollEntry::Join(handle));
}

/// Registers a non-blocking poll closure on `sf-reap-poll` (invoked every 15ms
/// until it returns `true`), keeping `sf-cleanup-*` workers free of `slot.lock()`.
pub(crate) fn submit_poll_cleanup(poll_fn: impl FnMut() -> bool + Send + 'static) {
    coordinator().enqueue_poll(PollEntry::Poll(Box::new(poll_fn)));
}

/// Returns `true` when queued/in-flight cleanup work reaches
/// `MAX_PENDING_CLEANUP_TASKS`, allowing callers to fail closed before spawning
/// more child processes.
pub(crate) fn is_reaper_overloaded() -> bool {
    coordinator().is_overloaded()
}

/// Returns the number of cleanup tasks currently queued or running in the coordinator.
#[cfg(test)]
pub(crate) fn pending_cleanup_count() -> usize {
    coordinator().pending.load(Ordering::Acquire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    #[test]
    fn cleanup_coordinator_never_blocks_caller_and_executes_burst_asynchronously() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let done = Arc::new(AtomicUsize::new(0));
        let start = Instant::now();
        for _ in 0..24 {
            let g = Arc::clone(&gate);
            let d = Arc::clone(&done);
            submit_cleanup(move || {
                let mut ready = g.0.lock().unwrap();
                while !*ready {
                    ready = g.1.wait(ready).unwrap();
                }
                d.fetch_add(1, Ordering::AcqRel);
            });
        }
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "submit_cleanup blocked caller for {:?}",
            start.elapsed()
        );
        {
            let mut ready = gate.0.lock().unwrap();
            *ready = true;
            gate.1.notify_all();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while done.load(Ordering::Acquire) < 24 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(done.load(Ordering::Acquire), 24);
    }

    #[test]
    fn submit_join_handle_retains_ownership_and_joins_when_thread_exits() {
        let release = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&release);
        let e = Arc::clone(&exited);
        let handle = thread::spawn(move || {
            while !r.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(5));
            }
            e.store(true, Ordering::Release);
        });

        let start = Instant::now();
        submit_join_handle(handle);
        assert!(start.elapsed() < Duration::from_millis(50));
        assert!(pending_cleanup_count() >= 1);

        release.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !exited.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(exited.load(Ordering::Acquire));
    }

    #[test]
    fn wedged_join_handles_and_busy_slot_pollers_never_starve_cleanup_workers() {
        let release = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicUsize::new(0));
        for _ in 0..4 {
            let (r, e) = (Arc::clone(&release), Arc::clone(&exited));
            submit_join_handle(thread::spawn(move || {
                while !r.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(5));
                }
                e.fetch_add(1, Ordering::AcqRel);
            }));
        }

        let slots: Vec<_> = (0..4).map(|i| Arc::new(Mutex::new(Some(i)))).collect();
        let guards: Vec<_> = slots.iter().map(|s| s.lock().unwrap()).collect();
        let drained = Arc::new(AtomicUsize::new(0));
        for slot in &slots {
            let (slot, d) = (Arc::clone(slot), Arc::clone(&drained));
            submit_poll_cleanup(move || match slot.try_lock() {
                Ok(mut g) => {
                    if let Some(val) = g.take() {
                        let d_inner = Arc::clone(&d);
                        submit_cleanup(move || {
                            let _ = val;
                            d_inner.fetch_add(1, Ordering::AcqRel);
                        });
                    }
                    true
                }
                Err(std::sync::TryLockError::WouldBlock) => false,
                Err(std::sync::TryLockError::Poisoned(_)) => true,
            });
        }

        // With 4 wedged JoinHandles AND 4 wedged busy-slot pollers active, a newly
        // submitted cleanup closure must execute immediately on sf-cleanup-* (< 100ms).
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
        let t0 = Instant::now();
        submit_cleanup(move || {
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_millis(100))
            .expect("submit_cleanup was starved by wedged joins/pollers");
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "cleanup latency too high: {:?}",
            t0.elapsed()
        );

        // Release all wedged handles and busy slots and verify everything drains cleanly.
        release.store(true, Ordering::Release);
        drop(guards);
        let deadline = Instant::now() + Duration::from_secs(2);
        while (exited.load(Ordering::Acquire) < 4 || drained.load(Ordering::Acquire) < 4)
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(exited.load(Ordering::Acquire), 4);
        assert_eq!(drained.load(Ordering::Acquire), 4);
    }

    #[test]
    fn coordinator_reports_overload_at_capacity_and_recovers_after_drain() {
        let coord = CleanupCoordinator::new();
        for _ in 0..(MAX_PENDING_CLEANUP_TASKS - 1) {
            coord.enqueue_poll(PollEntry::Poll(Box::new(|| true)));
        }
        assert!(!coord.is_overloaded());
        coord.enqueue_poll(PollEntry::Poll(Box::new(|| true)));
        assert!(coord.is_overloaded());

        let mut local = VecDeque::new();
        local.append(&mut *coord.polls.lock().unwrap());
        assert_eq!(
            coord.sweep_polls_once(&mut local),
            MAX_PENDING_CLEANUP_TASKS
        );
        assert!(local.is_empty());
        assert!(!coord.is_overloaded());
    }
}
