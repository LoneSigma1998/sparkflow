//! Bounded asynchronous cleanup coordinator (`#![forbid(unsafe_code)]`) for
//! `sparkflow-bar` warm-path host sessions, timed-out children, and unfinished
//! teardown `JoinHandle`s.
//!
//! Guarantees:
//! - Timeout / hot-path callers NEVER synchronously run blocking `kill` / `wait`
//!   / `remove_dir_all` / `join` work on the caller thread (`R5-P1-2`, `R5-P1-3`).
//! - Unfinished `JoinHandle`s and live `Child` / `ChildPidGuard` resources are
//!   transferred by value to the coordinator so threads are never detached and
//!   child processes are never silently dropped without kill/reap.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};

const REAPER_WORKERS: usize = 2;
const MAX_PENDING_CLEANUP_TASKS: usize = 256;

enum CleanupTask {
    Closure(Box<dyn FnOnce() + Send + 'static>),
    Join { handle: JoinHandle<()> },
}

struct CleanupQueue {
    tasks: Mutex<VecDeque<CleanupTask>>,
    cv: Condvar,
    pending: AtomicUsize,
}

impl CleanupQueue {
    fn new() -> Self {
        Self {
            tasks: Mutex::new(VecDeque::with_capacity(32)),
            cv: Condvar::new(),
            pending: AtomicUsize::new(0),
        }
    }

    fn enqueue(&self, task: CleanupTask) {
        let mut queue = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        if queue.len() < MAX_PENDING_CLEANUP_TASKS {
            queue.push_back(task);
            self.pending.fetch_add(1, Ordering::AcqRel);
            self.cv.notify_one();
            return;
        }
        // Extreme burst beyond 256 queued tasks: never drop the ownership obligation
        // and never block the 120ms caller — expand queue strictly for ownership
        // retention while signaling all workers to drain immediately.
        queue.push_back(task);
        self.pending.fetch_add(1, Ordering::AcqRel);
        self.cv.notify_all();
    }

    fn pop_blocking(&self) -> CleanupTask {
        let mut queue = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(task) = queue.pop_front() {
                return task;
            }
            queue = self.cv.wait(queue).unwrap_or_else(|e| e.into_inner());
        }
    }
}

static COORDINATOR: OnceLock<&'static CleanupQueue> = OnceLock::new();

fn coordinator() -> &'static CleanupQueue {
    COORDINATOR.get_or_init(|| {
        let queue: &'static CleanupQueue = Box::leak(Box::new(CleanupQueue::new()));
        for idx in 0..REAPER_WORKERS {
            let name = format!("sf-cleanup-{idx}");
            let _ = thread::Builder::new().name(name).spawn(move || {
                loop {
                    let task = queue.pop_blocking();
                    match task {
                        CleanupTask::Closure(f) => f(),
                        CleanupTask::Join { handle } => {
                            let _ = handle.join();
                        }
                    }
                    queue.pending.fetch_sub(1, Ordering::AcqRel);
                }
            });
        }
        queue
    })
}

/// Transfers a blocking cleanup closure (such as host teardown, child process
/// tree kill/reap, and socket-dir cleanup) to the background cleanup coordinator.
/// Always returns immediately without blocking the caller thread.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn submit_cleanup(task: impl FnOnce() + Send + 'static) {
    coordinator().enqueue(CleanupTask::Closure(Box::new(task)));
}

/// Transfers ownership of an unfinished `JoinHandle` to the background cleanup
/// coordinator so the thread is joined cleanly when it exits instead of being
/// silently detached on drop.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn submit_join_handle(handle: JoinHandle<()>) {
    coordinator().enqueue(CleanupTask::Join { handle });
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
    use std::time::{Duration, Instant};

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
        // Even with >16 concurrent blocked tasks, submit_cleanup returns immediately
        // (never falling back to synchronous execution on the caller thread).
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
}
