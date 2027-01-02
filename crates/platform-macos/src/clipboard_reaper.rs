//! Process-wide bounded background reaper for timed-out macOS clipboard worker
//! threads.
//!
//! When [`crate::clipboard_monitor::ClipboardWorker::shutdown_bounded`] hits its
//! UI-thread teardown deadline because an AppKit / `NSPasteboard` call is
//! temporarily stalled, ownership of the unfinished [`JoinHandle`] is transferred
//! here instead of being dropped/detached. A single lazily initialized reaper
//! thread joins each transferred handle cleanly as soon as the stalled native
//! call returns.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
#[cfg(test)]
use std::time::Duration;

/// OS thread name for the single lazily initialized clipboard worker reaper.
const CLIPBOARD_REAPER_THREAD_NAME: &str = "sparkflow-macos-clipboard-reaper";
/// Hard upper bound on simultaneously queued unfinished clipboard workers.
const CLIPBOARD_REAPER_QUEUE_CAPACITY: usize = 64;

static CLIPBOARD_WORKER_REAPER: OnceLock<ClipboardWorkerReaper> = OnceLock::new();

struct ReaperState {
    queue: VecDeque<JoinHandle<()>>,
    joining: usize,
    reaped: usize,
    worker_alive: bool,
}

/// Process-wide bounded reaper that owns and joins timed-out clipboard worker
/// [`JoinHandle`] instances so teardown never blocks the UI thread and never
/// detaches OS threads.
pub(crate) struct ClipboardWorkerReaper {
    state: Arc<(Mutex<ReaperState>, Condvar)>,
}

impl ClipboardWorkerReaper {
    /// Returns the lazily initialized process-wide reaper instance.
    pub(crate) fn global() -> &'static Self {
        CLIPBOARD_WORKER_REAPER.get_or_init(Self::spawn)
    }

    fn spawn() -> Self {
        let state = Arc::new((
            Mutex::new(ReaperState {
                queue: VecDeque::with_capacity(8),
                joining: 0,
                reaped: 0,
                worker_alive: true,
            }),
            Condvar::new(),
        ));
        let worker_state = Arc::clone(&state);
        if let Err(error) = thread::Builder::new()
            .name(CLIPBOARD_REAPER_THREAD_NAME.to_owned())
            .spawn(move || {
                let (lock, cvar) = &*worker_state;
                loop {
                    let handle = {
                        let mut guard =
                            lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                        while guard.queue.is_empty() {
                            guard = cvar
                                .wait(guard)
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                        }
                        let next = guard.queue.pop_front();
                        if next.is_some() {
                            guard.joining = guard.joining.saturating_add(1);
                        }
                        next
                    };
                    if let Some(handle) = handle {
                        let _ = handle.join();
                        let mut guard =
                            lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                        guard.joining = guard.joining.saturating_sub(1);
                        guard.reaped = guard.reaped.saturating_add(1);
                        cvar.notify_all();
                    }
                }
            })
        {
            let (lock, cvar) = &*state;
            let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.worker_alive = false;
            cvar.notify_all();
            eprintln!("sparkflow-platform-macos: failed to spawn clipboard reaper thread: {error}");
        }
        Self { state }
    }

    /// Transfers ownership of an unfinished clipboard worker [`JoinHandle`] to
    /// the reaper so it is joined cleanly once its native call completes.
    pub(crate) fn enqueue(&self, handle: JoinHandle<()>) {
        let (lock, cvar) = &*self.state;
        let is_self_thread = handle.thread().id() == thread::current().id();
        if !is_self_thread && handle.is_finished() {
            let _ = handle.join();
            let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.reaped = guard.reaped.saturating_add(1);
            cvar.notify_all();
            return;
        }

        let mut finished_to_join = Vec::new();
        let unqueued_handle = {
            let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if !guard.worker_alive {
                Some(handle)
            } else {
                if guard.queue.len() >= CLIPBOARD_REAPER_QUEUE_CAPACITY {
                    let mut still_running = VecDeque::with_capacity(guard.queue.len());
                    while let Some(queued) = guard.queue.pop_front() {
                        if queued.thread().id() != thread::current().id() && queued.is_finished() {
                            finished_to_join.push(queued);
                        } else {
                            still_running.push_back(queued);
                        }
                    }
                    guard.queue = still_running;
                }
                while guard.queue.len() >= CLIPBOARD_REAPER_QUEUE_CAPACITY && guard.worker_alive {
                    guard = cvar
                        .wait(guard)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
                if guard.worker_alive {
                    guard.queue.push_back(handle);
                    cvar.notify_all();
                    None
                } else {
                    Some(handle)
                }
            }
        };

        if !finished_to_join.is_empty() {
            let reaped_now = finished_to_join.len();
            for done in finished_to_join {
                let _ = done.join();
            }
            let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.reaped = guard.reaped.saturating_add(reaped_now);
            cvar.notify_all();
        }

        if let Some(remaining) = unqueued_handle
            && !is_self_thread
        {
            let _ = remaining.join();
            let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.reaped = guard.reaped.saturating_add(1);
            cvar.notify_all();
        }
    }

    /// Number of unfinished handles currently queued or actively being joined.
    #[cfg(test)]
    pub(crate) fn pending_count(&self) -> usize {
        let (lock, _) = &*self.state;
        let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.queue.len() + guard.joining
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
}
