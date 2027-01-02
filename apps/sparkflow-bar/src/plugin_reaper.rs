//! Bounded asynchronous cleanup coordinator (`#![forbid(unsafe_code)]`) for
//! `sparkflow-bar` warm-path host sessions, timed-out children, busy session
//! slots, and unfinished teardown `JoinHandle`s.
//!
//! Architecture (`CARBON-R6-P1-3`, `CODEX-R6-P1-2`):
//! - Verified retryable singleton (`Mutex<Option<Arc<CleanupCoordinator>>>`):
//!   confirms ALL `sf-cleanup-*` closure workers AND `sf-reap-poll` actually
//!   spawned and entered their loops before publishing the coordinator. On any
//!   spawn failure, partial threads are shut down cleanly, the singleton stays
//!   uninitialized (retryable), and callers fail closed.
//! - Dedicated closure workers (`sf-cleanup-0`, `sf-cleanup-1`) execute ONLY
//!   finite active cleanup closures (`kill_process_tree`, `remove_dir_all`,
//!   `drop(WasmHostSession)`, `drop(ScriptHostSession)`). They NEVER block on
//!   `handle.join()` or `slot.lock()`.
//! - Dedicated non-blocking poller thread (`sf-reap-poll`) owns a separate
//!   `VecDeque<PollEntry>` and sweeps every 15ms (`wait_timeout`): it joins
//!   ONLY already-finished `JoinHandle`s in O(1) and polls `FnMut() -> bool`
//!   closures (e.g. `slot.try_lock()`) until ready.
//! - Atomic slot reservation (`reserve_cleanup_slots`) reserves capacity
//!   against `MAX_PENDING_CLEANUP_TASKS` BEFORE spawning child processes:
//!   unused slots release on drop, while consumed slots release ONLY after
//!   actual cleanup/reaping completes.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::PluginError;

const REAPER_WORKERS: usize = 2;
const POLL_INTERVAL: Duration = Duration::from_millis(15);
const READY_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const MAX_PENDING_CLEANUP_TASKS: usize = 256;

type CleanupClosure = Box<dyn FnOnce() + Send + 'static>;
type PollClosure = Box<dyn FnMut() -> bool + Send + 'static>;

enum PollEntry {
    Join(JoinHandle<()>),
    Poll(PollClosure),
}

struct WorkerAliveGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for WorkerAliveGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct PollerAliveGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for PollerAliveGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

struct CleanupCoordinator {
    closures: Mutex<VecDeque<CleanupClosure>>,
    closures_cv: Condvar,
    polls: Mutex<VecDeque<PollEntry>>,
    polls_cv: Condvar,
    pending: AtomicUsize,
    shutdown: AtomicBool,
    live_workers: Arc<AtomicUsize>,
    poller_alive: Arc<AtomicBool>,
}

impl CleanupCoordinator {
    fn new() -> Self {
        Self {
            closures: Mutex::new(VecDeque::with_capacity(32)),
            closures_cv: Condvar::new(),
            polls: Mutex::new(VecDeque::with_capacity(32)),
            polls_cv: Condvar::new(),
            pending: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
            live_workers: Arc::new(AtomicUsize::new(0)),
            poller_alive: Arc::new(AtomicBool::new(false)),
        }
    }

    fn is_healthy(&self) -> bool {
        !self.shutdown.load(Ordering::Acquire)
            && self.live_workers.load(Ordering::Acquire) == REAPER_WORKERS
            && self.poller_alive.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn is_overloaded(&self) -> bool {
        !self.is_healthy() || self.pending.load(Ordering::Acquire) >= MAX_PENDING_CLEANUP_TASKS
    }

    fn signal_shutdown(&self) {
        {
            let _closures = self.closures.lock().unwrap_or_else(|e| e.into_inner());
            self.shutdown.store(true, Ordering::Release);
        }
        self.closures_cv.notify_all();
        {
            let _polls = self.polls.lock().unwrap_or_else(|e| e.into_inner());
            self.shutdown.store(true, Ordering::Release);
        }
        self.polls_cv.notify_all();
    }

    fn start_with_spawner<F>(mut spawner: F) -> Result<Arc<Self>, PluginError>
    where
        F: FnMut(String, Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>>,
    {
        let coord = Arc::new(Self::new());
        let expected_threads = REAPER_WORKERS + 1;
        let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(expected_threads);
        let mut handles = Vec::with_capacity(expected_threads);

        let spawn_result: io::Result<()> = (|| {
            for idx in 0..REAPER_WORKERS {
                let c = Arc::clone(&coord);
                let tx = ready_tx.clone();
                let handle = spawner(
                    format!("sf-cleanup-{idx}"),
                    Box::new(move || {
                        c.live_workers.fetch_add(1, Ordering::AcqRel);
                        let _guard = WorkerAliveGuard {
                            counter: Arc::clone(&c.live_workers),
                        };
                        let _ = tx.send(());
                        while let Some(task) = c.pop_closure_blocking() {
                            task();
                            c.pending.fetch_sub(1, Ordering::AcqRel);
                        }
                    }),
                )?;
                handles.push(handle);
            }
            let c = Arc::clone(&coord);
            let tx = ready_tx.clone();
            let poll_handle = spawner(
                "sf-reap-poll".into(),
                Box::new(move || {
                    c.poller_alive.store(true, Ordering::Release);
                    let _guard = PollerAliveGuard {
                        flag: Arc::clone(&c.poller_alive),
                    };
                    let _ = tx.send(());
                    c.run_poll_loop();
                }),
            )?;
            handles.push(poll_handle);
            Ok(())
        })();
        drop(ready_tx);

        if let Err(err) = spawn_result {
            coord.signal_shutdown();
            for h in handles {
                let _ = h.join();
            }
            return Err(PluginError::Execution(format!(
                "failed to spawn cleanup coordinator thread: {err}"
            )));
        }

        for _ in 0..expected_threads {
            if ready_rx.recv_timeout(READY_TIMEOUT).is_err() {
                coord.signal_shutdown();
                for h in handles {
                    let _ = h.join();
                }
                return Err(PluginError::Execution(
                    "cleanup coordinator thread failed readiness handshake".into(),
                ));
            }
        }

        if !coord.is_healthy() {
            coord.signal_shutdown();
            for h in handles {
                let _ = h.join();
            }
            return Err(PluginError::Execution(
                "cleanup coordinator unhealthy after startup".into(),
            ));
        }

        Ok(coord)
    }

    fn start_default() -> Result<Arc<Self>, PluginError> {
        Self::start_with_spawner(|name, body| thread::Builder::new().name(name).spawn(body))
    }

    fn try_reserve_slots(
        self: &Arc<Self>,
        count: usize,
    ) -> Result<CleanupSlotReservation, PluginError> {
        if !self.is_healthy() {
            return Err(PluginError::Execution(
                "cleanup coordinator is not healthy".into(),
            ));
        }
        if count == 0 {
            return Ok(CleanupSlotReservation {
                coord: Arc::clone(self),
                remaining: 0,
            });
        }
        loop {
            let cur = self.pending.load(Ordering::Acquire);
            let Some(next) = cur.checked_add(count) else {
                return Err(PluginError::Execution(
                    "cleanup coordinator saturated".into(),
                ));
            };
            if next > MAX_PENDING_CLEANUP_TASKS {
                return Err(PluginError::Execution(
                    "cleanup coordinator saturated".into(),
                ));
            }
            if self
                .pending
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(CleanupSlotReservation {
                    coord: Arc::clone(self),
                    remaining: count,
                });
            }
        }
    }

    fn try_claim_one_slot(&self) -> Result<(), PluginError> {
        if !self.is_healthy() {
            return Err(PluginError::Execution(
                "cleanup coordinator is not healthy".into(),
            ));
        }
        loop {
            let cur = self.pending.load(Ordering::Acquire);
            if cur >= MAX_PENDING_CLEANUP_TASKS {
                return Err(PluginError::Execution(
                    "cleanup coordinator saturated".into(),
                ));
            }
            if self
                .pending
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(());
            }
        }
    }

    fn enqueue_closure_reserved(&self, task: CleanupClosure) {
        let mut queue = self.closures.lock().unwrap_or_else(|e| e.into_inner());
        let total = self.pending.load(Ordering::Acquire);
        queue.push_back(task);
        if total >= MAX_PENDING_CLEANUP_TASKS {
            self.closures_cv.notify_all();
        } else {
            self.closures_cv.notify_one();
        }
    }

    fn try_enqueue_closure(&self, task: CleanupClosure) -> Result<(), PluginError> {
        self.try_claim_one_slot()?;
        self.enqueue_closure_reserved(task);
        Ok(())
    }

    fn pop_closure_blocking(&self) -> Option<CleanupClosure> {
        let mut queue = self.closures.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(task) = queue.pop_front() {
                return Some(task);
            }
            if self.shutdown.load(Ordering::Acquire) {
                return None;
            }
            queue = self
                .closures_cv
                .wait(queue)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    fn enqueue_poll_reserved(&self, entry: PollEntry) {
        let mut queue = self.polls.lock().unwrap_or_else(|e| e.into_inner());
        queue.push_back(entry);
        self.polls_cv.notify_one();
    }

    fn try_enqueue_poll(&self, entry: PollEntry) -> Result<(), PluginError> {
        self.try_claim_one_slot()?;
        self.enqueue_poll_reserved(entry);
        Ok(())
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
                    if self.shutdown.load(Ordering::Acquire) {
                        return;
                    }
                    queue = self.polls_cv.wait(queue).unwrap_or_else(|e| e.into_inner());
                }
                local.append(&mut queue);
            }
            self.sweep_polls_once(&mut local);
            if local.is_empty() && self.shutdown.load(Ordering::Acquire) {
                return;
            }
            if !local.is_empty() {
                let mut queue = self.polls.lock().unwrap_or_else(|e| e.into_inner());
                if queue.is_empty() && !self.shutdown.load(Ordering::Acquire) {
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

/// Atomic reservation of `remaining` cleanup slots in [`CleanupCoordinator`].
/// Unused slots are returned to the pool on [`Drop`]; consumed slots stay
/// occupied until the asynchronous cleanup/reap operation finishes.
pub(crate) struct CleanupSlotReservation {
    coord: Arc<CleanupCoordinator>,
    remaining: usize,
}

impl CleanupSlotReservation {
    /// Splits off `count` reserved slots into a separate [`CleanupSlotReservation`]
    /// without releasing capacity back to the pool.
    pub(crate) fn split(&mut self, count: usize) -> Option<Self> {
        if count == 0 || self.remaining < count {
            return None;
        }
        self.remaining -= count;
        Some(Self {
            coord: Arc::clone(&self.coord),
            remaining: count,
        })
    }

    /// Consumes one reserved slot to enqueue a finite active cleanup closure.
    /// The slot is released ONLY after the worker finishes running `task`.
    pub(crate) fn submit_cleanup(mut self, task: impl FnOnce() + Send + 'static) {
        if self.remaining > 0 {
            self.remaining -= 1;
            self.coord.enqueue_closure_reserved(Box::new(task));
        } else {
            let _ = self.coord.try_enqueue_closure(Box::new(task));
        }
    }

    /// Consumes one reserved slot to hand an unfinished `JoinHandle` to
    /// `sf-reap-poll`. The slot is released ONLY after the handle is joined.
    pub(crate) fn submit_join_handle(mut self, handle: JoinHandle<()>) {
        if self.remaining > 0 {
            self.remaining -= 1;
            self.coord.enqueue_poll_reserved(PollEntry::Join(handle));
        } else if self
            .coord
            .try_enqueue_poll(PollEntry::Join(handle))
            .is_err()
        {
            // Saturated fallback: slot count invariant is preserved.
        }
    }

    /// Consumes one reserved slot to register a non-blocking poll closure on
    /// `sf-reap-poll`. The slot is released ONLY when `poll_fn` returns `true`.
    pub(crate) fn submit_poll_cleanup(mut self, poll_fn: impl FnMut() -> bool + Send + 'static) {
        if self.remaining > 0 {
            self.remaining -= 1;
            self.coord
                .enqueue_poll_reserved(PollEntry::Poll(Box::new(poll_fn)));
        } else {
            let _ = self
                .coord
                .try_enqueue_poll(PollEntry::Poll(Box::new(poll_fn)));
        }
    }
}

impl Drop for CleanupSlotReservation {
    fn drop(&mut self) {
        if self.remaining > 0 {
            self.coord
                .pending
                .fetch_sub(self.remaining, Ordering::AcqRel);
            self.remaining = 0;
        }
    }
}

static COORDINATOR: Mutex<Option<Arc<CleanupCoordinator>>> = Mutex::new(None);

fn try_coordinator() -> Result<Arc<CleanupCoordinator>, PluginError> {
    let mut guard = COORDINATOR.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = guard.as_ref()
        && existing.is_healthy()
    {
        return Ok(Arc::clone(existing));
    }
    let started = CleanupCoordinator::start_default()?;
    *guard = Some(Arc::clone(&started));
    Ok(started)
}

/// Atomically verifies the cleanup coordinator is alive and reserves `count`
/// cleanup slots BEFORE spawning any child process, host session, or scan thread.
pub(crate) fn reserve_cleanup_slots(count: usize) -> Result<CleanupSlotReservation, PluginError> {
    let coord = try_coordinator()?;
    coord.try_reserve_slots(count)
}

/// Transfers a finite active cleanup closure to the dedicated `sf-cleanup-*`
/// workers, strictly capped by `MAX_PENDING_CLEANUP_TASKS`. Fails closed on
/// saturation or coordinator startup failure (never silently running blocking
/// teardown inline during admission).
pub(crate) fn try_submit_cleanup(task: impl FnOnce() + Send + 'static) -> Result<(), PluginError> {
    let coord = try_coordinator()?;
    coord.try_enqueue_closure(Box::new(task))
}

/// Best-effort bounded cleanup submission used only on teardown paths that
/// could not pre-reserve a slot; strictly obeys `MAX_PENDING_CLEANUP_TASKS`.
pub(crate) fn submit_cleanup(task: impl FnOnce() + Send + 'static) {
    let _ = try_submit_cleanup(task);
}

/// Transfers a cleanup closure using an already-reserved slot (guaranteed O(1)
/// admission with zero bypass), falling back to bounded [`try_submit_cleanup`]
/// only if no reservation was attached.
pub(crate) fn submit_cleanup_reserved(
    reservation: Option<CleanupSlotReservation>,
    task: impl FnOnce() + Send + 'static,
) {
    match reservation {
        Some(res) => res.submit_cleanup(task),
        None => submit_cleanup(task),
    }
}

/// Transfers ownership of an unfinished `JoinHandle` to `sf-reap-poll` using a
/// pre-reserved slot if provided, or strictly capped by `MAX_PENDING_CLEANUP_TASKS`.
pub(crate) fn submit_join_handle_reserved(
    reservation: Option<CleanupSlotReservation>,
    handle: JoinHandle<()>,
) {
    match reservation {
        Some(res) => res.submit_join_handle(handle),
        None => submit_join_handle(handle),
    }
}

/// Transfers ownership of an unfinished `JoinHandle` to the non-blocking
/// `sf-reap-poll` thread, strictly capped by `MAX_PENDING_CLEANUP_TASKS`.
pub(crate) fn submit_join_handle(handle: JoinHandle<()>) {
    if let Ok(coord) = try_coordinator() {
        let _ = coord.try_enqueue_poll(PollEntry::Join(handle));
    } else if handle.is_finished() {
        let _ = handle.join();
    }
}

/// Registers a non-blocking poll closure on `sf-reap-poll` using a pre-reserved
/// slot if provided, or strictly capped by `MAX_PENDING_CLEANUP_TASKS`.
pub(crate) fn submit_poll_cleanup_reserved(
    reservation: Option<CleanupSlotReservation>,
    poll_fn: impl FnMut() -> bool + Send + 'static,
) {
    match reservation {
        Some(res) => res.submit_poll_cleanup(poll_fn),
        None => submit_poll_cleanup(poll_fn),
    }
}

/// Registers a non-blocking poll closure on `sf-reap-poll` (invoked every 15ms
/// until it returns `true`), strictly capped by `MAX_PENDING_CLEANUP_TASKS`.
pub(crate) fn submit_poll_cleanup(poll_fn: impl FnMut() -> bool + Send + 'static) {
    if let Ok(coord) = try_coordinator() {
        let _ = coord.try_enqueue_poll(PollEntry::Poll(Box::new(poll_fn)));
    }
}

/// Returns the number of cleanup tasks/reservations currently tracked.
#[cfg(test)]
pub(crate) fn pending_cleanup_count() -> usize {
    try_coordinator().map_or(0, |c| c.pending.load(Ordering::Acquire))
}

#[cfg(test)]
mod tests {
    use super::*;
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

        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let t0 = Instant::now();
        submit_cleanup(move || {
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_millis(100))
            .expect("submit_cleanup was starved by wedged joins/pollers");
        assert!(t0.elapsed() < Duration::from_millis(100));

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
        coord.live_workers.store(REAPER_WORKERS, Ordering::Release);
        coord.poller_alive.store(true, Ordering::Release);
        for _ in 0..(MAX_PENDING_CLEANUP_TASKS - 1) {
            coord
                .try_enqueue_poll(PollEntry::Poll(Box::new(|| true)))
                .expect("under cap");
        }
        assert!(!coord.is_overloaded());
        coord
            .try_enqueue_poll(PollEntry::Poll(Box::new(|| true)))
            .expect("exact cap");
        assert!(coord.is_overloaded());
        // P1-6: unreserved enqueue MUST fail closed past MAX_PENDING_CLEANUP_TASKS!
        assert!(coord.try_enqueue_closure(Box::new(|| {})).is_err());
        assert!(
            coord
                .try_enqueue_poll(PollEntry::Poll(Box::new(|| true)))
                .is_err()
        );
        assert_eq!(
            coord.pending.load(Ordering::Acquire),
            MAX_PENDING_CLEANUP_TASKS
        );

        let mut local = VecDeque::new();
        local.append(&mut *coord.polls.lock().unwrap());
        assert_eq!(
            coord.sweep_polls_once(&mut local),
            MAX_PENDING_CLEANUP_TASKS
        );
        assert!(local.is_empty());
        assert!(!coord.is_overloaded());
    }

    #[test]
    fn spawn_failure_fails_closed_cleans_up_partial_threads_and_allows_retry() {
        // Attempt 1: fail on the 2nd worker thread after spawning worker 0.
        let mut count = 0usize;
        let err = CleanupCoordinator::start_with_spawner(|name, body| {
            count += 1;
            if count == 2 {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "simulated thread limit",
                ));
            }
            thread::Builder::new().name(name).spawn(body)
        })
        .err()
        .expect("partial worker spawn failure must fail closed");
        assert!(err.to_string().contains("simulated thread limit"));

        // Attempt 2: fail specifically on `sf-reap-poll` after both workers spawned.
        let err = CleanupCoordinator::start_with_spawner(|name, body| {
            if name == "sf-reap-poll" {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "simulated poller spawn failure",
                ));
            }
            thread::Builder::new().name(name).spawn(body)
        })
        .err()
        .expect("poller spawn failure must fail closed");
        assert!(err.to_string().contains("simulated poller spawn failure"));

        // Attempt 3: retry succeeds cleanly and processes work!
        let coord = CleanupCoordinator::start_default().expect("retry must succeed");
        assert!(coord.is_healthy());
        let (tx, rx) = mpsc::sync_channel(1);
        let res = coord.try_reserve_slots(1).expect("reserve 1 slot");
        res.submit_cleanup(move || {
            let _ = tx.send(42u32);
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), 42);
        let dl = Instant::now() + Duration::from_secs(1);
        while coord.pending.load(Ordering::Acquire) > 0 && Instant::now() < dl {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(coord.pending.load(Ordering::Acquire), 0);
        coord.signal_shutdown();
    }

    #[test]
    fn concurrent_atomic_slot_reservation_enforces_cap_and_holds_until_cleanup_finishes() {
        let coord = CleanupCoordinator::start_default().expect("start coord");
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let granted = Arc::new(AtomicUsize::new(0));
        let held = Arc::new(Mutex::new(Vec::<CleanupSlotReservation>::new()));

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (c, b, g, h) = (
                    Arc::clone(&coord),
                    Arc::clone(&barrier),
                    Arc::clone(&granted),
                    Arc::clone(&held),
                );
                thread::spawn(move || {
                    b.wait();
                    let mut local = Vec::new();
                    for _ in 0..64 {
                        if let Ok(slot) = c.try_reserve_slots(1) {
                            g.fetch_add(1, Ordering::AcqRel);
                            local.push(slot);
                        }
                    }
                    h.lock().unwrap().extend(local);
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(granted.load(Ordering::Acquire), MAX_PENDING_CLEANUP_TASKS);
        assert_eq!(
            coord.pending.load(Ordering::Acquire),
            MAX_PENDING_CLEANUP_TASKS
        );
        assert!(coord.try_reserve_slots(1).is_err());

        // Consume one reservation on a gated cleanup task: slot MUST remain occupied
        // until the cleanup task finishes!
        let mut all = held.lock().unwrap();
        let consumed = all.pop().unwrap();
        let (start_tx, start_rx) = mpsc::sync_channel(1);
        let (rel_tx, rel_rx) = mpsc::sync_channel(1);
        consumed.submit_cleanup(move || {
            let _ = start_tx.send(());
            let _ = rel_rx.recv();
        });
        start_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        // Still at full capacity while cleanup is in flight!
        assert!(coord.try_reserve_slots(1).is_err());

        // Release all unused reservations -> pending drops to 1 (the in-flight cleanup).
        all.clear();
        drop(all);
        assert_eq!(coord.pending.load(Ordering::Acquire), 1);

        // Unblock in-flight cleanup -> pending drops to 0.
        let _ = rel_tx.send(());
        let dl = Instant::now() + Duration::from_secs(1);
        while coord.pending.load(Ordering::Acquire) > 0 && Instant::now() < dl {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(coord.pending.load(Ordering::Acquire), 0);
        coord.signal_shutdown();
    }
}
