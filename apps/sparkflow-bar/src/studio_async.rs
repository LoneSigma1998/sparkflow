//! Off-UI-thread async launcher for `sparkflow-studio` (`P0-3`).
//!
//! Ensures UI menu/hotkey callbacks never perform executable discovery, directory
//! inspection, IPC socket/pipe binding, or `Command::spawn` on the UI thread, while
//! deduplicating rapid repeated clicks via an atomic in-flight guard.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use super::spawn_studio_on_demand;

static STUDIO_LAUNCH_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

struct InFlightGuard<'a>(&'a AtomicBool);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Dispatches an on-demand `sparkflow-studio` launch onto a single bounded background
/// thread and returns immediately (`< 1ms`) with zero disk I/O or process spawning on
/// the caller (UI) thread.
///
/// Concurrent invocations while a launch is already in flight are safely deduplicated
/// via an atomic guard so rapid clicks cannot cause thread storms.
pub fn spawn_studio_on_demand_async(data_dir: PathBuf) {
    let _ = dispatch_studio_launch_async(&STUDIO_LAUNCH_IN_FLIGHT, move || {
        if let Err(error) = spawn_studio_on_demand(&data_dir) {
            eprintln!("sparkflow-bar: failed to launch sparkflow-studio: {error}");
        }
    });
}

fn dispatch_studio_launch_async<F>(in_flight: &'static AtomicBool, task: F) -> bool
where
    F: FnOnce() + Send + 'static,
{
    if in_flight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    let spawned = thread::Builder::new()
        .name("sparkflow-studio-launcher".into())
        .spawn(move || {
            let _guard = InFlightGuard(in_flight);
            task();
        });
    if let Err(error) = spawned {
        in_flight.store(false, Ordering::Release);
        log_launcher_thread_error(error);
        return false;
    }
    true
}

fn log_launcher_thread_error(error: io::Error) {
    eprintln!("sparkflow-bar: failed to spawn sparkflow-studio launcher thread: {error}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};

    #[test]
    fn spawn_studio_on_demand_async_returns_immediately_without_blocking() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let started = Instant::now();
        spawn_studio_on_demand_async(tmp.path().to_path_buf());
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "spawn_studio_on_demand_async must return immediately without blocking UI thread"
        );
        // Wait briefly for the background worker to finish and clear the global guard.
        let deadline = Instant::now() + Duration::from_secs(2);
        while STUDIO_LAUNCH_IN_FLIGHT.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!STUDIO_LAUNCH_IN_FLIGHT.load(Ordering::Acquire));
    }

    #[test]
    fn async_studio_launcher_deduplicates_concurrent_clicks_and_releases_guard() {
        static TEST_GUARD: AtomicBool = AtomicBool::new(false);

        let (entered_tx, entered_rx) = mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_first = Arc::clone(&runs);

        let t0 = Instant::now();
        let accepted_first = dispatch_studio_launch_async(&TEST_GUARD, move || {
            runs_first.fetch_add(1, Ordering::AcqRel);
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        });
        assert!(accepted_first, "first async launch must be accepted");
        assert!(
            t0.elapsed() < Duration::from_millis(25),
            "dispatch must return immediately while background launch is in progress"
        );

        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("background launcher started");

        // Rapid duplicate clicks while launch is in flight must be deduplicated immediately.
        for _ in 0..8 {
            let runs_dup = Arc::clone(&runs);
            let accepted_dup = dispatch_studio_launch_async(&TEST_GUARD, move || {
                runs_dup.fetch_add(1, Ordering::AcqRel);
            });
            assert!(
                !accepted_dup,
                "concurrent duplicate launch must be deduplicated while in flight"
            );
        }
        assert_eq!(runs.load(Ordering::Acquire), 1);

        // Release first worker and verify the guard resets so a later click succeeds.
        let _ = release_tx.send(());
        let deadline = Instant::now() + Duration::from_secs(2);
        while TEST_GUARD.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!TEST_GUARD.load(Ordering::Acquire));

        let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
        let runs_second = Arc::clone(&runs);
        let accepted_after = dispatch_studio_launch_async(&TEST_GUARD, move || {
            runs_second.fetch_add(1, Ordering::AcqRel);
            let _ = done_tx.send(());
        });
        assert!(
            accepted_after,
            "subsequent launch must succeed after previous worker exits"
        );
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second launch completed");
        assert_eq!(runs.load(Ordering::Acquire), 2);
    }
}
