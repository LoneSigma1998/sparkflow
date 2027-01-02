//! Off-UI-thread async launcher for `sparkflow-studio` (`P0-3`).
//!
//! Ensures UI menu/hotkey callbacks never perform executable discovery, directory
//! inspection, IPC socket/pipe binding, or `Command::spawn` on the UI thread, while
//! deduplicating rapid repeated clicks via an atomic in-flight guard.

use std::io;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use super::{StudioSessionHandle, launch_studio_on_demand};

static STUDIO_LAUNCH_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static ACTIVE_STUDIO_SESSION: Mutex<Option<StudioSessionHandle>> = Mutex::new(None);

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
/// Concurrent invocations while a launch is already in flight or while an existing
/// `sparkflow-studio` session is still running are safely deduplicated so repeated
/// clicks/shortcuts cannot spawn duplicate Studio processes or control-plane threads.
pub fn spawn_studio_on_demand_async(data_dir: PathBuf) {
    let _ = dispatch_studio_launch_async(&STUDIO_LAUNCH_IN_FLIGHT, move || {
        launch_or_reuse_studio_session(&ACTIVE_STUDIO_SESSION, || {
            launch_studio_on_demand(&data_dir)
        });
    });
}

fn launch_or_reuse_studio_session<F>(active_session: &Mutex<Option<StudioSessionHandle>>, launch: F)
where
    F: FnOnce() -> io::Result<Option<StudioSessionHandle>>,
{
    let exited = {
        let mut guard = active_session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(ref mut existing) = *guard
            && existing.is_running()
        {
            return;
        }
        guard.take()
    };
    if let Some(exited_handle) = exited {
        exited_handle.finish_reap();
    }
    match launch() {
        Ok(Some(handle)) => {
            let replaced = {
                let mut guard = active_session
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.replace(handle)
            };
            if let Some(stale) = replaced {
                stale.finish_reap();
            }
        }
        Ok(None) => {}
        Err(error) => {
            eprintln!("sparkflow-bar: failed to launch sparkflow-studio: {error}");
        }
    }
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

    #[cfg(unix)]
    #[test]
    fn active_studio_session_blocks_duplicate_spawns_and_reaps_after_exit() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        static TEST_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
        static TEST_ACTIVE: Mutex<Option<StudioSessionHandle>> = Mutex::new(None);

        let tmp = tempfile::tempdir().expect("tempdir");
        let spawns_log = tmp.path().join("spawns.log");
        let release_first = tmp.path().join("release1.flag");
        let release_second = tmp.path().join("release2.flag");
        let script = tmp.path().join("sparkflow-studio");
        let body = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$$\" >> \"{}\"\nif [ ! -f \"{}\" ]; then\n  flag=\"{}\"\nelse\n  flag=\"{}\"\nfi\ni=0\nwhile [ ! -f \"$flag\" ] && [ \"$i\" -lt 250 ]; do\n  sleep 0.02\n  i=$((i + 1))\ndone\n",
            spawns_log.display(),
            release_first.display(),
            release_first.display(),
            release_second.display(),
        );
        fs::write(&script, body).expect("write fake studio");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");

        let bin_dir = tmp.path().to_path_buf();
        let data_dir = tmp.path().join("data");
        let trigger_and_wait = |bin: PathBuf, data: PathBuf| {
            let dispatched = dispatch_studio_launch_async(&TEST_IN_FLIGHT, move || {
                launch_or_reuse_studio_session(&TEST_ACTIVE, || {
                    StudioSessionHandle::launch(&bin, &data)
                });
            });
            assert!(dispatched, "async launcher should accept sequential call");
            let deadline = Instant::now() + Duration::from_secs(3);
            while TEST_IN_FLIGHT.load(Ordering::Acquire) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            assert!(!TEST_IN_FLIGHT.load(Ordering::Acquire));
        };

        // 1. First call launches Studio and stores live handle in TEST_ACTIVE.
        trigger_and_wait(bin_dir.clone(), data_dir.clone());
        let deadline = Instant::now() + Duration::from_secs(3);
        while !spawns_log.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let first_lines: Vec<String> = fs::read_to_string(&spawns_log)
            .expect("spawns.log")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(first_lines.len(), 1, "first launch must spawn 1 process");

        // 2. While first Studio session is still running, repeated async calls MUST NOT spawn duplicates!
        for _ in 0..3 {
            trigger_and_wait(bin_dir.clone(), data_dir.clone());
        }
        let after_dup_lines: Vec<String> = fs::read_to_string(&spawns_log)
            .expect("spawns.log")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            after_dup_lines, first_lines,
            "active Studio session must prevent duplicate spawns"
        );

        // 3. Let first Studio process exit and wait until handle reports not running.
        fs::write(&release_first, b"exit").expect("release first");
        let exit_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < exit_deadline {
            let running = TEST_ACTIVE
                .lock()
                .expect("lock")
                .as_ref()
                .is_some_and(StudioSessionHandle::is_running);
            if !running {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !TEST_ACTIVE
                .lock()
                .expect("lock")
                .as_ref()
                .is_some_and(StudioSessionHandle::is_running),
            "first Studio process should have exited"
        );

        // 4. Subsequent async call reaps exited handle cleanly and launches a new Studio process.
        trigger_and_wait(bin_dir, data_dir);
        let second_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < second_deadline {
            let count = fs::read_to_string(&spawns_log)
                .unwrap_or_default()
                .lines()
                .count();
            if count >= 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let final_lines: Vec<String> = fs::read_to_string(&spawns_log)
            .expect("spawns.log")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            final_lines.len(),
            2,
            "second launch after exit must spawn a fresh Studio process: {final_lines:?}"
        );
        assert_ne!(final_lines[0], final_lines[1]);

        // Clean up second Studio process and reset test slot.
        fs::write(&release_second, b"exit").expect("release second");
        if let Some(handle) = TEST_ACTIVE.lock().expect("lock").take() {
            handle.finish_reap();
        }
    }
}
