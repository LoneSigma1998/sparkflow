use super::win_helpers::*;
use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[test]
fn first_instance_flag_nonblocking_cancel_timeouts_and_peer_pid_stubs() {
    let (ms, now) = (Duration::from_millis, Instant::now());
    assert_eq!(FILE_FLAG_FIRST_PIPE_INSTANCE, 0x0008_0000);
    assert_ne!(pipe_open_mode(true) & FILE_FLAG_FIRST_PIPE_INSTANCE, 0);
    assert_eq!(pipe_open_mode(false) & FILE_FLAG_FIRST_PIPE_INSTANCE, 0);
    assert_ne!(
        pipe_open_mode(true) & (FILE_FLAG_OVERLAPPED | PIPE_ACCESS_DUPLEX),
        0
    );
    assert_eq!(
        (OVERLAPPED_CANCEL_WAIT_MS, MAX_PENDING_CANCELLED_IRPS),
        (0, 64)
    );
    use CancelDrainResult as R;
    let (o, to, ab, inc, pnd, den) = (
        WAIT_OBJECT_0,
        WAIT_TIMEOUT,
        ERROR_OPERATION_ABORTED,
        ERROR_IO_INCOMPLETE,
        ERROR_IO_PENDING,
        ERROR_ACCESS_DENIED,
    );
    for (w, p, exp) in [
        (to, None, R::StillPending),
        (o, None, R::StillPending),
        (o, Some((1, 0)), R::Completed),
        (o, Some((0, ab)), R::Aborted),
        (o, Some((0, inc)), R::StillPending),
        (o, Some((0, pnd)), R::StillPending),
        (o, Some((0, den)), R::Failed(den)),
    ] {
        assert_eq!(decide_nonblocking_cancel(w, p), exp);
    }
    for (inp, exp) in [
        (None, WIN32_INFINITE),
        (Some(Duration::ZERO), 0),
        (Some(Duration::from_nanos(100)), 1),
        (Some(ms(60)), 60),
        (Some(Duration::from_secs(u64::MAX)), WIN32_INFINITE - 1),
    ] {
        assert_eq!(duration_to_win32_ms(inp), exp);
    }
    for (rem, exp) in [
        (Duration::ZERO, 1),
        (Duration::from_nanos(1), 1),
        (ms(12), 12),
        (ms(50), 50),
        (ms(120), 50),
        (Duration::from_secs(2), 50),
    ] {
        assert_eq!(clamped_wait_named_pipe_ms(rem), exp);
    }
    assert_eq!(bounded_connect_deadline(now, Duration::ZERO), now + ms(1));
    assert_eq!(bounded_connect_deadline(now, ms(80)), now + ms(80));
    #[cfg(not(windows))]
    {
        let s = WindowsPipeStream::stub_for_test();
        assert!(matches!(
            s.pipe_server_pid(),
            Err(ControlPlaneError::UnsupportedPlatform)
        ));
        assert!(matches!(
            s.pipe_client_pid(),
            Err(ControlPlaneError::UnsupportedPlatform)
        ));
    }
}

#[test]
fn is_still_in_flight_and_reaper_reclaim_classification_are_fail_closed() {
    assert!(is_still_in_flight(ERROR_IO_INCOMPLETE));
    assert!(is_still_in_flight(ERROR_IO_PENDING));
    for terminal in [0, ERROR_ACCESS_DENIED, 109, 232, ERROR_OPERATION_ABORTED] {
        assert!(!is_still_in_flight(terminal));
        assert!(should_reclaim_in_reaper(Err(terminal)));
    }
    assert!(should_reclaim_in_reaper(Ok(0)));
    assert!(should_reclaim_in_reaper(Ok(64)));
    assert!(!should_reclaim_in_reaper(Err(ERROR_IO_INCOMPLETE)));
    assert!(!should_reclaim_in_reaper(Err(ERROR_IO_PENDING)));
}

#[test]
fn overlapped_guard_drop_leaks_when_unreclaimed_and_frees_on_explicit_reclaim() {
    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let pool = IrpReaperPool::new(4);

    // 1. Dropping without explicit reclaim leaks `ov`, `event`, `buf`, and `slot`.
    let ov_drops = Arc::new(AtomicUsize::new(0));
    let ev_drops = Arc::new(AtomicUsize::new(0));
    {
        let mut guard = OverlappedGuard::new(
            DropCounter(Arc::clone(&ov_drops)),
            DropCounter(Arc::clone(&ev_drops)),
            vec![1_u8, 2, 3, 4],
            pool.try_reserve().expect("slot 1"),
        );
        assert!(!guard.ov_ptr().is_null());
        assert_eq!(guard.buf(), &[1, 2, 3, 4]);
        guard.buf_mut()[0] = 9;
        assert_eq!(guard.event().0.load(Ordering::SeqCst), 0);
    }
    assert_eq!(ov_drops.load(Ordering::SeqCst), 0);
    assert_eq!(ev_drops.load(Ordering::SeqCst), 0);
    assert_eq!(pool.stats().in_flight, 1);
    assert_eq!(pool.stats().reclaimed_total, 0);

    // 2. `reclaim_immediate` frees `ov`, releases slot, and returns `event` + `buf`.
    let imm_ov_drops = Arc::new(AtomicUsize::new(0));
    let imm_ev_drops = Arc::new(AtomicUsize::new(0));
    let guard = OverlappedGuard::new(
        DropCounter(Arc::clone(&imm_ov_drops)),
        DropCounter(Arc::clone(&imm_ev_drops)),
        vec![5_u8; 8],
        pool.try_reserve().expect("slot 2"),
    );
    let (event, buf) = guard.reclaim_immediate();
    assert_eq!(imm_ov_drops.load(Ordering::SeqCst), 1);
    assert_eq!(imm_ev_drops.load(Ordering::SeqCst), 0);
    assert_eq!(buf, vec![5_u8; 8]);
    assert_eq!(pool.stats().in_flight, 1);
    assert_eq!(pool.stats().reclaimed_total, 0);
    drop(event);
    assert_eq!(imm_ev_drops.load(Ordering::SeqCst), 1);

    // 3. `reclaim_in_reaper` frees `ov`, drops `event` + `buf`, and marks slot reaped.
    let reap_ov_drops = Arc::new(AtomicUsize::new(0));
    let reap_ev_drops = Arc::new(AtomicUsize::new(0));
    let guard = OverlappedGuard::new(
        DropCounter(Arc::clone(&reap_ov_drops)),
        DropCounter(Arc::clone(&reap_ev_drops)),
        vec![3_u8; 4],
        pool.try_reserve().expect("slot 3"),
    );
    guard.reclaim_in_reaper();
    assert_eq!(reap_ov_drops.load(Ordering::SeqCst), 1);
    assert_eq!(reap_ev_drops.load(Ordering::SeqCst), 1);
    assert_eq!(pool.stats().in_flight, 1);
    assert_eq!(pool.stats().reclaimed_total, 1);
}

#[test]
fn irp_reaper_pool_enforces_bounded_slots_reclamation_and_fail_closed_capacity() {
    let pool = IrpReaperPool::new(4);
    assert_eq!(pool.stats().available_slots, 4);
    let mut leases: Vec<_> = (0..4).map(|_| pool.try_reserve().unwrap()).collect();
    assert_eq!(pool.try_reserve().unwrap_err(), IrpReaperFull);
    let s = pool.stats();
    assert_eq!((s.in_flight, s.rejected_total), (4, 1));
    drop(leases.pop().unwrap());
    let s = pool.stats();
    assert_eq!((s.in_flight, s.reclaimed_total), (3, 0));
    leases.pop().unwrap().mark_reaped();
    let s = pool.stats();
    assert_eq!((s.in_flight, s.reclaimed_total), (2, 1));
    leases.push(pool.try_reserve().unwrap());
    leases.into_iter().for_each(IrpSlotReservation::mark_reaped);
    let s = pool.stats();
    assert_eq!(
        (
            s.max_slots,
            s.in_flight,
            s.available_slots,
            s.reclaimed_total
        ),
        (4, 0, 4, 4)
    );
    let prod = IrpReaperPool::new(MAX_PENDING_CANCELLED_IRPS);
    let held: Vec<_> = (0..MAX_PENDING_CANCELLED_IRPS)
        .map(|_| prod.try_reserve().unwrap())
        .collect();
    assert_eq!(prod.try_reserve().unwrap_err(), IrpReaperFull);
    held.into_iter().for_each(IrpSlotReservation::mark_reaped);
    let s = prod.stats();
    assert_eq!((s.in_flight, s.reclaimed_total), (0, 64));
}

#[cfg(windows)]
mod windows_overlapped_tests {
    use super::*;
    use std::io::{self, Read, Write};
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    static PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_pipe(label: &str) -> PathBuf {
        let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        PathBuf::from(format!(
            r"\\.\pipe\sparkflow-wasm-test-{label}-{}-{seq}",
            std::process::id()
        ))
    }

    fn assert_io_err<T>(res: Result<T, ControlPlaneError>, kind: io::ErrorKind) {
        assert!(matches!(res, Err(ControlPlaneError::Io(ref e)) if e.kind() == kind));
    }

    #[test]
    fn connect_with_timeout_bounds_busy_pipe_and_fails_fast_on_missing() {
        let ms = Duration::from_millis;
        let pipe = unique_pipe("busy");
        let l = WindowsPipeListener::bind(&pipe).unwrap();
        assert_io_err(
            WindowsPipeListener::bind(&pipe),
            io::ErrorKind::PermissionDenied,
        );
        let occ = NamedPipeStream::connect_with_timeout(&pipe, ms(120)).unwrap();
        let t = Instant::now();
        assert_io_err(
            NamedPipeStream::connect_with_timeout(&pipe, ms(60)),
            io::ErrorKind::TimedOut,
        );
        assert!((ms(30)..=ms(250)).contains(&t.elapsed()));
        drop((occ, l));

        let missing = unique_pipe("missing");
        assert_io_err(
            NamedPipeStream::connect_with_timeout(&missing, ms(120)),
            io::ErrorKind::NotFound,
        );
        let t = Instant::now();
        assert_io_err(
            NamedPipeStream::connect_or_wait(&missing, ms(60)),
            io::ErrorKind::TimedOut,
        );
        assert!(t.elapsed() <= ms(250));

        let (delayed, (tx, rx)) = (unique_pipe("delayed"), std::sync::mpsc::channel::<()>());
        let sp = delayed.clone();
        let srv = std::thread::spawn(move || {
            std::thread::sleep(ms(20));
            let l = WindowsPipeListener::bind(&sp).unwrap();
            let s = l.accept().unwrap().unwrap();
            assert_eq!(s.pipe_client_pid().unwrap(), std::process::id());
            let _ = tx.send(());
        });
        let mut cli = NamedPipeStream::connect_or_wait(&delayed, ms(500)).unwrap();
        assert_eq!(cli.pipe_server_pid().unwrap(), std::process::id());
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        cli.cancel_and_close();
        srv.join().unwrap();
    }

    #[test]
    fn overlapped_read_timeout_cancels_cleanly_via_cancel_io_ex_on_silent_server() {
        let ms = Duration::from_millis;
        let pipe = unique_pipe("silent-read");
        let listener = Arc::new(WindowsPipeListener::bind(&pipe).unwrap());
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let sl = Arc::clone(&listener);
        let srv = std::thread::spawn(move || {
            let mut s = sl.accept().unwrap().unwrap();
            let _ = rx.recv();
            let mut req = [0_u8; 4];
            s.read_exact(&mut req).unwrap();
            assert_eq!(&req, b"ping");
            s.write_all(b"pong").unwrap();
            s.flush().unwrap();
            // Keep server pipe connected until client finishes reading `pong`,
            // otherwise `DisconnectNamedPipe` in `Drop` races with `read_exact` (ERROR_PIPE_NOT_CONNECTED).
            let _ = done_rx.recv_timeout(Duration::from_secs(2));
        });
        let mut cli = NamedPipeStream::connect_with_timeout(&pipe, ms(120)).unwrap();
        cli.set_read_timeout(Some(ms(60)));
        cli.set_write_timeout(Some(ms(60)));
        assert_eq!(
            (cli.read_timeout(), cli.write_timeout()),
            (Some(ms(60)), Some(ms(60)))
        );
        cli.write_all(b"ping").unwrap();
        cli.flush().unwrap();
        let (mut buf, t) = ([0_u8; 32], Instant::now());
        assert_eq!(
            cli.read(&mut buf).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!((ms(30)..=ms(250)).contains(&t.elapsed()));
        tx.send(()).unwrap();
        cli.set_read_timeout(Some(ms(500)));
        let mut reply = [0_u8; 4];
        cli.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"pong");
        let _ = done_tx.send(());
        cli.cancel_and_close();
        assert_eq!(
            cli.read(&mut buf).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        listener.stop();
        srv.join().unwrap();
    }
}
