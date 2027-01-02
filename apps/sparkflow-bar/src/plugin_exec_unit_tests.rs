//! Unit tests for `plugin_exec.rs` active-child registry, session slots, and bounded shutdown.

use super::*;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}
fn flag(v: bool) -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(v))
}
fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let dl = Instant::now() + timeout;
    while !pred() && Instant::now() < dl {
        thread::sleep(ms(5));
    }
    pred()
}
type DropRec = Arc<(AtomicBool, Mutex<Option<thread::ThreadId>>)>;
struct SlowDropSession(Arc<AtomicBool>, DropRec);
impl SlowDropSession {
    fn new(gate: &Arc<AtomicBool>) -> (Self, DropRec) {
        let rec = Arc::new((AtomicBool::new(false), Mutex::new(None)));
        (Self(Arc::clone(gate), Arc::clone(&rec)), rec)
    }
}
impl Drop for SlowDropSession {
    fn drop(&mut self) {
        let _ = wait_until(ms(2000), || self.0.load(Ordering::Acquire));
        *self.1.1.lock().unwrap() = Some(thread::current().id());
        self.1.0.store(true, Ordering::Release);
    }
}
fn spawn_gated(rel: &Arc<AtomicBool>) -> JoinHandle<()> {
    let r = Arc::clone(rel);
    thread::spawn(move || {
        while !r.load(Ordering::Acquire) {
            thread::sleep(ms(5));
        }
    })
}
fn fill_slots<S: Send + 'static>(map: &SessionMap<String, S>) -> Vec<SessionSlot<S>> {
    (0..MAX_SESSION_SLOTS)
        .map(|i| get_or_insert_slot(map, format!("slot-{i:02}")).unwrap())
        .collect()
}

#[test]
fn active_child_registry_fails_closed_at_capacity_without_evicting_existing_pids() {
    let reg = ActiveChildRegistry::default();
    let mut guards: Vec<_> = (1..=(MAX_ACTIVE_CHILDREN as u32))
        .map(|i| reg.register(10_000 + i).unwrap())
        .collect();
    let err = reg.register(99_999).err().expect("fail closed");
    let tracked = reg.active_pids();
    assert!(err.to_string().contains("capacity reached"));
    assert_eq!(tracked.len(), MAX_ACTIVE_CHILDREN);
    assert!(tracked.contains(&10_001) && !tracked.contains(&99_999));
    assert!(tracked.contains(&(10_000 + MAX_ACTIVE_CHILDREN as u32)));
    drop(guards.remove(0));
    let extra = reg.register(88_888).expect("released slot");
    assert_eq!(reg.active_pids().len(), MAX_ACTIVE_CHILDREN);
    assert!(reg.active_pids().contains(&88_888));
    drop((extra, guards));
    assert!(reg.active_pids().is_empty());
}

#[test]
fn session_slot_pool_fails_closed_when_all_slots_are_busy_without_evicting_locked_slot() {
    let map_lock: SessionMap<String, u32> = Mutex::new(BTreeMap::new());
    let slots = fill_slots(&map_lock);
    let mut guards: Vec<_> = slots.iter().map(|s| s.lock().unwrap()).collect();
    for (i, g) in guards.iter_mut().enumerate() {
        **g = Some(i as u32);
    }
    assert!(get_or_insert_slot(&map_lock, "overflow".into()).is_none());
    let check = |skip: usize| {
        let map = map_lock.lock().unwrap();
        assert_eq!(map.len(), MAX_SESSION_SLOTS);
        for (i, orig) in slots.iter().enumerate().skip(skip) {
            assert!(Arc::ptr_eq(orig, &map[&format!("slot-{i:02}")]));
        }
        map
    };
    assert!(!check(0).contains_key("overflow"));
    drop(guards.remove(0));
    let ov = get_or_insert_slot(&map_lock, "overflow".into()).unwrap();
    assert!(ov.try_lock().is_ok());
    let map = check(1);
    assert!(!map.contains_key("slot-00") && map.contains_key("overflow"));
    drop((map, guards));
}

#[test]
fn join_bounded_hands_unfinished_handle_to_reaper_without_detaching() {
    let (rel, exited) = (flag(false), flag(false));
    let (r, e) = (Arc::clone(&rel), Arc::clone(&exited));
    let slow = thread::spawn(move || {
        while !r.load(Ordering::Acquire) {
            thread::sleep(ms(2));
        }
        e.store(true, Ordering::Release);
    });
    let (mut handles, t0) = (vec![thread::spawn(|| {}), slow], Instant::now());
    join_bounded(&mut handles, ms(25));
    assert!(handles.is_empty() && t0.elapsed() < ms(120));
    assert!(!exited.load(Ordering::Acquire) && plugin_reaper::pending_cleanup_count() >= 1);
    rel.store(true, Ordering::Release);
    assert!(wait_until(ms(2000), || exited.load(Ordering::Acquire)));
}

#[test]
fn eviction_and_shutdown_handoff_slow_drop_sessions_asynchronously() {
    let (caller_tid, gate) = (thread::current().id(), flag(false));
    let map_lock: SessionMap<String, SlowDropSession> = Mutex::new(BTreeMap::new());
    let slots = fill_slots(&map_lock);
    let (s0, r0) = SlowDropSession::new(&gate);
    *slots[0].lock().unwrap() = Some(s0);
    let guards: Vec<_> = slots.iter().skip(1).map(|s| s.lock().unwrap()).collect();
    let t0 = Instant::now();
    assert!(get_or_insert_slot(&map_lock, "overflow".into()).is_some());
    assert!(t0.elapsed() < ms(100) && !r0.0.load(Ordering::Acquire));
    drop(guards);
    let ((s1, r1), (s2, r2)) = (SlowDropSession::new(&gate), SlowDropSession::new(&gate));
    (*slots[1].lock().unwrap(), *slots[2].lock().unwrap()) = (Some(s1), Some(s2));
    let (busy, (acq_tx, acq_rx)) = (Arc::clone(&slots[2]), mpsc::channel());
    let holder = thread::spawn(move || {
        let _g = busy.lock().unwrap();
        acq_tx.send(()).unwrap();
        thread::sleep(ms(15));
    });
    acq_rx.recv().unwrap();
    let (t1, dl) = (Instant::now(), Instant::now() + ms(80));
    clear_busy_slots_until(take_and_clear_idle_slots(&map_lock, dl), dl);
    assert!(t1.elapsed() < ms(200));
    drop(slots);
    holder.join().unwrap();
    gate.store(true, Ordering::Release);
    let recs = [&r0, &r1, &r2];
    assert!(wait_until(ms(2000), || recs
        .iter()
        .all(|r| r.0.load(Ordering::Acquire))));
    recs.iter()
        .for_each(|r| assert_ne!(*r.1.lock().unwrap(), Some(caller_tid)));
}

#[test]
fn shutdown_hosts_bounded_never_blocks_on_locked_slot() {
    let core = BridgeCore::default();
    let locked = get_or_insert_slot(&core.script_host_sessions, "busy".into()).unwrap();
    let _idle = get_or_insert_slot(&core.wasm_host_sessions, (PathBuf::from("w"), "i".into()));
    let ((acq_tx, acq_rx), (rel_tx, rel_rx)) = (mpsc::channel(), mpsc::channel());
    let holder = thread::spawn(move || {
        let _g = locked.lock().unwrap();
        acq_tx.send(()).unwrap();
        let _ = rel_rx.recv();
    });
    acq_rx.recv().unwrap();
    let t0 = Instant::now();
    core.shutdown_hosts_bounded(ms(40));
    let elapsed = t0.elapsed();
    let _ = rel_tx.send(());
    holder.join().unwrap();
    assert!(elapsed < ms(120) && core.is_shutting_down());
    assert!(core.script_host_sessions.lock().unwrap().is_empty());
    assert!(core.wasm_host_sessions.lock().unwrap().is_empty());
}

#[test]
fn clear_busy_slots_and_join_bounded_never_starve_cleanup_workers() {
    let (rel, gate) = (flag(false), flag(false));
    let mut handles: Vec<_> = (0..4).map(|_| spawn_gated(&rel)).collect();
    join_bounded(&mut handles, ms(10));
    let (mut recs, mut slots) = (Vec::new(), Vec::new());
    for _ in 0..4 {
        let (sess, rec) = SlowDropSession::new(&gate);
        recs.push(rec);
        slots.push(Arc::new(Mutex::new(Some(sess))));
    }
    let guards: Vec<_> = slots.iter().map(|s| s.lock().unwrap()).collect();
    clear_busy_slots_until(slots.clone(), Instant::now() + ms(5));
    let ((done_tx, done_rx), t0) = (mpsc::sync_channel(1), Instant::now());
    plugin_reaper::submit_cleanup(move || {
        let _ = done_tx.send(());
    });
    done_rx.recv_timeout(ms(100)).expect("cleanup starved");
    assert!(t0.elapsed() < ms(100));
    rel.store(true, Ordering::Release);
    drop(guards);
    gate.store(true, Ordering::Release);
    assert!(wait_until(ms(2000), || recs
        .iter()
        .all(|r| r.0.load(Ordering::Acquire))));
}

#[cfg(unix)]
#[test]
fn bind_child_slot_shutdown_race_reaps_child_holds_guard_and_runs_cleanup_after_exit() {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    let pid_alive = |pid: u32| {
        Command::new("/bin/kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    let tmp = tempfile::tempdir().unwrap();
    let sock_dir = tmp.path().join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    let core = BridgeCore::default();
    let res = core.reserve_child_slot().unwrap();
    let child = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    let pid = child.id();
    core.begin_shutdown();
    let st = Arc::new([
        AtomicBool::new(false),
        AtomicBool::new(true),
        AtomicBool::new(true),
    ]);
    let (s, c, d, t0) = (
        Arc::clone(&st),
        core.clone(),
        sock_dir.clone(),
        Instant::now(),
    );
    let cb: Box<dyn FnOnce() + Send> = Box::new(move || {
        s[1].store(pid_alive(pid), Ordering::Release);
        s[2].store(
            c.active_children.active_pids().contains(&pid),
            Ordering::Release,
        );
        let _ = std::fs::remove_dir_all(&d);
        s[0].store(true, Ordering::Release);
    });
    let err = core.bind_child_slot(res, child, Some(cb)).err().unwrap();
    assert!(err.to_string().contains("shutting down") && t0.elapsed() < ms(100));
    assert!(core.active_children.active_pids().contains(&pid) || !pid_alive(pid));
    assert!(wait_until(ms(3000), || st[0].load(Ordering::Acquire)));
    assert!(!st[1].load(Ordering::Acquire) && !st[2].load(Ordering::Acquire));
    assert!(!pid_alive(pid) && !sock_dir.exists() && core.active_children.active_pids().is_empty());
}

#[test]
fn child_pid_guard_retire_defers_handle_drop_while_kill_is_in_flight() {
    struct DropSignal(Arc<AtomicBool>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let reg = ActiveChildRegistry::default();
    let guard = reg.register(42_424).expect("register pid");
    let state = guard.kill_state();
    let dropped = flag(false);

    // Simulate `kill_all_async` actively holding the per-PID kill lock (e.g. `taskkill` running).
    let inflight_kill = state.retired.lock().unwrap();
    let t0 = Instant::now();
    guard.retire_with(DropSignal(Arc::clone(&dropped)));
    assert!(
        t0.elapsed() < ms(50),
        "retire_with must never block caller thread"
    );
    assert!(reg.active_pids().is_empty());
    thread::sleep(ms(20));
    assert!(
        !dropped.load(Ordering::Acquire),
        "Child handle resource MUST remain alive while kill lock is held"
    );

    // Once in-flight kill completes, the deferred cleanup retires the state and drops the handle.
    drop(inflight_kill);
    assert!(wait_until(ms(2000), || dropped.load(Ordering::Acquire)));
    assert!(
        *state.retired.lock().unwrap(),
        "retired flag must be set once handle is released"
    );
}
