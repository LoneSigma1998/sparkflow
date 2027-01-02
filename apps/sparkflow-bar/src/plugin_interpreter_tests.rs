//! Unit tests for `plugin_interpreter.rs` (`P0-2`, `P1-5`, `P1-6`).

use super::*;
use std::process::Command;

#[test]
fn rejects_disallowed_cmd_and_relative_interpreters() {
    for bad in [
        "ruby",
        "perl",
        "cmd",
        "cmd.exe",
        "CMD",
        "C:\\Windows\\System32\\cmd.exe",
        "../bin/sh",
        "/tmp/evil",
        "",
        " python3",
    ] {
        assert!(
            matches!(
                resolve_controlled_interpreter(bad),
                Err(PluginError::DisallowedInterpreter(_))
            ),
            "expected DisallowedInterpreter for `{bad}`"
        );
    }
    assert!(matches!(
        sanitize_script_filename(Path::new("evil.bat")),
        Err(PluginError::DisallowedInterpreter(_))
    ));
    assert!(matches!(
        sanitize_script_filename(Path::new("evil.CMD")),
        Err(PluginError::DisallowedInterpreter(_))
    ));
}

#[test]
fn path_ci_prefix_comparison_enforces_component_boundaries() {
    let root = Path::new("/opt/HostedToolCache");
    assert!(path_eq_ci(root, Path::new("/OPT/hostedtoolcache")));
    assert!(path_starts_with_ci(
        Path::new("/OPT/hostedtoolcache/windows/Python/python.exe"),
        root
    ));
    assert!(!path_starts_with_ci(
        Path::new("/opt/HostedToolCache2/python.exe"),
        root
    ));
    assert!(!path_starts_with_ci(Path::new("/opt"), root));
    assert!(!path_starts_with_ci(root, Path::new("")));
}

#[test]
fn ambient_path_decoy_cannot_hijack_controlled_interpreter() {
    let tmp = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let (target_interp, decoy_name) = ("sh", "sh");
    #[cfg(windows)]
    let (target_interp, decoy_name) = ("python3", "python.exe");
    let decoy = tmp.path().join(decoy_name);
    fs::write(&decoy, b"#!/bin/sh\necho HIJACKED\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![tmp.path().to_path_buf()];
    paths.extend(std::env::split_paths(&orig_path));
    let poisoned_path = std::env::join_paths(paths).unwrap();
    let out = Command::new(std::env::current_exe().unwrap())
        .env("PATH", poisoned_path)
        .env("SPARKFLOW_DECOY_DIR", tmp.path())
        .env("SPARKFLOW_DECOY_INTERP", target_interp)
        .args([
            "--exact",
            "plugins::plugin_integrity::plugin_interpreter::tests::ambient_path_decoy_probe_inner",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn ambient_path_decoy_probe_inner() {
    let Some(decoy_dir) = std::env::var_os("SPARKFLOW_DECOY_DIR") else {
        return;
    };
    let interp = std::env::var("SPARKFLOW_DECOY_INTERP").unwrap();
    let decoy_dir = fs::canonicalize(PathBuf::from(decoy_dir)).unwrap();
    let resolved = resolve_controlled_interpreter(&interp).unwrap();
    assert!(!resolved.canonical_path.starts_with(&decoy_dir));
    assert!(resolved.sha256.starts_with("sha256:") && resolved.sha256.len() == 71);
    resolved
        .verify_before_spawn(Some(Instant::now() + std::time::Duration::from_secs(1)))
        .expect("held handle verifies cleanly");
}

#[test]
fn frozen_script_file_enforces_private_permissions_preserves_extension_and_cleans_up() {
    use crate::plugins::PluginRegistry;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("frozen-check");
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    let (interp, file, body) = ("/bin/sh", "hello.sh", "#!/bin/sh\necho frozen\n");
    #[cfg(windows)]
    let (interp, file, body) = ("python3", "hello.py", "print('frozen')\n");
    fs::write(dir.join(file), body).unwrap();
    fs::write(
        dir.join("plugin.json"),
        format!(
            r#"{{"id":"frozen.unit","name":"Frozen","keyword":"fz","script":"{file}","interpreter":"{interp}"}}"#
        ),
    )
    .unwrap();
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    let plugin = &reg.plugins()[0];
    assert_eq!(
        plugin.trust.integrity.frozen_script_bytes.as_deref(),
        Some(body.as_bytes())
    );
    assert_eq!(
        plugin.trust.integrity.script_filename.as_deref(),
        Some(file)
    );
    let materialized = FrozenScriptFile::materialize(plugin).unwrap();
    let mat_path = materialized.path().to_path_buf();
    let mat_dir = mat_path.parent().unwrap().to_path_buf();
    assert_ne!(mat_path, dir.join(file));
    assert_eq!(mat_path.file_name().and_then(|n| n.to_str()), Some(file));
    assert_eq!(fs::read(&mat_path).unwrap(), body.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&mat_dir), mode(&mat_path)), (0o700, 0o600));
    }
    drop(materialized);
    assert!(!mat_path.exists() && !mat_dir.exists());
}

#[test]
fn same_size_preserved_mtime_binary_replacement_is_detected_immediately() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("fake-interp");
    let (v1, v2) = (
        b"#!/bin/sh\necho VERSION_ONE_1111\n",
        b"#!/bin/sh\necho VERSION_TWO_2222\n",
    );
    assert_eq!(v1.len(), v2.len());
    fs::write(&bin, v1).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let orig_mtime = fs::metadata(&bin).unwrap().modified().unwrap();
    let (d1, id1) = hash_interpreter_single_handle(&bin).unwrap();
    fs::write(&bin, v2).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&bin)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();
    let meta2 = fs::metadata(&bin).unwrap();
    assert_eq!(
        (meta2.len(), modified_nanos(&meta2)),
        (id1.len, id1.mtime_ns)
    );
    assert_ne!(d1, hash_interpreter_single_handle(&bin).unwrap().0);
    #[cfg(unix)]
    {
        let link = tmp.path().join("symlink-interp");
        std::os::unix::fs::symlink(&bin, &link).unwrap();
        assert!(hash_interpreter_single_handle(&link).is_err());
    }
}

#[test]
fn hash_interpreter_enforces_expired_deadline_and_held_handle_detects_swap_before_spawn() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("pinned-interp");
    fs::write(&bin, b"#!/bin/sh\necho ok\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let expired = Instant::now() - std::time::Duration::from_millis(1);
    let err = hash_interpreter_single_handle_bounded(&bin, Some(expired))
        .expect_err("expired deadline must fail closed");
    assert!(matches!(err, PluginError::TimedOut { .. }));

    let (sha, id, handle) = hash_interpreter_single_handle_bounded(&bin, None).unwrap();
    #[cfg(windows)]
    let canonical_path =
        sparkflow_platform_windows::trusted_roots::final_path_by_handle(&handle).unwrap();
    #[cfg(not(windows))]
    let canonical_path = bin.clone();
    let resolved = ResolvedInterpreter {
        canonical_path,
        sha256: sha,
        identity: id,
        held_handle: handle,
    };
    resolved
        .verify_before_spawn(Some(Instant::now() + std::time::Duration::from_secs(1)))
        .expect("unmodified interpreter passes pre-spawn verification");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let replacement = tmp.path().join("replacement-interp");
        fs::write(&replacement, b"#!/bin/sh\necho swapped\n").unwrap();
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o755)).unwrap();
        fs::rename(&replacement, &bin).unwrap();
        let swap_err = resolved
            .verify_before_spawn(Some(Instant::now() + std::time::Duration::from_secs(1)))
            .expect_err("atomic rename after validation must fail pre-spawn check");
        assert!(swap_err.to_string().contains("changed before spawn"));
    }
}

#[cfg(unix)]
#[test]
fn connect_unix_stream_with_deadline_times_out_promptly_on_expired_or_stalled_backlog() {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, listen, socket};
    use std::os::unix::net::UnixListener;
    let ms = Duration::from_millis;
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("backlog.sock");
    let listener = socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
    bind(&listener, &SocketAddrUnix::new(&sock_path).unwrap()).unwrap();
    listen(&listener, 1).unwrap();
    let (t0, expired) = (Instant::now(), Instant::now() - ms(1));
    assert_eq!(
        connect_unix_stream_with_deadline(&sock_path, expired)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert!(t0.elapsed() < ms(50));
    let (mut held, mut saw_bounded) = (Vec::new(), false);
    for _ in 0..128 {
        let start = Instant::now();
        match connect_unix_stream_with_deadline(&sock_path, start + ms(25)) {
            Ok(s) => held.push(s),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::ConnectionRefused
                ) =>
            {
                assert!(start.elapsed() < ms(150));
                saw_bounded = true;
                break;
            }
            Err(e) => panic!("unexpected connect error: {e}"),
        }
    }
    assert!(saw_bounded);
    let (t1, dl) = (Instant::now(), Instant::now() + ms(30));
    let retry_err = loop {
        match connect_unix_stream_with_deadline(&sock_path, dl) {
            Ok(s) => held.push(s),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => break e,
            Err(_) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break io::Error::new(io::ErrorKind::TimedOut, "deadline");
                }
                std::thread::sleep(rem.min(ms(3)));
            }
        }
    };
    assert!(retry_err.kind() == io::ErrorKind::TimedOut && t1.elapsed() < ms(150));
    drop((held, listener));
    let ok_path = tmp.path().join("ok.sock");
    let ok_listener = UnixListener::bind(&ok_path).unwrap();
    let srv =
        std::thread::spawn(move || ok_listener.accept().unwrap().0.write_all(b"pong").unwrap());
    let mut client = connect_unix_stream_with_deadline(&ok_path, Instant::now() + ms(120)).unwrap();
    let mut buf = [0_u8; 4];
    client.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"pong");
    srv.join().unwrap();
}

#[cfg(unix)]
#[test]
fn unreadable_execute_only_interpreter_fails_closed_without_metadata_fallback() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("exec-only-interp");
    fs::write(&bin, b"#!/bin/sh\necho secret\n").unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o111)).unwrap();
    if fs::File::open(&bin).is_ok() {
        let _ = fs::set_permissions(&bin, fs::Permissions::from_mode(0o600));
        return;
    }
    let err = hash_interpreter_single_handle(&bin).unwrap_err();
    let _ = fs::set_permissions(&bin, fs::Permissions::from_mode(0o600));
    assert!(matches!(err, PluginError::Io(ref e) if e.kind() == io::ErrorKind::PermissionDenied));
}

#[test]
fn streaming_sha256_detects_single_byte_mutation_in_middle_of_large_file() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("large-interp");
    let mut payload = vec![0x5A_u8; 5 * 1024 * 1024];
    fs::write(&bin, &payload).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let orig_mtime = fs::metadata(&bin).unwrap().modified().unwrap();
    let (d1, id1) = hash_interpreter_single_handle(&bin).unwrap();
    assert!(d1.starts_with("sha256:") && d1.len() == 71);
    payload[2_621_440] ^= 0x01;
    fs::write(&bin, &payload).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&bin)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();
    let (d2, id2) = hash_interpreter_single_handle(&bin).unwrap();
    assert!(id1.len == id2.len && d1 != d2);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_sh_and_bash_resolve_strictly_to_sip_protected_paths() {
    assert_eq!(
        resolve_controlled_interpreter("sh").unwrap().canonical_path,
        Path::new("/bin/sh")
    );
    assert_eq!(
        resolve_controlled_interpreter("/bin/sh")
            .unwrap()
            .canonical_path,
        Path::new("/bin/sh")
    );
    assert_eq!(
        resolve_controlled_interpreter("bash")
            .unwrap()
            .canonical_path,
        Path::new("/bin/bash")
    );
    assert_eq!(
        resolve_controlled_interpreter("/bin/bash")
            .unwrap()
            .canonical_path,
        Path::new("/bin/bash")
    );
}

#[test]
fn frozen_script_file_uses_csprng_dir_and_refuses_to_delete_swapped_inode() {
    use crate::plugins::PluginRegistry;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("csprng-frozen");
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    let (interp, file, body) = ("/bin/sh", "hello.sh", "#!/bin/sh\necho ok\n");
    #[cfg(windows)]
    let (interp, file, body) = ("python3", "hello.py", "print('ok')\n");
    fs::write(dir.join(file), body).unwrap();
    fs::write(
        dir.join("plugin.json"),
        format!(
            r#"{{"id":"frozen.csprng","name":"CSPRNG","keyword":"fzc","script":"{file}","interpreter":"{interp}"}}"#
        ),
    )
    .unwrap();
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    let plugin = &reg.plugins()[0];

    let f1 = FrozenScriptFile::materialize(plugin).unwrap();
    let f2 = FrozenScriptFile::materialize(plugin).unwrap();
    let d1 = f1.path().parent().unwrap().to_path_buf();
    let d2 = f2.path().parent().unwrap().to_path_buf();
    assert_ne!(d1, d2);
    for d in [&d1, &d2] {
        let name = d.file_name().unwrap().to_str().unwrap();
        let suf = name
            .strip_prefix("sf-sc-")
            .expect("must use sf-sc-<hex> prefix");
        assert_eq!(suf.len(), 32, "expected 128-bit hex suffix, got `{name}`");
        assert!(suf.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    drop(f2);
    assert!(!d2.exists());

    #[cfg(unix)]
    {
        // Rename `d1` aside (instead of remove+recreate) so Linux ext4/tmpfs cannot
        // immediately reuse the freed inode for the replacement directory.
        let parked_d1 = d1.with_file_name(format!(
            "{}-parked",
            d1.file_name().unwrap().to_str().unwrap()
        ));
        fs::rename(&d1, &parked_d1).unwrap();
        fs::create_dir(&d1).unwrap();
        let decoy_script = d1.join(file);
        let precious = d1.join("keep.txt");
        fs::write(&decoy_script, b"decoy").unwrap();
        fs::write(&precious, b"precious").unwrap();
        drop(f1);
        assert!(
            decoy_script.exists() && precious.exists(),
            "FrozenScriptFile::drop must not delete files in a swapped-inode directory"
        );
        let _ = fs::remove_file(&decoy_script);
        let _ = fs::remove_file(&precious);
        let _ = fs::remove_dir(&d1);
        let _ = fs::remove_dir_all(&parked_d1);
    }
    #[cfg(not(unix))]
    {
        drop(f1);
        assert!(!d1.exists());
    }
}
