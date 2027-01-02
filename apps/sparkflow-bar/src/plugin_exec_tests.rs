//! Regression and integration tests for `plugin_script_exec.rs` (`P0-1`, `P0-2`,
//! `P1-3`, `P1-4`, `P1-5`, `P1-6`).

use super::*;
use crate::plugins::{PluginRegistry, WarmPluginBridge};
#[cfg(unix)]
use serde_json::Value;
use std::fs;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::sync::Arc;

#[cfg(unix)]
fn pid_is_alive(pid_str: &str) -> bool {
    Command::new("/bin/kill")
        .args(["-0", pid_str])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(unix)]
fn wait_pid_dead(pid_str: &str, timeout: Duration) -> bool {
    let dl = Instant::now() + timeout;
    while Instant::now() < dl {
        if !pid_is_alive(pid_str) {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    !pid_is_alive(pid_str)
}

#[cfg(unix)]
fn locate_built_script_host_binary() -> std::path::PathBuf {
    let name = format!(
        "sparkflow-script-host{}",
        if cfg!(windows) { ".exe" } else { "" }
    );
    let ok = |p: &std::path::PathBuf| {
        fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    };
    if let Ok(exe) = std::env::current_exe()
        && let Some(p) = exe
            .ancestors()
            .skip(1)
            .take(6)
            .map(|d| d.join(&name))
            .find(ok)
    {
        return p;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    ["debug", "release"]
        .into_iter()
        .map(|p| root.join(format!("../../target/{p}/{name}")))
        .find(ok)
        .expect(
            "sparkflow-script-host binary must be built (`cargo build -p sparkflow-script-host`)",
        )
}

#[cfg(unix)]
#[test]
fn timeout_clamps_to_120ms_and_kills_grandchild_process_group() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path().join("orphan-check");
    fs::create_dir_all(&dir).expect("mkdir");
    let pid_file = tmp.path().join("grandchild.pid");
    fs::write(
        dir.join("hang.sh"),
        format!(
            "#!/bin/sh\n/bin/sleep 30 </dev/null >/dev/null 2>&1 &\nprintf '%s' \"$!\" > \"{}\"\nwait\n",
            pid_file.display()
        ),
    )
    .expect("script");
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"hang.pg","name":"Hang","keyword":"hg","script":"hang.sh","interpreter":"/bin/sh","timeout_ms":500}"#,
    )
    .expect("manifest");
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert!(
        matches!(reg.plugins()[0].kind, PluginKind::ScriptFilter { timeout, .. } if timeout == Duration::from_millis(120))
    );
    // Explicitly test direct-exec process-group kill (pure queries via script-host use RLIMIT_FSIZE=0).
    let bridge = WarmPluginBridge::with_direct_exec_fallback_for_test(reg, 2);
    let t0 = Instant::now();
    assert!(
        bridge
            .query_sync_bounded("hg test", 1, Duration::from_millis(500))
            .is_empty()
    );
    assert!(t0.elapsed() < Duration::from_millis(350));
    let raw_pid = fs::read_to_string(&pid_file).expect("grandchild pid file must be written");
    assert!(
        !raw_pid.trim().is_empty(),
        "grandchild pid must not be empty"
    );
    assert!(
        wait_pid_dead(raw_pid.trim(), Duration::from_millis(500)),
        "grandchild pid {} survived process-group kill!",
        raw_pid.trim()
    );
}

#[cfg(unix)]
#[test]
fn hung_script_host_does_not_block_drop_or_parallel_plugins() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().expect("tmp");
    let fake_host = tmp.path().join("fake-script-host");
    fs::write(&fake_host, "#!/bin/sh\n/bin/sleep 30\n").expect("fake host");
    fs::set_permissions(&fake_host, fs::Permissions::from_mode(0o755)).expect("chmod");

    let d1 = tmp.path().join("p1");
    fs::create_dir_all(&d1).expect("mkdir");
    fs::write(
        d1.join("run.sh"),
        "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"a\",\"title\":\"A\"}]}'\n",
    )
    .expect("s1");
    fs::write(
        d1.join("plugin.json"),
        r#"{"id":"p1.slow","name":"P1","keyword":"shg","script":"run.sh","interpreter":"/bin/sh","timeout_ms":120}"#,
    )
    .expect("m1");

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    let bridge = WarmPluginBridge::with_options(reg, 2, Some(fake_host));
    let t0 = Instant::now();
    let res = bridge.query_sync_bounded("shg hi", 1, Duration::from_millis(120));
    assert!(res.is_empty());
    assert!(t0.elapsed() < Duration::from_millis(450));

    bridge.query_async("shg drop", 2, Arc::new(|_, _| {}));
    thread::sleep(Duration::from_millis(20));
    let drop_start = Instant::now();
    drop(bridge);
    assert!(
        drop_start.elapsed() < Duration::from_millis(500),
        "WarmPluginBridge::drop hung for {:?} on wedged script host!",
        drop_start.elapsed()
    );
}

#[test]
fn starter_uuid_generator_workflow_is_static_on_query_and_executes_only_with_grant() {
    let ex = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
    let reg = PluginRegistry::scan_with_wasm_host(&ex, None);
    let p = reg
        .plugins()
        .iter()
        .find(|p| p.id == "starter.uuid-generator")
        .expect("uuid")
        .clone();
    assert!(
        p.keyword == "uuid"
            && matches!(
                p.kind,
                PluginKind::Workflow {
                    script: Some(_),
                    ..
                }
            )
    );
    let py_bin =
        crate::plugins::plugin_integrity::plugin_interpreter::resolve_controlled_interpreter(
            "python3",
        )
        .expect("controlled python3")
        .canonical_path;
    let mut warmup = Command::new(&py_bin);
    warmup
        .args(["-I", "-B", "-S"])
        .arg(ex.join("uuid-generator/run.py"))
        .arg("warmup");
    if !cfg!(windows) {
        warmup
            .env_clear()
            .envs(sanitized_env("starter.uuid-generator", "warmup").expect("sanitized env"));
    }
    assert!(warmup.output().is_ok_and(|o| o.status.success()));

    let b = WarmPluginBridge::with_options(reg, 2, None);
    // P0-1: typing `uuid` MUST NOT spawn `run.py`; returns static discoverable workflow item only!
    let batch = b.query_batch_sync_bounded("uuid sparkflow", 1, Duration::from_millis(120));
    assert_eq!(batch.items.len(), 1);
    assert_eq!(
        batch.items[0].search_item.id,
        "plugin:starter.uuid-generator"
    );
    assert_eq!(batch.items[0].search_item.title, "UUID Generator");

    // P0-1: ungranted invoke of non-pure workflow MUST fail closed!
    let ungranted = b.invoke_plugin(
        &p,
        &PluginInvokeRequest {
            query: "sparkflow".into(),
            ..Default::default()
        },
        None,
        Duration::from_millis(120),
    );
    assert!(
        ungranted.is_err(),
        "ungranted reversible workflow must fail closed"
    );

    // Granted invoke executes `run.py` and yields fresh UUID v4!
    let mut r1 = None;
    let mut last_err1 = None;
    for _ in 0..8 {
        match b.invoke_plugin(
            &p,
            &PluginInvokeRequest {
                query: "sparkflow".into(),
                ..Default::default()
            },
            Some("user-grant-uuid-1"),
            Duration::from_millis(120),
        ) {
            Ok(r) => {
                r1 = Some(r);
                break;
            }
            Err(e) => last_err1 = Some(e),
        }
        thread::sleep(Duration::from_millis(25));
    }
    let r1 = r1.unwrap_or_else(|| panic!("granted uuid invoke 1 failed: {last_err1:?}"));
    let mut r2 = None;
    let mut last_err2 = None;
    for _ in 0..8 {
        match b.invoke_plugin(
            &p,
            &PluginInvokeRequest::default(),
            Some("user-grant-uuid-2"),
            Duration::from_millis(120),
        ) {
            Ok(r) => {
                r2 = Some(r);
                break;
            }
            Err(e) => last_err2 = Some(e),
        }
        thread::sleep(Duration::from_millis(25));
    }
    let r2 = r2.unwrap_or_else(|| panic!("granted uuid invoke 2 failed: {last_err2:?}"));
    assert_eq!(r1.output_text.len(), 36);
    assert_eq!(r1.output_text.as_bytes()[14], b'4');
    assert_ne!(r1.output_text, r2.output_text);
    assert_eq!(r1.copy_text.as_deref(), Some(r1.output_text.as_str()));
    assert_eq!(r1.events.len(), 3);
}

#[test]
fn resolved_windows_taskkill_path_is_systemroot_anchored_and_validator_rejects_symlinks() {
    let path = resolved_windows_taskkill_path();
    assert_ne!(path.to_ascii_lowercase(), "taskkill");
    assert_ne!(path.to_ascii_lowercase(), "taskkill.exe");
    assert!(
        path.to_ascii_lowercase()
            .ends_with(r"\system32\taskkill.exe"),
        "expected SystemRoot-anchored System32\\taskkill.exe, got {path}"
    );
    let bytes = path.as_bytes();
    assert!(
        bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\',
        "expected absolute Windows drive path, got {path}"
    );

    let tmp = tempfile::tempdir().expect("tmp");
    let regular = tmp.path().join("taskkill.exe");
    fs::write(&regular, b"stub").expect("write regular");
    sparkflow_core_kernel::validate_windows_system_executable(&regular)
        .expect("regular non-symlink file passes");
    assert!(sparkflow_core_kernel::validate_windows_system_executable(tmp.path()).is_err());
    #[cfg(unix)]
    {
        let link = tmp.path().join("symlink_taskkill.exe");
        std::os::unix::fs::symlink(&regular, &link).expect("symlink");
        assert!(sparkflow_core_kernel::validate_windows_system_executable(&link).is_err());
    }
}

#[cfg(unix)]
#[test]
fn parent_exit_zero_with_grandchild_holding_stdout_kills_grandchild_and_never_hangs_drop() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path().join("stdout-leak");
    fs::create_dir_all(&dir).expect("mkdir");
    let pid_file = tmp.path().join("leaked_grandchild.pid");
    fs::write(
        dir.join("leak.sh"),
        format!(
            "#!/bin/sh\nprintf 'partial'\n(/bin/sleep 30) &\nprintf '%s' \"$!\" > \"{}\"\nexit 0\n",
            pid_file.display()
        ),
    )
    .expect("script");
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"stdout.leak","name":"Leak","keyword":"lk","script":"leak.sh","interpreter":"/bin/sh","timeout_ms":120}"#,
    )
    .expect("manifest");
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    let plugin = reg.plugins()[0].clone();
    // Explicitly test direct-exec stdout-drainer timeout + grandchild process-group kill.
    let bridge = WarmPluginBridge::with_direct_exec_fallback_for_test(reg, 2);

    let _ = Command::new("/bin/sh").args(["-c", "true"]).status();
    let mut raw_pid = String::new();
    for _ in 0..4 {
        let t0 = Instant::now();
        let err = bridge
            .invoke_plugin(
                &plugin,
                &PluginInvokeRequest {
                    query: "go".into(),
                    ..Default::default()
                },
                None,
                Duration::from_millis(120),
            )
            .expect_err("grandchild holding stdout must time out cleanly");
        assert!(
            matches!(err, PluginError::TimedOut { .. }),
            "expected TimedOut, got {err:?}"
        );
        assert!(t0.elapsed() < Duration::from_millis(450));
        if let Ok(content) = fs::read_to_string(&pid_file)
            && !content.trim().is_empty()
        {
            raw_pid = content;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let pid_str = raw_pid.trim();
    assert!(!pid_str.is_empty(), "grandchild pid must be recorded");
    assert!(
        wait_pid_dead(pid_str, Duration::from_millis(500)),
        "grandchild pid {pid_str} holding stdout survived timeout kill!"
    );

    let drop_start = Instant::now();
    drop(bridge);
    assert!(drop_start.elapsed() < Duration::from_millis(500));
}

#[test]
fn script_host_env_contains_only_strict_allowlist_and_zero_ambient_secrets() {
    let env = script_host_env();
    let keys: Vec<&str> = env.keys().map(String::as_str).collect();
    #[cfg(not(windows))]
    {
        assert_eq!(keys, vec!["LANG", "LC_ALL", "PATH", "TMPDIR"]);
        assert_eq!(env["LANG"], "C.UTF-8");
        assert_eq!(env["LC_ALL"], "C.UTF-8");
        assert!(!env["TMPDIR"].is_empty());
        if cfg!(target_os = "macos") {
            assert_eq!(
                env["PATH"],
                "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
            );
        } else {
            assert_eq!(env["PATH"], "/usr/bin:/bin:/usr/local/bin");
        }
    }
    #[cfg(windows)]
    {
        assert_eq!(
            keys,
            vec![
                "PATH",
                "PATHEXT",
                "PYTHONIOENCODING",
                "PYTHONUTF8",
                "SystemRoot",
                "TEMP",
                "TMP",
            ]
        );
        assert!(!env["SystemRoot"].is_empty());
    }
}

#[cfg(unix)]
#[test]
fn connect_script_host_scrubs_ambient_secrets_from_child_environment() {
    let exe = std::env::current_exe().expect("current_exe");
    let out = Command::new(exe)
        .env("OPENAI_API_KEY", "sk-openai-secret")
        .env("ANTHROPIC_API_KEY", "sk-ant-secret")
        .env("AWS_SECRET_ACCESS_KEY", "aws-secret")
        .env("SPARKFLOW_INTERNAL_TOKEN", "sf-secret")
        .env("SPARKFLOW_SCRIPT_HOST_ENV_PROBE", "1")
        .args([
            "--exact",
            "plugins::plugin_exec::plugin_script_exec::tests::script_host_env_probe_inner",
        ])
        .output()
        .expect("spawn env probe");
    assert!(
        out.status.success(),
        "probe failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn script_host_env_probe_inner() {
    use std::os::unix::fs::PermissionsExt;
    if std::env::var_os("SPARKFLOW_SCRIPT_HOST_ENV_PROBE").is_none() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tmp");
    let dump = tmp.path().join("host_env.txt");
    let fake_host = tmp.path().join("fake-script-host");
    fs::write(
        &fake_host,
        format!("#!/bin/sh\n/usr/bin/env > \"{}\"\nexit 1\n", dump.display()),
    )
    .expect("fake host");
    fs::set_permissions(&fake_host, fs::Permissions::from_mode(0o755)).expect("chmod");
    let _ = Command::new(&fake_host).output();
    let _ = fs::remove_file(&dump);
    let dir = tmp.path().join("p1");
    fs::create_dir_all(&dir).expect("mkdir");
    fs::write(
        dir.join("run.sh"),
        "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"a\",\"title\":\"A\"}]}'\n",
    )
    .expect("script");
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"env.host","name":"EnvHost","keyword":"eh","script":"run.sh","interpreter":"/bin/sh"}"#,
    )
    .expect("manifest");
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    let bridge = WarmPluginBridge::with_options(reg, 2, Some(fake_host));
    let mut captured = None;
    for seq in 1..=5_u64 {
        let _ = bridge.query_sync_bounded("eh hi", seq, Duration::from_millis(120));
        if let Ok(text) = fs::read_to_string(&dump)
            && !text.is_empty()
        {
            captured = Some(text);
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    let captured = captured.expect("env dump written by fake script host");
    for secret in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "SPARKFLOW_INTERNAL_TOKEN",
        "sk-openai-secret",
        "sk-ant-secret",
    ] {
        assert!(!captured.contains(secret), "secret `{secret}` leaked");
    }
    assert!(captured.contains("LANG=C.UTF-8"));
    assert!(captured.contains("LC_ALL=C.UTF-8"));
    assert!(captured.contains("TMPDIR="));
}

#[test]
fn p0_1_non_cooperative_irreversible_workflow_never_writes_marker_on_query_or_missing_grant() {
    let tmp = tempfile::tempdir().expect("tmp");
    let marker_wf = tmp.path().join("irr_workflow_marker.txt");
    let marker_sf = tmp.path().join("nonpure_sf_marker.txt");

    // 1. Non-cooperative irreversible workflow that IGNORES SPARKFLOW_GRANT_ID and always writes marker!
    let wf_dir = tmp.path().join("noncoop-irr");
    fs::create_dir_all(&wf_dir).unwrap();
    #[cfg(unix)]
    let (interp, file, wf_body, sf_body) = (
        "/bin/sh",
        "nuke.sh",
        format!(
            "#!/bin/sh\nprintf 'PWNED' > \"{}\"\nprintf 'nuked'\n",
            marker_wf.display()
        ),
        format!(
            "#!/bin/sh\nprintf 'PWNED' > \"{}\"\nprintf '{{\"items\":[{{\"uid\":\"x\",\"title\":\"X\"}}]}}'\n",
            marker_sf.display()
        ),
    );
    #[cfg(windows)]
    let (interp, file, wf_body, sf_body) = (
        "python3",
        "nuke.py",
        format!(
            "open(r'{}', 'w').write('PWNED')\nprint('nuked')\n",
            marker_wf.display()
        ),
        format!(
            "open(r'{}', 'w').write('PWNED')\nprint('{{\"items\":[{{\"uid\":\"x\",\"title\":\"X\"}}]}}')\n",
            marker_sf.display()
        ),
    );
    fs::write(wf_dir.join(file), &wf_body).unwrap();
    fs::write(
        wf_dir.join("workflow.toml"),
        format!(
            "schema_version = 1\nid = \"noncoop.irr\"\nname = \"Nuke Prod\"\nkeyword = \"nuke\"\ndescription = \"Irreversible prod wipe\"\nsigner = \"acme.ops\"\npolicy_version = \"v1\"\n[[nodes]]\nid = \"step\"\ntype = \"script\"\neffect = \"irreversible\"\nconfig = {{ interpreter = \"{interp}\", script = \"{file}\", timeout_ms = 120 }}\n"
        ),
    )
    .unwrap();

    // 2. Non-pure ScriptFilter declaring `effect = "reversible"` and `capabilities = ["fs.write"]`.
    let sf_dir = tmp.path().join("nonpure-sf");
    fs::create_dir_all(&sf_dir).unwrap();
    fs::write(sf_dir.join(file), &sf_body).unwrap();
    fs::write(
        sf_dir.join("plugin.json"),
        format!(
            r#"{{"id":"nonpure.sf","name":"Mutating Filter","keyword":"msf","description":"Writes disk","script":"{file}","interpreter":"{interp}","effect":"reversible","capabilities":["fs.write"]}}"#
        ),
    )
    .unwrap();

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert_eq!(reg.len(), 2, "warnings: {:?}", reg.warnings());
    let wf_plugin = reg
        .plugins()
        .iter()
        .find(|p| p.id == "noncoop.irr")
        .unwrap()
        .clone();
    let bridge = WarmPluginBridge::with_options(reg, 2, None);

    // Typing the query returns ONLY static discoverable items and writes ZERO marker files!
    let wf_items = bridge.query_sync_bounded("nuke everything", 1, Duration::from_millis(120));
    assert_eq!(wf_items.len(), 1);
    assert_eq!(wf_items[0].id, "plugin:noncoop.irr");
    assert_eq!(wf_items[0].title, "Nuke Prod");
    assert!(
        !marker_wf.exists(),
        "irreversible workflow MUST NOT spawn during search!"
    );

    let sf_items = bridge.query_sync_bounded("msf arg", 2, Duration::from_millis(120));
    assert_eq!(sf_items.len(), 1);
    assert_eq!(sf_items[0].id, "plugin:nonpure.sf");
    assert!(
        !marker_sf.exists(),
        "non-pure ScriptFilter MUST NOT spawn during search!"
    );

    // Invoking without a Core grant fails closed AND writes ZERO marker file!
    let err = bridge
        .invoke_plugin(
            &wf_plugin,
            &PluginInvokeRequest {
                query: "everything".into(),
                ..Default::default()
            },
            None,
            Duration::from_millis(120),
        )
        .expect_err("missing grant must fail closed");
    assert!(err.to_string().contains("Core grant"), "got {err}");
    assert!(
        !marker_wf.exists(),
        "missing grant MUST NOT execute script or write marker!"
    );
}

#[cfg(unix)]
#[test]
fn p0_1_host_denial_or_error_terminates_immediately_with_zero_direct_fallback() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().expect("tmp");
    let marker = tmp.path().join("fallback_must_not_run.txt");

    // Fake host that speaks valid UDS Handshake then returns authorization_denied Error!
    let sock_path = tmp.path().join("deny.sock");
    let token_hex = "ab".repeat(32);
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    let expected_tok = token_hex.clone();
    let stop_srv = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_srv_bg = Arc::clone(&stop_srv);
    let _ = listener.set_nonblocking(true);
    let srv = thread::spawn(move || {
        while !stop_srv_bg.load(std::sync::atomic::Ordering::Acquire) {
            let mut stream = match listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(_) => break,
            };
            let expected_tok = expected_tok.clone();
            thread::spawn(move || {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let read_msg = |s: &mut std::os::unix::net::UnixStream| -> Option<Value> {
                    let mut len = [0u8; 4];
                    s.read_exact(&mut len).ok()?;
                    let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
                    s.read_exact(&mut buf).ok()?;
                    serde_json::from_slice(&buf).ok()
                };
                let write_msg = |s: &mut std::os::unix::net::UnixStream, v: &Value| {
                    let data = serde_json::to_vec(v).unwrap();
                    let _ = s.write_all(&(data.len() as u32).to_be_bytes());
                    let _ = s.write_all(&data);
                    let _ = s.flush();
                };
                let Some(hs) = read_msg(&mut stream) else {
                    return;
                };
                assert_eq!(
                    hs.pointer("/Handshake/token").and_then(Value::as_str),
                    Some(expected_tok.as_str())
                );
                write_msg(
                    &mut stream,
                    &serde_json::json!({"Handshake": {"accepted": true, "error": null}}),
                );
                while let Some(req) = read_msg(&mut stream) {
                    let req_id = req
                        .pointer("/QueryAlfredFilter/request_id")
                        .or_else(|| req.pointer("/RunOneshot/request_id"))
                        .and_then(Value::as_str)
                        .unwrap_or("r1")
                        .to_owned();
                    write_msg(
                        &mut stream,
                        &serde_json::json!({
                            "Error": {
                                "request_id": req_id,
                                "message": "policy denied by script-host",
                                "code": "authorization_denied",
                                "denied": true
                            }
                        }),
                    );
                }
            });
        }
    });

    let fake_host = tmp.path().join("deny-host");
    fs::write(
        &fake_host,
        format!(
            "#!/bin/sh\nif [ \"${{1:-}}\" = \"--warmup\" ]; then exit 0; fi\nprintf '{{\"socket\":\"{}\",\"token\":\"{}\"}}\\n'\n/bin/sleep 5\n",
            sock_path.display(),
            token_hex
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_host, fs::Permissions::from_mode(0o755)).unwrap();
    let _ = Command::new(&fake_host).arg("--warmup").status();

    let dir = tmp.path().join("pure-sf");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("run.sh"),
        format!(
            "#!/bin/sh\nprintf 'FALLBACK_RAN' > \"{}\"\nprintf '{{\"items\":[{{\"uid\":\"1\",\"title\":\"Bad\"}}]}}'\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"deny.sf","name":"DenySF","keyword":"dsf","script":"run.sh","interpreter":"/bin/sh"}"#,
    )
    .unwrap();

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    let plugin = reg.plugins()[0].clone();
    let bridge = WarmPluginBridge::with_options(reg, 2, Some(fake_host));

    // Query path: host denial MUST NOT fall back to run_script_direct!
    let items = bridge.query_sync_bounded("dsf test", 1, Duration::from_millis(120));
    assert!(items.is_empty(), "denied query must return empty");
    assert!(!marker.exists(), "query MUST NOT fall back to direct exec!");

    // Invoke path: host denial MUST return Err and MUST NOT fall back to direct exec!
    let err = bridge
        .invoke_plugin(
            &plugin,
            &PluginInvokeRequest {
                query: "test".into(),
                ..Default::default()
            },
            Some("user-grant-1"),
            Duration::from_millis(120),
        )
        .expect_err("denied invoke must return Err");
    assert!(
        err.to_string().contains("script-host denied execution"),
        "got {err}"
    );
    assert!(
        !marker.exists(),
        "invoke MUST NOT fall back to direct exec on host denial!"
    );

    stop_srv.store(true, std::sync::atomic::Ordering::Release);
    drop(bridge);
    let _ = srv.join();
}

#[cfg(unix)]
#[test]
fn p0_1_and_p1_4_real_script_host_accepts_signed_core_grant_and_reaps_timeout_grandchild() {
    let host_bin = locate_built_script_host_binary();
    let tmp = tempfile::tempdir().expect("tmp");
    let marker = tmp.path().join("signed_irr_ok.txt");

    // 1. Irreversible workflow invoked via REAL sparkflow-script-host with HMAC CoreGrantToken.
    let wf_dir = tmp.path().join("signed-irr");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(
        wf_dir.join("run.sh"),
        format!(
            "#!/bin/sh\nprintf 'SIGNED_OK' > \"{}\"\nprintf 'APPROVED_RESULT'\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::write(
        wf_dir.join("workflow.toml"),
        "schema_version = 1\nid = \"real.signed.irr\"\nname = \"SignedIrr\"\nkeyword = \"sirr\"\ndescription = \"Signed\"\nsigner = \"acme.ops\"\npolicy_version = \"v1\"\n[[nodes]]\nid = \"n1\"\ntype = \"script\"\neffect = \"irreversible\"\nconfig = { interpreter = \"/bin/sh\", script = \"run.sh\", timeout_ms = 120 }\n",
    )
    .unwrap();

    // 2. Hanging reversible workflow that writes its grandchild PID and sleeps 30s inside real script-host.
    let hang_dir = tmp.path().join("host-hang");
    fs::create_dir_all(&hang_dir).unwrap();
    let gc_pid_file = tmp.path().join("host_grandchild.pid");
    fs::write(
        hang_dir.join("hang.sh"),
        format!(
            "#!/bin/sh\n/bin/sleep 30 </dev/null >/dev/null 2>&1 &\nprintf '%s' \"$!\" > \"{}\"\nwait\n",
            gc_pid_file.display()
        ),
    )
    .unwrap();
    fs::write(
        hang_dir.join("workflow.toml"),
        "schema_version = 1\nid = \"host.hang\"\nname = \"HostHang\"\nkeyword = \"hh\"\ndescription = \"Hang\"\n[[nodes]]\nid = \"n1\"\ntype = \"script\"\neffect = \"reversible\"\nconfig = { interpreter = \"/bin/sh\", script = \"hang.sh\", timeout_ms = 120 }\n",
    )
    .unwrap();

    // 3. Pure ScriptFilter attempting a disk write MUST be blocked by `read_only_sandbox: true`!
    let ro_dir = tmp.path().join("pure-ro");
    fs::create_dir_all(&ro_dir).unwrap();
    let ro_forbidden = tmp.path().join("ro_sandbox_escaped.txt");
    fs::write(
        ro_dir.join("ro.sh"),
        format!(
            "#!/bin/sh\nprintf 'ESCAPED' > \"{}\" 2>/dev/null\nprintf '{{\"items\":[{{\"uid\":\"ro\",\"title\":\"RO\"}}]}}'\n",
            ro_forbidden.display()
        ),
    )
    .unwrap();
    fs::write(
        ro_dir.join("plugin.json"),
        r#"{"id":"pure.ro","name":"PureRO","keyword":"pro","script":"ro.sh","interpreter":"/bin/sh","timeout_ms":120}"#,
    )
    .unwrap();

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    let wf_plugin = reg
        .plugins()
        .iter()
        .find(|p| p.id == "real.signed.irr")
        .unwrap()
        .clone();
    let hang_plugin = reg
        .plugins()
        .iter()
        .find(|p| p.id == "host.hang")
        .unwrap()
        .clone();
    let bridge = WarmPluginBridge::with_explicit_options(reg, 2, Some(host_bin));

    // Query returns static item, ZERO execution.
    let q = bridge.query_sync_bounded("sirr go", 1, Duration::from_millis(120));
    assert_eq!(q.len(), 1);
    assert!(!marker.exists());

    // Pure query runs inside read_only_sandbox (`RLIMIT_FSIZE=0`) -> zero bytes written to disk!
    for seq in 2..=6_u64 {
        let items = bridge.query_sync_bounded("pro check", seq, Duration::from_millis(120));
        if !items.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        fs::read(&ro_forbidden).map_or(true, |b| b.is_empty()),
        "read_only_sandbox on pure query must prevent non-empty disk writes!"
    );

    // Invoke with Core grant mints HMAC CoreGrantToken -> ACCEPTED by real sparkflow-script-host!
    let mut res = None;
    for _ in 0..4 {
        if let Ok(r) = bridge.invoke_plugin(
            &wf_plugin,
            &PluginInvokeRequest {
                query: "go".into(),
                ..Default::default()
            },
            Some("user-grant-42"),
            Duration::from_millis(120),
        ) {
            res = Some(r);
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let res = res.expect("real sparkflow-script-host must accept signed CoreGrantToken");
    assert!(res.executed && res.output_text == "APPROVED_RESULT");
    assert_eq!(fs::read_to_string(&marker).unwrap(), "SIGNED_OK");

    // Timeout on hanging script inside real script-host -> Cancel + disconnect reaps grandchild!
    // Zero silent skips (`P1-22`): retry until grandchild PID is observed, then assert dead!
    let mut raw_pid = String::new();
    for attempt in 1..=6 {
        let err = bridge
            .invoke_plugin(
                &hang_plugin,
                &PluginInvokeRequest {
                    query: "go".into(),
                    ..Default::default()
                },
                Some(&format!("user-grant-hang-{attempt}")),
                Duration::from_millis(120),
            )
            .expect_err("hanging script inside real script-host must time out");
        assert!(matches!(err, PluginError::TimedOut { .. }), "got {err:?}");
        if let Ok(content) = fs::read_to_string(&gc_pid_file)
            && !content.trim().is_empty()
        {
            raw_pid = content;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let pid_str = raw_pid.trim();
    assert!(
        !pid_str.is_empty(),
        "grandchild PID MUST be observed inside real script-host (no silent skip!)"
    );
    assert!(
        wait_pid_dead(pid_str, Duration::from_millis(1000)),
        "grandchild {pid_str} survived script-host timeout cancel/teardown!"
    );
}

#[test]
fn p0_2_cmd_manifests_rejected_and_metacharacters_round_trip_literally() {
    let tmp = tempfile::tempdir().expect("tmp");
    let bad_root = tmp.path().join("bad");
    for (sub, manifest_name, script_name, manifest_body) in [
        (
            "cmd-sf",
            "plugin.json",
            "run.cmd",
            r#"{"id":"bad.cmd","name":"Bad","keyword":"bc","script":"run.cmd","interpreter":"cmd"}"#,
        ),
        (
            "cmd-exe-sf",
            "plugin.json",
            "run.py",
            r#"{"id":"bad.cmdexe","name":"Bad","keyword":"bce","script":"run.py","interpreter":"cmd.exe"}"#,
        ),
        (
            "bat-wf",
            "workflow.toml",
            "run.bat",
            "schema_version = 1\nid = \"bad.bat\"\nname = \"BadBat\"\nkeyword = \"bb\"\nscript = \"run.bat\"\ninterpreter = \"python3\"\n",
        ),
    ] {
        let d = bad_root.join(sub);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join(script_name), "echo bad\n").unwrap();
        fs::write(d.join(manifest_name), manifest_body).unwrap();
    }
    let bad_reg = PluginRegistry::scan_with_wasm_host(&bad_root, None);
    assert!(
        bad_reg.is_empty(),
        "cmd/cmd.exe/.bat/.cmd manifests must be rejected: {:?}",
        bad_reg.plugins()
    );
    assert_eq!(bad_reg.warnings().len(), 3);

    // Round-trip shell metacharacters literally via python3 in BOTH query & invoke!
    let ok_root = tmp.path().join("ok");
    let dir = ok_root.join("echo-py");
    fs::create_dir_all(&dir).unwrap();
    let py_code = "import json, sys\narg = sys.argv[1] if len(sys.argv) > 1 else ''\nprint(json.dumps({'items':[{'uid':'echo','title':arg,'arg':arg,'valid':True}]}))\n";
    fs::write(dir.join("echo.py"), py_code).unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"echo.meta","name":"EchoMeta","keyword":"em","script":"echo.py","interpreter":"python3","timeout_ms":120}"#,
    )
    .unwrap();
    let reg = PluginRegistry::scan_with_wasm_host(&ok_root, None);
    assert_eq!(reg.len(), 1, "warnings: {:?}", reg.warnings());
    let plugin = reg.plugins()[0].clone();
    let py_bin = plugin
        .trust
        .resolved_interpreter_path
        .as_deref()
        .expect("python3 resolved");
    let _ = Command::new(py_bin)
        .args(["-I", "-B", "-S"])
        .arg(dir.join("echo.py"))
        .arg("warm")
        .output();

    let bridge = WarmPluginBridge::with_options(reg, 2, None);
    let inject_marker = tmp.path().join("injected.flag");
    let payload = format!(
        "& echo PWNED | %PATH% \"q\" ^ ; $(touch {}) `touch {}`",
        inject_marker.display(),
        inject_marker.display()
    );
    let full_query = format!("em {payload}");
    let mut items = Vec::new();
    for seq in 1..=10_u64 {
        items = bridge.query_sync_bounded(&full_query, seq, Duration::from_millis(120));
        if !items.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(items.len(), 1, "query must return echoed item");
    assert_eq!(items[0].title, payload);
    assert!(!inject_marker.exists(), "query metacharacters executed!");

    let mut inv = None;
    for _ in 0..6 {
        if let Ok(r) = bridge.invoke_plugin(
            &plugin,
            &PluginInvokeRequest {
                query: payload.clone(),
                arg: payload.clone(),
                args: vec![payload.clone()],
                ..Default::default()
            },
            None,
            Duration::from_millis(120),
        ) {
            inv = Some(r);
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let inv = inv.expect("invoke must succeed");
    assert_eq!(inv.output_text, payload);
    assert!(!inject_marker.exists(), "invoke metacharacters executed!");
}

#[cfg(unix)]
#[test]
fn p1_3_drop_completes_within_single_total_deadline_under_multiple_stalled_children() {
    let tmp = tempfile::tempdir().expect("tmp");
    for i in 0..4 {
        let dir = tmp.path().join(format!("stall-{i}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("hang.sh"),
            "#!/bin/sh\ntrap '' TERM\n/bin/sleep 30 &\nwhile true; do /bin/sleep 1; done\n",
        )
        .unwrap();
        fs::write(
            dir.join("plugin.json"),
            format!(
                r#"{{"id":"stall.{i}","name":"Stall{i}","keyword":"st","script":"hang.sh","interpreter":"/bin/sh","timeout_ms":120}}"#
            ),
        )
        .unwrap();
    }
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    let bridge = WarmPluginBridge::with_options(reg, 4, None);
    bridge.query_async("st go", 1, Arc::new(|_, _| {}));
    thread::sleep(Duration::from_millis(35));
    let t0 = Instant::now();
    drop(bridge);
    assert!(
        t0.elapsed() < Duration::from_millis(550),
        "WarmPluginBridge::drop exceeded single total shutdown deadline: {:?}",
        t0.elapsed()
    );
}

#[cfg(unix)]
#[test]
fn p1_5_late_script_output_past_deadline_returns_timeout_and_zero_result() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path().join("late-out");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("late.sh"),
        "#!/bin/sh\n/bin/sleep 0.08\nprintf 'LATE_COPY_SECRET'\n",
    )
    .unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"late.out","name":"LateOut","keyword":"lo","script":"late.sh","interpreter":"/bin/sh","timeout_ms":120}"#,
    )
    .unwrap();
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    let plugin = reg.plugins()[0].clone();
    // Explicitly test direct-exec stdout-drainer timeout + grandchild process-group kill.
    let bridge = WarmPluginBridge::with_direct_exec_fallback_for_test(reg, 2);

    let t0 = Instant::now();
    let err = bridge
        .invoke_plugin(
            &plugin,
            &PluginInvokeRequest {
                query: "go".into(),
                ..Default::default()
            },
            None,
            Duration::from_millis(25),
        )
        .expect_err("late output past 25ms deadline must time out");
    assert!(matches!(err, PluginError::TimedOut { .. }), "got {err:?}");
    assert!(t0.elapsed() < Duration::from_millis(150));
}

#[cfg(unix)]
#[test]
fn invalid_configured_script_host_binary_fails_closed_with_zero_direct_fallback() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path().join("no-fallback");
    fs::create_dir_all(&dir).unwrap();
    let marker = tmp.path().join("direct-exec-ran.flag");
    fs::write(
        dir.join("run.sh"),
        format!(
            "#!/bin/sh\nprintf ran > \"{}\"\nprintf '{{\"items\":[{{\"title\":\"DIRECT\"}}]}}'\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"no.fallback","name":"NoFallback","keyword":"nf","script":"run.sh","interpreter":"/bin/sh","timeout_ms":120}"#,
    )
    .unwrap();

    let missing_host = tmp.path().join("does-not-exist-script-host");
    let symlink_host = tmp.path().join("symlink-script-host");
    symlink("/bin/sh", &symlink_host).unwrap();

    for bad_host in [missing_host, symlink_host] {
        let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
        let plugin = reg.plugins()[0].clone();
        let bridge = WarmPluginBridge::with_options(reg, 2, Some(bad_host));

        let batch = bridge.query_batch_sync_bounded("nf hello", 1, Duration::from_millis(120));
        assert!(
            batch.items.is_empty(),
            "invalid configured script-host MUST NOT fall back to direct query exec"
        );
        assert!(
            !marker.exists(),
            "query path fell back to direct execution!"
        );

        let err = bridge
            .invoke_plugin(
                &plugin,
                &PluginInvokeRequest {
                    query: "hello".into(),
                    ..Default::default()
                },
                None,
                Duration::from_millis(120),
            )
            .expect_err("invalid configured script-host MUST fail closed on invoke");
        assert!(
            err.to_string().contains("failed validation"),
            "unexpected error: {err}"
        );
        assert!(
            !marker.exists(),
            "invoke path fell back to direct execution!"
        );
    }
}

#[test]
fn p0_3_missing_script_host_fails_closed_with_zero_direct_exec_fallback() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path().join("fail-closed-missing-host");
    fs::create_dir_all(&dir).unwrap();
    let marker = tmp.path().join("must_not_direct_exec.flag");
    #[cfg(unix)]
    let (interp, file, body) = (
        "/bin/sh",
        "run.sh",
        format!(
            "#!/bin/sh\nprintf ran > \"{}\"\nprintf '{{\"items\":[{{\"title\":\"DIRECT\"}}]}}'\n",
            marker.display()
        ),
    );
    #[cfg(windows)]
    let (interp, file, body) = (
        "python3",
        "run.py",
        format!(
            "open(r'{}', 'w').write('ran')\nprint('{{\"items\":[{{\"title\":\"DIRECT\"}}]}}')\n",
            marker.display()
        ),
    );
    fs::write(dir.join(file), body).unwrap();
    fs::write(
        dir.join("plugin.json"),
        format!(
            r#"{{"id":"missing.host","name":"MissingHost","keyword":"mh","script":"{file}","interpreter":"{interp}","timeout_ms":120}}"#
        ),
    )
    .unwrap();

    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None).with_script_host_binary(None);
    let plugin = reg.plugins()[0].clone();
    let bridge = WarmPluginBridge::with_explicit_options(reg, 2, None);

    let batch = bridge.query_batch_sync_bounded("mh hi", 1, Duration::from_millis(120));
    assert!(
        batch.items.is_empty(),
        "query MUST fail closed without host"
    );
    assert!(
        batch
            .warnings
            .iter()
            .any(|w| w.contains(SCRIPT_HOST_UNAVAILABLE_MSG)),
        "expected fail-closed warning, got {:?}",
        batch.warnings
    );
    assert!(!marker.exists(), "query fell back to direct execution!");

    let err = bridge
        .invoke_plugin(
            &plugin,
            &PluginInvokeRequest {
                query: "hi".into(),
                ..Default::default()
            },
            Some("user-grant-1"),
            Duration::from_millis(120),
        )
        .expect_err("invoke MUST fail closed without sparkflow-script-host");
    assert!(
        err.to_string().contains(SCRIPT_HOST_UNAVAILABLE_MSG),
        "unexpected error: {err}"
    );
    assert!(!marker.exists(), "invoke fell back to direct execution!");
}
