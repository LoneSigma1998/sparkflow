//! Unit tests for `plugins.rs` discovery, scanning, bounding, and Drop lifecycle.

use super::*;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;
use std::thread;
use std::time::Instant;

fn put(dir: &Path, name: &str, body: impl AsRef<[u8]>) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(name), body).unwrap();
}
fn add_script(root: &Path, id: &str, kw: &str, sh: &str, py: &str, timeout: Option<u64>) {
    let dir = root.join(id);
    let (interp, file, code) = if cfg!(windows) {
        ("python3", "r.py", py)
    } else {
        ("/bin/sh", "r.sh", sh)
    };
    put(&dir, file, code);
    let extra = timeout.map_or(String::new(), |ms| format!(r#","timeout_ms":{ms}"#));
    put(
        &dir,
        "plugin.json",
        format!(
            r#"{{"id":"{id}","name":"{id}","keyword":"{kw}","script":"{file}","interpreter":"{interp}"{extra}}}"#
        ),
    );
}
fn bridge_for(dir: &Path) -> WarmPluginBridge {
    WarmPluginBridge::with_options(PluginRegistry::scan_with_wasm_host(dir, None), 4, None)
}

#[test]
fn discovers_workflow_script_filter_and_wasm_plugins_and_runs_normal_script() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    put(
        &root.join("deploy"),
        "workflow.toml",
        "id = \"deploy.staging\"\nname = \"Deploy\"\nkeyword = \"dep\"\ndescription = \"Trigger staging\"\ncommand = \"sparkflow run staging\"\n",
    );
    let sh = "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"u1\",\"title\":\"Alpha %s\",\"subtitle\":\"Matched\",\"arg\":\"https://example.test/%s\",\"valid\":true,\"autocomplete\":\"alpha\"}]}' \"$1\" \"$1\"\n";
    let py = "import json, sys\nq = sys.argv[1] if len(sys.argv) > 1 else ''\nprint(json.dumps({'items':[{'uid':'u1','title':f'Alpha {q}','subtitle':'Matched','arg':f'https://example.test/{q}','valid':True,'autocomplete':'alpha'}]}))\n";
    add_script(root, "alpha.search", "af", sh, py, Some(250));
    put(&root.join("wasm-calc"), "plugin.wasm", b"\0asm\x01\0\0\0");
    put(
        &root.join("wasm-calc"),
        "manifest.json",
        r#"{"id":"wasm.calc","name":"Wasm","keyword":"wc","wasm":"plugin.wasm"}"#,
    );

    let b = bridge_for(root);
    let reg = b.registry();
    assert!(
        reg.len() == 3 && reg.warnings().is_empty(),
        "{:?}",
        reg.warnings()
    );
    assert!(
        reg.plugins()
            .iter()
            .any(|p| matches!(p.kind, PluginKind::Wasm { .. }))
    );
    let wf_res = b.query_sync_bounded("dep", 1, Duration::from_millis(120));
    assert!(wf_res.len() == 1 && wf_res[0].source == "plugin:deploy.staging");
    let items = b.query_sync_bounded("af hello", 2, Duration::from_millis(120));
    assert!(
        items.len() == 1
            && items[0].id == "plugin:alpha.search:u1"
            && items[0].title == "Alpha hello"
            && items[0].content.contains("Matched")
            && items[0].content.contains("example.test/hello")
    );
}

#[test]
fn scans_all_five_starter_plugins_cleanly_with_correct_kinds() {
    let ex = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins");
    let reg = PluginRegistry::scan_with_wasm_host(&ex, None);
    assert_eq!(reg.len(), 5, "warnings: {:?}", reg.warnings());
    assert!(reg.warnings().is_empty(), "warnings: {:?}", reg.warnings());
    let wasm = reg
        .plugins()
        .iter()
        .find(|p| p.id == "starter.wasm-unit-converter")
        .expect("wasm");
    assert!(wasm.keyword == "unit" && matches!(wasm.kind, PluginKind::Wasm { .. }));
    let uuid = reg
        .plugins()
        .iter()
        .find(|p| p.id == "starter.uuid-generator")
        .expect("uuid");
    assert!(
        uuid.keyword == "uuid"
            && matches!(
                uuid.kind,
                PluginKind::Workflow {
                    script: Some(_),
                    ..
                }
            )
    );
}

#[test]
fn timeout_script_is_killed_within_budget_without_blocking_fast_plugin() {
    let tmp = tempfile::tempdir().unwrap();
    add_script(
        tmp.path(),
        "01-fast",
        "mix",
        "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"ok\",\"title\":\"Fast\"}]}'\n",
        "print('{\"items\":[{\"uid\":\"ok\",\"title\":\"Fast\"}]}')\n",
        Some(120),
    );
    add_script(
        tmp.path(),
        "02-hung",
        "mix",
        "#!/bin/sh\nwhile true; do :; done\n",
        "while True:\n    pass\n",
        Some(120),
    );
    let bridge = bridge_for(tmp.path());
    let budget = Duration::from_millis(if cfg!(windows) { 1200 } else { 500 });
    let mut passed = false;
    for attempt in 1_u64..=4 {
        let t0 = Instant::now();
        let items = bridge.query_sync_bounded("mix test", attempt, Duration::from_millis(120));
        if t0.elapsed() < budget && items.len() == 1 && items[0].source == "plugin:01-fast" {
            passed = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        passed,
        "fast plugin must return within budget without being blocked by hung plugin"
    );
}

#[test]
fn stale_sequence_results_are_dropped_in_sync_and_async_queries() {
    let tmp = tempfile::tempdir().unwrap();
    let sh = "#!/bin/sh\nif [ \"$1\" = \"slow\" ]; then i=0; while [ $i -lt 5000 ]; do i=$((i + 1)); done; fi\nprintf '{\"items\":[{\"uid\":\"s\",\"title\":\"Query %s\"}]}' \"$1\"\n";
    let py = "import json, sys\nq = sys.argv[1] if len(sys.argv) > 1 else ''\nprint(json.dumps({'items':[{'uid':'s','title':f'Query {q}'}]}))\n";
    add_script(tmp.path(), "seq.plugin", "sq", sh, py, Some(120));
    let (b, d) = (bridge_for(tmp.path()), Duration::from_millis(120));
    let mut newest_seq = 5_u64;
    let mut newest_items = Vec::new();
    for attempt in 0..4_u64 {
        newest_seq = 5 + attempt;
        newest_items = b.query_sync_bounded("sq newest", newest_seq, d);
        if !newest_items.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(newest_items.len(), 1);
    assert!(
        b.query_sync_bounded("sq older", newest_seq - 1, d)
            .is_empty()
    );
    let out = Arc::new(Mutex::new(Vec::<(u64, Vec<SearchItem>)>::new()));
    let cnt = Arc::new(AtomicUsize::new(0));
    let make_cb = || {
        let (o, c) = (Arc::clone(&out), Arc::clone(&cnt));
        Arc::new(move |s, items| {
            o.lock().unwrap().push((s, items));
            c.fetch_add(1, Ordering::AcqRel);
        })
    };
    let mut matched = false;
    for seq in 11_u64..=14 {
        if seq == 11 {
            b.query_async("sq slow", 10, make_cb());
        }
        b.query_async("sq fresh", seq, make_cb());
        let end = Instant::now() + Duration::from_secs(2);
        while Instant::now() < end && !out.lock().unwrap().iter().any(|(s, _)| *s == seq) {
            thread::sleep(Duration::from_millis(5));
        }
        if out
            .lock()
            .unwrap()
            .iter()
            .any(|(s, it)| *s == seq && it.first().is_some_and(|x| x.title == "Query fresh"))
        {
            matched = true;
            break;
        }
    }
    let g = out.lock().unwrap();
    assert!(matched, "fresh query did not return item: len={}", g.len());
    assert!(g.iter().all(|(s, _)| *s != 10) && cnt.load(Ordering::Acquire) >= 1);
}

#[test]
fn sensitive_host_env_vars_never_leak_to_plugin_scripts() {
    let exe = env::current_exe().unwrap();
    let out = Command::new(exe)
        .env("OPENAI_API_KEY", "sk-secret-must-never-leak")
        .env("SPARKFLOW_ENV_LEAK_PROBE", "1")
        .args(["--exact", "plugins::tests::env_leak_probe_inner"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out.stderr);
}

#[test]
fn env_leak_probe_inner() {
    if env::var_os("SPARKFLOW_ENV_LEAK_PROBE").is_none() {
        return;
    }
    let secret = "sk-secret-must-never-leak";
    assert_eq!(env::var("OPENAI_API_KEY").unwrap(), secret);
    let tmp = tempfile::tempdir().unwrap();
    let sh = "#!/bin/sh\nprintf '{\"items\":[{\"uid\":\"e\",\"title\":\"Env\",\"subtitle\":\"key=%s|id=%s|q=%s\"}]}' \"${OPENAI_API_KEY:-NONE}\" \"${SPARKFLOW_PLUGIN_ID:-NONE}\" \"${SPARKFLOW_QUERY:-NONE}\"\n";
    let py = "import json, os\nk = os.environ.get('OPENAI_API_KEY', 'NONE')\npid = os.environ.get('SPARKFLOW_PLUGIN_ID', 'NONE')\nq = os.environ.get('SPARKFLOW_QUERY', 'NONE')\nprint(json.dumps({'items':[{'uid':'e','title':'Env','subtitle':f'key={k}|id={pid}|q={q}'}]}))\n";
    add_script(tmp.path(), "env.check", "ec", sh, py, Some(120));
    let bridge = bridge_for(tmp.path());
    let mut items = Vec::new();
    for seq in 1..=6_u64 {
        items = bridge.query_sync_bounded("ec check", seq, Duration::from_millis(120));
        if !items.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(items.len(), 1, "env probe query must return 1 item");
    let c = &items[0].content;
    assert!(
        items.len() == 1
            && !c.contains(secret)
            && c.contains("key=NONE")
            && c.contains("id=env.check")
    );
}

#[test]
fn rejects_unknown_manifest_fields_traversal_symlinks_and_corrupted_json() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    put(root, "evil.sh", "#!/bin/sh\necho pwned\n");
    let m = |id, kw, sc, interp, extra| {
        format!(
            r#"{{"id":"{id}","name":"N","keyword":"{kw}","script":"{sc}","interpreter":"{interp}"{extra}}}"#
        )
    };
    let add = |dir: &str, file: &str, body: String| {
        let d = root.join(dir);
        put(&d, "run.rb", "");
        put(&d, "ok.sh", "#!/bin/sh\n");
        put(&d, file, body);
    };
    add(
        "tr",
        "plugin.json",
        m("bad.tr", "ev", "../evil.sh", "/bin/sh", ""),
    );
    add("rb", "plugin.json", m("bad.rb", "rb", "run.rb", "ruby", ""));
    add("bad", "plugin.json", "{bad".into());
    add(
        "unk-p",
        "plugin.json",
        m("unk.p", "up", "ok.sh", "/bin/sh", r#","bogus":true"#),
    );
    put(
        &root.join("unk-w"),
        "workflow.toml",
        "id = \"unk.w\"\nname = \"W\"\ncommand = \"echo ok\"\nbogus = 1\n",
    );
    put(&root.join("unk-m"), "plugin.wasm", b"\0asm\x01\0\0\0");
    put(
        &root.join("unk-m"),
        "manifest.json",
        r#"{"id":"unk.m","wasm":"plugin.wasm","bogus":1}"#,
    );
    add(
        "zt",
        "alfred-script.json",
        m("zero.t", "zt", "ok.sh", "/bin/sh", r#","timeout_ms":0"#),
    );
    add(
        "ct",
        "alfred-script.json",
        m("clamp.t", "ct", "ok.sh", "/bin/sh", r#","timeout_ms":9999"#),
    );
    #[cfg(unix)]
    let _outside = {
        let out = tempfile::tempdir().unwrap();
        put(out.path(), "esc.sh", "#!/bin/sh\necho '{}'");
        std::os::unix::fs::symlink(out.path(), root.join("linked")).unwrap();
        let snk = root.join("sneaky");
        fs::create_dir_all(&snk).unwrap();
        std::os::unix::fs::symlink(out.path().join("esc.sh"), snk.join("f.sh")).unwrap();
        put(&snk, "plugin.json", m("snk", "snk", "f.sh", "/bin/sh", ""));
        out
    };
    add_script(
        root,
        "bad.output",
        "bo",
        "#!/bin/sh\nprintf '{bad'\n",
        "print('{bad')\n",
        None,
    );

    let reg = PluginRegistry::scan_with_wasm_host(root, None);
    assert_eq!(reg.len(), 2, "warnings: {:?}", reg.warnings());
    assert!(reg.warnings().len() >= if cfg!(unix) { 9 } else { 7 });
    let t_of = |id: &str| {
        reg.plugins().iter().find_map(|p| match p.kind {
            PluginKind::ScriptFilter { timeout, .. } if p.id == id => Some(timeout),
            _ => None,
        })
    };
    assert_eq!(t_of("clamp.t"), Some(Duration::from_millis(120)));
    assert_eq!(t_of("bad.output"), Some(Duration::from_millis(120)));

    let b = WarmPluginBridge::with_options(reg, 4, None);
    assert!(
        b.query_sync_bounded("bo test", 1, Duration::from_millis(120))
            .is_empty()
            && parse_alfred_json("bad", b"{broken").is_err()
    );
    assert!(matches!(
        parse_alfred_json("bad", &vec![b' '; MAX_STDOUT_BYTES + 1]),
        Err(PluginError::OutputTooLarge { .. })
    ));
    let v2 = parse_alfred_json(
        "demo",
        br#"{"items":[{"title":"V2","arg":["a","b"],"valid":false,"autocomplete":"v2-auto"}]}"#,
    )
    .unwrap();
    assert!(v2[0].content.contains("a b") && v2[0].content.contains("autocomplete:v2-auto"));
}

#[test]
fn read_bounded_rejects_symlinks_atomically() {
    let (tmp, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    put(outside.path(), "secret.txt", b"secret-content");
    put(tmp.path(), "ok.txt", b"hello");
    assert_eq!(read_bounded(tmp.path(), "ok.txt", 16).unwrap(), b"hello");
    assert!(matches!(
        read_bounded(tmp.path(), "ok.txt", 3),
        Err(PluginError::InvalidManifest(_))
    ));
    fs::create_dir_all(tmp.path().join("subdir")).unwrap();
    assert!(matches!(
        read_bounded_file(&tmp.path().join("subdir"), "subdir", 16),
        Err(PluginError::UnsafePath(_))
    ));
    #[cfg(unix)]
    {
        let link = tmp.path().join("sym.txt");
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), &link).unwrap();
        assert!(matches!(
            read_bounded(tmp.path(), "sym.txt", 64),
            Err(PluginError::UnsafePath(_))
        ));
        assert!(matches!(
            read_bounded_file(&link, "sym.txt", 64),
            Err(PluginError::UnsafePath(_))
        ));
    }
}

#[test]
fn drop_kills_children_and_joins_all_drainers_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    add_script(
        tmp.path(),
        "hang.plugin",
        "hg",
        "#!/bin/sh\nsleep 30 &\nwhile true; do sleep 1; done\n",
        "import time\nwhile True:\n    time.sleep(1)\n",
        Some(120),
    );
    let bridge = bridge_for(tmp.path());
    let live_drainers = Arc::clone(&bridge.core.live_drainers);
    let active_children = bridge.core.active_children.clone();
    assert_eq!(live_drainers.load(Ordering::Acquire), 4);
    bridge.query_async("hg go", 1, Arc::new(|_, _| {}));
    let start = Instant::now();
    while active_children.active_pids().is_empty() && start.elapsed() < Duration::from_millis(500) {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(!active_children.active_pids().is_empty(), "child must run");
    let t0 = Instant::now();
    drop(bridge);
    let budget = Duration::from_millis(if cfg!(windows) { 2000 } else { 800 });
    assert!(t0.elapsed() < budget, "Drop blocked: {:?}", t0.elapsed());
    assert_eq!(live_drainers.load(Ordering::Acquire), 0, "stuck drainers");
    let drain_start = Instant::now();
    while !active_children.active_pids().is_empty()
        && drain_start.elapsed() < Duration::from_secs(2)
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(active_children.active_pids().is_empty(), "leaked children");
}

#[cfg(unix)]
#[test]
fn dangling_symlink_manifest_fails_closed_even_beside_valid_workflow_toml() {
    let tmp = tempfile::tempdir().unwrap();
    let plugin_dir = tmp.path().join("shadowed");
    put(
        &plugin_dir,
        "workflow.toml",
        "id = \"wf.ok\"\nname = \"OK\"\nkeyword = \"ok\"\ncommand = \"echo ok\"\n",
    );
    std::os::unix::fs::symlink(
        tmp.path().join("nonexistent-target.json"),
        plugin_dir.join("plugin.json"),
    )
    .unwrap();

    assert!(matches!(
        load_dir(&plugin_dir, None),
        Err(PluginError::UnsafePath(_))
    ));
    let reg = PluginRegistry::scan_with_wasm_host(tmp.path(), None);
    assert!(reg.is_empty(), "dangling symlink must not fall through");
    assert_eq!(reg.warnings().len(), 1, "warnings: {:?}", reg.warnings());
}
