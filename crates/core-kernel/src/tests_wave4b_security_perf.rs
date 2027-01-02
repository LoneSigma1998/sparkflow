//! Wave 4B regression tests covering Gemini Carbon Round 9 (P0/P1/P2) and
//! lideiMac real-machine UX & search fixes.

use crate::{
    ActionKind, BookmarkIndex, CachedRunningAppsProvider, CachedVolumesProvider, ClipboardCapture,
    ClipboardOutcome, DictionaryLookupFn, FileSearchMode, KernelConfig, MAX_ACTIVE_GRANTS,
    MAX_PERSISTED_SNIPPETS, MAX_PLACEHOLDER_EVALS, MountedVolume, PermissionChoice,
    PlaceholderContext, RUNNING_APPS_CACHE_TTL, RecordingExecutor, RunningApp, RunningAppsProvider,
    Snippet, SparkflowKernel, SpotlightEngine, SpotlightProvider, StaticSpotlightProvider,
    VOLUMES_CACHE_TTL, VolumesProvider, app_search_items, browse_directory_query,
    default_app_roots, directory_search_items, expand_template, is_path_navigation_query,
    normalize_local_path, normalize_path_navigation_query, parent_directory_query,
    read_bundle_localized_name, resolve_system_settings_url, sanitize_audit_workflow_id,
    scan_app_bundles, should_record_query,
};
use sparkflow_core_audit::AuditQuery;
use sparkflow_core_capability::EffectClass;
use sparkflow_core_index::{BlobKind, BlobRef, ClipboardSourceFlags, DatabaseKind, WriteParameter};
use sparkflow_core_search::{LatchEntry, MAX_LATCHING_ENTRIES, SearchItem};
use sparkflow_ui_protocol::{
    Component, KeyboardMode, KeyboardState, SemanticNode, ThemeTokens, UiIntent, UiIntentKind,
    UiLimits, UiStateSnapshot, validate_snapshot,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};
use tempfile::tempdir;

fn plain_capture(source_app: &str, text: impl Into<String>) -> ClipboardCapture {
    ClipboardCapture {
        source_app: source_app.into(),
        source_bundle_id: None,
        text: Some(text.into()),
        media_path: None,
        is_concealed: false,
        is_transient: false,
    }
}

fn list_items(snapshot: &UiStateSnapshot) -> Vec<&sparkflow_ui_protocol::ListItem> {
    fn collect<'a>(node: &'a SemanticNode, out: &mut Vec<&'a sparkflow_ui_protocol::ListItem>) {
        if node.id == "results" {
            for child in &node.children {
                if let Component::ListItem(item) = &child.component {
                    out.push(item);
                }
            }
            return;
        }
        for child in &node.children {
            collect(child, out);
        }
    }
    let mut out = Vec::new();
    collect(&snapshot.root, &mut out);
    out
}

fn find_resource_names(snapshot: &UiStateSnapshot) -> Vec<String> {
    fn collect(node: &SemanticNode, out: &mut Vec<String>) {
        if let Component::ResourceList(list) = &node.component {
            for res in &list.resources {
                out.push(res.name.clone());
            }
        }
        for child in &node.children {
            collect(child, out);
        }
    }
    let mut out = Vec::new();
    collect(&snapshot.root, &mut out);
    out
}

struct CountingAppsProvider {
    calls: AtomicUsize,
    apps: Vec<RunningApp>,
}

impl RunningAppsProvider for CountingAppsProvider {
    fn running_apps(&self) -> Vec<RunningApp> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.apps.clone()
    }
}

struct CountingVolumesProvider {
    calls: AtomicUsize,
    volumes: Vec<MountedVolume>,
}

impl VolumesProvider for CountingVolumesProvider {
    fn mounted_volumes(&self) -> Vec<MountedVolume> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.volumes.clone()
    }
}

struct SlowSpotlightProvider {
    calls: AtomicUsize,
    paths: Vec<PathBuf>,
    delay: Duration,
}

impl SpotlightProvider for SlowSpotlightProvider {
    fn search(&self, _query: &str, limit: usize) -> Vec<PathBuf> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        thread::sleep(self.delay);
        self.paths.iter().take(limit).cloned().collect()
    }
}

#[test]
fn carbon_p0_4_ttl_caches_nonblocking_bookmarks_spotlight_prefix_and_unlocked_dictionary() {
    // 1. RunningApps 2s TTL cache & Volumes 3s TTL cache
    let apps_inner = Arc::new(CountingAppsProvider {
        calls: AtomicUsize::new(0),
        apps: vec![RunningApp::new("Safari")],
    });
    let cached_apps = CachedRunningAppsProvider::new(apps_inner.clone());
    let t0 = Instant::now();
    assert_eq!(cached_apps.running_apps_at(t0).len(), 1);
    assert_eq!(
        cached_apps
            .running_apps_at(t0 + Duration::from_millis(1500))
            .len(),
        1
    );
    assert_eq!(apps_inner.calls.load(Ordering::Acquire), 1);
    assert_eq!(
        cached_apps
            .running_apps_at(t0 + RUNNING_APPS_CACHE_TTL)
            .len(),
        1
    );
    assert_eq!(apps_inner.calls.load(Ordering::Acquire), 2);

    let vols_inner = Arc::new(CountingVolumesProvider {
        calls: AtomicUsize::new(0),
        volumes: vec![MountedVolume::new("USB", "/Volumes/USB")],
    });
    let cached_vols = CachedVolumesProvider::new(vols_inner.clone());
    assert_eq!(cached_vols.mounted_volumes_at(t0).len(), 1);
    assert_eq!(
        cached_vols
            .mounted_volumes_at(t0 + Duration::from_secs(2))
            .len(),
        1
    );
    assert_eq!(vols_inner.calls.load(Ordering::Acquire), 1);
    assert_eq!(
        cached_vols.mounted_volumes_at(t0 + VOLUMES_CACHE_TTL).len(),
        1
    );
    assert_eq!(vols_inner.calls.load(Ordering::Acquire), 2);

    // 2. Spotlight prefix-hit reuse (zero extra mdfind calls on refinement) + single-flight
    let home = PathBuf::from("/Users/test");
    let static_provider = Arc::new(StaticSpotlightProvider::new(vec![
        home.join("Desktop/report-2026.pdf"),
        home.join("Documents/report-final.md"),
        home.join("Downloads/notes.txt"),
    ]));
    let engine = SpotlightEngine::with_home_and_ttl(
        static_provider.clone(),
        Some(home.clone()),
        Duration::from_secs(5),
    );
    let r1 = engine.search_paths("rep");
    assert_eq!(r1.len(), 2);
    assert_eq!(static_provider.call_count(), 1);
    for refined in ["repo", "repor", "report", "report-2026"] {
        let res = engine.search_paths(refined);
        assert!(!res.is_empty(), "prefix reuse should hit for {refined}");
    }
    assert_eq!(
        static_provider.call_count(),
        1,
        "untruncated prefix refinements must reuse cache without extra mdfind calls"
    );

    // Concurrent single-flight deduplication for 6 identical simultaneous queries
    let slow_provider = Arc::new(SlowSpotlightProvider {
        calls: AtomicUsize::new(0),
        paths: vec![home.join("Desktop/demo.rs")],
        delay: Duration::from_millis(35),
    });
    let sf_engine = Arc::new(SpotlightEngine::with_home_and_ttl(
        slow_provider.clone(),
        Some(home),
        Duration::from_secs(5),
    ));
    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::new();
    for _ in 0..6 {
        let eng = Arc::clone(&sf_engine);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            eng.search_paths_with_mode(FileSearchMode::Open, "demo")
        }));
    }
    for h in handles {
        let res = h.join().expect("thread join");
        assert_eq!(res.len(), 1);
    }
    assert_eq!(
        slow_provider.calls.load(Ordering::Acquire),
        1,
        "single-flight must collapse 6 concurrent identical spotlight queries to 1 call"
    );

    // 3. Bookmarks non-blocking stale-while-revalidate on TTL expiry
    let dir = tempdir().expect("tempdir");
    let bm_path = dir.path().join("Google/Chrome/Default/Bookmarks");
    fs::create_dir_all(bm_path.parent().unwrap()).expect("mkdir");
    fs::write(
        &bm_path,
        r#"{"version":1,"roots":{"bar":{"type":"folder","name":"Bar","children":[{"type":"url","name":"First","url":"https://first.example/"}]}}}"#,
    )
    .expect("write v1");
    let bm_index = BookmarkIndex::with_ttl(vec![bm_path.clone()], Duration::from_secs(10));
    let b0 = Instant::now();
    assert_eq!(bm_index.search_items_nonblocking_at("first", b0).len(), 1);
    fs::write(
        &bm_path,
        r#"{"version":1,"roots":{"bar":{"type":"folder","name":"Bar","children":[{"type":"url","name":"Second","url":"https://second.example/"}]}}}"#,
    )
    .expect("write v2");
    // Expired call returns stale immediately (non-blocking) and kicks off background reload
    let stale_hit = bm_index.search_items_nonblocking_at("first", b0 + Duration::from_secs(15));
    assert_eq!(stale_hit.len(), 1);
    for _ in 0..100 {
        if !bm_index.search_items("second").is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(bm_index.search_items("second").len(), 1);

    // 4. Dictionary lookup executes OUTSIDE `mutable.lock()` and caches up to 64 words
    let dict_calls = Arc::new(AtomicUsize::new(0));
    let entered_dict = Arc::new(Barrier::new(2));
    let release_dict = Arc::new(Barrier::new(2));
    let dict_calls_c = Arc::clone(&dict_calls);
    let entered_c = Arc::clone(&entered_dict);
    let release_c = Arc::clone(&release_dict);
    let lookup: DictionaryLookupFn = Arc::new(move |word: &str| {
        let count = dict_calls_c.fetch_add(1, Ordering::AcqRel);
        if count == 0 {
            entered_c.wait();
            release_c.wait();
        }
        Some(format!("definition of {word}"))
    });
    let mut cfg = KernelConfig::new(dir.path().join("dict-kernel")).with_dictionary_lookup(lookup);
    cfg.app_roots = Vec::new();
    let kernel = Arc::new(SparkflowKernel::open(cfg).expect("open kernel"));
    let k_thread = Arc::clone(&kernel);
    let worker = thread::spawn(move || {
        k_thread
            .dispatch(UiIntent::new(
                1,
                UiIntentKind::SearchChanged {
                    query: "define rust".into(),
                },
            ))
            .expect("define rust")
    });
    // Wait until worker is inside the slow dictionary callback.
    entered_dict.wait();
    // Prove `mutable.lock()` is NOT held while dictionary cold-loads!
    assert!(
        kernel.mutable.try_lock().is_ok(),
        "mutable.lock() must NOT be held during cold dictionary lookup"
    );
    release_dict.wait();
    worker.join().expect("worker join");
    assert_eq!(dict_calls.load(Ordering::Acquire), 1);

    // Repeated lookup hits 64-entry cache (call count stays 1)
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::SearchChanged {
                query: "define rust".into(),
            },
        ))
        .expect("cached define rust");
    assert_eq!(dict_calls.load(Ordering::Acquire), 1);

    // 5. `ui.rs` renders file size purely from projected metadata with ZERO disk IO
    let mut fake_file = SearchItem::new(
        "file:/nonexistent/sparkflow/ghost.bin",
        "ghost.bin",
        "/nonexistent/sparkflow/ghost.bin",
    );
    fake_file.source = "files:2048".into();
    let snap = crate::ui::list_snapshot(
        1,
        KeyboardState::new(KeyboardMode::List, 1, 0),
        &ThemeTokens::default(),
        "/nonexistent/",
        &[fake_file],
        None,
        &[],
    );
    validate_snapshot(&snap, &UiLimits::default()).expect("valid snapshot");
    let rows = list_items(&snap);
    assert_eq!(rows[0].status.as_deref(), Some("files"));
    let resources = find_resource_names(&snap);
    assert!(
        resources.iter().any(|r| r.contains("2.0 KB")),
        "expected projected size 2.0 KB in resources, got {resources:?}"
    );
}

#[test]
fn carbon_p1_5_placeholder_cycles_and_billion_laughs_dos_terminate_fast() {
    // Direct cycle a -> a and indirect cycle a -> b -> a
    let cycle_snippets = vec![
        Snippet {
            id: "self_loop".into(),
            keyword: "self_loop".into(),
            group: "test".into(),
            template: "X{snippet:self_loop}Y".into(),
        },
        Snippet {
            id: "a".into(),
            keyword: "a".into(),
            group: "test".into(),
            template: "A({snippet:b})".into(),
        },
        Snippet {
            id: "b".into(),
            keyword: "b".into(),
            group: "test".into(),
            template: "B({snippet:a})".into(),
        },
    ];
    let ctx = PlaceholderContext::now(&[], &cycle_snippets);
    assert_eq!(expand_template("{snippet:self_loop}", &ctx).text, "XY");
    assert_eq!(expand_template("{snippet:a}", &ctx).text, "A(B())");

    // Billion-Laughs O(B^4) bomb: 400^4 = 25.6 billion potential expansions!
    let bomb_snippets = vec![
        Snippet {
            id: "a".into(),
            keyword: "a".into(),
            group: "dos".into(),
            template: "{snippet:b}".repeat(400),
        },
        Snippet {
            id: "b".into(),
            keyword: "b".into(),
            group: "dos".into(),
            template: "{snippet:c}".repeat(400),
        },
        Snippet {
            id: "c".into(),
            keyword: "c".into(),
            group: "dos".into(),
            template: "{snippet:d}".repeat(400),
        },
        Snippet {
            id: "d".into(),
            keyword: "d".into(),
            group: "dos".into(),
            template: String::new(),
        },
    ];
    let bomb_ctx = PlaceholderContext::now(&[], &bomb_snippets);
    let payload = "{snippet:a}".repeat(400);
    let start = Instant::now();
    let expanded = expand_template(&payload, &bomb_ctx);
    let elapsed = start.elapsed();
    assert_eq!(MAX_PLACEHOLDER_EVALS, 512);
    assert!(
        elapsed < Duration::from_millis(10),
        "Billion-Laughs bomb took {elapsed:?}, must finish in < 10ms"
    );
    assert!(expanded.text.is_empty());
}

#[test]
fn carbon_p1_6_clipboard_clear_5m_15m_all_require_confirm_and_preserve_pinned() {
    let dir = tempdir().expect("tempdir");
    let mut cfg = KernelConfig::new(dir.path().join("data"));
    cfg.app_roots = Vec::new();
    let kernel = SparkflowKernel::open(cfg).expect("open");

    // Verify AuthorizationRequest classification directly
    for wf in [
        "clipboard:clear:5m",
        "clipboard:clear:15m",
        "clipboard:clear:all",
    ] {
        let req = crate::kernel_helpers::authorization_request_with_metadata(
            wf,
            &crate::WorkflowTrustMetadata::builtin(),
        )
        .expect("auth req");
        assert_eq!(req.effect, EffectClass::Irreversible, "{wf} irreversible");
        assert!(req.batch, "{wf} batch must be true");
    }

    let now = SystemTime::now();
    let ClipboardOutcome::Stored(pinned_rec) = kernel
        .clipboard()
        .capture_text_at(
            "Notes",
            "pinned secret note",
            ClipboardSourceFlags::default(),
            now - Duration::from_secs(30),
        )
        .expect("capture pinned")
    else {
        panic!("expected stored");
    };
    kernel.clipboard().pin(&pinned_rec.id).expect("pin");

    let ClipboardOutcome::Stored(recent_5m) = kernel
        .clipboard()
        .capture_text_at(
            "Notes",
            "recent 5m unpinned",
            ClipboardSourceFlags::default(),
            now - Duration::from_secs(60),
        )
        .expect("capture 5m")
    else {
        panic!("expected stored");
    };

    let ClipboardOutcome::Stored(recent_10m) = kernel
        .clipboard()
        .capture_text_at(
            "Notes",
            "recent 10m unpinned",
            ClipboardSourceFlags::default(),
            now - Duration::from_secs(600),
        )
        .expect("capture 10m")
    else {
        panic!("expected stored");
    };

    // `clipboard:clear:5m` MUST enter PermissionConfirm and preserve pinned entry
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::Execute {
                workflow_id: "clipboard:clear:5m".into(),
            },
        ))
        .expect("5m confirm");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        KeyboardMode::PermissionConfirm
    );
    kernel
        .confirm_pending(2, PermissionChoice::AllowOnce)
        .expect("confirm 5m");
    assert!(kernel.clipboard().paste_plain_text(&recent_5m.id).is_err());
    assert_eq!(
        kernel
            .clipboard()
            .paste_plain_text(&pinned_rec.id)
            .expect("pinned survives 5m clear"),
        "pinned secret note"
    );
    assert_eq!(
        kernel
            .clipboard()
            .paste_plain_text(&recent_10m.id)
            .expect("10m survives 5m clear"),
        "recent 10m unpinned"
    );

    // `clipboard:clear:15m` MUST enter PermissionConfirm and STILL preserve pinned entry
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::Execute {
                workflow_id: "clipboard:clear:15m".into(),
            },
        ))
        .expect("15m confirm");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        KeyboardMode::PermissionConfirm
    );
    kernel
        .confirm_pending(4, PermissionChoice::AllowOnce)
        .expect("confirm 15m");
    assert!(kernel.clipboard().paste_plain_text(&recent_10m.id).is_err());
    assert_eq!(
        kernel
            .clipboard()
            .paste_plain_text(&pinned_rec.id)
            .expect("pinned survives 15m clear"),
        "pinned secret note"
    );
    // Verify pinned blob itself is still intact in BlobStore
    assert!(
        kernel
            .blob_store()
            .get(&BlobRef {
                id: pinned_rec.id.clone(),
                kind: BlobKind::Original,
                expires_at: None,
            })
            .is_ok()
    );
}

#[test]
fn carbon_p1_7_file_buffer_broker_killswitch_batch_and_leaf_symlink_protection() {
    let dir = tempdir().expect("tempdir");
    let precious = dir.path().join("precious.txt");
    let second = dir.path().join("second.txt");
    fs::write(&precious, "do not delete").expect("write precious");
    fs::write(&second, "second").expect("write second");

    // 1. Leaf symlink MUST NOT be canonicalized to its target
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link = dir.path().join("alias_link.txt");
        symlink(&precious, &link).expect("symlink");
        let normalized = normalize_local_path(&link).expect("normalize link");
        assert_eq!(
            normalized.file_name().and_then(|n| n.to_str()),
            Some("alias_link.txt"),
            "normalize_local_path must preserve symlink leaf name, got {}",
            normalized.display()
        );
        assert_ne!(
            normalized,
            fs::canonicalize(&precious).expect("canon precious")
        );

        // Stage the symlink and execute `file_buffer:trash` -> TrashFile must target alias_link.txt!
        let recorder = Arc::new(RecordingExecutor::new());
        let mut cfg = KernelConfig::new(dir.path().join("symlink-kernel"));
        cfg.app_roots = Vec::new();
        let kernel = SparkflowKernel::open_with_executor(cfg, recorder.clone()).expect("open");
        let browse_q = format!("{}/", dir.path().display());
        kernel
            .dispatch(UiIntent::new(
                1,
                UiIntentKind::SearchChanged { query: browse_q },
            ))
            .expect("browse");
        let browse_snap = kernel.snapshot();
        let rows = list_items(&browse_snap);
        let link_idx = rows
            .iter()
            .position(|r| r.title == "alias_link.txt")
            .expect("alias_link.txt listed");
        kernel
            .dispatch(UiIntent::new(2, UiIntentKind::Select { index: link_idx }))
            .expect("select link");
        kernel
            .dispatch(UiIntent::new(
                3,
                UiIntentKind::KeyPress {
                    key: "alt+up".into(),
                },
            ))
            .expect("stage link");
        kernel
            .dispatch(UiIntent::new(
                4,
                UiIntentKind::Execute {
                    workflow_id: "file_buffer:trash".into(),
                },
            ))
            .expect("trash link enters confirm");
        assert_eq!(
            kernel.snapshot().keyboard.mode,
            KeyboardMode::PermissionConfirm
        );
        kernel
            .confirm_pending(5, PermissionChoice::AllowOnce)
            .expect("confirm trash link");
        match &recorder.requests().last().expect("recorded").kind {
            ActionKind::TrashFile { path } => {
                assert!(
                    path.ends_with("alias_link.txt"),
                    "must trash symlink leaf, NOT target: {path}"
                );
                assert!(!path.ends_with("precious.txt"));
            }
            other => panic!("expected TrashFile, got {other:?}"),
        }
    }

    // 2. All `file_buffer:*` actions go through CapabilityBroker:
    //    `paths.len() > 1` forces `batch: true` (confirmation), and KillSwitch denies ALL!
    let recorder = Arc::new(RecordingExecutor::new());
    let mut cfg = KernelConfig::new(dir.path().join("broker-kernel"));
    cfg.app_roots = Vec::new();
    let kernel = SparkflowKernel::open_with_executor(cfg, recorder.clone()).expect("open");
    kernel.set_file_buffer_clear_after_action(false);
    {
        let mut mutable = kernel.mutable.lock().expect("lock");
        mutable.file_buffer.add(&precious).expect("add 1");
        mutable.file_buffer.add(&second).expect("add 2");
    }

    let mut seq = 1_u64;
    for wf in [
        "file_buffer:open",
        "file_buffer:reveal",
        "file_buffer:copy_paths",
    ] {
        kernel
            .dispatch(UiIntent::new(
                seq,
                UiIntentKind::Execute {
                    workflow_id: wf.into(),
                },
            ))
            .expect("batch enters confirm");
        seq += 1;
        assert_eq!(
            kernel.snapshot().keyboard.mode,
            KeyboardMode::PermissionConfirm,
            "{wf} with 2 paths must require batch confirmation"
        );
        kernel
            .confirm_pending(seq, PermissionChoice::AllowOnce)
            .expect("confirm batch");
        seq += 1;
    }
    assert!(recorder.len() >= 5);

    // Activate KillSwitch -> EVEN single-file `file_buffer:open` / `copy_paths` MUST fail closed!
    {
        let mut mutable = kernel.mutable.lock().expect("lock");
        mutable.file_buffer.clear();
        mutable.file_buffer.add(&precious).expect("add single");
    }
    kernel
        .capabilities
        .lock()
        .expect("cap lock")
        .set_kill_switch(true);
    let before = recorder.len();
    for wf in [
        "file_buffer:open",
        "file_buffer:reveal",
        "file_buffer:copy_paths",
        "file_buffer:trash",
    ] {
        let err = kernel
            .dispatch(UiIntent::new(
                seq,
                UiIntentKind::Execute {
                    workflow_id: wf.into(),
                },
            ))
            .expect_err("KillSwitch must deny file_buffer action");
        seq += 1;
        assert!(
            err.to_string().contains("KillSwitch"),
            "expected KillSwitch denial for {wf}, got {err}"
        );
    }
    assert_eq!(recorder.len(), before);
}

#[test]
fn carbon_p1_8_process_name_rejects_wildcards() {
    for bad in ["*", "*.exe", "Safari*", "App?", "[A]pp", "foo]bar", "a*b?c"] {
        assert!(
            crate::validate_app_process_name(bad).is_err(),
            "wildcard process name must be rejected: {bad:?}"
        );
    }
    assert_eq!(
        crate::validate_app_process_name("Safari").expect("valid"),
        "Safari"
    );
    assert_eq!(
        crate::validate_app_process_name("Google Chrome").expect("valid"),
        "Google Chrome"
    );
}

#[test]
fn carbon_p1_10_audit_redaction_snippet_capacity_and_latch_pruning() {
    // 1. Public `sanitize_audit_workflow_id` redacts terminal/bookmark/dict/spell/quicklook
    let term = sanitize_audit_workflow_id("terminal:run:curl -H 'Authorization: Bearer Secret99'");
    assert!(term.starts_with("terminal/run/"));
    assert!(!term.contains("Secret99"));
    assert!(!term.contains("curl"));

    let bm = sanitize_audit_workflow_id("bookmark:https://alice:TopPass@corp.dev/page?tok=Secret");
    assert_eq!(bm, "bookmark/https/corp.dev/page");
    assert!(!bm.contains("TopPass") && !bm.contains("Secret"));

    for raw in [
        "dict:copy:mysecretword",
        "dict:not_found:mysecretword",
        "dict:unavailable:mysecretword",
    ] {
        let s = sanitize_audit_workflow_id(raw);
        assert!(!s.contains("mysecretword"), "dict leaked for {raw}: {s}");
    }
    for raw in ["spell:copy:mysecretword", "spell:not_found:mysecretword"] {
        let s = sanitize_audit_workflow_id(raw);
        assert!(!s.contains("mysecretword"), "spell leaked for {raw}: {s}");
    }
    let ql = sanitize_audit_workflow_id("quicklook:/Users/alice/TaxReturn2026.pdf");
    assert!(ql.starts_with("quicklook/"));
    assert!(!ql.contains("TaxReturn2026"));

    // 2. QuickLook and Cmd+S SaveAsSnippet never leak plaintext into audit.sqlite
    let dir = tempdir().expect("tempdir");
    let secret_file = dir.path().join("ConfidentialPayroll2026.png");
    fs::write(&secret_file, b"png").expect("write png");
    let recorder = Arc::new(RecordingExecutor::new());
    let mut cfg = KernelConfig::new(dir.path().join("audit-kernel"));
    cfg.app_roots = Vec::new();
    let kernel = SparkflowKernel::open_with_executor(cfg, recorder).expect("open");

    let now = SystemTime::now();
    kernel
        .ingest_clipboard_capture_at(
            plain_capture("Notes", "MyPrivateTokenPhrase98765"),
            now - Duration::from_secs(10),
        )
        .expect("capture text");
    kernel
        .ingest_clipboard_capture_at(
            plain_capture("Finder", secret_file.to_string_lossy().into_owned()),
            now,
        )
        .expect("capture path");

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");
    // Row 0 is the newer file path -> Cmd+P QuickLook
    let ql_ev = kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "cmd+p".into(),
            },
        ))
        .expect("quicklook");
    assert!(matches!(
        ql_ev,
        crate::KernelEvent::Accepted { ref action, .. } if action.starts_with("smart_clipboard:quicklook/")
    ));
    // Move to row 1 (text) -> Cmd+S save as snippet
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress { key: "Down".into() },
        ))
        .expect("down");
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "cmd+s".into(),
            },
        ))
        .expect("save snippet");

    let snippets = kernel.snippets().expect("snippets");
    assert_eq!(snippets.all().len(), 1);
    assert!(
        snippets.all()[0].keyword.starts_with(":clip-"),
        "keyword must be :clip-<short_id>, got {}",
        snippets.all()[0].keyword
    );
    assert!(!snippets.all()[0].keyword.contains("private"));

    let all_audit = kernel
        .audit_log()
        .query(&AuditQuery::default())
        .expect("audit records");
    let audit_blob = serde_json::to_string(&all_audit).expect("serialize audit");
    assert!(
        !audit_blob.contains("ConfidentialPayroll2026"),
        "QuickLook path leaked into audit.sqlite"
    );
    assert!(
        !audit_blob.contains("MyPrivateTokenPhrase98765") && !audit_blob.contains("myprivatetoken"),
        "Clipboard snippet text leaked into audit.sqlite"
    );
    assert!(audit_blob.contains("target_sha256"));
    assert!(audit_blob.contains("keyword_sha256"));

    // 3. Capacity guard: filling SnippetStore to 4,096 blocks writing more rows to catalog.sqlite
    for i in 0..MAX_PERSISTED_SNIPPETS {
        kernel
            .add_snippet(Snippet {
                id: format!("fill-{i}"),
                keyword: format!(":fill-{i}"),
                group: "bulk".into(),
                template: "t".into(),
            })
            .expect("add filler");
    }
    kernel
        .ingest_clipboard_capture(plain_capture("Notes", "OverflowCandidate"))
        .expect("capture overflow");
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("reopen smart clipboard");
    let ev = kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "cmd+s".into(),
            },
        ))
        .expect("save snippet at capacity");
    assert!(matches!(
        ev,
        crate::KernelEvent::Accepted { ref action, .. } if action == "smart_clipboard:save_snippet_full"
    ));

    // 4. Unified sensitive query filtering for QueryHistory & KeywordLatching
    for sensitive in [
        "> rm -rf /tmp/x",
        "sc private",
        "web:https://example.com/q",
        "bookmark:https://example.com",
        "service api-key=12345",
        "vault passphrase=hunter2",
    ] {
        assert!(
            !should_record_query(sensitive),
            "should_record_query must reject {sensitive:?}"
        );
        assert!(
            !crate::search_modes::should_record_keyword_latch(
                sensitive,
                "app:/Applications/Safari.app"
            ),
            "should_record_keyword_latch must reject {sensitive:?}"
        );
    }

    // 5. `persist_keyword_latch` prunes excess `kind = 'latch'` rows beyond 4,096
    let db = kernel.databases();
    for i in 0..(MAX_LATCHING_ENTRIES + 24) {
        let kw = format!("kw{i:05}");
        let entry = LatchEntry {
            item_id: format!("app:/Applications/App{i}.app"),
            strong: true,
            updated_at_ms: (i as u64) + 1,
        };
        crate::search_modes::persist_keyword_latch(&db, &kw, &entry);
    }
    let rows = db
        .query_params(
            DatabaseKind::Catalog,
            "SELECT COUNT(*) FROM catalog_items WHERE kind = 'latch'",
            std::iter::empty::<WriteParameter>(),
        )
        .expect("count latches");
    let count: usize = rows[0][0].parse().expect("parse count");
    assert!(
        count <= MAX_LATCHING_ENTRIES,
        "catalog.sqlite latch count {count} must be <= {MAX_LATCHING_ENTRIES}"
    );
}

#[test]
fn carbon_p2_4_p2_5_p2_6_hardening_checks() {
    // P2-4a: System Settings strict 24-pane exact match
    assert!(resolve_system_settings_url("settings:com.apple.wifi-settings-extension").is_ok());
    assert!(resolve_system_settings_url("settings:com.apple.UnlistedExtension").is_err());

    // P2-4b: Root symlink volume bypass guard
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = tempdir().expect("tempdir");
        let root_link = dir.path().join("FakeRootVol");
        symlink("/", &root_link).expect("symlink to root");
        assert!(crate::dynamic_commands::resolves_to_filesystem_root(
            &root_link
        ));
    }

    // P2-5a: `BoundedActiveGrants` caps at 256 & `ExpiredGrant` evicts to re-enter PermissionConfirm
    let mut grants = crate::kernel_config::BoundedActiveGrants::default();
    for i in 0..(MAX_ACTIVE_GRANTS + 32) {
        grants.insert(format!("res-{i}"), format!("grant-{i}"));
    }
    assert_eq!(grants.len(), MAX_ACTIVE_GRANTS);
    assert!(grants.get("res-0").is_none(), "oldest grant evicted");
    assert!(
        grants
            .get(&format!("res-{}", MAX_ACTIVE_GRANTS + 31))
            .is_some()
    );

    let dir = tempdir().expect("tempdir");
    let mut cfg = KernelConfig::new(dir.path().join("expired-grant-kernel"));
    cfg.app_roots = Vec::new();
    let kernel = SparkflowKernel::open(cfg).expect("open");
    // Seed an already-expired SessionTTL grant directly in broker + active_grants
    let req = crate::kernel_helpers::authorization_request_with_metadata(
        "system.empty_trash",
        &crate::WorkflowTrustMetadata::builtin(),
    )
    .expect("req");
    let trust = crate::kernel_helpers::build_trust_binding(&req).expect("trust");
    let binding = trust.grant_binding().expect("binding");
    {
        let mut broker = kernel.capabilities.lock().expect("broker");
        broker.register_capability(req.capability.clone());
        broker
            .grant_session_ttl_bound("expired-grant-1", 10, 1, binding)
            .expect("seed expired grant");
    }
    {
        let mut mutable = kernel.mutable.lock().expect("mutable");
        mutable
            .active_grants
            .insert(req.resource.clone(), "expired-grant-1".into());
    }
    // Dispatching `system.empty_trash` must evict expired grant and cleanly re-enter PermissionConfirm!
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::Execute {
                workflow_id: "system.empty_trash".into(),
            },
        ))
        .expect("expired grant should re-enter PermissionConfirm instead of hard failing");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        KeyboardMode::PermissionConfirm
    );
    assert!(
        kernel
            .mutable
            .lock()
            .expect("lock")
            .active_grants
            .get(&req.resource)
            .is_none()
    );

    // P2-5b: `trash_destination` atomic monotonic counter prevents same-second collision
    let spec1 = crate::build_command_spec_for_platform(
        &crate::ActionRequest {
            workflow_id: "file:trash:/tmp/dup.txt".into(),
            kind: ActionKind::TrashFile {
                path: "/tmp/dup.txt".into(),
            },
            effect: crate::ExecutionEffect::Irreversible,
        },
        crate::TargetPlatform::MacOs,
    )
    .expect("trash spec 1")
    .expect("some spec 1");
    let spec2 = crate::build_command_spec_for_platform(
        &crate::ActionRequest {
            workflow_id: "file:trash:/tmp/dup.txt".into(),
            kind: ActionKind::TrashFile {
                path: "/tmp/dup.txt".into(),
            },
            effect: crate::ExecutionEffect::Irreversible,
        },
        crate::TargetPlatform::MacOs,
    )
    .expect("trash spec 2")
    .expect("some spec 2");
    assert_ne!(
        spec1.args.last(),
        spec2.args.last(),
        "two same-second trash calls for identical basename must produce unique destinations"
    );

    // P2-6a: `app_localization` rejects symlinked localization files before File::open
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let bundle = dir.path().join("Symlinked.app");
        let lproj = bundle.join("Contents/Resources/zh_CN.lproj");
        fs::create_dir_all(&lproj).expect("mkdir");
        let outside = dir.path().join("outside.strings");
        fs::write(&outside, "\"CFBundleDisplayName\" = \"泄露应用\";\n").expect("write outside");
        symlink(&outside, lproj.join("InfoPlist.strings")).expect("symlink strings");
        assert!(
            read_bundle_localized_name(&bundle).is_none(),
            "symlinked InfoPlist.strings must be rejected"
        );
    }
}

#[test]
fn lideimac_p1_4_p2_5_p2_7_no_prefpane_clean_subtitles_and_fullwidth_paths() {
    // [真机 P1-4] default_app_roots excludes /System/Library/PreferencePanes
    assert!(
        !default_app_roots().contains(&PathBuf::from("/System/Library/PreferencePanes")),
        "legacy PreferencePanes directory must not be scanned by default"
    );

    // [真机 P2-5] Pinyin/alias search still works, while ListItem.subtitle is clean!
    let dir = tempdir().expect("tempdir");
    let apps_dir = dir.path().join("Applications");
    let safari = apps_dir.join("Safari.app");
    let activity = apps_dir.join("Activity Monitor.app");
    fs::create_dir_all(safari.join("Contents")).expect("safari");
    fs::create_dir_all(activity.join("Contents")).expect("activity");

    let mut cfg = KernelConfig::new(dir.path().join("ux-kernel"));
    cfg.app_roots = vec![apps_dir.clone()];
    let kernel = SparkflowKernel::open(cfg).expect("open");

    // Publish scanned app items deterministically so test does not race background thread
    let mut items = crate::apps_and_system::system_search_items();
    items.extend(crate::system_settings_search_items());
    items.extend(app_search_items(&scan_app_bundles(&[apps_dir], 2, 16)));
    kernel.search_engine().publish(items);

    // Search Safari by pinyin alias `llq` -> hits Safari, subtitle is ONLY clean path!
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "llq".into(),
            },
        ))
        .expect("search llq");
    let safari_snap = kernel.snapshot();
    let safari_rows = list_items(&safari_snap);
    let safari_row = safari_rows
        .iter()
        .find(|r| r.common.id == format!("app:{}", safari.display()))
        .expect("Safari matched by pinyin llq");
    let safari_sub = safari_row.subtitle.as_deref().unwrap_or("");
    assert_eq!(safari_sub, safari.to_string_lossy());
    assert!(!safari_sub.contains("llq") && !safari_sub.contains("liulanqi"));

    // Search Activity Monitor by `hdjsq` -> hits Activity Monitor, subtitle is ONLY clean path!
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::SearchChanged {
                query: "hdjsq".into(),
            },
        ))
        .expect("search hdjsq");
    let am_snap = kernel.snapshot();
    let am_rows = list_items(&am_snap);
    let am_row = am_rows
        .iter()
        .find(|r| r.common.id == format!("app:{}", activity.display()))
        .expect("Activity Monitor matched by pinyin hdjsq");
    let am_sub = am_row.subtitle.as_deref().unwrap_or("");
    assert_eq!(am_sub, activity.to_string_lossy());
    assert!(!am_sub.contains("hdjsq") && !am_sub.contains("huodongjianshiqi"));

    // Search system settings by pinyin `lanya` -> subtitle is clean Chinese, no `lanya ly`!
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::SearchChanged {
                query: "lanya".into(),
            },
        ))
        .expect("search lanya");
    let bt_snap = kernel.snapshot();
    let bt_rows = list_items(&bt_snap);
    let bt_row = bt_rows
        .iter()
        .find(|r| r.common.id == "settings:com.apple.BluetoothSettings")
        .expect("Bluetooth settings matched by pinyin lanya");
    let bt_sub = bt_row.subtitle.as_deref().unwrap_or("");
    assert!(!bt_sub.contains("lanya") && !bt_sub.contains(" ly"));

    // Search system command by pinyin `suoping` -> subtitle is clean Chinese, no `suoping sdpm`!
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::SearchChanged {
                query: "suoping".into(),
            },
        ))
        .expect("search suoping");
    let lock_snap = kernel.snapshot();
    let lock_rows = list_items(&lock_snap);
    let lock_row = lock_rows
        .iter()
        .find(|r| r.common.id == "system.lock_screen")
        .expect("LockScreen matched by pinyin suoping");
    let lock_sub = lock_row.subtitle.as_deref().unwrap_or("");
    assert!(!lock_sub.contains("suoping") && !lock_sub.contains("sdpm"));

    // [真机 P2-7] Fullwidth Chinese IME `～/` and `／` path navigation
    assert_eq!(normalize_path_navigation_query("～"), "~");
    assert_eq!(normalize_path_navigation_query("～/"), "~/");
    assert_eq!(normalize_path_navigation_query("～／"), "~/");
    assert_eq!(
        normalize_path_navigation_query("～／Documents／"),
        "~/Documents/"
    );
    assert_eq!(normalize_path_navigation_query("／tmp／demo"), "/tmp/demo");
    assert!(is_path_navigation_query("～"));
    assert!(is_path_navigation_query("～/"));
    assert!(is_path_navigation_query("～／"));
    assert!(is_path_navigation_query("／"));
    assert!(is_path_navigation_query("／tmp／"));
    assert!(!is_path_navigation_query("hello～world"));
    assert!(!is_path_navigation_query("100 ／ 2"));

    assert_eq!(parent_directory_query("～／docs／").as_deref(), Some("~/"));

    let browse_root = dir.path().join("fullwidth-dir");
    fs::create_dir_all(browse_root.join("sub")).expect("mkdir sub");
    fs::write(browse_root.join("hello.txt"), "hi").expect("write hello");
    let fullwidth_query = format!(
        "／{}／",
        browse_root
            .to_string_lossy()
            .trim_start_matches('/')
            .replace('/', "／")
    );
    assert!(is_path_navigation_query(&fullwidth_query));
    let browse = browse_directory_query(&fullwidth_query, 16).expect("fullwidth browse");
    let names: Vec<&str> = browse.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["sub", "hello.txt"]);
    let projected = directory_search_items(&browse.entries);
    assert_eq!(projected[0].source, "directory");
    assert_eq!(projected[1].source, "files:2");
    assert_eq!(Path::new(&browse.directory), browse_root);
}
