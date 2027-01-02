//! Wave M7-macOS-3B Alfred 6 P0 kernel algorithms, muscle memory, and dynamic command tests:
//! 1. Keyword Latching dual-state learning + SQLite (`catalog.sqlite`) persistence
//! 2. File Buffer Alfred 6 hotkey parity (`⌥↑` toggle, `⌥↓` add+advance, `⌥←` pop, `⌥→` batch, `⌥⌫` clear, `clear_after_action`, chip path metadata)
//! 3. Calculator precision (thousands display vs stripped copy, scientific functions, IEEE-754 tail fix)
//! 4. Spotlight `in` / `tags` / `alfred:ignore` + directory fuzzy/acronym filter, parent backspace, `previous` & `⌥⌘/`
//! 5. Clipboard `clear` (5m/15m/all w/ confirm + blob destroy), `⌘S` promote to persistent Snippet, unified dynamic placeholders
//! 6. Dynamic running apps (`quit`/`forcequit`/`hide`), dynamic volumes (`eject` w/ system/TM protection), new system commands & `spell`

use crate::{
    ActionKind, Calculator, KernelConfig, MountedVolume, PermissionChoice, PlaceholderContext,
    RecordingExecutor, RunningApp, Snippet, SparkflowKernel, StaticRunningAppsProvider,
    StaticSpotlightEntry, StaticSpotlightProvider, StaticVolumesProvider, SystemCommand,
    TargetPlatform, browse_directory_query, build_command_spec_for_platform,
    build_mdfind_predicate, expand_template, is_protected_volume, parent_directory_query,
};
use sparkflow_core_index::{BlobKind, BlobRef, ClipboardSourceFlags};
use sparkflow_ui_protocol::{
    Component, KeyboardMode, UiIntent, UiIntentKind, UiLimits, UiStateSnapshot, validate_snapshot,
};
use std::{
    fs,
    path::Path,
    sync::Arc,
    thread,
    time::{Duration, SystemTime},
};
use tempfile::tempdir;

fn list_row_ids(snapshot: &UiStateSnapshot) -> Vec<String> {
    snapshot
        .root
        .children
        .iter()
        .find(|node| node.id == "results")
        .map(|node| node.children.iter().map(|row| row.id.clone()).collect())
        .unwrap_or_default()
}

fn list_row_titles(snapshot: &UiStateSnapshot) -> Vec<String> {
    snapshot
        .root
        .children
        .iter()
        .find(|node| node.id == "results")
        .and_then(|node| match &node.component {
            Component::List(list) => Some(list.items.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

fn wait_for_app_indexed(kernel: &SparkflowKernel, needle: &str) {
    for _ in 0..200 {
        if kernel
            .search_engine()
            .snapshot()
            .items
            .iter()
            .any(|item| item.id.contains(needle))
        {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for app {needle} to be indexed");
}

#[test]
fn keyword_latching_persists_in_catalog_sqlite_and_resists_single_misclick() {
    let dir = tempdir().expect("tempdir");
    let apps_dir = dir.path().join("Applications");
    let safari_path = apps_dir.join("Safari.app");
    let slack_path = apps_dir.join("Slack.app");
    fs::create_dir_all(safari_path.join("Contents")).expect("safari");
    fs::create_dir_all(slack_path.join("Contents")).expect("slack");
    let safari_id = format!("app:{}", safari_path.display());
    let slack_id = format!("app:{}", slack_path.display());

    let data_dir = dir.path().join("data");
    {
        let mut config = KernelConfig::new(&data_dir);
        config.app_roots = vec![apps_dir.clone()];
        let kernel = SparkflowKernel::open(config).expect("open 1");
        wait_for_app_indexed(&kernel, "Slack.app");

        // 1st click on Slack for query "s" -> Weak(Slack), pins Slack to #1
        kernel
            .dispatch(UiIntent::new(
                1,
                UiIntentKind::SearchChanged { query: "s".into() },
            ))
            .expect("search s");
        kernel
            .dispatch(UiIntent::new(
                2,
                UiIntentKind::Execute {
                    workflow_id: slack_id.clone(),
                },
            ))
            .expect("select slack 1");
        let l1 = kernel.keyword_latch("s").expect("weak latch");
        assert_eq!(l1.item_id, slack_id);
        assert!(!l1.strong);

        kernel
            .dispatch(UiIntent::new(
                3,
                UiIntentKind::SearchChanged { query: "s".into() },
            ))
            .expect("re-search s");
        assert_eq!(list_row_ids(&kernel.snapshot()).first(), Some(&slack_id));

        // 2nd click on Slack -> Strong(Slack)
        kernel
            .dispatch(UiIntent::new(
                4,
                UiIntentKind::Execute {
                    workflow_id: slack_id.clone(),
                },
            ))
            .expect("select slack 2");
        let l2 = kernel.keyword_latch("s").expect("strong latch");
        assert_eq!(l2.item_id, slack_id);
        assert!(l2.strong);

        // Single accidental misclick on Safari -> demotes Slack to Weak, Slack STILL #1!
        kernel
            .dispatch(UiIntent::new(
                5,
                UiIntentKind::Execute {
                    workflow_id: safari_id.clone(),
                },
            ))
            .expect("misclick safari");
        let l3 = kernel.keyword_latch("s").expect("demoted latch");
        assert_eq!(l3.item_id, slack_id);
        assert!(!l3.strong);
        kernel
            .dispatch(UiIntent::new(
                6,
                UiIntentKind::SearchChanged { query: "s".into() },
            ))
            .expect("re-search after misclick");
        assert_eq!(
            list_row_ids(&kernel.snapshot()).first(),
            Some(&slack_id),
            "single misclick must not steal rank #1 from Strong latched app"
        );
    }

    // Reopen kernel from disk: Weak(Slack) latch survives via catalog.sqlite (`kind = 'latch'`),
    // and a 2nd consecutive click on Safari now switches the latch to Weak(Safari).
    let mut config2 = KernelConfig::new(&data_dir);
    config2.app_roots = vec![apps_dir];
    let kernel2 = SparkflowKernel::open(config2).expect("open 2");
    wait_for_app_indexed(&kernel2, "Slack.app");

    let persisted = kernel2.keyword_latch("s").expect("persisted latch");
    assert_eq!(persisted.item_id, slack_id);
    assert!(!persisted.strong);

    kernel2
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged { query: "s".into() },
        ))
        .expect("search after restart");
    assert_eq!(list_row_ids(&kernel2.snapshot()).first(), Some(&slack_id));

    kernel2
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::Execute {
                workflow_id: safari_id.clone(),
            },
        ))
        .expect("2nd consecutive click on safari switches lock");
    let switched = kernel2.keyword_latch("s").expect("switched latch");
    assert_eq!(switched.item_id, safari_id);
    assert!(!switched.strong);
    kernel2
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::SearchChanged { query: "s".into() },
        ))
        .expect("search after switch");
    assert_eq!(list_row_ids(&kernel2.snapshot()).first(), Some(&safari_id));
}

#[test]
fn file_buffer_alfred6_hotkeys_toggle_add_advance_pop_and_project_chip_paths() {
    let dir = tempdir().expect("tempdir");
    let docs = dir.path().join("docs");
    fs::create_dir_all(&docs).expect("mkdir");
    for name in ["a.txt", "b.txt", "c.txt"] {
        fs::write(docs.join(name), name).expect("write");
    }

    let recorder = Arc::new(RecordingExecutor::new());
    let mut config = KernelConfig::new(dir.path().join("data"));
    config.app_roots = Vec::new();
    let kernel = SparkflowKernel::open_with_executor(config, recorder).expect("open");

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: format!("{}/", docs.display()),
            },
        ))
        .expect("browse");
    assert_eq!(
        list_row_titles(&kernel.snapshot()),
        vec!["a.txt", "b.txt", "c.txt"]
    );

    // `alt+down` stages a.txt and auto-advances selection to index 1 (b.txt)
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "alt+down".into(),
            },
        ))
        .expect("alt+down 1");
    assert_eq!(kernel.snapshot().keyboard.selected_index, 1);
    assert_eq!(kernel.file_buffer_paths().len(), 1);

    // 2nd `alt+down` stages b.txt and auto-advances selection to index 2 (c.txt)
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: "alt+down".into(),
            },
        ))
        .expect("alt+down 2");
    assert_eq!(kernel.snapshot().keyboard.selected_index, 2);
    assert_eq!(kernel.file_buffer_paths().len(), 2);

    // `alt+up` toggles c.txt IN, then a 2nd `alt+up` toggles c.txt OUT
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "alt+up".into(),
            },
        ))
        .expect("toggle in c");
    assert_eq!(kernel.file_buffer_paths().len(), 3);
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::KeyPress {
                key: "alt+up".into(),
            },
        ))
        .expect("toggle out c");
    assert_eq!(kernel.file_buffer_paths().len(), 2);

    // Verify `file-buffer-chip` carries exact ordered file path children for 32x32 icon strip
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &UiLimits::default()).expect("valid snapshot");
    let chip = snap
        .root
        .children
        .iter()
        .find(|n| n.id == "file-buffer-chip")
        .expect("buffer chip");
    assert_eq!(chip.children.len(), 2);
    let projected_paths: Vec<String> = chip
        .children
        .iter()
        .filter_map(|child| match &child.component {
            Component::Chip(c) => Some(c.text.clone()),
            _ => None,
        })
        .collect();
    assert!(projected_paths[0].ends_with("a.txt"));
    assert!(projected_paths[1].ends_with("b.txt"));

    // `alt+left` LIFO pops b.txt, leaving only a.txt
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "alt+left".into(),
            },
        ))
        .expect("lifo pop");
    let remaining = kernel.file_buffer_paths();
    assert_eq!(remaining.len(), 1);
    assert!(remaining[0].ends_with("a.txt"));
}

#[test]
fn calculator_formats_thousands_strips_on_copy_supports_scientific_and_fixes_float_tail() {
    // 1. IEEE-754 binary float tail elimination across scales
    assert_eq!(
        Calculator.evaluate("0.1 + 0.2").expect("0.1+0.2").display,
        "0.3"
    );
    assert_eq!(
        Calculator.evaluate("0.3 - 0.1").expect("0.3-0.1").display,
        "0.2"
    );
    assert_eq!(
        Calculator
            .evaluate("1000000.1 + 0.2")
            .expect("large float")
            .display,
        "1000000.3"
    );
    assert_eq!(
        Calculator.evaluate("sin(pi)").expect("sin(pi)").display,
        "0"
    );

    // 2. Scientific functions & constants & thousands input
    assert_eq!(
        Calculator
            .evaluate("1,000 * 24")
            .expect("comma mul")
            .display,
        "24000"
    );
    assert_eq!(
        Calculator
            .evaluate("1,000 * 24")
            .expect("comma mul")
            .formatted_display(),
        "24,000"
    );
    assert!((Calculator.evaluate("sin(pi / 2)").unwrap().value - 1.0).abs() < 1e-12);
    assert!((Calculator.evaluate("cos(0)").unwrap().value - 1.0).abs() < 1e-12);
    assert!((Calculator.evaluate("tan(0)").unwrap().value).abs() < 1e-12);
    assert!((Calculator.evaluate("asin(1) - pi / 2").unwrap().value).abs() < 1e-12);
    assert!((Calculator.evaluate("acos(1)").unwrap().value).abs() < 1e-12);
    assert!((Calculator.evaluate("atan(0)").unwrap().value).abs() < 1e-12);
    assert!((Calculator.evaluate("sinh(0)").unwrap().value).abs() < 1e-12);
    assert!((Calculator.evaluate("cosh(0) - 1").unwrap().value).abs() < 1e-12);
    assert!((Calculator.evaluate("tanh(0)").unwrap().value).abs() < 1e-12);
    assert!((Calculator.evaluate("ln(e) - 1").unwrap().value).abs() < 1e-12);
    assert_eq!(Calculator.evaluate("log(1000)").unwrap().display, "3");
    assert_eq!(Calculator.evaluate("log2(1024)").unwrap().display, "10");
    assert!((Calculator.evaluate("exp(1) - e").unwrap().value).abs() < 1e-12);
    assert_eq!(Calculator.evaluate("floor(3.9)").unwrap().display, "3");
    assert_eq!(Calculator.evaluate("ceil(3.1)").unwrap().display, "4");
    assert_eq!(
        Calculator
            .evaluate("min(1,000, 2,000, 500)")
            .unwrap()
            .display,
        "500"
    );
    assert_eq!(Calculator.evaluate("min(100,200)").unwrap().display, "100");
    assert_eq!(Calculator.evaluate("max(3, 9, 4)").unwrap().display, "9");

    // 3. Kernel list displays `1,234,567.89`, while Enter AND Cmd+C copy `"1234567.89"` (no commas)
    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());
    let mut config = KernelConfig::new(dir.path());
    config.app_roots = Vec::new();
    let kernel = SparkflowKernel::open_with_executor(config, recorder.clone()).expect("open");

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "1,234,567.89 + 0".into(),
            },
        ))
        .expect("calc search");
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &UiLimits::default()).expect("valid calc snapshot");
    assert_eq!(
        list_row_titles(&snap).first().map(String::as_str),
        Some("= 1,234,567.89")
    );

    // Cmd+C copies stripped value keeping panel open
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "cmd+c".into(),
            },
        ))
        .expect("cmd+c copy");
    assert!(matches!(
        recorder.requests().last().map(|r| &r.kind),
        Some(ActionKind::CopyText { text, .. }) if text == "1234567.89"
    ));

    // Enter also copies stripped value without commas
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter copy");
    assert!(matches!(
        recorder.requests().last().map(|r| &r.kind),
        Some(ActionKind::CopyText { text, .. }) if text == "1234567.89"
    ));
}

#[test]
fn spotlight_in_tags_ignore_and_directory_fuzzy_parent_previous_work() {
    // 1. Parameterized mdfind predicates include text content, multi-tag AND, and ignore guards
    let in_pred = build_mdfind_predicate(crate::FileSearchMode::In, "quarterly'report")
        .expect("in predicate");
    assert!(in_pred.contains("kMDItemTextContent == '*quarterly\\'report*'cd"));
    assert!(in_pred.contains("alfred:ignore"));
    assert!(in_pred.contains("sparkflow:ignore"));

    let tags_pred =
        build_mdfind_predicate(crate::FileSearchMode::Tags, "Work Urgent").expect("tags predicate");
    assert!(tags_pred.contains("kMDItemUserTags == 'Work'cd && kMDItemUserTags == 'Urgent'cd"));
    assert!(tags_pred.contains("alfred:ignore"));

    // 2. End-to-end Spotlight `in` & `tags` + ignore exclusion
    let dir = tempdir().expect("tempdir");
    let provider = Arc::new(StaticSpotlightProvider::with_entries(vec![
        StaticSpotlightEntry::new("/tmp/roadmap.md")
            .with_text_content("Sparkflow Q4 launch checklist")
            .with_tags(["Work", "Urgent"]),
        StaticSpotlightEntry::new("/tmp/secret.md")
            .with_text_content("Sparkflow Q4 launch checklist")
            .with_tags(["Work", "Urgent"])
            .with_comment("alfred:ignore"),
        StaticSpotlightEntry::new("/tmp/hidden.md")
            .with_text_content("Sparkflow Q4 launch checklist")
            .with_tags(["Work", "Urgent", "sparkflow:ignore"]),
        StaticSpotlightEntry::new("/tmp/partial.md").with_tags(["Work"]),
    ]));
    let mut config = KernelConfig::new(dir.path().join("data")).with_spotlight_provider(provider);
    config.app_roots = Vec::new();
    let kernel = SparkflowKernel::open(config).expect("open");

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "in launch checklist".into(),
            },
        ))
        .expect("in search");
    assert_eq!(
        list_row_ids(&kernel.snapshot()),
        vec!["file:/tmp/roadmap.md"]
    );

    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::SearchChanged {
                query: "tags Work Urgent".into(),
            },
        ))
        .expect("tags search");
    assert_eq!(
        list_row_ids(&kernel.snapshot()),
        vec!["file:/tmp/roadmap.md"]
    );

    // 3. Directory fuzzy/substring/acronym filter + parent backspace + `previous` & `⌥⌘/`
    let root_dir = dir.path().join("workspace");
    let sub_dir = root_dir.join("projects");
    fs::create_dir_all(&sub_dir).expect("mkdir sub");
    fs::write(sub_dir.join("SparkflowRoadmap.md"), "roadmap").expect("write");
    fs::write(sub_dir.join("notes_archive.txt"), "archive").expect("write");
    fs::write(sub_dir.join("会议纪要.md"), "meeting").expect("write");

    // Substring filter ("arch") matches `notes_archive.txt`
    let sub_res = browse_directory_query(&format!("{}/arch", sub_dir.display()), 16).expect("sub");
    assert_eq!(sub_res.entries.len(), 1);
    assert_eq!(sub_res.entries[0].name, "notes_archive.txt");

    // CamelCase acronym filter ("sr") matches `SparkflowRoadmap.md`
    let acr_res = browse_directory_query(&format!("{}/sr", sub_dir.display()), 16).expect("acr");
    assert_eq!(acr_res.entries[0].name, "SparkflowRoadmap.md");

    // Pinyin initials filter ("hyjy") matches `会议纪要.md`
    let py_res = browse_directory_query(&format!("{}/hyjy", sub_dir.display()), 16).expect("py");
    assert_eq!(py_res.entries[0].name, "会议纪要.md");

    // Parent directory helper on trailing slash
    assert_eq!(
        parent_directory_query("/Users/alice/docs/").as_deref(),
        Some("/Users/alice/")
    );
    assert_eq!(parent_directory_query("/Users/").as_deref(), Some("/"));
    assert_eq!(parent_directory_query("/"), None);
    assert_eq!(parent_directory_query("~/docs/").as_deref(), Some("~/"));
    assert_eq!(parent_directory_query("/Users/alice/doc"), None);

    // Live kernel browse -> Backspace steps to parent -> `previous` & `alt+cmd+/` return
    let sub_query = format!("{}/", sub_dir.display());
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::SearchChanged {
                query: sub_query.clone(),
            },
        ))
        .expect("browse sub");
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "Backspace".into(),
            },
        ))
        .expect("backspace to parent");
    assert_eq!(
        kernel.snapshot().keyboard.search_query,
        format!("{}/", root_dir.display())
    );

    // Navigate back into sub_dir, clear search, then jump back via `previous` & `alt+cmd+/`
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::SearchChanged {
                query: sub_query.clone(),
            },
        ))
        .expect("browse sub again");
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::SearchChanged {
                query: "previous".into(),
            },
        ))
        .expect("search previous");
    assert!(
        list_row_ids(&kernel.snapshot())
            .first()
            .is_some_and(|id| id.starts_with("dir:previous:"))
    );
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter previous");
    assert_eq!(kernel.snapshot().keyboard.search_query, sub_query);

    kernel
        .dispatch(UiIntent::new(
            8,
            UiIntentKind::SearchChanged {
                query: String::new(),
            },
        ))
        .expect("clear");
    kernel
        .dispatch(UiIntent::new(
            9,
            UiIntentKind::KeyPress {
                key: "alt+cmd+/".into(),
            },
        ))
        .expect("alt+cmd+/ jump back");
    assert_eq!(kernel.snapshot().keyboard.search_query, sub_query);
}

#[test]
fn clipboard_clear_cmd_s_snippet_and_unified_placeholders_work_end_to_end() {
    // 1. Unified dynamic placeholder engine (deterministic clock + seed)
    let base_ts = 1_769_860_800_u64; // 2026-01-31 12:00:00 UTC
    let history = vec![
        "  café Résumé!!  ".to_owned(),
        "second item".to_owned(),
        "third-item".to_owned(),
    ];
    let snippets = vec![
        Snippet {
            id: "s-sig".into(),
            keyword: "sig".into(),
            group: "test".into(),
            template: "Best regards, {snippet:name}".into(),
        },
        Snippet {
            id: "s-name".into(),
            keyword: "name".into(),
            group: "test".into(),
            template: "Alice".into(),
        },
        Snippet {
            id: "cyc-a".into(),
            keyword: "cyc_a".into(),
            group: "test".into(),
            template: "A({snippet:cyc_b})".into(),
        },
        Snippet {
            id: "cyc-b".into(),
            keyword: "cyc_b".into(),
            group: "test".into(),
            template: "B({snippet:cyc_a})".into(),
        },
    ];
    let ctx = PlaceholderContext {
        now_secs: base_ts,
        tz_offset_secs: 0,
        clipboard_history: &history,
        cursor_value: None,
        snippets: &snippets,
        rng_seed: Some(42),
    };

    assert_eq!(expand_template("{date}", &ctx).text, "2026-01-31");
    assert_eq!(expand_template("{time}", &ctx).text, "12:00:00");
    assert_eq!(
        expand_template("{datetime}", &ctx).text,
        "2026-01-31 12:00:00"
    );
    assert_eq!(expand_template("{isodate}", &ctx).text, "2026-01-31");
    assert_eq!(expand_template("{isotime}", &ctx).text, "12:00:00Z");
    assert_eq!(
        expand_template("{isodatetime}", &ctx).text,
        "2026-01-31T12:00:00Z"
    );

    // Date arithmetic including month-end clamping (`2026-01-31 +1M` -> `2026-02-28`)
    assert_eq!(expand_template("{date +1d}", &ctx).text, "2026-02-01");
    assert_eq!(expand_template("{date -7d}", &ctx).text, "2026-01-24");
    assert_eq!(expand_template("{date +1M}", &ctx).text, "2026-02-28");
    assert_eq!(expand_template("{date +1y}", &ctx).text, "2027-01-31");

    // Clipboard indexing + all 7 chained modifiers
    assert_eq!(
        expand_template(
            "{clipboard.trim.stripdiacritics.stripnonalphanumeric.lowercase}",
            &ctx
        )
        .text,
        "caferesume"
    );
    assert_eq!(
        expand_template("{clipboard:1.capitals}", &ctx).text,
        "Second Item"
    );
    assert_eq!(
        expand_template("{clipboard:2.uppercase.reverse}", &ctx).text,
        "METI-DRIHT"
    );

    // Random generators
    let uuid = expand_template("{random:UUID}", &ctx).text;
    assert_eq!(uuid.len(), 36);
    assert_eq!(&uuid[14..15], "4");
    let num: i64 = expand_template("{random:1..100}", &ctx)
        .text
        .parse()
        .expect("random int");
    assert!((1..=100).contains(&num));
    let choice = expand_template("{random:alpha,beta,gamma}", &ctx).text;
    assert!(["alpha", "beta", "gamma"].contains(&choice.as_str()));

    // Cursor tracking
    let cur = expand_template("Hello {cursor}!", &ctx);
    assert_eq!(cur.text, "Hello !");
    assert_eq!(cur.cursor_offset, 6);

    // Nested snippet expansion + immediate visited-stack cycle guard (`CARBON-P1-5`)
    assert_eq!(
        expand_template("{snippet:sig.uppercase}", &ctx).text,
        "BEST REGARDS, ALICE"
    );
    let cyc = expand_template("{snippet:cyc_a}", &ctx);
    assert_eq!(cyc.text, "A(B())");

    // 2. End-to-end `clear` command (5m + all with PermissionConfirm + blob destruction)
    // and Smart Clipboard `cmd+s` snippet promotion + persistence across kernel restart
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let now = SystemTime::now();
    let old_time = now - Duration::from_secs(3600);
    let recent_time = now - Duration::from_secs(60);

    let (old_id, recent_id, old_exp, recent_exp) = {
        let mut config = KernelConfig::new(&data_dir);
        config.app_roots = Vec::new();
        let kernel = SparkflowKernel::open(config).expect("open");

        let crate::ClipboardOutcome::Stored(old_rec) = kernel
            .clipboard()
            .capture_text_at(
                "Notes",
                "old note payload",
                ClipboardSourceFlags::default(),
                old_time,
            )
            .expect("store old")
        else {
            panic!("expected old stored");
        };
        let crate::ClipboardOutcome::Stored(rec_rec) = kernel
            .clipboard()
            .capture_text_at(
                "Notes",
                "recent snippet candidate",
                ClipboardSourceFlags::default(),
                recent_time,
            )
            .expect("store recent")
        else {
            panic!("expected recent stored");
        };

        // Open Smart Clipboard and press `cmd+s` to promote recent item to persistent Snippet
        kernel
            .dispatch(UiIntent::new(
                1,
                UiIntentKind::KeyPress {
                    key: "cmd+shift+v".into(),
                },
            ))
            .expect("open smart clipboard");
        kernel
            .dispatch(UiIntent::new(
                2,
                UiIntentKind::KeyPress {
                    key: "cmd+s".into(),
                },
            ))
            .expect("promote snippet");
        assert!(
            kernel
                .snippets()
                .expect("snippets")
                .all()
                .iter()
                .any(|s| s.template == "recent snippet candidate")
        );

        // Exit Smart Clipboard and run `clear` -> `clipboard:clear:5m` deletes only recent item + blob
        kernel
            .dispatch(UiIntent::new(3, UiIntentKind::Dismiss))
            .expect("dismiss");
        kernel
            .dispatch(UiIntent::new(
                4,
                UiIntentKind::SearchChanged {
                    query: "clear".into(),
                },
            ))
            .expect("clear mode");
        assert_eq!(
            list_row_ids(&kernel.snapshot()),
            vec![
                "clipboard:clear:5m",
                "clipboard:clear:15m",
                "clipboard:clear:all"
            ]
        );
        // `clipboard:clear:5m` MUST enter 4-button PermissionConfirm (`CARBON-P1-6`)
        kernel
            .dispatch(UiIntent::new(
                5,
                UiIntentKind::KeyPress {
                    key: "Enter".into(),
                },
            ))
            .expect("clear 5m enters confirm");
        assert_eq!(
            kernel.snapshot().keyboard.mode,
            KeyboardMode::PermissionConfirm
        );
        assert_eq!(
            kernel
                .clipboard()
                .paste_plain_text(&rec_rec.id)
                .expect("still present pre-confirm"),
            "recent snippet candidate"
        );
        kernel
            .confirm_pending(6, PermissionChoice::AllowOnce)
            .expect("confirm clear 5m");
        assert!(kernel.clipboard().paste_plain_text(&rec_rec.id).is_err());
        assert_eq!(
            kernel
                .clipboard()
                .paste_plain_text(&old_rec.id)
                .expect("old survives 5m clear"),
            "old note payload"
        );

        // `clipboard:clear:all` MUST enter PermissionConfirm and destroy remaining blob on confirm
        kernel
            .dispatch(UiIntent::new(
                7,
                UiIntentKind::Execute {
                    workflow_id: "clipboard:clear:all".into(),
                },
            ))
            .expect("clear all confirm");
        assert_eq!(
            kernel.snapshot().keyboard.mode,
            KeyboardMode::PermissionConfirm
        );
        assert_eq!(
            kernel
                .clipboard()
                .paste_plain_text(&old_rec.id)
                .expect("still present pre-confirm"),
            "old note payload"
        );
        kernel
            .confirm_pending(8, PermissionChoice::AllowOnce)
            .expect("confirm clear all");
        assert!(kernel.clipboard().paste_plain_text(&old_rec.id).is_err());
        assert!(
            kernel
                .blob_store()
                .get(&BlobRef {
                    id: old_rec.id.clone(),
                    kind: BlobKind::Original,
                    expires_at: Some(old_rec.expires_at),
                })
                .is_err()
        );
        (
            old_rec.id,
            rec_rec.id,
            old_rec.expires_at,
            rec_rec.expires_at,
        )
    };

    // Reopen kernel: promoted snippet survives via catalog.sqlite and cleared blobs stay gone
    let mut config2 = KernelConfig::new(&data_dir);
    config2.app_roots = Vec::new();
    let kernel2 = SparkflowKernel::open(config2).expect("reopen");
    assert!(
        kernel2
            .snippets()
            .expect("snippets after restart")
            .all()
            .iter()
            .any(|s| s.template == "recent snippet candidate")
    );
    assert!(
        kernel2
            .blob_store()
            .get(&BlobRef {
                id: recent_id,
                kind: BlobKind::Original,
                expires_at: Some(recent_exp),
            })
            .is_err()
    );
    assert!(
        kernel2
            .blob_store()
            .get(&BlobRef {
                id: old_id,
                kind: BlobKind::Original,
                expires_at: Some(old_exp),
            })
            .is_err()
    );
}

#[test]
fn dynamic_quit_forcequit_hide_eject_new_system_commands_and_spell_work() {
    // 1. Verify protected system & Time Machine volumes are never ejectable
    assert!(is_protected_volume(
        "Macintosh HD",
        Path::new("/Volumes/Macintosh HD")
    ));
    assert!(is_protected_volume(
        "Macintosh HD - Data",
        Path::new("/Volumes/Macintosh HD - Data")
    ));
    assert!(is_protected_volume(
        "Time Machine Backups",
        Path::new("/Volumes/Time Machine Backups")
    ));
    assert!(!is_protected_volume(
        "USB_DRIVE",
        Path::new("/Volumes/USB_DRIVE")
    ));

    // 2. Verify all 5 new SystemCommand variants and QuitAll Irreversible classification
    assert_eq!(SystemCommand::all().len(), 18);
    assert_eq!(
        SystemCommand::QuitAll.effect(),
        crate::EffectLevel::Irreversible
    );
    assert_eq!(
        SystemCommand::OpenTrash.effect(),
        crate::EffectLevel::Reversible
    );
    assert_eq!(
        SystemCommand::SleepDisplays.effect(),
        crate::EffectLevel::Reversible
    );
    assert_eq!(
        SystemCommand::VolumeUp.effect(),
        crate::EffectLevel::Reversible
    );
    assert_eq!(
        SystemCommand::VolumeDown.effect(),
        crate::EffectLevel::Reversible
    );

    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());
    let apps_provider = Arc::new(StaticRunningAppsProvider::new(vec![
        RunningApp::new("Safari"),
        RunningApp::new("Notes"),
    ]));
    let volumes_provider = Arc::new(StaticVolumesProvider::new(vec![
        MountedVolume::new("Macintosh HD", "/Volumes/Macintosh HD"),
        MountedVolume::new("Time Machine", "/Volumes/Time Machine"),
        MountedVolume::new("WorkSSD", "/Volumes/WorkSSD"),
    ]));
    let mut config = KernelConfig::new(dir.path())
        .with_running_apps_provider(apps_provider)
        .with_volumes_provider(volumes_provider);
    config.app_roots = Vec::new();
    let kernel = SparkflowKernel::open_with_executor(config, recorder.clone()).expect("open");

    // 3. `quit saf` -> executes parameterized QuitApp { force: false }
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "quit saf".into(),
            },
        ))
        .expect("quit search");
    assert_eq!(list_row_ids(&kernel.snapshot()), vec!["app:quit:Safari"]);
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("quit enter");
    assert_eq!(
        recorder.requests().last().map(|r| &r.kind),
        Some(&ActionKind::QuitApp {
            name: "Safari".into(),
            force: false
        })
    );

    // 4. `forcequit notes` -> MUST enter PermissionConfirm before killing!
    let count_before_fq = recorder.len();
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::SearchChanged {
                query: "forcequit notes".into(),
            },
        ))
        .expect("forcequit search");
    assert_eq!(
        list_row_ids(&kernel.snapshot()),
        vec!["app:forcequit:Notes"]
    );
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("forcequit enter");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        KeyboardMode::PermissionConfirm
    );
    assert_eq!(recorder.len(), count_before_fq);
    kernel
        .confirm_pending(5, PermissionChoice::AllowOnce)
        .expect("confirm forcequit");
    let fq_req = recorder.requests().last().expect("recorded fq").clone();
    assert_eq!(
        fq_req.kind,
        ActionKind::QuitApp {
            name: "Notes".into(),
            force: true
        }
    );
    let fq_spec = build_command_spec_for_platform(&fq_req, TargetPlatform::MacOs)
        .expect("spec")
        .expect("some");
    assert_eq!(fq_spec.program, "/usr/bin/killall");
    assert_eq!(fq_spec.args, vec!["-9", "--", "Notes"]);

    // 5. `hide saf` -> executes HideApp
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::SearchChanged {
                query: "hide saf".into(),
            },
        ))
        .expect("hide search");
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("hide enter");
    assert_eq!(
        recorder.requests().last().map(|r| &r.kind),
        Some(&ActionKind::HideApp {
            name: "Safari".into()
        })
    );

    // 6. `eject ` lists ONLY WorkSSD (protects Macintosh HD & Time Machine), and direct eject of Macintosh HD fails closed!
    kernel
        .dispatch(UiIntent::new(
            8,
            UiIntentKind::SearchChanged {
                query: "eject ".into(),
            },
        ))
        .expect("eject search");
    assert_eq!(
        list_row_ids(&kernel.snapshot()),
        vec!["volume:eject:/Volumes/WorkSSD"]
    );
    kernel
        .dispatch(UiIntent::new(
            9,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("eject enter");
    let ej_req = recorder.requests().last().expect("recorded eject").clone();
    assert_eq!(
        ej_req.kind,
        ActionKind::EjectVolume {
            path: "/Volumes/WorkSSD".into()
        }
    );
    let ej_spec = build_command_spec_for_platform(&ej_req, TargetPlatform::MacOs)
        .expect("spec")
        .expect("some");
    assert_eq!(ej_spec.program, "/usr/sbin/diskutil");
    assert_eq!(ej_spec.args, vec!["eject", "/Volumes/WorkSSD"]);

    assert!(
        kernel
            .dispatch(UiIntent::new(
                10,
                UiIntentKind::Execute {
                    workflow_id: "volume:eject:/Volumes/Macintosh HD".into(),
                },
            ))
            .is_err(),
        "direct eject of Macintosh HD must fail closed"
    );

    // 7. `quitall` MUST enter PermissionConfirm
    kernel
        .dispatch(UiIntent::new(
            11,
            UiIntentKind::Execute {
                workflow_id: "system.quit_all".into(),
            },
        ))
        .expect("quitall confirm");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        KeyboardMode::PermissionConfirm
    );
    kernel
        .confirm_pending(12, PermissionChoice::Reject)
        .expect("reject quitall");

    // 8. `spell recieve` suggests `receive` and Enter copies it
    kernel
        .dispatch(UiIntent::new(
            13,
            UiIntentKind::SearchChanged {
                query: "spell recieve".into(),
            },
        ))
        .expect("spell search");
    assert_eq!(
        list_row_ids(&kernel.snapshot()).first().map(String::as_str),
        Some("spell:copy:receive")
    );
    kernel
        .dispatch(UiIntent::new(
            14,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("copy spelling");
    assert!(matches!(
        recorder.requests().last().map(|r| &r.kind),
        Some(ActionKind::CopyText { text, .. }) if text == "receive"
    ));
}
