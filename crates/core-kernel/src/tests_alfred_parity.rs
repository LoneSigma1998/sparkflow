//! Comprehensive tests for Wave M7-macOS-1 Track B (Alfred 6 macOS core parity):
//! 1. macOS app discovery, localization (.strings UTF-8/UTF-16BE/UTF-16LE + Info.plist + 64 KiB cap), and bilingual/Pinyin aliases
//! 2. Alfred Spotlight live file search (`'`, `open `, `find `) with mock provider, ranking, 2s TTL cache, and fail-closed sanitization
//! 3. Enhanced calculator (hex/bin, percentages, length/weight/temp/data/time unit conversions)
//! 4. Alfred macOS system commands (ScreenSaver/Restart/Shutdown/Logout/EjectAll/HideAll + irreversible confirmation + parameterized argv)
//! 5. Bounded 64-path FileBuffer (`⌥↑`/`⌥↓`/`⌥⌫`/`⌥→`), `Component::Chip` left-column status, batch confirmation, and type-to-filter Universal Actions
//! 6. Pluggable native dictionary mode (`define <word>` / `d <word>`)

use crate::{
    ActionKind, ActionRequest, Calculator, CalculatorError, EffectLevel, ExecutionEffect,
    FileSearchMode, KernelConfig, MultiFileBuffer, PermissionChoice, RecordingExecutor,
    SparkflowKernel, SpotlightEngine, StaticSpotlightProvider, SystemCommand, TargetPlatform,
    app_search_items, build_command_spec_for_platform, default_app_roots, escape_mdfind_literal,
    evaluate, filter_contextual_actions, parse_dot_strings_name, parse_spotlight_query,
    read_bundle_localized_name, sanitize_spotlight_query, scan_app_bundles,
};
use sparkflow_ui_protocol::{
    Component, KeyboardMode, UiIntent, UiIntentKind, UiLimits, validate_snapshot,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};
use tempfile::tempdir;

fn list_row_titles(snapshot: &sparkflow_ui_protocol::UiStateSnapshot) -> Vec<String> {
    snapshot
        .root
        .children
        .iter()
        .find(|n| n.id == "results")
        .and_then(|n| match &n.component {
            Component::List(list) => Some(list.items.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

fn list_row_ids(snapshot: &sparkflow_ui_protocol::UiStateSnapshot) -> Vec<String> {
    snapshot
        .root
        .children
        .iter()
        .find(|n| n.id == "results")
        .map(|n| n.children.iter().map(|c| c.id.clone()).collect())
        .unwrap_or_default()
}

fn wait_for_app_indexed(kernel: &SparkflowKernel, expected_id_fragment: &str) {
    for _ in 0..200 {
        let snap = kernel.search_engine().snapshot();
        if snap
            .items
            .iter()
            .any(|item| item.id.contains(expected_id_fragment))
        {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for background app discovery of {expected_id_fragment}");
}

fn encode_utf16(text: &str, big_endian: bool) -> Vec<u8> {
    let mut out = if big_endian {
        vec![0xFE, 0xFF]
    } else {
        vec![0xFF, 0xFE]
    };
    for unit in text.encode_utf16() {
        let bytes = if big_endian {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        };
        out.extend_from_slice(&bytes);
    }
    out
}

#[test]
fn default_app_roots_include_coreservices_finder_and_exclude_legacy_preference_panes() {
    let roots = default_app_roots();
    assert!(roots.contains(&PathBuf::from("/Applications")));
    assert!(roots.contains(&PathBuf::from("/System/Applications")));
    assert!(roots.contains(&PathBuf::from("/System/Library/CoreServices/Finder.app")));
    assert!(!roots.contains(&PathBuf::from("/System/Library/PreferencePanes")));
}

#[test]
fn app_localization_parses_utf8_utf16be_utf16le_xml_and_enforces_64kib_cap() {
    let dir = tempdir().expect("tempdir");

    // 1. UTF-8 zh_CN.lproj/InfoPlist.strings
    let app_utf8 = dir.path().join("CustomNote.app");
    fs::create_dir_all(app_utf8.join("Contents/Resources/zh_CN.lproj")).expect("mkdir");
    fs::write(
        app_utf8.join("Contents/Resources/zh_CN.lproj/InfoPlist.strings"),
        "/* comment */\n\"CFBundleDisplayName\" = \"超级笔记\";\n",
    )
    .expect("write utf8");
    assert_eq!(
        read_bundle_localized_name(&app_utf8).as_deref(),
        Some("超级笔记")
    );

    // 2. UTF-16BE zh-Hans.lproj/InfoPlist.strings
    let app_be = dir.path().join("CloudDisk.app");
    fs::create_dir_all(app_be.join("Contents/Resources/zh-Hans.lproj")).expect("mkdir");
    fs::write(
        app_be.join("Contents/Resources/zh-Hans.lproj/InfoPlist.strings"),
        encode_utf16("\"CFBundleDisplayName\" = \"云端网盘\";\n", true),
    )
    .expect("write utf16be");
    assert_eq!(
        read_bundle_localized_name(&app_be).as_deref(),
        Some("云端网盘")
    );

    // 3. UTF-16LE zh_CN.lproj/InfoPlist.strings
    let app_le = dir.path().join("PhotoLab.app");
    fs::create_dir_all(app_le.join("Contents/Resources/zh_CN.lproj")).expect("mkdir");
    fs::write(
        app_le.join("Contents/Resources/zh_CN.lproj/InfoPlist.strings"),
        encode_utf16("CFBundleName = \"相册工坊\";\n", false),
    )
    .expect("write utf16le");
    assert_eq!(
        read_bundle_localized_name(&app_le).as_deref(),
        Some("相册工坊")
    );

    // 4. XML Info.plist fallback
    let app_xml = dir.path().join("XmlTool.app");
    fs::create_dir_all(app_xml.join("Contents")).expect("mkdir");
    fs::write(
        app_xml.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key>
  <string>开发工具箱</string>
</dict></plist>"#,
    )
    .expect("write xml plist");
    assert_eq!(
        read_bundle_localized_name(&app_xml).as_deref(),
        Some("开发工具箱")
    );

    // 5. Strict 64 KiB cap rejects oversized .strings file safely
    let app_big = dir.path().join("Oversized.app");
    fs::create_dir_all(app_big.join("Contents/Resources/zh_CN.lproj")).expect("mkdir");
    let mut big_payload = "\"CFBundleDisplayName\" = \"不应该读取\";\n".to_owned();
    big_payload.push_str(&" ".repeat(65_600));
    fs::write(
        app_big.join("Contents/Resources/zh_CN.lproj/InfoPlist.strings"),
        big_payload,
    )
    .expect("write oversized");
    assert_eq!(read_bundle_localized_name(&app_big), None);

    // Direct .strings unicode escape test
    assert_eq!(
        parse_dot_strings_name("\"CFBundleDisplayName\" = \"\\U8bbf\\U8fbe\";").as_deref(),
        Some("访达")
    );
}

#[test]
fn app_discovery_supports_direct_finder_prefpanes_bilingual_aliases_and_pinyin_search() {
    let dir = tempdir().expect("tempdir");
    let apps_dir = dir.path().join("Applications");
    let finder_bundle = dir.path().join("CoreServices/Finder.app");
    let pref_dir = dir.path().join("PreferencePanes");

    fs::create_dir_all(finder_bundle.join("Contents")).expect("finder");
    for app_name in [
        "Terminal.app",
        "System Settings.app",
        "Calculator.app",
        "Safari.app",
        "Notes.app",
        "Calendar.app",
        "Activity Monitor.app",
        "Preview.app",
        "WeChat.app",
    ] {
        fs::create_dir_all(apps_dir.join(app_name).join("Contents")).expect("app");
    }
    let custom_app = apps_dir.join("MyMemo.app");
    fs::create_dir_all(custom_app.join("Contents/Resources/zh_CN.lproj")).expect("custom");
    fs::write(
        custom_app.join("Contents/Resources/zh_CN.lproj/InfoPlist.strings"),
        "\"CFBundleDisplayName\" = \"超级笔记\";\n",
    )
    .expect("custom strings");
    fs::create_dir_all(pref_dir.join("Bluetooth.prefPane/Contents")).expect("prefpane");

    let roots = vec![apps_dir, finder_bundle.clone(), pref_dir];
    let scanned = scan_app_bundles(&roots, 2, 64);
    assert!(scanned.iter().any(|e| e.name == "Finder"));
    assert!(scanned.iter().any(|e| e.name == "Bluetooth"));

    let items = app_search_items(&scanned);
    let engine = sparkflow_core_search::SearchEngine::new(items, 16);

    for (query, expected_stem) in [
        ("访达", "Finder.app"),
        ("fd", "Finder.app"),
        ("fangda", "Finder.app"),
        ("终端", "Terminal.app"),
        ("zd", "Terminal.app"),
        ("zhongduan", "Terminal.app"),
        ("系统设置", "System Settings.app"),
        ("xtsz", "System Settings.app"),
        ("preferences", "System Settings.app"),
        ("计算器", "Calculator.app"),
        ("jsq", "Calculator.app"),
        ("jisuanqi", "Calculator.app"),
        ("浏览器", "Safari.app"),
        ("备忘录", "Notes.app"),
        ("bwl", "Notes.app"),
        ("日历", "Calendar.app"),
        ("rl", "Calendar.app"),
        ("活动监视器", "Activity Monitor.app"),
        ("hdjsq", "Activity Monitor.app"),
        ("预览", "Preview.app"),
        ("yl", "Preview.app"),
        ("微信", "WeChat.app"),
        ("wx", "WeChat.app"),
        ("weixin", "WeChat.app"),
        ("蓝牙", "Bluetooth.prefPane"),
        ("超级笔记", "MyMemo.app"),
        ("cjbj", "MyMemo.app"),
    ] {
        let hits = engine.query(query, 10).results;
        assert!(
            hits.iter().any(|r| r.item.id.ends_with(expected_stem)),
            "query {query:?} should match {expected_stem}, got {:?}",
            hits.iter().map(|r| &r.item.id).collect::<Vec<_>>()
        );
    }
}

#[test]
fn spotlight_mode_supports_quote_open_find_ranking_caching_and_universal_actions() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let desktop_file = home.join("Desktop/quarterly-report.pdf");
    let docs_file = home.join("Documents/report-notes.md");
    let cache_file = home.join("Library/Caches/quarterly-report.pdf");
    let nm_file = home.join("Projects/app/node_modules/report.js");

    for path in [&desktop_file, &docs_file, &cache_file, &nm_file] {
        fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
        fs::write(path, "content").expect("write");
    }

    let provider = Arc::new(StaticSpotlightProvider::new(vec![
        nm_file.clone(),
        cache_file.clone(),
        docs_file.clone(),
        desktop_file.clone(),
    ]));

    // Verify ranking + 2s TTL cache directly on SpotlightEngine
    let engine = SpotlightEngine::with_home_and_ttl(
        provider.clone(),
        Some(home.clone()),
        Duration::from_secs(2),
    );
    let ranked = engine.search_paths("quarterly-report");
    assert_eq!(ranked.first(), Some(&desktop_file));
    assert_eq!(provider.call_count(), 1);
    let _cached = engine.search_paths("quarterly-report");
    assert_eq!(
        provider.call_count(),
        1,
        "TTL cache should hit without calling provider again"
    );

    // Verify query parsing and sanitization fail-closed controls
    assert_eq!(
        parse_spotlight_query("'report").map(|q| (q.mode, q.term)),
        Some((FileSearchMode::Open, "report"))
    );
    assert_eq!(
        parse_spotlight_query("open report").map(|q| (q.mode, q.term)),
        Some((FileSearchMode::Open, "report"))
    );
    assert_eq!(
        parse_spotlight_query("find report").map(|q| (q.mode, q.term)),
        Some((FileSearchMode::Find, "report"))
    );
    assert!(sanitize_spotlight_query("").is_none());
    assert!(sanitize_spotlight_query("bad\0name").is_none());
    assert!(sanitize_spotlight_query("bad\nname").is_none());
    assert!(sanitize_spotlight_query(&"a".repeat(300)).is_none());
    assert_eq!(
        escape_mdfind_literal("a'b\"c\\*d?"),
        "a\\'b\\\"c\\\\\\*d\\?"
    );

    // End-to-end kernel tests with mock SpotlightProvider
    let recorder = Arc::new(RecordingExecutor::new());
    let config = KernelConfig::new(dir.path().join("data")).with_spotlight_provider(provider);
    let kernel = SparkflowKernel::open_with_executor(config, recorder.clone()).expect("open");

    // 1. `'<query>` -> Enter opens file
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "'quarterly-report".into(),
            },
        ))
        .expect("quote search");
    let ids = list_row_ids(&kernel.snapshot());
    assert!(!ids.is_empty());
    assert!(ids[0].starts_with("file:"));
    assert!(!ids[0].starts_with("file:reveal:"));
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter opens file");
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::OpenFile { .. }
    ));

    // 2. `find <query>` -> Enter reveals file in Finder (`file:reveal:`), Right opens clean Universal Actions
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::SearchChanged {
                query: "find quarterly-report".into(),
            },
        ))
        .expect("find search");
    let find_ids = list_row_ids(&kernel.snapshot());
    assert!(!find_ids.is_empty());
    assert!(find_ids[0].starts_with("file:reveal:"));
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter reveals file");
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::RevealFile { .. }
    ));

    // Pressing Right on a `find ` result opens Universal Actions without leaking `reveal:` into path
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::KeyPress {
                key: "Right".into(),
            },
        ))
        .expect("open UA on find result");
    let ua_snap = kernel.snapshot();
    assert_eq!(ua_snap.keyboard.mode, KeyboardMode::PopoverForm);
    validate_snapshot(&ua_snap, &UiLimits::default()).expect("valid UA snapshot");
    // Select CopyPath (index 2) and execute -> copied path must NOT start with `reveal:`
    kernel
        .dispatch(UiIntent::new(6, UiIntentKind::Select { index: 2 }))
        .expect("select copy path");
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("execute copy path");
    match &recorder.requests().last().expect("recorded").kind {
        ActionKind::CopyText { text, .. } => {
            assert!(
                !text.starts_with("reveal:"),
                "path must be clean, got {text}"
            );
            assert!(text.ends_with("quarterly-report.pdf"));
        }
        other => panic!("expected CopyText, got {other:?}"),
    }
}

#[test]
fn calculator_supports_radix_percent_and_offline_unit_conversions_pinned_at_row_zero() {
    // Hex & binary parsing + mutual formatting
    let hex_res = evaluate("0xff").expect("0xff");
    assert_eq!(hex_res.value, 255.0);
    assert_eq!(hex_res.display, "255 (0xff / 0b11111111)");

    let bin_res = evaluate("0b101010").expect("0b101010");
    assert_eq!(bin_res.value, 42.0);
    assert_eq!(bin_res.display, "42 (0x2a / 0b101010)");

    assert_eq!(evaluate("255 to hex").expect("to hex").display, "0xff");
    assert_eq!(evaluate("42 to bin").expect("to bin").display, "0b101010");
    assert_eq!(evaluate("0xff to dec").expect("to dec").display, "255");
    assert_eq!(evaluate("255 to oct").expect("to oct").display, "0o377");
    assert!(evaluate("-1 to hex").is_err());

    // Percentages
    assert_eq!(evaluate("200 * 15%").expect("200 * 15%").value, 30.0);
    assert_eq!(evaluate("100 + 20%").expect("100 + 20%").value, 120.0);
    assert_eq!(evaluate("100 - 20%").expect("100 - 20%").value, 80.0);
    assert_eq!(evaluate("50% * 200").expect("50% * 200").value, 100.0);
    assert_eq!(evaluate("10 % 3").expect("modulo").value, 1.0);

    // Length
    assert_eq!(evaluate("1000 mm to m").unwrap().value, 1.0);
    assert_eq!(evaluate("100 cm to m").unwrap().value, 1.0);
    assert!((evaluate("100 km to mi").unwrap().value - 62.137_119_223_7).abs() < 1e-6);
    assert!((evaluate("12 in to cm").unwrap().value - 30.48).abs() < 1e-9);
    assert!((evaluate("1 ft to in").unwrap().value - 12.0).abs() < 1e-9);
    assert!((evaluate("1 yd to ft").unwrap().value - 3.0).abs() < 1e-9);

    // Weight
    assert_eq!(evaluate("1000 g to kg").unwrap().value, 1.0);
    assert!((evaluate("16 oz to lb").unwrap().value - 1.0).abs() < 1e-9);
    assert!((evaluate("1 kg to lb").unwrap().value - 2.204_622_621_8).abs() < 1e-6);

    // Temperature
    assert!((evaluate("37 c to f").unwrap().value - 98.6).abs() < 1e-9);
    assert!((evaluate("0 c to k").unwrap().value - 273.15).abs() < 1e-9);
    assert!((evaluate("273.15 k to c").unwrap().value - 0.0).abs() < 1e-9);
    assert!((evaluate("32 f to c").unwrap().value - 0.0).abs() < 1e-9);

    // Data storage
    assert_eq!(evaluate("64gb to mb").unwrap().value, 65_536.0);
    assert_eq!(evaluate("1 tb to gb").unwrap().value, 1024.0);
    assert_eq!(evaluate("1024 b to kib").unwrap().value, 1.0);
    assert_eq!(evaluate("2 gib to mib").unwrap().value, 2048.0);

    // Time
    assert_eq!(evaluate("120 s to min").unwrap().value, 2.0);
    assert_eq!(evaluate("2 h to min").unwrap().value, 120.0);
    assert_eq!(evaluate("1 d to h").unwrap().value, 24.0);

    // Cross-category fails closed
    assert!(matches!(
        Calculator.evaluate("10 km to kg"),
        Err(CalculatorError::InvalidConversion)
    ));

    // Real-time pinned row 0 inside SparkflowKernel
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(KernelConfig::new(dir.path())).expect("open");
    for (seq, query, expected_prefix) in [
        (1, "64gb to mb", "= 65,536 mb"),
        (2, "100 km to mi", "= 62.137119"),
        (3, "37 c to f", "= 98.6 f"),
        (4, "0xff", "= 255 (0xff / 0b11111111)"),
        (5, "255 to hex", "= 0xff"),
    ] {
        kernel
            .dispatch(UiIntent::new(
                seq,
                UiIntentKind::SearchChanged {
                    query: query.into(),
                },
            ))
            .expect("search");
        let titles = list_row_titles(&kernel.snapshot());
        assert!(
            titles
                .first()
                .is_some_and(|t| t.starts_with(expected_prefix)),
            "query {query:?} should pin {expected_prefix:?} at row 0, got {titles:?}"
        );
    }
}

#[test]
fn alfred_macos_system_commands_search_confirmation_and_parameterized_argv() {
    // 1. Verify EffectLevel classification strictly
    for cmd in [
        SystemCommand::Restart,
        SystemCommand::Shutdown,
        SystemCommand::Logout,
        SystemCommand::EmptyTrash,
        SystemCommand::QuitApplication,
    ] {
        assert_eq!(
            cmd.effect(),
            EffectLevel::Irreversible,
            "{cmd:?} must be Irreversible"
        );
    }
    for cmd in [
        SystemCommand::ScreenSaver,
        SystemCommand::EjectAll,
        SystemCommand::HideAll,
        SystemCommand::LockScreen,
        SystemCommand::Sleep,
        SystemCommand::ToggleMute,
    ] {
        assert_eq!(
            cmd.effect(),
            EffectLevel::Reversible,
            "{cmd:?} must be Reversible"
        );
    }

    // 2. Verify macOS parameterized argv specs (zero shell interpolation)
    for (cmd_id, expected_program) in [
        ("system.screensaver", "open"),
        ("system.restart", "osascript"),
        ("system.shutdown", "osascript"),
        ("system.logout", "osascript"),
        ("system.eject_all", "osascript"),
        ("system.hide_all", "osascript"),
    ] {
        let req = ActionRequest {
            workflow_id: cmd_id.into(),
            kind: ActionKind::SystemCommand {
                command: cmd_id.into(),
            },
            effect: ExecutionEffect::Reversible,
        };
        let spec = build_command_spec_for_platform(&req, TargetPlatform::MacOs)
            .expect("spec builds")
            .expect("has command spec");
        assert_eq!(spec.program, expected_program);
        assert_ne!(spec.program, "sh");
        assert_ne!(spec.program, "/bin/sh");
    }

    // 3. Search English & Chinese keywords and verify PermissionConfirm for irreversible commands
    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());
    let mut config = KernelConfig::new(dir.path());
    config.app_roots = Vec::new();
    let kernel = SparkflowKernel::open_with_executor(config, recorder.clone()).expect("open");

    let mut seq = 1_u64;
    for (query, expected_id) in [
        ("lock", "system.lock_screen"),
        ("sleep", "system.sleep"),
        ("trash", "system.empty_trash"),
        ("mute", "system.toggle_mute"),
        ("screensaver", "system.screensaver"),
        ("屏幕保护", "system.screensaver"),
        ("restart", "system.restart"),
        ("重启", "system.restart"),
        ("shutdown", "system.shutdown"),
        ("关机", "system.shutdown"),
        ("logout", "system.logout"),
        ("注销", "system.logout"),
        ("eject", "system.eject_all"),
        ("推出所有磁盘", "system.eject_all"),
        ("hide", "system.hide_all"),
        ("隐藏其他应用", "system.hide_all"),
        ("quit", "system.quit_application"),
    ] {
        kernel
            .dispatch(UiIntent::new(
                seq,
                UiIntentKind::SearchChanged {
                    query: query.into(),
                },
            ))
            .expect("search system command");
        seq += 1;
        let ids = list_row_ids(&kernel.snapshot());
        assert!(
            ids.iter().any(|id| id == expected_id),
            "query {query:?} must hit {expected_id}, got {ids:?}"
        );
    }

    // Reversible ScreenSaver executes immediately via RecordingExecutor
    let before = recorder.len();
    kernel
        .dispatch(UiIntent::new(
            seq,
            UiIntentKind::Execute {
                workflow_id: "system.screensaver".into(),
            },
        ))
        .expect("screensaver executes");
    seq += 1;
    assert_eq!(recorder.len(), before + 1);
    assert!(matches!(
        &recorder.requests().last().unwrap().kind,
        ActionKind::SystemCommand { command } if command == "system.screensaver"
    ));

    // Irreversible Restart / Shutdown / Logout MUST enter PermissionConfirm before executing
    for cmd_id in ["system.restart", "system.shutdown", "system.logout"] {
        let count_before = recorder.len();
        kernel
            .dispatch(UiIntent::new(
                seq,
                UiIntentKind::Execute {
                    workflow_id: cmd_id.into(),
                },
            ))
            .expect("irreversible enters confirmation");
        seq += 1;
        assert_eq!(
            kernel.snapshot().keyboard.mode,
            KeyboardMode::PermissionConfirm,
            "{cmd_id} must require PermissionConfirm"
        );
        assert_eq!(
            recorder.len(),
            count_before,
            "{cmd_id} must not execute before confirmation"
        );
        kernel
            .confirm_pending(seq, PermissionChoice::AllowOnce)
            .expect("confirm executes");
        seq += 1;
        assert_eq!(recorder.len(), count_before + 1);
        assert!(matches!(
            &recorder.requests().last().unwrap().kind,
            ActionKind::SystemCommand { command } if command == cmd_id
        ));
    }
}

#[test]
fn multi_file_buffer_and_type_to_filter_universal_actions_work_end_to_end() {
    // 1. Direct unit test of bounded 64-path MultiFileBuffer
    let mut buf = MultiFileBuffer::new();
    assert!(buf.add("../escape.txt").is_err());
    assert!(buf.add("bad\0path").is_err());
    for i in 0..64 {
        assert_eq!(buf.add(format!("/tmp/sf-buf-{i}.txt")), Ok(true));
    }
    assert_eq!(buf.len(), 64);
    assert_eq!(buf.add("/tmp/sf-buf-0.txt"), Ok(false));
    assert!(buf.add("/tmp/sf-buf-64.txt").is_err());
    assert!(buf.remove_last().is_some());
    assert_eq!(buf.len(), 63);
    assert_eq!(buf.clear(), 63);
    assert!(buf.is_empty());

    // 2. End-to-end kernel flow with `⌥↑`, `⌥↓`, `⌥→`, `⌥⌫`, Chip UI, and Popover type-to-filter
    let dir = tempdir().expect("tempdir");
    let files_dir = dir.path().join("docs");
    fs::create_dir_all(&files_dir).expect("mkdir");
    let file_a = files_dir.join("alpha.txt");
    let file_b = files_dir.join("beta.txt");
    fs::write(&file_a, "alpha").expect("write a");
    fs::write(&file_b, "beta").expect("write b");

    let recorder = Arc::new(RecordingExecutor::new());
    let mut config = KernelConfig::new(dir.path().join("data"));
    config.app_roots = Vec::new();
    let kernel = SparkflowKernel::open_with_executor(config, recorder.clone()).expect("open");
    let limits = UiLimits::default();

    // Navigate into `docs/`
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: format!("{}/", files_dir.display()),
            },
        ))
        .expect("browse docs");
    assert_eq!(
        list_row_titles(&kernel.snapshot()),
        vec!["alpha.txt", "beta.txt"]
    );

    // `⌥↓` adds alpha.txt AND automatically advances selection to beta.txt!
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "⌥↓".into()
            },
        ))
        .expect("add alpha and advance");
    assert_eq!(kernel.snapshot().keyboard.selected_index, 1);
    // `alt+up` toggles beta.txt into buffer
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: "alt+up".into(),
            },
        ))
        .expect("toggle add beta");
    assert_eq!(kernel.file_buffer_paths().len(), 2);

    // Verify `Component::Chip` (`File Buffer · 2 项`) sits at the top of the left column before `results`
    // and projects per-file path metadata as child chips for the 32x32 icon strip
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("valid snapshot with buffer chip");
    let chip_pos = snap
        .root
        .children
        .iter()
        .position(|n| n.id == "file-buffer-chip")
        .expect("file-buffer-chip must be present");
    let results_pos = snap
        .root
        .children
        .iter()
        .position(|n| n.id == "results")
        .expect("results list must be present");
    assert!(
        chip_pos < results_pos,
        "File Buffer chip should appear at top of left column before results"
    );
    match &snap.root.children[chip_pos].component {
        Component::Chip(chip) => assert_eq!(chip.text, "File Buffer · 2 项"),
        other => panic!("expected Component::Chip, got {other:?}"),
    }
    assert_eq!(snap.root.children[chip_pos].children.len(), 2);

    // `⌥←` LIFO pops last (beta.txt) -> 1 item, then `alt+up` toggles beta.txt back in -> 2 items
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "⌥←".into()
            },
        ))
        .expect("remove last via alt+left");
    assert_eq!(kernel.file_buffer_paths().len(), 1);
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::KeyPress {
                key: "alt+up".into(),
            },
        ))
        .expect("re-add beta");
    assert_eq!(kernel.file_buffer_paths().len(), 2);

    // `⌥→` opens batch Universal Actions (`KeyboardMode::PopoverForm`)
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "⌥→".into()
            },
        ))
        .expect("open batch UA");
    assert_eq!(kernel.snapshot().keyboard.mode, KeyboardMode::PopoverForm);
    assert_eq!(
        list_row_titles(&kernel.snapshot()),
        vec!["批量打开", "在访达中显示", "复制全部路径", "批量移到废纸篓"]
    );

    // Type-to-filter via SearchChanged inside PopoverForm ("copy" -> "复制全部路径")
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::SearchChanged {
                query: "copy".into(),
            },
        ))
        .expect("filter copy");
    assert_eq!(kernel.snapshot().keyboard.mode, KeyboardMode::PopoverForm);
    assert_eq!(list_row_titles(&kernel.snapshot()), vec!["复制全部路径"]);
    // Batch copy_paths (2 files -> batch: true) MUST enter 4-button PermissionConfirm (`CARBON-P1-7`)
    kernel
        .dispatch(UiIntent::new(
            8,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("copy all paths enters confirmation");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        KeyboardMode::PermissionConfirm
    );
    kernel
        .confirm_pending(9, PermissionChoice::AllowOnce)
        .expect("confirm batch copy_paths");
    match &recorder.requests().last().expect("recorded").kind {
        ActionKind::CopyText { text, .. } => {
            assert!(text.contains("alpha.txt"));
            assert!(text.contains("beta.txt"));
            assert_eq!(text.lines().count(), 2);
        }
        other => panic!("expected CopyText, got {other:?}"),
    }
    // `clear_after_action` automatically clears buffer after batch action completes
    assert!(kernel.file_buffer_paths().is_empty());

    // Re-stage both files rapidly using `⌥↓` twice from row 0
    kernel
        .dispatch(UiIntent::new(10, UiIntentKind::Select { index: 0 }))
        .expect("select row 0");
    kernel
        .dispatch(UiIntent::new(
            11,
            UiIntentKind::KeyPress {
                key: "alt+down".into(),
            },
        ))
        .expect("stage alpha and advance");
    kernel
        .dispatch(UiIntent::new(
            12,
            UiIntentKind::KeyPress {
                key: "alt+down".into(),
            },
        ))
        .expect("stage beta");
    assert_eq!(kernel.file_buffer_paths().len(), 2);

    // Reopen batch UA (`alt+right`), type-to-filter via character KeyPress ("f", "z", "l" -> "批量移到废纸篓")
    kernel
        .dispatch(UiIntent::new(
            13,
            UiIntentKind::KeyPress {
                key: "alt+right".into(),
            },
        ))
        .expect("reopen batch UA");
    for (seq, ch) in [(14, "f"), (15, "z"), (16, "l")] {
        kernel
            .dispatch(UiIntent::new(
                seq,
                UiIntentKind::KeyPress { key: ch.into() },
            ))
            .expect("type filter char");
    }
    assert_eq!(list_row_titles(&kernel.snapshot()), vec!["批量移到废纸篓"]);

    // Enter on batch trash MUST enter PermissionConfirm (zero TrashFile before confirmation!)
    let count_before_trash = recorder.len();
    kernel
        .dispatch(UiIntent::new(
            17,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("batch trash enters confirmation");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        KeyboardMode::PermissionConfirm
    );
    assert_eq!(recorder.len(), count_before_trash);

    // Confirm -> executes TrashFile for BOTH files and clears them from FileBuffer
    kernel
        .confirm_pending(18, PermissionChoice::AllowOnce)
        .expect("confirm batch trash");
    assert_eq!(kernel.snapshot().keyboard.mode, KeyboardMode::List);
    assert_eq!(recorder.len(), count_before_trash + 2);
    let trashed = recorder.requests()[count_before_trash..]
        .iter()
        .filter(|req| matches!(req.kind, ActionKind::TrashFile { .. }))
        .count();
    assert_eq!(trashed, 2);
    assert!(kernel.file_buffer_paths().is_empty());

    // Add once more then clear with `⌥⌫` and verify chip disappears
    kernel
        .dispatch(UiIntent::new(
            19,
            UiIntentKind::KeyPress {
                key: "⌥↑".into()
            },
        ))
        .expect("add one");
    assert_eq!(kernel.file_buffer_paths().len(), 1);
    kernel
        .dispatch(UiIntent::new(
            20,
            UiIntentKind::KeyPress {
                key: "⌥⌫".into()
            },
        ))
        .expect("clear buffer");
    assert!(kernel.file_buffer_paths().is_empty());
    assert!(
        kernel
            .snapshot()
            .root
            .children
            .iter()
            .all(|n| n.id != "file-buffer-chip")
    );

    // Direct test of filter_contextual_actions Pinyin & Backspace
    let filtered = filter_contextual_actions(
        &crate::contextual_actions_for_item(&sparkflow_core_search::SearchItem::new(
            "file:/tmp/a.txt",
            "a.txt",
            "/tmp/a.txt",
        )),
        "zd",
    );
    assert_eq!(
        filtered.first().map(|a| a.id.as_str()),
        Some("open_terminal")
    );
}

#[test]
fn native_dictionary_mode_supports_define_and_d_prefix_with_offline_fallback() {
    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());

    // 1. With pluggable dictionary_lookup callback
    let lookup = Arc::new(|word: &str| -> Option<String> {
        if word.eq_ignore_ascii_case("serendipity") {
            Some("n. 意外发现珍奇事物的运气；机缘巧合".into())
        } else {
            None
        }
    });
    let mut config = KernelConfig::new(dir.path().join("with-dict")).with_dictionary_lookup(lookup);
    config.app_roots = Vec::new();
    let kernel = SparkflowKernel::open_with_executor(config, recorder.clone()).expect("open");

    // `define serendipity` -> right-panel card + Enter copies definition
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "define serendipity".into(),
            },
        ))
        .expect("define serendipity");
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &UiLimits::default()).expect("valid dict snapshot");
    let code_node = snap
        .root
        .children
        .iter()
        .find(|n| n.id == "detail-code")
        .expect("detail-code exists");
    match &code_node.component {
        Component::CodeBlock(cb) => assert!(cb.code.contains("机缘巧合")),
        other => panic!("expected CodeBlock, got {other:?}"),
    }
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("copy definition");
    match &recorder.requests().last().expect("recorded").kind {
        ActionKind::CopyText { text, .. } => {
            assert_eq!(text, "n. 意外发现珍奇事物的运气；机缘巧合")
        }
        other => panic!("expected CopyText, got {other:?}"),
    }

    // `d serendipity` also works
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::SearchChanged {
                query: "d serendipity".into(),
            },
        ))
        .expect("d serendipity");
    assert_eq!(
        list_row_ids(&kernel.snapshot()),
        vec!["dict:copy:serendipity"]
    );

    // Bare `d` must NOT hijack normal search
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::SearchChanged { query: "d".into() },
        ))
        .expect("bare d");
    assert!(
        list_row_ids(&kernel.snapshot())
            .iter()
            .all(|id| !id.starts_with("dict:"))
    );

    // 2. Without dictionary_lookup -> friendly offline notice
    let mut offline_cfg = KernelConfig::new(dir.path().join("offline-dict"));
    offline_cfg.app_roots = Vec::new();
    let offline_kernel = SparkflowKernel::open(offline_cfg).expect("open offline");
    offline_kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "define rust".into(),
            },
        ))
        .expect("offline define");
    let offline_snap = offline_kernel.snapshot();
    validate_snapshot(&offline_snap, &UiLimits::default()).expect("valid offline dict snapshot");
    assert_eq!(list_row_ids(&offline_snap), vec!["dict:unavailable:rust"]);
    offline_kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter on offline notice stays safe");
    assert!(
        offline_kernel
            .last_outcome()
            .is_some_and(|o| !o.should_hide_panel)
    );
}

#[test]
fn background_app_discovery_indexes_localized_app_into_live_kernel() {
    let dir = tempdir().expect("tempdir");
    let app_root = dir.path().join("Applications");
    let finder = app_root.join("Finder.app");
    fs::create_dir_all(finder.join("Contents")).expect("finder");
    let mut config = KernelConfig::new(dir.path().join("data"));
    config.app_roots = vec![finder.clone()];
    let kernel = SparkflowKernel::open(config).expect("open");
    wait_for_app_indexed(&kernel, "Finder.app");
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "访达".into(),
            },
        ))
        .expect("search fangda");
    let ids = list_row_ids(&kernel.snapshot());
    assert!(
        ids.iter().any(|id| id.ends_with("Finder.app")),
        "searching 访达 should hit Finder.app, got {ids:?}"
    );
    let _ = Path::new(&finder);
}

#[test]
fn right_panel_calculator_and_system_copy_is_concise_and_free_of_raw_protocol_strings() {
    let dir = tempdir().expect("tempdir");
    let mut config = KernelConfig::new(dir.path());
    config.app_roots = Vec::new();
    let kernel = SparkflowKernel::open(config).expect("open");
    let limits = UiLimits::default();

    // 1. `128*24` -> Hero `3,072`, HEX/BIN subtitle, equation CodeBlock, natural Chinese ResourceList
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "128*24".into(),
            },
        ))
        .expect("calc 128*24");
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("valid snapshot");

    let metric = snap
        .root
        .children
        .iter()
        .find_map(|n| match &n.component {
            Component::Metric(m) => Some(m),
            _ => None,
        })
        .expect("metric present");
    assert_eq!(metric.label, "计算器");
    assert_eq!(metric.value, "3,072");
    assert_eq!(
        metric.unit.as_deref(),
        Some("HEX 0xC00 · BIN 0b110000000000")
    );

    let badge = snap
        .root
        .children
        .iter()
        .find_map(|n| match &n.component {
            Component::RiskBadge(b) => Some(b),
            _ => None,
        })
        .expect("risk badge present");
    assert_eq!(badge.text, "纯计算");

    let code = snap
        .root
        .children
        .iter()
        .find_map(|n| match &n.component {
            Component::CodeBlock(cb) => Some(cb),
            _ => None,
        })
        .expect("code block present");
    assert_eq!(code.code, "128*24 = 3,072");

    let resources = snap
        .root
        .children
        .iter()
        .find_map(|n| match &n.component {
            Component::ResourceList(rl) => Some(rl),
            _ => None,
        })
        .expect("resource list present");
    assert_eq!(resources.resources.len(), 2);
    assert_eq!(resources.resources[0].scope, "剪贴板");
    assert_eq!(resources.resources[0].name, "按 Enter 复制结果");
    assert_eq!(resources.resources[1].scope, "大字显示");
    assert_eq!(resources.resources[1].name, "按 ⌘L 全屏查看");
    assert!(
        resources
            .resources
            .iter()
            .all(|r| r.scope != "clipboard" && !r.name.starts_with("= "))
    );

    let card = snap
        .root
        .children
        .iter()
        .find_map(|n| match &n.component {
            Component::ActionCard(c) => Some(c),
            _ => None,
        })
        .expect("action card present");
    assert!(
        !card.title.contains("3072") && !card.summary.contains("3072"),
        "ActionCard must not repeat calculation result 3072"
    );

    // 2. System command right panel -> short RiskBadge (`需确认`), zero raw `system.*` ID in UI
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::SearchChanged {
                query: "restart".into(),
            },
        ))
        .expect("search restart");
    let sys_snap = kernel.snapshot();
    validate_snapshot(&sys_snap, &limits).expect("valid system snapshot");
    let sys_badge = sys_snap
        .root
        .children
        .iter()
        .find_map(|n| match &n.component {
            Component::RiskBadge(b) => Some(b.text.as_str()),
            _ => None,
        })
        .expect("sys badge");
    assert_eq!(sys_badge, "需确认");
    let sys_code = sys_snap
        .root
        .children
        .iter()
        .find_map(|n| match &n.component {
            Component::CodeBlock(cb) => Some(cb.code.as_str()),
            _ => None,
        })
        .expect("sys code");
    assert!(
        !sys_code.contains("system."),
        "system command preview should not expose raw internal id: {sys_code}"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_safari_app_is_discovered_deduplicated_and_non_app_symlink_loops_are_ignored() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().expect("tempdir");
    let cryptex_dir = dir.path().join("Cryptexes/App/System/Applications");
    let real_safari = cryptex_dir.join("Safari.app");
    fs::create_dir_all(real_safari.join("Contents")).expect("create real Safari.app");

    let apps_dir = dir.path().join("Applications");
    fs::create_dir_all(&apps_dir).expect("create Applications");
    let linked_safari = apps_dir.join("Safari.app");
    symlink(&real_safari, &linked_safari).expect("create Safari.app symlink");

    // Non-.app directory symlink loop must NOT be followed
    symlink(&apps_dir, apps_dir.join("LoopFolder")).expect("create dir symlink loop");

    // Scan both Applications (with symlink) and Cryptexes (real target) -> deduplicated to 1 Safari entry
    let scanned = scan_app_bundles(&[apps_dir.clone(), cryptex_dir], 3, 64);
    let safari_entries: Vec<_> = scanned.iter().filter(|e| e.name == "Safari").collect();
    assert_eq!(
        safari_entries.len(),
        1,
        "symlinked Safari.app should be discovered once and deduplicated by canonical path"
    );
    assert_eq!(safari_entries[0].path, linked_safari);

    // Searchable via both "Safari" and Chinese alias "浏览器"
    let engine = sparkflow_core_search::SearchEngine::new(app_search_items(&scanned), 8);
    assert!(
        engine
            .query("Safari", 5)
            .results
            .iter()
            .any(|r| r.item.id.ends_with("Safari.app"))
    );
    assert!(
        engine
            .query("浏览器", 5)
            .results
            .iter()
            .any(|r| r.item.id.ends_with("Safari.app"))
    );
}

#[test]
fn empty_query_ranks_real_applications_ahead_of_unused_system_commands() {
    let dir = tempdir().expect("tempdir");
    let apps_dir = dir.path().join("Applications");
    for app in ["AlphaApp.app", "Safari.app", "Terminal.app"] {
        fs::create_dir_all(apps_dir.join(app).join("Contents")).expect("create app");
    }

    let mut config = KernelConfig::new(dir.path().join("data"));
    config.app_roots = vec![apps_dir];
    let kernel = SparkflowKernel::open(config).expect("open kernel");
    wait_for_app_indexed(&kernel, "Terminal.app");

    // 1. Sequence 0 initial snapshot places real apps ahead of unused system commands
    let seq0_ids = list_row_ids(&kernel.snapshot());
    assert!(
        seq0_ids.len() >= 3 && seq0_ids[..3].iter().all(|id| id.starts_with("app:")),
        "initial sequence-0 snapshot must show real apps before system commands, got {seq0_ids:?}"
    );

    // 2. Empty search query also places real apps ahead of unused system commands
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: String::new(),
            },
        ))
        .expect("empty query");
    let empty_ids = list_row_ids(&kernel.snapshot());
    assert!(
        empty_ids.len() >= 3 && empty_ids[..3].iter().all(|id| id.starts_with("app:")),
        "empty query must rank real apps ahead of unused system commands, got {empty_ids:?}"
    );
}
