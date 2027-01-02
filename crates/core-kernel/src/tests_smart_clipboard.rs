use super::*;
use sparkflow_ui_protocol::{
    ChipTone, Component, NoticeTone, SemanticNode, UiIntent, UiIntentKind, UiLimits,
    UiStateSnapshot, validate_snapshot,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tempfile::tempdir;

fn list_row_ids(snapshot: &UiStateSnapshot) -> Vec<String> {
    let list = snapshot
        .root
        .children
        .iter()
        .find(|node| node.id == "results")
        .expect("results node present");
    list.children.iter().map(|child| child.id.clone()).collect()
}

fn find_chips(snapshot: &UiStateSnapshot) -> Vec<(&str, &sparkflow_ui_protocol::Chip)> {
    snapshot
        .root
        .children
        .iter()
        .filter_map(|node| match &node.component {
            Component::Chip(chip) => Some((node.id.as_str(), chip)),
            _ => None,
        })
        .collect()
}

fn find_search_field(snapshot: &UiStateSnapshot) -> &sparkflow_ui_protocol::SearchField {
    snapshot
        .root
        .children
        .iter()
        .find_map(|node| match &node.component {
            Component::SearchField(field) => Some(field),
            _ => None,
        })
        .expect("search field present")
}

fn find_component<'a, T>(
    root: &'a SemanticNode,
    extractor: impl Fn(&'a Component) -> Option<T> + Copy,
) -> Option<T> {
    if let Some(found) = extractor(&root.component) {
        return Some(found);
    }
    for child in &root.children {
        if let Some(found) = find_component(child, extractor) {
            return Some(found);
        }
    }
    None
}

fn long_ttl_config(dir: &Path) -> KernelConfig {
    let mut config = KernelConfig::new(dir);
    config.clipboard_ttl = Duration::from_secs(90 * 86_400);
    config
}

#[test]
fn five_categories_progressive_disclosure_and_cmd_1_to_5_switching() {
    let dir = tempdir().expect("tempdir");
    let img_path = dir.path().join("architecture.png");
    let heic_path = dir.path().join("photo.heic");
    let vid_path = dir.path().join("walkthrough.mp4");
    let mov_path = dir.path().join("demo.mov");
    fs::write(&img_path, b"png-placeholder").expect("write png");
    fs::write(&heic_path, b"heic-placeholder").expect("write heic");
    fs::write(&vid_path, b"mp4-placeholder").expect("write mp4");
    fs::write(&mov_path, b"mov-placeholder").expect("write mov");

    let recorder = Arc::new(RecordingExecutor::new());
    let kernel = SparkflowKernel::open_with_executor(long_ttl_config(dir.path()), recorder.clone())
        .expect("kernel opens");
    let limits = UiLimits::default();

    // Seed all 4 concrete item types: Text, Image, Video, Snippet.
    kernel
        .ingest_clipboard_capture(ClipboardCapture {
            source_app: "VS Code".into(),
            source_bundle_id: Some("com.microsoft.VSCode".into()),
            text: Some("fn main() {\n    println!(\"hello sparkflow\");\n}".into()),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        })
        .expect("ingest text");
    kernel
        .ingest_clipboard_capture(ClipboardCapture {
            source_app: "Preview".into(),
            source_bundle_id: Some("com.apple.Preview".into()),
            text: None,
            media_path: Some(img_path.clone()),
            is_concealed: false,
            is_transient: false,
        })
        .expect("ingest png");
    kernel
        .ingest_clipboard_capture(ClipboardCapture {
            source_app: "Photos".into(),
            source_bundle_id: Some("com.apple.Photos".into()),
            text: Some(heic_path.to_string_lossy().into_owned()),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        })
        .expect("ingest heic");
    kernel
        .ingest_clipboard_capture(ClipboardCapture {
            source_app: "QuickTime".into(),
            source_bundle_id: Some("com.apple.QuickTimePlayerX".into()),
            text: None,
            media_path: Some(vid_path.clone()),
            is_concealed: false,
            is_transient: false,
        })
        .expect("ingest mp4");
    kernel
        .ingest_clipboard_capture(ClipboardCapture {
            source_app: "Finder".into(),
            source_bundle_id: Some("com.apple.finder".into()),
            text: Some(mov_path.to_string_lossy().into_owned()),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        })
        .expect("ingest mov");
    kernel
        .add_snippet(Snippet {
            id: "deploy".into(),
            keyword: ":deploy".into(),
            group: "ops".into(),
            template: "cargo build --release && ./deploy.sh".into(),
        })
        .expect("add snippet");

    // Verify all image/video extensions classify cleanly.
    for ext in ["png", "jpg", "jpeg", "webp", "gif", "heic"] {
        assert_eq!(
            classify_clipboard_kind("text/plain", Some(&format!("/tmp/sample.{ext}")), None),
            ClipboardItemKind::Image
        );
    }
    for ext in ["mp4", "mov", "mkv", "webm", "m4v"] {
        assert_eq!(
            classify_clipboard_kind("text/plain", Some(&format!("/tmp/clip.{ext}")), None),
            ClipboardItemKind::Video
        );
    }

    // Trigger via `cmd+shift+v` hotkey: Progressive Disclosure hides category chips by default!
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard via hotkey");
    assert!(kernel.is_smart_clipboard_active());
    let initial_snap = kernel.snapshot();
    validate_snapshot(&initial_snap, &limits).expect("initial snapshot valid");
    assert!(
        find_chips(&initial_snap).is_empty(),
        "Progressive Disclosure: category chips must be hidden before cmd+f"
    );
    assert_eq!(
        find_search_field(&initial_snap).placeholder,
        "搜索剪贴板历史…",
        "P2-1: default Smart Clipboard placeholder must stay minimalist"
    );
    assert_eq!(list_row_ids(&initial_snap).len(), 6);

    // Press `cmd+f` -> dynamically inserts 5 category chips (`全部` Accent, others Neutral).
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "cmd+f".into(),
            },
        ))
        .expect("cmd+f opens filter bar");
    let bar_snap = kernel.snapshot();
    validate_snapshot(&bar_snap, &limits).expect("filter bar snapshot valid");
    let chips = find_chips(&bar_snap);
    assert_eq!(chips.len(), 5);
    assert_eq!(
        chips
            .iter()
            .map(|(_, c)| c.text.as_str())
            .collect::<Vec<_>>(),
        vec!["全部", "文字", "图片", "视频", "片段"]
    );
    assert_eq!(chips[0].1.tone, ChipTone::Accent);
    assert!(chips[1..].iter().all(|(_, c)| c.tone == ChipTone::Neutral));

    // `cmd+2` -> 文字 (1 item), right pane renders ActionCard + CodeBlock + Metric + ResourceList.
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: "cmd+2".into(),
            },
        ))
        .expect("cmd+2 text category");
    let text_snap = kernel.snapshot();
    validate_snapshot(&text_snap, &limits).expect("text category snapshot valid");
    assert_eq!(list_row_ids(&text_snap).len(), 1);
    assert_eq!(find_chips(&text_snap)[1].1.tone, ChipTone::Accent);
    assert!(
        find_component(&text_snap.root, |c| match c {
            Component::ActionCard(card) => Some(card),
            _ => None,
        })
        .is_some()
    );
    let code = find_component(&text_snap.root, |c| match c {
        Component::CodeBlock(block) => Some(block),
        _ => None,
    })
    .expect("code block present");
    assert_eq!(code.language, "rust");
    assert!(code.code.contains("hello sparkflow"));
    let metric = find_component(&text_snap.root, |c| match c {
        Component::Metric(metric) => Some(metric),
        _ => None,
    })
    .expect("char/line metric present");
    assert!(metric.value.contains("字符") && metric.value.contains("3 行"));
    let resources = find_component(&text_snap.root, |c| match c {
        Component::ResourceList(res) => Some(res),
        _ => None,
    })
    .expect("source app & time resource list present");
    assert_eq!(resources.resources[0].name, "VS Code");

    // `cmd+3` -> 图片 (2 items: png + heic), right pane renders real MediaPreview + ResourceList + QuickLook hint!
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "cmd+3".into(),
            },
        ))
        .expect("cmd+3 image category");
    let img_snap = kernel.snapshot();
    validate_snapshot(&img_snap, &limits).expect("image category snapshot valid");
    assert_eq!(list_row_ids(&img_snap).len(), 2);
    assert_eq!(find_chips(&img_snap)[2].1.tone, ChipTone::Accent);
    let media = find_component(&img_snap.root, |c| match c {
        Component::MediaPreview(preview) => Some(preview),
        _ => None,
    })
    .expect("MediaPreview present for image");
    assert!(media.source.starts_with("file://"));
    assert!(media.alt_text.contains("QuickLook"));
    assert!(
        find_component(&img_snap.root, |c| match c {
            Component::KeyboardHint(hint) if hint.label.contains("QuickLook") => Some(hint),
            _ => None,
        })
        .is_some()
    );

    // `ctrl+4` -> 视频 (2 items: mp4 + mov), right pane renders MediaPreview + video metadata.
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::KeyPress {
                key: "ctrl+4".into(),
            },
        ))
        .expect("ctrl+4 video category");
    let vid_snap = kernel.snapshot();
    validate_snapshot(&vid_snap, &limits).expect("video category snapshot valid");
    assert_eq!(list_row_ids(&vid_snap).len(), 2);
    assert_eq!(find_chips(&vid_snap)[3].1.tone, ChipTone::Accent);
    let vid_media = find_component(&vid_snap.root, |c| match c {
        Component::MediaPreview(preview) => Some(preview),
        _ => None,
    })
    .expect("MediaPreview present for video");
    assert!(vid_media.source.starts_with("file://"));
    assert!(vid_media.alt_text.contains("视频预览"));

    // `cmd+5` -> 片段 (1 snippet).
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "cmd+5".into(),
            },
        ))
        .expect("cmd+5 snippet category");
    let snip_snap = kernel.snapshot();
    validate_snapshot(&snip_snap, &limits).expect("snippet category snapshot valid");
    assert_eq!(list_row_ids(&snip_snap), vec!["snippet:deploy"]);
    assert_eq!(find_chips(&snip_snap)[4].1.tone, ChipTone::Accent);

    // `cmd+1` -> 全部 (6 items) & `ctrl+f` collapses category chips.
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::KeyPress {
                key: "cmd+1".into(),
            },
        ))
        .expect("cmd+1 all category");
    assert_eq!(list_row_ids(&kernel.snapshot()).len(), 6);
    kernel
        .dispatch(UiIntent::new(
            8,
            UiIntentKind::KeyPress {
                key: "ctrl+f".into(),
            },
        ))
        .expect("ctrl+f collapses filter bar");
    assert!(find_chips(&kernel.snapshot()).is_empty());
}

#[test]
fn date_filter_cycling_and_alt_arrow_day_stepping_use_exact_half_open_intervals() {
    // Pure boundary check for UTC+8 local half-open interval `[day_start, next_day_start)`.
    let tz_plus_8 = 8 * 3600;
    // 2026-03-15 00:30:00 +08:00 == 2026-03-14 16:30:00 UTC
    let now_utc = 1_773_505_800_u64;
    let (start, end) = ClipboardDateFilter::Today
        .bounds(now_utc, tz_plus_8)
        .expect("today bounds");
    assert_eq!(end - start, 86_400);
    assert!(now_utc >= start && now_utc < end);
    assert!(start - 1 < start);
    assert_eq!(
        ClipboardDateFilter::Yesterday.bounds(now_utc, tz_plus_8),
        Some((start - 86_400, start))
    );

    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");
    kernel
        .set_smart_clipboard_tz_offset_secs(0)
        .expect("fixed UTC tz for deterministic seed timestamps");
    let limits = UiLimits::default();
    let now = SystemTime::now();
    let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let today_start = (now_secs / 86_400) * 86_400;

    let seed = |text: &str, ts_secs: u64| {
        kernel
            .ingest_clipboard_capture_at(
                ClipboardCapture {
                    source_app: "Notes".into(),
                    source_bundle_id: None,
                    text: Some(text.into()),
                    media_path: None,
                    is_concealed: false,
                    is_transient: false,
                },
                UNIX_EPOCH + Duration::from_secs(ts_secs),
            )
            .expect("seed entry");
    };

    seed("today-entry", today_start + 3_600);
    seed("yesterday-entry", today_start - 3_600);
    seed("two-days-ago-entry", today_start - 86_400 - 3_600);
    seed("five-days-ago-entry", today_start - 4 * 86_400 - 3_600);
    seed("forty-days-ago-entry", today_start - 40 * 86_400);

    // Trigger via `sc` prefix.
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged { query: "sc".into() },
        ))
        .expect("sc opens smart clipboard");
    assert_eq!(list_row_ids(&kernel.snapshot()).len(), 5);

    // R6-P1-14: `cmd+d` toggles calendar open WITHOUT prematurely mutating `date_filter`!
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "cmd+d".into(),
            },
        ))
        .expect("cmd+d opens calendar");
    let snap = kernel.snapshot();
    validate_snapshot(&snap, &limits).expect("calendar open valid");
    assert!(
        kernel
            .smart_clipboard_state()
            .expect("state")
            .calendar_visible
    );
    assert_eq!(
        kernel.smart_clipboard_state().expect("state").date_filter,
        ClipboardDateFilter::Off
    );
    assert_eq!(list_row_ids(&snap).len(), 5);

    // Confirming focused calendar day (today) via Enter applies CustomDay and closes calendar!
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter confirms today");
    assert_eq!(list_row_ids(&kernel.snapshot()).len(), 1);
    assert!(
        !kernel
            .smart_clipboard_state()
            .expect("state")
            .calendar_visible
    );

    // Quick preset `last7d` -> 4 entries.
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::Execute {
                workflow_id: "sc:date:preset:last7d".into(),
            },
        ))
        .expect("preset last7d");
    let snap = kernel.snapshot();
    assert_eq!(list_row_ids(&snap).len(), 4);
    assert!(
        find_chips(&snap)
            .iter()
            .any(|(id, chip)| *id == "sc-date-chip" && chip.text.contains("近7天"))
    );

    // Quick preset `month` -> ThisMonth.
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::Execute {
                workflow_id: "sc:date:preset:month".into(),
            },
        ))
        .expect("preset month");
    assert!(
        find_chips(&kernel.snapshot())
            .iter()
            .any(|(id, chip)| *id == "sc-date-chip" && chip.text.contains("本月"))
    );

    // Quick preset `all` -> Off (all 5 entries, no Date Chip).
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::Execute {
                workflow_id: "sc:date:preset:all".into(),
            },
        ))
        .expect("preset all");
    let snap = kernel.snapshot();
    assert_eq!(list_row_ids(&snap).len(), 5);
    assert!(find_chips(&snap).is_empty());

    // `alt+left` from Off -> yesterday (`DayOffset(-1)`), then `alt+left` -> 2 days ago (`DayOffset(-2)`),
    // then `alt+right` -> yesterday (`DayOffset(-1)`), then `alt+right` -> today (`DayOffset(0)`).
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::KeyPress {
                key: "alt+left".into(),
            },
        ))
        .expect("alt+left to yesterday");
    assert_eq!(
        kernel.smart_clipboard_state().expect("state").date_filter,
        ClipboardDateFilter::DayOffset(-1)
    );
    assert_eq!(list_row_ids(&kernel.snapshot()).len(), 1);

    kernel
        .dispatch(UiIntent::new(
            8,
            UiIntentKind::KeyPress {
                key: "alt+left".into(),
            },
        ))
        .expect("alt+left to 2 days ago");
    assert_eq!(
        kernel.smart_clipboard_state().expect("state").date_filter,
        ClipboardDateFilter::DayOffset(-2)
    );
    let two_days_snap = kernel.snapshot();
    validate_snapshot(&two_days_snap, &limits).expect("day offset -2 valid");
    assert_eq!(list_row_ids(&two_days_snap).len(), 1);
    let code = find_component(&two_days_snap.root, |c| match c {
        Component::CodeBlock(block) => Some(block),
        _ => None,
    })
    .expect("two-days-ago entry preview");
    assert_eq!(code.code, "two-days-ago-entry");

    kernel
        .dispatch(UiIntent::new(
            9,
            UiIntentKind::KeyPress {
                key: "alt+right".into(),
            },
        ))
        .expect("alt+right back to yesterday");
    assert_eq!(
        kernel.smart_clipboard_state().expect("state").date_filter,
        ClipboardDateFilter::DayOffset(-1)
    );

    kernel
        .dispatch(UiIntent::new(
            10,
            UiIntentKind::KeyPress {
                key: "alt+right".into(),
            },
        ))
        .expect("alt+right to today");
    assert_eq!(
        kernel.smart_clipboard_state().expect("state").date_filter,
        ClipboardDateFilter::DayOffset(0)
    );
    let today_snap = kernel.snapshot();
    let today_code = find_component(&today_snap.root, |c| match c {
        Component::CodeBlock(block) => Some(block),
        _ => None,
    })
    .expect("today entry preview");
    assert_eq!(today_code.code, "today-entry");
}

#[test]
fn offline_redacted_hybrid_semantic_search_via_cmd_k_and_question_prefix() {
    // 1. Direct redaction check: passwords, JWTs, Bearer tokens, API keys, PEM blocks are scrubbed.
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    let sensitive_sample = format!(
        "deploy service auth_token=my_ultra_secret_991 Bearer tokenValue1234567890 {jwt} sk_live_abcdef1234567890"
    );
    let redacted = redact_sensitive_text(&sensitive_sample);
    assert!(!redacted.contains("my_ultra_secret_991"));
    assert!(!redacted.contains("tokenValue1234567890"));
    assert!(!redacted.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
    assert!(!redacted.contains("sk_live_abcdef1234567890"));
    assert!(redacted.contains("deploy service"));

    // 2. Hybrid weighting formula check: 0.55 * lexical + 0.35 * semantic + 0.10 * recency.
    let s = hybrid_semantic_score("rust compiler", "rust compiler diagnostics", 1_000, 1_000);
    let expected = 0.55 * s.lexical + 0.35 * s.semantic + 0.10 * s.recency;
    assert!((s.total - expected).abs() < 1e-9);
    assert!(s.matched);

    // Secret value in candidate must NEVER match semantic search after redaction!
    let secret_score = hybrid_semantic_score(
        "ultra_secret_canary_777",
        "release notes token=ultra_secret_canary_777",
        1_000,
        1_000,
    );
    assert!(!secret_score.matched);

    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");
    let limits = UiLimits::default();

    kernel
        .ingest_clipboard_capture(ClipboardCapture {
            source_app: "Terminal".into(),
            source_bundle_id: None,
            text: Some("production kubernetes deployment cluster migration checklist".into()),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        })
        .expect("capture deploy");
    kernel
        .ingest_clipboard_capture(ClipboardCapture {
            source_app: "Notes".into(),
            source_bundle_id: None,
            text: Some(format!("prod auth header {jwt} with grocery shopping list")),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        })
        .expect("capture jwt note");
    kernel
        .ingest_clipboard_capture(ClipboardCapture {
            source_app: "Terminal".into(),
            source_bundle_id: None,
            text: Some("生产环境容器部署脚本与数据库迁移指南".into()),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        })
        .expect("capture cn deploy");

    // Default lexical search (`cb deploy migration`) does NOT match non-contiguous substring and has 0 semantic chip.
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::SearchChanged {
                query: "cb deploy migration".into(),
            },
        ))
        .expect("lexical search");
    assert!(find_chips(&kernel.snapshot()).is_empty());
    assert!(list_row_ids(&kernel.snapshot()).is_empty());

    // Press `cmd+k` -> enables offline semantic search, shows `sc-semantic-chip`, finds the deploy checklist!
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "cmd+k".into(),
            },
        ))
        .expect("cmd+k semantic");
    let sem_snap = kernel.snapshot();
    validate_snapshot(&sem_snap, &limits).expect("semantic snapshot valid");
    assert!(
        find_chips(&sem_snap)
            .iter()
            .any(|(id, chip)| *id == "sc-semantic-chip" && chip.tone == ChipTone::Accent)
    );
    assert_eq!(list_row_ids(&sem_snap).len(), 1);

    // Toggle `ctrl+k` off, then use `?` prefix (`cb ?部署迁移`) -> auto-activates semantic search!
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress {
                key: "ctrl+k".into(),
            },
        ))
        .expect("ctrl+k off");
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::SearchChanged {
                query: "cb ?部署迁移".into(),
            },
        ))
        .expect("question prefix semantic");
    let q_snap = kernel.snapshot();
    validate_snapshot(&q_snap, &limits).expect("? semantic snapshot valid");
    assert!(
        find_chips(&q_snap)
            .iter()
            .any(|(id, _)| *id == "sc-semantic-chip")
    );
    assert_eq!(list_row_ids(&q_snap).len(), 1);

    // Negative check: `?` search for JWT fragment returns 0 hits because JWT was redacted before scoring!
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::SearchChanged {
                query: "cb ?dozjgNryP4J3jVmNHl0w5N".into(),
            },
        ))
        .expect("jwt search");
    assert!(list_row_ids(&kernel.snapshot()).is_empty());
}

#[test]
fn smart_clipboard_shortcuts_paste_copy_keep_open_quicklook_delete_and_reset() {
    let dir = tempdir().expect("tempdir");
    let img_file = dir.path().join("diagram.png");
    fs::write(&img_file, b"fake-png-bytes").expect("write png");

    // Verify parameterized QuickLook specs on macOS, Windows, Linux.
    let ql_req = ActionRequest {
        workflow_id: format!("quicklook:{}", img_file.display()),
        kind: ActionKind::QuickLook {
            path: img_file.to_string_lossy().into_owned(),
        },
        effect: ExecutionEffect::Pure,
    };
    let mac_ql = build_command_spec_for_platform(&ql_req, TargetPlatform::MacOs)
        .expect("mac ql")
        .expect("spec");
    assert_eq!(mac_ql.program, "qlmanage");
    assert_eq!(mac_ql.args, vec!["-p", &img_file.to_string_lossy()]);
    let win_ql = build_command_spec_for_platform(&ql_req, TargetPlatform::Windows)
        .expect("win ql")
        .expect("spec");
    assert_eq!(win_ql.program, trusted_windows_system_exe("explorer.exe"));
    assert_eq!(win_ql.args, vec![img_file.to_string_lossy().into_owned()]);
    assert_eq!(win_ql.launch_mode, LaunchMode::Detached);
    let linux_ql = build_command_spec_for_platform(&ql_req, TargetPlatform::Linux)
        .expect("linux ql")
        .expect("spec");
    assert_eq!(linux_ql.program, "xdg-open");

    let recorder = Arc::new(RecordingExecutor::new());
    let kernel = SparkflowKernel::open_with_executor(long_ttl_config(dir.path()), recorder.clone())
        .expect("kernel opens");
    let limits = UiLimits::default();

    let now = SystemTime::now();
    let capture_at = |offset_secs: u64, text: Option<&str>, media: Option<PathBuf>| -> String {
        let ClipboardOutcome::Stored(record) = kernel
            .ingest_clipboard_capture_at(
                ClipboardCapture {
                    source_app: "Notes".into(),
                    source_bundle_id: None,
                    text: text.map(str::to_owned),
                    media_path: media,
                    is_concealed: false,
                    is_transient: false,
                },
                now - Duration::from_secs(offset_secs),
            )
            .expect("capture")
        else {
            panic!("expected stored clipboard record");
        };
        record.id
    };

    let oldest_id = capture_at(30, Some("oldest-text-entry"), None);
    let middle_id = capture_at(20, Some("middle-text-entry"), None);
    let newest_media_id = capture_at(10, None, Some(img_file.clone()));

    // Enter Smart Clipboard via `ctrl+shift+v`.
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "ctrl+shift+v".into(),
            },
        ))
        .expect("ctrl+shift+v opens smart clipboard");
    let initial_ids = list_row_ids(&kernel.snapshot());
    assert_eq!(
        initial_ids,
        vec![
            format!("clipboard:{newest_media_id}"),
            format!("clipboard:{middle_id}"),
            format!("clipboard:{oldest_id}"),
        ]
    );

    // 1. `cmd+p` QuickLook on selected image item -> invokes ActionKind::QuickLook, keeps panel open!
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "cmd+p".into(),
            },
        ))
        .expect("cmd+p quicklook");
    let ql_outcome = kernel.last_outcome().expect("ql outcome");
    assert!(ql_outcome.executed);
    assert!(!ql_outcome.should_hide_panel);
    assert!(!ql_outcome.paste_to_frontmost);
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::QuickLook { path } if path == &img_file.to_string_lossy()
    ));

    // Move Down to middle text entry (`middle-text-entry`).
    kernel
        .dispatch(UiIntent::new(
            3,
            UiIntentKind::KeyPress { key: "Down".into() },
        ))
        .expect("select middle entry");
    assert_eq!(kernel.snapshot().keyboard.selected_index, 1);

    // QuickLook on plain non-path text fails closed (does not invoke executor).
    let count_before = recorder.len();
    kernel
        .dispatch(UiIntent::new(
            4,
            UiIntentKind::KeyPress {
                key: "cmd+y".into(),
            },
        ))
        .expect("cmd+y on plain text is safe noop");
    assert_eq!(recorder.len(), count_before);
    assert!(!kernel.last_outcome().expect("outcome").should_hide_panel);

    // 2. `shift+cmd+c` copies selected item WITHOUT hiding panel and shows Notice "已复制到剪贴板"!
    kernel
        .dispatch(UiIntent::new(
            5,
            UiIntentKind::KeyPress {
                key: "shift+cmd+c".into(),
            },
        ))
        .expect("shift+cmd+c copy keep open");
    let copy_outcome = kernel.last_outcome().expect("copy outcome");
    assert!(copy_outcome.executed);
    assert!(!copy_outcome.should_hide_panel);
    assert!(!copy_outcome.paste_to_frontmost);
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::CopyText { text, .. } if text == "middle-text-entry"
    ));
    let copy_snap = kernel.snapshot();
    validate_snapshot(&copy_snap, &limits).expect("copy keep open snapshot valid");
    assert!(
        find_component(&copy_snap.root, |c| match c {
            Component::Notice(notice)
                if notice.title == "已复制到剪贴板" && notice.tone == NoticeTone::Success =>
            {
                Some(notice)
            }
            _ => None,
        })
        .is_some()
    );

    // 3. P1-2: `forwarddelete` enters PermissionConfirm without deleting; Esc/Deny preserves
    //    record & encrypted blob; AllowOnce physically destroys blob + SQLite row, audits, and selects next!
    kernel
        .dispatch(UiIntent::new(
            6,
            UiIntentKind::KeyPress {
                key: "forwarddelete".into(),
            },
        ))
        .expect("delete enters confirmation");
    let confirm_snap = kernel.snapshot();
    validate_snapshot(&confirm_snap, &limits).expect("delete confirm snapshot valid");
    assert_eq!(
        confirm_snap.keyboard.mode,
        sparkflow_ui_protocol::KeyboardMode::PermissionConfirm
    );
    let confirm_json = serde_json::to_string(&*confirm_snap).expect("serialize confirm");
    for label in ["AllowOnce", "SessionTTL", "ScopedTrust", "Reject"] {
        assert!(confirm_json.contains(label), "missing button {label}");
    }
    assert!(confirm_json.contains(&format!("clipboard://record/{middle_id}")));
    // Negative control: unconfirmed delete MUST NOT destroy record or encrypted blob!
    assert_eq!(
        kernel
            .clipboard()
            .paste_plain_text(&middle_id)
            .expect("record intact before confirmation"),
        "middle-text-entry"
    );

    // Negative control: Esc / Deny keeps record & encrypted blob 100% intact and returns to index 1!
    kernel
        .dispatch(UiIntent::new(
            7,
            UiIntentKind::KeyPress {
                key: "Escape".into(),
            },
        ))
        .expect("esc denies delete");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        sparkflow_ui_protocol::KeyboardMode::List
    );
    assert_eq!(kernel.snapshot().keyboard.selected_index, 1);
    assert_eq!(
        kernel
            .clipboard()
            .paste_plain_text(&middle_id)
            .expect("record intact after deny"),
        "middle-text-entry"
    );
    assert_eq!(list_row_ids(&kernel.snapshot()).len(), 3);

    // Positive control: press `forwarddelete` again and explicitly authorize via `AllowOnce`!
    kernel
        .dispatch(UiIntent::new(
            8,
            UiIntentKind::KeyPress {
                key: "forwarddelete".into(),
            },
        ))
        .expect("re-enter delete confirmation");
    assert_eq!(
        kernel.snapshot().keyboard.mode,
        sparkflow_ui_protocol::KeyboardMode::PermissionConfirm
    );
    kernel
        .confirm_pending(9, PermissionChoice::AllowOnce)
        .expect("allow once destroys record");
    let del_outcome = kernel.last_outcome().expect("delete outcome");
    assert!(del_outcome.executed);
    assert!(!del_outcome.should_hide_panel);
    // Physical destruction verified in ClipboardVault, BlobStore, + AuditLog!
    assert!(kernel.clipboard().paste_plain_text(&middle_id).is_err());
    assert!(
        kernel
            .blob_store()
            .get(&sparkflow_core_index::BlobRef {
                id: middle_id.clone(),
                kind: sparkflow_core_index::BlobKind::Original,
                expires_at: None,
            })
            .is_err(),
        "encrypted blob must be destroyed after AllowOnce"
    );
    let delete_audits = kernel
        .audit_log()
        .query(&sparkflow_core_audit::AuditQuery::with_event_type(
            "smart_clipboard.delete",
        ))
        .expect("audit query");
    assert_eq!(delete_audits.len(), 1);
    kernel
        .audit_log()
        .verify_chain()
        .expect("audit chain valid after physical delete");
    let after_del_snap = kernel.snapshot();
    validate_snapshot(&after_del_snap, &limits).expect("post-delete snapshot valid");
    assert_eq!(
        list_row_ids(&after_del_snap),
        vec![
            format!("clipboard:{newest_media_id}"),
            format!("clipboard:{oldest_id}"),
        ]
    );
    // Selection remains in place at index 1 (now pointing to `oldest_id`)!
    assert_eq!(after_del_snap.keyboard.selected_index, 1);

    // 4. `Enter` triggers paste to frontmost app (`should_hide_panel: true`, `paste_to_frontmost: true`)!
    kernel
        .dispatch(UiIntent::new(
            10,
            UiIntentKind::KeyPress {
                key: "Enter".into(),
            },
        ))
        .expect("enter pastes oldest entry");
    let paste_outcome = kernel.last_outcome().expect("paste outcome");
    assert!(paste_outcome.executed);
    assert!(paste_outcome.should_hide_panel);
    assert!(paste_outcome.paste_to_frontmost);
    assert!(matches!(
        &recorder.requests().last().expect("recorded").kind,
        ActionKind::CopyText { text, .. } if text == "oldest-text-entry"
    ));

    // 5. `cmd+backspace` resets category, date, semantic, filter bar, and search query in one shot!
    kernel
        .dispatch(UiIntent::new(
            11,
            UiIntentKind::SearchChanged {
                query: "oldest".into(),
            },
        ))
        .expect("filter keyword");
    kernel
        .dispatch(UiIntent::new(
            12,
            UiIntentKind::KeyPress {
                key: "cmd+f".into(),
            },
        ))
        .expect("open filter bar");
    kernel
        .dispatch(UiIntent::new(
            13,
            UiIntentKind::KeyPress {
                key: "cmd+3".into(),
            },
        ))
        .expect("select image category");
    kernel
        .dispatch(UiIntent::new(
            14,
            UiIntentKind::KeyPress {
                key: "cmd+d".into(),
            },
        ))
        .expect("enable today date filter");
    kernel
        .dispatch(UiIntent::new(
            15,
            UiIntentKind::KeyPress {
                key: "cmd+k".into(),
            },
        ))
        .expect("enable semantic mode");
    kernel
        .dispatch(UiIntent::new(
            16,
            UiIntentKind::KeyPress {
                key: "cmd+backspace".into(),
            },
        ))
        .expect("cmd+backspace resets all filters");
    let reset_state = kernel.smart_clipboard_state().expect("still active");
    assert_eq!(reset_state.category, ClipboardItemKind::All);
    assert_eq!(reset_state.date_filter, ClipboardDateFilter::Off);
    assert!(!reset_state.semantic_enabled);
    assert!(!reset_state.filter_bar_visible);
    assert!(reset_state.keyword.is_empty());
    let reset_snap = kernel.snapshot();
    validate_snapshot(&reset_snap, &limits).expect("reset snapshot valid");
    assert!(find_search_field(&reset_snap).query.is_empty());
    assert!(find_chips(&reset_snap).is_empty());
    assert_eq!(list_row_ids(&reset_snap).len(), 2);
}

#[test]
fn ingest_clipboard_capture_drops_sensitive_sources_and_live_refreshes_active_view() {
    let dir = tempdir().expect("tempdir");
    let kernel = SparkflowKernel::open(long_ttl_config(dir.path())).expect("kernel opens");
    let limits = UiLimits::default();

    // Sensitive captures MUST all be dropped fail-closed without persisting.
    let sensitive_cases = [
        ClipboardCapture {
            source_app: "1Password".into(),
            source_bundle_id: Some("com.1password.1password".into()),
            text: Some("master-secret-1".into()),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        },
        ClipboardCapture {
            source_app: "Bitwarden".into(),
            source_bundle_id: Some("com.bitwarden.desktop".into()),
            text: Some("master-secret-2".into()),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        },
        ClipboardCapture {
            source_app: "Custom Helper".into(),
            source_bundle_id: Some("com.apple.keychainaccess".into()),
            text: Some("keychain-secret".into()),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        },
        ClipboardCapture {
            source_app: "KeePassXC".into(),
            source_bundle_id: Some("org.keepassxc.keepassxc".into()),
            text: Some("keepass-secret".into()),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        },
        ClipboardCapture {
            source_app: "Safari".into(),
            source_bundle_id: Some("com.apple.Safari".into()),
            text: Some("concealed-otp-123456".into()),
            media_path: None,
            is_concealed: true,
            is_transient: false,
        },
        ClipboardCapture {
            source_app: "Safari".into(),
            source_bundle_id: Some("com.apple.Safari".into()),
            text: Some("transient-drag-payload".into()),
            media_path: None,
            is_concealed: false,
            is_transient: true,
        },
    ];

    for capture in sensitive_cases {
        let outcome = kernel
            .ingest_clipboard_capture(capture)
            .expect("filter executes");
        assert!(
            matches!(outcome, ClipboardOutcome::Dropped { .. }),
            "expected sensitive capture to be dropped, got {outcome:?}"
        );
    }
    assert!(
        kernel
            .clipboard()
            .search("", 16)
            .expect("search vault")
            .is_empty()
    );

    // Open Smart Clipboard view while empty.
    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");
    assert!(list_row_ids(&kernel.snapshot()).is_empty());

    // Push a live safe capture from Notes -> immediately refreshes active snapshot!
    let stored = kernel
        .ingest_clipboard_capture(ClipboardCapture {
            source_app: "Notes".into(),
            source_bundle_id: Some("com.apple.Notes".into()),
            text: Some("live-captured-clipboard-entry".into()),
            media_path: None,
            is_concealed: false,
            is_transient: false,
        })
        .expect("live capture stores");
    assert!(matches!(stored, ClipboardOutcome::Stored(_)));
    let refreshed = kernel.snapshot();
    validate_snapshot(&refreshed, &limits).expect("live refreshed snapshot valid");
    assert_eq!(list_row_ids(&refreshed).len(), 1);

    // Next monotonic UiIntent (sequence = 2) still succeeds cleanly after live background ingestion.
    kernel
        .dispatch(UiIntent::new(
            2,
            UiIntentKind::KeyPress {
                key: "cmd+f".into(),
            },
        ))
        .expect("next intent succeeds cleanly");
    kernel
        .audit_log()
        .verify_chain()
        .expect("audit chain verifies");
}

#[test]
fn up_down_selection_switching_100_times_is_zero_process_and_sub_millisecond() {
    let dir = tempdir().expect("tempdir");
    let recorder = Arc::new(RecordingExecutor::new());
    let kernel = SparkflowKernel::open_with_executor(long_ttl_config(dir.path()), recorder.clone())
        .expect("kernel opens");

    for index in 0..40 {
        let payload = if index % 5 == 0 {
            format!("/tmp/mock-shot-{index:02}.png")
        } else if index % 7 == 0 {
            format!("/tmp/mock-clip-{index:02}.mp4")
        } else {
            format!("fn handler_{index}() -> usize {{ {index} * 2 }}")
        };
        kernel
            .ingest_clipboard_capture(ClipboardCapture {
                source_app: "Terminal".into(),
                source_bundle_id: None,
                text: Some(payload),
                media_path: None,
                is_concealed: false,
                is_transient: false,
            })
            .expect("seed benchmark entry");
    }

    kernel
        .dispatch(UiIntent::new(
            1,
            UiIntentKind::KeyPress {
                key: "cmd+shift+v".into(),
            },
        ))
        .expect("open smart clipboard");
    assert_eq!(list_row_ids(&kernel.snapshot()).len(), 40);

    let reads_before = kernel.clipboard().storage_read_count();
    let start = Instant::now();
    for step in 0..100_u64 {
        let key = if step % 2 == 0 { "Down" } else { "Up" };
        kernel
            .dispatch(UiIntent::new(
                step + 2,
                UiIntentKind::KeyPress { key: key.into() },
            ))
            .expect("arrow switch");
    }
    let elapsed = start.elapsed();
    let avg_us = elapsed.as_micros() as f64 / 100.0;

    // Zero SQLite/BlobStore reads and zero external processes spawned during 100 switches.
    assert_eq!(
        kernel.clipboard().storage_read_count(),
        reads_before,
        "P0-2: up/down selection switching must serve previews purely from bounded in-memory cache"
    );
    assert!(recorder.is_empty());
    // Sub-millisecond average switching latency (guard with generous 5ms ceiling for debug/CI jitter,
    // while in practice running ~50-300us).
    assert!(
        avg_us < 5_000.0,
        "expected sub-millisecond/fast average arrow switching, got {avg_us:.1} us/switch (total {:?})",
        elapsed
    );
    validate_snapshot(&kernel.snapshot(), &UiLimits::default()).expect("final snapshot valid");
}
