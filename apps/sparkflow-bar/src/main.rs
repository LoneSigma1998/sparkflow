#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

#[cfg(any(target_os = "macos", target_os = "windows"))]
use sparkflow_bar::ScreenshotMode;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use sparkflow_bar::studio::spawn_studio_on_demand_async;
use sparkflow_bar::{
    BarRuntime, CliOptions, KernelRuntime, LocalSnapshotRuntime, ThemePreference,
    apply_theme_preference, cli_usage, cli_version, demo_snapshot,
};
use sparkflow_core_kernel::KernelConfig;

#[cfg(target_os = "macos")]
fn native_mode(mode: ScreenshotMode) -> sparkflow_platform_macos::RenderMode {
    match mode {
        ScreenshotMode::List => sparkflow_platform_macos::RenderMode::List,
        ScreenshotMode::Confirm => sparkflow_platform_macos::RenderMode::Confirm,
        ScreenshotMode::Calc => sparkflow_platform_macos::RenderMode::Calc,
    }
}

#[cfg(target_os = "macos")]
fn native_theme_mode(theme: ThemePreference) -> sparkflow_platform_macos::ThemeMode {
    match theme {
        ThemePreference::Auto => sparkflow_platform_macos::ThemeMode::Auto,
        ThemePreference::Light => sparkflow_platform_macos::ThemeMode::Light,
        ThemePreference::Dark => sparkflow_platform_macos::ThemeMode::Dark,
    }
}

#[cfg(target_os = "macos")]
fn to_clipboard_capture(
    event: sparkflow_platform_macos::NativeClipboardEvent,
) -> sparkflow_core_kernel::ClipboardCapture {
    sparkflow_core_kernel::ClipboardCapture {
        source_app: event.source_app,
        source_bundle_id: event.source_bundle_id,
        text: event.text,
        media_path: event.media_path.map(PathBuf::from),
        is_concealed: event.is_concealed,
        is_transient: event.is_transient,
    }
}

#[cfg(target_os = "windows")]
fn native_win_mode(mode: ScreenshotMode) -> sparkflow_platform_windows::RenderMode {
    match mode {
        ScreenshotMode::List => sparkflow_platform_windows::RenderMode::List,
        ScreenshotMode::Confirm => sparkflow_platform_windows::RenderMode::Confirm,
        ScreenshotMode::Calc => sparkflow_platform_windows::RenderMode::Calc,
    }
}

#[cfg(target_os = "windows")]
fn native_win_theme_mode(theme: ThemePreference) -> sparkflow_platform_windows::ThemeMode {
    match theme {
        ThemePreference::Auto => sparkflow_platform_windows::ThemeMode::Auto,
        ThemePreference::Light => sparkflow_platform_windows::ThemeMode::Light,
        ThemePreference::Dark => sparkflow_platform_windows::ThemeMode::Dark,
    }
}

#[cfg(target_os = "windows")]
fn to_win_clipboard_capture(
    event: sparkflow_platform_windows::NativeClipboardEvent,
) -> sparkflow_core_kernel::ClipboardCapture {
    sparkflow_core_kernel::ClipboardCapture {
        source_app: event.source_app,
        source_bundle_id: event.source_bundle_id,
        text: event.text,
        media_path: event.media_path.map(PathBuf::from),
        is_concealed: event.is_concealed,
        is_transient: event.is_transient,
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn resolved_secondary_hotkey(options: &CliOptions) -> Option<String> {
    if options.no_hotkey {
        None
    } else {
        Some(options.clipboard_hotkey.clone())
    }
}

#[cfg(target_os = "windows")]
fn build_win_resident_options(
    options: &CliOptions,
    open_studio: sparkflow_platform_windows::OpenStudioCallback,
    should_hide_hook: sparkflow_platform_windows::ShouldHideHook,
) -> sparkflow_platform_windows::ResidentOptions {
    sparkflow_platform_windows::ResidentOptions::default()
        .with_hotkey(options.hotkey.clone())
        .with_secondary_hotkey(resolved_secondary_hotkey(options))
        .with_enable_hotkey(!options.no_hotkey)
        .with_theme_mode(native_win_theme_mode(options.theme))
        .with_open_studio(open_studio)
        .with_should_hide_hook(should_hide_hook)
}

fn resolve_dark_mode(theme: ThemePreference) -> bool {
    match theme {
        ThemePreference::Dark => true,
        ThemePreference::Light => false,
        ThemePreference::Auto => {
            #[cfg(target_os = "macos")]
            {
                sparkflow_platform_macos::detect_system_dark_mode()
            }
            #[cfg(target_os = "windows")]
            {
                sparkflow_platform_windows::detect_system_dark_mode()
            }
            #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
            {
                false
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_paste_feedback(
    result: Result<sparkflow_platform_macos::PasteDeliveryOutcome, String>,
) -> Option<(&'static str, String)> {
    use sparkflow_platform_macos::PasteDeliveryOutcome;
    match result {
        Ok(PasteDeliveryOutcome::Pasted) => None,
        Ok(PasteDeliveryOutcome::CopiedOnlyNeedsAccessibility) => Some((
            "已复制到剪贴板（未自动粘贴）",
            "缺少 macOS 辅助功能权限，未发送 ⌘V；请按 ⌘V 手动粘贴或在系统设置中授权".into(),
        )),
        Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost) => Some((
            "已复制到剪贴板（未自动粘贴）",
            "前序应用未恢复前台焦点，未发送 ⌘V；请切换回目标应用后按 ⌘V 粘贴".into(),
        )),
        Err(error) => Some((
            "剪贴板粘贴失败",
            format!("未能写入或粘贴到前序应用: {error}"),
        )),
    }
}

#[cfg(target_os = "windows")]
fn windows_paste_feedback(
    result: Result<sparkflow_platform_windows::PasteDeliveryOutcome, String>,
) -> Option<(&'static str, String)> {
    use sparkflow_platform_windows::PasteDeliveryOutcome;
    match result {
        Ok(PasteDeliveryOutcome::Pasted) => None,
        Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost) => Some((
            "已复制到剪贴板（未自动粘贴）",
            "前序窗口未恢复前台焦点，未发送 Ctrl+V；请切换回目标窗口后按 Ctrl+V 粘贴".into(),
        )),
        Ok(PasteDeliveryOutcome::CopiedOnlyWriteFailed) => Some((
            "剪贴板写入失败",
            "无法写入 Windows 剪贴板，未执行粘贴".into(),
        )),
        Err(error) => Some((
            "剪贴板粘贴失败",
            format!("未能写入或粘贴到前序窗口: {error}"),
        )),
    }
}

#[cfg(target_os = "windows")]
fn handle_windows_paste_outcome(
    runtime: &dyn BarRuntime,
    result: Result<sparkflow_platform_windows::PasteDeliveryOutcome, String>,
    refresh_handle: &sparkflow_platform_windows::PanelRefreshHandle,
) -> bool {
    if let Some((title, body)) = windows_paste_feedback(result) {
        eprintln!("sparkflow-bar: {title}: {body}");
        let refresh = refresh_handle.clone();
        runtime.report_paste_delivery_notice_with_refresh(
            title.to_owned(),
            body,
            Some(Arc::new(move || refresh.refresh())),
        );
        return false;
    }
    true
}

#[cfg(target_os = "windows")]
fn init_verified_windows_system_root() -> Result<(), String> {
    let Some(dir) = sparkflow_platform_windows::trusted_roots::system_windows_dir() else {
        return Err(
            "GetSystemWindowsDirectoryW returned None; refusing unverified Windows system root"
                .into(),
        );
    };
    sparkflow_core_kernel::set_verified_windows_system_root(dir)
        .map_err(|err| format!("set_verified_windows_system_root rejected system dir: {err}"))?;
    sparkflow_core_kernel::verified_windows_system_root()
        .map(|_| ())
        .map_err(|err| {
            format!("verified_windows_system_root unavailable after registration: {err}")
        })
}

#[cfg(target_os = "macos")]
struct MacOsWorkspaceRunningAppsProvider;

#[cfg(target_os = "macos")]
impl sparkflow_core_kernel::RunningAppsProvider for MacOsWorkspaceRunningAppsProvider {
    fn running_apps(&self) -> Vec<sparkflow_core_kernel::RunningApp> {
        sparkflow_platform_macos::list_running_gui_apps()
            .into_iter()
            .map(sparkflow_core_kernel::RunningApp::new)
            .collect()
    }
}

fn build_bar_kernel_config(
    data_dir: &std::path::Path,
    is_interactive: bool,
    theme: ThemePreference,
) -> KernelConfig {
    let mut config = if is_interactive {
        KernelConfig::interactive(data_dir)
    } else {
        KernelConfig::new(data_dir)
    };
    config.dark_mode = resolve_dark_mode(theme);
    #[cfg(target_os = "macos")]
    {
        config.dictionary_lookup =
            Some(Arc::new(sparkflow_platform_macos::lookup_system_dictionary));
        config.running_apps_provider = Some(Arc::new(
            sparkflow_core_kernel::CachedRunningAppsProvider::new(Arc::new(
                MacOsWorkspaceRunningAppsProvider,
            )),
        ));
    }
    config
}

fn main() {
    let options = match CliOptions::parse(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("sparkflow-bar: {error}\n\n{}", cli_usage());
            std::process::exit(2);
        }
    };
    if options.show_help {
        print!("{}", cli_usage());
        return;
    }
    if options.show_version {
        println!("{}", cli_version());
        return;
    }

    #[cfg(target_os = "windows")]
    if !options.demo
        && options.screenshot.is_none()
        && let Err(error) = init_verified_windows_system_root()
    {
        eprintln!(
            "sparkflow-bar: fatal Windows security initialization error: {error}; refusing to run OS actions"
        );
        std::process::exit(1);
    }

    let data_dir = options.data_dir.clone().unwrap_or_else(default_data_dir);
    let plugins_dir = options
        .plugins_dir
        .clone()
        .unwrap_or_else(|| data_dir.join("plugins"));
    let is_interactive = !options.demo && options.is_resident_mode();

    let mut kernel_runtime: Option<Arc<KernelRuntime>> = None;
    let runtime: Arc<dyn BarRuntime> = if options.demo || options.screenshot.is_some() {
        let mut snap = demo_snapshot(options.mode);
        apply_theme_preference(&mut snap, options.theme);
        Arc::new(LocalSnapshotRuntime::new(snap))
    } else {
        let config = build_bar_kernel_config(&data_dir, is_interactive, options.theme);
        let kr = Arc::new(
            KernelRuntime::open_with_plugins_dir(config, &plugins_dir).unwrap_or_else(|error| {
                eprintln!("sparkflow-bar: kernel failed to open: {error}");
                std::process::exit(1);
            }),
        );
        kernel_runtime = Some(Arc::clone(&kr));
        kr
    };
    if options.measure_rss && options.screenshot.is_none() {
        if options.steady && !options.demo {
            warm_steady_state_workload(runtime.as_ref(), kernel_runtime.as_deref());
        } else if !options.demo || options.steady {
            let sequence = runtime.snapshot().sequence.saturating_add(1);
            runtime.dispatch(sparkflow_ui_protocol::UiIntent::new(
                sequence,
                sparkflow_ui_protocol::UiIntentKind::SearchChanged {
                    query: "sqrt(9)".into(),
                },
            ));
        }
    }
    let snapshot = runtime.snapshot();

    #[cfg(target_os = "macos")]
    {
        let mode = native_mode(options.mode);
        if let Some(path) = options.screenshot.as_deref() {
            match sparkflow_platform_macos::run_panel_with_theme(
                &snapshot,
                mode,
                Some(path),
                native_theme_mode(options.theme),
            ) {
                Ok(result) => println!(
                    "sparkflow-bar screenshot exported to {} ({} bytes)",
                    result
                        .path
                        .as_deref()
                        .unwrap_or(path.to_string_lossy().as_ref()),
                    result.bytes
                ),
                Err(error) => {
                    eprintln!("sparkflow-bar screenshot failed: {error}");
                    std::process::exit(1);
                }
            }
            if options.measure_rss {
                print_memory_sample();
            }
            return;
        }
        if options.measure_rss {
            measure_panel(&snapshot, mode);
            return;
        }
        let event_runtime = Arc::clone(&runtime);
        let sink: sparkflow_platform_macos::IntentSink = Arc::new(move |intent, completion| {
            event_runtime.dispatch_with_refresh(intent, completion);
        });
        let source: sparkflow_platform_macos::SnapshotSource = {
            let source_runtime = Arc::downgrade(&runtime);
            let fallback_snapshot = Arc::clone(&snapshot);
            Arc::new(move || {
                source_runtime
                    .upgrade()
                    .map_or_else(|| Arc::clone(&fallback_snapshot), |rt| rt.snapshot())
            })
        };
        let decision_runtime = Arc::clone(&runtime);
        let decisions: sparkflow_platform_macos::DecisionSink =
            Arc::new(move |index, completion| {
                decision_runtime.dispatch_decision_with_refresh(index, completion);
            });
        let studio_data_dir = data_dir.clone();
        let open_studio: sparkflow_platform_macos::OpenStudioCallback = Arc::new(move || {
            spawn_studio_on_demand_async(studio_data_dir.clone());
        });
        let hide_runtime = Arc::downgrade(&runtime);
        let studio_launcher = Arc::clone(&open_studio);
        let refresh_handle = sparkflow_platform_macos::PanelRefreshHandle::new();
        let paste_refresh_handle = refresh_handle.clone();
        let should_hide_hook: sparkflow_platform_macos::ShouldHideHook = Arc::new(move || {
            let Some(rt) = hide_runtime.upgrade() else {
                return false;
            };
            let current_seq = rt.snapshot().sequence;
            if rt.consume_open_studio_request() {
                studio_launcher();
            }
            if let Some(paste_text) = rt.consume_paste_to_frontmost_text_for_sequence(current_seq) {
                use std::sync::atomic::{AtomicBool, Ordering};

                let in_sync_phase = Arc::new(AtomicBool::new(true));
                let in_sync_phase_cb = Arc::clone(&in_sync_phase);
                let sync_keep_open = Arc::new(AtomicBool::new(false));
                let sync_keep_open_cb = Arc::clone(&sync_keep_open);
                let feedback_runtime = Arc::downgrade(&rt);
                let notice_refresh = paste_refresh_handle.clone();
                sparkflow_platform_macos::paste_to_previous_app_async(&paste_text, move |result| {
                    let Some(feedback_rt) = feedback_runtime.upgrade() else {
                        return;
                    };
                    if let Some((title, body)) = macos_paste_feedback(result) {
                        eprintln!("sparkflow-bar: {title}: {body}");
                        let was_sync = in_sync_phase_cb.load(Ordering::Acquire);
                        if was_sync {
                            sync_keep_open_cb.store(true, Ordering::Release);
                        }
                        let refresh = notice_refresh.clone();
                        feedback_rt.report_paste_delivery_notice_with_refresh(
                            title.to_owned(),
                            body,
                            Some(Arc::new(move || {
                                if was_sync {
                                    refresh.refresh();
                                } else {
                                    refresh.show_and_refresh();
                                }
                            })),
                        );
                    }
                });
                in_sync_phase.store(false, Ordering::Release);
                if sync_keep_open.load(Ordering::Acquire) {
                    return false;
                }
            }
            rt.should_hide_for_sequence(current_seq)
        });
        let secondary_hotkey = resolved_secondary_hotkey(&options);
        let mut resident_options = sparkflow_platform_macos::ResidentOptions::default()
            .with_hotkey(options.hotkey.clone())
            .with_secondary_hotkey(secondary_hotkey)
            .with_enable_hotkey(!options.no_hotkey)
            .with_theme_mode(native_theme_mode(options.theme))
            .with_open_studio(open_studio)
            .with_should_hide_hook(should_hide_hook)
            .with_refresh_handle(refresh_handle);
        if let Some(kr) = kernel_runtime {
            let clipboard_sink: sparkflow_platform_macos::ClipboardEventSink =
                Arc::new(move |event| {
                    kr.enqueue_clipboard_capture(to_clipboard_capture(event));
                });
            resident_options = resident_options.with_clipboard_event_sink(clipboard_sink);
        }

        if let Err(error) = sparkflow_platform_macos::run_resident_panel(
            &snapshot,
            mode,
            source,
            sink,
            Some(decisions),
            resident_options,
        ) {
            eprintln!("sparkflow-bar failed to start resident panel: {error}");
            std::process::exit(1);
        }
    }

    #[cfg(target_os = "windows")]
    {
        let mode = native_win_mode(options.mode);
        if let Some(path) = options.screenshot.as_deref() {
            match sparkflow_platform_windows::run_panel_with_theme(
                &snapshot,
                mode,
                Some(path),
                native_win_theme_mode(options.theme),
            ) {
                Ok(result) => println!(
                    "sparkflow-bar screenshot exported to {} ({} bytes)",
                    result
                        .path
                        .as_deref()
                        .unwrap_or(path.to_string_lossy().as_ref()),
                    result.bytes
                ),
                Err(error) => {
                    eprintln!("sparkflow-bar screenshot failed: {error}");
                    std::process::exit(1);
                }
            }
            if options.measure_rss {
                print_win_rss_sample();
            }
            return;
        }
        if options.measure_rss {
            match sparkflow_platform_windows::measure_panel(&snapshot, mode) {
                Ok(metrics) => println!(
                    "working_set_bytes={} render_ms={:.3}",
                    metrics
                        .rss_bytes
                        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                    metrics.elapsed.as_secs_f64() * 1000.0
                ),
                Err(error) => {
                    eprintln!("sparkflow-bar RSS measurement failed: {error}");
                    std::process::exit(1);
                }
            }
            return;
        }
        let event_runtime = Arc::clone(&runtime);
        let sink: sparkflow_platform_windows::IntentSink = Arc::new(move |intent, completion| {
            event_runtime.dispatch_with_refresh(intent, completion);
        });
        let source: sparkflow_platform_windows::SnapshotSource = {
            let source_runtime = Arc::downgrade(&runtime);
            let fallback_snapshot = Arc::clone(&snapshot);
            Arc::new(move || {
                source_runtime
                    .upgrade()
                    .map_or_else(|| Arc::clone(&fallback_snapshot), |rt| rt.snapshot())
            })
        };
        let decision_runtime = Arc::clone(&runtime);
        let decisions: sparkflow_platform_windows::DecisionSink =
            Arc::new(move |index, completion| {
                decision_runtime.dispatch_decision_with_refresh(index, completion);
            });
        let studio_data_dir = data_dir.clone();
        let open_studio: sparkflow_platform_windows::OpenStudioCallback = Arc::new(move || {
            spawn_studio_on_demand_async(studio_data_dir.clone());
        });
        let hide_runtime = Arc::downgrade(&runtime);
        let studio_launcher = Arc::clone(&open_studio);
        let win_refresh_handle = sparkflow_platform_windows::PanelRefreshHandle::new();
        let paste_refresh_handle = win_refresh_handle.clone();
        let should_hide_hook: sparkflow_platform_windows::ShouldHideHook = Arc::new(move || {
            let Some(rt) = hide_runtime.upgrade() else {
                return false;
            };
            let current_seq = rt.snapshot().sequence;
            if rt.consume_open_studio_request() {
                studio_launcher();
            }
            if let Some(paste_text) = rt.consume_paste_to_frontmost_text_for_sequence(current_seq) {
                let result =
                    sparkflow_platform_windows::paste_to_previous_app_detailed(&paste_text);
                if !handle_windows_paste_outcome(rt.as_ref(), result, &paste_refresh_handle) {
                    return false;
                }
            }
            rt.should_hide_for_sequence(current_seq)
        });
        let mut resident_options =
            build_win_resident_options(&options, open_studio, should_hide_hook)
                .with_refresh_handle(win_refresh_handle);
        if let Some(kr) = kernel_runtime {
            let clipboard_sink: sparkflow_platform_windows::ClipboardEventSink =
                Arc::new(move |event| {
                    kr.enqueue_clipboard_capture(to_win_clipboard_capture(event));
                });
            resident_options = resident_options.with_clipboard_event_sink(clipboard_sink);
        }

        if let Err(error) = sparkflow_platform_windows::run_resident_panel(
            &snapshot,
            mode,
            source,
            sink,
            Some(decisions),
            resident_options,
        ) {
            eprintln!("sparkflow-bar failed to start resident panel: {error}");
            std::process::exit(1);
        }
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        let _ = &kernel_runtime;
        if let Some(path) = options.screenshot {
            println!(
                "sparkflow-bar screenshot requested at {} ({:?}, theme={:?})",
                path.display(),
                options.mode,
                options.theme
            );
        } else if options.measure_rss {
            println!("sparkflow-bar RSS measurement requested");
        } else {
            println!(
                "sparkflow-bar ready (protocol v{}, sequence {}, hotkey {}, clipboard_hotkey {}, theme {:?}, enabled={})",
                snapshot.protocol_version,
                snapshot.sequence,
                options.hotkey,
                options.clipboard_hotkey,
                options.theme,
                !options.no_hotkey
            );
        }
    }
}

#[cfg(target_os = "windows")]
fn print_win_rss_sample() {
    println!(
        "working_set_bytes={}",
        sparkflow_platform_windows::query_process_working_set_bytes()
            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string())
    );
}

fn warm_steady_state_workload(runtime: &dyn BarRuntime, kernel_runtime: Option<&KernelRuntime>) {
    use sparkflow_core_kernel::ClipboardCapture;
    use sparkflow_ui_protocol::{UiIntent, UiIntentKind};

    let mut seq = runtime.snapshot().sequence;
    let mut dispatch = |kind: UiIntentKind| {
        seq = seq.max(runtime.snapshot().sequence).saturating_add(1);
        runtime.dispatch(UiIntent::new(seq, kind));
    };

    if let Some(kr) = kernel_runtime {
        let samples = [
            (
                "Notes",
                "Quarterly launch checklist: review telemetry, audit log, and release notes",
            ),
            (
                "Terminal",
                "cargo test -p sparkflow-bar --lib --bins -- --test-threads=2",
            ),
            (
                "Browser",
                "https://docs.sparkflow.dev/architecture/hot-path-budgets",
            ),
            (
                "Editor",
                "{\"workflow\":\"daily-standup\",\"effect\":\"pure\",\"version\":1}",
            ),
            (
                "Mail",
                "Action items: confirm installer notarization and Windows Authenticode signing",
            ),
            (
                "Notes",
                "fn render_snapshot(snap: &UiStateSnapshot) -> Result<(), RenderError>",
            ),
            ("Terminal", "git log --oneline -n 12 --stat"),
            (
                "Browser",
                "https://docs.sparkflow.dev/plugins/script-filter-v2",
            ),
            (
                "Editor",
                "SELECT count(*) FROM clipboard_items WHERE created_at > 0;",
            ),
            (
                "Notes",
                "Release RSS budget: sparkflow-bar steady state <= 70 MiB",
            ),
            ("Terminal", "node tools/lint/run-all.mjs"),
            (
                "Editor",
                "Sparkflow Smart Clipboard steady-state warmup sample entry #12",
            ),
        ];
        for (source_app, text) in samples {
            let _ = kr.ingest_clipboard_capture(ClipboardCapture {
                source_app: source_app.into(),
                source_bundle_id: None,
                text: Some(text.into()),
                media_path: None,
                is_concealed: false,
                is_transient: false,
            });
        }
        // Exercise Smart Clipboard browse, filter, and dismiss before list queries.
        for key in [
            sparkflow_bar::DEFAULT_CLIPBOARD_HOTKEY,
            "ArrowDown",
            "ArrowDown",
            "ArrowUp",
            "cmd+f",
            "cmd+2",
            "cmd+1",
            "escape",
        ] {
            dispatch(UiIntentKind::KeyPress { key: key.into() });
        }
    }

    for (query, select_idx) in [
        ("sqrt(9)", 0),
        ("128 * 42 + 7", 0),
        ("clipboard", 1),
        ("system", 1),
        ("settings", 0),
        ("studio", 0),
    ] {
        dispatch(UiIntentKind::SearchChanged {
            query: query.into(),
        });
        dispatch(UiIntentKind::Select { index: select_idx });
    }

    let mut warmed_plugins = false;
    if let Some(kr) = kernel_runtime {
        let keywords: Vec<String> = kr
            .plugin_bridge()
            .registry()
            .plugins()
            .iter()
            .take(3)
            .map(|p| p.keyword.clone())
            .filter(|kw| !kw.is_empty())
            .collect();
        for kw in keywords {
            warmed_plugins = true;
            dispatch(UiIntentKind::SearchChanged {
                query: format!("{kw} sample"),
            });
            dispatch(UiIntentKind::Select { index: 0 });
        }
    }

    dispatch(UiIntentKind::SearchChanged {
        query: "sqrt(9)".into(),
    });
    dispatch(UiIntentKind::Select { index: 0 });
    if warmed_plugins {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn default_data_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("SPARKFLOW_DATA_DIR") {
        return path.into();
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|home| PathBuf::from(home).join(".sparkflow"))
        .unwrap_or_else(|| PathBuf::from(".sparkflow"))
}

#[cfg(target_os = "macos")]
fn measure_panel(
    snapshot: &sparkflow_ui_protocol::UiStateSnapshot,
    mode: sparkflow_platform_macos::RenderMode,
) {
    let metrics = match sparkflow_platform_macos::measure_panel(snapshot, mode) {
        Ok(metrics) => metrics,
        Err(error) => {
            eprintln!("sparkflow-bar RSS measurement failed: {error}");
            std::process::exit(1);
        }
    };
    print_metrics(metrics.memory, metrics.elapsed);
}

#[cfg(target_os = "macos")]
fn print_memory_sample() {
    let started = std::time::Instant::now();
    let memory = sparkflow_platform_macos::sample_memory();
    print_metrics(memory, started.elapsed());
}

#[cfg(target_os = "macos")]
fn print_metrics(memory: sparkflow_platform_macos::MemorySample, elapsed: std::time::Duration) {
    println!(
        "phys_footprint={} resident_size={} rss_kb={} render_ms={:.3}",
        memory
            .phys_footprint_bytes
            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
        memory
            .resident_size_bytes
            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
        memory
            .rss_kb
            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
        elapsed.as_secs_f64() * 1000.0
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p1_21_warm_steady_state_workload_populates_clipboard_and_exercises_queries() {
        let data_dir = tempfile::tempdir().expect("tempdir");
        let plugins_dir = tempfile::tempdir().expect("plugins dir");
        let mut config = KernelConfig::new(data_dir.path());
        config.clipboard_ttl = std::time::Duration::from_secs(86_400);
        let kr =
            KernelRuntime::open_with_plugins_dir(config, plugins_dir.path()).expect("kernel opens");
        let seq_before = kr.snapshot().sequence;

        warm_steady_state_workload(&kr, Some(&kr));

        let snap = kr.snapshot();
        assert!(
            snap.sequence >= seq_before + 10,
            "steady workload must run multiple queries & selections (before={seq_before}, after={})",
            snap.sequence
        );
        assert_eq!(snap.keyboard.search_query, "sqrt(9)");
        sparkflow_ui_protocol::validate_snapshot(
            &snap,
            &sparkflow_ui_protocol::UiLimits::default(),
        )
        .expect("post-warmup snapshot must be protocol-valid");
        let clipboard_entries = kr
            .kernel()
            .clipboard()
            .search("", 20)
            .expect("read clipboard vault");
        assert!(
            clipboard_entries.len() >= 10,
            "steady workload must populate representative Smart Clipboard entries (got {})",
            clipboard_entries.len()
        );
    }

    #[test]
    fn resolved_secondary_hotkey_matches_platform_default_and_respects_no_hotkey() {
        let defaults = CliOptions::default();
        let secondary = resolved_secondary_hotkey(&defaults);

        #[cfg(target_os = "windows")]
        assert_eq!(secondary.as_deref(), Some("ctrl+shift+v"));
        #[cfg(not(target_os = "windows"))]
        assert_eq!(secondary.as_deref(), Some("cmd+shift+v"));

        let disabled = CliOptions::parse(["--no-hotkey"]).expect("valid --no-hotkey");
        assert_eq!(resolved_secondary_hotkey(&disabled), None);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_default_resident_options_use_ctrl_shift_v_not_win_shift_v() {
        let defaults = CliOptions::default();
        let resident = build_win_resident_options(&defaults, Arc::new(|| {}), Arc::new(|| false));
        assert_eq!(resident.hotkey, "alt+space");
        assert_eq!(resident.secondary_hotkey.as_deref(), Some("ctrl+shift+v"));
        assert!(resident.enable_hotkey);

        let parsed = sparkflow_platform_windows::parse_hotkey(
            resident
                .secondary_hotkey
                .as_deref()
                .expect("secondary hotkey present"),
        )
        .expect("default Windows clipboard hotkey must parse");
        assert_eq!(
            parsed.modifiers,
            sparkflow_platform_windows::hotkey_mod::CONTROL
                | sparkflow_platform_windows::hotkey_mod::SHIFT
                | sparkflow_platform_windows::hotkey_mod::NOREPEAT
        );
        assert_eq!(
            parsed.modifiers & sparkflow_platform_windows::hotkey_mod::WIN,
            0
        );
        assert_eq!(parsed.vk, u32::from(b'V'));

        let disabled = CliOptions::parse(["--no-hotkey"]).expect("valid --no-hotkey");
        let disabled_resident =
            build_win_resident_options(&disabled, Arc::new(|| {}), Arc::new(|| false));
        assert_eq!(disabled_resident.secondary_hotkey, None);
        assert!(!disabled_resident.enable_hotkey);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_bar_kernel_config_wires_native_system_dictionary_lookup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = build_bar_kernel_config(dir.path(), false, ThemePreference::Light);
        let lookup = config
            .dictionary_lookup
            .as_ref()
            .expect("macOS bar config must inject lookup_system_dictionary");
        assert_eq!(lookup("bad\0word"), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_paste_feedback_surfaces_honest_copy_only_outcomes() {
        use sparkflow_platform_macos::PasteDeliveryOutcome;
        assert!(macos_paste_feedback(Ok(PasteDeliveryOutcome::Pasted)).is_none());
        let (title, body) =
            macos_paste_feedback(Ok(PasteDeliveryOutcome::CopiedOnlyNeedsAccessibility))
                .expect("needs accessibility must surface copy-only feedback");
        assert!(title.contains("未自动粘贴"));
        assert!(body.contains("辅助功能"));
        let (title, body) =
            macos_paste_feedback(Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost))
                .expect("foreground lost must surface copy-only feedback");
        assert!(title.contains("未自动粘贴"));
        assert!(body.contains("前台焦点"));
        let (title, body) = macos_paste_feedback(Err("pasteboard busy".into()))
            .expect("error must surface feedback");
        assert!(title.contains("失败"));
        assert!(body.contains("pasteboard busy"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_paste_feedback_surfaces_honest_copy_only_outcomes() {
        use sparkflow_platform_windows::PasteDeliveryOutcome;
        assert!(windows_paste_feedback(Ok(PasteDeliveryOutcome::Pasted)).is_none());
        let (title, body) =
            windows_paste_feedback(Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost))
                .expect("foreground lost must surface copy-only feedback");
        assert!(title.contains("未自动粘贴"));
        assert!(body.contains("前台焦点"));
        let (title, body) = windows_paste_feedback(Ok(PasteDeliveryOutcome::CopiedOnlyWriteFailed))
            .expect("write failed must surface feedback");
        assert!(title.contains("写入失败"));
        assert!(body.contains("剪贴板"));
        let (title, body) = windows_paste_feedback(Err("clipboard locked".into()))
            .expect("error must surface feedback");
        assert!(title.contains("失败"));
        assert!(body.contains("clipboard locked"));

        let runtime = LocalSnapshotRuntime::new(demo_snapshot(ScreenshotMode::List));
        let refresh = sparkflow_platform_windows::PanelRefreshHandle::new();
        let refresh_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_cb = Arc::clone(&refresh_hits);
        refresh.bind(Arc::new(move || {
            hits_cb.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }));
        assert!(handle_windows_paste_outcome(
            &runtime,
            Ok(PasteDeliveryOutcome::Pasted),
            &refresh,
        ));
        assert_eq!(refresh_hits.load(std::sync::atomic::Ordering::Acquire), 0);
        assert!(!handle_windows_paste_outcome(
            &runtime,
            Ok(PasteDeliveryOutcome::CopiedOnlyForegroundLost),
            &refresh,
        ));
        assert!(!handle_windows_paste_outcome(
            &runtime,
            Ok(PasteDeliveryOutcome::CopiedOnlyWriteFailed),
            &refresh,
        ));
        assert_eq!(refresh_hits.load(std::sync::atomic::Ordering::Acquire), 2);
    }
}
