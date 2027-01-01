use std::path::PathBuf;
use std::sync::Arc;

use sparkflow_bar::{BarRuntime, CliOptions, KernelRuntime, cli_usage, cli_version, demo_runtime};
#[cfg(target_os = "macos")]
use sparkflow_bar::{ScreenshotMode, spawn_studio_on_demand};
use sparkflow_core_kernel::KernelConfig;

#[cfg(target_os = "macos")]
fn native_mode(mode: ScreenshotMode) -> sparkflow_platform_macos::RenderMode {
    match mode {
        ScreenshotMode::List => sparkflow_platform_macos::RenderMode::List,
        ScreenshotMode::Confirm => sparkflow_platform_macos::RenderMode::Confirm,
        ScreenshotMode::Calc => sparkflow_platform_macos::RenderMode::Calc,
    }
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

    let data_dir = options.data_dir.clone().unwrap_or_else(default_data_dir);
    let plugins_dir = options
        .plugins_dir
        .clone()
        .unwrap_or_else(|| data_dir.join("plugins"));
    let is_interactive = !options.demo && options.is_resident_mode();

    let runtime: Arc<dyn BarRuntime> = if options.demo || options.screenshot.is_some() {
        demo_runtime(options.mode)
    } else {
        let config = if is_interactive {
            KernelConfig::interactive(&data_dir)
        } else {
            KernelConfig::new(&data_dir)
        };
        Arc::new(
            KernelRuntime::open_with_plugins_dir(config, &plugins_dir).unwrap_or_else(|error| {
                eprintln!("sparkflow-bar: kernel failed to open: {error}");
                std::process::exit(1);
            }),
        )
    };
    if options.measure_rss && options.screenshot.is_none() && (!options.demo || options.steady) {
        let sequence = runtime.snapshot().sequence.saturating_add(1);
        runtime.dispatch(sparkflow_ui_protocol::UiIntent::new(
            sequence,
            sparkflow_ui_protocol::UiIntentKind::SearchChanged {
                query: "sqrt(9)".into(),
            },
        ));
    }
    let snapshot = runtime.snapshot();

    #[cfg(target_os = "macos")]
    {
        let mode = native_mode(options.mode);
        if let Some(path) = options.screenshot.as_deref() {
            match sparkflow_platform_macos::run_panel(&snapshot, mode, Some(path)) {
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
            let source_runtime = Arc::clone(&runtime);
            Arc::new(move || source_runtime.snapshot())
        };
        let decision_runtime = Arc::clone(&runtime);
        let decisions: sparkflow_platform_macos::DecisionSink =
            Arc::new(move |index, completion| {
                decision_runtime.dispatch_decision_with_refresh(index, completion);
            });
        let studio_data_dir = data_dir.clone();
        let open_studio: sparkflow_platform_macos::OpenStudioCallback = Arc::new(move || {
            if let Err(error) = spawn_studio_on_demand(&studio_data_dir) {
                eprintln!("sparkflow-bar: failed to launch sparkflow-studio: {error}");
            }
        });
        let hide_runtime = Arc::clone(&runtime);
        let studio_launcher = Arc::clone(&open_studio);
        let should_hide_hook: sparkflow_platform_macos::ShouldHideHook = Arc::new(move || {
            if hide_runtime.consume_open_studio_request() {
                studio_launcher();
            }
            hide_runtime.should_hide_after_action()
        });
        let resident_options = sparkflow_platform_macos::ResidentOptions::default()
            .with_hotkey(options.hotkey.clone())
            .with_enable_hotkey(!options.no_hotkey)
            .with_open_studio(open_studio)
            .with_should_hide_hook(should_hide_hook);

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

    #[cfg(not(target_os = "macos"))]
    {
        if let Some(path) = options.screenshot {
            println!(
                "sparkflow-bar screenshot requested at {} ({:?})",
                path.display(),
                options.mode
            );
        } else if options.measure_rss {
            println!("sparkflow-bar RSS measurement requested");
        } else {
            println!(
                "sparkflow-bar ready (protocol v{}, sequence {}, hotkey {}, enabled={})",
                snapshot.protocol_version, snapshot.sequence, options.hotkey, !options.no_hotkey
            );
        }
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
