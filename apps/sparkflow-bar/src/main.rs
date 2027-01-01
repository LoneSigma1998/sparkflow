use std::sync::Arc;

#[cfg(target_os = "macos")]
use sparkflow_bar::ScreenshotMode;
use sparkflow_bar::{BarRuntime, CliOptions, KernelRuntime, demo_runtime};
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
            eprintln!("sparkflow-bar: {error}");
            std::process::exit(2);
        }
    };
    let runtime: Arc<dyn BarRuntime> = if options.demo || options.screenshot.is_some() {
        demo_runtime(options.mode)
    } else {
        let data_dir = default_data_dir();
        Arc::new(
            KernelRuntime::open(KernelConfig::new(data_dir)).unwrap_or_else(|error| {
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
        if let Err(error) = sparkflow_platform_macos::run_panel_with_source(
            &snapshot,
            mode,
            None,
            Some(source),
            Some(sink),
            Some(decisions),
        ) {
            eprintln!("sparkflow-bar failed to start panel: {error}");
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
                "sparkflow-bar ready (protocol v{}, sequence {})",
                snapshot.protocol_version, snapshot.sequence
            );
        }
    }
}

fn default_data_dir() -> std::path::PathBuf {
    if let Some(path) = std::env::var_os("SPARKFLOW_DATA_DIR") {
        return path.into();
    }
    std::env::var_os("HOME")
        .map(|home| std::path::PathBuf::from(home).join(".sparkflow"))
        .unwrap_or_else(|| std::path::PathBuf::from(".sparkflow"))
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
