use sparkflow_bar::{BarRuntime, CliOptions, ScreenshotMode, demo_runtime};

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
    let runtime = demo_runtime();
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
        if let Err(error) = sparkflow_platform_macos::run_panel(&snapshot, mode, None) {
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

#[cfg(target_os = "macos")]
fn measure_panel(
    snapshot: &sparkflow_ui_protocol::UiStateSnapshot,
    mode: sparkflow_platform_macos::RenderMode,
) {
    let output =
        std::env::temp_dir().join(format!("sparkflow-bar-measure-{}.png", std::process::id()));
    let (result, metrics) = sparkflow_platform_macos::measure_render(|| {
        sparkflow_platform_macos::run_panel(snapshot, mode, Some(output.as_path()))
    });
    let _ = std::fs::remove_file(&output);
    if let Err(error) = result {
        eprintln!("sparkflow-bar RSS measurement failed: {error}");
        std::process::exit(1);
    }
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
