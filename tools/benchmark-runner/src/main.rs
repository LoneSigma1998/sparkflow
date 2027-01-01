use serde::Serialize;
use sparkflow_core_search::{SearchEngine, SearchItem};
use sparkflow_fixture_generator::{Candidate, generate_fixtures};
use sparkflow_ui_protocol::{
    Component, Key, KeyboardMode, KeyboardReducer, KeyboardState, List, ListItem, PrimitiveCommon,
    SemanticNode, UiCapabilities, UiStateSnapshot, validate_snapshot,
};
use std::env;
use std::hint::black_box;
use std::process::Command;
use std::time::{Duration, Instant};

const QUERY_LIMIT: usize = 10;
const QUERY_SAMPLES: usize = 32;
const SELECTION_STEPS: usize = 1_000;
const SEARCH_BUDGET_MS: f64 = 5.0;
const SELECTION_BUDGET_MS: f64 = 8.0;
const KEYBOARD_BUDGET_MS: f64 = 20.0;

#[derive(Debug, Clone, Copy, Serialize)]
struct Percentiles {
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    samples: usize,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkMetric {
    name: String,
    percentile: Percentiles,
    budget_ms: Option<f64>,
    passed: bool,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct MemoryBaseline {
    rss_bytes: Option<u64>,
    source: String,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkReport {
    schema_version: u32,
    runner: String,
    release_profile: bool,
    enforce: bool,
    metrics: Vec<BenchmarkMetric>,
    memory: MemoryBaseline,
    passed: bool,
}

fn main() {
    let enforce = env::args().skip(1).any(|arg| arg == "--enforce");
    let report = run_benchmarks(enforce);
    match serde_json::to_string_pretty(&report) {
        Ok(json) => {
            println!("{json}");
            println!("\n# Sparkflow benchmark report\n");
            print_markdown(&report);
        }
        Err(error) => {
            eprintln!("failed to encode benchmark report: {error}");
            std::process::exit(2);
        }
    }
    if enforce && !report.passed {
        std::process::exit(1);
    }
}

fn run_benchmarks(enforce: bool) -> BenchmarkReport {
    let fixtures = generate_fixtures();
    let hot_items: Vec<_> = fixtures[..5_000].iter().map(to_search_item).collect();
    let all_items: Vec<_> = fixtures.iter().map(to_search_item).collect();
    let hot_metric = measure_search(
        "5k_hot_index_cold_query",
        hot_items,
        &fixtures[..5_000],
        Some(SEARCH_BUDGET_MS),
    );
    let full_metric = measure_search("50k_mixed_cjk_emoji_cold_query", all_items, &fixtures, None);
    let selection_metric = measure_selection_latency(&fixtures);
    let keyboard_metric = measure_keyboard_latency();
    let memory = memory_baseline();
    let metrics = vec![hot_metric, full_metric, selection_metric, keyboard_metric];
    let passed = metrics.iter().all(|metric| metric.passed);
    BenchmarkReport {
        schema_version: 1,
        runner: "sparkflow-benchmark-runner".to_owned(),
        release_profile: cfg!(not(debug_assertions)),
        enforce,
        metrics,
        memory,
        passed,
    }
}

fn to_search_item(candidate: &Candidate) -> SearchItem {
    let mut item = SearchItem::new(
        format!("candidate-{}", candidate.id),
        candidate.title.clone(),
        candidate.search_text.clone(),
    );
    item.source = candidate.kind.clone();
    item.use_count = candidate.id % 17;
    item.last_used_unix_ms = 1_700_000_000_000_u64.saturating_sub(u64::from(candidate.id));
    item
}

fn measure_search(
    name: &str,
    items: Vec<SearchItem>,
    candidates: &[Candidate],
    budget_ms: Option<f64>,
) -> BenchmarkMetric {
    let engine = SearchEngine::new(items, 64);
    let queries = query_set(candidates);
    let mut samples = Vec::with_capacity(queries.len() * QUERY_SAMPLES);
    for repetition in 0..QUERY_SAMPLES {
        for query in &queries {
            let started = Instant::now();
            let response = engine.query(query, QUERY_LIMIT);
            black_box(response.results.len());
            samples.push(started.elapsed());
        }
        if repetition == 0 {
            // The first pass is intentionally retained. It observes cold matcher state.
            black_box(engine.snapshot().generation);
        }
    }
    let percentile = summarize(&samples);
    let detail = format!(
        "{} deterministic mixed-language queries × {QUERY_SAMPLES} passes",
        queries.len()
    );
    BenchmarkMetric {
        name: name.to_owned(),
        percentile,
        passed: budget_ms.is_none_or(|budget| percentile.p95_ms <= budget),
        budget_ms,
        detail,
    }
}

fn query_set(candidates: &[Candidate]) -> Vec<String> {
    let mut queries = vec![
        "workflow".to_owned(),
        "文件".to_owned(),
        "日本語".to_owned(),
        "프로젝트".to_owned(),
        "🚀".to_owned(),
        "candidate".to_owned(),
        "资料 workflow".to_owned(),
        "carg test".to_owned(),
        "nonexistent-query".to_owned(),
    ];
    for candidate in candidates
        .iter()
        .step_by((candidates.len() / 7).max(1))
        .take(7)
    {
        let token = candidate
            .title
            .split_whitespace()
            .next()
            .unwrap_or("candidate");
        queries.push(token.to_owned());
    }
    queries
}

fn measure_selection_latency(candidates: &[Candidate]) -> BenchmarkMetric {
    let mut reducer =
        KeyboardReducer::new(KeyboardState::new(KeyboardMode::List, candidates.len(), 0));
    let mut samples = Vec::with_capacity(SELECTION_STEPS);
    let mut snapshots = 0usize;
    for step in 0..SELECTION_STEPS {
        let key = if step % 3 == 0 { Key::Up } else { Key::Down };
        let started = Instant::now();
        let action = reducer.dispatch(key);
        black_box(action);
        let snapshot = build_snapshot(reducer.state(), candidates, step as u64);
        if validate_snapshot(&snapshot, &snapshot_limits()).is_ok() {
            snapshots += 1;
        }
        black_box(snapshot.sequence);
        samples.push(started.elapsed());
    }
    let percentile = summarize(&samples);
    BenchmarkMetric {
        name: "selection_move_and_ui_snapshot_rebuild".to_owned(),
        percentile,
        budget_ms: Some(SELECTION_BUDGET_MS),
        passed: snapshots == SELECTION_STEPS && percentile.p95_ms <= SELECTION_BUDGET_MS,
        detail: format!("{snapshots}/{SELECTION_STEPS} snapshots validated"),
    }
}

fn build_snapshot(
    state: &KeyboardState,
    candidates: &[Candidate],
    sequence: u64,
) -> UiStateSnapshot {
    let selected = state.selected_index.min(candidates.len().saturating_sub(1));
    let items = candidates
        .iter()
        .take(24)
        .map(|candidate| candidate.title.clone())
        .collect();
    let list = List {
        common: PrimitiveCommon::new("workflow-list", "Workflow results"),
        items,
        selected_index: selected.min(23),
        empty_label: "No results".to_owned(),
    };
    let (selected_title, selected_path) = candidates
        .get(selected)
        .map(|item| (item.title.clone(), item.path.clone()))
        .unwrap_or_else(|| ("No results".to_owned(), String::new()));
    let root = SemanticNode::new("root", "Sparkflow launcher", Component::List(list))
        .with_children(vec![SemanticNode::new(
            "selected-item",
            selected_title.clone(),
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new("selected-item", selected_title.clone()),
                title: selected_title,
                subtitle: Some(selected_path),
                status: None,
            }),
        )]);
    UiStateSnapshot {
        protocol_version: 1,
        sequence,
        keyboard: state.clone(),
        capabilities: UiCapabilities::default(),
        root,
        execution: None,
    }
}

fn snapshot_limits() -> sparkflow_ui_protocol::UiLimits {
    sparkflow_ui_protocol::UiLimits::default()
}

fn measure_keyboard_latency() -> BenchmarkMetric {
    let mut samples = Vec::with_capacity(2_000);
    let mut transitions = 0usize;
    let mut reducer = KeyboardReducer::new(KeyboardState::new(KeyboardMode::List, 32, 0));
    for step in 0..2_000 {
        let key = match step % 7 {
            0 => Key::Right,
            1 => Key::Tab,
            2 => Key::Enter,
            3 => Key::Escape,
            4 => Key::Down,
            5 => Key::Enter,
            _ => Key::Escape,
        };
        let started = Instant::now();
        black_box(reducer.dispatch(key));
        samples.push(started.elapsed());
        transitions += 1;
    }
    let percentile = summarize(&samples);
    BenchmarkMetric {
        name: "keyboard_three_state_and_permission_transition".to_owned(),
        percentile,
        budget_ms: Some(KEYBOARD_BUDGET_MS),
        passed: percentile.p95_ms <= KEYBOARD_BUDGET_MS,
        detail: format!("{transitions} reducer transitions"),
    }
}

fn summarize(samples: &[Duration]) -> Percentiles {
    let mut values: Vec<_> = samples.iter().map(|sample| duration_ms(*sample)).collect();
    values.sort_by(f64::total_cmp);
    Percentiles {
        p50_ms: percentile(&values, 0.50),
        p95_ms: percentile(&values, 0.95),
        p99_ms: percentile(&values, 0.99),
        samples: values.len(),
    }
}

fn percentile(values: &[f64], rank: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let index = ((values.len() - 1) as f64 * rank).ceil() as usize;
    values[index.min(values.len() - 1)]
}

fn duration_ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

fn memory_baseline() -> MemoryBaseline {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|value| value.parse::<u64>().ok())
            {
                return MemoryBaseline {
                    rss_bytes: Some(pages.saturating_mul(4096)),
                    source: "linux:/proc/self/statm rss".to_owned(),
                };
            }
        }
    }
    let pid = std::process::id().to_string();
    #[cfg(windows)]
    if let Ok(output) = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!("(Get-Process -Id {pid}).WorkingSet64"),
        ])
        .output()
        && output.status.success()
        && let Ok(text) = String::from_utf8(output.stdout)
        && let Ok(bytes) = text.trim().parse::<u64>()
    {
        return MemoryBaseline {
            rss_bytes: Some(bytes),
            source: "powershell:WorkingSet64".to_owned(),
        };
    }
    if let Ok(output) = Command::new("ps").args(["-o", "rss=", "-p", &pid]).output()
        && output.status.success()
        && let Ok(text) = String::from_utf8(output.stdout)
        && let Ok(kib) = text.trim().parse::<u64>()
    {
        return MemoryBaseline {
            rss_bytes: Some(kib.saturating_mul(1024)),
            source: "ps:rss".to_owned(),
        };
    }
    MemoryBaseline {
        rss_bytes: None,
        source: "unavailable".to_owned(),
    }
}

fn print_markdown(report: &BenchmarkReport) {
    println!("| Metric | p50 (ms) | p95 (ms) | p99 (ms) | Budget | Status |");
    println!("|---|---:|---:|---:|---:|---|");
    for metric in &report.metrics {
        let budget = metric
            .budget_ms
            .map_or_else(|| "n/a".to_owned(), |value| format!("{value:.3}"));
        let status = if metric.passed { "PASS" } else { "FAIL" };
        println!(
            "| {} | {:.3} | {:.3} | {:.3} | {} | {} |",
            metric.name,
            metric.percentile.p50_ms,
            metric.percentile.p95_ms,
            metric.percentile.p99_ms,
            budget,
            status
        );
    }
    let memory = report.memory.rss_bytes.map_or_else(
        || "unavailable".to_owned(),
        |bytes| format!("{bytes} bytes"),
    );
    println!("\nMemory baseline: {memory} ({})", report.memory.source);
    println!("Overall: {}", if report.passed { "PASS" } else { "FAIL" });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_uses_upper_rank_for_gate() {
        let values = [1.0, 2.0, 3.0, 4.0];
        assert_eq!(percentile(&values, 0.95), 4.0);
    }

    #[test]
    fn fixture_conversion_keeps_searchable_content() {
        let fixture = generate_fixtures().into_iter().next().expect("fixture");
        let item = to_search_item(&fixture);
        assert!(item.content.contains(&fixture.title));
        assert_eq!(item.id, "candidate-0");
    }

    #[test]
    fn keyboard_benchmark_transitions_are_bounded() {
        let metric = measure_keyboard_latency();
        assert_eq!(metric.percentile.samples, 2_000);
        assert!(metric.percentile.p95_ms < KEYBOARD_BUDGET_MS);
    }

    #[test]
    fn snapshot_is_validated() {
        let fixtures = generate_fixtures();
        let state = KeyboardState::new(KeyboardMode::List, fixtures.len(), 0);
        let snapshot = build_snapshot(&state, &fixtures, 1);
        assert!(validate_snapshot(&snapshot, &snapshot_limits()).is_ok());
    }
}
