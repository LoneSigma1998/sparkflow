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
const SELECTION_STEPS: usize = 1_000;
const SEARCH_BUDGET_MS: f64 = 5.0;
const FULL_SEARCH_BUDGET_MS: f64 = 15.0;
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
    fuzzy_queries_exercised: FuzzyCoverage,
    passed: bool,
}

#[derive(Debug, Clone, Copy, Serialize)]
struct FuzzyCoverage {
    total: usize,
    cjk: usize,
    ascii: usize,
}

#[derive(Debug, Clone, Copy)]
enum QueryKind {
    Exact,
    CjkFuzzy,
    AsciiFuzzy,
}

#[derive(Debug, Clone)]
struct QueryCase {
    text: String,
    kind: QueryKind,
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
    let (hot_metric, hot_fuzzy) = measure_search(
        "5k_hot_index_cold_query",
        hot_items,
        &fixtures[..5_000],
        Some(SEARCH_BUDGET_MS),
    );
    let (full_metric, full_fuzzy) = measure_search(
        "50k_mixed_cjk_emoji_cold_query",
        all_items,
        &fixtures,
        Some(FULL_SEARCH_BUDGET_MS),
    );
    let selection_metric = measure_selection_latency(&fixtures);
    let keyboard_metric = measure_keyboard_latency();
    let memory = memory_baseline();
    let metrics = vec![hot_metric, full_metric, selection_metric, keyboard_metric];
    let fuzzy_queries_exercised = FuzzyCoverage {
        total: hot_fuzzy.total + full_fuzzy.total,
        cjk: hot_fuzzy.cjk + full_fuzzy.cjk,
        ascii: hot_fuzzy.ascii + full_fuzzy.ascii,
    };
    let passed = metrics.iter().all(|metric| metric.passed)
        && fuzzy_queries_exercised.cjk > 0
        && fuzzy_queries_exercised.ascii > 0
        && (!enforce || cfg!(not(debug_assertions)));
    BenchmarkReport {
        schema_version: 1,
        runner: "sparkflow-benchmark-runner".to_owned(),
        release_profile: cfg!(not(debug_assertions)),
        enforce,
        metrics,
        memory,
        fuzzy_queries_exercised,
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
) -> (BenchmarkMetric, FuzzyCoverage) {
    let engine = SearchEngine::new(items, 64);
    let queries = query_set(candidates);
    let mut samples = Vec::with_capacity(queries.len());
    let mut fuzzy = FuzzyCoverage {
        total: 0,
        cjk: 0,
        ascii: 0,
    };
    for query in &queries {
        let started = Instant::now();
        let response = engine.query(&query.text, QUERY_LIMIT);
        if query.text != "nonexistent-query" {
            assert!(
                !response.results.is_empty(),
                "positive benchmark query {:?} returned no results",
                query.text
            );
        }
        black_box(response.results.len());
        samples.push(started.elapsed());
        match query.kind {
            QueryKind::CjkFuzzy if !response.results.is_empty() => {
                fuzzy.total += 1;
                fuzzy.cjk += 1;
            }
            QueryKind::AsciiFuzzy if !response.results.is_empty() => {
                fuzzy.total += 1;
                fuzzy.ascii += 1;
            }
            _ => {}
        }
    }
    let percentile = summarize(&samples);
    let detail = format!(
        "{} unique cold mixed-language queries with nucleo fuzzy coverage",
        queries.len()
    );
    (
        BenchmarkMetric {
            name: name.to_owned(),
            percentile,
            passed: budget_ms.is_none_or(|budget| percentile.p95_ms <= budget),
            budget_ms,
            detail,
        },
        fuzzy,
    )
}

fn query_set(candidates: &[Candidate]) -> Vec<QueryCase> {
    let mut queries = vec![
        QueryCase {
            text: "workflow".to_owned(),
            kind: QueryKind::Exact,
        },
        QueryCase {
            text: "文件 整理".to_owned(),
            kind: QueryKind::CjkFuzzy,
        },
        QueryCase {
            text: "会議 資料".to_owned(),
            kind: QueryKind::CjkFuzzy,
        },
        QueryCase {
            text: "한국어 검색".to_owned(),
            kind: QueryKind::CjkFuzzy,
        },
        QueryCase {
            text: "build rls".to_owned(),
            kind: QueryKind::AsciiFuzzy,
        },
        QueryCase {
            text: "projct".to_owned(),
            kind: QueryKind::AsciiFuzzy,
        },
        QueryCase {
            text: "日本語".to_owned(),
            kind: QueryKind::Exact,
        },
        QueryCase {
            text: "🚀".to_owned(),
            kind: QueryKind::Exact,
        },
        QueryCase {
            text: "nonexistent-query".to_owned(),
            kind: QueryKind::Exact,
        },
    ];
    for candidate in candidates
        .iter()
        .step_by((candidates.len() / 4).max(1))
        .take(4)
    {
        let token = candidate
            .title
            .split_whitespace()
            .next()
            .unwrap_or("candidate");
        if !queries.iter().any(|query| query.text == token) {
            queries.push(QueryCase {
                text: token.to_owned(),
                kind: QueryKind::Exact,
            });
        }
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
    let mut samples = Vec::with_capacity(6_000);
    let mut transitions = 0usize;
    let mut visited = [false; 3];
    for _ in 0..2_000 {
        let mut list = KeyboardReducer::new(KeyboardState::new(KeyboardMode::List, 32, 0));
        let started = Instant::now();
        black_box(list.dispatch(Key::Right));
        visited[0] = list.state().mode == KeyboardMode::PopoverForm;
        black_box(list.dispatch(Key::Tab));
        black_box(list.dispatch(Key::Escape));
        let mut confirm = KeyboardReducer::new(KeyboardState::permission_confirm(3));
        visited[2] = confirm.state().mode == KeyboardMode::PermissionConfirm;
        black_box(confirm.dispatch(Key::Tab));
        black_box(confirm.dispatch(Key::Enter));
        visited[1] = confirm.state().mode == KeyboardMode::List;
        samples.push(started.elapsed());
        transitions += 5;
    }
    let percentile = summarize(&samples);
    BenchmarkMetric {
        name: "keyboard_three_state_and_permission_transition".to_owned(),
        percentile,
        budget_ms: Some(KEYBOARD_BUDGET_MS),
        passed: visited.into_iter().all(|value| value) && percentile.p95_ms <= KEYBOARD_BUDGET_MS,
        detail: format!("{transitions} transitions across List, PopoverForm, PermissionConfirm"),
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
    let index = ((values.len() as f64 * rank).ceil() as usize).saturating_sub(1);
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
    println!(
        "Fuzzy queries exercised: total={} CJK={} ASCII={}",
        report.fuzzy_queries_exercised.total,
        report.fuzzy_queries_exercised.cjk,
        report.fuzzy_queries_exercised.ascii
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
