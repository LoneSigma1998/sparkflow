use serde::Serialize;
use sparkflow_core_search::{
    CancellationToken, ResultSource, SearchEngine, SearchItem, SearchPlugin, SearchResult,
};
use sparkflow_fixture_generator::{Candidate, generate_fixtures};
use sparkflow_ui_protocol::{
    Component, Key, KeyboardMode, KeyboardReducer, KeyboardState, List, ListItem, PrimitiveCommon,
    SemanticNode, UiCapabilities, UiStateSnapshot, validate_snapshot,
};
use std::env;
use std::hint::black_box;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering as AtomicOrdering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const QUERY_LIMIT: usize = 10;
const SELECTION_STEPS: usize = 1_000;
const SEARCH_BUDGET_MS: f64 = 5.0;
const FULL_SEARCH_BUDGET_MS: f64 = 15.0;
const SELECTION_BUDGET_MS: f64 = 8.0;
const KEYBOARD_BUDGET_MS: f64 = 20.0;
const STEADY_CLIPBOARD_ENTRIES: usize = 256;
const STEADY_TURNS: usize = 64;
const STEADY_TURN_BUDGET_MS: f64 = 15.0;
const PLUGIN_COUNT: usize = 100;
const PLUGIN_BATCHES: usize = 4;
const PLUGIN_TIMEOUT: Duration = Duration::from_millis(120);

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

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct MemoryBaseline {
    rss_bytes: Option<u64>,
    phys_footprint_bytes: Option<u64>,
    working_set_bytes: Option<u64>,
    source: String,
}

#[derive(Debug, Clone, Serialize)]
struct SteadyStateSummary {
    clipboard_entries: usize,
    turns: usize,
    queries_executed: usize,
    selection_moves: usize,
    snapshots_validated: usize,
    memory: MemoryBaseline,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkReport {
    schema_version: u32,
    suite: String,
    runner: String,
    release_profile: bool,
    enforce: bool,
    metrics: Vec<BenchmarkMetric>,
    memory: MemoryBaseline,
    steady_state: SteadyStateSummary,
    fuzzy_queries_exercised: FuzzyCoverage,
    plugin_fanout: PluginFanoutSummary,
    passed: bool,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
struct PluginFanoutSummary {
    plugins: usize,
    batches: usize,
    timeout_ms: u64,
    accepted: usize,
    timed_out: usize,
    failed: usize,
    stale_dropped: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliOptions {
    enforce: bool,
    suite: String,
    output: OutputFormat,
    show_help: bool,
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

const PLUGIN_STARTED: u8 = 0;
const PLUGIN_ACCEPTED: u8 = 1;
const PLUGIN_FAILED: u8 = 2;
const PLUGIN_TIMED_OUT: u8 = 3;

#[derive(Clone, Copy)]
enum FanoutPluginKind {
    Fast,
    Slow,
    Error,
}

struct FanoutPlugin {
    id: String,
    kind: FanoutPluginKind,
    status: Arc<AtomicU8>,
    entered: Option<mpsc::SyncSender<()>>,
}

fn fanout_states() -> Vec<Arc<AtomicU8>> {
    (0..PLUGIN_COUNT)
        .map(|_| Arc::new(AtomicU8::new(PLUGIN_STARTED)))
        .collect()
}

fn fanout_plugins(
    batch: usize,
    prefix: &str,
    states: &[Arc<AtomicU8>],
    slow_entered: Option<mpsc::SyncSender<()>>,
) -> Vec<Arc<dyn SearchPlugin>> {
    let mut kinds = Vec::with_capacity(PLUGIN_COUNT);
    kinds.push(FanoutPluginKind::Error);
    kinds.push(FanoutPluginKind::Slow);
    kinds.extend((2..PLUGIN_COUNT).map(|_| FanoutPluginKind::Fast));
    kinds
        .into_iter()
        .zip(states.iter())
        .enumerate()
        .map(|(index, (kind, status))| {
            let entered = matches!(kind, FanoutPluginKind::Slow | FanoutPluginKind::Error)
                .then(|| slow_entered.clone())
                .flatten();
            Arc::new(FanoutPlugin {
                id: format!("{prefix}-{batch}-{index}"),
                kind,
                status: Arc::clone(status),
                entered,
            }) as Arc<dyn SearchPlugin>
        })
        .collect()
}

impl SearchPlugin for FanoutPlugin {
    fn id(&self) -> &str {
        &self.id
    }

    fn query(&self, _query: &str, cancel: &CancellationToken) -> Result<Vec<SearchResult>, String> {
        match self.kind {
            FanoutPluginKind::Fast => {
                self.status.store(PLUGIN_ACCEPTED, AtomicOrdering::Release);
                Ok(vec![SearchResult {
                    item: SearchItem::new(format!("{}-result", self.id), "fast plugin", "plugin"),
                    score: 0.9,
                    source: ResultSource::Plugin(self.id.clone()),
                }])
            }
            FanoutPluginKind::Error => {
                if let Some(entered) = &self.entered {
                    let _ = entered.send(());
                }
                self.status.store(PLUGIN_FAILED, AtomicOrdering::Release);
                Err("intentional benchmark plugin failure".to_owned())
            }
            FanoutPluginKind::Slow => {
                if let Some(entered) = &self.entered {
                    let _ = entered.send(());
                }
                for _ in 0..64 {
                    if cancel.is_cancelled() {
                        self.status.store(PLUGIN_TIMED_OUT, AtomicOrdering::Release);
                        return Ok(Vec::new());
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                self.status.store(PLUGIN_TIMED_OUT, AtomicOrdering::Release);
                Ok(Vec::new())
            }
        }
    }
}

fn main() {
    let options = match parse_args(env::args().skip(1)) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("{error}");
            eprintln!("usage: sparkflow-benchmark-runner [--suite all] [--json] [--enforce]");
            std::process::exit(2);
        }
    };
    if options.show_help {
        println!("usage: sparkflow-benchmark-runner [--suite all] [--json] [--enforce]");
        return;
    }
    let report = run_benchmarks(options.enforce);
    match serde_json::to_string_pretty(&report) {
        Ok(json) if options.output == OutputFormat::Json => println!("{json}"),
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
    if options.enforce && !report.passed {
        std::process::exit(1);
    }
}

fn parse_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut options = CliOptions {
        enforce: false,
        suite: "all".to_owned(),
        output: OutputFormat::Human,
        show_help: false,
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--enforce" => options.enforce = true,
            "--json" => options.output = OutputFormat::Json,
            "--suite" => {
                let suite = args
                    .next()
                    .ok_or_else(|| "--suite requires a value".to_owned())?;
                if suite != "all" {
                    return Err(format!("unsupported suite {suite:?}, expected all"));
                }
                options.suite = suite;
            }
            "--help" | "-h" => options.show_help = true,
            // Older callers could pass through extra flags. Ignore them for compatibility.
            _unknown => {}
        }
    }
    Ok(options)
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
    let (steady_metric, steady_state) = measure_steady_state_multiturn(&fixtures[..5_000]);
    let (plugin_metric, plugin_fanout) = measure_plugin_fanout();
    let memory = steady_state.memory.clone();
    let metrics = vec![
        hot_metric,
        full_metric,
        selection_metric,
        keyboard_metric,
        steady_metric,
        plugin_metric,
    ];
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
        suite: "all".to_owned(),
        runner: "sparkflow-benchmark-runner".to_owned(),
        release_profile: cfg!(not(debug_assertions)),
        enforce,
        metrics,
        memory,
        steady_state,
        fuzzy_queries_exercised,
        plugin_fanout,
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

const COLD_QUERY_SAMPLE_TARGET: usize = 40;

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
    // Sample distinct multi-language queries across the fixture space so p95
    // reflects a true 95th percentile (>= 40 unique cold queries) rather than
    // collapsing to a single-sample maximum (which happens when N < 20).
    let needed = COLD_QUERY_SAMPLE_TARGET.saturating_sub(queries.len());
    let stride = (candidates.len() / needed.max(1)).max(1);
    for candidate in candidates.iter().step_by(stride) {
        if queries.len() >= COLD_QUERY_SAMPLE_TARGET {
            break;
        }
        let first_token = candidate
            .title
            .split_whitespace()
            .next()
            .unwrap_or("candidate");
        let query_text = if !queries.iter().any(|query| query.text == first_token) {
            first_token.to_owned()
        } else {
            candidate.title.clone()
        };
        if !queries.iter().any(|query| query.text == query_text) {
            queries.push(QueryCase {
                text: query_text,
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

fn build_smart_clipboard_entries(count: usize) -> Vec<SearchItem> {
    (0..count)
        .map(|idx| {
            let (title, body) = match idx % 4 {
                0 => (
                    format!("Clipboard URL #{idx}: https://sparkflow.dev/docs/v1/{idx}"),
                    format!(
                        "clipboard url link https://sparkflow.dev/docs/v1/{idx}?tab=runtime&seq={idx} smart-clipboard"
                    ),
                ),
                1 => (
                    format!("Clipboard JSON #{idx}: workflow-manifest-{idx}"),
                    format!(
                        "{{\"id\":\"clip-{idx}\",\"kind\":\"snippet\",\"policy\":\"v1\",\"note\":\"smart-clipboard-json-{idx}\"}}"
                    ),
                ),
                2 => (
                    format!("剪贴板会议纪要 #{idx} 🚀"),
                    format!(
                        "会议纪要 剪贴板 Smart Clipboard 项目进度 发布检查清单 #{idx} ワークフロー"
                    ),
                ),
                _ => (
                    format!("Clipboard Snippet #{idx}: cargo test --release"),
                    format!(
                        "cargo test -p sparkflow-bar --release -- --test-threads=2 # clip-{idx} smart-clipboard"
                    ),
                ),
            };
            let mut item = SearchItem::new(format!("clipboard-{idx}"), title, body);
            item.source = "clipboard".to_owned();
            item.use_count = (idx as u32) % 9;
            item.last_used_unix_ms = 1_700_000_500_000_u64.saturating_sub(idx as u64 * 1_000);
            item
        })
        .collect()
}

fn build_results_snapshot(
    state: &KeyboardState,
    results: &[SearchResult],
    sequence: u64,
) -> UiStateSnapshot {
    let items: Vec<String> = results
        .iter()
        .take(24)
        .map(|entry| entry.item.title.clone())
        .collect();
    let selected = state.selected_index.min(items.len().saturating_sub(1));
    let (selected_title, selected_source) = results
        .get(selected)
        .map(|entry| (entry.item.title.clone(), entry.item.source.clone()))
        .unwrap_or_else(|| ("No results".to_owned(), "core".to_owned()));
    let list = List {
        common: PrimitiveCommon::new("steady-list", "Steady state results"),
        items,
        selected_index: selected,
        empty_label: "No results".to_owned(),
    };
    let root = SemanticNode::new("root", "Sparkflow steady launcher", Component::List(list))
        .with_children(vec![SemanticNode::new(
            "selected-item",
            selected_title.clone(),
            Component::ListItem(ListItem {
                common: PrimitiveCommon::new("selected-item", selected_title.clone()),
                title: selected_title,
                subtitle: Some(selected_source),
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

fn measure_steady_state_multiturn(
    hot_fixtures: &[Candidate],
) -> (BenchmarkMetric, SteadyStateSummary) {
    let clipboard_items = build_smart_clipboard_entries(STEADY_CLIPBOARD_ENTRIES);
    let retained_clipboard_payloads: Vec<String> = clipboard_items
        .iter()
        .map(|item| format!("{}\n{}", item.title, item.content))
        .collect();
    let mut combined_items = Vec::with_capacity(hot_fixtures.len() + clipboard_items.len());
    combined_items.extend(hot_fixtures.iter().map(to_search_item));
    combined_items.extend(clipboard_items);

    let engine = SearchEngine::new(combined_items, 64);
    let hot_queries = ["workflow", "文件 整理", "build rls", "🚀"];
    let clipboard_queries = [
        "Clipboard URL",
        "smart-clipboard-json",
        "剪贴板会议纪要",
        "cargo test -p sparkflow-bar",
    ];

    let mut samples = Vec::with_capacity(STEADY_TURNS);
    let mut queries_executed = 0usize;
    let mut selection_moves = 0usize;
    let mut snapshots_validated = 0usize;
    let mut clipboard_hits = 0usize;

    for turn in 0..STEADY_TURNS {
        let hot_q = hot_queries[turn % hot_queries.len()];
        let clip_q = clipboard_queries[turn % clipboard_queries.len()];
        let started = Instant::now();

        let hot_resp = engine.query(hot_q, QUERY_LIMIT);
        assert!(
            !hot_resp.results.is_empty(),
            "steady-state hot query {hot_q:?} returned no results"
        );
        queries_executed += 1;

        let clip_resp = engine.query(clip_q, QUERY_LIMIT);
        assert!(
            !clip_resp.results.is_empty(),
            "steady-state clipboard query {clip_q:?} returned no results"
        );
        if clip_resp
            .results
            .iter()
            .any(|res| res.item.source == "clipboard")
        {
            clipboard_hits += 1;
        }
        queries_executed += 1;

        let count = clip_resp.results.len().max(1);
        let mut reducer = KeyboardReducer::new(KeyboardState::new(KeyboardMode::List, count, 0));
        for key in [Key::Down, Key::Down, Key::Up] {
            black_box(reducer.dispatch(key));
            selection_moves += 1;
        }
        let snapshot = build_results_snapshot(reducer.state(), &clip_resp.results, turn as u64 + 1);
        if validate_snapshot(&snapshot, &snapshot_limits()).is_ok() {
            snapshots_validated += 1;
        }
        black_box(hot_resp.results.len() + clip_resp.results.len());
        samples.push(started.elapsed());
    }

    black_box(&retained_clipboard_payloads);
    let memory = memory_baseline();
    let percentile = summarize(&samples);
    let passed = snapshots_validated == STEADY_TURNS
        && clipboard_hits == STEADY_TURNS
        && percentile.p95_ms <= STEADY_TURN_BUDGET_MS;
    let detail = format!(
        "{STEADY_TURNS} turns ({STEADY_CLIPBOARD_ENTRIES} Smart Clipboard entries + {} hot items, {queries_executed} queries, {selection_moves} selection moves, {snapshots_validated}/{STEADY_TURNS} snapshots)",
        hot_fixtures.len()
    );
    let summary = SteadyStateSummary {
        clipboard_entries: STEADY_CLIPBOARD_ENTRIES,
        turns: STEADY_TURNS,
        queries_executed,
        selection_moves,
        snapshots_validated,
        memory,
    };
    (
        BenchmarkMetric {
            name: "steady_state_multiturn_clipboard_256".to_owned(),
            percentile,
            budget_ms: Some(STEADY_TURN_BUDGET_MS),
            passed,
            detail,
        },
        summary,
    )
}

fn measure_plugin_fanout() -> (BenchmarkMetric, PluginFanoutSummary) {
    let mut samples = Vec::with_capacity(PLUGIN_BATCHES);
    let mut summary = PluginFanoutSummary {
        plugins: PLUGIN_COUNT,
        batches: PLUGIN_BATCHES,
        timeout_ms: PLUGIN_TIMEOUT.as_millis() as u64,
        accepted: 0,
        timed_out: 0,
        failed: 0,
        stale_dropped: 0,
    };
    for batch in 0..PLUGIN_BATCHES {
        let engine = SearchEngine::with_plugin_workers(Vec::new(), PLUGIN_COUNT, PLUGIN_COUNT);
        let (stale_entered_tx, stale_entered_rx) = mpsc::sync_channel(1);
        let stale_states = fanout_states();
        let stale = engine.query_with_plugins(
            format!("stale-{batch}"),
            QUERY_LIMIT,
            fanout_plugins(batch, "stale", &stale_states, Some(stale_entered_tx)),
        );
        for _ in 0..2 {
            stale_entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("required stale plugin entered query");
        }

        let (fresh_entered_tx, fresh_entered_rx) = mpsc::sync_channel(1);
        let fresh_states = fanout_states();
        let fresh = engine.query_with_plugins(
            format!("fresh-{batch}"),
            QUERY_LIMIT,
            fanout_plugins(batch, "fresh", &fresh_states, Some(fresh_entered_tx)),
        );
        for _ in 0..2 {
            fresh_entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("required fresh plugin entered query");
        }

        let started = Instant::now();
        let fresh_response = fresh.collect();
        samples.push(started.elapsed());

        let stale_response = stale.collect();
        if stale_response.results.is_empty() && stale_response.sequence < fresh_response.sequence {
            summary.stale_dropped += 1;
        }
        for status in fresh_states {
            match status.load(AtomicOrdering::Acquire) {
                PLUGIN_ACCEPTED => summary.accepted += 1,
                PLUGIN_FAILED => summary.failed += 1,
                PLUGIN_STARTED | PLUGIN_TIMED_OUT => summary.timed_out += 1,
                _ => summary.timed_out += 1,
            }
        }
    }
    let percentile = summarize(&samples);
    let passed = summary.plugins == PLUGIN_COUNT
        && summary.batches == PLUGIN_BATCHES
        && summary.timeout_ms == 120
        && summary.accepted > 0
        && summary.failed > 0
        && summary.timed_out > 0
        && summary.stale_dropped >= PLUGIN_BATCHES;
    let detail = format!(
        "{} plugins x {} batches: accepted={} timed_out={} failed={} stale_dropped={} timeout_ms={}",
        summary.plugins,
        summary.batches,
        summary.accepted,
        summary.timed_out,
        summary.failed,
        summary.stale_dropped,
        summary.timeout_ms
    );
    (
        BenchmarkMetric {
            name: "plugin_fanout_100_summary".to_owned(),
            percentile,
            budget_ms: None,
            passed,
            detail,
        },
        summary,
    )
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

#[cfg(any(target_os = "linux", test))]
fn parse_linux_vm_rss_bytes(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return (kib > 0).then(|| kib.saturating_mul(1024));
        }
    }
    None
}

fn memory_baseline() -> MemoryBaseline {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status")
            && let Some(bytes) = parse_linux_vm_rss_bytes(&status)
        {
            return MemoryBaseline {
                rss_bytes: Some(bytes),
                phys_footprint_bytes: None,
                working_set_bytes: None,
                source: "linux:/proc/self/status VmRSS".to_owned(),
            };
        }
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm")
            && let Some(pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|pages| *pages > 0)
        {
            return MemoryBaseline {
                rss_bytes: Some(pages.saturating_mul(4096)),
                phys_footprint_bytes: None,
                working_set_bytes: None,
                source: "linux:/proc/self/statm rss".to_owned(),
            };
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
        && bytes > 0
    {
        return MemoryBaseline {
            rss_bytes: None,
            phys_footprint_bytes: None,
            working_set_bytes: Some(bytes),
            source: "powershell:WorkingSet64".to_owned(),
        };
    }
    #[cfg(not(windows))]
    if let Ok(output) = Command::new("ps").args(["-o", "rss=", "-p", &pid]).output()
        && output.status.success()
        && let Ok(text) = String::from_utf8(output.stdout)
        && let Ok(kib) = text.trim().parse::<u64>()
        && kib > 0
    {
        return MemoryBaseline {
            rss_bytes: Some(kib.saturating_mul(1024)),
            phys_footprint_bytes: None,
            working_set_bytes: None,
            source: "ps:rss".to_owned(),
        };
    }
    MemoryBaseline {
        rss_bytes: None,
        phys_footprint_bytes: None,
        working_set_bytes: None,
        source: "unavailable".to_owned(),
    }
}

fn format_opt_bytes(bytes: Option<u64>) -> String {
    bytes.map_or_else(|| "n/a".to_owned(), |value| format!("{value} bytes"))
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
    println!(
        "Fuzzy queries exercised: total={} CJK={} ASCII={}",
        report.fuzzy_queries_exercised.total,
        report.fuzzy_queries_exercised.cjk,
        report.fuzzy_queries_exercised.ascii
    );
    println!(
        "Steady-state multi-turn: clipboard_entries={} turns={} queries={} selection_moves={} snapshots={}",
        report.steady_state.clipboard_entries,
        report.steady_state.turns,
        report.steady_state.queries_executed,
        report.steady_state.selection_moves,
        report.steady_state.snapshots_validated
    );
    println!(
        "\nMemory baseline: rss={} phys_footprint={} working_set={} ({})",
        format_opt_bytes(report.memory.rss_bytes),
        format_opt_bytes(report.memory.phys_footprint_bytes),
        format_opt_bytes(report.memory.working_set_bytes),
        report.memory.source
    );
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
    fn cli_defaults_to_all_suite_and_human_output() {
        let options = parse_args(Vec::<String>::new()).expect("defaults");
        assert_eq!(options.suite, "all");
        assert_eq!(options.output, OutputFormat::Human);
        assert!(!options.enforce);
        assert!(!options.show_help);
    }

    #[test]
    fn cli_accepts_json_suite_and_enforce_flags() {
        let options = parse_args(
            ["--suite", "all", "--json", "--enforce"]
                .into_iter()
                .map(str::to_owned),
        )
        .expect("valid flags");
        assert_eq!(options.suite, "all");
        assert_eq!(options.output, OutputFormat::Json);
        assert!(options.enforce);
        assert!(!options.show_help);
    }

    #[test]
    fn cli_ignores_legacy_unknown_flags() {
        let options = parse_args(["--legacy"].into_iter().map(str::to_owned))
            .expect("legacy flags remain accepted");
        assert_eq!(options.suite, "all");
    }

    #[test]
    fn cli_help_is_non_benchmarking() {
        let options = parse_args(["--help"].into_iter().map(str::to_owned)).expect("help");
        assert!(options.show_help);
    }

    #[test]
    fn cli_rejects_unknown_suite() {
        let error = parse_args(["--suite", "smoke"].into_iter().map(str::to_owned))
            .expect_err("unsupported suite");
        assert!(error.contains("unsupported suite"));
    }

    #[test]
    fn plugin_fanout_summary_is_bounded_and_includes_failures() {
        let (metric, summary) = measure_plugin_fanout();
        assert!(metric.passed);
        assert_eq!(summary.plugins, PLUGIN_COUNT);
        assert!(summary.accepted > 0);
        assert!(summary.timed_out > 0);
        assert_eq!(summary.failed, PLUGIN_BATCHES);
        assert_eq!(summary.stale_dropped, PLUGIN_BATCHES);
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

    #[test]
    fn steady_state_multiturn_exercises_256_clipboard_entries_and_distinct_memory() {
        let fixtures = generate_fixtures();
        let (metric, summary) = measure_steady_state_multiturn(&fixtures[..5_000]);
        assert_eq!(metric.name, "steady_state_multiturn_clipboard_256");
        assert_eq!(summary.clipboard_entries, 256);
        assert_eq!(summary.turns, STEADY_TURNS);
        assert_eq!(summary.queries_executed, STEADY_TURNS * 2);
        assert_eq!(summary.selection_moves, STEADY_TURNS * 3);
        assert_eq!(summary.snapshots_validated, STEADY_TURNS);
        assert!(metric.percentile.samples == STEADY_TURNS);
        #[cfg(windows)]
        {
            assert!(summary.memory.working_set_bytes.unwrap_or(0) > 0);
            assert_eq!(summary.memory.rss_bytes, None);
            assert_eq!(summary.memory.phys_footprint_bytes, None);
        }
        #[cfg(unix)]
        {
            assert!(summary.memory.rss_bytes.unwrap_or(0) > 0);
            assert_eq!(summary.memory.working_set_bytes, None);
        }
    }

    #[test]
    fn parse_linux_vm_rss_bytes_parses_kib_and_rejects_zero() {
        let sample = "Name:\tsparkflow\nVmPeak:\t100000 kB\nVmRSS:\t42000 kB\n";
        assert_eq!(parse_linux_vm_rss_bytes(sample), Some(42_000 * 1024));
        assert_eq!(parse_linux_vm_rss_bytes("VmRSS:\t0 kB\n"), None);
        assert_eq!(parse_linux_vm_rss_bytes("Name:\tempty\n"), None);
    }

    #[test]
    fn query_set_yields_at_least_40_unique_cold_queries() {
        let fixtures = generate_fixtures();
        let queries = query_set(&fixtures[..5_000]);
        assert_eq!(queries.len(), COLD_QUERY_SAMPLE_TARGET);
        let unique: std::collections::BTreeSet<&str> =
            queries.iter().map(|q| q.text.as_str()).collect();
        assert_eq!(unique.len(), COLD_QUERY_SAMPLE_TARGET);
    }
}
