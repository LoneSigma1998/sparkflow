//! Sparkflow hot-path search engine.
//!
//! Reads use an immutable [`SearchIndexSnapshot`] loaded through `ArcSwap`, so a
//! query never takes a global lock. Writes build a new snapshot and atomically
//! publish it. Plugin calls are deliberately isolated to worker threads.

use arc_swap::ArcSwap;
use lru::LruCache;
use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config, Matcher, Utf32Str};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::num::NonZeroUsize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A candidate indexed by Core. `content` is a display/search projection only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchItem {
    pub id: String,
    pub title: String,
    pub content: String,
    pub source: String,
    pub last_used_unix_ms: u64,
    pub use_count: u32,
}

impl SearchItem {
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            content: content.into(),
            source: "core".into(),
            last_used_unix_ms: now_ms(),
            use_count: 0,
        }
    }

    fn searchable(&self) -> String {
        let mut text =
            String::with_capacity(self.title.len() + self.content.len() + self.source.len() + 2);
        text.push_str(&self.title);
        text.push('\n');
        text.push_str(&self.content);
        text.push('\n');
        text.push_str(&self.source);
        text
    }
}

/// Immutable data used by readers. Replacing this value is the only mutation
/// needed to refresh the hot-path index.
#[derive(Clone, Debug, Default)]
pub struct SearchIndexSnapshot {
    pub generation: u64,
    pub items: Arc<[SearchItem]>,
}

impl SearchIndexSnapshot {
    pub fn new(items: Vec<SearchItem>) -> Self {
        Self {
            generation: 0,
            items: items.into(),
        }
    }

    pub fn with_generation(mut self, generation: u64) -> Self {
        self.generation = generation;
        self
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchResult {
    pub item: SearchItem,
    pub score: f64,
    pub source: ResultSource,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResultSource {
    Core,
    Plugin(String),
}

#[derive(Clone, Debug)]
pub struct QueryResponse {
    pub sequence: u64,
    pub results: Vec<SearchResult>,
}

/// Results are normalized into a deterministic range before plugin rows are
/// admitted. Core rows always have the larger score budget.
pub const CORE_SCORE_BUDGET: f64 = 0.8;
pub const PLUGIN_SCORE_BUDGET: f64 = 0.2;
pub const PLUGIN_TIMEOUT: Duration = Duration::from_millis(120);

pub trait SearchPlugin: Send + Sync + 'static {
    fn id(&self) -> &str;
    fn query(&self, query: &str, cancel: &CancellationToken) -> Result<Vec<SearchResult>, String>;
}

#[derive(Clone, Default, Debug)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.0.store(true, AtomicOrdering::Release);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(AtomicOrdering::Acquire)
    }
}

pub struct PluginMergeHandle {
    pub sequence: u64,
    pub core_results: Vec<SearchResult>,
    receiver: mpsc::Receiver<Vec<SearchResult>>,
    cancellations: Arc<Mutex<Vec<(String, CancellationToken)>>>,
    latest_sequence: Arc<AtomicU64>,
}

impl PluginMergeHandle {
    pub fn cancel(&self) {
        if let Ok(cancellations) = self.cancellations.lock() {
            for (_, token) in cancellations.iter() {
                token.cancel();
            }
        }
    }

    /// Cancel one plugin without affecting other plugin workers.
    pub fn cancel_plugin(&self, plugin_id: &str) -> bool {
        let Ok(cancellations) = self.cancellations.lock() else {
            return false;
        };
        if let Some((_, token)) = cancellations.iter().find(|(id, _)| id == plugin_id) {
            token.cancel();
            true
        } else {
            false
        }
    }

    /// Waits for plugin workers up to the hard timeout. A plugin panic or error
    /// contributes no rows and cannot tear down the core process.
    pub fn collect(self) -> QueryResponse {
        let deadline = Instant::now() + PLUGIN_TIMEOUT;
        let mut merged = self.core_results;
        while Instant::now() < deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.receiver.recv_timeout(left) {
                Ok(mut rows) => merged.append(&mut rows),
                Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => {
                    break
                }
            }
        }
        if self.sequence < self.latest_sequence.load(AtomicOrdering::Acquire) {
            return QueryResponse {
                sequence: self.sequence,
                results: Vec::new(),
            };
        }
        merged.sort_by(result_order);
        QueryResponse {
            sequence: self.sequence,
            results: merged,
        }
    }
}

struct NormalizedIndex {
    texts: Arc<[String]>,
    frecencies: Arc<[f64]>,
    exact: HashMap<String, Arc<[usize]>>,
}

pub struct SearchEngine {
    snapshot: ArcSwap<SearchIndexSnapshot>,
    normalized: ArcSwap<NormalizedIndex>,
    sequence: Arc<AtomicU64>,
    file_cache: Mutex<LruCache<String, Arc<[SearchItem]>>>,
}

impl SearchEngine {
    pub fn new(items: Vec<SearchItem>, cache_capacity: usize) -> Self {
        let capacity =
            NonZeroUsize::new(cache_capacity.max(1)).expect("cache capacity is non-zero");
        let normalized = normalize_items(&items);
        Self {
            snapshot: ArcSwap::from_pointee(SearchIndexSnapshot::new(items)),
            normalized: ArcSwap::from_pointee(normalized),
            sequence: Arc::new(AtomicU64::new(0)),
            file_cache: Mutex::new(LruCache::new(capacity)),
        }
    }

    pub fn snapshot(&self) -> Arc<SearchIndexSnapshot> {
        self.snapshot.load_full()
    }

    pub fn publish(&self, items: Vec<SearchItem>) -> u64 {
        let generation = self.snapshot.load().generation.saturating_add(1);
        let normalized = normalize_items(&items);
        self.snapshot.store(Arc::new(
            SearchIndexSnapshot::new(items).with_generation(generation),
        ));
        self.normalized.store(Arc::new(normalized));
        generation
    }

    pub fn next_sequence(&self) -> u64 {
        self.sequence.fetch_add(1, AtomicOrdering::AcqRel) + 1
    }

    /// Search is read-only and lock-free with respect to snapshot publication.
    pub fn query(&self, query: &str, limit: usize) -> QueryResponse {
        let sequence = self.next_sequence();
        let snapshot = self.snapshot.load_full();
        let normalized = self.normalized.load_full();
        let results = rank_core(
            snapshot.items.as_ref(),
            normalized.texts.as_ref(),
            normalized.frecencies.as_ref(),
            &normalized.exact,
            query,
            limit,
        );
        QueryResponse { sequence, results }
    }

    /// Return a handle immediately with Core rows. Plugin work happens in
    /// isolated threads and is bounded by [`PLUGIN_TIMEOUT`].
    pub fn query_with_plugins(
        &self,
        query: impl Into<String>,
        limit: usize,
        plugins: Vec<Arc<dyn SearchPlugin>>,
    ) -> PluginMergeHandle {
        let query = query.into();
        let sequence = self.next_sequence();
        let snapshot = self.snapshot.load_full();
        let normalized = self.normalized.load_full();
        let core_results = rank_core(
            snapshot.items.as_ref(),
            normalized.texts.as_ref(),
            normalized.frecencies.as_ref(),
            &normalized.exact,
            &query,
            limit,
        );
        let (tx, rx) = mpsc::channel();
        let cancellations = Arc::new(Mutex::new(Vec::with_capacity(plugins.len())));
        for plugin in plugins {
            let tx = tx.clone();
            let plugin_id = plugin.id().to_owned();
            let token = CancellationToken::new();
            if let Ok(mut entries) = cancellations.lock() {
                entries.push((plugin_id, token.clone()));
            }
            let query = query.clone();
            thread::spawn(move || {
                let outcome = catch_unwind(AssertUnwindSafe(|| plugin.query(&query, &token)));
                let Ok(Ok(mut rows)) = outcome else { return };
                if token.is_cancelled() {
                    return;
                }
                let budget = plugin_budget(rows.len());
                rows.truncate(budget);
                for row in &mut rows {
                    row.score = normalize(row.score, PLUGIN_SCORE_BUDGET);
                    row.source = ResultSource::Plugin(plugin.id().to_owned());
                }
                let _ = tx.send(rows);
            });
        }
        drop(tx);
        PluginMergeHandle {
            sequence,
            core_results,
            receiver: rx,
            cancellations,
            latest_sequence: self.sequence.clone(),
        }
    }

    /// Bounded cache for file candidates. The cache never grows beyond the
    /// capacity supplied to [`SearchEngine::new`].
    pub fn cache_file_candidates(&self, key: impl Into<String>, candidates: Vec<SearchItem>) {
        let mut cache = self.file_cache.lock().expect("cache mutex poisoned");
        cache.put(key.into(), candidates.into());
    }

    pub fn cached_file_candidates(&self, key: &str) -> Option<Arc<[SearchItem]>> {
        let mut cache = self.file_cache.lock().expect("cache mutex poisoned");
        cache.get(key).cloned()
    }
}

fn rank_core(
    items: &[SearchItem],
    texts: &[String],
    frecencies: &[f64],
    exact: &HashMap<String, Arc<[usize]>>,
    query: &str,
    limit: usize,
) -> Vec<SearchResult> {
    if query.trim().is_empty() {
        return items
            .iter()
            .zip(frecencies)
            .take(limit)
            .map(|(item, frecency)| SearchResult {
                item: item.clone(),
                score: normalize(*frecency, CORE_SCORE_BUDGET),
                source: ResultSource::Core,
            })
            .collect();
    }
    let q = query.to_lowercase();
    if let Some(indices) = exact.get(&q) {
        let mut out = Vec::with_capacity(limit.min(indices.len()));
        for &index in indices.iter().take(limit) {
            let item = &items[index];
            let text = &texts[index];
            let position = text.find(&q).unwrap_or_default();
            let match_score =
                1.0 / (1.0 + position as f64) + q.len() as f64 / text.len().max(1) as f64;
            out.push(SearchResult {
                item: item.clone(),
                score: normalize(match_score + frecencies[index], CORE_SCORE_BUDGET),
                source: ResultSource::Core,
            });
        }
        out.sort_by(result_order);
        return out;
    }
    // A contiguous match is the common hot-path case and avoids expensive
    // fuzzy scoring for tens of thousands of already-indexed candidates.
    let mut heap = BinaryHeap::with_capacity(limit.saturating_add(1));
    let mut exact_matches = 0usize;
    for index in 0..items.len() {
        let item = &items[index];
        let text = &texts[index];
        let frecency = &frecencies[index];
        let Some(position) = text.find(&q) else {
            continue;
        };
        exact_matches += 1;
        let match_score = 1.0 / (1.0 + position as f64) + q.len() as f64 / text.len().max(1) as f64;
        let score = normalize(match_score + *frecency, CORE_SCORE_BUDGET);
        heap.push(HeapResult {
            result: SearchResult {
                item: item.clone(),
                score,
                source: ResultSource::Core,
            },
        });
        if heap.len() > limit.max(1) {
            heap.pop();
        }
    }
    if exact_matches == 0 {
        let pattern = Pattern::parse(query, CaseMatching::Ignore, Normalization::Smart);
        let mut matcher = Matcher::new(Config::DEFAULT);
        let mut utf32_buf = Vec::new();
        for ((item, text), frecency) in items.iter().zip(texts).zip(frecencies) {
            let Some(fuzzy_score) =
                pattern.score(Utf32Str::new(text, &mut utf32_buf), &mut matcher)
            else {
                continue;
            };
            let score = normalize(fuzzy_score as f64 / 100.0 + *frecency, CORE_SCORE_BUDGET);
            heap.push(HeapResult {
                result: SearchResult {
                    item: item.clone(),
                    score,
                    source: ResultSource::Core,
                },
            });
            if heap.len() > limit.max(1) {
                heap.pop();
            }
        }
    }
    let mut out: Vec<_> = heap.into_iter().map(|v| v.result).collect();
    out.sort_by(result_order);
    out
}

fn result_order(a: &SearchResult, b: &SearchResult) -> Ordering {
    b.score
        .partial_cmp(&a.score)
        .unwrap_or(Ordering::Equal)
        .then_with(|| a.item.id.cmp(&b.item.id))
}

#[derive(Clone)]
struct HeapResult {
    result: SearchResult,
}
impl PartialEq for HeapResult {
    fn eq(&self, other: &Self) -> bool {
        self.result.score == other.result.score && self.result.item.id == other.result.item.id
    }
}
impl Eq for HeapResult {}
impl PartialOrd for HeapResult {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for HeapResult {
    fn cmp(&self, other: &Self) -> Ordering {
        self.result
            .score
            .partial_cmp(&other.result.score)
            .unwrap_or(Ordering::Equal)
            .then_with(|| other.result.item.id.cmp(&self.result.item.id))
    }
}

fn plugin_budget(count: usize) -> usize {
    count.min(16)
}
fn normalize(score: f64, budget: f64) -> f64 {
    (score / (1.0 + score.abs())).clamp(0.0, 1.0) * budget
}
fn frecency_at(item: &SearchItem, now: u64) -> f64 {
    let age_hours = now.saturating_sub(item.last_used_unix_ms) as f64 / 3_600_000.0;
    let decay = (-age_hours / 24.0).exp();
    (item.use_count as f64 + 1.0).ln_1p() * decay
}

fn normalize_items(items: &[SearchItem]) -> NormalizedIndex {
    let now = now_ms();
    let texts: Arc<[String]> = items
        .iter()
        .map(|item| item.searchable().to_lowercase())
        .collect::<Vec<_>>()
        .into();
    let frecencies: Arc<[f64]> = items
        .iter()
        .map(|item| frecency_at(item, now))
        .collect::<Vec<_>>()
        .into();
    let mut postings: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, text) in texts.iter().enumerate() {
        for token in text.split_whitespace() {
            postings.entry(token.to_owned()).or_default().push(index);
        }
    }
    for (key, indices) in postings.iter_mut() {
        indices.sort_by(|left, right| {
            let score = |index: &usize| {
                let text = &texts[*index];
                let position = text.find(key).unwrap_or_default();
                normalize(
                    1.0 / (1.0 + position as f64)
                        + key.len() as f64 / text.len().max(1) as f64
                        + frecencies[*index],
                    CORE_SCORE_BUDGET,
                )
            };
            score(right)
                .partial_cmp(&score(left))
                .unwrap_or(Ordering::Equal)
                .then_with(|| items[*left].id.cmp(&items[*right].id))
        });
    }
    let exact = postings
        .into_iter()
        .map(|(key, value)| (key, value.into()))
        .collect();
    NormalizedIndex {
        texts,
        frecencies,
        exact,
    }
}
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct DemoPlugin;
    impl SearchPlugin for DemoPlugin {
        fn id(&self) -> &str {
            "demo"
        }
        fn query(
            &self,
            _query: &str,
            cancel: &CancellationToken,
        ) -> Result<Vec<SearchResult>, String> {
            if cancel.is_cancelled() {
                return Ok(Vec::new());
            }
            Ok(vec![SearchResult {
                item: SearchItem::new("p", "plugin", "value"),
                score: 4.0,
                source: ResultSource::Plugin("demo".into()),
            }])
        }
    }

    #[test]
    fn rcu_publish_and_query() {
        let engine = SearchEngine::new(vec![SearchItem::new("1", "打开终端", "terminal")], 2);
        let first = engine.query("终端", 10);
        assert_eq!(first.results.len(), 1);
        let old_generation = engine.snapshot().generation;
        assert_eq!(
            engine.publish(vec![SearchItem::new("2", "文件", "file")]),
            old_generation + 1
        );
        assert!(engine.query("终端", 10).results.is_empty());
    }

    #[test]
    fn sequence_is_monotonic_and_cache_is_bounded() {
        let engine = SearchEngine::new(Vec::new(), 2);
        assert!(engine.query("", 1).sequence < engine.query("", 1).sequence);
        for key in ["a", "b", "c"] {
            engine.cache_file_candidates(key, vec![]);
        }
        assert!(engine.cached_file_candidates("a").is_none());
        assert!(engine.cached_file_candidates("b").is_some());
    }

    #[test]
    fn plugin_results_are_isolated_and_budgeted() {
        let engine = SearchEngine::new(vec![SearchItem::new("1", "core", "x")], 2);
        let response = engine
            .query_with_plugins("x", 10, vec![Arc::new(DemoPlugin)])
            .collect();
        assert!(response
            .results
            .iter()
            .any(|r| matches!(r.source, ResultSource::Plugin(_))));
        assert!(response.results.iter().all(|r| r.score <= 0.8));
    }

    #[test]
    fn crashed_plugin_does_not_fail_query() {
        struct Crash;
        impl SearchPlugin for Crash {
            fn id(&self) -> &str {
                "crash"
            }
            fn query(&self, _: &str, _: &CancellationToken) -> Result<Vec<SearchResult>, String> {
                panic!("boom")
            }
        }
        let engine = SearchEngine::new(Vec::new(), 2);
        let response = engine
            .query_with_plugins("x", 10, vec![Arc::new(Crash)])
            .collect();
        assert!(response.results.is_empty());
    }

    #[test]
    fn release_scale_mixed_cjk_query() {
        let scripts = ["English", "中文", "日本語", "한국어"];
        let items = (0..50_000)
            .map(|i| {
                SearchItem::new(
                    i.to_string(),
                    format!("{} workflow {i}", scripts[i % scripts.len()]),
                    "candidate",
                )
            })
            .collect();
        let engine = SearchEngine::new(items, 64);
        let mut timings = Vec::new();
        for i in 0..100 {
            let start = Instant::now();
            let response = engine.query(scripts[i % scripts.len()], 20);
            assert!(!response.results.is_empty());
            timings.push(start.elapsed());
        }
        timings.sort_unstable();
        let p50 = timings[timings.len() / 2];
        let p95 = timings[timings.len() * 95 / 100];
        let p99 = timings[timings.len() * 99 / 100];
        println!("50k mixed CJK query latency p50={p50:?} p95={p95:?} p99={p99:?}");
        if std::env::var_os("SPARKFLOW_ENFORCE_PERF").is_some() {
            assert!(p95 <= Duration::from_millis(5));
        }
    }
}
