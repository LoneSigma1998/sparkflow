//! Lock-free hot-path search with isolated, bounded plugin enrichment.

use arc_swap::ArcSwap;
use lru::LruCache;
use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config, Matcher, Utf32Str};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A candidate owned by Core. `content` is a searchable projection and never
/// causes a disk or database read on the hot path.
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

/// An immutable RCU snapshot. Derived text, frecency, and postings are stored
/// inside the same Arc as items so readers never observe mixed generations.
#[derive(Clone, Debug)]
pub struct SearchIndexSnapshot {
    pub generation: u64,
    pub items: Arc<[SearchItem]>,
    pub normalized_texts: Arc<[String]>,
    pub utf32_texts: Arc<[Vec<char>]>,
    pub frecencies: Arc<[f64]>,
    pub char_masks: Arc<[u128]>,
    pub exact_postings: Arc<HashMap<String, Arc<[usize]>>>,
}

impl Default for SearchIndexSnapshot {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl SearchIndexSnapshot {
    pub fn new(items: Vec<SearchItem>) -> Self {
        build_snapshot(items, 0)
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

pub const CORE_SCORE_BUDGET: f64 = 0.8;
pub const PLUGIN_SCORE_BUDGET: f64 = 0.2;
pub const PLUGIN_TIMEOUT: Duration = Duration::from_millis(120);
const DEFAULT_PLUGIN_WORKERS: usize = 4;
const PLUGIN_QUEUE_CAPACITY: usize = 64;
const MAX_FUZZY_CANDIDATES: usize = 1024;

pub trait SearchPlugin: Send + Sync + 'static {
    fn id(&self) -> &str;
    fn query(&self, query: &str, cancel: &CancellationToken) -> Result<Vec<SearchResult>, String>;
}

#[derive(Clone, Debug)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    generation: Option<(Arc<AtomicU64>, u64)>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            generation: None,
        }
    }
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    fn for_sequence(latest: Arc<AtomicU64>, sequence: u64) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            generation: Some((latest, sequence)),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, AtomicOrdering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(AtomicOrdering::Acquire)
            || self
                .generation
                .as_ref()
                .is_some_and(|(latest, sequence)| latest.load(AtomicOrdering::Acquire) != *sequence)
    }
}

struct PluginJob {
    plugin: Arc<dyn SearchPlugin>,
    query: String,
    token: CancellationToken,
    sender: mpsc::Sender<Vec<SearchResult>>,
}

#[derive(Clone)]
struct PluginPool {
    sender: mpsc::SyncSender<PluginJob>,
}

impl PluginPool {
    fn new(worker_count: usize, queue_capacity: usize) -> Self {
        let workers = worker_count.max(1);
        let (sender, receiver) = mpsc::sync_channel::<PluginJob>(queue_capacity.max(1));
        let receiver = Arc::new(Mutex::new(receiver));
        for _ in 0..workers {
            let receiver = Arc::clone(&receiver);
            thread::spawn(move || {
                loop {
                    let job = {
                        let Ok(receiver) = receiver.lock() else {
                            return;
                        };
                        receiver.recv()
                    };
                    let Ok(job) = job else { return };
                    if job.token.is_cancelled() {
                        continue;
                    }
                    let outcome = catch_unwind(AssertUnwindSafe(|| {
                        job.plugin.query(&job.query, &job.token)
                    }));
                    let Ok(Ok(mut rows)) = outcome else { continue };
                    if job.token.is_cancelled() {
                        continue;
                    }
                    rows.truncate(plugin_budget(rows.len()));
                    for row in &mut rows {
                        row.score = normalize(row.score, PLUGIN_SCORE_BUDGET);
                        row.source = ResultSource::Plugin(job.plugin.id().to_owned());
                    }
                    let _ = job.sender.send(rows);
                }
            });
        }
        Self { sender }
    }

    fn submit(&self, job: PluginJob) -> bool {
        self.sender.try_send(job).is_ok()
    }
}

pub struct PluginMergeHandle {
    pub sequence: u64,
    pub core_results: Vec<SearchResult>,
    receiver: mpsc::Receiver<Vec<SearchResult>>,
    cancellations: Vec<(String, CancellationToken)>,
    latest_sequence: Arc<AtomicU64>,
    limit: usize,
}

impl PluginMergeHandle {
    pub fn cancel(&self) {
        for (_, token) in &self.cancellations {
            token.cancel();
        }
    }

    pub fn cancel_plugin(&self, plugin_id: &str) -> bool {
        if let Some((_, token)) = self.cancellations.iter().find(|(id, _)| id == plugin_id) {
            token.cancel();
            true
        } else {
            false
        }
    }

    /// Collects all batches until the hard 120ms deadline. Panics, errors,
    /// queue overflow, cancellation, and stale sequences contribute no rows.
    pub fn collect(mut self) -> QueryResponse {
        let deadline = Instant::now() + PLUGIN_TIMEOUT;
        let mut merged = std::mem::take(&mut self.core_results);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match self.receiver.recv_timeout(remaining) {
                Ok(mut rows) => merged.append(&mut rows),
                Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => {
                    break;
                }
            }
        }
        self.cancel();
        if self.sequence < self.latest_sequence.load(AtomicOrdering::Acquire) {
            return QueryResponse {
                sequence: self.sequence,
                results: Vec::new(),
            };
        }
        merged.sort_by(result_order);
        merged.truncate(self.limit);
        QueryResponse {
            sequence: self.sequence,
            results: merged,
        }
    }
}

impl Drop for PluginMergeHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub struct SearchEngine {
    snapshot: ArcSwap<SearchIndexSnapshot>,
    generation: AtomicU64,
    sequence: Arc<AtomicU64>,
    file_cache: Mutex<LruCache<String, Arc<[SearchItem]>>>,
    plugin_pool: PluginPool,
}

impl SearchEngine {
    pub fn new(items: Vec<SearchItem>, cache_capacity: usize) -> Self {
        Self::with_plugin_workers(items, cache_capacity, DEFAULT_PLUGIN_WORKERS)
    }

    pub fn with_plugin_workers(
        items: Vec<SearchItem>,
        cache_capacity: usize,
        worker_count: usize,
    ) -> Self {
        let capacity = NonZeroUsize::new(cache_capacity.max(1)).expect("non-zero capacity");
        Self {
            snapshot: ArcSwap::from_pointee(build_snapshot(items, 0)),
            generation: AtomicU64::new(0),
            sequence: Arc::new(AtomicU64::new(0)),
            file_cache: Mutex::new(LruCache::new(capacity)),
            plugin_pool: PluginPool::new(worker_count, PLUGIN_QUEUE_CAPACITY),
        }
    }

    pub fn snapshot(&self) -> Arc<SearchIndexSnapshot> {
        self.snapshot.load_full()
    }

    pub fn publish(&self, items: Vec<SearchItem>) -> u64 {
        let generation = self.generation.fetch_add(1, AtomicOrdering::AcqRel) + 1;
        self.snapshot
            .store(Arc::new(build_snapshot(items, generation)));
        generation
    }

    pub fn next_sequence(&self) -> u64 {
        self.sequence.fetch_add(1, AtomicOrdering::AcqRel) + 1
    }

    pub fn query(&self, query: &str, limit: usize) -> QueryResponse {
        let sequence = self.next_sequence();
        let snapshot = self.snapshot.load_full();
        QueryResponse {
            sequence,
            results: rank_core(&snapshot, query, limit),
        }
    }

    pub fn query_with_plugins(
        &self,
        query: impl Into<String>,
        limit: usize,
        plugins: Vec<Arc<dyn SearchPlugin>>,
    ) -> PluginMergeHandle {
        let query = query.into();
        let sequence = self.next_sequence();
        let snapshot = self.snapshot.load_full();
        let core_results = rank_core(&snapshot, &query, limit);
        let (sender, receiver) = mpsc::channel();
        let mut cancellations = Vec::with_capacity(plugins.len());
        for plugin in plugins {
            let plugin_id = plugin.id().to_owned();
            let token = CancellationToken::for_sequence(Arc::clone(&self.sequence), sequence);
            cancellations.push((plugin_id, token.clone()));
            let job = PluginJob {
                plugin,
                query: query.clone(),
                token,
                sender: sender.clone(),
            };
            let _ = self.plugin_pool.submit(job);
        }
        drop(sender);
        PluginMergeHandle {
            sequence,
            core_results,
            receiver,
            cancellations,
            latest_sequence: Arc::clone(&self.sequence),
            limit,
        }
    }

    pub fn cache_file_candidates(&self, key: impl Into<String>, candidates: Vec<SearchItem>) {
        let mut cache = self.file_cache.lock().expect("cache mutex poisoned");
        cache.put(key.into(), candidates.into());
    }

    pub fn cached_file_candidates(&self, key: &str) -> Option<Arc<[SearchItem]>> {
        let mut cache = self.file_cache.lock().expect("cache mutex poisoned");
        cache.get(key).cloned()
    }
}

fn rank_core(snapshot: &SearchIndexSnapshot, query: &str, limit: usize) -> Vec<SearchResult> {
    let items = snapshot.items.as_ref();
    let texts = snapshot.normalized_texts.as_ref();
    let frecencies = snapshot.frecencies.as_ref();
    if limit == 0 {
        return Vec::new();
    }
    if query.trim().is_empty() {
        return items
            .iter()
            .enumerate()
            .take(limit)
            .map(|(index, item)| SearchResult {
                item: item.clone(),
                score: normalize(frecencies[index], CORE_SCORE_BUDGET),
                source: ResultSource::Core,
            })
            .collect();
    }
    let query_lower = query.to_lowercase();
    let query_mask = query_lower
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .fold(0u128, |mask, ch| mask | char_bit(ch));
    let query_tokens: Vec<Vec<char>> = query_lower
        .split_whitespace()
        .map(|token| token.chars().collect())
        .collect();
    let mut best_scores = vec![f64::NEG_INFINITY; items.len()];
    let mut matched_indices = Vec::with_capacity(limit.min(items.len()));
    if let Some(indices) = snapshot.exact_postings.get(&query_lower) {
        for &index in indices.iter() {
            let text = &texts[index];
            let position = text.find(&query_lower).unwrap_or_default();
            let score = substring_score(
                1.0 / (1.0 + position as f64)
                    + query_lower.len() as f64 / text.len().max(1) as f64
                    + frecencies[index],
            );
            update_score(&mut best_scores, &mut matched_indices, index, score);
        }
    }
    let mut substring_matches = 0usize;
    for index in 0..items.len() {
        if query_mask & !snapshot.char_masks[index] != 0 {
            continue;
        }
        let text = &texts[index];
        if query_lower.len() > text.len() {
            continue;
        }
        if let Some(position) = text.find(&query_lower) {
            substring_matches += 1;
            update_score(
                &mut best_scores,
                &mut matched_indices,
                index,
                substring_score(
                    1.0 / (1.0 + position as f64)
                        + query_lower.len() as f64 / text.len().max(1) as f64
                        + frecencies[index],
                ),
            );
        }
    }
    if substring_matches <= limit {
        let (case_matching, normalization) = if query_lower.is_ascii() {
            (CaseMatching::Respect, Normalization::Never)
        } else {
            (CaseMatching::Ignore, Normalization::Smart)
        };
        let pattern = Pattern::parse(&query_lower, case_matching, normalization);
        let mut matcher = Matcher::new(Config::DEFAULT);
        let mut fuzzy_candidates = Vec::new();
        for index in 0..items.len() {
            if query_mask & !snapshot.char_masks[index] != 0 {
                continue;
            }
            let subsequence_match = if query_lower.is_ascii() && texts[index].is_ascii() {
                let text = &texts[index];
                query_lower
                    .split_whitespace()
                    .all(|token| is_ascii_subsequence(token.as_bytes(), text.as_bytes()))
            } else {
                let utf32 = &snapshot.utf32_texts[index];
                query_tokens
                    .iter()
                    .all(|token| is_subsequence(token, utf32))
            };
            if !subsequence_match {
                continue;
            }
            fuzzy_candidates.push(index);
        }
        if fuzzy_candidates.len() > MAX_FUZZY_CANDIDATES {
            // Broad fuzzy queries can match nearly every deep path. Keep the
            // expensive Unicode scorer bounded by the highest-frecency rows
            // after all cheap token and bitmap filters have run.
            fuzzy_candidates.sort_unstable_by(|left, right| {
                frecencies[*right]
                    .partial_cmp(&frecencies[*left])
                    .unwrap_or(Ordering::Equal)
                    .then_with(|| items[*left].id.cmp(&items[*right].id))
            });
            fuzzy_candidates.truncate(MAX_FUZZY_CANDIDATES);
        }
        for index in fuzzy_candidates {
            let (haystack, _) = if query_lower.is_ascii() && texts[index].is_ascii() {
                (Utf32Str::Ascii(texts[index].as_bytes()), true)
            } else {
                (Utf32Str::Unicode(&snapshot.utf32_texts[index]), true)
            };
            let Some(raw_fuzzy_score) = pattern.score(haystack, &mut matcher) else {
                continue;
            };
            update_score(
                &mut best_scores,
                &mut matched_indices,
                index,
                fuzzy_score(raw_fuzzy_score as f64 / 100.0 + frecencies[index]),
            );
        }
    }
    let mut heap = BinaryHeap::with_capacity(limit + 1);
    for index in matched_indices {
        let score = best_scores[index];
        heap.push(ScoredIndex {
            score,
            index,
            id: &items[index].id,
        });
        if heap.len() > limit {
            heap.pop();
        }
    }
    let mut scored: Vec<_> = heap.into_vec();
    scored.sort_by(|left, right| {
        right
            .score
            .partial_cmp(&left.score)
            .unwrap_or(Ordering::Equal)
            .then_with(|| items[left.index].id.cmp(&items[right.index].id))
    });
    scored
        .into_iter()
        .map(|candidate| SearchResult {
            item: items[candidate.index].clone(),
            score: candidate.score,
            source: ResultSource::Core,
        })
        .collect()
}

#[derive(Clone, Copy, Debug)]
struct ScoredIndex<'a> {
    score: f64,
    index: usize,
    id: &'a str,
}

impl PartialEq for ScoredIndex<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.score == other.score && self.id == other.id && self.index == other.index
    }
}
impl Eq for ScoredIndex<'_> {}
impl PartialOrd for ScoredIndex<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ScoredIndex<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .score
            .partial_cmp(&self.score)
            .unwrap_or(Ordering::Equal)
            .then_with(|| self.id.cmp(other.id))
    }
}

fn result_order(a: &SearchResult, b: &SearchResult) -> Ordering {
    b.score
        .partial_cmp(&a.score)
        .unwrap_or(Ordering::Equal)
        .then_with(|| a.item.id.cmp(&b.item.id))
}

fn build_snapshot(items: Vec<SearchItem>, generation: u64) -> SearchIndexSnapshot {
    let now = now_ms();
    let items: Arc<[SearchItem]> = items.into();
    let normalized_texts: Arc<[String]> = items
        .iter()
        .map(|item| item.searchable().to_lowercase())
        .collect::<Vec<_>>()
        .into();
    let utf32_texts: Arc<[Vec<char>]> = normalized_texts
        .iter()
        .map(|text| {
            if text.is_ascii() {
                Vec::new()
            } else {
                text.chars().collect::<Vec<_>>()
            }
        })
        .collect::<Vec<_>>()
        .into();
    let frecencies: Arc<[f64]> = items
        .iter()
        .map(|item| frecency_at(item, now))
        .collect::<Vec<_>>()
        .into();
    let char_masks: Arc<[u128]> = normalized_texts
        .iter()
        .map(|text| text.chars().fold(0u128, |mask, ch| mask | char_bit(ch)))
        .collect::<Vec<_>>()
        .into();
    let mut postings = HashMap::<String, Vec<usize>>::new();
    for (index, text) in normalized_texts.iter().enumerate() {
        for token in text.split_whitespace() {
            postings.entry(token.to_owned()).or_default().push(index);
        }
    }
    let exact_postings = postings
        .into_iter()
        .map(|(key, mut indices)| {
            indices.sort_by(|left, right| {
                frecencies[*right]
                    .partial_cmp(&frecencies[*left])
                    .unwrap_or(Ordering::Equal)
                    .then_with(|| items[*left].id.cmp(&items[*right].id))
            });
            (key, indices.into())
        })
        .collect();
    SearchIndexSnapshot {
        generation,
        items,
        normalized_texts,
        utf32_texts,
        frecencies,
        char_masks,
        exact_postings: Arc::new(exact_postings),
    }
}

fn plugin_budget(count: usize) -> usize {
    count.min(16)
}
const CONTIGUOUS_SCORE_FLOOR: f64 = 0.5;
const CONTIGUOUS_SCORE_BUDGET: f64 = CORE_SCORE_BUDGET - CONTIGUOUS_SCORE_FLOOR;
const FUZZY_SCORE_BUDGET: f64 = CONTIGUOUS_SCORE_FLOOR;

fn substring_score(score: f64) -> f64 {
    CONTIGUOUS_SCORE_FLOOR + normalize(score, CONTIGUOUS_SCORE_BUDGET)
}
fn fuzzy_score(score: f64) -> f64 {
    normalize(score, FUZZY_SCORE_BUDGET)
}
fn normalize(score: f64, budget: f64) -> f64 {
    (score / (1.0 + score.abs())).clamp(0.0, 1.0) * budget
}
fn frecency_at(item: &SearchItem, now: u64) -> f64 {
    let age_hours = now.saturating_sub(item.last_used_unix_ms) as f64 / 3_600_000.0;
    let decay = (-age_hours / 24.0).exp();
    (item.use_count as f64 + 1.0).ln_1p() * decay
}
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn update_score(
    best_scores: &mut [f64],
    matched_indices: &mut Vec<usize>,
    index: usize,
    score: f64,
) {
    if score > best_scores[index] {
        if !best_scores[index].is_finite() {
            matched_indices.push(index);
        }
        best_scores[index] = score;
    }
}

fn char_bit(ch: char) -> u128 {
    if ch.is_ascii() {
        return 1u128 << (ch as u32);
    }
    let mut hash = ch as u64;
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51afd7ed558ccd);
    hash ^= hash >> 29;
    1u128 << (hash & 127)
}

fn is_subsequence(needle: &[char], haystack: &[char]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    let mut cursor = 0;
    for character in haystack {
        if needle.get(cursor) == Some(character) {
            cursor += 1;
            if cursor == needle.len() {
                return true;
            }
        }
    }
    needle.is_empty()
}

fn is_ascii_subsequence(needle: &[u8], haystack: &[u8]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    let mut cursor = 0;
    for &character in haystack {
        if needle.get(cursor) == Some(&character) {
            cursor += 1;
            if cursor == needle.len() {
                return true;
            }
        }
    }
    needle.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rcu_snapshot_publishes_derived_data_atomically() {
        let engine = SearchEngine::new(vec![SearchItem::new("1", "打开终端", "terminal")], 2);
        let first = engine.query("终端", 10);
        assert_eq!(first.results.len(), 1);
        let old_generation = engine.snapshot().generation;
        assert_eq!(
            engine.publish(vec![SearchItem::new("2", "文件", "file")]),
            old_generation + 1
        );
        let snapshot = engine.snapshot();
        assert_eq!(snapshot.items.len(), snapshot.normalized_texts.len());
        assert!(engine.query("终端", 10).results.is_empty());
    }

    #[test]
    fn concurrent_publish_and_query_never_observe_mixed_snapshot() {
        let engine = Arc::new(SearchEngine::new(
            vec![SearchItem::new("initial", "initial", "value")],
            8,
        ));
        let publisher = {
            let engine = Arc::clone(&engine);
            thread::spawn(move || {
                for generation in 0..200 {
                    engine.publish(vec![SearchItem::new(
                        generation.to_string(),
                        format!("文件 {generation}"),
                        "内容",
                    )]);
                }
            })
        };
        let readers = (0..4)
            .map(|_| {
                let engine = Arc::clone(&engine);
                thread::spawn(move || {
                    for _ in 0..500 {
                        let snapshot = engine.snapshot();
                        assert_eq!(snapshot.items.len(), snapshot.normalized_texts.len());
                        assert_eq!(snapshot.items.len(), snapshot.utf32_texts.len());
                        assert_eq!(snapshot.items.len(), snapshot.frecencies.len());
                        let _ = engine.query("文件", 5);
                    }
                })
            })
            .collect::<Vec<_>>();
        publisher.join().unwrap();
        for reader in readers {
            reader.join().unwrap();
        }
        assert_eq!(engine.snapshot().generation, 200);
    }

    #[test]
    fn top_k_is_deterministic_and_bounded() {
        let mut items = Vec::new();
        for index in 0..100 {
            let mut item =
                SearchItem::new(index.to_string(), format!("alpha {index}"), "candidate");
            item.use_count = index as u32;
            items.push(item);
        }
        let engine = SearchEngine::new(items, 2);
        let results = engine.query("alpha", 7).results;
        assert_eq!(results.len(), 7);
        assert!(
            results
                .windows(2)
                .all(|pair| pair[0].score >= pair[1].score)
        );
    }

    #[test]
    fn top_k_keeps_highest_frecency_when_matches_exceed_limit() {
        let mut items = Vec::new();
        for index in 0..600 {
            let mut item =
                SearchItem::new(index.to_string(), format!("alpha {index}"), "candidate");
            item.use_count = index as u32;
            items.push(item);
        }
        let engine = SearchEngine::new(items, 8);
        let results = engine.query("alpha", 5).results;
        assert_eq!(results.len(), 5);
        assert_eq!(results[0].item.use_count, 599);
        assert!(
            results
                .windows(2)
                .all(|pair| pair[0].item.use_count >= pair[1].item.use_count)
        );
    }

    #[test]
    fn equal_scores_keep_lexicographically_smallest_ids() {
        let items = ["c", "a", "b"]
            .into_iter()
            .map(|id| {
                let mut item = SearchItem::new(id, "alpha", "candidate");
                item.last_used_unix_ms = 1_000_000;
                item
            })
            .collect();
        let engine = SearchEngine::new(items, 4);
        let results = engine.query("alpha", 2).results;
        assert_eq!(
            results
                .iter()
                .map(|result| result.item.id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
    }

    #[test]
    fn multi_word_and_mixed_language_queries_keep_all_tokens() {
        let items = vec![
            SearchItem::new("sparkflow", "Sparkflow cargo workflow", "build"),
            SearchItem::new("terminal", "打开终端 terminal", "command"),
            SearchItem::new("release", "Build release workflow", "pipeline"),
            SearchItem::new("noise", "unrelated candidate", "other"),
        ];
        let engine = SearchEngine::new(items, 4);
        for (query, expected) in [
            ("sparkflow cargo", "sparkflow"),
            ("终端 term", "terminal"),
            ("release build", "release"),
        ] {
            let results = engine.query(query, 10).results;
            assert!(
                results.iter().any(|result| result.item.id == expected),
                "query {query:?} did not return {expected:?}"
            );
        }
    }

    #[test]
    fn contiguous_substring_outranks_scattered_fuzzy_match() {
        let items = [
            ("exact", "My Code Editor"),
            ("fuzzy", "Cloud Storage Daemon"),
        ]
        .into_iter()
        .map(|(id, title)| {
            let mut item = SearchItem::new(id, title, "candidate");
            item.last_used_unix_ms = 1_000_000;
            item
        })
        .collect();
        let engine = SearchEngine::new(items, 2);
        let results = engine.query("code", 2).results;
        assert_eq!(results[0].item.id, "exact");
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
    fn plugin_results_are_isolated_and_batch_truncated() {
        struct Many;
        impl SearchPlugin for Many {
            fn id(&self) -> &str {
                "many"
            }
            fn query(&self, _: &str, _: &CancellationToken) -> Result<Vec<SearchResult>, String> {
                Ok((0..100)
                    .map(|i| SearchResult {
                        item: SearchItem::new(i.to_string(), "plugin", "value"),
                        score: 1.0,
                        source: ResultSource::Core,
                    })
                    .collect())
            }
        }
        let engine = SearchEngine::new(vec![SearchItem::new("1", "core", "x")], 2);
        let response = engine
            .query_with_plugins("x", 10, vec![Arc::new(Many)])
            .collect();
        assert!(response.results.len() <= 10);
        assert!(
            response
                .results
                .iter()
                .all(|r| r.score <= CORE_SCORE_BUDGET)
        );
    }

    #[test]
    fn plugin_collection_waits_for_later_batches_after_empty_result() {
        struct FastEmpty;
        impl SearchPlugin for FastEmpty {
            fn id(&self) -> &str {
                "fast-empty"
            }
            fn query(&self, _: &str, _: &CancellationToken) -> Result<Vec<SearchResult>, String> {
                Ok(Vec::new())
            }
        }
        struct Normal;
        impl SearchPlugin for Normal {
            fn id(&self) -> &str {
                "normal"
            }
            fn query(&self, _: &str, _: &CancellationToken) -> Result<Vec<SearchResult>, String> {
                thread::sleep(Duration::from_millis(15));
                Ok(vec![SearchResult {
                    item: SearchItem::new("normal-result", "normal", "plugin"),
                    score: 1.0,
                    source: ResultSource::Core,
                }])
            }
        }
        let engine = SearchEngine::new(Vec::new(), 2);
        let response = engine
            .query_with_plugins("normal", 10, vec![Arc::new(FastEmpty), Arc::new(Normal)])
            .collect();
        assert_eq!(response.results.len(), 1);
        assert_eq!(response.results[0].item.id, "normal-result");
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
    fn stale_query_is_cancelled_and_dropped() {
        struct Slow;
        impl SearchPlugin for Slow {
            fn id(&self) -> &str {
                "slow"
            }
            fn query(
                &self,
                _: &str,
                cancel: &CancellationToken,
            ) -> Result<Vec<SearchResult>, String> {
                for _ in 0..100 {
                    if cancel.is_cancelled() {
                        return Ok(Vec::new());
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Ok(Vec::new())
            }
        }
        let engine = SearchEngine::new(Vec::new(), 2);
        let old = engine.query_with_plugins("old", 10, vec![Arc::new(Slow)]);
        let _new = engine.query("new", 10);
        assert!(old.collect().results.is_empty());
    }

    fn fixture_items() -> Vec<SearchItem> {
        let items: Vec<SearchItem> = sparkflow_fixture_generator::generate_fixtures()
            .into_iter()
            .map(|candidate| {
                let mut item = SearchItem::new(
                    candidate.id.to_string(),
                    candidate.title,
                    candidate.search_text,
                );
                item.source = candidate.kind;
                item.use_count = candidate.frecency.max(0.0) as u32;
                item
            })
            .collect();
        assert_eq!(items.len(), sparkflow_fixture_generator::FIXTURE_COUNT);
        items
    }

    #[test]
    fn release_real_fixture_cold_queries() {
        let all_items = fixture_items();
        let hot_engine = SearchEngine::new(all_items[..5_000].to_vec(), 64);
        let full_engine = SearchEngine::new(all_items, 64);
        let queries = [
            "wrkflw cnddt",
            "/Projects/wo",
            "日本語メモ検索",
            "prjct bld",
            "zzzz-no-match",
        ];
        let measure = |engine: &SearchEngine, label: &str| {
            for query in queries {
                let _ = engine.query(query, 20);
            }
            let mut timings = Vec::with_capacity(100);
            for i in 0..100 {
                let query = queries[i % queries.len()];
                let start = Instant::now();
                let _ = engine.query(query, 20);
                timings.push(start.elapsed());
            }
            timings.sort_unstable();
            let p50 = timings[timings.len() / 2];
            let p95 = timings[timings.len() * 95 / 100];
            let p99 = timings[timings.len() * 99 / 100];
            println!("{label} cold fixture latency p50={p50:?} p95={p95:?} p99={p99:?}");
            (p50, p95, p99)
        };
        let (_, hot_p95, _) = measure(&hot_engine, "5k hot-index");
        let _ = measure(&full_engine, "50k full-index");
        if !cfg!(debug_assertions) {
            assert!(
                hot_p95 <= Duration::from_millis(5),
                "5k hot-index p95 exceeded 5ms: {hot_p95:?}"
            );
        }
    }
}
