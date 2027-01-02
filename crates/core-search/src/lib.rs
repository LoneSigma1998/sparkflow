//! Lock-free hot-path search with isolated, bounded plugin enrichment.

#![forbid(unsafe_code)]

mod acronym;
mod frecency;
pub mod latching;
mod pinyin;
mod scoring;

use acronym::AcronymTable;
use arc_swap::ArcSwap;
use frecency::{DYNAMIC_FRECENCY_WEIGHT, FrecencyStore, FrecencyView};
use latching::{LatchingStore, LatchingView};
use lru::LruCache;
use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config, Matcher, Utf32Str};
use scoring::{
    acronym_score, content_substring_score, exact_title_score, fuzzy_score, latch_score, normalize,
    title_prefix_score, title_substring_score,
};
use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use frecency::{FRECENCY_HALF_LIFE_SECS, MAX_FRECENCY_ENTRIES};
pub use latching::{
    LatchEntry, LatchingTable, MAX_LATCH_KEYWORD_BYTES, MAX_LATCHING_ENTRIES,
    normalize_latch_keyword,
};
pub use pinyin::{pinyin_initial, pinyin_initials};
pub use scoring::{CORE_SCORE_BUDGET, PLUGIN_SCORE_BUDGET};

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
}

/// An immutable RCU snapshot. Derived text, acronyms, frecency, and postings
/// are stored inside the same Arc as items so readers never observe mixed
/// generations.
#[derive(Clone, Debug)]
pub struct SearchIndexSnapshot {
    pub generation: u64,
    pub items: Arc<[SearchItem]>,
    pub normalized_texts: Arc<[String]>,
    pub utf32_texts: Arc<[Vec<char>]>,
    pub frecencies: Arc<[f64]>,
    pub char_masks: Arc<[u128]>,
    pub exact_postings: Arc<HashMap<String, Arc<[usize]>>>,
    pub(crate) title_byte_lens: Arc<[u32]>,
    pub(crate) acronyms: AcronymTable,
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

pub const PLUGIN_TIMEOUT: Duration = Duration::from_millis(120);
const DEFAULT_PLUGIN_WORKERS: usize = 4;
const PLUGIN_QUEUE_CAPACITY: usize = 64;
const MAX_FUZZY_CANDIDATES: usize = 128;

/// Per-thread scratch for ranking. Buffers grow only when a thread first sees
/// a larger snapshot or query, then are reused with zero hot-loop allocations.
struct SearchScratch {
    best_scores: Vec<f64>,
    stamps: Vec<u64>,
    generation: u64,
    matched_indices: Vec<usize>,
    fuzzy_candidates: Vec<usize>,
    query_lower: String,
    query_token_chars: Vec<char>,
    query_token_spans: Vec<(usize, usize)>,
    matcher: Matcher,
}

impl Default for SearchScratch {
    fn default() -> Self {
        Self {
            best_scores: Vec::new(),
            stamps: Vec::new(),
            generation: 0,
            matched_indices: Vec::new(),
            fuzzy_candidates: Vec::new(),
            query_lower: String::with_capacity(64),
            query_token_chars: Vec::with_capacity(64),
            query_token_spans: Vec::with_capacity(8),
            matcher: Matcher::new(Config::DEFAULT),
        }
    }
}

impl SearchScratch {
    fn prepare(&mut self, item_count: usize, limit: usize) {
        if self.best_scores.len() < item_count {
            self.best_scores.resize(item_count, f64::NEG_INFINITY);
            self.stamps.resize(item_count, 0);
        }
        self.generation = self.generation.wrapping_add(1).max(1);
        self.matched_indices.clear();
        self.matched_indices.reserve(limit.min(item_count));
        self.fuzzy_candidates.clear();
    }

    fn set_query_lower(&mut self, query: &str) {
        self.query_lower.clear();
        if query.is_ascii() {
            self.query_lower.reserve(query.len());
            for &byte in query.as_bytes() {
                self.query_lower.push(byte.to_ascii_lowercase() as char);
            }
        } else {
            for ch in query.chars() {
                for lower in ch.to_lowercase() {
                    self.query_lower.push(lower);
                }
            }
        }
    }

    fn populate_unicode_tokens(&mut self) {
        self.query_token_chars.clear();
        self.query_token_spans.clear();
        for token in self.query_lower.split_whitespace() {
            let start = self.query_token_chars.len();
            self.query_token_chars.extend(token.chars());
            let end = self.query_token_chars.len();
            if end > start {
                self.query_token_spans.push((start, end));
            }
        }
    }

    #[inline]
    fn update(&mut self, index: usize, score: f64) {
        if self.stamps[index] != self.generation {
            self.stamps[index] = self.generation;
            self.best_scores[index] = score;
            self.matched_indices.push(index);
        } else if score > self.best_scores[index] {
            self.best_scores[index] = score;
        }
    }
}

thread_local! {
    static SEARCH_SCRATCH: RefCell<SearchScratch> = RefCell::new(SearchScratch::default());
}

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
    frecency: FrecencyStore,
    latching: LatchingStore,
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
            plugin_pool: PluginPool::new(
                worker_count,
                PLUGIN_QUEUE_CAPACITY.max(worker_count.saturating_mul(2)),
            ),
            frecency: FrecencyStore::new(),
            latching: LatchingStore::new(),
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

    /// Records a user selection for `item_id` at `now_secs` (Unix seconds).
    ///
    /// Uses exponential half-life decay with logarithmic frequency damping and
    /// a strictly bounded LRU table (`MAX_FRECENCY_ENTRIES = 4_096`).
    pub fn record_selection(&self, item_id: &str, now_secs: u64) {
        self.frecency.record_selection(item_id, now_secs);
    }

    /// Returns the decayed dynamic frecency score for `item_id` evaluated at
    /// `now_secs` (Unix seconds), or `0.0` if untracked or evicted.
    pub fn frecency_score(&self, item_id: &str, now_secs: u64) -> f64 {
        self.frecency.score(item_id, now_secs)
    }

    /// Records a keyword-to-item selection in the dual-state Keyword Latching
    /// state machine (`Weak -> Strong -> misclick demotes Strong to Weak`).
    pub fn record_keyword_selection(
        &self,
        keyword: &str,
        item_id: &str,
        ts_ms: u64,
    ) -> Option<LatchEntry> {
        self.latching.record_selection(keyword, item_id, ts_ms)
    }

    /// Hydrates persisted keyword latches into the lock-free hot-path view.
    pub fn load_latch_entries<I>(&self, entries: I)
    where
        I: IntoIterator<Item = (String, LatchEntry)>,
    {
        self.latching.load_entries(entries);
    }

    /// Returns the active latch entry for `keyword`, if any.
    pub fn latch_for(&self, keyword: &str) -> Option<LatchEntry> {
        self.latching.get(keyword)
    }

    /// Returns the number of tracked keyword latches.
    pub fn latch_len(&self) -> usize {
        self.latching.len()
    }

    #[cfg(test)]
    pub(crate) fn tracked_frecency_len(&self) -> usize {
        self.frecency.load_view().len()
    }

    pub fn query(&self, query: &str, limit: usize) -> QueryResponse {
        let sequence = self.next_sequence();
        let snapshot = self.snapshot.load_full();
        let frecency_view = self.frecency.load_view();
        let latch_view = self.latching.load_view();
        QueryResponse {
            sequence,
            results: rank_core(&snapshot, &frecency_view, &latch_view, query, limit),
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
        let frecency_view = self.frecency.load_view();
        let latch_view = self.latching.load_view();
        let core_results = rank_core(&snapshot, &frecency_view, &latch_view, &query, limit);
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

fn rank_core(
    snapshot: &SearchIndexSnapshot,
    frecency_view: &FrecencyView,
    latch_view: &LatchingView,
    query: &str,
    limit: usize,
) -> Vec<SearchResult> {
    SEARCH_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        rank_core_with_scratch(
            snapshot,
            frecency_view,
            latch_view,
            query,
            limit,
            &mut scratch,
        )
    })
}

fn rank_core_with_scratch(
    snapshot: &SearchIndexSnapshot,
    frecency_view: &FrecencyView,
    latch_view: &LatchingView,
    query: &str,
    limit: usize,
    scratch: &mut SearchScratch,
) -> Vec<SearchResult> {
    let items = snapshot.items.as_ref();
    if limit == 0 || items.is_empty() {
        return Vec::new();
    }

    let texts = snapshot.normalized_texts.as_ref();
    let frecencies = snapshot.frecencies.as_ref();
    let char_masks = snapshot.char_masks.as_ref();
    let title_byte_lens = snapshot.title_byte_lens.as_ref();
    let acronyms = &snapshot.acronyms;

    let has_dynamic = !frecency_view.is_empty();
    let effective_now = if has_dynamic {
        frecency_view.effective_now_secs()
    } else {
        0
    };
    let effective_frecency = |index: usize| -> f64 {
        let base = frecencies[index];
        if has_dynamic {
            base + DYNAMIC_FRECENCY_WEIGHT * frecency_view.score(&items[index].id, effective_now)
        } else {
            base
        }
    };

    let query_trimmed = query.trim();
    if query_trimmed.is_empty() {
        let mut heap = BinaryHeap::with_capacity(limit + 1);
        for (index, item) in items.iter().enumerate() {
            let score = normalize(effective_frecency(index), CORE_SCORE_BUDGET);
            heap.push(ScoredIndex {
                score,
                index,
                id: &item.id,
            });
            if heap.len() > limit {
                heap.pop();
            }
        }
        return finalize_top_k(heap, items);
    }

    scratch.prepare(items.len(), limit);
    scratch.set_query_lower(query_trimmed);

    let query_is_ascii = scratch.query_lower.is_ascii();
    let query_len = scratch.query_lower.len();
    let query_has_whitespace = if query_is_ascii {
        scratch
            .query_lower
            .bytes()
            .any(|byte| byte.is_ascii_whitespace())
    } else {
        scratch.query_lower.chars().any(char::is_whitespace)
    };
    let query_mask = scratch
        .query_lower
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .fold(0u128, |mask, ch| mask | char_bit(ch));

    let query_has_newline = scratch.query_lower.as_bytes().contains(&b'\n');
    let latched_target = if latch_view.is_empty() {
        None
    } else if !query_has_whitespace {
        latch_view.lookup_normalized(scratch.query_lower.as_str())
    } else {
        let collapsed = normalize_latch_keyword(query_trimmed);
        latch_view.lookup_normalized(&collapsed)
    };
    let mut latched_index: Option<usize> = None;

    let mut direct_matches = 0usize;
    for index in 0..items.len() {
        if query_mask & !char_masks[index] != 0 {
            continue;
        }
        if let Some((latched_id, _)) = latched_target
            && items[index].id == latched_id
        {
            latched_index = Some(index);
        }
        let text = &texts[index];
        let text_bytes = text.as_bytes();
        if query_len > text_bytes.len() {
            continue;
        }
        let title_len = title_byte_lens[index] as usize;
        let title = &text[..title_len];
        let query_lower = scratch.query_lower.as_str();
        let query_bytes = query_lower.as_bytes();

        let matched_score = if query_len <= title_len && &text_bytes[..query_len] == query_bytes {
            let frec = effective_frecency(index);
            Some(if title_len == query_len {
                exact_title_score(frec)
            } else {
                title_prefix_score(query_len, title_len, frec)
            })
        } else if !query_has_whitespace
            && let Some(acronym_match) = acronyms.match_query(index, query_lower)
        {
            Some(acronym_score(
                acronym_match,
                query_len,
                title_len,
                effective_frecency(index),
            ))
        } else if !query_has_newline {
            find_bytes(text_bytes, query_bytes).map(|pos| {
                let frec = effective_frecency(index);
                if pos < title_len {
                    title_substring_score(title, pos, query_len, frec)
                } else {
                    let content_offset = title_len + 1;
                    let rest_len = text_bytes.len().saturating_sub(content_offset);
                    content_substring_score(
                        pos.saturating_sub(content_offset),
                        query_len,
                        rest_len,
                        frec,
                    )
                }
            })
        } else if let Some(pos) = title.find(query_lower) {
            Some(title_substring_score(
                title,
                pos,
                query_len,
                effective_frecency(index),
            ))
        } else if let Some(rest) = text.get(title_len + 1..)
            && let Some(pos) = rest.find(query_lower)
        {
            Some(content_substring_score(
                pos,
                query_len,
                rest.len(),
                effective_frecency(index),
            ))
        } else {
            None
        };

        if let Some(score) = matched_score {
            direct_matches += 1;
            scratch.update(index, score);
        } else {
            scratch.fuzzy_candidates.push(index);
        }
    }

    if direct_matches <= limit && !scratch.fuzzy_candidates.is_empty() {
        let (case_matching, normalization) = if query_is_ascii {
            (CaseMatching::Respect, Normalization::Never)
        } else {
            (CaseMatching::Ignore, Normalization::Smart)
        };
        let pattern = Pattern::parse(&scratch.query_lower, case_matching, normalization);
        let mut unicode_tokens_ready = false;
        let mut fuzzy_count = 0usize;

        for candidate_position in 0..scratch.fuzzy_candidates.len() {
            let index = scratch.fuzzy_candidates[candidate_position];
            let subsequence_match = if query_is_ascii {
                // In UTF-8, ASCII bytes (0x00..=0x7F) never appear inside
                // multi-byte code points, so byte subsequence scanning is exact
                // even on mixed CJK/emoji haystacks without touching utf32_texts.
                let text = texts[index].as_bytes();
                if !query_has_whitespace {
                    is_ascii_subsequence(scratch.query_lower.as_bytes(), text)
                } else {
                    scratch
                        .query_lower
                        .split_whitespace()
                        .all(|token| is_ascii_subsequence(token.as_bytes(), text))
                }
            } else {
                if !unicode_tokens_ready {
                    scratch.populate_unicode_tokens();
                    unicode_tokens_ready = true;
                }
                let utf32 = &snapshot.utf32_texts[index];
                scratch.query_token_spans.iter().all(|&(start, end)| {
                    is_subsequence(&scratch.query_token_chars[start..end], utf32)
                })
            };
            if !subsequence_match {
                continue;
            }
            scratch.fuzzy_candidates[fuzzy_count] = index;
            fuzzy_count += 1;
        }
        scratch.fuzzy_candidates.truncate(fuzzy_count);

        let fuzzy_cap = MAX_FUZZY_CANDIDATES.max(limit.saturating_mul(8));
        if scratch.fuzzy_candidates.len() > fuzzy_cap {
            // Broad fuzzy queries can match nearly every deep path. Keep the
            // expensive Unicode scorer bounded by the highest-frecency rows
            // after all cheap token and bitmap filters have run.
            scratch
                .fuzzy_candidates
                .select_nth_unstable_by(fuzzy_cap, |left, right| {
                    effective_frecency(*right)
                        .partial_cmp(&effective_frecency(*left))
                        .unwrap_or(Ordering::Equal)
                        .then_with(|| items[*left].id.cmp(&items[*right].id))
                });
            scratch.fuzzy_candidates.truncate(fuzzy_cap);
        }

        for candidate_position in 0..scratch.fuzzy_candidates.len() {
            let index = scratch.fuzzy_candidates[candidate_position];
            let haystack = if query_is_ascii && texts[index].is_ascii() {
                Utf32Str::Ascii(texts[index].as_bytes())
            } else {
                Utf32Str::Unicode(&snapshot.utf32_texts[index])
            };
            let Some(raw_fuzzy) = pattern.score(haystack, &mut scratch.matcher) else {
                continue;
            };
            let frec = effective_frecency(index);
            scratch.update(index, fuzzy_score(raw_fuzzy, frec));
        }
    }

    if let (Some((_, strong)), Some(idx)) = (latched_target, latched_index) {
        let already_matched = scratch.stamps[idx] == scratch.generation;
        let matches_as_subsequence = if already_matched {
            true
        } else if query_mask & !char_masks[idx] != 0 {
            false
        } else if query_is_ascii {
            let text = texts[idx].as_bytes();
            if !query_has_whitespace {
                is_ascii_subsequence(scratch.query_lower.as_bytes(), text)
            } else {
                scratch
                    .query_lower
                    .split_whitespace()
                    .all(|token| is_ascii_subsequence(token.as_bytes(), text))
            }
        } else {
            scratch.populate_unicode_tokens();
            let utf32 = &snapshot.utf32_texts[idx];
            scratch
                .query_token_spans
                .iter()
                .all(|&(start, end)| is_subsequence(&scratch.query_token_chars[start..end], utf32))
        };
        if matches_as_subsequence {
            scratch.update(idx, latch_score(strong));
        }
    }

    let mut heap = BinaryHeap::with_capacity(limit + 1);
    for &index in &scratch.matched_indices {
        let score = scratch.best_scores[index];
        heap.push(ScoredIndex {
            score,
            index,
            id: &items[index].id,
        });
        if heap.len() > limit {
            heap.pop();
        }
    }
    finalize_top_k(heap, items)
}

fn finalize_top_k(heap: BinaryHeap<ScoredIndex<'_>>, items: &[SearchItem]) -> Vec<SearchResult> {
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
    let mut normalized_texts_vec = Vec::with_capacity(items.len());
    let mut title_byte_lens_vec = Vec::with_capacity(items.len());
    for item in items.iter() {
        let (text, title_len) = build_normalized_searchable(item);
        normalized_texts_vec.push(text);
        title_byte_lens_vec.push(title_len);
    }
    let normalized_texts: Arc<[String]> = normalized_texts_vec.into();
    let title_byte_lens: Arc<[u32]> = title_byte_lens_vec.into();
    let acronyms = AcronymTable::from_titles(items.iter().map(|item| item.title.as_str()));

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
        .enumerate()
        .map(|(index, text)| {
            let base = text.chars().fold(0u128, |mask, ch| mask | char_bit(ch));
            acronyms
                .pinyin_initials(index)
                .chars()
                .fold(base, |mask, ch| mask | char_bit(ch))
        })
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
        title_byte_lens,
        acronyms,
    }
}

fn build_normalized_searchable(item: &SearchItem) -> (String, u32) {
    let mut text =
        String::with_capacity(item.title.len() + item.content.len() + item.source.len() + 2);
    push_lowercase(&mut text, &item.title);
    let title_len = text.len().min(u32::MAX as usize) as u32;
    text.push('\n');
    push_lowercase(&mut text, &item.content);
    text.push('\n');
    push_lowercase(&mut text, &item.source);
    (text, title_len)
}

fn push_lowercase(out: &mut String, input: &str) {
    if input.is_ascii() {
        for &byte in input.as_bytes() {
            out.push(byte.to_ascii_lowercase() as char);
        }
    } else {
        out.push_str(&input.to_lowercase());
    }
}

fn plugin_budget(count: usize) -> usize {
    count.min(16)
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

#[inline]
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > haystack.len() {
        return None;
    }
    let first = needle[0];
    if nlen == 1 {
        return haystack.iter().position(|&b| b == first);
    }
    let last = needle[nlen - 1];
    let last_offset = nlen - 1;
    let limit = haystack.len() - last_offset;
    let mut i = 0;
    while i < limit {
        if haystack[i] == first
            && haystack[i + last_offset] == last
            && &haystack[i..i + nlen] == needle
        {
            return Some(i);
        }
        i += 1;
    }
    None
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
mod tests;
