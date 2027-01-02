//! Alfred 6 Keyword Latching dual-state muscle-memory learning machine.
//!
//! Tracks a strictly bounded LRU mapping from normalized query keywords to
//! `(item_id, strong, updated_at_ms)` (`MAX_LATCHING_ENTRIES = 4_096`):
//! - 1st selection of `A` for `kw` -> inserts `Weak(A)` (`strong = false`)
//! - 2nd consecutive selection of `A` for `kw` -> promotes to `Strong(A)` (`strong = true`)
//! - Single misclick of `B` while `Strong(A)` -> **does NOT promote `B`**; instead
//!   demotes `A` back to `Weak(A)` (`strong = false`) so muscle memory survives
//!   accidental single-click mistakes
//! - 2nd consecutive selection of `B` while `Weak(A)` -> switches latch to `Weak(B)`
//!
//! Hot-path search reads are 100% lock-free through an [`ArcSwap`] sorted view.

use arc_swap::ArcSwap;
use lru::LruCache;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

/// Hard upper bound on tracked keyword latches; least-recently-used keywords
/// are evicted automatically when exceeded.
pub const MAX_LATCHING_ENTRIES: usize = 4_096;

/// Maximum normalized keyword byte length eligible for latching.
pub const MAX_LATCH_KEYWORD_BYTES: usize = 128;

/// Persisted / observable latch state for a single normalized keyword.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LatchEntry {
    pub item_id: String,
    pub strong: bool,
    pub updated_at_ms: u64,
}

/// Normalizes a query keyword for latching: trims leading/trailing whitespace,
/// collapses internal whitespace runs into a single ASCII space, and lowercases.
///
/// Returns an empty string for empty or oversized (`> MAX_LATCH_KEYWORD_BYTES`)
/// inputs so they are never latched.
pub fn normalize_latch_keyword(keyword: &str) -> String {
    let trimmed = keyword.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_LATCH_KEYWORD_BYTES {
        return String::new();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_ws = false;
    for ch in trimmed.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            prev_ws = false;
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
        }
    }
    if out.len() > MAX_LATCH_KEYWORD_BYTES {
        return String::new();
    }
    out
}

/// Pure, bounded dual-state Keyword Latching table (Weak / Strong).
pub struct LatchingTable {
    entries: LruCache<String, LatchEntry>,
}

impl Default for LatchingTable {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for LatchingTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LatchingTable")
            .field("len", &self.entries.len())
            .finish()
    }
}

impl LatchingTable {
    pub fn new() -> Self {
        Self::with_capacity(MAX_LATCHING_ENTRIES)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.clamp(1, MAX_LATCHING_ENTRIES))
            .expect("non-zero latch capacity");
        Self {
            entries: LruCache::new(cap),
        }
    }

    /// Applies one selection event `(keyword, item_id, ts_ms)` to the Weak/Strong
    /// state machine and returns the resulting latch entry for that keyword.
    ///
    /// Note: when demoting `Strong(A) -> Weak(A)` due to a single click on `B`,
    /// the returned `LatchEntry` still points to `A` with `strong == false`.
    pub fn record_selection(
        &mut self,
        keyword: &str,
        item_id: &str,
        ts_ms: u64,
    ) -> Option<LatchEntry> {
        let norm_kw = normalize_latch_keyword(keyword);
        let item_id = item_id.trim();
        if norm_kw.is_empty() || item_id.is_empty() {
            return None;
        }
        if let Some(existing) = self.entries.get_mut(&norm_kw) {
            if existing.item_id == item_id {
                existing.strong = true;
                existing.updated_at_ms = ts_ms;
            } else if existing.strong {
                // Protect muscle memory: single accidental misclick only demotes
                // Strong(A) -> Weak(A) instead of letting B steal rank #1.
                existing.strong = false;
                existing.updated_at_ms = ts_ms;
            } else {
                // Second consecutive non-A choice (or first switch from Weak(A)):
                // switch latch to Weak(B).
                existing.item_id = item_id.to_owned();
                existing.strong = false;
                existing.updated_at_ms = ts_ms;
            }
            return Some(existing.clone());
        }

        let entry = LatchEntry {
            item_id: item_id.to_owned(),
            strong: false,
            updated_at_ms: ts_ms,
        };
        self.entries.put(norm_kw, entry.clone());
        Some(entry)
    }

    /// Hydrates a persisted entry without running transition logic.
    pub fn load_entry(&mut self, keyword: &str, entry: LatchEntry) {
        let norm_kw = normalize_latch_keyword(keyword);
        if norm_kw.is_empty() || entry.item_id.trim().is_empty() {
            return;
        }
        self.entries.put(norm_kw, entry);
    }

    /// Non-mutating lookup for a keyword (normalizes input automatically).
    pub fn get(&self, keyword: &str) -> Option<&LatchEntry> {
        let norm_kw = normalize_latch_keyword(keyword);
        if norm_kw.is_empty() {
            return None;
        }
        self.entries.peek(&norm_kw)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> Vec<(String, LatchEntry)> {
        self.entries
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

#[derive(Clone, Debug)]
struct LatchViewEntry {
    item_id: Arc<str>,
    strong: bool,
    updated_at_ms: u64,
}

/// Immutable, sorted hot-path view published via [`ArcSwap`].
#[derive(Clone, Debug, Default)]
pub(crate) struct LatchingView {
    sorted: Vec<(Arc<str>, LatchViewEntry)>,
}

impl LatchingView {
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.sorted.is_empty()
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.sorted.len()
    }

    /// Looks up a pre-normalized keyword (trimmed, collapsed whitespace, lowercased).
    #[inline]
    pub(crate) fn lookup_normalized(&self, norm_kw: &str) -> Option<(&str, bool)> {
        if self.sorted.is_empty() || norm_kw.is_empty() {
            return None;
        }
        self.sorted
            .binary_search_by(|(k, _)| k.as_ref().cmp(norm_kw))
            .ok()
            .map(|idx| {
                let entry = &self.sorted[idx].1;
                (entry.item_id.as_ref(), entry.strong)
            })
    }

    pub(crate) fn get_entry(&self, keyword: &str) -> Option<LatchEntry> {
        let norm_kw = normalize_latch_keyword(keyword);
        if norm_kw.is_empty() {
            return None;
        }
        self.sorted
            .binary_search_by(|(k, _)| k.as_ref().cmp(norm_kw.as_str()))
            .ok()
            .map(|idx| {
                let entry = &self.sorted[idx].1;
                LatchEntry {
                    item_id: entry.item_id.to_string(),
                    strong: entry.strong,
                    updated_at_ms: entry.updated_at_ms,
                }
            })
    }
}

/// Thread-safe, bounded keyword latch store with lock-free hot-path reads.
pub(crate) struct LatchingStore {
    table: Mutex<LatchingTable>,
    view: ArcSwap<LatchingView>,
}

impl Default for LatchingStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LatchingStore {
    pub(crate) fn new() -> Self {
        Self {
            table: Mutex::new(LatchingTable::new()),
            view: ArcSwap::from_pointee(LatchingView::default()),
        }
    }

    pub(crate) fn record_selection(
        &self,
        keyword: &str,
        item_id: &str,
        ts_ms: u64,
    ) -> Option<LatchEntry> {
        let mut guard = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let updated = guard.record_selection(keyword, item_id, ts_ms)?;
        self.publish_view_locked(&guard);
        Some(updated)
    }

    pub(crate) fn load_entries<I>(&self, entries: I)
    where
        I: IntoIterator<Item = (String, LatchEntry)>,
    {
        let mut guard = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (keyword, entry) in entries {
            guard.load_entry(&keyword, entry);
        }
        self.publish_view_locked(&guard);
    }

    #[inline]
    pub(crate) fn load_view(&self) -> Arc<LatchingView> {
        self.view.load_full()
    }

    pub(crate) fn get(&self, keyword: &str) -> Option<LatchEntry> {
        self.view.load().get_entry(keyword)
    }

    pub(crate) fn len(&self) -> usize {
        self.view.load().len()
    }

    fn publish_view_locked(&self, table: &LatchingTable) {
        let mut sorted: Vec<(Arc<str>, LatchViewEntry)> = table
            .entries
            .iter()
            .map(|(kw, entry)| {
                (
                    Arc::<str>::from(kw.as_str()),
                    LatchViewEntry {
                        item_id: Arc::<str>::from(entry.item_id.as_str()),
                        strong: entry.strong,
                        updated_at_ms: entry.updated_at_ms,
                    },
                )
            })
            .collect();
        sorted.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
        self.view.store(Arc::new(LatchingView { sorted }));
    }
}
