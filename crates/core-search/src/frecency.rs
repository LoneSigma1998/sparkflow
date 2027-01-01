//! Bounded real-time frecency learning with half-life exponential decay,
//! logarithmic frequency damping, and lock-free hot-path reads.

use arc_swap::ArcSwap;
use lru::LruCache;
use std::f64::consts::LN_2;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard upper bound on tracked item IDs; least-recently-used entries are
/// evicted when exceeded.
pub const MAX_FRECENCY_ENTRIES: usize = 4_096;

/// Exponential decay half-life (72 hours / 3 days).
///
/// With a 3-day half-life and logarithmic frequency damping, a single recent
/// selection immediately lifts an item to the top of its match tier, while
/// stale high-count items from weeks ago decay out instead of squatting forever.
pub const FRECENCY_HALF_LIFE_SECS: f64 = 72.0 * 3600.0;

/// Multiplier applied when fusing dynamic learned frecency into core ranking so
/// 1-2 recent selections reliably overcome title-length or exact/prefix
/// tie-breakers within the same match tier.
pub(crate) const DYNAMIC_FRECENCY_WEIGHT: f64 = 2.0;

#[derive(Clone, Copy, Debug)]
struct FrecencyEntry {
    decayed_count: f64,
    last_used_secs: u64,
}

impl FrecencyEntry {
    fn new(now_secs: u64) -> Self {
        Self {
            decayed_count: 1.0,
            last_used_secs: now_secs,
        }
    }

    fn record(&mut self, now_secs: u64) {
        if now_secs >= self.last_used_secs {
            let dt = (now_secs - self.last_used_secs) as f64;
            self.decayed_count = self.decayed_count * decay_factor(dt) + 1.0;
            self.last_used_secs = now_secs;
        } else {
            // Historical/out-of-order timestamp contributes its decayed weight
            // without rolling `last_used_secs` backwards.
            let dt = (self.last_used_secs - now_secs) as f64;
            self.decayed_count += decay_factor(dt);
        }
    }

    #[inline]
    fn score_at(self, now_secs: u64) -> f64 {
        let dt = now_secs.saturating_sub(self.last_used_secs) as f64;
        self.decayed_count.ln_1p() * decay_factor(dt)
    }
}

/// Immutable, sorted read view published via [`ArcSwap`] so `query()` and
/// `frecency_score()` never acquire a mutex on the hot path.
#[derive(Clone, Debug, Default)]
pub(crate) struct FrecencyView {
    sorted: Vec<(Arc<str>, FrecencyEntry)>,
    latest_recorded_secs: u64,
    wall_at_last_record_secs: u64,
}

impl FrecencyView {
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.sorted.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.sorted.len()
    }

    /// Computes the query-time reference clock anchored at the latest recorded
    /// timestamp plus real elapsed wall-clock seconds since that write. This
    /// gives exact real-time decay in production while also working seamlessly
    /// with deterministic synthetic timestamps in unit tests.
    #[inline]
    pub(crate) fn effective_now_secs(&self) -> u64 {
        if self.sorted.is_empty() {
            return 0;
        }
        let elapsed = now_secs_system().saturating_sub(self.wall_at_last_record_secs);
        self.latest_recorded_secs.saturating_add(elapsed)
    }

    #[inline]
    pub(crate) fn score(&self, item_id: &str, now_secs: u64) -> f64 {
        if self.sorted.is_empty() {
            return 0.0;
        }
        match self
            .sorted
            .binary_search_by(|(key, _)| key.as_ref().cmp(item_id))
        {
            Ok(idx) => self.sorted[idx].1.score_at(now_secs),
            Err(_) => 0.0,
        }
    }
}

pub(crate) struct FrecencyStore {
    entries: Mutex<LruCache<Arc<str>, FrecencyEntry>>,
    view: ArcSwap<FrecencyView>,
}

impl Default for FrecencyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl FrecencyStore {
    pub(crate) fn new() -> Self {
        let capacity = NonZeroUsize::new(MAX_FRECENCY_ENTRIES).expect("non-zero frecency capacity");
        Self {
            entries: Mutex::new(LruCache::new(capacity)),
            view: ArcSwap::from_pointee(FrecencyView::default()),
        }
    }

    pub(crate) fn record_selection(&self, item_id: &str, now_secs: u64) {
        let mut cache = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let (key, updated_entry, evicted_key) = if let Some(entry) = cache.get_mut(item_id) {
            entry.record(now_secs);
            (None, *entry, None)
        } else {
            let key: Arc<str> = Arc::from(item_id);
            let entry = FrecencyEntry::new(now_secs);
            let evicted = cache.push(Arc::clone(&key), entry).map(|(old_k, _)| old_k);
            (Some(key), entry, evicted)
        };

        let prev = self.view.load();
        let mut sorted = prev.sorted.clone();

        if let Some(evicted) = evicted_key
            && let Ok(idx) = sorted.binary_search_by(|(k, _)| k.as_ref().cmp(evicted.as_ref()))
        {
            sorted.remove(idx);
        }

        match sorted.binary_search_by(|(k, _)| k.as_ref().cmp(item_id)) {
            Ok(idx) => {
                sorted[idx].1 = updated_entry;
            }
            Err(idx) => {
                let owned_key = key.unwrap_or_else(|| Arc::from(item_id));
                sorted.insert(idx, (owned_key, updated_entry));
            }
        }

        let wall_now = now_secs_system();
        let (latest_recorded_secs, wall_at_last_record_secs) =
            if prev.sorted.is_empty() || now_secs >= prev.latest_recorded_secs {
                (now_secs, wall_now)
            } else {
                (prev.latest_recorded_secs, prev.wall_at_last_record_secs)
            };

        self.view.store(Arc::new(FrecencyView {
            sorted,
            latest_recorded_secs,
            wall_at_last_record_secs,
        }));
    }

    #[inline]
    pub(crate) fn score(&self, item_id: &str, now_secs: u64) -> f64 {
        self.view.load().score(item_id, now_secs)
    }

    #[inline]
    pub(crate) fn load_view(&self) -> Arc<FrecencyView> {
        self.view.load_full()
    }
}

#[inline]
fn decay_factor(elapsed_secs: f64) -> f64 {
    if elapsed_secs <= 0.0 || !elapsed_secs.is_finite() {
        return 1.0;
    }
    (-LN_2 * elapsed_secs / FRECENCY_HALF_LIFE_SECS).exp()
}

#[inline]
fn now_secs_system() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
