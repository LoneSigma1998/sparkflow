//! Native in-process Smart Clipboard interactive mode:
//! zero-process sub-millisecond navigation, progressive-disclosure category & date filters,
//! offline redacted hybrid semantic reranking, and live system clipboard capture ingestion.

use crate::{
    clipboard::{ClipboardOutcome, ClipboardRecord, ClipboardVault},
    smart_clipboard_time::{
        LocalTimezone, civil_from_days, days_from_civil, local_day_range_utc, local_ymd_at,
    },
    snippets::{SnippetStore, expand_snippet},
};
use serde::{Deserialize, Serialize};
use sparkflow_core_index::ClipboardSourceFlags;
use sparkflow_core_search::SearchItem;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

pub use crate::smart_clipboard_semantic::{
    HybridSemanticScore, hybrid_semantic_score, redact_sensitive_text,
};
pub(crate) use crate::smart_clipboard_semantic::{
    PrecomputedSemanticDoc, PreparedSemanticQuery, is_open_smart_clipboard_hotkey,
};
pub(crate) use crate::smart_clipboard_time::{
    days_in_month, first_weekday_of_month, now_unix_secs, parse_iso_calendar_day,
};

pub(crate) const MAX_SMART_CLIPBOARD_ITEMS: usize = 96;
const MAX_CLIPBOARD_SCAN_ITEMS: usize = 256;
const MAX_PREVIEW_BYTES: usize = 4_096;
pub(crate) const MAX_PREVIEW_CACHE_ENTRIES: usize = 256;

/// Five top-level Smart Clipboard categories matching Alfred 6 Smart Clipboard UX.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardItemKind {
    #[default]
    All,
    Text,
    Image,
    Video,
    Snippet,
}

impl ClipboardItemKind {
    pub const ALL_KINDS: [Self; 5] = [
        Self::All,
        Self::Text,
        Self::Image,
        Self::Video,
        Self::Snippet,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Text => "文字",
            Self::Image => "图片",
            Self::Video => "视频",
            Self::Snippet => "片段",
        }
    }

    pub const fn id_suffix(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Text => "text",
            Self::Image => "image",
            Self::Video => "video",
            Self::Snippet => "snippet",
        }
    }

    pub const fn from_shortcut_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(Self::All),
            1 => Some(Self::Text),
            2 => Some(Self::Image),
            3 => Some(Self::Video),
            4 => Some(Self::Snippet),
            _ => None,
        }
    }

    pub const fn matches(self, item_kind: Self) -> bool {
        match self {
            Self::All => true,
            other => matches!(
                (other, item_kind),
                (Self::Text, Self::Text)
                    | (Self::Image, Self::Image)
                    | (Self::Video, Self::Video)
                    | (Self::Snippet, Self::Snippet)
            ),
        }
    }
}

/// Date range filter using local calendar half-open intervals `[day_start, next_day_start)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardDateFilter {
    #[default]
    Off,
    Today,
    Yesterday,
    Last3Days,
    Last7Days,
    ThisMonth,
    /// Local calendar day offset relative to today (`0` = today, `-1` = yesterday, `-2` = 2 days ago).
    DayOffset(i64),
    /// Exact local calendar date selected from the on-demand Month Calendar.
    CustomDay {
        year: i32,
        month: u32,
        day: u32,
    },
}

impl ClipboardDateFilter {
    pub const fn cycle_next(self) -> Self {
        match self {
            Self::Off => Self::Today,
            Self::Today => Self::Yesterday,
            Self::Yesterday => Self::Last7Days,
            Self::Last7Days => Self::ThisMonth,
            Self::ThisMonth | Self::Last3Days | Self::DayOffset(_) | Self::CustomDay { .. } => {
                Self::Off
            }
        }
    }

    pub const fn step_days(self, delta: i64) -> Self {
        let next = match self {
            Self::Off => {
                if delta < 0 {
                    delta
                } else {
                    0
                }
            }
            Self::Today => delta,
            Self::Yesterday => -1 + delta,
            Self::Last3Days | Self::Last7Days | Self::ThisMonth | Self::CustomDay { .. } => {
                if delta < 0 { -1 } else { 0 }
            }
            Self::DayOffset(current) => current.saturating_add(delta),
        };
        let clamped = if next > 0 { 0 } else { next };
        Self::DayOffset(clamped)
    }

    pub(crate) fn step_days_at_tz(self, delta: i64, now_secs: u64, tz: &LocalTimezone) -> Self {
        if let Self::CustomDay { year, month, day } = self {
            let (ty, tm, td) = local_ymd_at(now_secs, tz);
            let today_day = days_from_civil(i64::from(ty), i64::from(tm), i64::from(td));
            let current = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
            let next = current.saturating_add(delta).min(today_day);
            let (ny, nm, nd) = civil_from_days(next);
            return Self::CustomDay {
                year: ny as i32,
                month: nm as u32,
                day: nd as u32,
            };
        }
        self.step_days(delta)
    }

    /// Returns the half-open UTC timestamp range `[start, end)` corresponding to the
    /// local calendar day(s) for `now_secs` with a fixed `tz_offset_secs`.
    pub fn bounds(self, now_secs: u64, tz_offset_secs: i64) -> Option<(u64, u64)> {
        self.bounds_with_tz(now_secs, &LocalTimezone::FixedOffset(tz_offset_secs))
    }

    /// Returns the exact half-open UTC timestamp range `[start, end)` using per-boundary
    /// local timezone offsets (handling DST 23h spring-forward and 25h fall-back days).
    pub(crate) fn bounds_with_tz(self, now_secs: u64, tz: &LocalTimezone) -> Option<(u64, u64)> {
        let (ty, tm, td) = local_ymd_at(now_secs, tz);
        let today_day = days_from_civil(i64::from(ty), i64::from(tm), i64::from(td));
        match self {
            Self::Off => None,
            Self::Today | Self::DayOffset(0) => {
                Some(local_day_range_utc(today_day, today_day + 1, tz))
            }
            Self::Yesterday | Self::DayOffset(-1) => {
                Some(local_day_range_utc(today_day - 1, today_day, tz))
            }
            Self::DayOffset(delta) => Some(local_day_range_utc(
                today_day.saturating_add(delta),
                today_day.saturating_add(delta).saturating_add(1),
                tz,
            )),
            Self::Last3Days => Some(local_day_range_utc(today_day - 2, today_day + 1, tz)),
            Self::Last7Days => Some(local_day_range_utc(today_day - 6, today_day + 1, tz)),
            Self::ThisMonth => {
                let month_start = days_from_civil(i64::from(ty), i64::from(tm), 1);
                let next_month_start = if tm == 12 {
                    days_from_civil(i64::from(ty) + 1, 1, 1)
                } else {
                    days_from_civil(i64::from(ty), i64::from(tm) + 1, 1)
                };
                Some(local_day_range_utc(month_start, next_month_start, tz))
            }
            Self::CustomDay { year, month, day } => {
                if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
                    return None;
                }
                let target_day = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
                Some(local_day_range_utc(target_day, target_day + 1, tz))
            }
        }
    }

    pub fn chip_label(self, now_secs: u64, tz_offset_secs: i64) -> Option<String> {
        self.chip_label_with_tz(now_secs, &LocalTimezone::FixedOffset(tz_offset_secs))
    }

    pub(crate) fn chip_label_with_tz(self, now_secs: u64, tz: &LocalTimezone) -> Option<String> {
        let (ty, tm, td) = local_ymd_at(now_secs, tz);
        let today_day = days_from_civil(i64::from(ty), i64::from(tm), i64::from(td));
        match self {
            Self::Off => None,
            Self::Today | Self::DayOffset(0) => {
                Some(format!("日期: 今天 ({ty:04}-{tm:02}-{td:02})"))
            }
            Self::Yesterday | Self::DayOffset(-1) => {
                let (y, m, d) = civil_from_days(today_day - 1);
                Some(format!("日期: 昨天 ({y:04}-{m:02}-{d:02})"))
            }
            Self::Last3Days => Some("日期: 最近3天".into()),
            Self::Last7Days => Some("日期: 近7天".into()),
            Self::ThisMonth => Some(format!("日期: 本月 ({ty:04}-{tm:02})")),
            Self::DayOffset(delta) => {
                let (y, m, d) = civil_from_days(today_day.saturating_add(delta));
                Some(format!("日期: {y:04}-{m:02}-{d:02}"))
            }
            Self::CustomDay { year, month, day } => {
                Some(format!("日期: {year:04}-{month:02}-{day:02}"))
            }
        }
    }
}

/// Live system clipboard capture event pushed by platform pasteboard listeners (e.g. `NSPasteboard`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardCapture {
    pub source_app: String,
    pub source_bundle_id: Option<String>,
    pub text: Option<String>,
    pub media_path: Option<PathBuf>,
    pub is_concealed: bool,
    pub is_transient: bool,
}

/// Read-only view of the active Smart Clipboard filter configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartClipboardFilterState {
    pub active: bool,
    pub filter_bar_visible: bool,
    pub calendar_visible: bool,
    pub calendar_year: i32,
    pub calendar_month: u32,
    #[serde(default)]
    pub calendar_focused_day: Option<(i32, u32, u32)>,
    pub category: ClipboardItemKind,
    pub date_filter: ClipboardDateFilter,
    pub semantic_enabled: bool,
    pub semantic_query_prefix: bool,
    pub keyword: String,
}

/// Pre-materialized entry cached in memory for zero-process sub-millisecond `↑`/`↓` switching.
#[derive(Clone, Debug, PartialEq)]
pub struct SmartClipboardEntry {
    pub id: String,
    pub record_id: Option<String>,
    pub kind: ClipboardItemKind,
    pub title: String,
    pub preview_text: String,
    pub copy_payload: String,
    pub source_app: String,
    pub content_type: String,
    pub media_path: Option<String>,
    pub file_size_bytes: u64,
    pub char_count: usize,
    pub line_count: usize,
    pub created_at: u64,
    pub expires_at: u64,
    pub pinned: bool,
    pub score: f64,
}

impl SmartClipboardEntry {
    pub(crate) fn to_search_item(&self) -> SearchItem {
        let mut item = SearchItem::new(
            self.id.clone(),
            self.title.clone(),
            truncate_utf8(&self.preview_text, MAX_PREVIEW_BYTES),
        );
        item.source = match self.kind {
            ClipboardItemKind::Snippet => format!("snippet:{}", self.source_app),
            _ => format!("clipboard:{}", self.source_app),
        };
        item.last_used_unix_ms = self.created_at.saturating_mul(1000);
        item
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SmartClipboardNotice {
    pub title: String,
    pub body: String,
    pub is_warning: bool,
}

#[derive(Clone, Debug)]
struct CachedPreviewEntry {
    entry: SmartClipboardEntry,
    semantic_doc: Arc<PrecomputedSemanticDoc>,
}

/// Bounded in-memory preview cache for Smart Clipboard items so `↑`/`↓` selection switches
/// and view filter updates never re-read SQLite or Encrypted Blob Store, and redacted
/// semantic documents are precomputed once on insert/update (`P1-20`).
#[derive(Clone, Debug, Default)]
pub(crate) struct SmartClipboardPreviewCache {
    entries: HashMap<String, CachedPreviewEntry>,
    order: VecDeque<String>,
}

impl SmartClipboardPreviewCache {
    pub fn get(&self, record_id: &str) -> Option<&SmartClipboardEntry> {
        self.entries.get(record_id).map(|item| &item.entry)
    }

    pub fn get_semantic_doc(&self, record_id: &str) -> Option<&PrecomputedSemanticDoc> {
        self.entries
            .get(record_id)
            .map(|item| item.semantic_doc.as_ref())
    }

    pub fn insert(&mut self, record_id: String, entry: SmartClipboardEntry) {
        let combined = format!(
            "{} {} {}",
            entry.title, entry.source_app, entry.preview_text
        );
        let cached = CachedPreviewEntry {
            entry,
            semantic_doc: Arc::new(PrecomputedSemanticDoc::from_text(&combined)),
        };
        if let Some(existing) = self.entries.get_mut(&record_id) {
            *existing = cached;
            return;
        }
        while self.entries.len() >= MAX_PREVIEW_CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.push_back(record_id.clone());
        self.entries.insert(record_id, cached);
    }

    pub fn remove(&mut self, record_id: &str) {
        if self.entries.remove(record_id).is_some() {
            self.order.retain(|id| id != record_id);
        }
    }

    pub fn retain_ids(&mut self, live_ids: &HashSet<String>) {
        self.entries.retain(|id, _| live_ids.contains(id));
        self.order.retain(|id| live_ids.contains(id));
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SmartClipboardSession {
    pub active: bool,
    pub triggered_by_hotkey: bool,
    pub filter_bar_visible: bool,
    pub calendar_visible: bool,
    pub calendar_year: i32,
    pub calendar_month: u32,
    pub calendar_focused_day: Option<(i32, u32, u32)>,
    pub category: ClipboardItemKind,
    pub date_filter: ClipboardDateFilter,
    pub semantic_enabled: bool,
    pub semantic_query_prefix: bool,
    pub raw_query: String,
    pub keyword: String,
    pub timezone: LocalTimezone,
    pub entries: Vec<SmartClipboardEntry>,
    pub cached_vault_generation: Option<u64>,
    pub cached_vault_entries: Vec<SmartClipboardEntry>,
    pub cached_latest_plain_text: Option<String>,
    pub preview_cache: SmartClipboardPreviewCache,
    pub notice: Option<SmartClipboardNotice>,
    pub refreshed_at_secs: u64,
}

impl SmartClipboardSession {
    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn is_semantic_active(&self) -> bool {
        self.semantic_enabled || self.semantic_query_prefix
    }

    pub fn filter_state(&self) -> SmartClipboardFilterState {
        SmartClipboardFilterState {
            active: self.active,
            filter_bar_visible: self.filter_bar_visible,
            calendar_visible: self.calendar_visible,
            calendar_year: self.calendar_year,
            calendar_month: self.calendar_month,
            calendar_focused_day: self.calendar_focused_day,
            category: self.category,
            date_filter: self.date_filter,
            semantic_enabled: self.semantic_enabled,
            semantic_query_prefix: self.semantic_query_prefix,
            keyword: self.keyword.clone(),
        }
    }

    pub fn local_today_ymd(&self) -> (i32, u32, u32) {
        let now = if self.refreshed_at_secs > 0 {
            self.refreshed_at_secs
        } else {
            now_unix_secs()
        };
        local_ymd_at(now, &self.timezone)
    }

    pub fn selected_calendar_day(&self) -> Option<(i32, u32, u32)> {
        let (ty, tm, td) = self.local_today_ymd();
        let today_day = days_from_civil(i64::from(ty), i64::from(tm), i64::from(td));
        match self.date_filter {
            ClipboardDateFilter::Today | ClipboardDateFilter::DayOffset(0) => Some((ty, tm, td)),
            ClipboardDateFilter::Yesterday | ClipboardDateFilter::DayOffset(-1) => {
                let (y, m, d) = civil_from_days(today_day - 1);
                Some((y as i32, m as u32, d as u32))
            }
            ClipboardDateFilter::DayOffset(delta) => {
                let (y, m, d) = civil_from_days(today_day.saturating_add(delta));
                Some((y as i32, m as u32, d as u32))
            }
            ClipboardDateFilter::CustomDay { year, month, day } => Some((year, month, day)),
            ClipboardDateFilter::Off
            | ClipboardDateFilter::Last3Days
            | ClipboardDateFilter::Last7Days
            | ClipboardDateFilter::ThisMonth => None,
        }
    }

    pub fn ensure_calendar_initialized(&mut self) {
        if self.calendar_year == 0 || !(1..=12).contains(&self.calendar_month) {
            self.sync_calendar_to_active_date();
        } else if self.valid_visible_focused_day().is_none() {
            self.sync_calendar_focus_to_visible_month();
        }
    }

    pub fn sync_calendar_to_active_date(&mut self) {
        let day = self
            .selected_calendar_day()
            .unwrap_or_else(|| self.local_today_ymd());
        self.calendar_year = day.0;
        self.calendar_month = day.1;
        self.calendar_focused_day = Some(day);
    }

    /// Synchronizes `calendar_focused_day` into a valid selectable day inside the currently
    /// displayed `(calendar_year, calendar_month)` (`P1-16`).
    pub fn sync_calendar_focus_to_visible_month(&mut self) {
        if self.calendar_year == 0 || !(1..=12).contains(&self.calendar_month) {
            self.sync_calendar_to_active_date();
            return;
        }
        let today = self.local_today_ymd();
        if (self.calendar_year, self.calendar_month) > (today.0, today.1) {
            self.calendar_focused_day = None;
            return;
        }
        let preferred_day = self
            .calendar_focused_day
            .map(|(_, _, day)| day)
            .or_else(|| self.selected_calendar_day().map(|(_, _, day)| day))
            .unwrap_or(today.2);
        let max_day = days_in_month(self.calendar_year, self.calendar_month);
        let mut day = preferred_day.clamp(1, max_day);
        if (self.calendar_year, self.calendar_month) == (today.0, today.1) {
            day = day.min(today.2);
        }
        self.calendar_focused_day = Some((self.calendar_year, self.calendar_month, day));
    }

    /// Returns `Some((year, month, day))` ONLY if `calendar_focused_day` is a valid,
    /// non-future selectable day in the currently displayed `(calendar_year, calendar_month)`.
    pub fn valid_visible_focused_day(&self) -> Option<(i32, u32, u32)> {
        let (year, month, day) = self.calendar_focused_day?;
        if year != self.calendar_year || month != self.calendar_month {
            return None;
        }
        if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
            return None;
        }
        if (year, month, day) > self.local_today_ymd() {
            return None;
        }
        Some((year, month, day))
    }

    /// Steps the focused calendar day by `delta` days (`±1` or `±7`), clamped at local today,
    /// and synchronizes `(calendar_year, calendar_month)` across month/year boundaries.
    pub fn step_calendar_focus(&mut self, delta: i64) -> (i32, u32, u32) {
        let today = self.local_today_ymd();
        let today_days =
            days_from_civil(i64::from(today.0), i64::from(today.1), i64::from(today.2));
        let base = self
            .valid_visible_focused_day()
            .or_else(|| self.selected_calendar_day())
            .unwrap_or(today);
        let base_days = days_from_civil(i64::from(base.0), i64::from(base.1), i64::from(base.2));
        let next_days = base_days.saturating_add(delta).min(today_days);
        let (ny, nm, nd) = civil_from_days(next_days);
        let next = (ny as i32, nm as u32, nd as u32);
        self.calendar_focused_day = Some(next);
        self.calendar_year = next.0;
        self.calendar_month = next.1;
        next
    }

    pub fn step_calendar_month(&mut self, delta: i32) {
        self.ensure_calendar_initialized();
        let mut year = self.calendar_year;
        let mut month = self.calendar_month as i32 + delta;
        while month < 1 {
            month += 12;
            year -= 1;
        }
        while month > 12 {
            month -= 12;
            year += 1;
        }
        if year < 1970 {
            self.calendar_year = 1970;
            self.calendar_month = 1;
        } else if year > 9999 {
            self.calendar_year = 9999;
            self.calendar_month = 12;
        } else {
            self.calendar_year = year;
            self.calendar_month = month as u32;
        }
        self.sync_calendar_focus_to_visible_month();
    }

    pub fn days_with_entries_in_month(&self, year: i32, month: u32) -> HashSet<u32> {
        let now = if self.refreshed_at_secs > 0 {
            self.refreshed_at_secs
        } else {
            now_unix_secs()
        };
        let mut days = HashSet::new();
        for entry in &self.cached_vault_entries {
            if !entry.pinned && entry.expires_at > 0 && entry.expires_at <= now {
                continue;
            }
            if entry.created_at == 0 {
                continue;
            }
            let (y, m, d) = local_ymd_at(entry.created_at, &self.timezone);
            if y == year && m == month {
                days.insert(d);
            }
        }
        days
    }

    pub fn enter_from_query(
        &mut self,
        raw_query: &str,
        keyword: &str,
        clipboard: &ClipboardVault,
        snippets: &SnippetStore,
    ) {
        self.active = true;
        self.raw_query = raw_query.to_owned();
        self.set_keyword_and_semantic_prefix(keyword);
        self.notice = None;
        self.refresh(clipboard, snippets);
    }

    pub fn enter_from_hotkey(&mut self, clipboard: &ClipboardVault, snippets: &SnippetStore) {
        self.active = true;
        self.triggered_by_hotkey = true;
        self.raw_query.clear();
        self.keyword.clear();
        self.semantic_query_prefix = false;
        self.notice = None;
        self.refresh(clipboard, snippets);
    }

    pub fn exit(&mut self) {
        self.active = false;
        self.triggered_by_hotkey = false;
        self.filter_bar_visible = false;
        self.calendar_visible = false;
        self.calendar_year = 0;
        self.calendar_month = 0;
        self.calendar_focused_day = None;
        self.category = ClipboardItemKind::All;
        self.date_filter = ClipboardDateFilter::Off;
        self.semantic_enabled = false;
        self.semantic_query_prefix = false;
        self.raw_query.clear();
        self.keyword.clear();
        self.entries.clear();
        self.cached_vault_generation = None;
        self.cached_vault_entries.clear();
        self.cached_latest_plain_text = None;
        self.preview_cache.clear();
        self.notice = None;
    }

    pub fn evict_expired_entries(&mut self, now: u64) {
        let mut expired_ids = Vec::new();
        for entry in &self.cached_vault_entries {
            if !entry.pinned
                && entry.expires_at > 0
                && entry.expires_at <= now
                && let Some(id) = entry.record_id.as_deref()
            {
                expired_ids.push(id.to_owned());
            }
        }
        for id in expired_ids {
            self.preview_cache.remove(&id);
        }
        self.cached_vault_entries
            .retain(|entry| entry.pinned || entry.expires_at == 0 || entry.expires_at > now);
        self.entries
            .retain(|entry| entry.pinned || entry.expires_at == 0 || entry.expires_at > now);
        self.cached_latest_plain_text = self
            .cached_vault_entries
            .iter()
            .find(|entry| entry.kind == ClipboardItemKind::Text)
            .or_else(|| self.cached_vault_entries.first())
            .map(|entry| entry.copy_payload.clone());
    }

    pub fn invalidate_all_clipboard_cache(&mut self) {
        self.preview_cache.clear();
        self.cached_vault_entries.clear();
        self.cached_vault_generation = None;
        self.cached_latest_plain_text = None;
    }

    pub fn invalidate_record(&mut self, record_id: &str) {
        self.preview_cache.remove(record_id);
        self.cached_vault_entries
            .retain(|entry| entry.record_id.as_deref() != Some(record_id));
        self.entries
            .retain(|entry| entry.record_id.as_deref() != Some(record_id));
        self.cached_vault_generation = None;
        self.cached_latest_plain_text = None;
    }

    /// Reads the selected item's preview strictly from the bounded in-memory snapshot/cache
    /// with zero SQLite or Encrypted Blob Store access.
    pub fn preview_entry(&self, selected_index: usize) -> Option<&SmartClipboardEntry> {
        let entry = self
            .entries
            .get(selected_index)
            .or_else(|| self.entries.first())?;
        if let Some(record_id) = entry.record_id.as_deref()
            && let Some(cached) = self.preview_cache.get(record_id)
        {
            return Some(cached);
        }
        Some(entry)
    }

    pub fn reset_filters(&mut self, clipboard: &ClipboardVault, snippets: &SnippetStore) {
        self.category = ClipboardItemKind::All;
        self.date_filter = ClipboardDateFilter::Off;
        self.semantic_enabled = false;
        self.semantic_query_prefix = false;
        self.filter_bar_visible = false;
        self.calendar_visible = false;
        self.calendar_year = 0;
        self.calendar_month = 0;
        self.calendar_focused_day = None;
        self.raw_query.clear();
        self.keyword.clear();
        self.triggered_by_hotkey = true;
        self.notice = Some(SmartClipboardNotice {
            title: "已重置筛选".into(),
            body: "分类、日期、语义模式与搜索词均已恢复默认".into(),
            is_warning: false,
        });
        self.refresh(clipboard, snippets);
    }

    pub fn set_keyword_and_semantic_prefix(&mut self, raw_keyword: &str) {
        let trimmed = raw_keyword.trim();
        if let Some(rest) = trimmed
            .strip_prefix('?')
            .or_else(|| trimmed.strip_prefix('？'))
        {
            self.semantic_query_prefix = true;
            self.keyword = rest.trim().to_owned();
        } else {
            self.semantic_query_prefix = false;
            self.keyword = trimmed.to_owned();
        }
    }

    pub fn refresh(&mut self, clipboard: &ClipboardVault, snippets: &SnippetStore) {
        let now = now_unix_secs();
        self.refreshed_at_secs = now;
        let date_bounds = self.date_filter.bounds_with_tz(now, &self.timezone);
        let semantic_mode = self.is_semantic_active();
        let needle_lower = self.keyword.to_ascii_lowercase();

        let vault_generation = clipboard.generation();
        if self.cached_vault_generation != Some(vault_generation) {
            let mut hydrated = Vec::new();
            let mut live_ids = HashSet::new();
            if let Ok(records) = clipboard.search("", MAX_CLIPBOARD_SCAN_ITEMS) {
                for record in records {
                    live_ids.insert(record.id.clone());
                    let entry = if let Some(cached) = self.preview_cache.get(&record.id) {
                        let mut reused = cached.clone();
                        reused.pinned = record.pinned;
                        reused.expires_at = record.expires_at;
                        reused
                    } else {
                        let preview = clipboard.paste_plain_text(&record.id).ok();
                        let materialized = entry_from_clipboard_record(record, preview);
                        if let Some(rec_id) = materialized.record_id.clone() {
                            self.preview_cache.insert(rec_id, materialized.clone());
                        }
                        materialized
                    };
                    hydrated.push(entry);
                }
            }
            self.preview_cache.retain_ids(&live_ids);
            self.cached_vault_entries = hydrated;
            self.cached_vault_generation = Some(vault_generation);
        }
        self.evict_expired_entries(now);

        let mut candidates = Vec::new();
        for entry in &self.cached_vault_entries {
            if !self.category.matches(entry.kind) {
                continue;
            }
            if let Some((start, end)) = date_bounds
                && !(entry.created_at >= start && entry.created_at < end)
            {
                continue;
            }
            candidates.push(entry.clone());
        }

        if self.category.matches(ClipboardItemKind::Snippet) && date_bounds.is_none() {
            let latest_clip = self.cached_latest_plain_text.as_deref();
            for snippet in snippets.all().iter().take(64) {
                let expanded = expand_snippet(snippet, latest_clip, None);
                let preview = truncate_utf8(&expanded.text, MAX_PREVIEW_BYTES);
                let char_count = expanded.text.chars().count();
                let line_count = expanded.text.lines().count().max(1);
                candidates.push(SmartClipboardEntry {
                    id: format!("snippet:{}", snippet.id),
                    record_id: None,
                    kind: ClipboardItemKind::Snippet,
                    title: snippet.keyword.clone(),
                    preview_text: preview,
                    copy_payload: expanded.text,
                    source_app: snippet.group.clone(),
                    content_type: "application/x-sparkflow-snippet".into(),
                    media_path: None,
                    file_size_bytes: snippet.template.len() as u64,
                    char_count,
                    line_count,
                    created_at: 0,
                    expires_at: 0,
                    pinned: false,
                    score: 0.0,
                });
            }
        }

        let mut ranked = Vec::new();
        if semantic_mode {
            let prepared = PreparedSemanticQuery::new(&self.keyword);
            for mut entry in candidates {
                let score = if let Some(rec_id) = entry.record_id.as_deref()
                    && let Some(cached_doc) = self.preview_cache.get_semantic_doc(rec_id)
                {
                    prepared.score_precomputed(cached_doc, entry.created_at, now)
                } else {
                    let combined = format!(
                        "{} {} {}",
                        entry.title, entry.source_app, entry.preview_text
                    );
                    let doc = PrecomputedSemanticDoc::from_text(&combined);
                    prepared.score_precomputed(&doc, entry.created_at, now)
                };
                if self.keyword.is_empty() || score.matched {
                    entry.score = score.total;
                    ranked.push(entry);
                }
            }
            ranked.sort_by(|left, right| {
                right
                    .score
                    .total_cmp(&left.score)
                    .then_with(|| right.pinned.cmp(&left.pinned))
                    .then_with(|| right.created_at.cmp(&left.created_at))
                    .then_with(|| left.id.cmp(&right.id))
            });
        } else {
            for entry in candidates {
                if needle_lower.is_empty() || lexical_matches(&entry, &needle_lower) {
                    ranked.push(entry);
                }
            }
            ranked.sort_by(|left, right| {
                let left_is_clip = left.record_id.is_some();
                let right_is_clip = right.record_id.is_some();
                right
                    .pinned
                    .cmp(&left.pinned)
                    .then_with(|| right_is_clip.cmp(&left_is_clip))
                    .then_with(|| right.created_at.cmp(&left.created_at))
                    .then_with(|| left.id.cmp(&right.id))
            });
        }

        ranked.truncate(MAX_SMART_CLIPBOARD_ITEMS);
        self.entries = ranked;
    }

    pub fn search_items(&self) -> Vec<SearchItem> {
        self.entries
            .iter()
            .map(SmartClipboardEntry::to_search_item)
            .collect()
    }
}

/// Checks if a query triggers Smart Clipboard mode (`cb`, `cb <kw>`, `sc`, `sc <kw>`).
pub(crate) fn extract_smart_clipboard_query(trimmed: &str) -> Option<&str> {
    for prefix in ["cb", "sc"] {
        if trimmed.eq_ignore_ascii_case(prefix) {
            return Some("");
        }
        if let Some(rest) = trimmed.get(prefix.len()..)
            && trimmed[..prefix.len()].eq_ignore_ascii_case(prefix)
            && rest.starts_with(' ')
        {
            return Some(rest.trim());
        }
    }
    None
}

/// Classifies an entry into one of the concrete categories (`Text`, `Image`, `Video`, `Snippet`).
pub fn classify_clipboard_kind(
    content_type: &str,
    text: Option<&str>,
    media_path: Option<&Path>,
) -> ClipboardItemKind {
    let lower_ct = content_type.trim().to_ascii_lowercase();
    if lower_ct.starts_with("image/") {
        return ClipboardItemKind::Image;
    }
    if lower_ct.starts_with("video/") {
        return ClipboardItemKind::Video;
    }
    if lower_ct.contains("snippet") {
        return ClipboardItemKind::Snippet;
    }
    if let Some(path) = media_path
        && let Some(kind) = kind_from_path(path)
    {
        return kind;
    }
    if let Some(text) = text
        && let Some(candidate) = extract_local_media_path(text)
        && let Some(kind) = kind_from_path(Path::new(&candidate))
    {
        return kind;
    }
    ClipboardItemKind::Text
}

pub(crate) fn infer_mime_from_path(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        "heic" => Some("image/heic"),
        "bmp" => Some("image/bmp"),
        "mp4" => Some("video/mp4"),
        "mov" => Some("video/quicktime"),
        "mkv" => Some("video/x-matroska"),
        "webm" => Some("video/webm"),
        "m4v" => Some("video/x-m4v"),
        _ => None,
    }
}

fn kind_from_path(path: &Path) -> Option<ClipboardItemKind> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "heic" | "bmp" => Some(ClipboardItemKind::Image),
        "mp4" | "mov" | "mkv" | "webm" | "m4v" => Some(ClipboardItemKind::Video),
        _ => None,
    }
}

pub(crate) fn extract_local_media_path(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|value| value.strip_suffix('\''))
        })
        .unwrap_or(trimmed);
    let candidate = unquoted.strip_prefix("file://").unwrap_or(unquoted);
    if candidate.starts_with("http://") || candidate.starts_with("https://") {
        return None;
    }
    if kind_from_path(Path::new(candidate)).is_some() {
        Some(candidate.to_owned())
    } else {
        None
    }
}

fn entry_from_clipboard_record(
    record: ClipboardRecord,
    preview: Option<String>,
) -> SmartClipboardEntry {
    let media_path = preview.as_deref().and_then(extract_local_media_path);
    let kind = classify_clipboard_kind(
        &record.content_type,
        preview.as_deref(),
        media_path.as_deref().map(Path::new),
    );
    let content_type = if record.content_type == "text/plain"
        && let Some(path) = media_path.as_deref()
        && let Some(inferred) = infer_mime_from_path(Path::new(path))
    {
        inferred.to_owned()
    } else {
        record.content_type.clone()
    };
    let copy_payload = preview
        .clone()
        .unwrap_or_else(|| format!("{} ({} B)", content_type, record.byte_len));
    let preview_text = truncate_utf8(&copy_payload, MAX_PREVIEW_BYTES);
    let title = match kind {
        ClipboardItemKind::Image | ClipboardItemKind::Video => media_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name().and_then(|n| n.to_str()))
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{} · {}", kind.label(), content_type)),
        _ => single_line_excerpt(&copy_payload, 72),
    };
    // P1-13: Never stat untrusted clipboard media paths from Core; store record metadata only.
    let file_size_bytes = record.byte_len as u64;
    let char_count = copy_payload.chars().count();
    let line_count = copy_payload.lines().count().max(1);
    SmartClipboardEntry {
        id: format!("clipboard:{}", record.id),
        record_id: Some(record.id),
        kind,
        title,
        preview_text,
        copy_payload,
        source_app: record.source_app,
        content_type,
        media_path,
        file_size_bytes,
        char_count,
        line_count,
        created_at: record.created_at,
        expires_at: record.expires_at,
        pinned: record.pinned,
        score: 0.0,
    }
}

/// Checks whether a live capture source belongs to a password manager or secret vault.
pub fn is_blocked_password_manager(source_app: &str, source_bundle_id: Option<&str>) -> bool {
    let app = source_app.trim().to_ascii_lowercase();
    const BLOCKED_APPS: &[&str] = &[
        "1password",
        "bitwarden",
        "keychain",
        "keychain access",
        "keepass",
        "keepassxc",
        "lastpass",
        "dashlane",
        "enpass",
        "nordpass",
        "proton pass",
        "protonpass",
        "password manager",
        "passwords",
        "roboform",
        "strongbox",
        "macpass",
        "secrets",
    ];
    if BLOCKED_APPS.iter().any(|blocked| app.contains(blocked)) {
        return true;
    }
    if let Some(bundle) = source_bundle_id {
        let bundle_lower = bundle.trim().to_ascii_lowercase();
        const BLOCKED_BUNDLES: &[&str] = &[
            "com.1password.",
            "com.agilebits.",
            "com.bitwarden.",
            "com.apple.keychainaccess",
            "com.apple.passwords",
            "org.keepassxc.",
            "com.lastpass.",
            "com.dashlane.",
            "in.sinew.enpass",
            "com.nordpass.",
            "me.proton.pass",
            "com.strongboxsafe.",
            "com.hicknhacksoftware.macpass",
        ];
        if BLOCKED_BUNDLES
            .iter()
            .any(|prefix| bundle_lower.starts_with(prefix) || bundle_lower == *prefix)
        {
            return true;
        }
    }
    false
}

/// Ingests a live system clipboard capture event into `ClipboardVault` with fail-closed
/// filtering for password managers, concealed/transient flags, and sensitive content patterns.
pub(crate) fn ingest_capture_into_vault(
    vault: &ClipboardVault,
    capture: &ClipboardCapture,
    now: SystemTime,
) -> Result<ClipboardOutcome, crate::clipboard::ClipboardError> {
    let source_app = if capture.source_app.trim().is_empty() {
        "Unknown".to_owned()
    } else {
        capture.source_app.trim().to_owned()
    };
    if capture.is_concealed || capture.is_transient {
        let reason = if capture.is_concealed {
            "concealed pasteboard item".to_owned()
        } else {
            "transient pasteboard item".to_owned()
        };
        vault.record_dropped_audit(&source_app, "text/plain", &reason)?;
        return Ok(ClipboardOutcome::Dropped { reason });
    }
    if is_blocked_password_manager(&source_app, capture.source_bundle_id.as_deref()) {
        let reason = format!("blocked password manager: {source_app}");
        vault.record_dropped_audit(&source_app, "text/plain", &reason)?;
        return Ok(ClipboardOutcome::Dropped { reason });
    }

    let flags = ClipboardSourceFlags {
        concealed_type: capture.is_concealed,
        auto_generated_type: capture.is_transient,
        windows_exclude_from_monitor: capture.is_concealed || capture.is_transient,
    };

    if let Some(media_path) = capture.media_path.as_deref() {
        let path_str = media_path.to_string_lossy().into_owned();
        if path_str.trim().is_empty() {
            return Ok(ClipboardOutcome::Dropped {
                reason: "empty media path".into(),
            });
        }
        let content_type = infer_mime_from_path(media_path).unwrap_or("application/octet-stream");
        let assessment_text = capture.text.as_deref().unwrap_or(path_str.as_str());
        return vault.capture_at(
            &source_app,
            content_type,
            path_str.as_bytes(),
            Some(assessment_text),
            flags,
            now,
        );
    }

    let Some(text) = capture.text.as_deref() else {
        return Ok(ClipboardOutcome::Dropped {
            reason: "empty clipboard capture".into(),
        });
    };
    if text.trim().is_empty() {
        return Ok(ClipboardOutcome::Dropped {
            reason: "empty clipboard capture".into(),
        });
    }
    let content_type = extract_local_media_path(text)
        .and_then(|path| infer_mime_from_path(Path::new(&path)))
        .unwrap_or("text/plain");
    vault.capture_at(
        &source_app,
        content_type,
        text.as_bytes(),
        Some(text),
        flags,
        now,
    )
}

fn lexical_matches(entry: &SmartClipboardEntry, needle_lower: &str) -> bool {
    entry.title.to_ascii_lowercase().contains(needle_lower)
        || entry.source_app.to_ascii_lowercase().contains(needle_lower)
        || entry
            .content_type
            .to_ascii_lowercase()
            .contains(needle_lower)
        || entry
            .preview_text
            .to_ascii_lowercase()
            .contains(needle_lower)
}

pub(crate) fn single_line_excerpt(text: &str, max_chars: usize) -> String {
    let first_line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("(空文本)");
    let mut output = String::new();
    for (index, ch) in first_line.chars().enumerate() {
        if index >= max_chars {
            output.push('…');
            break;
        }
        output.push(ch);
    }
    output
}

pub(crate) fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}
