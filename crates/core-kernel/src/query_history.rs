//! Session-only in-memory Alfred-style query history with strict privacy filtering.
//!
//! History lives exclusively in RAM (never persisted to disk) and is bounded to
//! [`MAX_QUERY_HISTORY_ENTRIES`] entries of at most [`MAX_QUERY_HISTORY_ITEM_BYTES`]
//! bytes each.

use std::collections::VecDeque;

pub const MAX_QUERY_HISTORY_ENTRIES: usize = 64;
pub const MAX_QUERY_HISTORY_ITEM_BYTES: usize = 256;

const SENSITIVE_QUERY_PREFIXES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd ",
    "pwd:",
    "pwd=",
    "pass:",
    "pass=",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "bearer ",
    "basic ",
    "authorization",
    "-----begin",
    "ssh-rsa",
    "ssh-ed25519",
    "web:",
    "bookmark:",
];

const SENSITIVE_TOKEN_PREFIXES: &[&str] = &[
    "sk-",
    "sk_",
    "pk_live_",
    "rk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxs-",
    "akia",
    "asia",
    "aiza",
    "npm_",
    "pypi-",
];

const SENSITIVE_KV_MARKERS: &[&str] = &[
    "password=",
    "passwd=",
    "passphrase=",
    "secret=",
    "token=",
    "api_key=",
    "api-key=",
    "apikey=",
    "access_token=",
    "client_secret=",
    "authorization:",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HistoryNavigation {
    Recalled(String),
    Cleared,
    Inactive,
}

#[derive(Clone, Debug, Default)]
pub struct QueryHistory {
    entries: VecDeque<String>,
    cursor: Option<usize>,
}

impl QueryHistory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn is_browsing(&self) -> bool {
        self.cursor.is_some()
    }

    pub fn reset_cursor(&mut self) {
        self.cursor = None;
    }

    pub fn entries(&self) -> &VecDeque<String> {
        &self.entries
    }

    /// Records a submitted query into the bounded in-memory ring buffer.
    ///
    /// Deduplicates existing identical entries by promoting the entry to the front
    /// (most recent). Returns `true` if the query passed privacy filtering and was stored.
    pub fn record(&mut self, query: &str) -> bool {
        self.cursor = None;
        let trimmed = query.trim();
        if !should_record_query(trimmed) {
            return false;
        }
        self.entries.retain(|existing| existing != trimmed);
        self.entries.push_front(trimmed.to_owned());
        while self.entries.len() > MAX_QUERY_HISTORY_ENTRIES {
            self.entries.pop_back();
        }
        true
    }

    /// Steps backward in history (`↑` key). Returns the recalled query, or `None` if empty.
    pub fn navigate_up(&mut self) -> Option<String> {
        if self.entries.is_empty() {
            return None;
        }
        let next = match self.cursor {
            None => 0,
            Some(index) => (index + 1).min(self.entries.len().saturating_sub(1)),
        };
        self.cursor = Some(next);
        self.entries.get(next).cloned()
    }

    /// Steps forward in history (`↓` key) until returning to an empty search box.
    pub fn navigate_down(&mut self) -> HistoryNavigation {
        match self.cursor {
            None => HistoryNavigation::Inactive,
            Some(0) => {
                self.cursor = None;
                HistoryNavigation::Cleared
            }
            Some(index) => {
                let next = index - 1;
                self.cursor = Some(next);
                self.entries
                    .get(next)
                    .cloned()
                    .map_or(HistoryNavigation::Cleared, HistoryNavigation::Recalled)
            }
        }
    }
}

/// Returns `true` if `trimmed` matches any sensitive query prefix, mode, token,
/// URL credential, or key-value secret pattern (shared by `QueryHistory` and
/// `KeywordLatching` so secrets never enter RAM history or `catalog.sqlite`).
pub(crate) fn is_sensitive_or_private_query(trimmed: &str) -> bool {
    if trimmed.is_empty() || trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return true;
    }

    if trimmed.starts_with('>')
        || has_mode_prefix(trimmed, "cb")
        || has_mode_prefix(trimmed, "sn")
        || has_mode_prefix(trimmed, "sc")
        || has_mode_prefix(trimmed, "bm")
    {
        return true;
    }

    let lower = trimmed.to_ascii_lowercase();
    if SENSITIVE_QUERY_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    if SENSITIVE_KV_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return true;
    }
    if contains_url_credentials(&lower) {
        return true;
    }

    for token in trimmed.split(|c: char| {
        c.is_whitespace() || matches!(c, ':' | '=' | '/' | '?' | '&' | ',' | ';' | '"' | '\'')
    }) {
        if token.is_empty() {
            continue;
        }
        if is_jwt_like(token) {
            return true;
        }
        let token_lower = token.to_ascii_lowercase();
        if SENSITIVE_TOKEN_PREFIXES
            .iter()
            .any(|prefix| token_lower.starts_with(prefix))
        {
            return true;
        }
    }

    false
}

/// Strict privacy filter determining whether a query may be stored in session history.
pub fn should_record_query(query: &str) -> bool {
    let trimmed = query.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_QUERY_HISTORY_ITEM_BYTES
        || trimmed.chars().count() <= 1
    {
        return false;
    }

    !is_sensitive_or_private_query(trimmed)
}

fn has_mode_prefix(trimmed: &str, prefix: &str) -> bool {
    if trimmed.eq_ignore_ascii_case(prefix) {
        return true;
    }
    trimmed.len() > prefix.len()
        && trimmed.is_char_boundary(prefix.len())
        && trimmed[..prefix.len()].eq_ignore_ascii_case(prefix)
        && trimmed.as_bytes()[prefix.len()] == b' '
}

fn contains_url_credentials(lower: &str) -> bool {
    let Some((_, after_scheme)) = lower.split_once("://") else {
        return false;
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    authority.contains('@')
}

fn is_jwt_like(token: &str) -> bool {
    token.starts_with("eyJ") && token.split('.').count() >= 3 && token.len() >= 20
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recall_order_deduplication_and_return_to_empty() {
        let mut history = QueryHistory::new();
        assert_eq!(history.navigate_up(), None);
        assert_eq!(history.navigate_down(), HistoryNavigation::Inactive);

        assert!(history.record("safari"));
        assert!(history.record("128 * 42"));
        assert!(history.record("蓝牙"));
        // Deduplicate & promote "safari" to the top.
        assert!(history.record("safari"));

        assert_eq!(history.len(), 3);
        assert_eq!(history.navigate_up().as_deref(), Some("safari"));
        assert!(history.is_browsing());
        assert_eq!(history.navigate_up().as_deref(), Some("蓝牙"));
        assert_eq!(history.navigate_up().as_deref(), Some("128 * 42"));
        // Clamps at the oldest entry.
        assert_eq!(history.navigate_up().as_deref(), Some("128 * 42"));

        // Steps forward until cleared.
        assert_eq!(
            history.navigate_down(),
            HistoryNavigation::Recalled("蓝牙".into())
        );
        assert_eq!(
            history.navigate_down(),
            HistoryNavigation::Recalled("safari".into())
        );
        assert_eq!(history.navigate_down(), HistoryNavigation::Cleared);
        assert!(!history.is_browsing());
        assert_eq!(history.navigate_down(), HistoryNavigation::Inactive);
    }

    #[test]
    fn privacy_filter_and_bounds_are_enforced() {
        let mut history = QueryHistory::new();
        for skipped in [
            "",
            "   ",
            "a",
            "中",
            "cb",
            "cb secret",
            "CB history",
            "sn",
            "sn email",
            "SN work",
            "password123",
            "passwd: root",
            "pwd=1234",
            "secret_value",
            "token xyz",
            "api_key 1234",
            "Bearer abcdef",
            "ghp_1234567890abcdef",
            "sk-live-abcdef123456",
            "run sk-proj-9999",
            "open https://admin:pass@example.com/app",
            "foo password=bar",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig",
            "bad\0query",
            "bad\nquery",
        ] {
            assert!(
                !history.record(skipped),
                "query must be filtered from history: {skipped:?}"
            );
        }
        assert!(history.is_empty());

        let oversized = "x".repeat(MAX_QUERY_HISTORY_ITEM_BYTES + 1);
        assert!(!history.record(&oversized));
        let exact_max = "x".repeat(MAX_QUERY_HISTORY_ITEM_BYTES);
        assert!(history.record(&exact_max));
        assert_eq!(history.len(), 1);
    }

    #[test]
    fn ring_buffer_evicts_oldest_beyond_64_entries() {
        let mut history = QueryHistory::new();
        for idx in 0..80 {
            assert!(history.record(&format!("query-{idx:02}")));
        }
        assert_eq!(history.len(), MAX_QUERY_HISTORY_ENTRIES);
        assert_eq!(history.navigate_up().as_deref(), Some("query-79"));
        assert_eq!(
            history.entries().back().map(String::as_str),
            Some("query-16")
        );
    }
}
