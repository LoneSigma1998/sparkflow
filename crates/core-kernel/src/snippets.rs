//! Dynamic snippet templates with bounded, deterministic expansion.

use crate::placeholders::{PlaceholderContext, expand_template};
use sparkflow_core_index::{DatabaseKind, DatabaseSet, WriteParameter};
use std::collections::HashMap;

pub const MAX_EXPANSION_BYTES: usize = crate::placeholders::MAX_PLACEHOLDER_EXPANSION_BYTES;
pub const MAX_PERSISTED_SNIPPETS: usize = 4_096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snippet {
    pub id: String,
    pub keyword: String,
    pub group: String,
    pub template: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandedSnippet {
    pub snippet_id: String,
    pub text: String,
    pub cursor_offset: usize,
}
#[derive(Clone, Debug, Default)]
pub struct SnippetStore {
    snippets: Vec<Snippet>,
}
impl SnippetStore {
    pub fn new(snippets: Vec<Snippet>) -> Self {
        Self { snippets }
    }
    /// Returns `true` if `snippet_id` updates an existing entry or fits within
    /// [`MAX_PERSISTED_SNIPPETS`].
    pub fn can_accept(&self, snippet_id: &str) -> bool {
        self.snippets.iter().any(|s| s.id == snippet_id)
            || self.snippets.len() < MAX_PERSISTED_SNIPPETS
    }

    pub fn add(&mut self, snippet: Snippet) {
        if let Some(existing) = self.snippets.iter_mut().find(|s| s.id == snippet.id) {
            *existing = snippet;
            return;
        }
        if self.snippets.len() < MAX_PERSISTED_SNIPPETS {
            self.snippets.push(snippet);
        }
    }
    pub fn search(&self, query: &str, group: Option<&str>) -> Vec<Snippet> {
        let query = query.to_ascii_lowercase();
        self.snippets
            .iter()
            .filter(|s| {
                group.is_none_or(|g| s.group == g)
                    && (query.is_empty()
                        || s.keyword.to_ascii_lowercase().contains(&query)
                        || s.template.to_ascii_lowercase().contains(&query))
            })
            .take(64)
            .cloned()
            .collect()
    }
    pub fn expand(
        &self,
        id: &str,
        clipboard: Option<&str>,
        cursor: Option<&str>,
    ) -> Option<ExpandedSnippet> {
        let history = clipboard.map(|v| vec![v.to_owned()]).unwrap_or_default();
        self.expand_with_history(id, &history, cursor)
    }

    pub fn expand_with_history(
        &self,
        id: &str,
        clipboard_history: &[String],
        cursor: Option<&str>,
    ) -> Option<ExpandedSnippet> {
        let snippet = self.snippets.iter().find(|s| s.id == id)?;
        let ctx =
            PlaceholderContext::now(clipboard_history, &self.snippets).with_cursor_value(cursor);
        let expanded = expand_template(&snippet.template, &ctx);
        Some(ExpandedSnippet {
            snippet_id: snippet.id.clone(),
            text: expanded.text,
            cursor_offset: expanded.cursor_offset,
        })
    }

    pub fn all(&self) -> &[Snippet] {
        &self.snippets
    }
}

pub fn expand_snippet(
    snippet: &Snippet,
    clipboard: Option<&str>,
    cursor_value: Option<&str>,
) -> ExpandedSnippet {
    let history = clipboard.map(|v| vec![v.to_owned()]).unwrap_or_default();
    let ctx = PlaceholderContext::now(&history, &[]).with_cursor_value(cursor_value);
    let expanded = expand_template(&snippet.template, &ctx);
    ExpandedSnippet {
        snippet_id: snippet.id.clone(),
        text: expanded.text,
        cursor_offset: expanded.cursor_offset,
    }
}

/// Loads snippets persisted into `catalog.sqlite` (`kind = 'snippet'`).
pub(crate) fn load_persisted_snippets(database: &DatabaseSet) -> Vec<Snippet> {
    let Ok(rows) = database.query_params(
        DatabaseKind::Catalog,
        "SELECT label, payload_ref FROM catalog_items WHERE kind = 'snippet' ORDER BY created_at DESC LIMIT ?1",
        [WriteParameter::Integer(MAX_PERSISTED_SNIPPETS as i64)],
    ) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(id) = row.first().filter(|v| !v.is_empty()) else {
            continue;
        };
        let Some(payload) = row.get(1) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(payload) else {
            continue;
        };
        let keyword = parsed
            .get("keyword")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .unwrap_or(id);
        let group = parsed
            .get("group")
            .and_then(|v| v.as_str())
            .unwrap_or("saved");
        let Some(template) = parsed.get("template").and_then(|v| v.as_str()) else {
            continue;
        };
        out.push(Snippet {
            id: id.clone(),
            keyword: keyword.to_owned(),
            group: group.to_owned(),
            template: template.to_owned(),
        });
    }
    out
}

/// Persists a snippet into `catalog.sqlite` (`kind = 'snippet'`, zero schema changes).
pub(crate) fn persist_snippet(database: &DatabaseSet, snippet: &Snippet) {
    let payload = serde_json::json!({
        "keyword": snippet.keyword,
        "group": snippet.group,
        "template": snippet.template,
    })
    .to_string();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let _ = database.execute_write(
        DatabaseKind::Catalog,
        "DELETE FROM catalog_items WHERE kind = 'snippet' AND label = ?1",
        [WriteParameter::Text(snippet.id.clone())],
    );
    let _ = database.execute_write(
        DatabaseKind::Catalog,
        "INSERT INTO catalog_items(kind, label, payload_ref, created_at) VALUES ('snippet', ?1, ?2, ?3)",
        [
            WriteParameter::Text(snippet.id.clone()),
            WriteParameter::Text(payload),
            WriteParameter::Integer(i64::try_from(now_ms).unwrap_or(i64::MAX)),
        ],
    );
}
pub fn snippet_search_items(snippets: &[Snippet]) -> Vec<sparkflow_core_search::SearchItem> {
    snippets
        .iter()
        .map(|snippet| {
            let mut item = sparkflow_core_search::SearchItem::new(
                format!("snippet:{}", snippet.id),
                snippet.keyword.clone(),
                snippet.template.clone(),
            );
            item.source = format!("snippet:{}", snippet.group);
            item
        })
        .collect()
}

pub fn snippets_from_map(values: &HashMap<String, String>, group: &str) -> Vec<Snippet> {
    values
        .iter()
        .map(|(keyword, template)| Snippet {
            id: keyword.clone(),
            keyword: keyword.clone(),
            group: group.to_owned(),
            template: template.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expansion_preserves_outer_braces_and_tracks_cursor_offset() {
        let snippet = Snippet {
            id: "x".into(),
            keyword: "x".into(),
            group: "test".into(),
            template: "if (ok) { \"{date}\" }-{cursor_offset}-{cursor}".into(),
        };
        let expanded = expand_snippet(&snippet, None, Some("here"));
        assert!(expanded.text.starts_with("if (ok) { \"20"));
        assert!(expanded.text.ends_with("-here"));
        assert_eq!(expanded.cursor_offset, expanded.text.len() - 4);
    }

    #[test]
    fn expansion_is_hard_bounded() {
        let snippet = Snippet {
            id: "large".into(),
            keyword: "large".into(),
            group: "test".into(),
            template: "x".repeat(MAX_EXPANSION_BYTES * 2),
        };
        let expanded = expand_snippet(&snippet, None, None);
        assert_eq!(expanded.text.len(), MAX_EXPANSION_BYTES);
    }
}
