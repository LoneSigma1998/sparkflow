//! Dynamic snippet templates with bounded, deterministic expansion.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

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
    pub fn add(&mut self, snippet: Snippet) {
        if self.snippets.len() < 4096 {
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
        let snippet = self.snippets.iter().find(|s| s.id == id)?;
        Some(expand_snippet(snippet, clipboard, cursor))
    }
    pub fn all(&self) -> &[Snippet] {
        &self.snippets
    }
}
pub fn expand_snippet(
    snippet: &Snippet,
    clipboard: Option<&str>,
    cursor: Option<&str>,
) -> ExpandedSnippet {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let date = format_date(now);
    let time = format_time(now);
    let mut result = String::with_capacity(snippet.template.len().saturating_add(32));
    let mut offset = None;
    let mut rest = snippet.template.as_str();
    while let Some(start) = rest.find('{') {
        result.push_str(&rest[..start]);
        let Some(end_rel) = rest[start..].find('}') else {
            result.push_str(&rest[start..]);
            break;
        };
        let end = start + end_rel;
        let key = &rest[start + 1..end];
        let value = match key {
            "date" => date.clone(),
            "time" => time.clone(),
            "clipboard" => clipboard.unwrap_or_default().to_owned(),
            "cursor" => cursor.unwrap_or_default().to_owned(),
            "cursor_offset" => String::new(),
            _ => format!("{{{key}}}"),
        };
        if key == "cursor" {
            offset = Some(result.len());
        }
        result.push_str(&value);
        rest = &rest[end + 1..];
    }
    if !rest.is_empty() {
        result.push_str(rest);
    }
    ExpandedSnippet {
        snippet_id: snippet.id.clone(),
        cursor_offset: offset.unwrap_or(result.len()),
        text: result,
    }
}
fn format_date(seconds: u64) -> String {
    let days = seconds / 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    format!("{year:04}-{month:02}-{day:02}")
}
fn format_time(seconds: u64) -> String {
    let day = seconds % 86_400;
    format!("{:02}:{:02}:{:02}", day / 3600, (day % 3600) / 60, day % 60)
}
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m, d)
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
