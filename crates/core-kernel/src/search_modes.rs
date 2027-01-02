//! Alfred 6 smart search modes (calculator, live file nav, clipboard, snippets,
//! web shortcuts, studio) and catalog-persisted Frecency learning.

use crate::{
    bookmarks::BookmarkIndex,
    calculator::Calculator,
    clipboard::ClipboardVault,
    dictionary::{DictionaryLookupFn, dictionary_mode_items, parse_dictionary_query},
    executor_validation::validate_terminal_command,
    files::{
        MAX_DIR_BROWSE_ITEMS, browse_directory_query, directory_search_items,
        is_path_navigation_query,
    },
    snippets::{SnippetStore, expand_snippet},
    spotlight::{SpotlightEngine, parse_spotlight_query},
    web_search::{WebSearch, web_search_items},
};
use sparkflow_core_index::{DatabaseKind, DatabaseSet, WriteParameter};
use sparkflow_core_search::{SearchEngine, SearchItem};
use std::{
    collections::{HashMap, HashSet},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_FRECENCY_ENTRIES: usize = 8_192;
const MAX_SEARCH_RESULTS: usize = 24;
const MAX_CLIPBOARD_PREVIEW_BYTES: usize = 2_048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FrecencyEntry {
    pub use_count: u32,
    pub last_used_unix_ms: u64,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct FrecencyTable {
    entries: HashMap<String, FrecencyEntry>,
}

impl FrecencyTable {
    pub(crate) fn load(database: &DatabaseSet) -> Self {
        let mut table = Self::default();
        let Ok(rows) = database.query_params(
            DatabaseKind::Catalog,
            "SELECT label, payload_ref, created_at FROM catalog_items WHERE kind = 'frecency' ORDER BY created_at DESC LIMIT ?1",
            [WriteParameter::Integer(MAX_FRECENCY_ENTRIES as i64)],
        ) else {
            return table;
        };
        for row in rows {
            let Some(id) = row.first().filter(|value| !value.is_empty()) else {
                continue;
            };
            let use_count = row
                .get(1)
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or(1);
            let last_used_unix_ms = row
                .get(2)
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            table.entries.insert(
                id.clone(),
                FrecencyEntry {
                    use_count,
                    last_used_unix_ms,
                },
            );
        }
        table
    }

    pub(crate) fn record(&mut self, database: &DatabaseSet, workflow_id: &str) -> FrecencyEntry {
        let now_ms = now_unix_ms();
        if self.entries.len() >= MAX_FRECENCY_ENTRIES
            && !self.entries.contains_key(workflow_id)
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| (entry.use_count, entry.last_used_unix_ms))
                .map(|(key, _)| key.clone())
        {
            self.entries.remove(&oldest_key);
        }
        let entry = self
            .entries
            .entry(workflow_id.to_owned())
            .and_modify(|current| {
                current.use_count = current.use_count.saturating_add(1);
                current.last_used_unix_ms = now_ms;
            })
            .or_insert(FrecencyEntry {
                use_count: 1,
                last_used_unix_ms: now_ms,
            });
        let snapshot = *entry;
        let _ = database.execute_write(
            DatabaseKind::Catalog,
            "DELETE FROM catalog_items WHERE kind = 'frecency' AND label = ?1",
            [WriteParameter::Text(workflow_id.to_owned())],
        );
        let _ = database.execute_write(
            DatabaseKind::Catalog,
            "INSERT INTO catalog_items(kind, label, payload_ref, created_at) VALUES ('frecency', ?1, ?2, ?3)",
            [
                WriteParameter::Text(workflow_id.to_owned()),
                WriteParameter::Text(snapshot.use_count.to_string()),
                WriteParameter::Integer(i64::try_from(snapshot.last_used_unix_ms).unwrap_or(i64::MAX)),
            ],
        );
        snapshot
    }

    pub(crate) fn apply_to_items(&self, items: &mut [SearchItem]) {
        for item in items.iter_mut() {
            if let Some(entry) = self.entries.get(&item.id) {
                item.use_count = entry.use_count;
                item.last_used_unix_ms = entry.last_used_unix_ms;
            }
        }
        items.sort_by(|left, right| {
            right
                .use_count
                .cmp(&left.use_count)
                .then_with(|| right.last_used_unix_ms.cmp(&left.last_used_unix_ms))
        });
    }
}

pub(crate) fn studio_search_item() -> SearchItem {
    let mut item = SearchItem::new(
        "studio:open",
        "打开 Sparkflow Studio",
        "设置 · 工作流编辑器 · 权限与插件管理 (studio)",
    );
    item.source = "studio".into();
    item.last_used_unix_ms = 0;
    item
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_search(
    query: &str,
    search: &SearchEngine,
    clipboard: &ClipboardVault,
    snippets: &SnippetStore,
    web_search: &WebSearch,
    calculator: Calculator,
    spotlight: &SpotlightEngine,
    dictionary_lookup: Option<&DictionaryLookupFn>,
    bookmarks: &BookmarkIndex,
) -> Vec<SearchItem> {
    let trimmed = query.trim();

    // 0. Alfred terminal quick-run mode (`> <command>`, always Irreversible + PermissionConfirm)
    if let Some(items) = terminal_quick_run_items(query) {
        return items;
    }

    // 1. Live filesystem navigation (`/` or `~`)
    if is_path_navigation_query(trimmed) {
        return browse_directory_query(trimmed, MAX_DIR_BROWSE_ITEMS)
            .map(|browse| directory_search_items(&browse.entries))
            .unwrap_or_default();
    }

    // 2. Alfred live Spotlight file search (`'<query>`, `open <query>`, `find <query>`)
    if let Some(file_query) = parse_spotlight_query(trimmed) {
        return spotlight.search_items(file_query.mode, file_query.term);
    }

    // 3. Native dictionary lookup (`define <word>` or `d <word>`)
    if let Some(word) = parse_dictionary_query(trimmed) {
        return dictionary_mode_items(word, dictionary_lookup);
    }

    // 4. Local read-only browser bookmarks (`bm` or `bm <query>`) — strictly prefix-gated
    if let Some(keyword) = strip_mode_prefix(trimmed, "bm") {
        return bookmarks.search_items(keyword);
    }

    // 5. Clipboard history mode (`cb` or `cb <keyword>`)
    if let Some(keyword) = strip_mode_prefix(trimmed, "cb") {
        return clipboard_mode_items(clipboard, keyword);
    }

    // 6. Snippets mode (`sn` or `sn <keyword>`)
    if let Some(keyword) = strip_mode_prefix(trimmed, "sn") {
        return snippets_mode_items(snippets, clipboard, keyword);
    }

    let mut items = Vec::new();
    let mut seen = HashSet::new();

    // 6. Real-time Calculator pinned at row 0 whenever expression evaluates cleanly
    if !trimmed.is_empty()
        && let Ok(calc) = calculator.evaluate(trimmed)
    {
        let title = match calc.unit.as_deref() {
            Some(unit) if !matches!(unit, "hex" | "bin" | "oct" | "dec") => {
                format!("= {} {unit}", calc.display)
            }
            _ => format!("= {}", calc.display),
        };
        let mut calc_item = SearchItem::new(
            format!("calc:{}", calc.display),
            title,
            format!("按 Enter 复制结果 · 表达式 {trimmed}"),
        );
        calc_item.source = "calculator".into();
        if seen.insert(calc_item.id.clone()) {
            items.push(calc_item);
        }
    }

    // 7. Explicit Web shortcut prefixes (`gh `, `g `, `wiki `, `mdn `, `npm `, `crates `)
    let web_shortcuts = web_search.match_shortcut(trimmed);
    if !web_shortcuts.is_empty() {
        for web_item in web_search_items(&web_shortcuts) {
            if seen.insert(web_item.id.clone()) && items.len() < MAX_SEARCH_RESULTS {
                items.push(web_item);
            }
        }
        return items;
    }

    // 6. Studio direct match (`studio`, `设置`, `工作流编辑器`)
    if matches_studio_query(trimmed) {
        let studio = studio_search_item();
        if seen.insert(studio.id.clone()) && items.len() < MAX_SEARCH_RESULTS {
            items.push(studio);
        }
    }

    // 7. Core search engine (apps, system commands, settings panes, studio, frecency-ranked)
    // On empty queries, skip unused System Settings panes so they never crowd out
    // real applications or built-in system commands.
    let core_limit = if trimmed.is_empty() {
        MAX_SEARCH_RESULTS.saturating_add(32)
    } else {
        MAX_SEARCH_RESULTS
    };
    let core_results = search.query(query, core_limit).results;
    for row in core_results {
        if trimmed.is_empty() && row.item.source == "settings" && row.item.use_count == 0 {
            continue;
        }
        if seen.insert(row.item.id.clone()) && items.len() < MAX_SEARCH_RESULTS {
            items.push(row.item);
        }
    }

    // 8. Cached file candidates
    if let Some(candidates) = search.cached_file_candidates("recent") {
        let query_lower = trimmed.to_ascii_lowercase();
        for item in candidates.iter() {
            let matches = query_lower.is_empty()
                || item.title.to_ascii_lowercase().contains(&query_lower)
                || item.content.to_ascii_lowercase().contains(&query_lower);
            if matches && seen.insert(item.id.clone()) && items.len() < MAX_SEARCH_RESULTS {
                items.push(item.clone());
            }
        }
    }

    // 9. Clean Web fallback when there are no local hits
    if items.is_empty() && !trimmed.is_empty() {
        for web_item in web_search_items(&web_search.search(trimmed, false)) {
            if seen.insert(web_item.id.clone()) && items.len() < MAX_SEARCH_RESULTS {
                items.push(web_item);
            }
        }
    }

    items
}

fn terminal_quick_run_items(query: &str) -> Option<Vec<SearchItem>> {
    let raw_cmd = query.trim_start().strip_prefix("> ")?;
    let trimmed_cmd = raw_cmd.trim();
    if trimmed_cmd.is_empty() {
        return None;
    }
    match validate_terminal_command(trimmed_cmd) {
        Ok(clean_cmd) => {
            let mut item = SearchItem::new(
                format!("terminal:run:{clean_cmd}"),
                format!("终端执行 · {clean_cmd}"),
                format!("高风险终端命令（需确认）· {clean_cmd}"),
            );
            item.source = "terminal".into();
            item.last_used_unix_ms = 0;
            Some(vec![item])
        }
        Err(error) => {
            let mut item = SearchItem::new(
                "terminal:invalid",
                "终端命令无效（已拒绝）",
                format!("仅支持不超过 512 字节且不含 NUL/控制字符的命令：{error}"),
            );
            item.source = "terminal".into();
            item.last_used_unix_ms = 0;
            Some(vec![item])
        }
    }
}

fn strip_mode_prefix<'a>(trimmed: &'a str, prefix: &str) -> Option<&'a str> {
    if trimmed.eq_ignore_ascii_case(prefix) {
        return Some("");
    }
    let rest = trimmed.get(prefix.len()..)?;
    if trimmed[..prefix.len()].eq_ignore_ascii_case(prefix) && rest.starts_with(' ') {
        Some(rest.trim())
    } else {
        None
    }
}

fn matches_studio_query(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower == "studio"
        || lower.starts_with("studio ")
        || trimmed.contains("设置")
        || trimmed.contains("工作流编辑器")
}

fn clipboard_mode_items(clipboard: &ClipboardVault, keyword: &str) -> Vec<SearchItem> {
    let Ok(entries) = clipboard.search_with_preview(keyword, MAX_SEARCH_RESULTS) else {
        return Vec::new();
    };
    entries
        .into_iter()
        .map(|(record, preview)| {
            let preview_text = preview
                .unwrap_or_else(|| format!("{} ({} B)", record.content_type, record.byte_len));
            let title = single_line_excerpt(&preview_text, 72);
            let content = truncate_utf8(&preview_text, MAX_CLIPBOARD_PREVIEW_BYTES);
            let mut item = SearchItem::new(format!("clipboard:{}", record.id), title, content);
            item.source = format!("clipboard:{}", record.source_app);
            item.last_used_unix_ms = record.created_at.saturating_mul(1000);
            item
        })
        .collect()
}

fn snippets_mode_items(
    snippets: &SnippetStore,
    clipboard: &ClipboardVault,
    keyword: &str,
) -> Vec<SearchItem> {
    let latest_clip = clipboard.latest_plain_text();
    snippets
        .search(keyword, None)
        .into_iter()
        .take(MAX_SEARCH_RESULTS)
        .map(|snippet| {
            let expanded = expand_snippet(&snippet, latest_clip.as_deref(), None);
            let preview = truncate_utf8(&expanded.text, MAX_CLIPBOARD_PREVIEW_BYTES);
            let mut item =
                SearchItem::new(format!("snippet:{}", snippet.id), snippet.keyword, preview);
            item.source = format!("snippet:{}", snippet.group);
            item
        })
        .collect()
}

fn single_line_excerpt(text: &str, max_chars: usize) -> String {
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

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
