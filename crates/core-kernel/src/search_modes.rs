//! Alfred 6 smart search modes (calculator, live file nav, clipboard, snippets,
//! web shortcuts, studio) and catalog-persisted Frecency learning.

use crate::{
    bookmarks::BookmarkIndex,
    calculator::Calculator,
    clipboard::ClipboardVault,
    dictionary::{
        DictionaryCache, SpellCheckFn, parse_dictionary_query, parse_spell_query, spell_mode_items,
    },
    dynamic_commands::{
        MountedVolume, RunningApp, RunningAppsProvider, VolumesProvider,
        clipboard_clear_mode_items, dynamic_app_mode_items, dynamic_app_mode_items_from_slice,
        dynamic_eject_mode_items, dynamic_eject_mode_items_from_slice, parse_clipboard_clear_query,
        parse_dynamic_app_query, parse_eject_query,
    },
    executor_validation::validate_terminal_command,
    files::{
        MAX_DIR_BROWSE_ITEMS, browse_directory_query, directory_search_items,
        is_path_navigation_query,
    },
    snippets::SnippetStore,
    spotlight::{SpotlightEngine, parse_spotlight_query},
    web_search::{WebSearch, web_search_items},
};
use sparkflow_core_index::{DatabaseKind, DatabaseSet, WriteParameter};
use sparkflow_core_search::{
    LatchEntry, MAX_LATCHING_ENTRIES, SearchEngine, SearchItem, normalize_latch_keyword,
};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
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

pub(crate) fn load_keyword_latches(database: &DatabaseSet) -> Vec<(String, LatchEntry)> {
    let Ok(rows) = database.query_params(
        DatabaseKind::Catalog,
        "SELECT label, payload_ref, created_at FROM catalog_items WHERE kind = 'latch' ORDER BY created_at DESC LIMIT ?1",
        [WriteParameter::Integer(MAX_LATCHING_ENTRIES as i64)],
    ) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(keyword) = row.first().filter(|v| !v.is_empty()) else {
            continue;
        };
        let Some(payload) = row.get(1) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(payload) else {
            continue;
        };
        let Some(item_id) = parsed
            .get("item_id")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
        else {
            continue;
        };
        let strong = parsed
            .get("strong")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let updated_at_ms = row.get(2).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        out.push((
            keyword.clone(),
            LatchEntry {
                item_id: item_id.to_owned(),
                strong,
                updated_at_ms,
            },
        ));
    }
    out
}

pub(crate) fn persist_keyword_latch(database: &DatabaseSet, keyword: &str, entry: &LatchEntry) {
    let norm_kw = normalize_latch_keyword(keyword);
    if norm_kw.is_empty() || entry.item_id.trim().is_empty() {
        return;
    }
    let payload = serde_json::json!({
        "item_id": entry.item_id,
        "strong": entry.strong,
    })
    .to_string();
    let _ = database.execute_write(
        DatabaseKind::Catalog,
        "DELETE FROM catalog_items WHERE kind = 'latch' AND label = ?1",
        [WriteParameter::Text(norm_kw.clone())],
    );
    let _ = database.execute_write(
        DatabaseKind::Catalog,
        "INSERT INTO catalog_items(kind, label, payload_ref, created_at) VALUES ('latch', ?1, ?2, ?3)",
        [
            WriteParameter::Text(norm_kw),
            WriteParameter::Text(payload),
            WriteParameter::Integer(i64::try_from(entry.updated_at_ms).unwrap_or(i64::MAX)),
        ],
    );
    prune_keyword_latches(database);
}

/// Bounds `kind = 'latch'` rows in `catalog.sqlite` to [`MAX_LATCHING_ENTRIES`] (4,096)
/// so unbounded growth can never occur across long-lived sessions (`CARBON-P1-10`).
pub(crate) fn prune_keyword_latches(database: &DatabaseSet) {
    let Ok(rows) = database.query_params(
        DatabaseKind::Catalog,
        "SELECT COUNT(*) FROM catalog_items WHERE kind = 'latch'",
        std::iter::empty::<WriteParameter>(),
    ) else {
        return;
    };
    let count = rows
        .first()
        .and_then(|row| row.first())
        .and_then(|val| val.parse::<usize>().ok())
        .unwrap_or(0);
    if count <= MAX_LATCHING_ENTRIES {
        return;
    }
    let _ = database.execute_write(
        DatabaseKind::Catalog,
        "DELETE FROM catalog_items WHERE kind = 'latch' AND id NOT IN (SELECT id FROM catalog_items WHERE kind = 'latch' ORDER BY created_at DESC, id DESC LIMIT ?1)",
        [WriteParameter::Integer(MAX_LATCHING_ENTRIES as i64)],
    );
}

pub(crate) fn should_record_keyword_latch(query: &str, workflow_id: &str) -> bool {
    if !crate::kernel_helpers::should_record_frecency(workflow_id) {
        return false;
    }
    let trimmed = query.trim();
    if normalize_latch_keyword(trimmed).is_empty() {
        return false;
    }
    if crate::query_history::is_sensitive_or_private_query(trimmed)
        || trimmed.starts_with('\'')
        || is_path_navigation_query(trimmed)
        || parse_spotlight_query(trimmed).is_some()
        || parse_dictionary_query(trimmed).is_some()
        || strip_mode_prefix(trimmed, "clear").is_some()
        || strip_mode_prefix(trimmed, "spell").is_some()
        || strip_mode_prefix(trimmed, "quit").is_some()
        || strip_mode_prefix(trimmed, "forcequit").is_some()
        || strip_mode_prefix(trimmed, "hide").is_some()
        || strip_mode_prefix(trimmed, "eject").is_some()
        || trimmed.eq_ignore_ascii_case("previous")
    {
        return false;
    }
    true
}

/// Results pre-fetched outside `mutable.lock()` so cold IO / subprocess queries
/// never block hot-path kernel state access (`CARBON-P0-4` / `CARBON-P1-3`).
#[derive(Default)]
pub(crate) struct PrewarmedSearch {
    pub(crate) spotlight_items: Option<Vec<SearchItem>>,
    pub(crate) dictionary_items: Option<Vec<SearchItem>>,
    pub(crate) bookmark_items: Option<Vec<SearchItem>>,
    pub(crate) running_apps: Option<Vec<RunningApp>>,
    pub(crate) volumes: Option<Vec<MountedVolume>>,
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
    dictionary: &DictionaryCache,
    spell_check: Option<&SpellCheckFn>,
    bookmarks: &BookmarkIndex,
    running_apps: &dyn RunningAppsProvider,
    volumes: &dyn VolumesProvider,
    last_browsed_dir: Option<&Path>,
    prewarmed: Option<PrewarmedSearch>,
) -> Vec<SearchItem> {
    let trimmed = query.trim();
    let prewarmed = prewarmed.unwrap_or_default();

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

    // 1b. Previous browsed directory (`previous`)
    if trimmed.eq_ignore_ascii_case("previous") {
        return previous_directory_items(last_browsed_dir);
    }

    // 2. Alfred live Spotlight file search (`'<query>`, `open <query>`, `find <query>`, `in <query>`, `tags <t1> <t2>`)
    if let Some(file_query) = parse_spotlight_query(trimmed) {
        return prewarmed
            .spotlight_items
            .unwrap_or_else(|| spotlight.search_items(file_query.mode, file_query.term));
    }

    // 3. Native dictionary lookup (`define <word>` or `d <word>`) and spell check (`spell <word>`)
    if let Some(word) = parse_dictionary_query(trimmed) {
        return prewarmed
            .dictionary_items
            .unwrap_or_else(|| dictionary.mode_items(word));
    }
    if let Some(word) = parse_spell_query(trimmed) {
        return spell_mode_items(word, spell_check);
    }

    // 3b. Clipboard quick-clear mode (`clear` -> 5m / 15m / all)
    if let Some(filter) = parse_clipboard_clear_query(trimmed) {
        return clipboard_clear_mode_items(filter);
    }

    // 3c. Dynamic running apps (`quit <q>`, `forcequit <q>`, `hide <q>`) and volumes (`eject <q>`)
    if let Some((mode, filter)) = parse_dynamic_app_query(query) {
        return match prewarmed.running_apps {
            Some(apps) => dynamic_app_mode_items_from_slice(mode, filter, &apps),
            None => dynamic_app_mode_items(mode, filter, running_apps),
        };
    }
    if let Some(filter) = parse_eject_query(query) {
        return match prewarmed.volumes {
            Some(vols) => dynamic_eject_mode_items_from_slice(filter, &vols),
            None => dynamic_eject_mode_items(filter, volumes),
        };
    }

    // 4. Local read-only browser bookmarks (`bm` or `bm <query>`) — strictly prefix-gated
    if let Some(keyword) = strip_mode_prefix(trimmed, "bm") {
        return prewarmed
            .bookmark_items
            .unwrap_or_else(|| bookmarks.search_items(keyword));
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
        let display_formatted = calc.formatted_display();
        let copy_raw = calc.copy_value();
        let title = match calc.unit.as_deref() {
            Some(unit) if !matches!(unit, "hex" | "bin" | "oct" | "dec") => {
                format!("= {display_formatted} {unit}")
            }
            _ => format!("= {display_formatted}"),
        };
        let mut calc_item = SearchItem::new(
            format!("calc:{copy_raw}"),
            title,
            format!("按 Enter / ⌘C 复制纯数值 {copy_raw} · 表达式 {trimmed}"),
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

pub(crate) fn strip_mode_prefix<'a>(trimmed: &'a str, prefix: &str) -> Option<&'a str> {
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

fn previous_directory_items(last_browsed_dir: Option<&Path>) -> Vec<SearchItem> {
    if let Some(dir) = last_browsed_dir {
        let dir_str = dir.to_string_lossy().into_owned();
        let mut item = SearchItem::new(
            format!("dir:previous:{dir_str}"),
            format!("返回上次浏览目录 · {dir_str}"),
            format!("按 Enter 或 ⌥⌘/ 立即回到 {dir_str}"),
        );
        item.source = "directory".into();
        vec![item]
    } else {
        let mut item = SearchItem::new(
            "dir:previous:none",
            "上次浏览目录 · 暂无记录",
            "使用 / 或 ~ 浏览目录后，可通过 previous 或 ⌥⌘/ 快速返回",
        );
        item.source = "directory".into();
        vec![item]
    }
}

fn snippets_mode_items(
    snippets: &SnippetStore,
    clipboard: &ClipboardVault,
    keyword: &str,
) -> Vec<SearchItem> {
    let clip_history = clipboard.recent_plain_texts(16);
    snippets
        .search(keyword, None)
        .into_iter()
        .take(MAX_SEARCH_RESULTS)
        .map(|snippet| {
            let expanded_text = snippets
                .expand_with_history(&snippet.id, &clip_history, None)
                .map(|expanded| expanded.text)
                .unwrap_or_else(|| snippet.template.clone());
            let preview = truncate_utf8(&expanded_text, MAX_CLIPBOARD_PREVIEW_BYTES);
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
