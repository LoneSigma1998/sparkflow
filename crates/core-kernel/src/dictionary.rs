//! Native dictionary lookup mode (`define <word>` / `d <word>`) and
//! spell-check suggestion mode (`spell <word>`) backed by optional pluggable
//! pure-Rust callbacks injected via `KernelConfig` plus an offline lightweight
//! English spelling suggestion table.

use sparkflow_core_search::SearchItem;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};

pub const MAX_DICTIONARY_WORD_BYTES: usize = 128;
pub const MAX_DICTIONARY_CACHE_ENTRIES: usize = 64;
const MAX_DEFINITION_BYTES: usize = 8 * 1024;
const MAX_SPELL_SUGGESTIONS: usize = 8;

/// Pluggable dictionary callback type (e.g. macOS CoreServices DCSCopyTextDefinition
/// injected by the platform shell while keeping `core-kernel` `#![forbid(unsafe_code)]`).
pub type DictionaryLookupFn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

#[derive(Default)]
struct DictionaryCacheState {
    map: HashMap<String, Option<String>>,
    order: VecDeque<String>,
}

/// Bounded 64-entry in-memory cache around an optional [`DictionaryLookupFn`]
/// so cold dictionary lookups execute outside `mutable.lock()` and hot repeat
/// queries return immediately without hitting disk.
pub(crate) struct DictionaryCache {
    lookup: Option<DictionaryLookupFn>,
    entries: Mutex<DictionaryCacheState>,
}

impl DictionaryCache {
    pub(crate) fn new(lookup: Option<DictionaryLookupFn>) -> Self {
        Self {
            lookup,
            entries: Mutex::new(DictionaryCacheState::default()),
        }
    }

    pub(crate) fn is_configured(&self) -> bool {
        self.lookup.is_some()
    }

    pub(crate) fn lookup_cached(&self, word: &str) -> Option<String> {
        let lookup_fn = self.lookup.as_ref()?;
        let trimmed = word.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_DICTIONARY_WORD_BYTES
            || trimmed.chars().any(|c| c == '\0' || c.is_control())
        {
            return None;
        }
        let key = trimmed.to_ascii_lowercase();
        if let Ok(guard) = self.entries.lock()
            && let Some(cached) = guard.map.get(&key)
        {
            return cached.clone();
        }
        let fetched = lookup_fn(trimmed);
        if let Ok(mut guard) = self.entries.lock() {
            if !guard.map.contains_key(&key) {
                if guard.map.len() >= MAX_DICTIONARY_CACHE_ENTRIES
                    && let Some(oldest) = guard.order.pop_front()
                {
                    guard.map.remove(&oldest);
                }
                guard.order.push_back(key.clone());
            }
            guard.map.insert(key, fetched.clone());
        }
        fetched
    }

    pub(crate) fn mode_items(&self, word: &str) -> Vec<SearchItem> {
        let trimmed = word.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_DICTIONARY_WORD_BYTES
            || trimmed.chars().any(|c| c == '\0' || c.is_control())
            || !self.is_configured()
        {
            return dictionary_mode_items_from_result(trimmed, self.is_configured(), None);
        }
        let result = self.lookup_cached(trimmed);
        dictionary_mode_items_from_result(trimmed, true, result)
    }
}

/// Pluggable spell-check callback type (e.g. macOS `NSSpellChecker` injected by the shell).
pub type SpellCheckFn = Arc<dyn Fn(&str) -> Vec<String> + Send + Sync>;

/// Parses `spell` or `spell <word>`.
pub fn parse_spell_query(query: &str) -> Option<&str> {
    let trimmed = query.trim();
    if trimmed.eq_ignore_ascii_case("spell") {
        return Some("");
    }
    if let Some(rest) = strip_prefix_space_ascii_case(trimmed, "spell") {
        return Some(rest.trim());
    }
    None
}

/// Evaluates a `spell <word>` mode query using the optional injected spell-checker
/// callback and falling back to the built-in offline English spelling engine.
pub fn spell_mode_items(word: &str, checker: Option<&SpellCheckFn>) -> Vec<SearchItem> {
    let word = word.trim();
    if word.is_empty() {
        let mut item = SearchItem::new(
            "spell:empty",
            "拼写检查 · 输入英文单词获取拼写建议",
            "用法：输入 spell <word>，按 Enter 复制正确拼写",
        );
        item.source = "spell".into();
        return vec![item];
    }

    if word.len() > MAX_DICTIONARY_WORD_BYTES || word.chars().any(|c| c == '\0' || c.is_control()) {
        let mut item = SearchItem::new(
            "spell:invalid",
            "拼写查询词无效",
            "请输入不超过 128 字节且不含控制字符的单词",
        );
        item.source = "spell".into();
        return vec![item];
    }

    let mut suggestions: Vec<String> = Vec::new();
    if let Some(check_fn) = checker {
        for cand in check_fn(word) {
            let clean = cand.trim();
            if !clean.is_empty()
                && !clean.chars().any(|c| c == '\0' || c.is_control())
                && !suggestions.iter().any(|s| s.eq_ignore_ascii_case(clean))
            {
                suggestions.push(clean.to_owned());
                if suggestions.len() >= MAX_SPELL_SUGGESTIONS {
                    break;
                }
            }
        }
    }

    let (exact_known, builtin) = builtin_spell_suggestions(word);
    for cand in builtin {
        if suggestions.len() >= MAX_SPELL_SUGGESTIONS {
            break;
        }
        if !suggestions.iter().any(|s| s.eq_ignore_ascii_case(&cand)) {
            suggestions.push(cand);
        }
    }

    if exact_known && suggestions.is_empty() {
        let mut item = SearchItem::new(
            format!("spell:copy:{word}"),
            format!("拼写正确 · {word}"),
            format!("“{word}” 拼写无误 · 按 Enter 复制"),
        );
        item.source = "spell".into();
        return vec![item];
    }

    if suggestions.is_empty() {
        let mut item = SearchItem::new(
            format!("spell:not_found:{word}"),
            format!("未找到 “{word}” 的拼写建议"),
            "离线词表未命中近似拼写，请检查输入或连接原生系统拼写服务",
        );
        item.source = "spell".into();
        return vec![item];
    }

    let mut items = Vec::with_capacity(suggestions.len() + usize::from(exact_known));
    if exact_known {
        let mut exact = SearchItem::new(
            format!("spell:copy:{word}"),
            format!("拼写正确 · {word}"),
            format!("“{word}” 拼写无误 · 按 Enter 复制"),
        );
        exact.source = "spell".into();
        items.push(exact);
    }
    for suggestion in suggestions {
        if exact_known && suggestion.eq_ignore_ascii_case(word) {
            continue;
        }
        let mut item = SearchItem::new(
            format!("spell:copy:{suggestion}"),
            suggestion.clone(),
            format!("拼写建议（原词 {word}）· 按 Enter 复制"),
        );
        item.source = "spell".into();
        items.push(item);
    }
    items
}

fn builtin_spell_suggestions(word: &str) -> (bool, Vec<String>) {
    let lower = word.to_ascii_lowercase();
    if BUILTIN_ENGLISH_WORDS.contains(&lower.as_str()) {
        return (true, Vec::new());
    }
    let mut scored: Vec<(usize, &str)> = Vec::new();
    for &(typo, fix) in COMMON_TYPOS {
        if lower == typo {
            scored.push((0, fix));
        }
    }
    for &dict_word in BUILTIN_ENGLISH_WORDS {
        let len_diff = lower.len().abs_diff(dict_word.len());
        if len_diff > 2 {
            continue;
        }
        let dist = damerau_levenshtein(&lower, dict_word);
        let max_dist = if lower.len() <= 4 { 1 } else { 2 };
        if dist <= max_dist {
            scored.push((dist, dict_word));
        }
    }
    scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    let mut out = Vec::new();
    for (_, candidate) in scored {
        if !out.iter().any(|existing: &String| existing == candidate) {
            out.push(candidate.to_owned());
            if out.len() >= MAX_SPELL_SUGGESTIONS {
                break;
            }
        }
    }
    (false, out)
}

fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let m = a.len();
    let n = b.len();
    let mut d = vec![vec![0_usize; n + 1]; m + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut val = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                val = val.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = val;
        }
    }
    d[m][n]
}

const COMMON_TYPOS: &[(&str, &str)] = &[
    ("teh", "the"),
    ("recieve", "receive"),
    ("seperate", "separate"),
    ("occured", "occurred"),
    ("definately", "definitely"),
    ("accomodate", "accommodate"),
    ("calender", "calendar"),
    ("goverment", "government"),
    ("enviroment", "environment"),
    ("algoritm", "algorithm"),
    ("databse", "database"),
    ("neccessary", "necessary"),
    ("independant", "independent"),
    ("acheive", "achieve"),
    ("beleive", "believe"),
    ("freind", "friend"),
    ("wierd", "weird"),
    ("untill", "until"),
    ("tommorow", "tomorrow"),
    ("succesful", "successful"),
    ("recomend", "recommend"),
    ("refrence", "reference"),
    ("managment", "management"),
    ("developement", "development"),
    ("performace", "performance"),
    ("compatable", "compatible"),
    ("existance", "existence"),
    ("maintainance", "maintenance"),
    ("persistant", "persistent"),
    ("priviledge", "privilege"),
];

const BUILTIN_ENGLISH_WORDS: &[&str] = &[
    "about",
    "accommodate",
    "achieve",
    "address",
    "algorithm",
    "application",
    "architecture",
    "argument",
    "array",
    "async",
    "authentication",
    "authorization",
    "available",
    "because",
    "beginning",
    "believe",
    "benchmark",
    "boolean",
    "browser",
    "buffer",
    "business",
    "calculator",
    "calendar",
    "capability",
    "category",
    "certificate",
    "character",
    "clipboard",
    "collection",
    "command",
    "commit",
    "committee",
    "compatible",
    "compile",
    "component",
    "computer",
    "concurrency",
    "configuration",
    "connection",
    "consistent",
    "container",
    "context",
    "continue",
    "create",
    "database",
    "debug",
    "default",
    "definitely",
    "delete",
    "dependency",
    "deploy",
    "description",
    "design",
    "desktop",
    "development",
    "dictionary",
    "difference",
    "directory",
    "document",
    "download",
    "editor",
    "efficient",
    "encrypt",
    "encryption",
    "engine",
    "environment",
    "error",
    "example",
    "execute",
    "existence",
    "experience",
    "extension",
    "feature",
    "feedback",
    "file",
    "filter",
    "folder",
    "format",
    "framework",
    "friend",
    "function",
    "generate",
    "government",
    "guarantee",
    "handle",
    "hardware",
    "header",
    "height",
    "history",
    "identity",
    "image",
    "immediately",
    "implement",
    "import",
    "independent",
    "index",
    "information",
    "initialize",
    "input",
    "install",
    "instance",
    "integer",
    "integration",
    "interface",
    "internal",
    "internet",
    "invalid",
    "kernel",
    "keyboard",
    "keyword",
    "knowledge",
    "language",
    "latency",
    "launcher",
    "layout",
    "length",
    "library",
    "license",
    "local",
    "location",
    "logging",
    "machine",
    "maintenance",
    "management",
    "manager",
    "manifest",
    "memory",
    "message",
    "metadata",
    "method",
    "migration",
    "minute",
    "module",
    "monitor",
    "necessary",
    "network",
    "notification",
    "number",
    "object",
    "occurred",
    "offline",
    "operation",
    "option",
    "output",
    "package",
    "parallel",
    "parameter",
    "password",
    "pattern",
    "performance",
    "permission",
    "persistent",
    "placeholder",
    "platform",
    "plugin",
    "policy",
    "position",
    "possible",
    "preference",
    "preview",
    "previous",
    "privacy",
    "privilege",
    "process",
    "production",
    "profile",
    "program",
    "project",
    "protocol",
    "provider",
    "public",
    "query",
    "queue",
    "random",
    "receive",
    "recommend",
    "record",
    "recovery",
    "recursion",
    "reference",
    "register",
    "release",
    "remember",
    "remote",
    "remove",
    "render",
    "replace",
    "report",
    "repository",
    "request",
    "require",
    "research",
    "resource",
    "response",
    "result",
    "return",
    "reverse",
    "review",
    "runtime",
    "safety",
    "sandbox",
    "schedule",
    "schema",
    "screen",
    "script",
    "search",
    "second",
    "secret",
    "security",
    "select",
    "semantic",
    "separate",
    "sequence",
    "server",
    "service",
    "session",
    "setting",
    "settings",
    "shortcut",
    "signature",
    "snapshot",
    "snippet",
    "software",
    "source",
    "special",
    "spelling",
    "spotlight",
    "standard",
    "state",
    "status",
    "storage",
    "stream",
    "string",
    "structure",
    "studio",
    "successful",
    "suggestion",
    "summary",
    "support",
    "surface",
    "system",
    "table",
    "target",
    "template",
    "terminal",
    "testing",
    "the",
    "theme",
    "thread",
    "timeout",
    "title",
    "token",
    "tomorrow",
    "trigger",
    "trust",
    "unicode",
    "unique",
    "universal",
    "until",
    "update",
    "upgrade",
    "upload",
    "usage",
    "utility",
    "validate",
    "value",
    "variable",
    "verify",
    "version",
    "volume",
    "warning",
    "weather",
    "weird",
    "window",
    "workflow",
    "workspace",
];

/// Parses `define <word>`, bare `define`, or `d <word>` (requires a non-empty word
/// after `d ` so single-letter `"d"` continues normal app/command search).
pub fn parse_dictionary_query(query: &str) -> Option<&str> {
    let trimmed = query.trim();
    if trimmed.eq_ignore_ascii_case("define") {
        return Some("");
    }
    if let Some(rest) = strip_prefix_space_ascii_case(trimmed, "define") {
        return Some(rest.trim());
    }
    if let Some(rest) = strip_prefix_space_ascii_case(trimmed, "d") {
        let word = rest.trim();
        if !word.is_empty() {
            return Some(word);
        }
    }
    None
}

fn strip_prefix_space_ascii_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() > prefix.len()
        && input.is_char_boundary(prefix.len())
        && input[..prefix.len()].eq_ignore_ascii_case(prefix)
        && input.as_bytes()[prefix.len()] == b' '
    {
        Some(&input[prefix.len() + 1..])
    } else {
        None
    }
}

/// Evaluates a dictionary mode query into semantic `SearchItem` rows.
pub fn dictionary_mode_items(word: &str, lookup: Option<&DictionaryLookupFn>) -> Vec<SearchItem> {
    let trimmed = word.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_DICTIONARY_WORD_BYTES
        || trimmed.chars().any(|c| c == '\0' || c.is_control())
    {
        return dictionary_mode_items_from_result(trimmed, lookup.is_some(), None);
    }
    let Some(lookup_fn) = lookup else {
        return dictionary_mode_items_from_result(trimmed, false, None);
    };
    dictionary_mode_items_from_result(trimmed, true, lookup_fn(trimmed))
}

pub(crate) fn dictionary_mode_items_from_result(
    word: &str,
    lookup_configured: bool,
    result: Option<String>,
) -> Vec<SearchItem> {
    let word = word.trim();
    if word.is_empty() {
        let mut item = SearchItem::new(
            "dict:empty",
            "原生词典 · 输入单词查询释义",
            "用法：输入 define <word> 或 d <word>，按 Enter 复制完整释义",
        );
        item.source = "dictionary".into();
        return vec![item];
    }

    if word.len() > MAX_DICTIONARY_WORD_BYTES || word.chars().any(|c| c == '\0' || c.is_control()) {
        let mut item = SearchItem::new(
            "dict:invalid",
            "词典查询词无效",
            "请输入不超过 128 字节且不含控制字符的查询词",
        );
        item.source = "dictionary".into();
        return vec![item];
    }

    if !lookup_configured {
        let mut item = SearchItem::new(
            format!("dict:unavailable:{word}"),
            format!("词典未连接 · {word}"),
            "离线提示：当前未注入系统词典查询服务（dictionary_lookup）。连接原生词典后可实时查看并复制释义。",
        );
        item.source = "dictionary".into();
        return vec![item];
    }

    match result {
        Some(raw_definition) if !raw_definition.trim().is_empty() => {
            let definition = truncate_utf8(raw_definition.trim(), MAX_DEFINITION_BYTES);
            let excerpt = first_line_excerpt(&definition, 64);
            let mut item = SearchItem::new(
                format!("dict:copy:{word}"),
                format!("{word} · {excerpt}"),
                definition,
            );
            item.source = "dictionary".into();
            vec![item]
        }
        _ => {
            let mut item = SearchItem::new(
                format!("dict:not_found:{word}"),
                format!("未找到 “{word}” 的词典释义"),
                format!("本地词典未收录 “{word}”，请检查拼写或尝试其他词条。"),
            );
            item.source = "dictionary".into();
            vec![item]
        }
    }
}

fn first_line_excerpt(text: &str, max_chars: usize) -> String {
    let first_line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let mut out = String::new();
    for (idx, ch) in first_line.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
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
