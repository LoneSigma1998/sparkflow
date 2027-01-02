//! Native dictionary lookup mode (`define <word>` / `d <word>`) backed by an
//! optional, pluggable pure-Rust callback injected via `KernelConfig`.

use sparkflow_core_search::SearchItem;
use std::sync::Arc;

pub const MAX_DICTIONARY_WORD_BYTES: usize = 128;
const MAX_DEFINITION_BYTES: usize = 8 * 1024;

/// Pluggable dictionary callback type (e.g. macOS CoreServices DCSCopyTextDefinition
/// injected by the platform shell while keeping `core-kernel` `#![forbid(unsafe_code)]`).
pub type DictionaryLookupFn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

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

    let Some(lookup_fn) = lookup else {
        let mut item = SearchItem::new(
            format!("dict:unavailable:{word}"),
            format!("词典未连接 · {word}"),
            "离线提示：当前未注入系统词典查询服务（dictionary_lookup）。连接原生词典后可实时查看并复制释义。",
        );
        item.source = "dictionary".into();
        return vec![item];
    };

    match lookup_fn(word) {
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
