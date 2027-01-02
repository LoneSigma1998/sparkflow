//! Offline structured redaction, hybrid semantic n-gram/token reranking,
//! and Smart Clipboard keyboard shortcut parsing.

use crate::smart_clipboard::ClipboardItemKind;
use std::collections::HashSet;

pub(crate) const SEMANTIC_MIN_OVERLAP: f64 = 0.08;

/// Structured offline redaction for secrets, passwords, API keys, PEM blocks, and JWTs
/// before running local semantic n-gram/token scoring.
pub fn redact_sensitive_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let without_pem = redact_pem_blocks(input);
    let mut lines = Vec::new();
    for line in without_pem.lines() {
        let line_redacted = redact_structured_kv_line(line);
        lines.push(redact_inline_tokens(&line_redacted));
    }
    lines.join("\n")
}

fn redact_pem_blocks(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        output.push_str(&rest[..start]);
        let after_start = &rest[start..];
        if let Some(end_marker) = after_start.find("-----END ") {
            let tail = &after_start[end_marker..];
            let block_end = tail
                .find('\n')
                .map_or(after_start.len(), |nl| end_marker + nl);
            output.push_str("[REDACTED_PRIVATE_KEY]");
            rest = &after_start[block_end..];
        } else {
            output.push_str("[REDACTED_PRIVATE_KEY]");
            return output;
        }
    }
    output.push_str(rest);
    output
}

fn redact_structured_kv_line(line: &str) -> String {
    const SENSITIVE_KEYS: &[&str] = &[
        "password",
        "passwd",
        "pwd",
        "secret",
        "api_key",
        "apikey",
        "api-key",
        "access_key",
        "access_token",
        "refresh_token",
        "auth_token",
        "private_key",
        "client_secret",
        "token",
    ];
    let mut result = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let remaining = &line[idx..];
        let lower = remaining.to_ascii_lowercase();
        let matched_key = SENSITIVE_KEYS.iter().find_map(|key| {
            if lower.starts_with(key) {
                let after = &remaining[key.len()..];
                let sep_offset = after
                    .bytes()
                    .take_while(|b| matches!(b, b' ' | b'\t' | b'"' | b'\''))
                    .count();
                let sep = after.as_bytes().get(sep_offset).copied();
                if matches!(sep, Some(b'=' | b':')) {
                    let boundary_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
                    if boundary_ok {
                        return Some((key.len(), sep_offset + 1));
                    }
                }
            }
            None
        });
        if let Some((key_len, after_sep)) = matched_key {
            let prefix_end = idx + key_len + after_sep;
            result.push_str(&line[idx..prefix_end]);
            let mut value_idx = prefix_end;
            while value_idx < bytes.len() && matches!(bytes[value_idx], b' ' | b'\t') {
                result.push(bytes[value_idx] as char);
                value_idx += 1;
            }
            let quoted = value_idx < bytes.len() && matches!(bytes[value_idx], b'"' | b'\'');
            if quoted {
                let quote = bytes[value_idx];
                value_idx += 1;
                while value_idx < bytes.len() && bytes[value_idx] != quote {
                    value_idx += 1;
                }
                if value_idx < bytes.len() {
                    value_idx += 1;
                }
            } else {
                while value_idx < bytes.len()
                    && !matches!(bytes[value_idx], b' ' | b'\t' | b',' | b';' | b'&' | b'}')
                {
                    value_idx += 1;
                }
            }
            result.push_str("[REDACTED]");
            idx = value_idx;
            continue;
        }
        let ch = remaining.chars().next().unwrap_or_default();
        result.push(ch);
        idx += ch.len_utf8();
    }
    result
}

fn redact_inline_tokens(line: &str) -> String {
    let mut output = String::with_capacity(line.len());
    let mut after_bearer = false;
    let mut cursor = 0;
    for (start, token) in split_with_spans(line) {
        output.push_str(&line[cursor..start]);
        let trimmed = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
        if after_bearer {
            after_bearer = false;
            if trimmed.len() >= 8 {
                output.push_str("[REDACTED_TOKEN]");
                cursor = start + token.len();
                continue;
            }
        }
        if trimmed.eq_ignore_ascii_case("bearer") {
            after_bearer = true;
            output.push_str(token);
        } else if is_jwt_token(trimmed) {
            output.push_str("[REDACTED_JWT]");
        } else if is_prefixed_secret_key(trimmed) {
            output.push_str("[REDACTED_KEY]");
        } else {
            output.push_str(token);
        }
        cursor = start + token.len();
    }
    output.push_str(&line[cursor..]);
    output
}

fn split_with_spans(line: &str) -> Vec<(usize, &str)> {
    let mut spans = Vec::new();
    let mut start = None;
    for (idx, ch) in line.char_indices() {
        if ch.is_whitespace() {
            if let Some(begin) = start.take() {
                spans.push((begin, &line[begin..idx]));
            }
        } else if start.is_none() {
            start = Some(idx);
        }
    }
    if let Some(begin) = start {
        spans.push((begin, &line[begin..]));
    }
    spans
}

fn is_jwt_token(token: &str) -> bool {
    if !token.starts_with("eyJ") {
        return false;
    }
    let mut parts = token.split('.');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let valid_part = |part: &str| {
        part.len() >= 4
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
    };
    valid_part(a) && valid_part(b) && valid_part(c)
}

fn is_prefixed_secret_key(token: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk_live_",
        "sk_test_",
        "pk_live_",
        "pk_test_",
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "AIza",
    ];
    if PREFIXES
        .iter()
        .any(|prefix| token.starts_with(prefix) && token.len() >= prefix.len() + 8)
    {
        return true;
    }
    if token.starts_with("sk-") && token.len() >= 16 {
        return true;
    }
    if token.starts_with("AKIA")
        && token.len() == 20
        && token.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return true;
    }
    false
}

/// Score breakdown for offline redacted hybrid semantic search.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HybridSemanticScore {
    pub lexical: f64,
    pub semantic: f64,
    pub recency: f64,
    pub total: f64,
    pub matched: bool,
}

/// Computes `0.55 * lexical + 0.35 * semantic_ngram_token_overlap + 0.10 * recency`
/// strictly on redacted candidate text with zero network calls.
pub fn hybrid_semantic_score(
    query: &str,
    candidate_text: &str,
    created_at_secs: u64,
    now_secs: u64,
) -> HybridSemanticScore {
    let redacted_candidate = redact_sensitive_text(candidate_text);
    let redacted_query = redact_sensitive_text(query);
    let clean_query = redacted_query.trim();
    let recency = recency_score(created_at_secs, now_secs);
    if clean_query.is_empty() {
        let total = 0.55 + 0.35 + 0.10 * recency;
        return HybridSemanticScore {
            lexical: 1.0,
            semantic: 1.0,
            recency,
            total,
            matched: true,
        };
    }

    let lexical = lexical_similarity(clean_query, &redacted_candidate);
    let semantic = semantic_ngram_token_overlap(clean_query, &redacted_candidate);
    let total = 0.55 * lexical + 0.35 * semantic + 0.10 * recency;
    let matched = lexical > 0.0 || semantic >= SEMANTIC_MIN_OVERLAP;
    HybridSemanticScore {
        lexical,
        semantic,
        recency,
        total,
        matched,
    }
}

fn recency_score(created_at_secs: u64, now_secs: u64) -> f64 {
    if created_at_secs == 0 {
        return 0.25;
    }
    let age_secs = now_secs.saturating_sub(created_at_secs) as f64;
    (1.0 / (1.0 + age_secs / 86_400.0)).clamp(0.0, 1.0)
}

fn lexical_similarity(query: &str, candidate: &str) -> f64 {
    let q_lower = query.to_ascii_lowercase();
    let c_lower = candidate.to_ascii_lowercase();
    if c_lower.contains(&q_lower) {
        return 1.0;
    }
    let terms = q_lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|term| !term.is_empty())
        .collect::<Vec<_>>();
    if terms.is_empty() {
        return 0.0;
    }
    let matched = terms.iter().filter(|term| c_lower.contains(*term)).count();
    (matched as f64 / terms.len() as f64) * 0.85
}

fn semantic_ngram_token_overlap(query: &str, candidate: &str) -> f64 {
    let q_features = extract_semantic_features(query);
    if q_features.is_empty() {
        return 0.0;
    }
    let c_features = extract_semantic_features(candidate);
    if c_features.is_empty() {
        return 0.0;
    }
    let intersection = q_features.intersection(&c_features).count() as f64;
    if intersection == 0.0 {
        return 0.0;
    }
    let union = (q_features.len() + c_features.len()) as f64 - intersection;
    let coverage = intersection / q_features.len() as f64;
    let jaccard = if union > 0.0 {
        intersection / union
    } else {
        0.0
    };
    (0.70 * coverage + 0.30 * jaccard).clamp(0.0, 1.0)
}

fn extract_semantic_features(text: &str) -> HashSet<String> {
    let mut features = HashSet::new();
    let lower = text.to_ascii_lowercase();
    let mut ascii_word = String::new();
    let mut cjk_run = Vec::new();
    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() {
            if !cjk_run.is_empty() {
                push_cjk_ngrams(&cjk_run, &mut features);
                cjk_run.clear();
            }
            ascii_word.push(ch);
        } else if is_cjk(ch) {
            if !ascii_word.is_empty() {
                push_ascii_ngrams(&ascii_word, &mut features);
                ascii_word.clear();
            }
            cjk_run.push(ch);
        } else {
            if !ascii_word.is_empty() {
                push_ascii_ngrams(&ascii_word, &mut features);
                ascii_word.clear();
            }
            if !cjk_run.is_empty() {
                push_cjk_ngrams(&cjk_run, &mut features);
                cjk_run.clear();
            }
        }
    }
    if !ascii_word.is_empty() {
        push_ascii_ngrams(&ascii_word, &mut features);
    }
    if !cjk_run.is_empty() {
        push_cjk_ngrams(&cjk_run, &mut features);
    }
    features
}

fn push_ascii_ngrams(word: &str, out: &mut HashSet<String>) {
    if word.len() >= 2 {
        out.insert(format!("w:{word}"));
    }
    let bytes = word.as_bytes();
    if bytes.len() >= 3 {
        for window in bytes.windows(3) {
            if let Ok(gram) = std::str::from_utf8(window) {
                out.insert(format!("g3:{gram}"));
            }
        }
    }
}

fn push_cjk_ngrams(chars: &[char], out: &mut HashSet<String>) {
    for &ch in chars {
        out.insert(format!("c1:{ch}"));
    }
    for window in chars.windows(2) {
        out.insert(format!("c2:{}{}", window[0], window[1]));
    }
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF | 0x3040..=0x30FF
    )
}

/// Smart Clipboard keyboard shortcuts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SmartClipboardShortcut {
    ToggleFilterBar,
    SelectCategory(ClipboardItemKind),
    ToggleDateCalendar,
    StepDateDays(i64),
    ToggleSemantic,
    CopyKeepOpen,
    QuickLook,
    DeleteSelected,
    ResetAllFilters,
}

pub(crate) fn is_open_smart_clipboard_hotkey(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "cmd+shift+v"
            | "shift+cmd+v"
            | "command+shift+v"
            | "shift+command+v"
            | "super+shift+v"
            | "shift+super+v"
            | "meta+shift+v"
            | "shift+meta+v"
            | "ctrl+shift+v"
            | "shift+ctrl+v"
            | "control+shift+v"
            | "shift+control+v"
            | "⌘⇧v"
            | "⇧⌘v"
    )
}

pub(crate) fn parse_smart_clipboard_shortcut(
    raw: &str,
    filter_bar_visible: bool,
) -> Option<SmartClipboardShortcut> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "cmd+f" | "command+f" | "super+f" | "meta+f" | "ctrl+f" | "control+f" | "⌘f"
    ) {
        return Some(SmartClipboardShortcut::ToggleFilterBar);
    }
    if let Some(index) = parse_ctrl_category_shortcut_index(trimmed) {
        return ClipboardItemKind::from_shortcut_index(index)
            .map(SmartClipboardShortcut::SelectCategory);
    }
    if filter_bar_visible && let Some(index) = parse_cmd_category_shortcut_index(trimmed) {
        return ClipboardItemKind::from_shortcut_index(index)
            .map(SmartClipboardShortcut::SelectCategory);
    }
    if matches!(
        lower.as_str(),
        "cmd+d" | "command+d" | "super+d" | "meta+d" | "ctrl+d" | "control+d" | "⌘d"
    ) {
        return Some(SmartClipboardShortcut::ToggleDateCalendar);
    }
    if matches!(
        lower.as_str(),
        "alt+left"
            | "option+left"
            | "opt+left"
            | "alt+arrowleft"
            | "option+arrowleft"
            | "opt+arrowleft"
            | "⌥left"
            | "⌥←"
    ) {
        return Some(SmartClipboardShortcut::StepDateDays(-1));
    }
    if matches!(
        lower.as_str(),
        "alt+right"
            | "option+right"
            | "opt+right"
            | "alt+arrowright"
            | "option+arrowright"
            | "opt+arrowright"
            | "⌥right"
            | "⌥→"
    ) {
        return Some(SmartClipboardShortcut::StepDateDays(1));
    }
    if matches!(
        lower.as_str(),
        "alt+up"
            | "option+up"
            | "opt+up"
            | "alt+arrowup"
            | "option+arrowup"
            | "opt+arrowup"
            | "⌥up"
            | "⌥↑"
    ) {
        return Some(SmartClipboardShortcut::StepDateDays(-7));
    }
    if matches!(
        lower.as_str(),
        "alt+down"
            | "option+down"
            | "opt+down"
            | "alt+arrowdown"
            | "option+arrowdown"
            | "opt+arrowdown"
            | "⌥down"
            | "⌥↓"
    ) {
        return Some(SmartClipboardShortcut::StepDateDays(7));
    }
    if matches!(
        lower.as_str(),
        "cmd+k" | "command+k" | "super+k" | "meta+k" | "ctrl+k" | "control+k" | "⌘k"
    ) {
        return Some(SmartClipboardShortcut::ToggleSemantic);
    }
    if matches!(
        lower.as_str(),
        "shift+cmd+c"
            | "cmd+shift+c"
            | "shift+command+c"
            | "command+shift+c"
            | "ctrl+shift+c"
            | "shift+ctrl+c"
            | "control+shift+c"
            | "shift+control+c"
            | "⇧⌘c"
            | "⌘⇧c"
    ) {
        return Some(SmartClipboardShortcut::CopyKeepOpen);
    }
    if matches!(
        lower.as_str(),
        "cmd+p"
            | "command+p"
            | "super+p"
            | "meta+p"
            | "cmd+y"
            | "command+y"
            | "super+y"
            | "meta+y"
            | "ctrl+p"
            | "control+p"
            | "⌘p"
            | "⌘y"
            | "quicklook"
            | "quick_look"
    ) {
        return Some(SmartClipboardShortcut::QuickLook);
    }
    if matches!(
        lower.as_str(),
        "delete" | "fn+backspace" | "forwarddelete" | "forward_delete" | "⌦"
    ) {
        return Some(SmartClipboardShortcut::DeleteSelected);
    }
    if matches!(
        lower.as_str(),
        "cmd+backspace"
            | "command+backspace"
            | "super+backspace"
            | "meta+backspace"
            | "ctrl+backspace"
            | "control+backspace"
            | "⌘⌫"
    ) {
        return Some(SmartClipboardShortcut::ResetAllFilters);
    }
    None
}

fn parse_ctrl_category_shortcut_index(trimmed: &str) -> Option<usize> {
    let lower = trimmed.to_ascii_lowercase();
    for prefix in ["ctrl+", "control+"] {
        if let Some(digit) = lower.strip_prefix(prefix) {
            return parse_1_to_5(digit);
        }
    }
    None
}

fn parse_cmd_category_shortcut_index(trimmed: &str) -> Option<usize> {
    if let Some(digit) = trimmed.strip_prefix('⌘') {
        return parse_1_to_5(digit);
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in ["cmd+", "command+", "super+", "meta+"] {
        if let Some(digit) = lower.strip_prefix(prefix) {
            return parse_1_to_5(digit);
        }
    }
    None
}

fn parse_1_to_5(value: &str) -> Option<usize> {
    if value.len() == 1 {
        let byte = value.as_bytes()[0];
        if (b'1'..=b'5').contains(&byte) {
            return Some(usize::from(byte - b'1'));
        }
    }
    None
}
