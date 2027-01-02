//! Offline structured redaction, hybrid semantic n-gram/token reranking,
//! and Smart Clipboard keyboard shortcut parsing.

use crate::smart_clipboard::ClipboardItemKind;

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
    const SENSITIVE_KEYS: &[&[u8]] = &[
        b"password",
        b"passwd",
        b"pwd",
        b"secret",
        b"api_key",
        b"apikey",
        b"api-key",
        b"access_key",
        b"access_token",
        b"refresh_token",
        b"auth_token",
        b"private_key",
        b"client_secret",
        b"token",
    ];
    let bytes = line.as_bytes();
    let lower_bytes: Vec<u8> = bytes.iter().map(u8::to_ascii_lowercase).collect();
    let mut result = String::new();
    let mut copy_from = 0;
    let mut idx = 0;
    while idx < bytes.len() {
        let boundary_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let matched_key =
            if boundary_ok && matches!(lower_bytes[idx], b'p' | b's' | b'a' | b'r' | b'c' | b't') {
                let lower_rem = &lower_bytes[idx..];
                SENSITIVE_KEYS.iter().find_map(|key| {
                    if lower_rem.starts_with(key) {
                        let after = &bytes[idx + key.len()..];
                        let sep_offset = after
                            .iter()
                            .take_while(|b| matches!(b, b' ' | b'\t' | b'"' | b'\''))
                            .count();
                        let sep = after.get(sep_offset).copied();
                        if matches!(sep, Some(b'=' | b':')) {
                            return Some((key.len(), sep_offset + 1));
                        }
                    }
                    None
                })
            } else {
                None
            };
        if let Some((key_len, after_sep)) = matched_key {
            let prefix_end = idx + key_len + after_sep;
            let mut value_idx = prefix_end;
            while value_idx < bytes.len() && matches!(bytes[value_idx], b' ' | b'\t') {
                value_idx += 1;
            }
            if result.is_empty() {
                result.reserve(line.len());
            }
            result.push_str(&line[copy_from..value_idx]);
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
            copy_from = value_idx;
            idx = value_idx;
            continue;
        }
        if bytes[idx] < 0x80 {
            idx += 1;
        } else {
            idx += line[idx..].chars().next().map_or(1, char::len_utf8);
        }
    }
    if copy_from == 0 {
        return line.to_owned();
    }
    result.push_str(&line[copy_from..]);
    result
}

fn redact_inline_tokens(line: &str) -> String {
    let mut output = String::new();
    let mut after_bearer = false;
    let mut copy_from = 0;
    let mut token_start: Option<usize> = None;
    let mut redacted_any = false;

    let mut process_token = |start: usize, end: usize| {
        let token = &line[start..end];
        let trimmed = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
        let replacement = if after_bearer {
            after_bearer = false;
            if trimmed.len() >= 8 {
                Some("[REDACTED_TOKEN]")
            } else {
                None
            }
        } else if trimmed.eq_ignore_ascii_case("bearer") {
            after_bearer = true;
            None
        } else if is_jwt_token(trimmed) {
            Some("[REDACTED_JWT]")
        } else if is_prefixed_secret_key(trimmed) {
            Some("[REDACTED_KEY]")
        } else {
            None
        };
        if let Some(repl) = replacement {
            if !redacted_any {
                output.reserve(line.len());
                redacted_any = true;
            }
            output.push_str(&line[copy_from..start]);
            output.push_str(repl);
            copy_from = end;
        }
    };

    for (idx, ch) in line.char_indices() {
        if ch.is_whitespace() {
            if let Some(start) = token_start.take() {
                process_token(start, idx);
            }
        } else if token_start.is_none() {
            token_start = Some(idx);
        }
    }
    if let Some(start) = token_start {
        process_token(start, line.len());
    }
    if !redacted_any {
        return line.to_owned();
    }
    output.push_str(&line[copy_from..]);
    output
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

/// Precomputed, redacted, lowercased candidate document with sorted feature hashes
/// so repeated local semantic searches run in sub-millisecond $O(n)$ time (`P1-20`).
#[derive(Clone, Debug)]
pub(crate) struct PrecomputedSemanticDoc {
    redacted_lower: String,
    feature_hashes: Vec<u64>,
}

impl PrecomputedSemanticDoc {
    pub(crate) fn from_text(text: &str) -> Self {
        let redacted_lower = redact_sensitive_text(text).to_ascii_lowercase();
        let feature_hashes = extract_semantic_feature_hashes(&redacted_lower);
        Self {
            redacted_lower,
            feature_hashes,
        }
    }
}

/// Normalized semantic query prepared once per search across all candidates (`P1-20`).
#[derive(Clone, Debug)]
pub(crate) struct PreparedSemanticQuery {
    clean_lower: String,
    terms: Vec<String>,
    feature_hashes: Vec<u64>,
}

impl PreparedSemanticQuery {
    pub(crate) fn new(query: &str) -> Self {
        let redacted = redact_sensitive_text(query);
        let clean_lower = redacted.trim().to_ascii_lowercase();
        let terms = clean_lower
            .split(|c: char| !c.is_alphanumeric())
            .filter(|term| !term.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let feature_hashes = extract_semantic_feature_hashes(&clean_lower);
        Self {
            clean_lower,
            terms,
            feature_hashes,
        }
    }

    pub(crate) fn score_precomputed(
        &self,
        doc: &PrecomputedSemanticDoc,
        created_at_secs: u64,
        now_secs: u64,
    ) -> HybridSemanticScore {
        let recency = recency_score(created_at_secs, now_secs);
        if self.clean_lower.is_empty() {
            let total = 0.55 + 0.35 + 0.10 * recency;
            return HybridSemanticScore {
                lexical: 1.0,
                semantic: 1.0,
                recency,
                total,
                matched: true,
            };
        }

        let lexical = if doc.redacted_lower.contains(&self.clean_lower) {
            1.0
        } else if self.terms.is_empty() {
            0.0
        } else {
            let matched = self
                .terms
                .iter()
                .filter(|term| doc.redacted_lower.contains(term.as_str()))
                .count();
            (matched as f64 / self.terms.len() as f64) * 0.85
        };
        let semantic = sorted_feature_overlap(&self.feature_hashes, &doc.feature_hashes);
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
}

/// Computes `0.55 * lexical + 0.35 * semantic_ngram_token_overlap + 0.10 * recency`
/// strictly on redacted candidate text with zero network calls.
pub fn hybrid_semantic_score(
    query: &str,
    candidate_text: &str,
    created_at_secs: u64,
    now_secs: u64,
) -> HybridSemanticScore {
    let prepared = PreparedSemanticQuery::new(query);
    let doc = PrecomputedSemanticDoc::from_text(candidate_text);
    prepared.score_precomputed(&doc, created_at_secs, now_secs)
}

fn recency_score(created_at_secs: u64, now_secs: u64) -> f64 {
    if created_at_secs == 0 {
        return 0.25;
    }
    let age_secs = now_secs.saturating_sub(created_at_secs) as f64;
    (1.0 / (1.0 + age_secs / 86_400.0)).clamp(0.0, 1.0)
}

fn sorted_feature_overlap(q_features: &[u64], c_features: &[u64]) -> f64 {
    if q_features.is_empty() || c_features.is_empty() {
        return 0.0;
    }
    let intersection = if q_features.len().saturating_mul(16) < c_features.len() {
        q_features
            .iter()
            .filter(|hash| c_features.binary_search(hash).is_ok())
            .count() as f64
    } else {
        let mut i = 0;
        let mut j = 0;
        let mut count = 0_usize;
        while i < q_features.len() && j < c_features.len() {
            match q_features[i].cmp(&c_features[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    count += 1;
                    i += 1;
                    j += 1;
                }
            }
        }
        count as f64
    };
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

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn hash_feature_bytes(tag: u8, bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS ^ u64::from(tag);
    hash = hash.wrapping_mul(FNV_PRIME);
    hash ^= 0xff;
    hash = hash.wrapping_mul(FNV_PRIME);
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn hash_feature_chars(tag: u8, chars: &[char]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS ^ u64::from(tag);
    hash = hash.wrapping_mul(FNV_PRIME);
    hash ^= 0xff;
    hash = hash.wrapping_mul(FNV_PRIME);
    for &ch in chars {
        let mut buf = [0_u8; 4];
        for &byte in ch.encode_utf8(&mut buf).as_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    hash
}

fn extract_semantic_feature_hashes(lower_text: &str) -> Vec<u64> {
    let mut features = Vec::new();
    let mut ascii_start: Option<usize> = None;
    let mut cjk_run = Vec::new();
    for (idx, ch) in lower_text.char_indices() {
        if ch.is_ascii_alphanumeric() {
            if !cjk_run.is_empty() {
                push_cjk_ngrams(&cjk_run, &mut features);
                cjk_run.clear();
            }
            if ascii_start.is_none() {
                ascii_start = Some(idx);
            }
        } else if is_cjk(ch) {
            if let Some(start) = ascii_start.take() {
                push_ascii_ngrams(&lower_text[start..idx], &mut features);
            }
            cjk_run.push(ch);
        } else {
            if let Some(start) = ascii_start.take() {
                push_ascii_ngrams(&lower_text[start..idx], &mut features);
            }
            if !cjk_run.is_empty() {
                push_cjk_ngrams(&cjk_run, &mut features);
                cjk_run.clear();
            }
        }
    }
    if let Some(start) = ascii_start {
        push_ascii_ngrams(&lower_text[start..], &mut features);
    }
    if !cjk_run.is_empty() {
        push_cjk_ngrams(&cjk_run, &mut features);
    }
    features.sort_unstable();
    features.dedup();
    features
}

fn push_ascii_ngrams(word: &str, out: &mut Vec<u64>) {
    let bytes = word.as_bytes();
    if bytes.len() >= 2 {
        out.push(hash_feature_bytes(b'w', bytes));
    }
    if bytes.len() >= 3 {
        for window in bytes.windows(3) {
            out.push(hash_feature_bytes(b'g', window));
        }
    }
}

fn push_cjk_ngrams(chars: &[char], out: &mut Vec<u64>) {
    for &ch in chars {
        out.push(hash_feature_chars(b'1', &[ch]));
    }
    for window in chars.windows(2) {
        out.push(hash_feature_chars(b'2', window));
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
    SaveAsSnippet,
    QuickLook,
    DeleteSelected,
    ResetAllFilters,
}

pub(crate) fn is_open_smart_clipboard_hotkey(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "open-smart-clipboard"
            | "smart-clipboard-toggle"
            | "open_smart_clipboard"
            | "smart_clipboard_toggle"
            | "cmd+shift+v"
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
        "cmd+c"
            | "command+c"
            | "super+c"
            | "meta+c"
            | "ctrl+c"
            | "control+c"
            | "⌘c"
            | "shift+cmd+c"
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
        "cmd+s" | "command+s" | "super+s" | "meta+s" | "ctrl+s" | "control+s" | "⌘s"
    ) {
        return Some(SmartClipboardShortcut::SaveAsSnippet);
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
