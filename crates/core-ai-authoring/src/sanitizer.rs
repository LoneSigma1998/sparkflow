use super::provider::ProviderError;

/// Bounded redaction before any model transport is called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptContextSanitizer {
    pub max_input_bytes: usize,
}

impl Default for PromptContextSanitizer {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedPrompt {
    pub text: String,
    pub redactions: usize,
}

impl PromptContextSanitizer {
    #[must_use]
    pub const fn new(max_input_bytes: usize) -> Self {
        Self { max_input_bytes }
    }

    pub fn sanitize(&self, input: &str) -> Result<SanitizedPrompt, ProviderError> {
        if input.len() > self.max_input_bytes {
            return Err(ProviderError::ContextTooLarge {
                limit: self.max_input_bytes,
            });
        }
        let mut output = String::with_capacity(input.len());
        let mut redactions = 0usize;
        let mut pem = false;
        for (index, line) in input.split('\n').enumerate() {
            if index > 0 {
                output.push('\n');
            }
            if line.contains("-----BEGIN") && line.contains("PRIVATE KEY") {
                pem = true;
                output.push_str("[REDACTED_PEM_PRIVATE_KEY]");
                redactions = redactions.saturating_add(1);
                continue;
            }
            if pem {
                if line.contains("-----END") && line.contains("PRIVATE KEY") {
                    pem = false;
                }
                continue;
            }
            let (clean, count) = redact_line(line);
            output.push_str(&clean);
            redactions = redactions.saturating_add(count);
        }
        Ok(SanitizedPrompt {
            text: output,
            redactions,
        })
    }
}

const SENSITIVE_KEYS: [&str; 34] = [
    "api_key",
    "apikey",
    "access_key",
    "client_secret",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "authorization",
    "cookie",
    "private_key",
    "recovery_key",
    "credential",
    "mnemonic",
    "clipboard",
    "token",
    "access_token",
    "api-key",
    "access-key",
    "client-secret",
    "private-key",
    "access-token",
    "bearer-token",
    "refresh-token",
    "openai_api_key",
    "github_token",
    "aws_secret_access_key",
    "anthropic_api_key",
    "gemini_api_key",
    "secret_key",
    "auth_token",
    "session_token",
    "private_token",
    "client_token",
];

fn redact_line(line: &str) -> (String, usize) {
    let (line, mut count) = redact_assignments(line);
    let (line, found) = redact_bearer_values(&line);
    count = count.saturating_add(found);
    let (line, found) = redact_url_credentials(&line);
    count = count.saturating_add(found);
    let (line, found) = redact_secret_prefixes(&line);
    count = count.saturating_add(found);
    (line, count)
}

fn replace_spans(input: &str, mut spans: Vec<(usize, usize)>) -> (String, usize) {
    if spans.is_empty() {
        return (input.to_owned(), 0);
    }
    spans.sort_unstable();
    let mut output = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut count = 0usize;
    for (start, end) in spans {
        if start < cursor || end <= start {
            continue;
        }
        output.push_str(&input[cursor..start]);
        output.push_str("[REDACTED]");
        cursor = end;
        count = count.saturating_add(1);
    }
    output.push_str(&input[cursor..]);
    (output, count)
}

fn find_unquoted_end(line: &str, start: usize) -> usize {
    line.as_bytes()[start..]
        .iter()
        .position(|byte| {
            byte.is_ascii_whitespace() || matches!(byte, b',' | b'}' | b']' | b'"' | b'\'')
        })
        .map_or(line.len(), |offset| start + offset)
}

fn find_closing_quote(line: &str, start: usize, quote: u8) -> usize {
    let bytes = line.as_bytes();
    let mut index = start;
    while index < bytes.len() {
        if bytes[index] == quote && (index == 0 || bytes[index - 1] != b'\\') {
            return index;
        }
        index += 1;
    }
    bytes.len()
}

fn redact_assignments(line: &str) -> (String, usize) {
    let lower = line.to_ascii_lowercase();
    let mut spans = Vec::new();
    for key in SENSITIVE_KEYS {
        let mut search_from = 0usize;
        while let Some(relative) = lower[search_from..].find(key) {
            let start = search_from + relative;
            let before_is_identifier = start > 0
                && (lower.as_bytes()[start - 1].is_ascii_alphanumeric()
                    || lower.as_bytes()[start - 1] == b'_');
            let after = start + key.len();
            let after_is_identifier = lower
                .as_bytes()
                .get(after)
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
            if before_is_identifier || after_is_identifier {
                search_from = after;
                continue;
            }
            let mut cursor = after;
            while lower
                .as_bytes()
                .get(cursor)
                .is_some_and(u8::is_ascii_whitespace)
            {
                cursor += 1;
            }
            if lower
                .as_bytes()
                .get(cursor)
                .is_some_and(|byte| *byte == b'"' || *byte == b'\'')
            {
                cursor += 1;
                while lower
                    .as_bytes()
                    .get(cursor)
                    .is_some_and(u8::is_ascii_whitespace)
                {
                    cursor += 1;
                }
            }
            if !matches!(lower.as_bytes().get(cursor), Some(b'=' | b':')) {
                search_from = after;
                continue;
            }
            cursor += 1;
            while lower
                .as_bytes()
                .get(cursor)
                .is_some_and(u8::is_ascii_whitespace)
            {
                cursor += 1;
            }
            let quote = lower
                .as_bytes()
                .get(cursor)
                .copied()
                .filter(|byte| *byte == b'"' || *byte == b'\'');
            if quote.is_some() {
                cursor += 1;
            }
            let value_start = cursor;
            let value_end = quote.map_or_else(
                || find_unquoted_end(line, cursor),
                |quote| find_closing_quote(line, cursor, quote),
            );
            if value_end > value_start {
                spans.push((value_start, value_end));
            }
            search_from = after;
        }
    }
    replace_spans(line, spans)
}

fn redact_bearer_values(line: &str) -> (String, usize) {
    let lower = line.to_ascii_lowercase();
    let mut spans = Vec::new();
    for scheme in ["bearer", "basic"] {
        let mut search_from = 0usize;
        while let Some(relative) = lower[search_from..].find(scheme) {
            let start = search_from + relative;
            if start > 0 && lower.as_bytes()[start - 1].is_ascii_alphanumeric() {
                search_from = start + scheme.len();
                continue;
            }
            let mut cursor = start + scheme.len();
            while lower
                .as_bytes()
                .get(cursor)
                .is_some_and(u8::is_ascii_whitespace)
                || lower.as_bytes().get(cursor) == Some(&b':')
                || lower.as_bytes().get(cursor) == Some(&b'=')
            {
                cursor += 1;
            }
            if lower
                .as_bytes()
                .get(cursor)
                .is_some_and(|byte| *byte == b'"' || *byte == b'\'')
            {
                cursor += 1;
            }
            let end = find_unquoted_end(line, cursor);
            if end > cursor {
                spans.push((cursor, end));
            }
            search_from = end.max(start + scheme.len());
        }
    }
    replace_spans(line, spans)
}

fn redact_url_credentials(line: &str) -> (String, usize) {
    let lower = line.to_ascii_lowercase();
    let mut spans = Vec::new();
    for scheme in ["https://", "http://"] {
        let mut search_from = 0usize;
        while let Some(relative) = lower[search_from..].find(scheme) {
            let scheme_start = search_from + relative;
            let authority_start = scheme_start + scheme.len();
            let authority_end = lower[authority_start..]
                .find(|character: char| {
                    character.is_ascii_whitespace()
                        || matches!(character, '"' | '\'' | ',' | '}' | ']')
                })
                .map_or(line.len(), |offset| authority_start + offset);
            let Some(at_offset) = lower[authority_start..authority_end].find('@') else {
                search_from = authority_end;
                continue;
            };
            let at = authority_start + at_offset;
            let Some(colon_offset) = lower[authority_start..at].find(':') else {
                search_from = authority_end;
                continue;
            };
            let colon = authority_start + colon_offset;
            if colon > authority_start && at > colon + 1 {
                spans.push((authority_start, at));
            }
            search_from = authority_end;
        }
    }
    replace_spans(line, spans)
}

fn redact_secret_prefixes(line: &str) -> (String, usize) {
    let lower = line.to_ascii_lowercase();
    let prefixes = [
        "github_pat_",
        "sk_live_",
        "sk_test_",
        "sk-proj-",
        "sk-ant-",
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "AIza",
        "ASIA",
        "AKIA",
        "xoxa-",
        "xoxb-",
        "xoxp-",
        "xoxr-",
        "xoxs-",
    ];
    let mut spans = Vec::new();
    for prefix in prefixes {
        let prefix = prefix.to_ascii_lowercase();
        let mut search_from = 0usize;
        while let Some(relative) = lower[search_from..].find(&prefix) {
            let start = search_from + relative;
            if start > 0 && lower.as_bytes()[start - 1].is_ascii_alphanumeric() {
                search_from = start + prefix.len();
                continue;
            }
            let end = find_unquoted_end(line, start);
            if end > start + prefix.len() {
                spans.push((start, end));
            }
            search_from = end.max(start + prefix.len());
        }
    }
    let mut search_from = 0usize;
    while let Some(relative) = lower[search_from..].find("eyj") {
        let start = search_from + relative;
        let end = find_unquoted_end(line, start);
        if line[start..end].matches('.').count() >= 2 {
            spans.push((start, end));
        }
        search_from = end.max(start + 3);
    }
    replace_spans(line, spans)
}
