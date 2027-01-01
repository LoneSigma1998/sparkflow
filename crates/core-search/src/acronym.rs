//! Word-boundary and CamelCase acronym extraction and matching.

use std::sync::Arc;

/// Maximum byte length retained per extracted acronym to bound arena growth
/// and guarantee `u16` span lengths never overflow on pathological titles.
pub(crate) const MAX_ACRONYM_BYTES: usize = 64;

/// Compact slice descriptor into [`AcronymTable::buf`].
///
/// Storing all acronyms in one flat buffer avoids two `String` allocations per
/// item (100k heap allocations on a 50k snapshot) and keeps hot-loop probes
/// cache-friendly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AcronymSpan {
    start: u32,
    word_len: u8,
    /// `0` indicates the CamelCase acronym is identical to the word acronym.
    camel_len: u8,
    /// First byte of the lowercase word/camel acronym (`0` when empty).
    /// Checked inline before dereferencing `AcronymTable::buf` to avoid
    /// random cache misses on 50k-item scans.
    first_byte: u8,
    _pad: u8,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct AcronymTable {
    buf: Arc<str>,
    spans: Arc<[AcronymSpan]>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum AcronymMatch {
    ExactWord,
    ExactCamel,
    PrefixWord { ratio: f64 },
    PrefixCamel { ratio: f64 },
}

impl AcronymTable {
    pub(crate) fn from_titles<'a>(titles: impl ExactSizeIterator<Item = &'a str>) -> Self {
        let count = titles.len();
        let mut buf = String::with_capacity(count.saturating_mul(6));
        let mut spans = Vec::with_capacity(count);
        let mut word_scratch = String::with_capacity(16);
        let mut camel_scratch = String::with_capacity(16);

        for title in titles {
            extract_acronyms_into(title, &mut word_scratch, &mut camel_scratch);
            let start = match u32::try_from(buf.len()) {
                Ok(offset) => offset,
                Err(_) => {
                    spans.push(AcronymSpan::default());
                    continue;
                }
            };
            buf.push_str(&word_scratch);
            let word_len = word_scratch.len() as u8;
            let first_byte = word_scratch.as_bytes().first().copied().unwrap_or(0);
            let camel_len = if camel_scratch == word_scratch {
                0
            } else if u32::try_from(buf.len().saturating_add(camel_scratch.len())).is_ok() {
                buf.push_str(&camel_scratch);
                camel_scratch.len() as u8
            } else {
                0
            };
            spans.push(AcronymSpan {
                start,
                word_len,
                camel_len,
                first_byte,
                _pad: 0,
            });
        }

        Self {
            buf: Arc::from(buf),
            spans: spans.into(),
        }
    }

    #[inline]
    pub(crate) fn match_query(&self, index: usize, query_lower: &str) -> Option<AcronymMatch> {
        let qbytes = query_lower.as_bytes();
        let qlen = qbytes.len();
        if qlen == 0 || qlen > MAX_ACRONYM_BYTES {
            return None;
        }
        let &span = self.spans.get(index)?;
        if span.first_byte != qbytes[0] {
            return None;
        }
        let word_len = span.word_len as usize;
        let camel_len = if span.camel_len == 0 {
            word_len
        } else {
            span.camel_len as usize
        };
        if qlen > word_len && qlen > camel_len {
            return None;
        }
        let start = span.start as usize;
        let word_end = start + word_len;
        let word = &self.buf[start..word_end];
        let camel = if span.camel_len == 0 {
            word
        } else {
            &self.buf[word_end..word_end + camel_len]
        };
        if word_len == qlen && word == query_lower {
            return Some(AcronymMatch::ExactWord);
        }
        if camel_len == qlen && camel == query_lower {
            return Some(AcronymMatch::ExactCamel);
        }
        if word_len > qlen && word.starts_with(query_lower) {
            return Some(AcronymMatch::PrefixWord {
                ratio: qlen as f64 / word_len as f64,
            });
        }
        if camel_len > qlen && camel.starts_with(query_lower) {
            return Some(AcronymMatch::PrefixCamel {
                ratio: qlen as f64 / camel_len as f64,
            });
        }
        None
    }
}

/// Extracts lowercase word-initial and CamelCase+word-boundary acronyms from
/// `title` into caller-owned scratch buffers.
///
/// Examples:
/// - `"Visual Studio Code"` -> word `"vsc"`, camel `"vsc"`
/// - `"Activity Monitor"` -> word `"am"`, camel `"am"`
/// - `"GitHub Desktop"` -> word `"gd"`, camel `"ghd"`
/// - `"XMLHttpRequest"` -> word `"x"`, camel `"xhr"`
/// - `"1Password"` -> word `"1"`, camel `"1p"`
pub(crate) fn extract_acronyms_into(title: &str, word_out: &mut String, camel_out: &mut String) {
    word_out.clear();
    camel_out.clear();

    let mut chars = title.chars().peekable();
    let mut in_word = false;
    let mut prev: Option<char> = None;

    while let Some(ch) = chars.next() {
        if !ch.is_alphanumeric() {
            in_word = false;
            prev = Some(ch);
            continue;
        }

        if !in_word {
            push_char_lower_bounded(word_out, ch);
            push_char_lower_bounded(camel_out, ch);
            in_word = true;
        } else if let Some(prev_ch) = prev {
            let next_is_lower = chars.peek().copied().is_some_and(char::is_lowercase);
            let is_camel_boundary = ch.is_uppercase()
                && (!prev_ch.is_uppercase() || (prev_ch.is_uppercase() && next_is_lower));
            if is_camel_boundary {
                push_char_lower_bounded(camel_out, ch);
            }
        }

        prev = Some(ch);
    }
}

#[inline]
fn push_char_lower_bounded(out: &mut String, ch: char) {
    if ch.is_ascii() {
        if out.len() < MAX_ACRONYM_BYTES {
            out.push(ch.to_ascii_lowercase());
        }
        return;
    }
    for lower in ch.to_lowercase() {
        if out.len() + lower.len_utf8() > MAX_ACRONYM_BYTES {
            break;
        }
        out.push(lower);
    }
}
