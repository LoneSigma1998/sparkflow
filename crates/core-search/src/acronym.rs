//! Word-boundary, CamelCase, and CJK Pinyin acronym extraction and matching.

use crate::pinyin::extract_pinyin_initials_into;
use std::sync::Arc;

/// Maximum byte length retained per extracted acronym to bound arena growth
/// and guarantee `u16` span lengths never overflow on pathological titles.
pub(crate) const MAX_ACRONYM_BYTES: usize = 64;

/// Compact slice descriptor into [`AcronymTable::buf`].
///
/// Storing all acronyms in one flat buffer avoids heap allocations per item
/// on a 50k snapshot and keeps hot-loop probes cache-friendly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AcronymSpan {
    start: u32,
    word_len: u8,
    /// `0` indicates the CamelCase acronym is identical to the word acronym.
    camel_len: u8,
    /// Byte length of the lowercase ASCII Pinyin initials extracted from CJK
    /// characters in the title (`0` when the title has no mapped CJK chars).
    pinyin_len: u8,
    /// First byte of the lowercase word/camel acronym (`0` when empty).
    /// Checked inline before dereferencing `AcronymTable::buf` to avoid
    /// random cache misses on 50k-item scans.
    first_byte: u8,
    /// First byte of the lowercase Pinyin initials (`0` when empty).
    pinyin_first_byte: u8,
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
        let mut pinyin_scratch = String::with_capacity(16);

        for title in titles {
            extract_acronyms_into(title, &mut word_scratch, &mut camel_scratch);
            extract_pinyin_initials_into(title, MAX_ACRONYM_BYTES, &mut pinyin_scratch);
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
            let (pinyin_len, pinyin_first_byte) = if !pinyin_scratch.is_empty()
                && u32::try_from(buf.len().saturating_add(pinyin_scratch.len())).is_ok()
            {
                let first = pinyin_scratch.as_bytes().first().copied().unwrap_or(0);
                buf.push_str(&pinyin_scratch);
                (pinyin_scratch.len() as u8, first)
            } else {
                (0, 0)
            };
            spans.push(AcronymSpan {
                start,
                word_len,
                camel_len,
                pinyin_len,
                first_byte,
                pinyin_first_byte,
            });
        }

        Self {
            buf: Arc::from(buf),
            spans: spans.into(),
        }
    }

    #[inline]
    pub(crate) fn pinyin_initials(&self, index: usize) -> &str {
        let Some(&span) = self.spans.get(index) else {
            return "";
        };
        if span.pinyin_len == 0 {
            return "";
        }
        let start = span.start as usize + span.word_len as usize + span.camel_len as usize;
        let end = start + span.pinyin_len as usize;
        &self.buf[start..end]
    }

    #[inline]
    pub(crate) fn match_query(&self, index: usize, query_lower: &str) -> Option<AcronymMatch> {
        let qbytes = query_lower.as_bytes();
        let qlen = qbytes.len();
        if qlen == 0 || qlen > MAX_ACRONYM_BYTES {
            return None;
        }
        let &span = self.spans.get(index)?;
        let qfirst = qbytes[0];

        if span.first_byte == qfirst {
            let word_len = span.word_len as usize;
            let camel_len = if span.camel_len == 0 {
                word_len
            } else {
                span.camel_len as usize
            };
            if qlen <= word_len || qlen <= camel_len {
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
            }
        }

        if span.pinyin_first_byte == qfirst {
            let pinyin_len = span.pinyin_len as usize;
            if qlen <= pinyin_len {
                let pstart = span.start as usize + span.word_len as usize + span.camel_len as usize;
                let pinyin = &self.buf[pstart..pstart + pinyin_len];
                if pinyin_len == qlen && pinyin == query_lower {
                    return Some(AcronymMatch::ExactWord);
                }
                if pinyin_len > qlen && pinyin.starts_with(query_lower) {
                    return Some(AcronymMatch::PrefixWord {
                        ratio: qlen as f64 / pinyin_len as f64,
                    });
                }
            }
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
