//! Strictly tiered launcher ranking inside `[0.0, CORE_SCORE_BUDGET]`.
//!
//! Disjoint score bands guarantee the Alfred-grade priority hierarchy:
//! 0. Keyword Latching (Strong / Weak) `[0.795, 0.800]`
//! 1. Exact Title                      `[0.70, 0.79)`
//! 2. Title Prefix                     `[0.58, 0.70)`
//! 3. Acronym (Exact / Prefix)         `[0.46, 0.58)`
//! 4. Title Contiguous Substring       `[0.32, 0.46)`
//! 5. Content/Subtitle Substring       `[0.20, 0.32)` and Fuzzy Subsequence `[0.00, 0.20)`

use crate::acronym::AcronymMatch;

pub const CORE_SCORE_BUDGET: f64 = 0.8;
pub const PLUGIN_SCORE_BUDGET: f64 = 0.2;

const EXACT_TITLE_FLOOR: f64 = 0.70;
const EXACT_TITLE_CEILING: f64 = 0.79;
const EXACT_TITLE_BUDGET: f64 = EXACT_TITLE_CEILING - EXACT_TITLE_FLOOR;

const LATCH_WEAK_SCORE: f64 = 0.795;
const LATCH_STRONG_SCORE: f64 = 0.799;

const PREFIX_TITLE_FLOOR: f64 = 0.58;
const PREFIX_TITLE_BUDGET: f64 = EXACT_TITLE_FLOOR - PREFIX_TITLE_FLOOR;

const ACRONYM_FLOOR: f64 = 0.46;
const ACRONYM_BUDGET: f64 = PREFIX_TITLE_FLOOR - ACRONYM_FLOOR;

const TITLE_SUBSTRING_FLOOR: f64 = 0.32;
const TITLE_SUBSTRING_BUDGET: f64 = ACRONYM_FLOOR - TITLE_SUBSTRING_FLOOR;

const CONTENT_SUBSTRING_FLOOR: f64 = 0.20;
const CONTENT_SUBSTRING_BUDGET: f64 = TITLE_SUBSTRING_FLOOR - CONTENT_SUBSTRING_FLOOR;

const FUZZY_BUDGET: f64 = CONTENT_SUBSTRING_FLOOR;

#[inline]
pub(crate) fn latch_score(strong: bool) -> f64 {
    if strong {
        LATCH_STRONG_SCORE
    } else {
        LATCH_WEAK_SCORE
    }
}

#[inline]
pub(crate) fn exact_title_score(frecency: f64) -> f64 {
    EXACT_TITLE_FLOOR + normalize(frecency, EXACT_TITLE_BUDGET)
}

#[inline]
pub(crate) fn title_prefix_score(query_len: usize, title_len: usize, frecency: f64) -> f64 {
    let length_ratio = query_len as f64 / title_len.max(1) as f64;
    let raw = 0.10 * length_ratio + frecency;
    PREFIX_TITLE_FLOOR + normalize(raw, PREFIX_TITLE_BUDGET)
}

#[inline]
pub(crate) fn acronym_score(
    kind: AcronymMatch,
    query_len: usize,
    title_len: usize,
    frecency: f64,
) -> f64 {
    let quality = match kind {
        AcronymMatch::ExactWord => 0.45,
        AcronymMatch::ExactCamel => 0.40,
        AcronymMatch::PrefixWord { ratio } => 0.20 * ratio,
        AcronymMatch::PrefixCamel { ratio } => 0.18 * ratio,
    };
    let length_tie_breaker = 0.05 * (query_len as f64 / title_len.max(1) as f64);
    let raw = quality + length_tie_breaker + frecency;
    ACRONYM_FLOOR + normalize(raw, ACRONYM_BUDGET)
}

#[inline]
pub(crate) fn title_substring_score(
    title: &str,
    pos: usize,
    query_len: usize,
    frecency: f64,
) -> f64 {
    let boundary_bonus = if is_word_boundary_at(title, pos) {
        0.30
    } else {
        0.0
    };
    let pos_bonus = 0.15 / (1.0 + pos as f64);
    let ratio_bonus = 0.10 * (query_len as f64 / title.len().max(1) as f64);
    let raw = boundary_bonus + pos_bonus + ratio_bonus + frecency;
    TITLE_SUBSTRING_FLOOR + normalize(raw, TITLE_SUBSTRING_BUDGET)
}

#[inline]
pub(crate) fn content_substring_score(
    pos: usize,
    query_len: usize,
    rest_len: usize,
    frecency: f64,
) -> f64 {
    let pos_bonus = 0.15 / (1.0 + pos as f64);
    let ratio_bonus = 0.10 * (query_len as f64 / rest_len.max(1) as f64);
    let raw = pos_bonus + ratio_bonus + frecency;
    CONTENT_SUBSTRING_FLOOR + normalize(raw, CONTENT_SUBSTRING_BUDGET)
}

#[inline]
pub(crate) fn fuzzy_score(raw_fuzzy: u32, frecency: f64) -> f64 {
    let raw = raw_fuzzy as f64 / 100.0 + frecency;
    normalize(raw, FUZZY_BUDGET)
}

#[inline]
pub(crate) fn normalize(score: f64, budget: f64) -> f64 {
    if !score.is_finite() || score <= 0.0 {
        return 0.0;
    }
    (score / (1.0 + score)).clamp(0.0, 1.0) * budget
}

#[inline]
fn is_word_boundary_at(text: &str, byte_pos: usize) -> bool {
    if byte_pos == 0 {
        return true;
    }
    text.get(..byte_pos)
        .and_then(|prefix| prefix.chars().next_back())
        .is_some_and(|ch| !ch.is_alphanumeric())
}
