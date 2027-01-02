//! Unified Alfred 6 dynamic placeholder expansion engine.
//!
//! Supports bounded, zero-unsafe expansion of:
//! - Date & time tokens: `{date}`, `{time}`, `{datetime}`, `{isodate}`, `{isotime}`, `{isodatetime}`
//! - Calendar-accurate date arithmetic: `{date +1d}`, `{date -7d}`, `{date +1M}`, `{date +1y}` (and `w`/`h`/`m`/`s`)
//! - Clipboard history indexing: `{clipboard}`, `{clipboard:0}`, `{clipboard:N}`
//! - 7 chained modifiers: `.uppercase`, `.lowercase`, `.capitals`, `.trim`,
//!   `.reverse`, `.stripdiacritics`, `.stripnonalphanumeric`
//! - Random generators: `{random:UUID}`, `{random:1..100}`, `{random:a,b,c}`
//! - Cursor tracking: `{cursor}`, `{cursor_offset}`
//! - Nested snippets: `{snippet:<kw>}` with strict recursion limit (`MAX_SNIPPET_RECURSION_DEPTH = 4`)

use crate::snippets::Snippet;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_PLACEHOLDER_EXPANSION_BYTES: usize = 64 * 1024;
pub const MAX_SNIPPET_RECURSION_DEPTH: usize = 4;
/// Global cap on total placeholder token evaluations across an entire
/// `expand_template` invocation (prevents `$O(B^4)$` Billion-Laughs DoS).
pub const MAX_PLACEHOLDER_EVALS: usize = 512;

/// Runtime inputs for deterministic or live placeholder expansion.
#[derive(Clone, Debug)]
pub struct PlaceholderContext<'a> {
    pub now_secs: u64,
    pub tz_offset_secs: i64,
    pub clipboard_history: &'a [String],
    pub cursor_value: Option<&'a str>,
    pub snippets: &'a [Snippet],
    pub rng_seed: Option<u64>,
}

impl<'a> PlaceholderContext<'a> {
    pub fn now(clipboard_history: &'a [String], snippets: &'a [Snippet]) -> Self {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            now_secs,
            tz_offset_secs: 0,
            clipboard_history,
            cursor_value: None,
            snippets,
            rng_seed: None,
        }
    }

    pub fn with_cursor_value(mut self, cursor: Option<&'a str>) -> Self {
        self.cursor_value = cursor;
        self
    }

    pub fn with_tz_offset_secs(mut self, offset_secs: i64) -> Self {
        self.tz_offset_secs = offset_secs;
        self
    }

    pub fn with_rng_seed(mut self, seed: u64) -> Self {
        self.rng_seed = Some(seed);
        self
    }
}

/// Output of dynamic placeholder expansion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaceholderExpansion {
    pub text: String,
    pub cursor_offset: usize,
}

/// Expands all supported Alfred 6 dynamic placeholders in `template` within
/// strict output-size (`64 KiB`), recursion-depth (`4`), cycle-detection, and
/// global evaluation-step (`512`) bounds.
pub fn expand_template(template: &str, ctx: &PlaceholderContext<'_>) -> PlaceholderExpansion {
    let mut rng = PlaceholderRng::from_seed(ctx.rng_seed);
    let mut output = String::with_capacity(
        template
            .len()
            .saturating_add(32)
            .min(MAX_PLACEHOLDER_EXPANSION_BYTES),
    );
    let mut cursor_offset = None;
    let mut remaining_evals = MAX_PLACEHOLDER_EVALS;
    expand_into(
        template,
        ctx,
        0,
        &[],
        &mut remaining_evals,
        &mut rng,
        &mut output,
        &mut cursor_offset,
    );
    let resolved_cursor = cursor_offset.unwrap_or(output.len()).min(output.len());
    PlaceholderExpansion {
        text: output,
        cursor_offset: resolved_cursor,
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_into(
    template: &str,
    ctx: &PlaceholderContext<'_>,
    depth: usize,
    visited: &[&str],
    remaining_evals: &mut usize,
    rng: &mut PlaceholderRng,
    output: &mut String,
    cursor_offset: &mut Option<usize>,
) {
    let mut scan_pos = 0;
    while scan_pos < template.len() {
        let remaining = &template[scan_pos..];
        if remaining.as_bytes()[0] == b'{'
            && let Some(end_rel) = remaining.find('}')
        {
            if *remaining_evals == 0 {
                return;
            }
            let end = scan_pos + end_rel;
            let raw_token = &template[scan_pos + 1..end];
            if let Some(resolved) = evaluate_token(
                raw_token,
                ctx,
                depth,
                visited,
                remaining_evals,
                rng,
                output.len(),
                cursor_offset,
            ) {
                if !push_bounded(output, &resolved) {
                    return;
                }
                scan_pos = end + 1;
                continue;
            }
        }
        let ch = remaining.chars().next().unwrap_or_default();
        if !push_bounded_char(output, ch) {
            return;
        }
        scan_pos += ch.len_utf8();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Modifier {
    Uppercase,
    Lowercase,
    Capitals,
    Trim,
    Reverse,
    StripDiacritics,
    StripNonAlphanumeric,
}

fn split_modifiers(token: &str) -> (&str, Vec<Modifier>) {
    let mut base = token.trim();
    let mut reversed_mods = Vec::new();
    while let Some(dot_idx) = base.rfind('.') {
        let suffix = &base[dot_idx + 1..];
        let matched = match suffix.to_ascii_lowercase().as_str() {
            "uppercase" => Some(Modifier::Uppercase),
            "lowercase" => Some(Modifier::Lowercase),
            "capitals" => Some(Modifier::Capitals),
            "trim" => Some(Modifier::Trim),
            "reverse" => Some(Modifier::Reverse),
            "stripdiacritics" => Some(Modifier::StripDiacritics),
            "stripnonalphanumeric" => Some(Modifier::StripNonAlphanumeric),
            _ => None,
        };
        if let Some(modifier) = matched {
            reversed_mods.push(modifier);
            base = &base[..dot_idx];
        } else {
            break;
        }
    }
    reversed_mods.reverse();
    (base.trim(), reversed_mods)
}

fn apply_modifiers(mut value: String, modifiers: &[Modifier]) -> String {
    for modifier in modifiers {
        value = match modifier {
            Modifier::Uppercase => value.to_uppercase(),
            Modifier::Lowercase => value.to_lowercase(),
            Modifier::Capitals => title_case_words(&value),
            Modifier::Trim => value.trim().to_owned(),
            Modifier::Reverse => value.chars().rev().collect(),
            Modifier::StripDiacritics => strip_diacritics(&value),
            Modifier::StripNonAlphanumeric => {
                value.chars().filter(|ch| ch.is_alphanumeric()).collect()
            }
        };
    }
    value
}

#[allow(clippy::too_many_arguments)]
fn evaluate_token(
    raw_token: &str,
    ctx: &PlaceholderContext<'_>,
    depth: usize,
    visited: &[&str],
    remaining_evals: &mut usize,
    rng: &mut PlaceholderRng,
    current_offset: usize,
    cursor_offset: &mut Option<usize>,
) -> Option<String> {
    if *remaining_evals == 0 {
        return None;
    }
    let (base, modifiers) = split_modifiers(raw_token);
    if base.is_empty() {
        return None;
    }

    if base.eq_ignore_ascii_case("cursor") && modifiers.is_empty() {
        *remaining_evals = remaining_evals.saturating_sub(1);
        cursor_offset.get_or_insert(current_offset);
        return Some(ctx.cursor_value.unwrap_or_default().to_owned());
    }
    if base.eq_ignore_ascii_case("cursor_offset") && modifiers.is_empty() {
        *remaining_evals = remaining_evals.saturating_sub(1);
        return Some(current_offset.to_string());
    }

    if let Some(date_val) = evaluate_datetime_token(base, ctx.now_secs, ctx.tz_offset_secs) {
        *remaining_evals = remaining_evals.saturating_sub(1);
        return Some(apply_modifiers(date_val, &modifiers));
    }

    if let Some(clip_val) = evaluate_clipboard_token(base, ctx.clipboard_history) {
        *remaining_evals = remaining_evals.saturating_sub(1);
        return Some(apply_modifiers(clip_val, &modifiers));
    }

    if let Some(rand_val) = evaluate_random_token(base, rng) {
        *remaining_evals = remaining_evals.saturating_sub(1);
        return Some(apply_modifiers(rand_val, &modifiers));
    }

    if let Some(snip_val) = evaluate_snippet_token(base, ctx, depth, visited, remaining_evals, rng)
    {
        return Some(apply_modifiers(snip_val, &modifiers));
    }

    None
}

fn evaluate_clipboard_token(base: &str, history: &[String]) -> Option<String> {
    if base.eq_ignore_ascii_case("clipboard") {
        return Some(history.first().cloned().unwrap_or_default());
    }
    let rest = strip_ascii_prefix_ignore_case(base, "clipboard:")?;
    let index = rest.trim().parse::<usize>().ok()?;
    Some(history.get(index).cloned().unwrap_or_default())
}

fn evaluate_snippet_token(
    base: &str,
    ctx: &PlaceholderContext<'_>,
    depth: usize,
    visited: &[&str],
    remaining_evals: &mut usize,
    rng: &mut PlaceholderRng,
) -> Option<String> {
    let kw = strip_ascii_prefix_ignore_case(base, "snippet:")?.trim();
    if kw.is_empty() {
        return None;
    }
    if *remaining_evals == 0 {
        return Some(String::new());
    }
    *remaining_evals = remaining_evals.saturating_sub(1);
    if depth >= MAX_SNIPPET_RECURSION_DEPTH {
        return Some(String::new());
    }
    let target = ctx
        .snippets
        .iter()
        .find(|s| s.keyword == kw || s.id == kw)
        .or_else(|| {
            ctx.snippets
                .iter()
                .find(|s| s.keyword.eq_ignore_ascii_case(kw) || s.id.eq_ignore_ascii_case(kw))
        })?;
    if visited.iter().any(|active| {
        active.eq_ignore_ascii_case(&target.keyword)
            || active.eq_ignore_ascii_case(&target.id)
            || active.eq_ignore_ascii_case(kw)
    }) {
        return Some(String::new());
    }
    let mut next_visited = Vec::with_capacity(visited.len() + 2);
    next_visited.extend_from_slice(visited);
    next_visited.push(target.keyword.as_str());
    if !target.id.eq_ignore_ascii_case(&target.keyword) {
        next_visited.push(target.id.as_str());
    }
    let mut nested = String::new();
    let mut nested_cursor = None;
    expand_into(
        &target.template,
        ctx,
        depth + 1,
        &next_visited,
        remaining_evals,
        rng,
        &mut nested,
        &mut nested_cursor,
    );
    Some(nested)
}

fn evaluate_random_token(base: &str, rng: &mut PlaceholderRng) -> Option<String> {
    let spec = strip_ascii_prefix_ignore_case(base, "random:")?.trim();
    if spec.is_empty() {
        return None;
    }
    if spec.eq_ignore_ascii_case("uuid") {
        return Some(rng.next_uuid_v4());
    }
    if let Some((start_str, end_str)) = spec.split_once("..")
        && let (Ok(start), Ok(end)) = (
            start_str.trim().parse::<i64>(),
            end_str.trim().parse::<i64>(),
        )
    {
        let (lo, hi) = if start <= end {
            (start, end)
        } else {
            (end, start)
        };
        let span = lo.abs_diff(hi);
        let picked = if span == u64::MAX {
            rng.next_u64() as i64
        } else {
            let offset = rng.next_u64() % (span + 1);
            lo.wrapping_add_unsigned(offset)
        };
        return Some(picked.to_string());
    }
    let choices: Vec<&str> = spec
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if choices.is_empty() {
        return None;
    }
    let idx = (rng.next_u64() as usize) % choices.len();
    Some(choices[idx].to_owned())
}

#[derive(Clone, Copy, Debug)]
enum DateFormatKind {
    Date,
    Time,
    DateTime,
    IsoDate,
    IsoTime,
    IsoDateTime,
}

fn evaluate_datetime_token(base: &str, now_secs: u64, tz_offset_secs: i64) -> Option<String> {
    let mut parts = base.split_whitespace();
    let head = parts.next()?;
    let kind = match head.to_ascii_lowercase().as_str() {
        "date" => DateFormatKind::Date,
        "time" => DateFormatKind::Time,
        "datetime" => DateFormatKind::DateTime,
        "isodate" => DateFormatKind::IsoDate,
        "isotime" => DateFormatKind::IsoTime,
        "isodatetime" => DateFormatKind::IsoDateTime,
        _ => return None,
    };

    let mut local_secs = i64::try_from(now_secs)
        .unwrap_or(i64::MAX)
        .saturating_add(tz_offset_secs);
    let mut delta_months: i64 = 0;
    let mut delta_years: i64 = 0;

    for offset_tok in parts {
        let (sign, rest) = if let Some(r) = offset_tok.strip_prefix('+') {
            (1_i64, r)
        } else {
            let r = offset_tok.strip_prefix('-')?;
            (-1_i64, r)
        };
        if rest.len() < 2 {
            return None;
        }
        let unit = rest.chars().last()?;
        let amount_str = &rest[..rest.len() - unit.len_utf8()];
        let amount = amount_str.parse::<i64>().ok()?;
        let signed = sign.saturating_mul(amount);
        match unit {
            'y' | 'Y' => delta_years = delta_years.saturating_add(signed),
            'M' => delta_months = delta_months.saturating_add(signed),
            'w' | 'W' => local_secs = local_secs.saturating_add(signed.saturating_mul(7 * 86_400)),
            'd' | 'D' => local_secs = local_secs.saturating_add(signed.saturating_mul(86_400)),
            'h' | 'H' => local_secs = local_secs.saturating_add(signed.saturating_mul(3_600)),
            'm' => local_secs = local_secs.saturating_add(signed.saturating_mul(60)),
            's' | 'S' => local_secs = local_secs.saturating_add(signed),
            _ => return None,
        }
    }

    let days = local_secs.div_euclid(86_400);
    let secs_in_day = local_secs.rem_euclid(86_400);
    let (mut year, mut month, mut day) = civil_from_days(days);
    if delta_years != 0 || delta_months != 0 {
        let total_months = (year.saturating_mul(12))
            .saturating_add(month - 1)
            .saturating_add(delta_years.saturating_mul(12))
            .saturating_add(delta_months);
        year = total_months.div_euclid(12);
        month = total_months.rem_euclid(12) + 1;
        let max_day = days_in_month(year, month);
        if day > max_day {
            day = max_day;
        }
    }

    let hour = secs_in_day / 3_600;
    let minute = (secs_in_day % 3_600) / 60;
    let second = secs_in_day % 60;
    let tz_suffix = format_iso_tz_offset(tz_offset_secs);

    Some(match kind {
        DateFormatKind::Date | DateFormatKind::IsoDate => format!("{year:04}-{month:02}-{day:02}"),
        DateFormatKind::Time => format!("{hour:02}:{minute:02}:{second:02}"),
        DateFormatKind::DateTime => {
            format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
        }
        DateFormatKind::IsoTime => format!("{hour:02}:{minute:02}:{second:02}{tz_suffix}"),
        DateFormatKind::IsoDateTime => {
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{tz_suffix}")
        }
    })
}

fn format_iso_tz_offset(offset_secs: i64) -> String {
    if offset_secs == 0 {
        return "Z".into();
    }
    let sign = if offset_secs >= 0 { '+' } else { '-' };
    let abs = offset_secs.unsigned_abs();
    let hours = abs / 3_600;
    let mins = (abs % 3_600) / 60;
    format!("{sign}{hours:02}:{mins:02}")
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m, d)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn title_case_words(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_word = false;
    for ch in input.chars() {
        if ch.is_alphanumeric() {
            if !in_word {
                for upper in ch.to_uppercase() {
                    out.push(upper);
                }
                in_word = true;
            } else {
                for lower in ch.to_lowercase() {
                    out.push(lower);
                }
            }
        } else {
            in_word = false;
            out.push(ch);
        }
    }
    out
}

fn strip_diacritics(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        // Skip Unicode combining diacritical marks.
        if (0x0300..=0x036F).contains(&code)
            || (0x1AB0..=0x1AFF).contains(&code)
            || (0x1DC0..=0x1DFF).contains(&code)
            || (0x20D0..=0x20FF).contains(&code)
            || (0xFE20..=0xFE2F).contains(&code)
        {
            continue;
        }
        if let Some(mapped) = fold_latin_diacritic(ch) {
            out.push_str(mapped);
        } else {
            out.push(ch);
        }
    }
    out
}

fn fold_latin_diacritic(ch: char) -> Option<&'static str> {
    Some(match ch {
        'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' | 'Ā' | 'Ă' | 'Ą' => "A",
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => "a",
        'Æ' => "AE",
        'æ' => "ae",
        'Ç' | 'Ć' | 'Ĉ' | 'Ċ' | 'Č' => "C",
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
        'Ď' | 'Đ' | 'Ð' => "D",
        'ď' | 'đ' | 'ð' => "d",
        'È' | 'É' | 'Ê' | 'Ë' | 'Ē' | 'Ĕ' | 'Ė' | 'Ę' | 'Ě' => "E",
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
        'Ĝ' | 'Ğ' | 'Ġ' | 'Ģ' => "G",
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
        'Ĥ' | 'Ħ' => "H",
        'ĥ' | 'ħ' => "h",
        'Ì' | 'Í' | 'Î' | 'Ï' | 'Ĩ' | 'Ī' | 'Ĭ' | 'Į' | 'İ' => "I",
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
        'Ĵ' => "J",
        'ĵ' => "j",
        'Ķ' => "K",
        'ķ' => "k",
        'Ĺ' | 'Ļ' | 'Ľ' | 'Ŀ' | 'Ł' => "L",
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
        'Ñ' | 'Ń' | 'Ņ' | 'Ň' => "N",
        'ñ' | 'ń' | 'ņ' | 'ň' => "n",
        'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' | 'Ō' | 'Ŏ' | 'Ő' => "O",
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
        'Œ' => "OE",
        'œ' => "oe",
        'Ŕ' | 'Ŗ' | 'Ř' => "R",
        'ŕ' | 'ŗ' | 'ř' => "r",
        'Ś' | 'Ŝ' | 'Ş' | 'Š' => "S",
        'ś' | 'ŝ' | 'ş' | 'š' => "s",
        'ß' => "ss",
        'Ţ' | 'Ť' | 'Ŧ' => "T",
        'ţ' | 'ť' | 'ŧ' => "t",
        'Ù' | 'Ú' | 'Û' | 'Ü' | 'Ũ' | 'Ū' | 'Ŭ' | 'Ů' | 'Ű' | 'Ų' => "U",
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
        'Ŵ' => "W",
        'ŵ' => "w",
        'Ý' | 'Ÿ' | 'Ŷ' => "Y",
        'ý' | 'ÿ' | 'ŷ' => "y",
        'Ź' | 'Ż' | 'Ž' => "Z",
        'ź' | 'ż' | 'ž' => "z",
        _ => return None,
    })
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len()
        && input.is_char_boundary(prefix.len())
        && input[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn push_bounded(output: &mut String, value: &str) -> bool {
    let remaining = MAX_PLACEHOLDER_EXPANSION_BYTES.saturating_sub(output.len());
    if value.len() <= remaining {
        output.push_str(value);
        true
    } else {
        let mut end = remaining;
        while end > 0 && !value.is_char_boundary(end) {
            end -= 1;
        }
        output.push_str(&value[..end]);
        false
    }
}

fn push_bounded_char(output: &mut String, ch: char) -> bool {
    let len = ch.len_utf8();
    if output.len().saturating_add(len) <= MAX_PLACEHOLDER_EXPANSION_BYTES {
        output.push(ch);
        true
    } else {
        false
    }
}

struct PlaceholderRng {
    state: u64,
    seeded: bool,
}

impl PlaceholderRng {
    fn from_seed(seed: Option<u64>) -> Self {
        match seed {
            Some(s) => Self {
                state: s,
                seeded: true,
            },
            None => Self {
                state: 0,
                seeded: false,
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        if !self.seeded {
            let mut buf = [0_u8; 8];
            if getrandom::fill(&mut buf).is_ok() {
                return u64::from_le_bytes(buf);
            }
        }
        // SplitMix64 deterministic PRNG
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_uuid_v4(&mut self) -> String {
        let mut bytes = [0_u8; 16];
        let a = self.next_u64().to_le_bytes();
        let b = self.next_u64().to_le_bytes();
        bytes[..8].copy_from_slice(&a);
        bytes[8..].copy_from_slice(&b);
        bytes[6] = (bytes[6] & 0x0F) | 0x40; // version 4
        bytes[8] = (bytes[8] & 0x3F) | 0x80; // variant 1
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            bytes[0],
            bytes[1],
            bytes[2],
            bytes[3],
            bytes[4],
            bytes[5],
            bytes[6],
            bytes[7],
            bytes[8],
            bytes[9],
            bytes[10],
            bytes[11],
            bytes[12],
            bytes[13],
            bytes[14],
            bytes[15]
        )
    }
}
