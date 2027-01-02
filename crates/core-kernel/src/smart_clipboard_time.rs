//! Local timezone resolution (real OS local TZ + DST transitions) and civil calendar
//! arithmetic for Smart Clipboard date filters and weekday-aligned month grids (R6-P1-14).
//!
//! Uses `time::UtcOffset::local_offset_at` as primary OS resolver (always thread-safe on
//! Windows), with a pure-safe-Rust TZif (RFC 8536) fallback reading `TZ` / `/etc/localtime`
//! on multi-threaded Unix processes where `time` returns `IndeterminateOffset`.

#[cfg(any(unix, test))]
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(unix)]
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
use time::{Date, Month, OffsetDateTime, UtcOffset};

/// RFC 8536 §3.3 / POSIX.1-2017 TZ rule supporting fixed offsets and annual DST transitions.
///
/// Offsets are stored east-positive (seconds ahead of UTC), inverting POSIX's west-positive sign
/// convention (e.g. `EST5` -> `-18_000`, `CST-8` -> `+28_800`, `<+0530>-5:30` -> `+19_800`).
#[cfg(any(unix, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PosixTzRule {
    pub(crate) std_offset: i64,
    pub(crate) dst: Option<PosixDstRule>,
}

#[cfg(any(unix, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PosixDstRule {
    pub(crate) dst_offset: i64,
    pub(crate) start: PosixTransition,
    pub(crate) end: PosixTransition,
}

#[cfg(any(unix, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PosixTransition {
    pub(crate) date: PosixDateRule,
    /// Signed transition clock time relative to local `00:00:00` (default `02:00:00` = `7_200`).
    pub(crate) time_secs: i64,
}

#[cfg(any(unix, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PosixDateRule {
    /// `Mm.w.d`: month `1..=12`, week `1..=5` (`5` = last occurrence), weekday `0..=6` (`0` = Sun).
    MonthWeekDay { month: u32, week: u32, weekday: u8 },
    /// `Jn`: 1-based Julian day `1..=365`, not counting Feb 29.
    JulianOneBased(u32),
    /// `n`: 0-based Julian day `0..=365`, counting Feb 29.
    JulianZeroBased(u32),
}

#[cfg(any(unix, test))]
impl PosixDateRule {
    fn day_index_for_year(&self, year: i32) -> i64 {
        match *self {
            Self::MonthWeekDay {
                month,
                week,
                weekday,
            } => {
                let first_wd = u32::from(first_weekday_of_month(year, month));
                let target_wd = u32::from(weekday);
                let first_day = 1 + ((target_wd + 7 - first_wd) % 7);
                let mut day = first_day + (week - 1) * 7;
                let max_day = days_in_month(year, month);
                if week == 5 && day > max_day {
                    day -= 7;
                }
                days_from_civil(i64::from(year), i64::from(month), i64::from(day))
            }
            Self::JulianOneBased(n) => {
                let mut doy = i64::from(n - 1);
                if is_leap_year(year) && n >= 60 {
                    doy += 1;
                }
                days_from_civil(i64::from(year), 1, 1) + doy
            }
            Self::JulianZeroBased(n) => days_from_civil(i64::from(year), 1, 1) + i64::from(n),
        }
    }
}

#[cfg(any(unix, test))]
impl PosixTzRule {
    #[cfg(unix)]
    pub(crate) const fn fixed(offset_secs: i64) -> Self {
        Self {
            std_offset: offset_secs,
            dst: None,
        }
    }

    /// Parses an RFC 8536 §3.3 POSIX TZ string (`std offset[dst[offset],start[/time],end[/time]]`).
    pub(crate) fn parse(spec: &str) -> Option<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return None;
        }
        let rest = parse_posix_tz_name(trimmed)?;
        let (std_offset, rest) = parse_posix_utc_offset(rest)?;
        if rest.is_empty() {
            return Some(Self {
                std_offset,
                dst: None,
            });
        }
        let rest = parse_posix_tz_name(rest)?;
        let (dst_offset, rest) = if rest.starts_with(',') {
            (std_offset.checked_add(3_600)?, rest)
        } else {
            parse_posix_utc_offset(rest)?
        };
        let rest = rest.strip_prefix(',')?;
        let (start, rest) = parse_posix_transition(rest)?;
        let rest = rest.strip_prefix(',')?;
        let (end, rest) = parse_posix_transition(rest)?;
        if !rest.is_empty() {
            return None;
        }
        Some(Self {
            std_offset,
            dst: Some(PosixDstRule {
                dst_offset,
                start,
                end,
            }),
        })
    }

    /// Evaluates the local east-positive UTC offset in seconds at `utc_secs`.
    pub(crate) fn offset_secs_at(&self, utc_secs: i64) -> i64 {
        let Some(dst) = &self.dst else {
            return self.std_offset;
        };
        let approx_year =
            civil_from_days(utc_secs.saturating_add(self.std_offset).div_euclid(86_400)).0 as i32;

        // Handle RFC 8536 §3.3.1 permanent-DST rules (e.g. `0/0,J365/25`) where DST spans the
        // entire calendar year without returning to standard time.
        let start_y = transition_utc(&dst.start, approx_year, self.std_offset);
        let end_y = transition_utc(&dst.end, approx_year, dst.dst_offset);
        if start_y <= end_y && end_y.saturating_sub(start_y) >= 364 * 86_400 {
            return dst.dst_offset;
        }

        // Evaluate transitions across [approx_year - 1, approx_year, approx_year + 1] to handle
        // Northern Hemisphere, Southern Hemisphere, negative DST, year boundaries, and ±167h times.
        let mut events = [(0_i64, 0_i64); 6];
        let mut idx = 0;
        for year in [approx_year - 1, approx_year, approx_year + 1] {
            events[idx] = (
                transition_utc(&dst.start, year, self.std_offset),
                dst.dst_offset,
            );
            events[idx + 1] = (
                transition_utc(&dst.end, year, dst.dst_offset),
                self.std_offset,
            );
            idx += 2;
        }
        events.sort_by_key(|&(ts, _)| ts);

        let pos = events.partition_point(|&(ts, _)| ts <= utc_secs);
        if pos == 0 {
            self.std_offset
        } else {
            events[pos - 1].1
        }
    }
}

#[cfg(any(unix, test))]
fn transition_utc(transition: &PosixTransition, year: i32, active_offset_before: i64) -> i64 {
    transition
        .date
        .day_index_for_year(year)
        .saturating_mul(86_400)
        .saturating_add(transition.time_secs)
        .saturating_sub(active_offset_before)
}

#[cfg(any(unix, test))]
fn parse_posix_tz_name(input: &str) -> Option<&str> {
    if let Some(after_lt) = input.strip_prefix('<') {
        let close_idx = after_lt.find('>')?;
        let name = &after_lt[..close_idx];
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-'))
        {
            return None;
        }
        return Some(&after_lt[close_idx + 1..]);
    }
    let len = input
        .bytes()
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    if len < 3 {
        return None;
    }
    Some(&input[len..])
}

#[cfg(any(unix, test))]
fn parse_unsigned_digits(input: &str, max_digits: usize) -> Option<(u32, &str)> {
    let len = input
        .bytes()
        .take(max_digits)
        .take_while(|b| b.is_ascii_digit())
        .count();
    if len == 0 {
        return None;
    }
    let val = input[..len].parse::<u32>().ok()?;
    Some((val, &input[len..]))
}

#[cfg(any(unix, test))]
fn parse_hms_magnitude(input: &str, max_hours: u32, max_hour_digits: usize) -> Option<(i64, &str)> {
    let (hours, mut rest) = parse_unsigned_digits(input, max_hour_digits)?;
    let mut mins = 0_u32;
    let mut secs = 0_u32;
    if let Some(after_colon) = rest.strip_prefix(':') {
        let (m, next) = parse_unsigned_digits(after_colon, 2)?;
        mins = m;
        rest = next;
        if let Some(after_second_colon) = rest.strip_prefix(':') {
            let (s, next2) = parse_unsigned_digits(after_second_colon, 2)?;
            secs = s;
            rest = next2;
        }
    }
    if hours > max_hours || mins >= 60 || secs >= 60 {
        return None;
    }
    let total = i64::from(hours) * 3_600 + i64::from(mins) * 60 + i64::from(secs);
    Some((total, rest))
}

/// Parses a POSIX west-positive UTC offset `[+|-]hh[:mm[:ss]]` and returns east-positive seconds.
#[cfg(any(unix, test))]
fn parse_posix_utc_offset(input: &str) -> Option<(i64, &str)> {
    let (east_sign, digits) = if let Some(rest) = input.strip_prefix('+') {
        (-1_i64, rest)
    } else if let Some(rest) = input.strip_prefix('-') {
        (1_i64, rest)
    } else {
        (-1_i64, input)
    };
    let (magnitude, rest) = parse_hms_magnitude(digits, 24, 2)?;
    Some((east_sign * magnitude, rest))
}

/// Parses an RFC 8536 §3.3.1 transition clock time `[+|-]hh[:mm[:ss]]` (hours in `-167..=167`).
#[cfg(any(unix, test))]
fn parse_posix_transition_time(input: &str) -> Option<(i64, &str)> {
    let (sign, digits) = if let Some(rest) = input.strip_prefix('+') {
        (1_i64, rest)
    } else if let Some(rest) = input.strip_prefix('-') {
        (-1_i64, rest)
    } else {
        (1_i64, input)
    };
    let (magnitude, rest) = parse_hms_magnitude(digits, 167, 3)?;
    Some((sign * magnitude, rest))
}

#[cfg(any(unix, test))]
fn parse_posix_transition(input: &str) -> Option<(PosixTransition, &str)> {
    let (date, rest) = if let Some(after_m) = input.strip_prefix('M') {
        let (month, rest) = parse_unsigned_digits(after_m, 2)?;
        let rest = rest.strip_prefix('.')?;
        let (week, rest) = parse_unsigned_digits(rest, 1)?;
        let rest = rest.strip_prefix('.')?;
        let (weekday, rest) = parse_unsigned_digits(rest, 1)?;
        if !(1..=12).contains(&month) || !(1..=5).contains(&week) || weekday > 6 {
            return None;
        }
        (
            PosixDateRule::MonthWeekDay {
                month,
                week,
                weekday: weekday as u8,
            },
            rest,
        )
    } else if let Some(after_j) = input.strip_prefix('J') {
        let (day, rest) = parse_unsigned_digits(after_j, 3)?;
        if !(1..=365).contains(&day) {
            return None;
        }
        (PosixDateRule::JulianOneBased(day), rest)
    } else {
        let (day, rest) = parse_unsigned_digits(input, 3)?;
        if day > 365 {
            return None;
        }
        (PosixDateRule::JulianZeroBased(day), rest)
    };

    let (time_secs, rest) = if let Some(after_slash) = rest.strip_prefix('/') {
        parse_posix_transition_time(after_slash)?
    } else {
        (2 * 3_600, rest)
    };
    Some((PosixTransition { date, time_secs }, rest))
}

/// Precomputed DST/offset transition table parsed from TZif or constructed for tests.
#[cfg(any(unix, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TzTransitions {
    /// Sorted `(utc_transition_timestamp_secs, offset_secs_after)` pairs.
    pub(crate) transitions: Vec<(i64, i64)>,
    /// Offset applied strictly before `transitions[0]` (or always when `transitions` & `footer` are empty).
    pub(crate) initial_offset: i64,
    /// Optional RFC 8536 §3.3 POSIX TZ footer rule evaluated for timestamps `>= transitions.last()`
    /// (or all timestamps when `transitions` is empty).
    pub(crate) footer: Option<PosixTzRule>,
}

#[cfg(any(unix, test))]
impl TzTransitions {
    pub(crate) fn offset_secs_at(&self, utc_secs: i64) -> i64 {
        if self.transitions.is_empty() {
            return self
                .footer
                .as_ref()
                .map_or(self.initial_offset, |rule| rule.offset_secs_at(utc_secs));
        }
        let idx = self
            .transitions
            .partition_point(|&(transition_ts, _)| transition_ts <= utc_secs);
        if idx == 0 {
            self.initial_offset
        } else if idx == self.transitions.len() {
            if let Some(footer) = &self.footer {
                footer.offset_secs_at(utc_secs)
            } else {
                self.transitions[idx - 1].1
            }
        } else {
            self.transitions[idx - 1].1
        }
    }
}

/// Timezone strategy for Smart Clipboard calendar boundaries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum LocalTimezone {
    /// Real host OS local timezone, queried per boundary timestamp so DST transitions
    /// (23h spring-forward and 25h fall-back days) are exact.
    #[default]
    System,
    /// Fixed UTC offset override in seconds (e.g. `8 * 3600` for UTC+8 deterministic tests).
    FixedOffset(i64),
    /// Deterministic DST transition table for cross-platform unit tests.
    #[cfg(test)]
    CustomTransitions(Arc<TzTransitions>),
}

impl LocalTimezone {
    /// Returns the local UTC offset in seconds (east-positive) at `utc_secs`.
    pub(crate) fn offset_secs_at(&self, utc_secs: i64) -> i64 {
        match self {
            Self::FixedOffset(secs) => *secs,
            #[cfg(test)]
            Self::CustomTransitions(table) => table.offset_secs_at(utc_secs),
            Self::System => system_local_offset_secs_at(utc_secs),
        }
    }
}

fn system_local_offset_secs_at(utc_secs: i64) -> i64 {
    if let Ok(od) = OffsetDateTime::from_unix_timestamp(utc_secs)
        && let Ok(offset) = UtcOffset::local_offset_at(od)
    {
        return i64::from(offset.whole_seconds());
    }
    #[cfg(unix)]
    if let Some(offset) = unix_tzif_offset_secs_at(utc_secs) {
        return offset;
    }
    UtcOffset::current_local_offset()
        .map(|offset| i64::from(offset.whole_seconds()))
        .unwrap_or(0)
}

#[cfg(unix)]
const UNIX_TZ_REVALIDATE_TTL: Duration = Duration::from_secs(30);

#[cfg(unix)]
#[derive(Clone)]
struct CachedUnixTz {
    tz_env: Option<String>,
    file_path: Option<PathBuf>,
    file_len: u64,
    file_mtime: Option<SystemTime>,
    checked_at: Instant,
    table: Arc<TzTransitions>,
}

#[cfg(unix)]
static UNIX_TZ_CACHE: Mutex<Option<CachedUnixTz>> = Mutex::new(None);

#[cfg(unix)]
enum UnixTzSource {
    Rule(PosixTzRule),
    File(PathBuf),
}

#[cfg(unix)]
fn unix_tzif_offset_secs_at(utc_secs: i64) -> Option<i64> {
    let tz_env = std::env::var("TZ").ok();

    // Fast path: serve directly from UNIX_TZ_CACHE with zero `stat()` syscalls while `TZ`
    // matches and the 30s monotonic TTL has not expired.
    let stale_cached = {
        let guard = UNIX_TZ_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cached) = guard.as_ref()
            && cached.tz_env == tz_env
        {
            if cached.checked_at.elapsed() < UNIX_TZ_REVALIDATE_TTL {
                return Some(cached.table.offset_secs_at(utc_secs));
            }
            Some(cached.clone())
        } else {
            None
        }
    };

    match resolve_unix_tz_spec(tz_env.as_deref()) {
        UnixTzSource::Rule(rule) => {
            let offset = rule.offset_secs_at(utc_secs);
            let table = Arc::new(TzTransitions {
                transitions: Vec::new(),
                initial_offset: rule.std_offset,
                footer: Some(rule),
            });
            let mut guard = UNIX_TZ_CACHE
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(CachedUnixTz {
                tz_env,
                file_path: None,
                file_len: 0,
                file_mtime: None,
                checked_at: Instant::now(),
                table,
            });
            Some(offset)
        }
        UnixTzSource::File(path) => {
            let meta = fs::metadata(&path).ok();
            let file_len = meta.as_ref().map_or(0, fs::Metadata::len);
            let file_mtime = meta.as_ref().and_then(|m| m.modified().ok());

            if let Some(mut cached) = stale_cached
                && cached.file_path.as_deref() == Some(path.as_path())
                && cached.file_len == file_len
                && cached.file_mtime == file_mtime
            {
                let offset = cached.table.offset_secs_at(utc_secs);
                cached.checked_at = Instant::now();
                let mut guard = UNIX_TZ_CACHE
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *guard = Some(cached);
                return Some(offset);
            }

            let bytes = fs::read(&path).ok()?;
            let table = Arc::new(parse_tzif(&bytes)?);
            let offset = table.offset_secs_at(utc_secs);
            let mut guard = UNIX_TZ_CACHE
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(CachedUnixTz {
                tz_env,
                file_path: Some(path),
                file_len,
                file_mtime,
                checked_at: Instant::now(),
                table,
            });
            Some(offset)
        }
    }
}

#[cfg(unix)]
fn resolve_unix_tz_spec(tz_env: Option<&str>) -> UnixTzSource {
    let Some(raw) = tz_env.map(str::trim).filter(|s| !s.is_empty()) else {
        return UnixTzSource::File(PathBuf::from("/etc/localtime"));
    };
    let (force_file, spec) = match raw.strip_prefix(':') {
        Some(stripped) => (true, stripped),
        None => (false, raw),
    };
    if !force_file {
        if spec.eq_ignore_ascii_case("UTC") || spec.eq_ignore_ascii_case("GMT") {
            return UnixTzSource::Rule(PosixTzRule::fixed(0));
        }
        if let Some(rule) = PosixTzRule::parse(spec) {
            return UnixTzSource::Rule(rule);
        }
    }
    let direct = Path::new(spec);
    if direct.is_absolute() && direct.is_file() {
        return UnixTzSource::File(direct.to_path_buf());
    }
    for base in [
        "/var/db/timezone/zoneinfo",
        "/usr/share/zoneinfo",
        "/etc/zoneinfo",
    ] {
        let candidate = Path::new(base).join(spec);
        if candidate.is_file() {
            return UnixTzSource::File(candidate);
        }
    }
    if spec.eq_ignore_ascii_case("UTC") || spec.eq_ignore_ascii_case("GMT") {
        return UnixTzSource::Rule(PosixTzRule::fixed(0));
    }
    UnixTzSource::File(PathBuf::from("/etc/localtime"))
}

/// Pure safe Rust RFC 8536 TZif v1/v2/v3 parser returning exact transition timestamps,
/// UTC offsets, and optional §3.3 trailing POSIX TZ footer rule.
#[cfg(any(unix, test))]
pub(crate) fn parse_tzif(bytes: &[u8]) -> Option<TzTransitions> {
    if bytes.len() < 44 || &bytes[0..4] != b"TZif" {
        return None;
    }
    let version = bytes[4];
    let v1_hdr = parse_tzif_header(bytes, 0)?;
    if version >= b'2' {
        let v1_end = 44usize
            .checked_add(v1_hdr.timecnt.checked_mul(5)?)?
            .checked_add(v1_hdr.typecnt.checked_mul(6)?)?
            .checked_add(v1_hdr.charcnt)?
            .checked_add(v1_hdr.leapcnt.checked_mul(8)?)?
            .checked_add(v1_hdr.isstdcnt)?
            .checked_add(v1_hdr.isutcnt)?;
        if v1_end + 44 <= bytes.len() && &bytes[v1_end..v1_end + 4] == b"TZif" {
            let v2_hdr = parse_tzif_header(bytes, v1_end)?;
            return parse_tzif_body(bytes, v1_end + 44, v2_hdr, true);
        }
    }
    parse_tzif_body(bytes, 44, v1_hdr, false)
}

#[cfg(any(unix, test))]
#[derive(Clone, Copy)]
struct TzifHeader {
    isutcnt: usize,
    isstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

#[cfg(any(unix, test))]
fn parse_tzif_header(bytes: &[u8], offset: usize) -> Option<TzifHeader> {
    let slice = bytes.get(offset..offset + 44)?;
    if &slice[0..4] != b"TZif" {
        return None;
    }
    let read_u32 = |pos: usize| -> usize {
        u32::from_be_bytes([slice[pos], slice[pos + 1], slice[pos + 2], slice[pos + 3]]) as usize
    };
    Some(TzifHeader {
        isutcnt: read_u32(20),
        isstdcnt: read_u32(24),
        leapcnt: read_u32(28),
        timecnt: read_u32(32),
        typecnt: read_u32(36),
        charcnt: read_u32(40),
    })
}

#[cfg(any(unix, test))]
fn parse_tzif_body(
    bytes: &[u8],
    body_start: usize,
    hdr: TzifHeader,
    is_64bit: bool,
) -> Option<TzTransitions> {
    if hdr.typecnt == 0 || hdr.timecnt > 100_000 || hdr.typecnt > 10_000 {
        return None;
    }
    let time_width = if is_64bit { 8 } else { 4 };
    let times_len = hdr.timecnt.checked_mul(time_width)?;
    let types_idx_start = body_start.checked_add(times_len)?;
    let ttinfo_start = types_idx_start.checked_add(hdr.timecnt)?;
    let ttinfo_len = hdr.typecnt.checked_mul(6)?;
    let ttinfo_end = ttinfo_start.checked_add(ttinfo_len)?;
    if ttinfo_end > bytes.len() {
        return None;
    }

    let mut type_offsets = Vec::with_capacity(hdr.typecnt);
    let mut first_std_offset = None;
    for idx in 0..hdr.typecnt {
        let base = ttinfo_start + idx * 6;
        let utoff = i32::from_be_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]);
        let isdst = bytes[base + 4];
        let offset_secs = i64::from(utoff);
        if isdst == 0 && first_std_offset.is_none() {
            first_std_offset = Some(offset_secs);
        }
        type_offsets.push(offset_secs);
    }

    let mut transitions = Vec::with_capacity(hdr.timecnt);
    for idx in 0..hdr.timecnt {
        let t_pos = body_start + idx * time_width;
        let ts = if is_64bit {
            i64::from_be_bytes([
                bytes[t_pos],
                bytes[t_pos + 1],
                bytes[t_pos + 2],
                bytes[t_pos + 3],
                bytes[t_pos + 4],
                bytes[t_pos + 5],
                bytes[t_pos + 6],
                bytes[t_pos + 7],
            ])
        } else {
            i64::from(i32::from_be_bytes([
                bytes[t_pos],
                bytes[t_pos + 1],
                bytes[t_pos + 2],
                bytes[t_pos + 3],
            ]))
        };
        let type_idx = usize::from(bytes[types_idx_start + idx]);
        let offset = *type_offsets.get(type_idx)?;
        transitions.push((ts, offset));
    }

    let footer = if is_64bit {
        let v2_body_end = ttinfo_end
            .checked_add(hdr.charcnt)?
            .checked_add(hdr.leapcnt.checked_mul(12)?)?
            .checked_add(hdr.isstdcnt)?
            .checked_add(hdr.isutcnt)?;
        bytes.get(v2_body_end..).and_then(parse_tzif_footer)
    } else {
        None
    };

    let initial_offset = first_std_offset
        .or_else(|| type_offsets.first().copied())
        .unwrap_or(0);
    Some(TzTransitions {
        transitions,
        initial_offset,
        footer,
    })
}

/// Parses an RFC 8536 §3.3 trailing `\n<POSIX-TZ>\n` footer slice.
#[cfg(any(unix, test))]
fn parse_tzif_footer(tail: &[u8]) -> Option<PosixTzRule> {
    let after_first_nl = tail.strip_prefix(b"\n")?;
    let end_nl = after_first_nl.iter().position(|&b| b == b'\n')?;
    let raw = &after_first_nl[..end_nl];
    if raw.is_empty() {
        return None;
    }
    let footer_str = std::str::from_utf8(raw).ok()?;
    PosixTzRule::parse(footer_str)
}

pub(crate) fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

pub(crate) fn days_in_month(year: i32, month: u32) -> u32 {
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
        _ => 0,
    }
}

/// Returns the weekday of the 1st of `(year, month)` as `0 = Sunday .. 6 = Saturday`.
pub(crate) fn first_weekday_of_month(year: i32, month: u32) -> u8 {
    let Ok(time_month) = Month::try_from(u8::try_from(month).unwrap_or(0)) else {
        return 0;
    };
    Date::from_calendar_date(year, time_month, 1)
        .map(|date| date.weekday().number_days_from_sunday())
        .unwrap_or(0)
}

pub(crate) fn parse_iso_calendar_day(raw: &str) -> Option<(i32, u32, u32)> {
    let mut parts = raw.split('-');
    let year_str = parts.next()?;
    let month_str = parts.next()?;
    let day_str = parts.next()?;
    if parts.next().is_some() || year_str.len() != 4 || month_str.len() != 2 || day_str.len() != 2 {
        return None;
    }
    let year: i32 = year_str.parse().ok()?;
    let month: u32 = month_str.parse().ok()?;
    let day: u32 = day_str.parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return None;
    }
    Some((year, month, day))
}

pub(crate) fn civil_from_days(days: i64) -> (i64, i64, i64) {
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

pub(crate) fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Converts a UTC unix timestamp into local `(year, month, day)` under `tz`.
pub(crate) fn local_ymd_at(utc_secs: u64, tz: &LocalTimezone) -> (i32, u32, u32) {
    let utc_i64 = i64::try_from(utc_secs).unwrap_or(i64::MAX / 2);
    let offset = tz.offset_secs_at(utc_i64);
    let local_secs = utc_i64.saturating_add(offset);
    let (y, m, d) = civil_from_days(local_secs.div_euclid(86_400));
    (y as i32, m as u32, d as u32)
}

/// Computes the exact UTC unix timestamp for local midnight `00:00:00` of `(year, month, day)`
/// under `tz`, querying the real offset at the boundary so DST spring-forward (23h) and
/// fall-back (25h) intervals `[local_midnight(day), local_midnight(day + 1))` are exact.
pub(crate) fn local_midnight_utc(year: i32, month: u32, day: u32, tz: &LocalTimezone) -> u64 {
    let naive_midnight =
        days_from_civil(i64::from(year), i64::from(month), i64::from(day)).saturating_mul(86_400);
    let mut candidate = naive_midnight.saturating_sub(tz.offset_secs_at(naive_midnight));
    for _ in 0..2 {
        let offset = tz.offset_secs_at(candidate);
        let refined = naive_midnight.saturating_sub(offset);
        if refined == candidate {
            break;
        }
        candidate = refined;
    }
    u64::try_from(candidate).unwrap_or(0)
}

/// Computes the exact UTC half-open interval `[start_midnight_utc, end_midnight_utc)`
/// spanning `[start_day_index, end_day_index_exclusive)` in local calendar time under `tz`.
pub(crate) fn local_day_range_utc(
    start_day_index: i64,
    end_day_index_exclusive: i64,
    tz: &LocalTimezone,
) -> (u64, u64) {
    let (sy, sm, sd) = civil_from_days(start_day_index);
    let (ey, em, ed) = civil_from_days(end_day_index_exclusive);
    (
        local_midnight_utc(sy as i32, sm as u32, sd as u32, tz),
        local_midnight_utc(ey as i32, em as u32, ed as u32, tz),
    )
}

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
