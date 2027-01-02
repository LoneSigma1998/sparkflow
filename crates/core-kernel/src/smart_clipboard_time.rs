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
};
use time::{Date, Month, OffsetDateTime, UtcOffset};

/// Precomputed DST/offset transition table parsed from TZif or constructed for tests.
#[cfg(any(unix, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TzTransitions {
    /// Sorted `(utc_transition_timestamp_secs, offset_secs_after)` pairs.
    pub(crate) transitions: Vec<(i64, i64)>,
    /// Offset applied strictly before `transitions[0]` (or always when `transitions` is empty).
    pub(crate) initial_offset: i64,
}

#[cfg(any(unix, test))]
impl TzTransitions {
    pub(crate) fn offset_secs_at(&self, utc_secs: i64) -> i64 {
        if self.transitions.is_empty() {
            return self.initial_offset;
        }
        let idx = self
            .transitions
            .partition_point(|&(transition_ts, _)| transition_ts <= utc_secs);
        if idx == 0 {
            self.initial_offset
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
#[derive(Clone)]
struct CachedUnixTz {
    tz_env: Option<String>,
    file_path: Option<PathBuf>,
    file_len: u64,
    file_mtime: Option<SystemTime>,
    table: Arc<TzTransitions>,
}

#[cfg(unix)]
static UNIX_TZ_CACHE: Mutex<Option<CachedUnixTz>> = Mutex::new(None);

#[cfg(unix)]
fn unix_tzif_offset_secs_at(utc_secs: i64) -> Option<i64> {
    let tz_env = std::env::var("TZ").ok();
    let (file_path, fixed_override) = resolve_unix_tz_spec(tz_env.as_deref());
    if let Some(fixed) = fixed_override {
        return Some(fixed);
    }

    let path = file_path.unwrap_or_else(|| PathBuf::from("/etc/localtime"));
    let meta = fs::metadata(&path).ok();
    let file_len = meta.as_ref().map_or(0, fs::Metadata::len);
    let file_mtime = meta.as_ref().and_then(|m| m.modified().ok());

    {
        let guard = UNIX_TZ_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cached) = guard.as_ref()
            && cached.tz_env == tz_env
            && cached.file_path.as_deref() == Some(path.as_path())
            && cached.file_len == file_len
            && cached.file_mtime == file_mtime
        {
            return Some(cached.table.offset_secs_at(utc_secs));
        }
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
        table,
    });
    Some(offset)
}

#[cfg(unix)]
fn resolve_unix_tz_spec(tz_env: Option<&str>) -> (Option<PathBuf>, Option<i64>) {
    let Some(raw) = tz_env.map(str::trim).filter(|s| !s.is_empty()) else {
        return (Some(PathBuf::from("/etc/localtime")), None);
    };
    let spec = raw.strip_prefix(':').unwrap_or(raw);
    if spec.eq_ignore_ascii_case("UTC") || spec.eq_ignore_ascii_case("GMT") {
        return (None, Some(0));
    }
    if let Some(fixed) = parse_simple_posix_utc_offset(spec) {
        return (None, Some(fixed));
    }
    let direct = Path::new(spec);
    if direct.is_absolute() && direct.is_file() {
        return (Some(direct.to_path_buf()), None);
    }
    for base in [
        "/var/db/timezone/zoneinfo",
        "/usr/share/zoneinfo",
        "/etc/zoneinfo",
    ] {
        let candidate = Path::new(base).join(spec);
        if candidate.is_file() {
            return (Some(candidate), None);
        }
    }
    (Some(PathBuf::from("/etc/localtime")), None)
}

/// Parses simple fixed-offset POSIX TZ strings like `UTC+0`, `UTC-8`, `GMT+5:30`,
/// remembering that POSIX signs are west-positive (`UTC-8` means east +8h!).
#[cfg(unix)]
fn parse_simple_posix_utc_offset(spec: &str) -> Option<i64> {
    let rest = spec
        .strip_prefix("UTC")
        .or_else(|| spec.strip_prefix("GMT"))?;
    if rest.is_empty() {
        return Some(0);
    }
    let (sign, digits) = if let Some(r) = rest.strip_prefix('+') {
        (-1_i64, r)
    } else if let Some(r) = rest.strip_prefix('-') {
        (1_i64, r)
    } else {
        (-1_i64, rest)
    };
    let mut parts = digits.split(':');
    let hours: i64 = parts.next()?.parse().ok()?;
    let mins: i64 = parts.next().map_or(Ok(0), str::parse).ok()?;
    let secs: i64 = parts.next().map_or(Ok(0), str::parse).ok()?;
    if parts.next().is_some()
        || !(0..=24).contains(&hours)
        || !(0..60).contains(&mins)
        || !(0..60).contains(&secs)
    {
        return None;
    }
    Some(sign * (hours * 3_600 + mins * 60 + secs))
}

/// Pure safe Rust RFC 8536 TZif v1/v2/v3 parser returning exact transition timestamps
/// and UTC offsets.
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
    for idx in 0..hdr.typecnt {
        let base = ttinfo_start + idx * 6;
        let utoff = i32::from_be_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]);
        type_offsets.push(i64::from(utoff));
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

    let initial_offset = type_offsets.first().copied().unwrap_or(0);
    Some(TzTransitions {
        transitions,
        initial_offset,
    })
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
