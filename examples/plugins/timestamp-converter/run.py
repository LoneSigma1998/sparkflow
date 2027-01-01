#!/usr/bin/env python3
"""Sparkflow starter Alfred Script Filter v2 plugin: Timestamp Converter."""

from datetime import datetime, timezone
import json
import math
import sys


def parse_input(raw):
    text = raw.strip()
    if not text or text.lower() == "now":
        return datetime.now(timezone.utc), "Current time"

    # Numeric Unix timestamp (seconds, milliseconds, or microseconds)
    try:
        numeric = float(text)
    except ValueError:
        numeric = None

    if numeric is not None:
        if not math.isfinite(numeric):
            raise ValueError("Timestamp must be a finite number")
        magnitude = abs(numeric)
        if magnitude >= 1e14:
            seconds = numeric / 1_000_000.0
            source = "Unix microseconds"
        elif magnitude >= 1e11:
            seconds = numeric / 1_000.0
            source = "Unix milliseconds"
        else:
            seconds = numeric
            source = "Unix seconds"
        return datetime.fromtimestamp(seconds, tz=timezone.utc), source

    # ISO-8601 date/time string (compatible with Python 3.9+ where 'Z' is not accepted directly)
    normalized = text
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    if " " in normalized and "T" not in normalized:
        normalized = normalized.replace(" ", "T", 1)

    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
        source = "ISO-8601 (assumed UTC)"
    else:
        dt = dt.astimezone(timezone.utc)
        source = "ISO-8601"
    return dt, source


def format_iso_utc(dt_utc):
    ms = dt_utc.microsecond // 1000
    if ms:
        return dt_utc.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"
    return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def format_iso_local(dt_local):
    ms = dt_local.microsecond // 1000
    if ms:
        base = dt_local.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}"
    else:
        base = dt_local.strftime("%Y-%m-%dT%H:%M:%S")
    offset = dt_local.strftime("%z")
    if len(offset) == 5:
        offset = offset[:3] + ":" + offset[3:]
    return base + offset


def build_item(uid, title, subtitle, value, fmt_name, source, unix_sec, unix_ms, iso_utc, iso_local):
    return {
        "uid": uid,
        "title": title,
        "subtitle": subtitle,
        "arg": value,
        "autocomplete": value,
        "valid": True,
        "text": {
            "copy": value,
            "largetype": f"{value}\nUTC: {iso_utc}\nLocal: {iso_local}",
        },
        "mods": {
            "cmd": {
                "subtitle": f"⌘Enter: copy ISO-8601 UTC ({iso_utc})",
                "arg": iso_utc,
                "valid": True,
                "variables": {"format": "iso_utc"},
            },
            "alt": {
                "subtitle": f"⌥Enter: copy Unix milliseconds ({unix_ms})",
                "arg": unix_ms,
                "valid": True,
                "variables": {"format": "unix_ms"},
            },
            "ctrl": {
                "subtitle": f"⌃Enter: copy Unix seconds ({unix_sec})",
                "arg": unix_sec,
                "valid": True,
                "variables": {"format": "unix_sec"},
            },
        },
        "variables": {
            "format": fmt_name,
            "source": source,
        },
    }


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raw_query = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else ""
    try:
        dt_utc, source = parse_input(raw_query)
    except (ValueError, OverflowError, OSError) as exc:
        payload = {
            "items": [
                {
                    "uid": "starter.timestamp.invalid",
                    "title": f"Unsupported timestamp: {raw_query.strip()}",
                    "subtitle": f"{exc} · Try: ts now | ts 1700000000 | ts 2026-01-01T00:00:00Z",
                    "autocomplete": "now",
                    "valid": False,
                    "text": {
                        "copy": raw_query.strip(),
                        "largetype": f"Unsupported timestamp: {raw_query.strip()}\n{exc}",
                    },
                    "mods": {
                        "cmd": {
                            "subtitle": "⌘Enter: copy example ISO-8601 UTC",
                            "arg": "2026-01-01T00:00:00Z",
                            "valid": True,
                        },
                        "alt": {
                            "subtitle": "⌥Enter: copy example Unix milliseconds",
                            "arg": "1767225600000",
                            "valid": True,
                        },
                    },
                }
            ],
            "variables": {"plugin": "starter.timestamp", "error": "invalid_input"},
        }
        print(json.dumps(payload, ensure_ascii=False))
        return

    epoch_seconds = dt_utc.timestamp()
    unix_sec = str(int(math.floor(epoch_seconds)))
    unix_ms = str(int(round(epoch_seconds * 1000.0)))
    iso_utc = format_iso_utc(dt_utc)
    dt_local = dt_utc.astimezone()
    iso_local = format_iso_local(dt_local)
    tz_name = dt_local.tzname() or "Local"

    payload = {
        "items": [
            build_item(
                "starter.timestamp.seconds",
                unix_sec,
                f"Unix seconds ({source}) · Enter copy · ⌘ ISO UTC · ⌥ ms",
                unix_sec,
                "unix_sec",
                source,
                unix_sec,
                unix_ms,
                iso_utc,
                iso_local,
            ),
            build_item(
                "starter.timestamp.milliseconds",
                unix_ms,
                f"Unix milliseconds ({source}) · Enter copy · ⌘ ISO UTC · ⌥ ms",
                unix_ms,
                "unix_ms",
                source,
                unix_sec,
                unix_ms,
                iso_utc,
                iso_local,
            ),
            build_item(
                "starter.timestamp.iso-utc",
                iso_utc,
                f"ISO-8601 UTC ({source}) · Enter copy · ⌘ ISO UTC · ⌥ ms",
                iso_utc,
                "iso_utc",
                source,
                unix_sec,
                unix_ms,
                iso_utc,
                iso_local,
            ),
            build_item(
                "starter.timestamp.local",
                iso_local,
                f"Local time ({tz_name}, {source}) · Enter copy · ⌘ ISO UTC · ⌥ ms",
                iso_local,
                "iso_local",
                source,
                unix_sec,
                unix_ms,
                iso_utc,
                iso_local,
            ),
        ],
        "variables": {
            "plugin": "starter.timestamp",
            "source": source,
            "unix_sec": unix_sec,
            "unix_ms": unix_ms,
            "iso_utc": iso_utc,
        },
    }
    print(json.dumps(payload, ensure_ascii=False))


if __name__ == "__main__":
    main()
