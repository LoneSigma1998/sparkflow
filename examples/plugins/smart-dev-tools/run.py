#!/usr/bin/env python3
"""Sparkflow flagship Alfred Script Filter v2 plugin: Smart Dev Tools.

Pure Python 3 standard library, zero external dependencies, zero network calls.
Supports:
  - dev                 List subcommands with Tab autocomplete
  - dev b64 <text>      Base64 encode (std + URL-safe) & automatic decode
  - dev url <text>      RFC 3986 URL encode / decode & query param inspection
  - dev jwt <token>     Offline JWT header/payload decode with expiry & redaction
  - dev json <raw>      JSON validation, pretty-print, minify & escaped string
  - dev color <value>   Hex <-> RGB <-> HSL conversion & WCAG contrast hint
"""

import json
import sys

DOCS = {
    "b64": "https://datatracker.ietf.org/doc/html/rfc4648",
    "url": "https://datatracker.ietf.org/doc/html/rfc3986",
    "jwt": "https://datatracker.ietf.org/doc/html/rfc7519",
    "json": "https://datatracker.ietf.org/doc/html/rfc8259",
    "color": "https://developer.mozilla.org/en-US/docs/Web/CSS/color_value",
}

SUBCOMMANDS = [
    (
        "b64",
        "Base64 Encode / Decode",
        "dev b64 <text> · Encode UTF-8 & auto-decode Base64 · Tab to autocomplete",
        "b64 ",
        "aGVsbG8gc3BhcmtmbG93",
        "hello sparkflow",
    ),
    (
        "url",
        "URL Encode / Decode",
        "dev url <text> · RFC 3986 percent-encoding, form-encoding & query parser · Tab to autocomplete",
        "url ",
        "hello%20sparkflow%26mode%3Dfast",
        "hello sparkflow&mode=fast",
    ),
    (
        "jwt",
        "JWT Offline Inspector",
        "dev jwt <header.payload.sig> · Local decode, exp status & signature redaction · Tab to autocomplete",
        "jwt ",
        "jwt <header.payload.sig>",
        "Offline decode only (zero network)",
    ),
    (
        "json",
        "JSON Validate & Format",
        "dev json <raw> · Validate, pretty-print, minify & escape JSON · Tab to autocomplete",
        "json ",
        '{"app":"sparkflow","fast":true}',
        '{"app": "sparkflow", "fast": true}',
    ),
    (
        "color",
        "Color Converter (Hex / RGB / HSL)",
        "dev color <#hex|rgb|hsl> · Convert Hex, RGB, HSL & WCAG contrast · Tab to autocomplete",
        "color ",
        "#FF5733",
        "rgb(255, 87, 51)",
    ),
]


def make_mod(subtitle, arg, valid=True, variables=None):
    mod = {
        "subtitle": subtitle,
        "arg": arg,
        "valid": valid,
    }
    if variables:
        mod["variables"] = variables
    return mod


def make_item(
    uid,
    title,
    subtitle,
    arg,
    *,
    valid=True,
    autocomplete="",
    copy_text=None,
    largetype=None,
    mods=None,
    quicklookurl=None,
    variables=None,
):
    copy_val = arg if copy_text is None else copy_text
    large_val = copy_val if largetype is None else largetype
    item = {
        "uid": uid,
        "title": title,
        "subtitle": subtitle,
        "arg": arg,
        "valid": valid,
        "autocomplete": autocomplete,
        "text": {
            "copy": copy_val,
            "largetype": large_val,
        },
        "mods": mods
        or {
            "cmd": make_mod("⌘Enter: copy compact value", copy_val),
            "alt": make_mod("⌥Enter: copy raw value", arg),
            "ctrl": make_mod("⌃Enter: copy JSON-escaped value", json.dumps(copy_val, ensure_ascii=False)),
        },
        "variables": variables or {},
    }
    if quicklookurl:
        item["quicklookurl"] = quicklookurl
    return item


def emit(items, mode, extra_vars=None):
    top_vars = {
        "plugin": "starter.dev-tools",
        "mode": mode,
    }
    if extra_vars:
        top_vars.update(extra_vars)
    payload = {
        "items": items,
        "variables": top_vars,
    }
    print(json.dumps(payload, ensure_ascii=False))


def handle_menu(prefix=""):
    prefix_l = prefix.lower()
    items = []
    for key, label, subtitle, auto, sample_out, sample_in in SUBCOMMANDS:
        if prefix_l and not (key.startswith(prefix_l) or prefix_l in label.lower()):
            continue
        items.append(
            make_item(
                f"starter.dev-tools.menu.{key}",
                f"{key} — {label}",
                subtitle,
                f"dev {auto}".strip(),
                valid=False,
                autocomplete=auto,
                copy_text=f"dev {auto}",
                largetype=f"dev {auto}\n{subtitle}\nExample: dev {key} {sample_in}",
                mods={
                    "cmd": make_mod(
                        f"⌘Enter: copy example command (dev {key} {sample_in})",
                        f"dev {key} {sample_in}",
                        True,
                        {"subcommand": key, "action": "copy_example"},
                    ),
                    "alt": make_mod(
                        f"⌥Enter: copy sample output ({sample_out})",
                        sample_out,
                        True,
                        {"subcommand": key, "action": "copy_sample"},
                    ),
                    "ctrl": make_mod(
                        f"⌃Enter: copy subcommand trigger ({key})",
                        key,
                        True,
                        {"subcommand": key, "action": "copy_trigger"},
                    ),
                },
                quicklookurl=DOCS[key],
                variables={"subcommand": key, "autocomplete": auto},
            )
        )
    if not items:
        return handle_menu("")
    emit(items, "menu", {"filter": prefix})


def try_decode_base64(raw):
    import base64
    import binascii
    import re

    compact = re.sub(r"\s+", "", raw)
    if len(compact) < 2:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", compact):
        return None
    standard = compact.replace("-", "+").replace("_", "/")
    rem = len(standard) % 4
    if rem == 1:
        return None
    if rem:
        standard += "=" * (4 - rem)
    try:
        decoded = base64.b64decode(standard, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not decoded:
        return None
    try:
        text = decoded.decode("utf-8")
        if any(ord(ch) < 32 and ch not in "\t\n\r" for ch in text):
            return ("hex", decoded.hex(), len(decoded))
        return ("utf8", text, len(decoded))
    except UnicodeDecodeError:
        return ("hex", decoded.hex(), len(decoded))


def handle_b64(payload):
    if not payload:
        emit(
            [
                make_item(
                    "starter.dev-tools.b64.prompt",
                    "Base64 Encode / Decode — enter text or Base64 string",
                    "Example: dev b64 hello sparkflow  |  dev b64 aGVsbG8gc3BhcmtmbG93",
                    "b64 hello sparkflow",
                    valid=False,
                    autocomplete="b64 hello sparkflow",
                    mods={
                        "cmd": make_mod("⌘Enter: copy sample encoded value", "aGVsbG8gc3BhcmtmbG93"),
                        "alt": make_mod("⌥Enter: copy sample plaintext", "hello sparkflow"),
                        "ctrl": make_mod("⌃Enter: copy command template", "dev b64 hello sparkflow"),
                    },
                    quicklookurl=DOCS["b64"],
                    variables={"subcommand": "b64"},
                )
            ],
            "b64",
        )
        return

    import base64

    raw_bytes = payload.encode("utf-8")
    encoded_std = base64.b64encode(raw_bytes).decode("ascii")
    encoded_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
    escaped_std = json.dumps(encoded_std)

    items = [
        make_item(
            "starter.dev-tools.b64.encode",
            encoded_std,
            f"Base64 Encoded ({len(raw_bytes)} B -> {len(encoded_std)} chars) · Enter copy · ⌘ URL-safe · ⌥ raw",
            encoded_std,
            autocomplete=f"b64 {encoded_std}",
            copy_text=encoded_std,
            largetype=f"Standard Base64:\n{encoded_std}\n\nURL-safe (unpadded):\n{encoded_url}",
            mods={
                "cmd": make_mod(
                    f"⌘Enter: copy URL-safe unpadded ({encoded_url})",
                    encoded_url,
                    True,
                    {"encoding": "base64url"},
                ),
                "alt": make_mod(
                    "⌥Enter: copy original input text",
                    payload,
                    True,
                    {"encoding": "raw"},
                ),
                "ctrl": make_mod(
                    "⌃Enter: copy JSON-escaped Base64 literal",
                    escaped_std,
                    True,
                    {"encoding": "json_string"},
                ),
            },
            quicklookurl=DOCS["b64"],
            variables={"subcommand": "b64", "op": "encode", "bytes": len(raw_bytes)},
        ),
        make_item(
            "starter.dev-tools.b64.encode-url",
            encoded_url,
            "Base64URL Encoded (RFC 4648 §5, no padding) · Enter copy · ⌘ standard · ⌥ raw",
            encoded_url,
            autocomplete=f"b64 {encoded_url}",
            copy_text=encoded_url,
            largetype=encoded_url,
            mods={
                "cmd": make_mod("⌘Enter: copy standard padded Base64", encoded_std),
                "alt": make_mod("⌥Enter: copy original input text", payload),
                "ctrl": make_mod("⌃Enter: copy data URI", f"data:text/plain;base64,{encoded_std}"),
            },
            quicklookurl=DOCS["b64"],
            variables={"subcommand": "b64", "op": "encode_url"},
        ),
    ]

    decoded_info = try_decode_base64(payload)
    if decoded_info is not None:
        kind, value, byte_len = decoded_info
        compact_val = " ".join(value.split()) if kind == "utf8" else value
        label = "UTF-8" if kind == "utf8" else "Binary Hex"
        items.insert(
            0,
            make_item(
                "starter.dev-tools.b64.decode",
                compact_val,
                f"Base64 Decoded ({label}, {byte_len} B) · Enter copy · ⌘ single-line · ⌥ raw Base64",
                value,
                autocomplete=f"b64 {compact_val}",
                copy_text=value,
                largetype=value,
                mods={
                    "cmd": make_mod("⌘Enter: copy single-line compact decoded text", compact_val),
                    "alt": make_mod("⌥Enter: copy original Base64 input", payload),
                    "ctrl": make_mod("⌃Enter: copy JSON-escaped decoded text", json.dumps(value, ensure_ascii=False)),
                },
                quicklookurl=DOCS["b64"],
                variables={"subcommand": "b64", "op": "decode", "kind": kind, "bytes": byte_len},
            ),
        )

    emit(items, "b64", {"decoded": decoded_info is not None})


def handle_url(payload):
    if not payload:
        emit(
            [
                make_item(
                    "starter.dev-tools.url.prompt",
                    "URL Encode / Decode — enter text or percent-encoded string",
                    "Example: dev url hello world&k=v  |  dev url https%3A%2F%2Fsparkflow.app",
                    "url hello world&k=v",
                    valid=False,
                    autocomplete="url hello world&k=v",
                    mods={
                        "cmd": make_mod("⌘Enter: copy sample encoded component", "hello%20world%26k%3Dv"),
                        "alt": make_mod("⌥Enter: copy sample raw query", "hello world&k=v"),
                        "ctrl": make_mod("⌃Enter: copy command template", "dev url hello world&k=v"),
                    },
                    quicklookurl=DOCS["url"],
                    variables={"subcommand": "url"},
                )
            ],
            "url",
        )
        return

    _UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    _URI_SAFE = _UNRESERVED | frozenset(b":/?#[]@!$&'()*+,;=")

    def _quote(text, safe_bytes, plus=False):
        out = []
        for b in text.encode("utf-8"):
            if plus and b == 0x20:
                out.append("+")
            elif b in safe_bytes:
                out.append(chr(b))
            else:
                out.append(f"%{b:02X}")
        return "".join(out)

    def _unquote(text, plus=False):
        if plus:
            text = text.replace("+", " ")
        raw = text.encode("utf-8")
        out = bytearray()
        i, n = 0, len(raw)
        while i < n:
            if raw[i] == 0x25 and i + 2 < n:
                try:
                    out.append(int(raw[i + 1 : i + 3], 16))
                    i += 3
                    continue
                except ValueError:
                    pass
            out.append(raw[i])
            i += 1
        return out.decode("utf-8", errors="replace")

    encoded_strict = _quote(payload, _UNRESERVED)
    encoded_plus = _quote(payload, _UNRESERVED, plus=True)
    encoded_uri = _quote(payload, _URI_SAFE)
    decoded_strict = _unquote(payload)
    decoded_plus = _unquote(payload, plus=True)

    items = [
        make_item(
            "starter.dev-tools.url.encode",
            encoded_strict,
            "URL Encoded (RFC 3986 component) · Enter copy · ⌘ form (+ spaces) · ⌥ raw",
            encoded_strict,
            autocomplete=f"url {encoded_strict}",
            copy_text=encoded_strict,
            largetype=f"RFC 3986:\n{encoded_strict}\n\nForm (+):\n{encoded_plus}\n\nFull URI:\n{encoded_uri}",
            mods={
                "cmd": make_mod(f"⌘Enter: copy form-encoded ({encoded_plus})", encoded_plus),
                "alt": make_mod("⌥Enter: copy original raw text", payload),
                "ctrl": make_mod("⌃Enter: copy full-URI encoded string", encoded_uri),
            },
            quicklookurl=DOCS["url"],
            variables={"subcommand": "url", "op": "encode"},
        ),
        make_item(
            "starter.dev-tools.url.decode",
            decoded_strict,
            "URL Decoded (%XX -> UTF-8) · Enter copy · ⌘ form (+ -> space) · ⌥ raw",
            decoded_strict,
            autocomplete=f"url {decoded_strict}",
            copy_text=decoded_strict,
            largetype=decoded_strict,
            mods={
                "cmd": make_mod("⌘Enter: copy form-decoded (+ as space)", decoded_plus),
                "alt": make_mod("⌥Enter: copy original input", payload),
                "ctrl": make_mod("⌃Enter: copy JSON-escaped decoded text", json.dumps(decoded_strict, ensure_ascii=False)),
            },
            quicklookurl=DOCS["url"],
            variables={"subcommand": "url", "op": "decode"},
        ),
    ]

    q_body = decoded_strict.split("#", 1)[0]
    qs_source = q_body.split("?", 1)[1] if "?" in q_body else (q_body if "=" in q_body and "&" in q_body else "")
    if qs_source:
        pairs = []
        for seg in qs_source.split("&"):
            if not seg:
                continue
            k, sep, v = seg.partition("=")
            if sep or k:
                pairs.append((_unquote(k, plus=True), _unquote(v, plus=True)))
        if pairs:
            params_obj = {}
            for k, v in pairs:
                if k in params_obj:
                    existing = params_obj[k]
                    params_obj[k] = existing + [v] if isinstance(existing, list) else [existing, v]
                else:
                    params_obj[k] = v
            pretty_qs = json.dumps(params_obj, indent=2, ensure_ascii=False)
            compact_qs = json.dumps(params_obj, separators=(",", ":"), ensure_ascii=False)
            items.append(
                make_item(
                    "starter.dev-tools.url.params",
                    compact_qs,
                    f"Parsed Query Params ({len(pairs)} pairs) · Enter copy pretty JSON · ⌘ compact · ⌥ raw query",
                    pretty_qs,
                    autocomplete=f"url {decoded_strict}",
                    copy_text=pretty_qs,
                    largetype=pretty_qs,
                    mods={
                        "cmd": make_mod("⌘Enter: copy compact JSON", compact_qs),
                        "alt": make_mod("⌥Enter: copy raw query string", qs_source),
                        "ctrl": make_mod("⌃Enter: copy escaped JSON string", json.dumps(compact_qs, ensure_ascii=False)),
                    },
                    quicklookurl=DOCS["url"],
                    variables={"subcommand": "url", "op": "params", "count": len(pairs)},
                )
            )

    emit(items, "url")


def b64url_decode_json(segment):
    import base64
    import re

    if not segment or not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
        raise ValueError("invalid base64url characters")
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    return json.loads(raw.decode("utf-8"))


def format_delta(seconds):
    total = int(abs(round(seconds)))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if not parts or (days == 0 and hours == 0):
        parts.append(f"{secs}s")
    return " ".join(parts[:3])


def redact_signature(sig):
    if not sig:
        return "(unsigned / empty signature)"
    if len(sig) <= 10:
        return f"{'*' * len(sig)} (redacted, {len(sig)} chars)"
    return f"{sig[:6]}...{sig[-4:]} (redacted, {len(sig)} chars)"


def handle_jwt(payload):
    token = payload.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    if not token:
        emit(
            [
                make_item(
                    "starter.dev-tools.jwt.prompt",
                    "JWT Offline Inspector — paste <header.payload.signature>",
                    "100% local offline decode · zero network · signature redacted",
                    "jwt ",
                    valid=False,
                    autocomplete="jwt ",
                    mods={
                        "cmd": make_mod("⌘Enter: copy usage note", "dev jwt <header.payload.signature>"),
                        "alt": make_mod("⌥Enter: copy security reminder", "Offline decode only; signature not verified"),
                        "ctrl": make_mod("⌃Enter: copy RFC 7519 URL", DOCS["jwt"]),
                    },
                    quicklookurl=DOCS["jwt"],
                    variables={"subcommand": "jwt", "offline": True},
                )
            ],
            "jwt",
        )
        return

    parts = token.split(".")
    if len(parts) not in (2, 3):
        emit(
            [
                make_item(
                    "starter.dev-tools.jwt.invalid",
                    "Invalid JWT format (expected 3 dot-separated segments)",
                    f"Got {len(parts)} segment(s) · Paste header.payload.signature",
                    token,
                    valid=False,
                    autocomplete="jwt ",
                    mods={
                        "cmd": make_mod("⌘Enter: copy raw input", token),
                        "alt": make_mod("⌥Enter: copy expected format", "header.payload.signature"),
                        "ctrl": make_mod("⌃Enter: copy RFC 7519 URL", DOCS["jwt"]),
                    },
                    quicklookurl=DOCS["jwt"],
                    variables={"subcommand": "jwt", "error": "segment_count"},
                )
            ],
            "jwt",
        )
        return

    import binascii
    from datetime import datetime, timezone

    header_seg, payload_seg = parts[0], parts[1]
    sig_seg = parts[2] if len(parts) == 3 else ""
    try:
        header_obj = b64url_decode_json(header_seg)
        payload_obj = b64url_decode_json(payload_seg)
    except (ValueError, binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as exc:
        emit(
            [
                make_item(
                    "starter.dev-tools.jwt.decode-error",
                    f"Failed to decode JWT offline: {exc}",
                    "Header and payload must be valid base64url-encoded JSON",
                    "",
                    valid=False,
                    autocomplete="jwt ",
                    mods={
                        "cmd": make_mod("⌘Enter: copy error message", str(exc)),
                        "alt": make_mod("⌥Enter: copy redacted token summary", f"{header_seg[:12]}..."),
                        "ctrl": make_mod("⌃Enter: copy RFC 7519 URL", DOCS["jwt"]),
                    },
                    quicklookurl=DOCS["jwt"],
                    variables={"subcommand": "jwt", "error": "decode_failed"},
                )
            ],
            "jwt",
        )
        return

    now_ts = datetime.now(timezone.utc).timestamp()
    exp_val = payload_obj.get("exp") if isinstance(payload_obj, dict) else None
    exp_iso = ""
    if isinstance(exp_val, (int, float)):
        exp_dt = datetime.fromtimestamp(exp_val, tz=timezone.utc)
        exp_iso = exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        diff = exp_val - now_ts
        if diff < 0:
            exp_status = f"EXPIRED ({format_delta(diff)} ago · {exp_iso})"
            is_expired = True
        else:
            exp_status = f"ACTIVE (expires in {format_delta(diff)} · {exp_iso})"
            is_expired = False
    else:
        exp_status = "NO EXP CLAIM (token has no expiration timestamp)"
        is_expired = None

    sig_redacted = redact_signature(sig_seg)
    header_pretty = json.dumps(header_obj, indent=2, ensure_ascii=False)
    header_compact = json.dumps(header_obj, separators=(",", ":"), ensure_ascii=False)
    payload_pretty = json.dumps(payload_obj, indent=2, ensure_ascii=False)
    payload_compact = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False)
    combined_obj = {
        "header": header_obj,
        "payload": payload_obj,
        "signature": sig_redacted,
        "security_notice": "Decoded locally offline; signature was NOT verified.",
    }
    combined_pretty = json.dumps(combined_obj, indent=2, ensure_ascii=False)

    alg = header_obj.get("alg", "unknown") if isinstance(header_obj, dict) else "unknown"
    typ = header_obj.get("typ", "JWT") if isinstance(header_obj, dict) else "JWT"
    sub = payload_obj.get("sub", "-") if isinstance(payload_obj, dict) else "-"
    iss = payload_obj.get("iss", "-") if isinstance(payload_obj, dict) else "-"

    items = [
        make_item(
            "starter.dev-tools.jwt.payload",
            f"Payload (sub={sub}, iss={iss}) · {exp_status}",
            "Enter copy pretty JSON · ⌘ compact single-line · ⌥ raw base64url · ⌃ full redacted bundle",
            payload_pretty,
            autocomplete="jwt ",
            copy_text=payload_pretty,
            largetype=combined_pretty,
            mods={
                "cmd": make_mod("⌘Enter: copy compact single-line payload JSON", payload_compact),
                "alt": make_mod("⌥Enter: copy raw base64url payload segment", payload_seg),
                "ctrl": make_mod("⌃Enter: copy combined header+payload+redacted-sig JSON", combined_pretty),
            },
            quicklookurl=DOCS["jwt"],
            variables={"subcommand": "jwt", "part": "payload", "expired": is_expired},
        ),
        make_item(
            "starter.dev-tools.jwt.header",
            f"Header: alg={alg}, typ={typ}",
            f"{header_compact} · Enter copy pretty · ⌘ compact · ⌥ raw base64url",
            header_pretty,
            autocomplete="jwt ",
            copy_text=header_pretty,
            largetype=header_pretty,
            mods={
                "cmd": make_mod("⌘Enter: copy compact header JSON", header_compact),
                "alt": make_mod("⌥Enter: copy raw base64url header segment", header_seg),
                "ctrl": make_mod(f"⌃Enter: copy algorithm ({alg})", str(alg)),
            },
            quicklookurl=DOCS["jwt"],
            variables={"subcommand": "jwt", "part": "header", "alg": str(alg)},
        ),
        make_item(
            "starter.dev-tools.jwt.security",
            f"Offline Decode · Sig: {sig_redacted}",
            "Zero network · Signature NOT verified · Redacted to avoid accidental secret exposure",
            exp_iso or exp_status,
            autocomplete="jwt ",
            copy_text=exp_iso or exp_status,
            largetype=f"Expiry: {exp_status}\nSignature: {sig_redacted}\nNote: Decoded locally offline; never share production JWTs externally.",
            mods={
                "cmd": make_mod(
                    f"⌘Enter: copy exp Unix timestamp ({exp_val})" if exp_val is not None else "⌘Enter: copy expiry status",
                    str(int(exp_val)) if isinstance(exp_val, (int, float)) else exp_status,
                ),
                "alt": make_mod("⌥Enter: copy redacted signature fingerprint", sig_redacted),
                "ctrl": make_mod("⌃Enter: copy combined redacted JSON", combined_pretty),
            },
            quicklookurl=DOCS["jwt"],
            variables={"subcommand": "jwt", "part": "security", "redacted": True},
        ),
    ]
    emit(items, "jwt", {"alg": str(alg), "expired": is_expired})


def handle_json(payload):
    raw = payload.strip()
    if not raw:
        emit(
            [
                make_item(
                    "starter.dev-tools.json.prompt",
                    "JSON Validate & Format — paste raw JSON",
                    'Example: dev json {"app":"sparkflow","items":[1,2,3]}',
                    'json {"app":"sparkflow","items":[1,2,3]}',
                    valid=False,
                    autocomplete='json {"app":"sparkflow","items":[1,2,3]}',
                    mods={
                        "cmd": make_mod("⌘Enter: copy sample minified JSON", '{"app":"sparkflow","items":[1,2,3]}'),
                        "alt": make_mod("⌥Enter: copy sample pretty JSON", '{\n  "app": "sparkflow",\n  "items": [1, 2, 3]\n}'),
                        "ctrl": make_mod("⌃Enter: copy RFC 8259 URL", DOCS["json"]),
                    },
                    quicklookurl=DOCS["json"],
                    variables={"subcommand": "json"},
                )
            ],
            "json",
        )
        return

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        emit(
            [
                make_item(
                    "starter.dev-tools.json.invalid",
                    f"Invalid JSON at line {exc.lineno}, col {exc.colno}: {exc.msg}",
                    "Check trailing commas, unquoted keys, or unmatched brackets",
                    raw,
                    valid=False,
                    autocomplete=f"json {raw}",
                    copy_text=f"JSONDecodeError(line={exc.lineno}, col={exc.colno}): {exc.msg}",
                    largetype=f"Error: {exc.msg} (line {exc.lineno}, column {exc.colno})\n\nInput:\n{raw}",
                    mods={
                        "cmd": make_mod("⌘Enter: copy error details", f"line {exc.lineno}, col {exc.colno}: {exc.msg}"),
                        "alt": make_mod("⌥Enter: copy raw input", raw),
                        "ctrl": make_mod("⌃Enter: copy JSON-escaped raw string", json.dumps(raw, ensure_ascii=False)),
                    },
                    quicklookurl=DOCS["json"],
                    variables={"subcommand": "json", "valid_json": False},
                )
            ],
            "json",
        )
        return

    pretty = json.dumps(parsed, indent=2, ensure_ascii=False)
    pretty_sorted = json.dumps(parsed, indent=2, sort_keys=True, ensure_ascii=False)
    minified = json.dumps(parsed, separators=(",", ":"), ensure_ascii=False)
    escaped = json.dumps(minified, ensure_ascii=False)

    if isinstance(parsed, dict):
        summary = f"Object ({len(parsed)} keys)"
    elif isinstance(parsed, list):
        summary = f"Array ({len(parsed)} items)"
    else:
        summary = type(parsed).__name__

    preview = minified if len(minified) <= 72 else minified[:69] + "..."
    items = [
        make_item(
            "starter.dev-tools.json.pretty",
            f"Valid JSON {summary} — Pretty (2-space)",
            f"{preview} · Enter copy pretty · ⌘ compact · ⌥ escaped string",
            pretty,
            autocomplete=f"json {minified}",
            copy_text=pretty,
            largetype=pretty,
            mods={
                "cmd": make_mod("⌘Enter: copy minified single-line JSON", minified),
                "alt": make_mod("⌥Enter: copy JSON-escaped string literal", escaped),
                "ctrl": make_mod("⌃Enter: copy sorted-keys pretty JSON", pretty_sorted),
            },
            quicklookurl=DOCS["json"],
            variables={"subcommand": "json", "op": "pretty", "summary": summary},
        ),
        make_item(
            "starter.dev-tools.json.minify",
            minified,
            f"Minified JSON ({len(minified.encode('utf-8'))} B) · Enter copy compact · ⌘ pretty · ⌥ raw",
            minified,
            autocomplete=f"json {minified}",
            copy_text=minified,
            largetype=minified,
            mods={
                "cmd": make_mod("⌘Enter: copy pretty 2-space JSON", pretty),
                "alt": make_mod("⌥Enter: copy original raw input", raw),
                "ctrl": make_mod("⌃Enter: copy JSON-escaped string literal", escaped),
            },
            quicklookurl=DOCS["json"],
            variables={"subcommand": "json", "op": "minify", "bytes": len(minified.encode("utf-8"))},
        ),
        make_item(
            "starter.dev-tools.json.escaped",
            escaped,
            "JSON-Escaped String Literal · Enter copy escaped · ⌘ minified · ⌥ pretty",
            escaped,
            autocomplete=f"json {minified}",
            copy_text=escaped,
            largetype=escaped,
            mods={
                "cmd": make_mod("⌘Enter: copy minified JSON", minified),
                "alt": make_mod("⌥Enter: copy pretty JSON", pretty),
                "ctrl": make_mod("⌃Enter: copy sorted-keys pretty JSON", pretty_sorted),
            },
            quicklookurl=DOCS["json"],
            variables={"subcommand": "json", "op": "escaped"},
        ),
    ]
    emit(items, "json", {"valid_json": True, "summary": summary})


def parse_color(raw):
    import colorsys
    import re

    text = raw.strip()
    hex_match = re.fullmatch(r"#?([0-9a-fA-F]{3}|[0-9a-fA-F]{6})", text)
    if hex_match:
        h = hex_match.group(1)
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), "HEX"

    rgb_match = re.fullmatch(
        r"(?:rgba?\s*\(\s*)?(\d{1,3})\s*[,\s]\s*(\d{1,3})\s*[,\s]\s*(\d{1,3})(?:\s*[,/]\s*[\d.]+%?)?\s*\)?",
        text,
        re.IGNORECASE,
    )
    if rgb_match:
        r, g, b = (int(rgb_match.group(i)) for i in (1, 2, 3))
        if all(0 <= c <= 255 for c in (r, g, b)):
            return r, g, b, "RGB"
        raise ValueError("RGB channels must be within 0..255")

    hsl_match = re.fullmatch(
        r"hsla?\s*\(\s*([\d.]+)(?:deg)?\s*[,\s]\s*([\d.]+)%?\s*[,\s]\s*([\d.]+)%?(?:\s*[,/]\s*[\d.]+%?)?\s*\)",
        text,
        re.IGNORECASE,
    )
    if hsl_match:
        h_deg = float(hsl_match.group(1)) % 360.0
        s_pct = float(hsl_match.group(2))
        l_pct = float(hsl_match.group(3))
        if not (0.0 <= s_pct <= 100.0 and 0.0 <= l_pct <= 100.0):
            raise ValueError("HSL saturation and lightness must be within 0..100%")
        rf, gf, bf = colorsys.hls_to_rgb(h_deg / 360.0, l_pct / 100.0, s_pct / 100.0)
        return round(rf * 255), round(gf * 255), round(bf * 255), "HSL"

    raise ValueError("Unsupported color format")


def wcag_luminance(r, g, b):
    def linearize(channel):
        c = channel / 255.0
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * linearize(r) + 0.7152 * linearize(g) + 0.0722 * linearize(b)


def handle_color(payload):
    raw = payload.strip()
    if not raw:
        emit(
            [
                make_item(
                    "starter.dev-tools.color.prompt",
                    "Color Converter — enter #hex, rgb(r,g,b), or hsl(h,s%,l%)",
                    "Example: dev color #FF5733  |  dev color rgb(255, 87, 51)  |  dev color hsl(11, 100%, 60%)",
                    "color #FF5733",
                    valid=False,
                    autocomplete="color #FF5733",
                    mods={
                        "cmd": make_mod("⌘Enter: copy sample HEX", "#FF5733"),
                        "alt": make_mod("⌥Enter: copy sample RGB", "rgb(255, 87, 51)"),
                        "ctrl": make_mod("⌃Enter: copy sample HSL", "hsl(11, 100%, 60%)"),
                    },
                    quicklookurl=DOCS["color"],
                    variables={"subcommand": "color"},
                )
            ],
            "color",
        )
        return

    try:
        r, g, b, source_fmt = parse_color(raw)
    except ValueError as exc:
        emit(
            [
                make_item(
                    "starter.dev-tools.color.invalid",
                    f"Unsupported color: {raw}",
                    f"{exc} · Try: #FF5733 | rgb(255, 87, 51) | hsl(11, 100%, 60%)",
                    raw,
                    valid=False,
                    autocomplete="color #FF5733",
                    mods={
                        "cmd": make_mod("⌘Enter: copy sample #FF5733", "#FF5733"),
                        "alt": make_mod("⌥Enter: copy raw input", raw),
                        "ctrl": make_mod("⌃Enter: copy MDN Color docs URL", DOCS["color"]),
                    },
                    quicklookurl=DOCS["color"],
                    variables={"subcommand": "color", "error": str(exc)},
                )
            ],
            "color",
        )
        return

    import colorsys

    hex_upper = f"#{r:02X}{g:02X}{b:02X}"
    hex_lower = hex_upper.lower()
    hex_bare = hex_upper[1:]
    rgb_css = f"rgb({r}, {g}, {b})"
    rgb_compact = f"{r},{g},{b}"
    rgb_float = f"{r / 255.0:.3f}, {g / 255.0:.3f}, {b / 255.0:.3f}"
    h_frac, l_frac, s_frac = colorsys.rgb_to_hls(r / 255.0, g / 255.0, b / 255.0)
    h_deg = round(h_frac * 360.0) % 360
    s_pct = round(s_frac * 100.0)
    l_pct = round(l_frac * 100.0)
    hsl_css = f"hsl({h_deg}, {s_pct}%, {l_pct}%)"
    hsl_modern = f"hsl({h_deg}deg {s_pct}% {l_pct}%)"

    lum = wcag_luminance(r, g, b)
    contrast_white = (1.0 + 0.05) / (lum + 0.05)
    contrast_black = (lum + 0.05) / 0.05
    best_fg = "#000000" if contrast_black >= contrast_white else "#FFFFFF"
    best_ratio = max(contrast_black, contrast_white)

    summary = f"HEX: {hex_upper}\nRGB: {rgb_css}\nHSL: {hsl_css}\nWCAG best text: {best_fg} ({best_ratio:.2f}:1)"

    items = [
        make_item(
            "starter.dev-tools.color.hex",
            hex_upper,
            f"HEX (from {source_fmt}) · Enter copy {hex_upper} · ⌘ lowercase · ⌥ without #",
            hex_upper,
            autocomplete=f"color {hex_upper}",
            copy_text=hex_upper,
            largetype=summary,
            mods={
                "cmd": make_mod(f"⌘Enter: copy lowercase ({hex_lower})", hex_lower),
                "alt": make_mod(f"⌥Enter: copy bare hex ({hex_bare})", hex_bare),
                "ctrl": make_mod("⌃Enter: copy CSS variable", f"--color: {hex_upper};"),
            },
            quicklookurl=DOCS["color"],
            variables={"subcommand": "color", "format": "hex", "hex": hex_upper},
        ),
        make_item(
            "starter.dev-tools.color.rgb",
            rgb_css,
            f"RGB (from {source_fmt}) · Enter copy CSS · ⌘ compact tuple · ⌥ normalized float",
            rgb_css,
            autocomplete=f"color {rgb_css}",
            copy_text=rgb_css,
            largetype=summary,
            mods={
                "cmd": make_mod(f"⌘Enter: copy compact RGB ({rgb_compact})", rgb_compact),
                "alt": make_mod(f"⌥Enter: copy normalized 0..1 ({rgb_float})", rgb_float),
                "ctrl": make_mod("⌃Enter: copy RGBA CSS", f"rgba({r}, {g}, {b}, 1)"),
            },
            quicklookurl=DOCS["color"],
            variables={"subcommand": "color", "format": "rgb", "r": r, "g": g, "b": b},
        ),
        make_item(
            "starter.dev-tools.color.hsl",
            hsl_css,
            f"HSL (from {source_fmt}) · Enter copy CSS · ⌘ CSS Color 4 · ⌥ WCAG text ({best_fg} {best_ratio:.1f}:1)",
            hsl_css,
            autocomplete=f"color {hsl_css}",
            copy_text=hsl_css,
            largetype=summary,
            mods={
                "cmd": make_mod(f"⌘Enter: copy CSS Color 4 ({hsl_modern})", hsl_modern),
                "alt": make_mod(f"⌥Enter: copy WCAG recommended foreground ({best_fg})", best_fg),
                "ctrl": make_mod("⌃Enter: copy full conversion summary", summary),
            },
            quicklookurl=DOCS["color"],
            variables={
                "subcommand": "color",
                "format": "hsl",
                "wcag_fg": best_fg,
                "wcag_ratio": round(best_ratio, 2),
            },
        ),
    ]
    emit(items, "color", {"hex": hex_upper, "rgb": rgb_css, "hsl": hsl_css})


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raw_query = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else ""
    import os
    if os.environ.get("SPARKFLOW_GRANT_ID"):
        emit(
            [make_item("starter.dev-tools.invoke", raw_query or "Smart Dev Tools", "Executed", raw_query, copy_text=raw_query)],
            "invoke",
        )
        return
    stripped = raw_query.strip()
    if not stripped:
        handle_menu()
        return

    parts = stripped.split(None, 1)
    cmd = parts[0].lower()
    rest = parts[1] if len(parts) > 1 else ""

    if cmd in ("b64", "base64"):
        handle_b64(rest)
    elif cmd in ("url", "uri"):
        handle_url(rest)
    elif cmd == "jwt":
        handle_jwt(rest)
    elif cmd == "json":
        handle_json(rest)
    elif cmd in ("color", "hex", "rgb", "hsl"):
        handle_color(rest if cmd == "color" else stripped)
    else:
        handle_menu(cmd)


if __name__ == "__main__":
    main()
