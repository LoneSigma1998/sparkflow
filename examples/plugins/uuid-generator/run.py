#!/usr/bin/env python3
"""Sparkflow starter declarative workflow script: UUID v4, Short ID, and SHA-256."""

import hashlib
import json
import os
import sys

ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"


def generate_uuid_v4():
    raw = bytearray(os.urandom(16))
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    h = raw.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def generate_short_id(length=12):
    chars = []
    limit = 256 - (256 % len(ALPHABET))
    while len(chars) < length:
        for b in os.urandom(length * 2):
            if b < limit:
                chars.append(ALPHABET[b % len(ALPHABET)])
                if len(chars) == length:
                    break
    return "".join(chars)


def build_item(uid, title, subtitle, value):
    return {
        "uid": uid,
        "title": title,
        "subtitle": subtitle,
        "arg": value,
        "valid": True,
        "text": {
            "copy": value,
            "largetype": value,
        },
    }


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    query = " ".join(sys.argv[1:]).strip() if len(sys.argv) > 1 else ""
    uid_v4 = generate_uuid_v4()
    short_id = generate_short_id(12)
    hash_source = query if query else uid_v4
    sha256_hex = hashlib.sha256(hash_source.encode("utf-8")).hexdigest()
    sha256_subtitle = (
        f"SHA-256 of \"{query}\" · Enter to copy"
        if query
        else "SHA-256 of generated UUID v4 · Enter to copy"
    )

    payload = {
        "items": [
            build_item(
                "starter.uuid-generator.uuid-v4",
                uid_v4,
                "UUID v4 (lowercase, RFC 4122) · Enter to copy",
                uid_v4,
            ),
            build_item(
                "starter.uuid-generator.short-id",
                short_id,
                "Short ID (12-char base36, CSPRNG) · Enter to copy",
                short_id,
            ),
            build_item(
                "starter.uuid-generator.sha256",
                sha256_hex,
                sha256_subtitle,
                sha256_hex,
            ),
        ]
    }
    print(json.dumps(payload, ensure_ascii=False))


if __name__ == "__main__":
    main()
