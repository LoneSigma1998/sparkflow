# Defensive Patterns — Protocols, Security, Capability Broker & E2EE Sync

Read before writing or reviewing `protocols/`, `crates/ui-protocol`, `crates/core-protocol`, `crates/core-ir`, `crates/core-capability`, `crates/core-audit`, `crates/core-sync`, `tools/alfred-importer`, or `tools/lint/`.

## 1. Conformance Tests Must Deserialize Real Types

- Never validate `protocols/*/conformance/` or `golden/` files by parsing into untyped `serde_json::Value`. Always deserialize into the production Rust types AND run the production validator.
- Every protocol struct must carry `#[serde(deny_unknown_fields)]` (or an explicit fail-closed decoder) so unknown fields fail closed instead of silently vanishing.
- Schema syntax files (`.proto`, `.wit`, `.schema.json`) must be parsed by real parsers (`protoc`, `wit-parser`, JSON Schema checks) in tests.
- Governance gates (like `protocol-check.mjs`) must assert non-empty discovery on the real repository layout so a typo in a directory path cannot produce a silent green pass.

## 2. Capability Broker & Confirmation Flows

- Confirmation gates must not deadlock: distinguish static install-time auto-allow (low-risk `pure` / single-target non-sensitive `reversible`) from runtime confirmation grants (`AllowOnce`, `SessionTtl`, `ScopedTrust`) that satisfy a pending confirmation without bypassing policy checks.
- Every grant MUST bind `(workflow_hash, capability, normalized_resource_scope)`. Never leave an unbound `grant_allow_once` backdoor or a `SessionTtl` that allows cross-capability escalation.
- `KillSwitch` activation MUST immediately revoke/clear all active grants, not merely toggle a boolean flag.
- Canonical workflow hashes MUST hash only canonicalized workflow logic (`workflow.toml`), NEVER visual layout (`layout.json`).
- Reject unnormalized path segments (`..`, `.`, drive prefixes, null bytes, wildcards) in `ResourceScope`.

## 3. Session Tokens, Archive Quarantine & Serialization Injection

- One-time `SessionToken` types MUST NOT derive `Clone`, `Serialize`, or `Deserialize` with a skipped `consumed` flag; use non-cloneable atomic single-use state (`AtomicBool::compare_exchange`) with explicit expiration checks and fixed-length constant-time comparison.
- Never trust ZIP header `uncompressed_size` or call unbounded `read_to_end` on untrusted archives. Check file metadata before reading and stream-copy with `.take(remaining_budget + 1)` into a dedicated `payload/` subdirectory.
- Never hand-concatenate TOML/JSON/SQL strings with ad-hoc escaping; serialize strongly typed structs via `toml::to_string_pretty` / `serde_json` and validate outputs through the production parser (`core-ir::parse_files`).
- Static security analysis of imported packages must inspect both manifest metadata (`info.plist`) and bundled script files (`.sh`, `.py`, `.js`, `.applescript`, shebang files).

## 4. Audit Hash Chains & Secret Redaction

- Hash chains MUST include monotonic row `id`, verify contiguous `1..=N` ids, and anchor `(last_id, head_hash)` in protected metadata (plus Keychain/DPAPI HMAC hook) so tail deletion or table truncation fails verification and blocks silent append continuation.
- Secret redactors must handle modern prefixed tokens containing hyphens/underscores (`sk-proj-*`, `sk-ant-*`, `sk_live_*`, `github_pat_*`, `xox*-`, JWTs, URL credentials, CLI `--api-key=`) via substring redaction without clobbering numeric counters (`token_count`).

## 5. E2EE Object Sync & Concurrency

- Never derive encryption keys from user recovery passphrases with unsalted single-round SHA-256; use salted `Argon2id` + `HKDF-SHA256` + `XChaCha20Poly1305` (24-byte nonce) with length-prefixed AAD covering all envelope metadata.
- Drive clipboard sync gating from a closed `SyncObjectKind` enum, never a self-reported `is_clipboard: bool`. Refuse clipboard subkey derivation when clipboard sync is disabled.
- Detect concurrent edits with `VersionVector` (non-dominating vectors MUST enter 3-way merge or produce a `Conflict`; scalar version numbers silently clobber concurrent writes).
- Three-way JSON/TOML merge MUST distinguish absent keys (`None`, deleted) from explicit `Some(Value::Null)` so deleted keys are never resurrected as `null`.
- Encode filesystem transport object keys with `URL_SAFE_NO_PAD` Base64 (never standard Base64 containing `/`).
