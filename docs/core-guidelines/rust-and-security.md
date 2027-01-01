# Core Guidelines — Rust Hot Path & Security (`R.1–R.6`, `S.1–S.6`)

## Rust & Concurrency (`R.1–R.6`)

### R.1 No Panic Paths on Production Hot Paths
Avoid `.unwrap()`, `.expect()`, and unchecked slice indexing on untrusted or concurrent inputs. Return typed `thiserror` errors and propagate with `?`.

### R.2 Single Atomic Snapshot for Coupled Read State
Bundle all coupled search/UI index structures inside one immutable `Arc<Snapshot>` behind a single `ArcSwap`. Never publish or load coupled data across two separate `ArcSwap` fields.

### R.3 Bounded Concurrency & Guaranteed Cancellation
Never spawn unbounded `std::thread::spawn` per keystroke or per plugin. Use a bounded worker pool and guarantee `CancellationToken::cancel()` fires on timeout, query supersession, and handle `Drop`.

### R.4 Correct Heap Polarity & Zero-Clone Hot Scans
Use reversed ordering (min-heap) when keeping Top-K highest scores in `BinaryHeap`, and store lightweight `(score, index)` entries during full scans so candidate structs are cloned only for the final `limit` winners.

### R.5 Strict SQLite Memory & Locking Hygiene
Compute total SQLite `cache_size` across `(all databases × all connections)` to stay `<= 8 MiB`. Use bounded parameterized write queues (never raw SQL string concatenation) and per-database read pools with `PRAGMA query_only = ON`.

### R.6 Explicit OS Resource & Lifetime Discipline
On macOS AppKit, never combine mutually exclusive `NSWindowCollectionBehavior` flags (`CanJoinAllSpaces | MoveToActiveSpace`), never `Box::leak` per-item UI strings, and report `phys_footprint` alongside `rss`.

## Protocols, Cryptography & Security (`S.1–S.6`)

### S.1 Fail-Closed Deserialization & Unknown Elements
Attach `#[serde(deny_unknown_fields)]` to all protocol/config/IR structs and fail closed on unknown workflow nodes, capabilities, sync versions, or future SQLite schema versions. `ui.json` unknown components must degrade to an accessible safe `Notice` fallback with untrusted children stripped.

### S.2 Cryptographic Binding & Non-Deadlocking Grants
Every capability grant (`AllowOnce`, `SessionTtl`, `ScopedTrust`) must bind `(canonical_workflow_hash, capability, normalized_resource_scope)`. Workflow hashes must cover canonical workflow logic only — never visual `layout.json`. `KillSwitch` must clear all active grants immediately. Confirmation flows must distinguish static auto-allow from explicit runtime confirmation grants without deadlocking.

### S.3 Non-Replayable Tokens & Validated Paths
One-time session tokens must be non-`Clone`, non-`Serialize`, atomically single-use (`AtomicBool::compare_exchange`), fixed-length constant-time compared, and expiration-checked. Resource paths must reject `..`, `.`, null bytes, drive prefixes, and implicit wildcards.

### S.4 Zero-Trust Streaming Archive & Structured Serialization
Never trust ZIP header sizes or read untrusted archives unboundedly into memory; stream-copy with `.take(remaining_budget + 1)` into an isolated `payload/` directory. Never construct TOML/JSON/SQL by string concatenation; serialize strongly typed structs and validate outputs with the owning parser.

### S.5 Tamper-Evident Audit Chains & Complete Redaction
Audit hash chains must hash monotonic row `id`, verify contiguous `1..=N` ids, and verify persisted `(last_id, head_hash)` anchors to detect tail deletion or truncation. Secret redactors must scrub modern hyphenated tokens, JWTs, URL credentials, and CLI flags without corrupting numeric counters.

### S.6 Modern AEAD, KDF & Concurrent Object Sync
Use salted `Argon2id` for passphrase KDF, `HKDF-SHA256` for subkeys, `XChaCha20Poly1305` (24-byte nonce) with length-prefixed AAD, closed `SyncObjectKind` enums for clipboard gating, `VersionVector` concurrency detection (never scalar overwrite), `Option<&Value>` 3-way merge preserving key deletion, and `URL_SAFE_NO_PAD` Base64 for filesystem keys.
