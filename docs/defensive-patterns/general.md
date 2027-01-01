# Defensive Patterns — General, Concurrency, Performance & Native Shells

Read before writing or reviewing `crates/core-search`, `crates/core-index`, `crates/platform-*`, `apps/sparkflow-bar`, or `spikes/`.

## 1. Benchmarks Must Exercise Real Cold Paths

- Never benchmark against pre-computed exact-match tables when claiming fuzzy/full-scan latency.
- Every latency claim must use realistic mixed CJK/ASCII/deep-path fixtures (e.g., `tools/fixture-generator`) with cold prefix, typo/subsequence fuzzy, and non-matching queries.
- Measure and report p50, p95, and p99 in `--release` mode; do not hide assertions behind unset env flags in performance gates.

## 2. Top-K Heaps & Zero-Clone Hot Loops

- Rust `BinaryHeap` is a **max-heap**. Retaining the Top-K highest scores requires reversing `Ord` (min-heap) so `heap.pop()` evicts the **lowest** score, never the highest.
- Never `.clone()` multi-`String` candidate structs inside the 50k scan loop; store lightweight `(score, index)` tuples in the heap and materialize `SearchItem` only for the final `limit` winners.
- Always write an explicit unit test asserting that when matches exceed `limit`, the highest-scoring item ranks #1 (not evicted).

## 3. Atomic RCU Snapshots & Bounded Concurrency

- Never split coupled index data across two separate `ArcSwap` fields; torn reads between `publish()` and `query()` cause out-of-bounds panics. Bundle all derived lookup structures inside one immutable `SearchIndexSnapshot` behind a single `ArcSwap`.
- Never spawn unbounded `std::thread::spawn` per plugin per keystroke. Use a bounded worker pool/semaphore.
- Always fire `CancellationToken::cancel()` when a 120ms deadline expires, when a newer query `sequence` supersedes an older query, or when the merge handle drops.

## 4. SQLite Memory Budgets, Write Safety & Read Concurrency

- Multiply per-connection `PRAGMA cache_size` by `(number of databases × connections per database)`. Total SQLite page cache across all 4 DBs MUST stay within `<= 8 MiB`.
- Never accept raw SQL strings for `execute_batch` in public write APIs; use parameterized closures/statements inside bounded write queues (`sync_channel`).
- Never hold one global `Mutex` across SQL execution for multiple databases; bucket read connections per database and mark reader connections `SQLITE_OPEN_READ_ONLY` / `PRAGMA query_only = ON`.
- Each SQLite database has exactly one schema/DDL owner (e.g., `core-audit` owns `audit.sqlite`).

## 5. Native macOS / Windows Shell Rules

- On macOS AppKit, `NSWindowCollectionBehavior::CanJoinAllSpaces` and `MoveToActiveSpace` are mutually exclusive and throw an ObjC `NSInvalidArgumentException` (aborting Rust). Use `CanJoinAllSpaces | FullScreenAuxiliary | Transient | IgnoresCycle`.
- Use `NSApplicationActivationPolicy::Accessory` and avoid focus-stealing `app.activate()` for non-activating launcher panels.
- Never `Box::leak` per-item strings in UI/spike loops, and report macOS `phys_footprint` alongside `rss` so OS shared framework clean pages are not confused with private heap usage.
