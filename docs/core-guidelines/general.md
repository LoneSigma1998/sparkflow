# Core Guidelines — General Engineering & Evolution (`G.1–G.8`)

### G.1 One Authoritative Owner Per Concept
Every schema, SQLite DDL, protocol enum, and security validator has exactly one owning module. Other modules depend on or invoke the owner; never duplicate table definitions or hand-roll parallel serializers.

### G.2 Explicit Resolution at Boundaries
Validate and resolve defaults explicitly at parser, config, IPC, archive, and wire boundaries. Never bury hidden fallback defaults inside core execution loops.

### G.3 Encode Recurring Rules as Automated Gates (Ratchet Discipline)
Humans and AI agents forget rules. Whenever a review or incident exposes a mechanically checkable defect class, add an automated lint/gate script (`tools/lint/` or `tools/check-workspace-bounds/`) with a shrink-only legacy ratchet list so new violations fail immediately.

### G.4 Verify the World, Not Self-Reports
Tests must assert observable external state (files on disk, SQLite rows, audit hash-chain verification, process exit/cleanup, real deserialization of protocol types), never merely log output or untyped `serde_json::Value` checks.

### G.5 Negative Controls Are Mandatory
Every security, quota, migration, or validation rule requires at least one negative-control test proving a deliberately invalid or malicious input is rejected through the real public entry point.

### G.6 Honest, Cold-Path Benchmarks Only
Performance assertions must measure realistic cold inputs (mixed CJK/ASCII/deep paths via `tools/fixture-generator`) in `--release` builds. Never claim microsecond latency from pre-computed exact-match shortcuts that bypass the real search path.

### G.7 No Unbounded Growth in Long-Lived Processes
Every cache, queue, worker pool, stream buffer, and SQLite page cache in resident processes (`sparkflow-bar`, `sparkflow-helper`, `sparkflow-wasm-host`) must have an explicit numeric upper bound and deterministic eviction or backpressure.

### G.8 Keep Documentation Current-State and Budgeted
Update owning docs in the same commit that changes public behavior or paths. Never leave manual status annotations (`implemented!`, `PROGRESS.md`) in prose; track unshipped work in `docs/decisions/proposed/` and move it to `implemented/` when shipped.
