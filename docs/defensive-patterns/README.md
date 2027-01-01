# Sparkflow Defensive Patterns

Review-time defect checklists indexed by artifact, adapted from DeepSeek Harness `docs/defensive-patterns/`.

Every reviewer (human or AI, including Gemini Carbon) **MUST** read the relevant checklist below BEFORE reading a diff. When a review or postmortem uncovers a new bug class, add it here AND encode any mechanically checkable part as a G.3 lint/gate.

## Pages

- [general.md](general.md) — Hot-path latency, RCU snapshots, concurrency, Top-K data structures, SQLite memory/locking budgets, benchmarks, and native macOS/Windows shell pitfalls.
- [protocols-and-security.md](protocols-and-security.md) — Fail-closed parsing, Capability Broker grants, token replay, archive/TOML/SQL injection, audit hash chains, and E2EE sync concurrency.
