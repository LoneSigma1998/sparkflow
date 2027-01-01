---
name: sparkflow-code-review
description: Independent architecture, security, performance, and contract review workflow for Sparkflow changes (used by Gemini Carbon or human reviewers).
---

# Sparkflow Code Review

**Read the requirements BEFORE reading the diff.** Reviewing from memory lets subtle regressions slip through.

1. Read `AGENTS.md` and `docs/defensive-patterns/README.md`, then open every page in `docs/defensive-patterns/` matching the changed paths.
2. Check blocking invariants first (ignore style nits until P0/P1 are covered):
   - **Real execution & negative controls**: Do conformance tests deserialize real production types? Do security/bounds tests prove invalid inputs fail through the real entry point? Do benchmarks test real cold paths?
   - **Process & hot-path boundaries**: Any blocking IO, SQLite, WASM, or unbounded thread spawning on the hot path? Any dual-`ArcSwap` torn reads or inverted Top-K comparators?
   - **Security & privacy**: Capability Broker bypasses, confirmation deadlocks, token replay, unnormalized paths, ZIP/TOML/SQL injection, audit tail truncation, weak KDF/nonce/AAD, or concurrent sync clobbering?
   - **Silent-green gates**: Do lint/CI scripts scan actual paths and fail loudly (no `|| true` masking failures)?
3. Report every finding with exact file path, line range, root cause, concrete fix, and severity (`P0` / `P1` / `P2`).
4. When receiving a review, verify every claim against source code and fix or rebut with evidence — never agree performatively.
