---
name: sparkflow-pre-push-checks
description: Select the narrowest high-signal local verification commands for a Sparkflow diff before committing or merging, without skipping required gates or blindly running unrelated suites.
---

# Sparkflow Pre-Push Checks

1. Inspect changed files first (`git status --short` and `git diff --stat`).
2. Run targeted checks matching every changed surface:
   - **Any Rust crate (`crates/*`, `tools/alfred-importer`, `tools/fixture-generator`)**:
     - `cargo fmt --all -- --check`
     - `cargo clippy -p <crate> --all-targets -- -D warnings`
     - `cargo test -p <crate>`
   - **`protocols/*` or `crates/*-protocol`**:
     - `node tools/lint/protocol-check.mjs`
     - Real parser checks (`protoc`, `wit-parser`, typed conformance tests)
   - **`crates/core-search` or hot-path ranking**:
     - Run `--release` realistic mixed-CJK cold benchmark (never trust exact-table microsecond shortcuts)
   - **Any governance script, `AGENTS.md`, `docs/decisions/`, or `Cargo.toml`**:
     - `node tools/lint/run-all.mjs`
     - `node --test tools/check-workspace-bounds/*.test.mjs tools/lint/*.test.mjs`
   - **Dependency changes (`Cargo.toml` / `Cargo.lock` / `deny.toml`)**:
     - `cargo deny check` (if installed) + `cargo test --workspace`
3. Report ONLY commands actually executed after your final edit, with exact pass/fail counts and measured numbers.
