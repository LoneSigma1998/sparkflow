# AGENTS.md — Rust Core & Protocol Crates (`crates/`)

Read `docs/core-guidelines/README.md` and the relevant pages of `docs/defensive-patterns/` before changing any crate under `crates/`.

## Standing Rules

- **Strict dependency boundaries**: `crates/core-*` must never depend on `apps/*`, UI shells, or concrete plugins; `crates/ui-protocol` must stay pure (zero IO, SQLite, network, or OS window crates); `crates/platform-*` must never depend on `sparkflow-studio`.
- **Workspace inheritance**: every crate uses `version.workspace = true`, `edition.workspace = true`, `license.workspace = true`, and `rust-version.workspace = true`, and prefers `[workspace.dependencies]` to prevent duplicate crate versions.
- **Fail-closed contracts**: all protocol/config/persisted structs carry `#[serde(deny_unknown_fields)]` (or explicit unknown-field rejection); schema migrations are strictly adjacent-step (`vN -> vN+1`) and reject future versions.
- **Hot-path discipline**: zero global locks on search read paths (single `ArcSwap<SearchIndexSnapshot>`), zero per-candidate heap clones inside 50k scan loops, bounded worker pools, bounded caches, and SQLite total page cache `<= 8 MiB` across all 4 databases.
- **Verification**: every changed crate must pass `cargo fmt --all -- --check`, `cargo clippy -p <crate> --all-targets -- -D warnings`, and `cargo test -p <crate>` (including negative controls proving invalid/malicious inputs fail through the real entry point).
