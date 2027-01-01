# Sparkflow Agent & Engineering Constitution (`AGENTS.md`)

> Single source of truth for humans and AI agents (`CLAUDE.md` symlinks here). Keep concise and within budget (`tools/lint/doc-budgets.json`, ceiling: 1,600 words). Deep rationale belongs in `docs/ENGINEERING_PLAYBOOK.md`, `docs/V1_FULL_PLAN.md`, and `docs/decisions/`.

## 1. Mission & Non-Negotiable Architecture Invariants

Sparkflow is a cross-platform (macOS + Windows), local-first, high-performance workflow runtime and launcher. v1.0 is a **complete, daily-driver product**, never a stripped-down MVP.

1. **Three-tier latency & trust boundary (never mix)**:
   - **Hot Path (`sparkflow-bar` + linked `sparkflow-core`)**: zero IPC inside the trusted bar process; UI reads immutable `Arc<RenderSnapshot>` via RCU swap; UI thread **MUST NEVER** touch SQLite, disk-blocking IO, network, scripts, or WASM.
   - **Warm Path (`sparkflow-wasm-host`, `sparkflow-script-host`, `sparkflow-helper`, local MCP)**: isolated OS processes with hard timeouts (120ms query cap), fuel/memory/output quotas, monotonic query sequence IDs (drop stale results), and crash self-healing.
   - **Cold Path (`sparkflow-studio`, AI authoring, store, E2EE sync)**: on-demand WebView process; closing Studio exits the process so app RSS returns to 0 MB.
2. **Process & crash-domain isolation**:
   - WASM plugins **MUST** execute inside isolated `sparkflow-wasm-host` (macOS Seatbelt / Windows Job Object), never in-process inside `sparkflow-bar`.
   - `sparkflow-studio` communicates with Core only via versioned Protobuf over Unix Domain Socket / Named Pipe with a per-launch one-time session token. **Never expose an unauthenticated localhost HTTP control port.**
3. **UI Shell & Protocol Discipline**:
   - Native thin shell is the production fallback baseline (macOS AppKit `NSPanel` + `NSTextField` + VoiceOver; Windows `windows-rs` + Win32 + Direct2D/DirectWrite + DirectComposition + native Edit/RichEdit + UIA/Narrator — no WinUI 3 / Windows App SDK runtime). GPUI is adopted only if all 7 Gate checks pass.
   - `ui.json` is strictly semantic (10 core + 8 extended = 18 primitives) and Token-only. **Never add generic layout containers, arbitrary grid/CSS/HTML/DOM, or shell-side business state.**
   - Plain Surface rules (`design.md`): search box 38px, icon 18px (`20x20` viewBox, 1.8px stroke), hide `⌘K` on focus, single-line rows by default, zero conflicting keyboard hints across List / Popover-Form / Permission-Confirm modes.
4. **Security, Side Effects & Privacy**:
   - Four-way separation: `Signature != Capability != Entitlement/License != Policy`.
   - Side effects are strictly classified (`pure | reversible | compensable | irreversible`). Batch ops, sensitive data, cross-boundary writes, and all `irreversible` actions (including network writes, data exfiltration, publishing, payment) require explicit runtime confirmation.
   - Scoped trust grants must cryptographically bind: canonical workflow hash + dependency lock + signer + capability params + resource scope + policy version. Session TTL grants forbid implicit wildcards.
   - Four split SQLite WAL databases (`catalog`, `files`, `clipboard`, `audit`) + external Encrypted Blob Store. Never sync raw SQLite files/WAL or secrets; E2EE sync is strictly object-level (`SyncObject`, `EncryptedBlob`, `Manifest`, `VersionVector`).
   - Plugins must never directly read/write Core SQLite, mutate Frecency, draw the bar, or access raw Keychain/DPAPI handles.

## 2. Repository Layout & Dependency Direction

Strict one-way dependency rule (enforced by `tools/check-workspace-bounds`):

```text
apps/*  ──►  crates/core-*  ──►  protocols/*
```

- `protocols/` owns canonical schemas (`workflow-schema`, `ui-schema`, `control-plane.proto`, `plugin.wit`, `sync-schema`), each with `current/`, `historical/`, `migration/`, `conformance/`, `golden/`.
- `crates/core-*` must NEVER depend on `apps/*`, UI shells, or concrete external plugins.
- Platform crates (`platform-macos`, `platform-windows`) must NEVER depend on `sparkflow-studio`.
- External plugins depend only on `plugin-sdk` / `plugin.wit`.
- Track `Cargo.lock` and `pnpm-lock.yaml` in Git for reproducible builds.

## 3. Contract Evolution & G.3 Gate Discipline

- **Protocol & persistence changes**: Never overwrite committed format generations; migrations are strictly adjacent-step (`vN -> vN+1`); plugins are forbidden from registering historical format migrations; unknown fields/events fail closed unless explicitly marked ignorable/fallback.
- **Rule-as-Gate (G.3)**: Whenever a bug or review catches a recurring hazard (unbounded `HashMap`, hot-path blocking IO, bypassing Capability Broker, IME key swallow, unsafe casts), encode it as an automated lint/gate script with a ratchet baseline list instead of relying on human memory.
- **File-size ratchet**: Keep source files focused (target ≤ 1,200 lines; hard cap 1,500 lines for new files; legacy exemptions in `tools/lint/file-size.json` may only shrink).
- **Decisions & Progress (Path-as-Lifecycle)**: Never maintain a centralized `PROGRESS.md` or `INDEX.md` (status text rots and causes merge contention). Track active unshipped milestones/proposals in `docs/decisions/proposed/YYYY-MM-DD-topic.md` (with `## Acceptance criteria` and `## Risks`), move them to `docs/decisions/implemented/` in the same commit that ships them (rewritten in present tense as `## Decision` / `## Consequences`), and follow `.agents/skills/sparkflow-decision-note/SKILL.md`.
- **Core Guidelines, Defensive Patterns & Skills**: Follow numbered design rules in `docs/core-guidelines/README.md` (`G.*`, `R.*`, `S.*`) when writing code, and read `docs/defensive-patterns/README.md` before editing or reviewing touched modules. Use subtree `AGENTS.md` (`crates/`, `apps/`, `docs/`, `docs/decisions/`) and `.agents/skills/` (`sparkflow-pre-push-checks`, `sparkflow-code-review`, `sparkflow-decision-note`, `sparkflow-doc-writing`, `sparkflow-pr-description`).

## 4. Verification & Testing Rules

- **Verify the world, not self-reports**: Integration and workflow tests must assert real side effects (filesystem state, audit hash chain, process cleanup, cancellation), not merely log strings.
- **Default-deny network in tests**: Unit, conformance, and integration tests must never hit external networks unless explicitly opted in.
- **Targeted local checks first**: Run targeted crate tests (`cargo test -p <crate>`) and relevant governance gates before running full workspace suites. Never report a command as passed unless you actually executed it after your last edit.
- **Performance & RSS budgets (Release builds)**:
  - Hot-path hotkey → visible & focusable: `p50 < 30ms`, `p95 < 60ms`
  - Core local query: `p95 <= 5ms`; selection move: `p95 <= 8ms`
  - Warm plugin first batch target `<= 50ms`, hard timeout `120ms`
  - Steady-state RSS: `sparkflow-bar` (with Core) `40–70 MB`; external hosts budgeted independently.

## 5. Git, PR & Multi-Agent Collaboration Rules

- Never use raw `git push --force`; never rewrite shared history; never commit secrets or unredacted clipboard/keychain fixtures.
- When multiple agents implement in parallel, each worker operates in an isolated `git worktree` with strictly disjoint file ownership declared upfront.
- Keep docs synchronized: `docs/ARCHITECTURE.md` (vision & consensus), `design.md` (Plain Surface UI baseline), `docs/V1_FULL_PLAN.md` (v1.0 complete blueprint), `docs/ENGINEERING_PLAYBOOK.md` (engineering & release governance).
