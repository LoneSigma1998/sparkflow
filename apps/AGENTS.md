# AGENTS.md — Process Binaries & Shells (`apps/`)

Each directory under `apps/` is an isolated OS crash and trust domain. Never merge trust boundaries for convenience.

## Process Contracts

- **`apps/sparkflow-bar` (Hot Path)**: links `sparkflow-core` in-process (zero IPC). UI thread reads only immutable `Arc<RenderSnapshot>` via RCU swap and emits `UiIntent`. Must NEVER directly depend on `rusqlite`, `reqwest`, `wasmtime`, or block on disk/network/scripts. Renders strictly the 18 semantic `ui.json` primitives following `design.md` Plain Surface rules (macOS AppKit `NSPanel` `Accessory` + `CanJoinAllSpaces | FullScreenAuxiliary`; Windows `windows-rs` + Win32 + Direct2D/DirectWrite + DirectComposition + native Edit/RichEdit + UIA).
- **`apps/sparkflow-helper` (Privileged Helper)**: independent signed process for global hotkeys, Snippet expansion, cross-app selection/window snapshot, and 4-state focus restoration (`restored | best_effort | unsupported | permission_denied`). Crashing must never take down `sparkflow-bar`.
- **`apps/sparkflow-wasm-host` (WASM Sandbox)**: lazy-started pooled host under macOS Seatbelt / Windows Job Object with fuel, wall-clock (120ms query cap), memory (32–64 MiB), output-byte, and handle quotas.
- **`apps/sparkflow-script-host`**: isolated process-group runner for Stdio JSON-RPC and Alfred Script Filter compatibility.
- **`apps/sparkflow-studio` (Cold Path)**: on-demand WebView (React + XYFlow + Monaco) speaking only versioned Protobuf over UDS/Named Pipe with a per-launch one-time session token (never unauthenticated localhost HTTP). Closing Studio exits the process so app RSS returns to 0 MB.
