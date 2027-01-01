# 2027-01-01 v1.0 进程隔离拓扑与双端原生薄壳兜底基线

状态：implemented  
关联文档：`docs/V1_FULL_PLAN.md`、`docs/ARCHITECTURE.md`、`docs/ENGINEERING_PLAYBOOK.md`

## Problem

Sparkflow v1.0 需要同时达成三个强冲突目标：
1. 主面板热路径体感持平 Alfred（首帧 p50 < 30ms、p95 < 60ms，主进程常驻 RSS 40–70MB）；
2. 支持第三方 WASM/脚本/Alfred/MCP 插件与 AI 生成工作流，但任意插件故障或恶意资源消耗绝不能带崩主面板；
3. 同时支持 macOS 与 Windows，在 IME 组合态、全屏浮窗焦点回贴、异构 DPI 与系统无障碍（VoiceOver/Narrator）上达到正式可发布质量。

## Decision

1. **主进程零 IPC + 外置隔离域**：`sparkflow-bar` 直接链接 `sparkflow-core` Rust 库，UI 仅通过 RCU 无锁交换读取不可变 `Arc<RenderSnapshot>`；WASM 插件全部外置到独立 `sparkflow-wasm-host` 进程（macOS Seatbelt / Windows Job Object），特权钩子外置到 `sparkflow-helper`，脚本外置到 `sparkflow-script-host`，Studio 外置到按需销毁的 `sparkflow-studio`（UDS/Named Pipe + 版本化 Protobuf + 一次性 Session Token）。
2. **原生薄壳作为生产基线，GPUI 走 7 项 Gate 候选**：macOS 兜底基线为 AppKit `NSPanel` + `NSTextField` + VoiceOver；Windows 兜底基线锁定 `windows-rs + Win32 + Direct2D/DirectWrite + DirectComposition` + 原生 Edit/RichEdit + UIA/Narrator（不引入 WinUI 3 / Windows App SDK）；GPUI 仅在通过全部 7 项 Gate 后进入主线。
3. **语义化 `ui.json`（10 核心 + 8 扩展 = 18 原语）**：所有壳层共享同一 Rust Reducer 与 Token 渲染协议，确保无论采用原生薄壳还是 GPUI，商业扩展与主题在双端表现一致。

## Alternatives considered

1. **WASM 跑在 `sparkflow-bar` 同进程 Worker 线程**：虽省去 <0.3ms 本地 IPC，但 WASM Trap、运行时 OOM 或宿主机 FFI 缺陷可能直接杀死主面板，且无法施加干净的 OS 进程级沙箱与独立内存配额，因此否决。
2. **无条件押注 GPUI 作为唯一发布壳**：GPUI 在虚拟列表帧率上表现优秀，但在 macOS `NSPanel` 全屏焦点回贴、Windows 异构 DPI/DWM、CJK IME 组合态与 VoiceOver/Narrator 上存在显著发布风险，故改为 7 项一票否决 Gate。
3. **Windows 主面板采用 WinUI 3**：会引入庞大的 Windows App SDK 运行时体积与打包复杂度，对仅包含 18 个固定语义原语的素面双栏启动器过重，因此否决，改用轻量 Win32 + Direct2D/DirectWrite + DirectComposition。

## Consequences

- **正向收益**：热路径彻底摆脱 IPC 与锁竞争；单插件崩溃不影响主面板；商业扩展与双端原生体验同时可控；主进程与外部宿主内存边界清晰可度量。
- **工程代价**：需要维护 UDS/Named Pipe 控制面协议、独立 `wasm-host` 生命周期监督器，以及在 GPUI Gate 失败时维护双端薄壳渲染适配层（由于仅 18 个固定语义原语，维护面严格受控）。
