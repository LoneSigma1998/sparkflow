# 2027-01-01 M1 热路径主力启动器完整闭环

Status: proposed

## Problem

M0 仅建立了底层协议、核心引擎 crate、治理门禁与 UI 路线裁决（锁定双端原生薄壳）。要让 Sparkflow 达到“首版即可替代 Alfred 日常使用”的目标，需要在 M1 将底层 crate 装配成真正可日常运行的热路径主力产品。

## Proposal

在 M0 审计清零（`2027-01-01-m0-foundation-and-audit-closure.md` 迁入 `implemented/`）后，按 4 条并行垂直切片交付 M1：

1. **`crates/core-kernel` + 内置主力套件**：统一装配 `core-search`、`core-index`、`core-capability`、`core-audit`、`ui-protocol`；内置应用发现、混合文件搜索 + TTL File Buffer、Append-Only 剪贴板历史、全局 Snippet、计算器/单位换算、自定义网页搜索、Universal Actions（4 级焦点状态）。
2. **`apps/sparkflow-bar`（macOS AppKit 原生薄壳）**：实现 `design.md` 素面双栏全部 18 语义原语、原生 `NSTextField`（完整 CJK IME 与 VoiceOver）、`Accessory` + `CanJoinAllSpaces | FullScreenAuxiliary` 浮窗、RCU 无锁快照渲染。
3. **`apps/sparkflow-helper`（独立签名特权进程）**：全局热键监听、Snippet 全局展开、跨应用选区与前窗口句柄快照、无损焦点回贴与 4 级状态回报。
4. **`crates/platform-windows` 原生薄壳与端到端性能压测套件**：`windows-rs + Win32 + Direct2D/DirectWrite + DirectComposition` + 原生 Edit/RichEdit + UIA 骨架，及端到端热路径延迟与分层 RSS 自动化基准。

## Alternatives considered

- **先跳过 `sparkflow-helper` 把全局钩子塞进主进程**：一旦系统辅助功能回调异常或阻塞会直接卡死/崩溃主面板，违反崩溃域隔离铁律，因此否决。

## Acceptance criteria

1. macOS 上按全局热键弹出素面双栏主面板，支持应用/文件/剪贴板/Snippet/计算器/网页搜索/Universal Actions 日常主力闭环。
2. Release 端到端热键唤起首帧 `p50 < 30ms`、`p95 < 60ms`，Core 本地查询 `p95 <= 5ms`，选中项移动 `p95 <= 8ms`。
3. `sparkflow-bar`（含 Core）稳态 `phys_footprint` / RSS 处于 `40–70 MB` 预算内，`sparkflow-helper` 独立计量 `10–18 MB`。
4. 全量单测、协议一致性、治理门禁与 Carbon 独立复审全部通过。

## Consequences

- M1 结束即可在 macOS 上作为日常主力启动器替代 Alfred，并锁定 Windows 原生薄壳接口边界。

## Risks

- Windows 真机 DPI、微软拼音与 Narrator 验收依赖 Windows Runner 或真机环境，需在 M1 同步补齐跨平台 CI 编译与 Windows 实测清单。
