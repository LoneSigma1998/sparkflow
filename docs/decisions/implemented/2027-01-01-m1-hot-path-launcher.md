# 2027-01-01 M1 热路径主力启动器完整闭环

Status: implemented

## Problem

M0 建立了协议、底层存储/检索/审计/同步 crate 与治理门禁，但缺少进程内微内核装配、符合 `design.md` 素面双栏基线的原生主壳、隔离的特权辅助进程以及可强制执法的端到端性能回归压测器。

## Decision

在 `main @ 0757f50` 完成全部 4 条 M1 垂直切片，经 Gemini Carbon 三轮独立审查与工作区外复跑终验签发 `GO for M2`：

- **`crates/core-kernel`（进程内零 IPC 微内核与 7 大内置主力套件）**：以单 `ArcSwap<UiStateSnapshot>` 提供无锁热读，装配实时计算器/单位换算（含 1024 字节长度与 64 层递归深度防栈溢出）、macOS `.app` 后台增量扫描与系统命令、混合文件搜索（`file_fts` / `ESCAPE '\'`）与只读 TTL File Buffer（单文件 1 MiB / 总计 8 MiB 上限）、Append-Only 剪贴板（持久化置顶、TTL + `max_entries` 淘汰并联动销毁原图与缩略图 Blob）、动态 Snippet 展开（64 KiB 上限与外层 `{` 容错）、自定义网页搜索、确定性排位 Universal Actions 及统一经过 `CapabilityBroker` + `IntentSequencer` + `AuditLog` 的 4 档权限确认流。`core-kernel` 不直接依赖 `rusqlite`（由 `tools/check-workspace-bounds` 新增 `core-kernel-no-sqlite` G.3 门禁锁死），全部持久化经 `core-index::DatabaseSet` 有界写队列与 `query_only = ON` 读池完成。
- **`crates/platform-macos` + `apps/sparkflow-bar`（macOS AppKit 素面双栏薄壳）**：严格按 `design.md` 实现 `Accessory` + `CanJoinAllSpaces | FullScreenAuxiliary | Transient | IgnoresCycle` 无边框 `SparkflowPanel`（覆写 `canBecomeKeyWindow`）、持久化 `NSTextField` + `NSTextFieldDelegate`（`hasMarkedText()` CJK IME 保护与 `U+F700..U+F8FF` 过滤）、由 `UiStateSnapshot` 驱动的全部 18 语义原语渲染、聚焦隐藏 `⌘K` 与三态底部提示同步。含 `AuditLog` SQLite 写入的意图运行在有界后台单 worker（容量 64），完成后通过 `dispatch2::DispatchQueue::main().exec_async` 唤醒主线程重绘，UI 主线程 100% 零 SQLite 接触。
- **`apps/sparkflow-helper`（独立特权辅助进程）**：采用 `0700` 私有非符号链接父目录 + `0600` UDS + `2s` 握手超时 + 一次性 `SessionToken` + 协商帧上限，抵抗未授权探测 DoS；接入 `HelperControlPlane` 完整 RPC 路由与真实 macOS `HIToolbox/Events.h` 物理键码/Carbon 修饰位、`IsSecureEventInputEnabled()`、`AXIsProcessTrusted()` 及 `bundle_id` 严格白名单 + `osascript argv` 参数化激活，诚实回报 4 级焦点恢复状态。
- **`crates/platform-windows` + `tools/benchmark-runner`**：支持 `100%–300%` 任意整数 DPI 缩放与 `WM_DPICHANGED` 建议矩形、右栏 18 原语流式不重叠排版与 `Clip`、IME 组词拦截全部导航键与 `VK_PROCESSKEY`、全局单焦点去重 `UiaTree` 及 Windows 剪贴板敏感标记整帧 Fail-Closed；`core-search` 引入线程局部 `SearchScratch` 消除每查询 400 KiB 分配；`fixture-generator` LCG 改取高 32 位消除相位锁死；`benchmark-runner --enforce` 强制校验 Release 构建、全部正向冷查询非空命中及 CJK/ASCII 模糊覆盖。

## Alternatives considered

- **在 `apps/sparkflow-bar` 主线程同步执行 `AuditLog` 写入或用 50ms 定时器轮询刷新**：前者违反热路径 UI 线程严禁接触 SQLite 的铁律，后者引入 `p95 = 47.5ms` 轮询延迟并打破选中移动 `<= 8ms` 预算，因此改为纯内存操作同步更新 + 含审计写入意图走有界后台单 worker + `DispatchQueue::main` 精准唤醒。
- **在 `core-kernel` 内直接持有独立 `rusqlite::Connection`**：会绕过 `core-index` 串行写队列与 `<= 8 MiB` 总页缓存预算，因此彻底移除并用 G.3 门禁永久封锁。

## Consequences

- **正向收益**：Sparkflow 现已具备真实可运行的 macOS 原生素面双栏主面板（实测 `phys_footprint = 48.2 MiB` 稳居 40–70 MB 预算内）、完整热路径微内核、独立安全特权辅助进程与跨平台 Windows 渲染/UIA 基线。
- **后续事项**：Windows 真机交叉编译、DPI/微软拼音/Narrator 实测仍依赖 Windows 环境在后续跨平台 CI/真机阶段补齐；`sparkflow-bar` 与独立 `sparkflow-helper` 的自动拉起编排将在 M2 连同多运行时进程监督统一接入。

## Verification

- `node tools/lint/run-all.mjs` & `node --test tools/check-workspace-bounds/*.test.mjs tools/lint/*.test.mjs`：16/16 通过，5 项治理门禁全绿（含 `core-kernel-no-sqlite`）。
- `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo deny check`、`cargo test --workspace --frozen`：全部通过，0 失败。
- `target/release/sparkflow-benchmark-runner --enforce`：5k `p50 = 0.237ms / p95 = 1.597ms`（≤5ms）、50k `p50 = 2.503ms / p95 = 5.773ms`（≤15ms）、选中移动 `p95 = 0.001ms`（≤8ms）、三态键盘 `p95 = 0.001ms`（≤20ms）、真实模糊覆盖 `total = 10 (CJK = 6, ASCII = 4)`。
- macOS 实机 `sparkflow-bar`：`phys_footprint = 48.2 MiB`，`list` / `calc` / `confirm` 三态 1520×920 Retina 截图目检验收对齐 `design.md`。
- Gemini Carbon M1 Round 3 独立复审：裁决 `GO for M2`。
