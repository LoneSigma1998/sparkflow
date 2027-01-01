# 2027-01-01 M2 完整 Workflow DAG 引擎与多运行时插件体系

Status: proposed

## Problem

M1 完成了热路径微内核与双端原生薄壳，但 Sparkflow 尚未具备真正的 DAG Workflow 编排执行、隔离的第三方 WASM 插件沙箱、进程外脚本/Alfred Script Filter 运行能力以及双向 MCP 网关。

## Proposal

按 4 条严格无重叠文件所有权的并行垂直切片交付 M2（全部遵循 `AGENTS.md` 隔离域红线、`docs/core-guidelines/` 与 `docs/defensive-patterns/`）：

1. **`crates/core-workflow`（完整 DAG 执行器与 `EffectScope`）**：拓扑调度、条件路由与并发 fan-out/fan-in、变量/模板传递、`EffectScope` 资源/临时文件/取消令牌生命周期、4 级副作用经 `CapabilityBroker` 强门控、沙箱干跑模拟器（`Simulated` 模式）、失败自动逆序执行 `CompensationPlan` 补偿动作、节点级流式 `ExecutionEvent` 追踪与 `AuditLog` 持久化。
2. **`crates/wasm-runtime` + `apps/sparkflow-wasm-host` + `crates/plugin-sdk`（独立 WASM Component 宿主与 MIT SDK）**：
   - `sparkflow-wasm-host` 作为独立隔离进程运行（`0700` 私有目录 UDS + 一次性 `SessionToken` + macOS Seatbelt 策略 / Windows Job Object 限制），按信任等级隔离的懒启动常驻 Worker 池，真实 `wasmtime` 执行配合 fuel、内存上限（32–64 MiB）、120ms 查询硬超时、输出字节上限与崩溃指数退避自愈；
   - `crates/plugin-sdk`（独立 MIT 许可）提供强类型插件契约、零依赖本地沙箱测试桩与内嵌 `AGENTS.md` / `llms-full.txt` AI 开发指南。
3. **`crates/script-runtime` + `apps/sparkflow-script-host`（进程外脚本与 Alfred 兼容宿主）**：独立 OS 进程组（取消/超时强制回收整棵子进程树杜绝孤儿进程）、Stdio JSON-RPC 常驻复用与一次性脚本模式、完整 **Alfred Script Filter JSON v1/v2 兼容适配器**（`items`/`rerun`/`variables`/`mods`/`arg`/`valid`/`autocomplete`）、输出字节与 120ms 超时硬限、对接 `tools/alfred-importer` 隔离包。
4. **`crates/mcp-runtime`（双向 MCP 网关）**：
   - MCP Client：支持本地 Stdio JSON-RPC 2.0 与 Streamable HTTP 抽象，强制工具白名单、会话级 Capability Grant、域名/出站策略、结果字节与频率限额及全量 `AuditLog` 审计；
   - MCP Server：仅向外部 Agent 暴露用户显式发布清单内的本地 Workflow（`initialize` / `tools/list` / `tools/call`），经 `CapabilityBroker` 强门控，默认禁止暴露剪贴板、Keychain 或全盘文件。

## Alternatives considered

- **在 `sparkflow-bar` 同进程内嵌入 `wasmtime` 运行插件**：一旦 WASM Trap、OOM 或宿主机 FFI 异常会直接击杀主面板且无法施加 OS 进程级沙箱，违背已落地的进程隔离架构决策，因此坚持独立 `sparkflow-wasm-host` 进程。
- **跳过 Alfred Script Filter 兼容层只支持 WASM 插件**：会显著提高现有 Alfred 用户的迁移门槛，因此与 `tools/alfred-importer` 配套在隔离 `sparkflow-script-host` 中完整交付。

## Acceptance criteria

1. `core-workflow` 完整跑通 DAG 执行、条件分支、取消令牌、干跑模拟、失败逆序补偿与 `CapabilityBroker` / `AuditLog` 强校验。
2. `sparkflow-wasm-host` 真实执行编译好的 WASM 模块，验证 fuel 耗尽拦截、超内存拦截、120ms 超时拦截、Host 崩溃后主进程零受影响并按退避自愈；`apps/sparkflow-bar` 绝不依赖 `wasmtime`（由 `workspace-bounds` 校验）。
3. `sparkflow-script-host` 真实启动并回收整个子进程组（无孤儿进程泄漏），完整解析并执行 Alfred Script Filter JSON 输出。
4. `mcp-runtime` 跑通双向 JSON-RPC 2.0（Client 工具白名单/出站策略/审计 + Server 显式发布清单/拒绝未发布 Workflow 与剪贴板 Keychain 泄露）。
5. 全仓 `fmt`、`clippy -D warnings`、`cargo test --workspace`、`cargo deny check`、`node tools/lint/run-all.mjs` 全绿，并经 Gemini Carbon 独立审查签发 `GO for M3`。

## Consequences

- M2 完成后，Sparkflow 具备完整的多运行时可扩展执行层，为 M3 冷路径 Studio 画布、AI 生成 Workflow 与干跑调试提供直接底座。

## Risks

- 引入 `wasmtime` 会带来较大的传递依赖树，需在集成时严格核验 `deny.toml` 许可证与多版本策略，并防止任何 `wasmtime` 依赖泄露进 `sparkflow-bar` 或 `crates/core-*`。
