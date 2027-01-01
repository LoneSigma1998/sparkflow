# 2027-01-01 M2 完整 Workflow DAG 引擎与多运行时插件体系

Status: implemented

## Problem

M1 交付了热路径微内核与双端原生薄壳，但 Sparkflow 仍需要完整的 DAG Workflow 编排执行引擎、进程隔离的第三方 WASM 插件沙箱、进程外脚本与 Alfred Script Filter 运行时，以及受权限门控的双向 MCP 安全网关。

## Decision

M2 按 4 条严格隔离所有权的垂直切片全部落地，并经 Gemini Carbon 四轮独立审计签发 `GO for M3`：

1. **`crates/core-workflow`（DAG 执行器与 `EffectScope`）**：实现确定性拓扑分层、引号感知条件分支、并发 fan-out/fan-in、单遍防二阶注入模板插值、节点级作用域幂等键、`EffectScope` 真实磁盘临时文件与取消令牌清理、`Simulated` 零副作用干跑、基于 `CapabilityBroker` 强门控的正常执行与 LIFO 逆序 `CompensationPlan` 补偿（禁止未注册副作用自授权与指向 `Irreversible` 节点的补偿），以及可校验哈希链的 `AuditLog` 与流式 `ExecutionEvent` 追踪。
2. **`crates/plugin-sdk` + `crates/wasm-runtime` + `apps/sparkflow-wasm-host`（隔离 WASM 宿主与 MIT SDK）**：
   - `crates/plugin-sdk`（独立 MIT 许可）提供强类型插件清单契约、零依赖 `FakePluginHost` 及内嵌 `template/AGENTS.md` / `llms-full.txt`；
   - `crates/wasm-runtime` 基于无漏洞版本的 `wasmtime 52.0.1` 提供真实 guest `(ptr, len) -> packed i64` JSON ABI、每 Store 独立配额（fuel、线性内存上限、实际输出字节上限、epoch 超时）、按信任等级隔离且复用 `wasmtime::Engine` 与单 epoch 线程的 RAII `WorkerPool`，以及 macOS Seatbelt / Windows Job Object 沙箱与指数退避恢复策略；
   - `apps/sparkflow-wasm-host` 以独立进程提供 `0700` 私有目录 + `0600` UDS、`SessionToken` 握手、256-bit 常量时间比对可轮换重连凭据、强制 Manifest 配额与 `CapabilityBroker` 闭环，并在 macOS 真实 `/usr/bin/sandbox-exec` 下完成二进制端到端验证。
3. **`crates/script-runtime` + `apps/sparkflow-script-host`（进程外脚本与 Alfred 兼容宿主）**：提供 Unix `setpgid`/`killpg`（无后代 `ESRCH` 零睡眠快退出）与 Windows Win32 Job Object 整棵子进程树回收、统一敏感环境变量清洗、有界 `fill_buf` NDJSON / Content-Length 帧解析、完整 Alfred Script Filter JSON v1/v2 兼容适配器，以及支持真实并发 `Request::Cancel`、空闲保活、有界并发槽与活跃 socket 保护的独立宿主。
4. **`crates/mcp-runtime`（双向 MCP 安全网关）**：
   - MCP Client 支持本地 Stdio 子进程与 Streamable HTTP 传输契约，强制工具白名单、分离式 loopback/私网/云元数据（`169.254.169.254`）/未指定地址/CGNAT/IPv6 zone 与 DNS 重绑定校验、禁用重定向、毫秒级 `SessionTtl` 校验、滑动窗口频率与字节限额及全量 `AuditLog`；
   - MCP Server 仅暴露用户显式发布清单（`PublishedWorkflowRegistry`）内的本地 Workflow，拒绝剪贴板/Keychain/DPAPI/全盘与用户主目录路径暴露，容忍畸形 JSON 帧并返回标准 `-32700`/`-32600` 保持服务存活。
5. **供应链与依赖边界门禁**：`deny.toml` 覆盖 macOS (`x86_64`/`aarch64`)、Windows (`x86_64`/`aarch64`) 与 Linux (`x86_64`) 三端并通过 `cargo deny check`（零已知安全漏洞）；`tools/check-workspace-bounds` 校验真实包名 `sparkflow-{wasm,script,mcp}-runtime` 与 `core-no-heavy-runtime`，阻止 `wasmtime` 或隔离运行时泄露进入 `sparkflow-bar` 或 `crates/core-*`。

## Alternatives considered

- **在 `sparkflow-bar` 同进程内嵌入 `wasmtime`**：WASM Trap、OOM 或 JIT 异常会直接拖垮热路径主面板且无法施加 OS 进程沙箱，违背三层延迟与崩溃域隔离原则，已否定。
- **跳过 Alfred Script Filter 兼容层**：会显著抬高现有 Alfred 用户的迁移门槛，因此与 `tools/alfred-importer` 配套在独立 `sparkflow-script-host` 内完整交付。

## Consequences

- Sparkflow 已具备完整的 DAG 工作流引擎、沙箱化 WASM/Script/Alfred 多运行时和双向 MCP 安全网关，可直接支撑 M3 冷路径 Studio 可视化画布、单步追踪与 AI 生成工作流闭环。
- `wasmtime 52.0.1` 的传递依赖与 `Apache-2.0 WITH LLVM-exception` 许可证已受 `deny.toml` 统一管控，后续升级须继续保持零 advisory 与零向热路径/核心 crate 泄漏。
- 本机验证通过 `cargo deny check`、`cargo fmt --all -- --check`、`node --test tools/check-workspace-bounds/*.test.mjs tools/lint/*.test.mjs`、`node tools/lint/run-all.mjs`、`cargo clippy --workspace --all-targets -- -D warnings` 与 `cargo test --workspace --locked`（含 macOS 真实 Seatbelt 二进制集成测试）。
