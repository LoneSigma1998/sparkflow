# 2027-01-01 M3 冷路径 Studio 画布、Protobuf 控制面与 AI 生成工作流闭环

Status: proposed

## Problem

M0–M2 已交付协议契约、热路径主力主面板、多运行时隔离宿主（WASM / Script / Alfred / 双向 MCP）并实现 macOS / Windows / Ubuntu 三端 CI 全绿，但 Sparkflow 尚未提供按需启动且关窗即退出（RSS 归零）的可视化 Studio 控制面，也未具备受安全状态机约束的自然语言 AI 工作流生成与跨平台改写闭环。

## Proposal

按 4 条严格无重叠文件所有权的并行垂直切片交付 M3（遵循 `AGENTS.md` 三层隔离红线、零 localhost HTTP 控制端口、`docs/core-guidelines/` 与 `docs/defensive-patterns/`）：

1. **`crates/core-ai-authoring`（AI 自然语言工作流生成状态机、BYOK/Ollama 适配器与跨平台改写）**：
   - 强类型 5 阶段安全状态机：`Draft -> TypeCheck -> PermissionReview -> Simulated -> LocalInstall`（含 `Rejected`/`Failed` 状态），硬性禁止任何 AI 草稿跳过 `core-ir` 类型检查、权限/能力/资源/副作用 Diff 审查或 `core-workflow::WorkflowSimulator` 零副作用干跑直接安装执行；
   - 支持 BYOK（OpenAI/Anthropic/Gemini 兼容协议）与本地 Ollama 提供商抽象，内置响应大小/超时硬限、上下文脱敏（绝不发送 Keychain/API Key/剪贴板机密）与离线确定性测试桩（测试默认禁网）；
   - 支持 `workflow.toml` + `layout.json` 规范生成、跨平台（macOS ↔ Windows）能力/命令改写及 `ui.json` 18 语义原语（Token-only）严格校验。
2. **`crates/core-control-plane`（版本化 Protobuf 控制面服务端与客户端）**：
   - 严格实现 `protocols/control-plane/current/control-plane.proto`（`Hello`/`HelloAck`/`RpcEnvelope`/`RpcReply`/`ExecuteRequest`/`ExecutionEvent`/`CancelToken`），Unix 走 `0700` 私有目录 + `0600` UDS（校验 `uid == geteuid()` 与活跃 socket 防覆盖），同时提供泛型 `Read`/`Write` 帧传输以便 Windows/Linux 跨平台完整测试，**绝不开放 localhost HTTP 控制端口**；
   - 暴露 Studio 全部控制面 RPC：`workflow.{list,get,save,validate,simulate,execute,cancel}`、`ai.{draft,typecheck,permission_diff,simulate,install,rewrite_platform}`、`capability.{list_grants,revoke,kill_switch}`、`audit.{query,verify_chain,export_jsonl}`、`theme.{get_tokens,set_tokens}`、`hotkey.{list_leases,check_conflicts}`；
   - 强制一次性 `SessionToken` + 可轮换 256-bit 常量时间会话凭据、有界并发与帧大小、空闲保活与防 slowloris 截止时间，并将全部控制面变更写入 `AuditLog`。
3. **`apps/sparkflow-studio` Rust 冷路径宿主（`apps/sparkflow-studio/src/**` + `Cargo.toml` + `tests/**`）**：
   - 按需独立进程启动，仅通过一次性 `SessionToken` + UDS/Named Pipe 连接 `core-control-plane`，绝不监听 TCP/HTTP 端口；
   - 提供类型化 Studio 前端桥接命令分发器、内嵌/本地构建静态资产加载与 `--headless-smoke` 自动化冒烟模式；
   - 保证关闭窗口即退出进程（`RSS = 0 MB`），通过真实子进程启动 → 控制面握手 → 干跑/AI 状态机冒烟 → 关窗退出并验证 OS PID 彻底消失的集成测试验收。
4. **`apps/sparkflow-studio/web/**`（Plain Surface 冷路径 Web 控制面：React + TypeScript + Vite + XYFlow + Monaco）**：
   - 严格延续 `design.md` 素面单色线性设计语言与语义 Token（禁止霓虹/渐变/任意 HTML 布局注入）；
   - 完整交付 5 个页面：DAG 可视化画布（`@xyflow/react` 与 Monaco `workflow.toml`/`layout.json` 双向同步 + 实时单步 `ExecutionEvent` 追踪与干跑抽屉）、AI 定制工坊（5 阶段状态机步进器 + Permission Diff + 跨平台改写）、`ui.json` 18 原语实时预览器（支持 List / Popover-Form / Permission-Confirm 三态切换）、权限/热键租约/哈希链审计中心（含全局 Kill Switch）、Token-only 主题编辑器；
   - 纳入 `pnpm-lock.yaml`、Vitest + Testing Library 自动化测试、生产打包体积预算检查与 Kettu 浏览器实机视觉验证。

## Alternatives considered

- **在 `sparkflow-bar` 主进程内直接常驻 WebView**：会使热路径常驻 RSS 从 40–70 MB 暴涨至 200+ MB，破坏 Alfred 级轻快体验，已否定。
- **使用 `localhost:<port>` HTTP 控制面供 Studio 通信**：容易被本机浏览器/脚本跨站或 DNS 重绑定探测攻击，违背 `AGENTS.md` 安全红线，坚持版本化 Protobuf UDS/Named Pipe + 一次性 `SessionToken`。

## Acceptance criteria

1. `core-ai-authoring` 完整跑通 `Draft -> TypeCheck -> PermissionReview -> Simulated -> LocalInstall` 强制状态机与负向测试（跳过任意阶段或超限/非法 `ui.json` 均 fail closed），测试 100% 离线零外部网络。
2. `core-control-plane` 通过版本化 Protobuf UDS 完整跑通工作流保存/干跑/流式执行/取消、AI 编排、Kill Switch 与审计链校验，零 TCP 监听端口。
3. `apps/sparkflow-studio` 真实二进制集成测试验证按需启动、控制面握手、冒烟闭环以及关闭即退出（进程终止，RSS 归零）。
4. `apps/sparkflow-studio/web` 通过 `pnpm test` 与 `pnpm build`（产物受体积上限门禁保护），并在浏览器实机检查 Plain Surface 视觉与交互零控制台报错。
5. 全仓 `cargo deny check`、`cargo fmt`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace --locked`、`node tools/lint/run-all.mjs` 及 GitHub Actions 三端（macOS / Windows / Ubuntu）CI 全绿，并经 Gemini Carbon 独立审计签发 `GO for M4`。

## Consequences

- M3 完成后，Sparkflow 具备完整的冷路径可视化编排、实时单步调试、AI 生成/跨平台改写工作流及权限审计控制中心，同时严格守住热路径常驻 40–70 MB RSS 与关窗即 0 MB 的冷路径红线。

## Risks

- 引入前端生态（React + XYFlow + Monaco）可能带来较大打包体积或被 `file-size` / `workspace-bounds` 误伤，需在 `.gitignore` 与 lint 规则中隔离 `node_modules`/`dist` 并为前端构建产物设置明确体积门禁与懒加载分包（Monaco 按需加载）。
