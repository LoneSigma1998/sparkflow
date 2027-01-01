# Sparkflow 工程研发与演进治理手册（Engineering Playbook）

版本：v1.0  
适用范围：Sparkflow 全仓开发、多代理协同（Gemini / Codex / Carbon）、协议演进、测试门禁与双端发布  
参考来源：融合 `deepseek-ai/deepseek-harness`（底层演进治理）与 `KettuAI/Kettu`（桌面交付与安全边界）的真实源码实践，针对 Sparkflow Rust + 跨平台桌面架构裁剪落地。

---

## 1. 工程治理总原则

Sparkflow 需要在**“极速原生启动器（热路径 <30ms、RSS 40–70MB）”**与**“长期演进的插件/AI/DAG/商店平台”**之间取得长期平衡。为此确立四条治理公理：

1. **规则即门禁（G.3 棘轮法则）**：靠人或 AI 记忆的规范一定会退化。凡是 Review 或事故暴露的高危规范，必须转化为机器门禁（`cargo-deny` / 自定义脚本 / Lint / CI Gate），已有存量违规登记进只降不升的基线表，新代码即刻拦截。
2. **契约先于实现**：5 套核心协议（`workflow-schema`、`ui-schema`、`control-plane.proto`、`plugin.wit`、`sync-schema`）是全仓最高优先级资产，拥有独立版本档案、相邻迁移链、一致性测试与黄金快照。
3. **验证真实世界，而非自述**：测试与验收必须验证真实的磁盘/数据库/审计链/进程回收/真机渲染结果，禁止用脆弱 Mock 掩盖真实边界缺陷。
4. **文档即代码与字数预算**：每条事实只有一个权威“家”，禁止多处复制粘贴；`AGENTS.md` 等 AI 常驻规则严格受字数上限约束，防止上下文膨胀失真。

---

## 2. 仓库拓扑与依赖方向门禁

### 2.1 单向依赖拓扑

```mermaid
flowchart TB
    APPS["apps/*<br/>sparkflow-bar · sparkflow-studio · sparkflow-helper<br/>sparkflow-wasm-host · sparkflow-script-host"]
    CORE["crates/core-* & runtimes<br/>kernel · ir · search · index · workflow · capability<br/>audit · sync · wasm/script/mcp-runtime · platform-*"]
    PROTO["protocols/* & crates/*-protocol<br/>workflow-schema · ui-schema · control-plane.proto<br/>plugin.wit · sync-schema"]
    SDK["crates/plugin-sdk (独立 MIT 许可)"]

    APPS --> CORE
    CORE --> PROTO
    SDK --> PROTO
```

### 2.2 机器强制执行的边界规则（`tools/check-workspace-bounds` + `deny.toml`）

1. **单向依赖禁越界**：
   - `crates/core-*` 严禁依赖任何 `apps/*`、UI 壳实现或具体外部插件。
   - `crates/platform-macos` 与 `crates/platform-windows` 严禁依赖 `apps/sparkflow-studio`。
   - `crates/ui-protocol` 保持纯数据结构与校验逻辑，严禁依赖任何 IO / 网络 / SQLite / OS 窗口库。
2. **热路径纯净度红线**：
   - `sparkflow-bar` 的 UI 渲染与输入事件模块严禁直接引入 `rusqlite`、`reqwest`、`wasmtime` 等阻塞或重型依赖；只能通过 `sparkflow-core` 暴露的无锁 `Arc<RenderSnapshot>` 与 `UiIntent` 通道交互。
3. **单文件行数棘轮（`tools/lint/file-size.mjs` + `file-size.json`）**：
   - 新增 Rust / TypeScript 源码文件硬上限 **1,500 行**（建议保持在 800 行以内）。
   - 历史超限文件必须登记在 `tools/lint/file-size.json`，脚本 `--update` 仅允许下调上限、禁止上调，杜绝模块演进中出现不可维护的“上帝文件”。
4. **冷路径包体预算门禁（`tools/lint/startup-size`）**：
   - `apps/sparkflow-studio` 打包后静态检查同步首屏依赖树体积，禁止把重型编辑器/图表库写进非懒加载同步入口，保障按需拉起速度与关窗彻底释放。
5. **供应链安全**：
   - `deny.toml` 强制检查许可证兼容（主仓 Apache-2.0 / SDK MIT）、安全漏洞与重复依赖；
   - Studio 前端 `pnpm-workspace.yaml` 默认禁止第三方包 `postinstall` 脚本，仅允许显式白名单。

---

## 3. 五套核心协议与持久化演进规范

所有对外或跨进程契约集中在 `protocols/` 目录，每个协议目录统一遵循标准布局：

```text
protocols/<protocol-name>/
├── current/          # 当前权威 Schema / Proto / WIT
├── historical/       # 已发布历史版本快照（v1, v2, ... 永不修改）
├── migration/        # 相邻单步迁移规范与测试夹具（v1-to-v2, ...）
├── conformance/      # 合法/非法/超限/未知字段测试向量
└── golden/           # 规范化序列化黄金样本
```

### 3.1 持久化与迁移五条铁律

1. **不可变代际**：已发布格式代际永不原地覆盖、重命名或删除；SQLite 4 库（`catalog` / `files` / `clipboard` / `audit`）各自维护单调递增 `SCHEMA_VERSION`。
2. **相邻单步迁移（Stateful Stage）**：每个迁移器只负责 `vN → vN+1`，按流式/分阶段执行避免大数据集内存翻倍；跨多版本读取在内存顺序组合相邻迁移器。
3. **禁止插件注册历史迁移**：历史数据可读性只能由 Core 内置迁移器保证，绝不依赖用户当前是否安装了某插件。
4. **未知元素安全失败（Fail-Closed）**：未知的 Workflow 节点、未知权限类型、未知 Sync 包络版本一律拒绝执行，禁止静默忽略；`ui.json` 未知语义组件必须渲染为可访问的安全 Fallback 提示，不得静默消失。
5. **预发布即建兼容义务 + 结构指纹门禁（`tools/lint/protocol-check.mjs`）**：从首个 alpha/rc 发布起，任何影响 `protocols/` 或持久化结构指纹的变更，必须显式附带兼容性论证与版本决策记录（`same-version` 或 `version-bump`），否则 CI 阻断。

### 3.2 `.alfredworkflow` 安全隔离导入契约

吸收 Kettu `migration-contract.ts` 的零信任导入理念，所有外部 Workflow 导入强制经过以下闸门：

1. **先隔离，后静态扫描**：解包到独立 Quarantine 临时目录，强制校验包体上限、文件数上限、禁止路径穿越（`..`）与符号链接逃逸（Symlink Escape）。
2. **默认零执行**：导入完成后的定时触发器、热键绑定与外部脚本**默认处于禁用/待审查状态**，严禁在导入阶段自动执行任何脚本或注册全局热键。
3. **平台与阻断推导**：静态分析 `info.plist` 节点类型与脚本命令（如 `osascript`/AppleScript/JXA/私有环境变量/外部二进制），自动推导 `platform = ["macos"]` 与逐节点阻断原因，输出结构化导入映射报告并保留原始压缩包备份。
4. **AI 改写走完整安全状态机**：Studio 中触发的跨平台 AI 改写只能生成 `Draft`，必须依次通过 `TypeCheck → PermissionReview → DryRun` 方可本地安装。

---

## 4. 文档分层、Decision Notes 与 AI 协作规范

### 4.1 “一个事实只有一个家”文档地图

| 文档路径 | 唯一职责 | 禁止写入的内容 |
| :--- | :--- | :--- |
| `AGENTS.md`（`CLAUDE.md` 软链） | 面向人与 AI 的常驻硬性规则（受字数天花板约束） | 冗长背景故事、实现细节代码、历史变更流水 |
| `docs/ARCHITECTURE.md` | 产品定位、热/温/冷架构共识与 OS 策略 | 具体任务排期、API 字段逐条罗列 |
| `design.md` | Plain Surface 视觉、布局、键盘状态机与组件基线 | 后端存储细节、CI 流水线配置 |
| `docs/V1_FULL_PLAN.md` | v1.0 完整产品范围、进程拓扑、内存/延迟预算与 M0–M5 蓝图 | 日常零碎 TODO |
| `docs/ENGINEERING_PLAYBOOK.md` | 本手册：仓内治理、协议演进、测试门禁、发布与多代理协同 | 业务需求说明 |
| `docs/decisions/{proposed,implemented,rejected}/` | 架构与协议决策记录（Decision Notes） | 临时调试日志 |

### 4.2 Decision Notes 生命周期（`tools/lint/decision-notes-check.mjs`）

- 文件命名：`docs/decisions/{proposed|implemented|rejected}/YYYY-MM-DD-short-topic.md`（不设集中式 `INDEX.md`，消除并行 PR 冲突）。
- 强制章节：`## Problem`、`## Decision`（`proposed/` 中可用 `## Proposal`）、`## Alternatives considered`、`## Consequences`。
- 从 `proposed/` 迁入 `implemented/` 时必须将未来时改为现在时并指向真实落地路径；已过时不再指导日常开发的决策迁入 `archived/` 并锁定只读。

### 4.3 `AGENTS.md` 字数预算（`tools/lint/doc-budgets.mjs`）

- 根 `AGENTS.md` 上限 **1,600 words**，子树 `AGENTS.md`（如 `crates/`、`apps/sparkflow-studio/`、`protocols/`）各上限 **800 words**；超限直接触发 CI 警报，倒逼精炼与分层下钻。

### 4.4 多代理并行协作协议（Planner + Codex Workers + Carbon Reviewer）

当项目采用多 AI 代理协同加速开发时，强制执行以下协议：

1. **规划与裁决（Orchestrator）**：负责拆分无重叠文件所有权的独立任务包、维护接口契约、把控里程碑门禁与最终合并验收。
2. **并行实现（Codex 6.3 `ultra` Workers）**：
   - 每个并行实现代理在**独立 `git worktree`** 中工作，严禁跨权修改其他 Worker 负责的文件；
   - 实现前先读 `AGENTS.md`、相关协议 Schema 与目标 Crate 文档；
   - 必须实跑本地编译、单元测试与对应门禁脚本，并只报告实际跑过的命令与真实输出。
3. **独立审查（Carbon Reviewer）**：
   - 在集成合并后，由独立模型（Gemini Carbon）以只读视角执行架构边界、并发/锁竞争、热路径延迟、安全/权限绕过、跨平台边缘（IME/DPI/Spaces/UIA）与测试充分性审查；
   - 审查发现的 Blocker / High 问题回流对应 Codex Worker 修复并复测闭环。

---

## 5. 分层测试矩阵与质量门禁

| 层级 | 覆盖对象 | 关键硬要求 |
| :--- | :--- | :--- |
| **L1 静态与治理门禁** | `rustfmt`、`clippy -D warnings`、`cargo-deny`、依赖方向、`file-size`、`doc-budgets`、`protocol-check`、`decision-notes` | 秒级反馈，PR 必过；`lefthook.yml` 本地 staged 极速检查 |
| **L2 核心不变量单测** | Capability Broker 四权分离与哈希绑定、DAG `EffectScope` 取消/补偿、四库 SQLite WAL 并发、剪贴板脱敏、E2EE 三方合并、`ui-protocol` Reducer | 零外网（默认断网守卫）、确定性时钟与夹具 |
| **L3 协议一致性与迁移回放** | 5 套 `protocols/` 的 `conformance/` + `golden/` + 相邻版本迁移链 | 验证合法/非法/超限/未知字段与拒绝未来版本 |
| **L4 Keyless 真实副作用回放** | Fake LLM / Fake MCP / Fake Alfred 驱动真实 `core` + `wasm-host` 进程 | 断言真实文件系统、审计哈希链与子进程彻底回收（Verify the world） |
| **L5 Golden UI 与无障碍树** | `ui.json` 18 语义原语、键盘三态机、权限确认卡片、VoiceOver / UIA 语义节点 | 不因普通文案波动脆弱失败，死守语义结构与无障碍标签完整性 |
| **L6 端到端性能与 RSS 门禁** | Release 构建下 9 项压测（含 5 万 CJK、100 插件、WASM 强杀、WAL 高压） | `p50 < 30ms`、`p95 < 60ms`、Core `p95 <= 5ms`、主进程 RSS `40–70MB`、外部进程独立超限即红灯 |
| **L7 打包后真机 Smoke** | macOS / Windows 真实打包产物（热键、焦点回贴、IME、Studio 开关窗进程退出） | 未通过打包后实机 Smoke 绝不发布 |

### 外部生态定时漂移巡检（`.github/workflows/harness-checks.yml`）

- 每 12–24 小时非阻塞定时检测：典型 `.alfredworkflow` 样本库解析、上游 MCP 协议规范变更、主流 LLM 兼容接口结构变化；
- 仅在**连续 2 次失败**时自动开启 Issue，避免偶发网络波动污染主干 CI。

---

## 6. 插件 SDK 与生态治理

- `crates/plugin-sdk` 与 `protocols/plugin.wit` 独立采用 **MIT** 许可发布，降低第三方开源与商业扩展接入成本。
- 插件脚手架内置 **`AGENTS.md` 模板 + 单页 `llms-full.txt` API 指南 + 零依赖本地沙箱测试桩（复用生产权限校验器）**，让社区开发者与 AI 代理能一键写出合规、权限最小、可直接通过商店审计的扩展。
- 插件权限清单与包体熔断（文件数、体积、禁止符号链接、扩权必重审）由单一校验器同时服务本地测试、安装器与商店审核后台。

---

## 7. 发布、签名、灰度与原子回滚流水线

1. **主干零噪音版本**：日常 PR 跑无凭证打包演练（`release-dry-run.yml` 验证安装布局与二进制完整性，防止“源码绿但安装包坏”）。
2. **多平台正式构建与真机验收**：手动触发 `workflow_dispatch`（指定 `version`、`channel: beta|stable`、经 `check-release-notes` 校验的双语 Release Notes），并行构建签名公证 macOS（arm64/x64）与 Windows（x64/arm64）产物，并跑打包后真机 Smoke。
3. **Ed25519 强验签自动更新**：使用独立更新签名私钥为 `latest*.yml`、校验和与商店索引生成 `.sig` 签名；客户端内置公钥强验签，拒绝任何未签名或签名不匹配的更新包。
4. **Draft Release 闸门与百分比灰度**：构建产物先推入 **Draft Release**（不打 Tag，发现问题可修正覆盖），人工核验后正式 Publish 打 Tag，并按独立灰度配置分批放量与留存记录。
5. **保留上版与原子回滚**：客户端更新与辅助进程安装采用按版本目录 + 原子切换机制，保留上一健康版本；启动自检失败或崩溃环自动回滚至上一版本并写入审计日志。
