# Sparkflow 架构与产品共识（v0.1）

本文档汇总前期 Antigravity 与 Codex 联合调研及架构讨论的收敛结论，作为后续 UI 设计、功能拆分与技术实现的基准。

---

## 1. 产品定位与市场切入点

- **不做什么**：不再造“又一个通用启动器 / 开源 Raycast / 开源 uTools”。
- **做什么**：填补跨平台（macOS + Windows）开源界至今空白的生态位——**轻量原生 + Alfred 6 式可视化 DAG Workflow 编排 + 声明式原生 UI 协议 + 统一插件契约微内核 + 原生 AI/MCP 一等节点 + 可审计付费扩展商店**。
- **商业与开源红线**：
  - 核心启动器、本地无限免费 Workflow、BYOK / 本地模型（Ollama）、自托管同步（Git/WebDAV/S3）**永久开源免费**；
  - 官方商店仅对付费交易收取合理服务费（覆盖支付、安全审计、签名与 License 分发），支持免费 Git/静态索引源，绝不扛中心化免费插件 CDN 账单；
  - 许可证优先考虑 **Apache-2.0**（或核心 MPL-2.0 + SDK Apache-2.0）。

---

## 2. 技术路线：渐进混合架构（热/冷路径分离）

### 2.1 总体分层
- **热路径（永驻后台，`sparkflow-bar` 含 Core 稳态 RSS 目标 40–70MB，热键唤起首帧 p50 <30ms / p95 <60ms，不额外拉起子进程）**：
  - `sparkflow-core`（Rust 库，与主面板同进程零 IPC 链接）：微内核、Workflow DAG 引擎、索引与排序、Capability Broker、MCP/LLM 客户端、E2EE 对象级同步引擎；UI 仅通过 RCU 无锁交换读取不可变 `Arc<RenderSnapshot>`。
  - `sparkflow-bar`（薄 UI 壳）：**只认声明式 `ui.json` 协议（10 核心 + 8 扩展 = 18 语义原语）**，不写业务逻辑；**生产兜底基线为双端原生薄壳**（macOS AppKit `NSPanel` + `NSTextField`；Windows `windows-rs` + Win32 + Direct2D/DirectWrite + DirectComposition + 原生 Edit/RichEdit，不依赖 WinUI 3 / Windows App SDK）；GPUI + `gpui-kit` 作为 2 天 Gate 候选路线，仅在全量 7 项 Gate 通过后进入主线。
- **温路径（独立隔离进程，独立 RSS 配额与崩溃域）**：
  - `sparkflow-wasm-host`（WASM Component + WIT 池化宿主，未启用占 0MB，启用上限 32–64MB，macOS Seatbelt / Windows Job Object 隔离）；
  - `sparkflow-helper`（独立签名特权进程，承载全局热键、Snippet 展开、跨应用选区与焦点快照，崩溃不带崩主面板）；
  - `sparkflow-script-host`（Stdio JSON-RPC 与 Alfred Script Filter 兼容层）与双向 MCP 网关。
- **冷路径（按需拉起，关窗销毁进程使应用自身 RSS 归零，OS 缓存不计入）**：
  - `sparkflow-studio`（React + XYFlow + Monaco，跑在按需销毁的 WebView 子进程，通过 UDS / Named Pipe + 版本化 Protobuf + 一次性 Session Token 与 Core 通信）：承载 Workflow 可视化拖拽画布、AI 对话式定制与预览、扩展商店浏览/购买/发布后台与复杂设置页。
- **后期移动端（薄伴侣，不照搬桌面 Launcher）**：
  - 通过 **Mozilla UniFFI** 复用 Rust Core（IR 解析、笔记/Snippets 索引、E2EE 同步、纯解释型 Wasm/QuickJS 逻辑），移动端 UI 用原生 SwiftUI / Jetpack Compose 接入 iOS App Intents / Action Button / Share Sheet 与 Android Sharesheet / Quick Settings，支持安全配对远程触发桌面 Workflow。

### 2.2 GPUI 2 天生死验证 Gate（7 项一票否决）
1. **macOS 全屏浮窗与焦点回贴**：全屏 App 上按全局快捷键，无边框浮窗不切桌面空间瞬间弹出，按 `Esc` 焦点无损回贴。
2. **Windows 异构 DPI + 稳态内存**：100%/150% 双屏下透明圆角窗动态改高无闪烁、无白边裁切，稳态 RSS 压在 60MB 内。
3. **CJK IME 压力**：macOS 原生拼音 / Windows 微软拼音与微信输入法组合态按 `Enter`/`Esc`/方向键零吞键。
4. **虚拟列表性能**：50,000 条中英日韩混合真实记录实时模糊过滤滚动稳 120FPS。
5. **macOS VoiceOver 无障碍**：可正确读出搜索框、选中项、风险等级与主决策按钮。
6. **Windows Narrator 无障碍**：可完整走通搜索、选择、确认与取消闭环。
7. **托盘、弹窗与生命周期**：系统托盘菜单正常、Action Popover 不裁切、关闭面板无幽灵窗残留。
*(任意一项失败且无低成本解法，立即锁定原生薄壳基线推进，核心协议零改动。)*

---

## 3. 二维插件架构（逻辑角色 × 执行方式）

核心原则：**一切业务能力通过统一的 Plugin / Provider Contract 暴露；内置实现、沙箱插件、辅助进程和远程 MCP 共享语义契约，但不共享信任边界与部署方式。**

### 3.1 逻辑角色四层边界
| 层级 | 名称 | 职责范围 |
| :--- | :--- | :--- |
| **K0** | 极简内核原语 | Workflow IR 解析与 Schema 校验、调度/取消/重试、热键租约仲裁、Capability Broker、核心语义类型系统、宿主 `ui.json` 协议、Frecency 排序策略框架、安装/更新/回滚 |
| **H1** | 受信任宿主服务 | 应用目录发现、文件索引器生命周期、剪贴板原始采集与 append-only 受保护日志、Snippet 全局展开引擎、窗口/系统自动化特权辅助进程、Keychain |
| **E2** | 外部可扩展业务 | 计算器、网页搜索、Fallback 源、Universal Action Handler、文件查询/过滤/预览 Provider、剪贴板搜索/视图/转换、Snippet Pack、主题 Token 包、用户/商业 Workflow、MCP 工具 |
| **S3** | 控制面应用 | 按需拉起的 Web Studio、扩展商店、AI Workflow 生成器、权限审查与发布工具（通过受限管理 API 与内核通信，不是普通插件） |

### 3.2 执行方式（与逻辑角色正交）
1. **静态编译内置**（不额外拉起进程的热路径直达，用于基础 H1 与默认 E2）
2. **签名原生辅助进程**（`sparkflow-helper`，独立于主进程，崩溃不影响启动器，承载 Accessibility / UI Automation）
3. **独立 WASM Component 宿主（`sparkflow-wasm-host` + WIT）**（商店插件默认运行时，OS 级沙箱 + fuel/内存/超时/句柄硬限；高风险插件独占 Host；商业插件支持 License 校验钩子且权限清单 100% 透明强制执行）
4. **进程外脚本（`sparkflow-script-host` Stdio / JSON-RPC）**（兼容 Alfred Script Filter 与任意 Python/Node/Bash/CLI，`.alfredworkflow` 须先经隔离区静态扫描）
5. **双向 MCP**（Client 调用外部 MCP Server；Server 将显式发布的本地 Workflow 暴露给外部 Agent，强制工具白名单、出站策略与 Capability Broker 审计）

---

## 4. 全程可定制化的硬边界与治理规则

### 4.1 副作用分级与生命周期
- 借鉴 DSH/Cordis 的 `EffectScope` 负责**资源清理、取消、临时文件与子进程回收**；
- Workflow IR 对系统副作用显式分级：**纯函数 / 可回滚事务 / 可补偿副作用 / 不可逆副作用**，配合 `requires_confirmation`、`idempotency_key`、`compensator` 防止误操作。
- **Workflow 逻辑与画布坐标拆文件**：`workflow.toml` 存 DAG 与权限声明，`layout.json` 存画布坐标，保持 Git Diff 干净。

### 4.2 商业安全与全局冲突治理
- **四权分离**：`Signature`（发布者）≠ `Capability`（系统权限）≠ `Entitlement/License`（购买权益）≠ `Policy`（当前执行策略）。商业插件绝不能花钱买特权或默认排第一。
- **热键租约制**：安装即检测冲突、禁止静默抢占，支持工作区级覆盖全局级。
- **搜索排序防污染**：插件结果经宿主归一化并设条数配额，全局 Frecency 归宿主独占。
- **Universal Actions 确定性排位**：按 `用户显式默认 > 工作区绑定 > 精确类型匹配 > 历史 > 官方 > 社区` 排序，绝不“后装覆盖先装”。
- **File Buffer 会话快照**：单次调用作用域只读快照（带 TTL），防插件间静默改脏上下文。
- **剪贴板 Append-Only**：第三方插件仅可读取授权快照或输出派生结果，禁止删除/覆盖原始日志。
- **主题仅限 Token**：仅允许颜色/字体/圆角/间距/密度 Token，禁止注入任意 CSS/DOM。

### 4.3 AI 定制 → 商业上架状态机
`Draft（AI 生成）→ TypeChecked → PermissionReviewed → Simulated（沙箱干跑）→ LocallyApproved → Published & Signed → Installed / Updated（扩权必重审）/ Rollback`

AI 不得自动注册全局热键、开启全盘文件权限、读取 Keychain 或静默发布。

---

## 5. 跨平台 OS 底层差异策略（共同接口 + 能力矩阵）

- **macOS**：`MDQuery`/`NSMetadataQuery` 对接 Spotlight + `FSEvents` 内存高频索引；`NSPanel`（`nonactivatingPanel` + `canJoinAllSpaces`）；`NSPasteboard.changeCount` 轻量轮询配合多层隐私防护（UTI 过滤 + 自定义规则 + TTL + 不同步 + 手动销毁，不承诺 100% 绝对识别密码）；`Carbon RegisterEventHotKey` / `CGEventTap`。
- **Windows**：三轨文件搜索（默认非特权 `ReadDirectoryChangesW` + `files.sqlite` FTS5；插件式直连 Everything SDK；可选只读 LocalSystem USN Helper Service）；`AddClipboardFormatListener` 事件驱动 + 多层隐私防护；`WS_EX_NOACTIVATE` + Win32/Direct2D/DirectComposition + UI Automation；热键触发瞬间快照前一个活跃窗口句柄与选中内容/文件路径，动作完成后按 4 级状态（`restored / best_effort / unsupported / permission_denied`）如实回贴与报告。
