# 2027-01-01 M6 Alfred 6 级主力启动器手感与全链路能力看齐

Status: proposed

## Problem

M0–M5 已交付完整的底层内核、多运行时隔离宿主、冷路径 Studio、签名商店、E2EE 同步、签名更新器以及 7 路全绿的 macOS/Windows/Ubuntu CI 与双端打包流程；但面向日常直接替代 Alfred 6 的真实桌面主力手感，仍存在若干关键“最后一公里”缺口：
1. `core-kernel` 的 `execute_locked` 目前仅记录审计日志而尚未实际调度本机 OS 动作（打开 `.app` / 打开文件 / 复制计算结果与剪贴板 / 打开浏览器 URL / 执行受控系统命令），且缺少实时文件导航（`/` / `~`）、计算器置顶第 0 行、Frecency 执行学习、右侧上下文详情卡片、Universal Actions（`→` / `Tab`）弹出动作菜单与 `⌘1`–`⌘9` 快捷直达；
2. `platform-macos` 主面板尚未加载真实 `.app` / 文件图标（`NSWorkspace`），列表超过 7 项时缺少视口滚动，缺少 Alfred 6 风格 `⌘1`–`⌘9` 序号提示、`Ctrl+N/P`、光标感知 `→`、两段式 `Esc`（先清词再隐藏并恢复前序应用焦点）、失焦自动隐藏、`⌘C` 复制结果、以及 `NSStatusBar` 菜单栏图标与全局热键（`⌥Space`）常驻呼出；
3. `sparkflow-bar` 尚未将 `$SPARKFLOW_DATA_DIR/plugins/` 下的真实插件（声明式 `workflow.toml` / Alfred Script Filter / WASM 宿主）与按需拉起 `sparkflow-studio` 接入实时主面板交互；`platform-windows` 也需同步补齐对应视口滚动、`Alt+1`–`Alt+9`、两段式 `Esc` 与高对比度表面契约。

## Proposal

采用 **4–5 个并行 Gemini Neon (High) 隔离 worktree 实现 + Codex GPT 6.3 (Ultra) 独立终审** 协作交付 M6，严格遵守 `AGENTS.md` 三层隔离与依赖边界（`apps/sparkflow-bar` 绝不直接链接 `wasmtime`/重型运行时，温路径插件一律通过独立宿主子进程通信）：

1. **Track 1（`crates/core-kernel/**`）**：
   - 引入可插拔 `ActionExecutor`（生产 `OsActionExecutor` 采用参数化 argv 零 shell 注入，测试采用 `RecordingExecutor`），真实执行 `app:*`、`file:*`、`calc:*`、`web:*`、`clipboard:*`、`snippet:*` 与经 `CapabilityBroker` 放行的 `system:*` 命令；
   - 升级 `SearchChanged`：数学表达式实时置顶第 0 行计算结果、`/` 与 `~` 进入实时目录文件浏览（`Tab` 补全目录）、`cb` 剪贴板模式、`sn` Snippets 模式、`gh`/`g`/`wiki`/`mdn` Web 快捷词与 fallback；
   - 每次成功执行更新 `catalog` Frecency 权重并实时重排；为每个选中项构建完整右侧 `ActionCard` + `ResourceList` + `CodeBlock` + `RiskBadge` 预览；实现 `→`/`Tab` 唤起 Universal Actions 动作菜单、`cmd+1`..`cmd+9` 快捷执行、`should_hide_panel` 执行后隐藏信号，以及启动器占位符 `"搜索应用、文件、命令或工作流"`。
2. **Track 2（`crates/platform-macos/**`）**：
   - 通过 `NSWorkspace::sharedWorkspace().iconForFile` 加载真实 `.app`/文件图标（256 条有界缓存，回退 SF Symbols）；
   - 实现左栏视口滚动（支持任意数量结果平滑滚屏）与可见行 1–9 的素面 `⌘1`–`⌘9` 徽标；
   - 完整实现 Alfred 6 键盘与窗口焦点手感（`Ctrl+N/P`、`⌘1`–`⌘9`、`⌘C` 复制结果到 `NSPasteboard`、光标位于末尾时 `→` 打开 Universal Actions、两段式 `Esc` 清词 -> 隐藏并恢复前序应用、失焦自动隐藏、`hasMarkedText()` CJK IME 保护）；
   - 新增常驻模式 `run_resident_panel`：创建素面 `NSStatusBar` 菜单栏图标（显示/打开 Studio/退出）、支持 Carbon 全局热键（默认 `⌥Space`）随时在鼠标所在屏幕中上 1/3 位置呼出/隐藏面板并恢复焦点。
3. **Track 3（`crates/platform-windows/**`）**：
   - 与 macOS 保持一等公民对齐：视口滚动、`Alt+1`–`Alt+9`/`Ctrl+1`–`Ctrl+9` 快捷直达、两段式 `Esc`、多屏 100%/150%/200% DPI 中上 1/3 定位、Win32 安全启动与图标解析契约、显式高对比度占位符与按钮 Token 绑定。
4. **Track 4（`apps/sparkflow-helper/**` + `apps/sparkflow-bar/src/plugins.rs`）**：
   - 完善 `sparkflow-helper` CLI（`--help`、热键/焦点/Snippet 闭环）；
   - 新增 `apps/sparkflow-bar/src/plugins.rs` 独立温路径插件桥接器：扫描 `$SPARKFLOW_DATA_DIR/plugins/`（`workflow.toml`、Alfred Script Filter JSON、WASM 插件清单），通过隔离的 `sparkflow-script-host` / `sparkflow-wasm-host` 进程异步扇出（120ms 硬超时、单调 sequence 丢弃旧结果，100% 遵守 `bar-hot-path-pure`）。
5. **Wave 2 集成（`apps/sparkflow-bar/**` + `tests/golden-ui/**` + `design.md`）**：
   - 串接 `sparkflow-bar` 常驻模式、`--help`、真实 OS 执行与执行后隐藏、温路径插件结果合并、`⇧Enter`/`studio` 按需拉起 `sparkflow-studio`，同步更新 `design.md` 与 `tests/golden-ui` 黄金快照。

## Alternatives considered

- **在 `sparkflow-bar` 进程内直接执行插件脚本或 WASM**：违背三层隔离与 `bar-hot-path-pure` 门禁，一旦插件卡顿或崩溃会拖垮主面板热路径，已否定。
- **使用 shell 字符串拼接调用 `open` / `cmd` 执行应用与命令**：存在命令注入风险，必须使用参数化 `Command::new(...).arg(...)` 与白名单校验，已否定。

## Acceptance criteria

1. `crates/core-kernel` 完整覆盖真实动作执行（`RecordingExecutor` + 安全参数校验）、计算器第 0 行、`/` 与 `~` 文件导航、`cb`/`sn`/Web 模式、Frecency 学习、Universal Actions 与 `cmd+1..9` 快捷执行。
2. `crates/platform-macos` 与 `crates/platform-windows` 完整通过视口滚动、快捷键、两段式 `Esc`、真实图标缓存、常驻热键与多屏定位测试（跨 OS 零 Clippy 告警）。
3. `apps/sparkflow-bar` 在不违反 `workspace-bounds` 前提下实现 `--help`、常驻 `⌥Space` 呼出、扫描本机真实 App 并回车执行、温路径插件异步合并与按需拉起 Studio。
4. 全仓 33 个 crate、`cargo deny check`、`node tools/lint/run-all.mjs`、Studio Web 测试、7 路 GitHub Actions CI 全绿，并经 **Codex GPT 6.3 Ultra** 独立审计签发 `GO`。

## Risks

- 在 macOS 上直接注册全局热键与加载真实应用图标涉及 AppKit/Carbon FFI，需确保在无头 CI runner（无 GUI 登录会话）及 `ubuntu-latest` / `windows-latest` 下所有 `#[cfg(target_os = "macos")]` 路径严格编译零告警且测试可离线确定性通过。
