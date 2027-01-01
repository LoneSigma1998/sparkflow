# 从 Alfred 5/6 迁移到 Sparkflow

本指南面向把 Alfred 5 或 Alfred 6 当作日常主力启动器的用户。Sparkflow 保留 Alfred 的快速检索、Snippet、Script Filter 和热键心智模型，同时把 Workflow 运行、权限确认、隔离扩展和审计放进统一的本地运行时。

## 迁移前的边界

Sparkflow 的热路径只使用 Rust Core 的内存索引和不可变 UI 快照。外部脚本、WASM、MCP、复杂预览和 Studio 不进入首帧链路。这样可以把常驻检索与首批渲染留在 Core，避免每次按键都拉起解释器、重新打开数据库、争抢文件锁，再触发 UI relayout。

这条边界让常用启动、搜索和执行保持 Alfred 用户熟悉的节奏。插件生态的上限来自 E2/S3 的独立能力组合：WASM 运行在 OS 沙箱，Script Filter 保持兼容，MCP 提供受策略约束的工具接入，商店用 Ed25519、权限 Diff 和审计链管理发布。扩展因此可以获得比单一脚本目录更强的隔离、组合和治理能力，同时不把复杂性塞回热路径。

迁移后的扩展能力仍然有独立的超时、配额、取消和崩溃域。插件结果异步合并，旧查询序列会被丢弃，插件失败不会阻塞本地结果。性能边界和热路径预算见 [架构共识](ARCHITECTURE.md) 与 [安全模型](SECURITY_MODEL.md)。

## 导入 `.alfredworkflow`

当前 checkout 中 `tools/alfred-importer` 是 `sparkflow-alfred-importer` library target，没有可直接 `cargo run` 的二进制。导入器公开以下 API：

- `sparkflow_alfred_importer::AlfredImporter::import_path`
- `sparkflow_alfred_importer::AlfredImporter::import_bytes`
- `sparkflow_alfred_importer::import_archive`

在 Rust 集成测试或自己的导入命令中调用：

```rust
let result = sparkflow_alfred_importer::AlfredImporter::default()
    .import_path("workflows/My.workflow.alfredworkflow", "imports")?;
println!("{}", result.report_path.display());
```

仓库内的安全回归可以直接运行：

```bash
cargo test -p sparkflow-alfred-importer --locked
```

### 导入器的零信任流程

1. 读取包元数据并以有界流复制到输出目录的 `quarantine-<source_sha256 前 16 位>/`。
2. 拒绝 zip-slip 路径，包括绝对路径、`..`、反斜杠、冒号和 NUL。
3. 拒绝 ZIP symbolic link 以及指向 symbolic link 的父目录。
4. 对包大小、条目数和解压后的真实字节数做硬限制，防止 zip bomb。默认上限是压缩包 50 MiB、2,000 个条目、解压 200 MiB。
5. 对 `info.plist`、脚本候选文件和外部二进制做静态分析。脚本文本扫描上限为 2 MiB，导入过程不执行包内代码。
6. 写入原包、`payload/`、`import-report.json`、`workflow.toml` 和 `layout.json`。`workflow.toml` 通过 `sparkflow-core-ir::parse_files` 校验。

导入报告明确标记 `quarantined=true` 和 `execution_enabled=false`。生成的节点带有 `enabled=false` 与 `quarantined=true` 参数。请先在 Studio 检查脚本、二进制、能力、资源和阻断原因，再通过正常的 Capability Broker 流程授权。不要把隔离目录直接当作已启用的 Workflow。

## Alfred 能力对照

| Alfred | Sparkflow | 迁移注意事项 |
| --- | --- | --- |
| Script Filter JSON v1/v2 | `crates/script-runtime/src/alfred.rs` 兼容解析器，宿主为 `sparkflow-script-host` | 支持 `items`、`rerun`、`variables`、`skipknowledge`、`cache`，以及 item 的 `uid`、`title`、`subtitle`、`arg`、`autocomplete`、`valid`、`match`、`type`、`icon`、`mods`、`text`、`quicklookurl`、`variables`。`arg` 可为字符串或数组。 |
| Snippet 动态占位符 | `sparkflow-helper` 的 Snippet 展开器 | 支持 `{date}`、`{time}`、`{clipboard}`、`{cursor}`。Secure Input 开启时，当前按键和后续输入都不会进入展开器。 |
| 全局热键 | `hotkey.register` / `hotkey.resolve` / `hotkey.release` / `hotkey.list` | 租约作用域为 `global` 或 `workspace:<id>`。工作区租约可以遮蔽全局租约，冲突不会静默抢占。 |
| 工作区热键 | 同一组 hotkey lease API | 切换工作区时只解析当前工作区与全局有效租约。 |
| 剪贴板历史 | Core 的 `clipboard.sqlite` append-only 历史 | 记录可被隐私规则标记为敏感，第三方扩展只能读取授权快照或派生结果，不能改写原始日志。同步默认关闭。 |

### Script Filter 兼容细节

- 输入和输出都经过进程外宿主，不把 Python、Node、Bash 或其他解释器放入 `sparkflow-bar`。
- 默认单次输入上限为 1 MiB，单次结果最多 1,024 个 item。
- `rerun` 只接受 0.1–5 秒，`cache.seconds` 只接受 0–31,536,000 秒。
- `quarantine` 与 `enabled` 是独立的信任状态。未显式允许的脚本保持不可执行。
- 结果必须是受约束的 Alfred JSON 对象。非法字段、超长帧和未知字段按宿主策略失败关闭。

### Snippet 迁移建议

先迁移不包含副作用的文本模板，再迁移需要读取剪贴板或光标位置的模板。未知占位符会保留原文，便于发现 Alfred 专属扩展。Secure Input 保护优先于展开，支付、密码管理器和安全输入框不会接收 Snippet 注入。

## 迁移后的权限审查

Alfred Workflow 的脚本习惯通常把文件、网络和系统自动化混在一个进程中。Sparkflow 将每个节点的 capability、资源范围、签名者、依赖锁和策略版本纳入审查。副作用分为 `pure`、`reversible`、`compensable`、`irreversible` 四级，跨边界写入、敏感数据和不可逆动作进入明确确认态。详见 [Security Model](SECURITY_MODEL.md)。

升级商店包前先查看 Permission Escalation Diff。扩权升级必须重新获得用户批准，旧版本可回滚。发布者签名、Entitlement、Capability 和当前 Policy 分开验证，签名本身不会自动获得系统权限。

## 迁移检查清单

- [ ] 用隔离 API 导入并保存 `import-report.json`。
- [ ] 审查每个脚本、二进制、能力和资源范围。
- [ ] 把高风险 Script Filter 改为声明式 `workflow.toml` 或隔离 WASM。
- [ ] 在 Studio 完成 `Draft → TypeCheck → Permission Review → Dry-Run Simulated → Local Install`。
- [ ] 为全局和工作区热键分别检查冲突。
- [ ] 选择性开启剪贴板同步，确认敏感项不会入队。
- [ ] 对每次扩权升级查看 Diff，确认后再安装。
