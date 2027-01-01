# Sparkflow Starter Plugins

本目录提供 3 个开箱即用的离线主力插件示例，覆盖 Alfred 兼容 Script Filter v2 与可由 `sparkflow-package-signer` 签名的声明式 Workflow 包。完整扩展协议与隔离约束见 [PLUGIN_SDK_GUIDE.md](../../docs/PLUGIN_SDK_GUIDE.md)。

## 插件清单

| 目录 | 插件 ID | 类型 | 触发词 | 输入示例 | 输出内容 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [git-quick-status/](git-quick-status/) | `starter.git-status` | Alfred Script Filter v2 (`/bin/sh`) | `gs` | `gs`、`gs /path/to/repo` | 当前分支、变更文件统计（staged / modified / untracked）、最近提交（短 SHA + 标题） |
| [timestamp-converter/](timestamp-converter/) | `starter.timestamp` | Alfred Script Filter v2 (`python3`) | `ts` | `ts`、`ts now`、`ts 1700000000`、`ts 2026-01-01T00:00:00Z` | Unix 秒级时间戳、Unix 毫秒级时间戳、ISO-8601 UTC、本地时区时间（4 条结果，支持 `arg` 复制） |
| [uuid-generator/](uuid-generator/) | `starter.uuid-generator` | 声明式 Workflow (`workflow.toml` + `manifest.json` + `dependency.lock` + `run.py`) | `uuid` | `uuid`、`uuid <text>` | RFC 4122 UUID v4、12 位 base36 短 ID、SHA-256 摘要（未传参时对新 UUID 计算） |

## 一键安装与离线验证

安装脚本位于 [scripts/install-starter-plugins.sh](../../scripts/install-starter-plugins.sh)，默认安装目录为 `$SPARKFLOW_DATA_DIR/plugins`（未设置时回退到 `~/.local/share/sparkflow/plugins`）：

```bash
# 安装到默认插件目录并执行离线 smoke 验证
bash scripts/install-starter-plugins.sh --verify

# 安装到指定目录并验证（适合沙盒测试）
bash scripts/install-starter-plugins.sh --target /tmp/sparkflow-starter-test --verify
```

## 单插件手工调试

```bash
# Git Quick Status（在任意 Git 仓库路径下运行）
/bin/sh examples/plugins/git-quick-status/run.sh .

# Timestamp Converter
python3 examples/plugins/timestamp-converter/run.py 1700000000
python3 examples/plugins/timestamp-converter/run.py 2026-01-01T00:00:00Z

# UUID Generator
python3 examples/plugins/uuid-generator/run.py
python3 examples/plugins/uuid-generator/run.py sparkflow
```

## 声明式插件签名与验签示例

`uuid-generator` 遵循 `sparkflow-package-signer` 严格 schema（`manifest.json` + `workflow.toml` + `dependency.lock`），可直接执行 Ed25519 签名与验证（envelope 必须输出到包目录之外）：

```bash
cargo run -p sparkflow-package-signer -- keygen /tmp/sf.key /tmp/sf.pub
cargo run -p sparkflow-package-signer -- sign examples/plugins/uuid-generator /tmp/sf.key starter-key /tmp/uuid.envelope.json
cargo run -p sparkflow-package-signer -- verify /tmp/uuid.envelope.json examples/plugins/uuid-generator /tmp/sf.pub
```
