# Sparkflow 插件开发规范

本目录是第三方插件的最小开发约定。插件只依赖 `sparkflow-plugin-sdk` 与标准库，不能依赖 `sparkflow-bar`、`sparkflow-core-*`、`wasmtime` 或操作系统 API。

## 清单

导出与 `plugin.wit` 对齐的 `PluginManifest`。`id` 使用稳定的小写标识符，`version` 使用完整 SemVer（例如 `1.2.3`），`signer` 写入发布者身份。每项能力声明明确的参数名和 `sensitive` 标记。资源配额必须保守，先调用 `validate_manifest`，再提交给宿主。

## 查询与执行

查询请求带单调递增的 `sequence`。插件应尽快返回有限的 `QueryItem` 列表，不保存宿主状态。执行请求只能使用清单中声明的能力，尊重宿主发出的取消令牌，并通过 `ExecutionEvent` 汇报开始、进度、输出和最终状态。不要把秘密、令牌或大块二进制写入输出事件。

## 本地测试

使用 `FakePluginHost::new` 进行确定性测试。它拒绝无效清单，使用手动推进的时钟，并记录事件。测试应覆盖未知能力、超出配额和取消路径。宿主会再次校验清单，因此插件不得依赖“测试桩已接受”作为准入保证。
