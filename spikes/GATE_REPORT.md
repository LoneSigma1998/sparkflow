# Sparkflow M0 GPUI Gate 实测报告

日期是 2027-01-01。测试主机是 Apple Silicon macOS 27.0.1，Xcode 选择为 `/Applications/Xcode.app/Contents/Developer`，`rustc 1.100.1`，`cargo 1.100.1`。

本报告只记录当前 worktree 真实执行得到的结果。没有用估算值填补没有完成的真机项目。

## 1. 夹具与实现范围

`tools/fixture-generator` 使用固定 seed `0x5350_4152_4B46_4C4F` 生成精确 50,000 条记录。记录平均分为 `zh`、`en`、`ja`、`ko`、`emoji` 五个语言族，每族 10,000 条。数据包含 CJK、Emoji、命令行、深层路径和确定性的 Frecency 权重。

真实 JSONL 输出结果如下。

| 项目 | 实测值 |
| --- | ---: |
| JSONL 行数 | 50,000 |
| JSONL 字节数 | 20,189,840 |
| 每语言记录数 | 10,000 |
| 最大路径深度 | 11 |
| 含 Emoji 的记录 | 7,574 |

两个 Spike 都通过 path dependency 直接调用 `generate_fixtures()`，没有各自生成第二套夹具。

GPUI Spike 默认运行 headless benchmark。`gpui-ui` feature 负责真实窗口代码。原生 Spike 使用 `objc2`、`objc2-app-kit` 与 `objc2-foundation`。

## 2. 构建与运行数据

以下是清理 release 产物后重新执行的构建时间。GPUI 的 headless release 构建仍会编译完整 `gpui 0.3.0` 依赖图。

| 组件 | Release wall time | 二进制大小 |
| --- | ---: | ---: |
| fixture-generator | 4.78 s | 496,944 bytes |
| gpui-gate headless | 58.34 s | 650,064 bytes |
| native-macos-spike | 23.81 s | 620,224 bytes |

50,000 条过滤基准使用 1,000 次查询。两端使用相同 fixture，查询集合为 ASCII、中文、日文、韩文和 Emoji。两端的过滤实现不同，GPUI Spike 使用子序列模糊评分，原生 Spike 使用大小写折叠后的包含匹配，因此延迟只用于当前 Spike 的工程信号，不代表最终搜索算法定案。

| 组件 | 样本数 | p50 | p95 | p99 | 结果校验 |
| --- | ---: | ---: | ---: | ---: | ---: |
| GPUI headless | 1,000 | 39.431 ms | 42.109 ms | 47.003 ms | 75,000 |
| macOS AppKit | 1,000 | 18.584 ms | 20.211 ms | 24.521 ms | 13,689,875 |

120 FPS 对应单次更新约 8.33 ms。当前两个实现的过滤延迟都高于这个数值，因此 50k Gate 不能标记为通过。

RSS 采样也分开记录了 UI 进程和 headless benchmark。GPUI UI 没有成功编译，所以没有伪造 UI RSS。GPUI headless benchmark 的 `/usr/bin/time -l` 最大 RSS 是 35,520,512 bytes，约 33.9 MiB。原生 AppKit 窗口在 2 秒采样时输出 `phys_footprint=53,822,520` bytes，约 51.4 MiB，`resident_size=115,654,656` bytes，约 110.3 MiB，进程内 `/bin/ps` 输出 `rss=112,944 KB`，外部 `ps` 在 3 秒读到 112,928 KB。原生 benchmark 自身最大 RSS 是 36,945,920 bytes，约 35.2 MiB。phys_footprint 落在 V1 计划的 40–70 MB 私有内存预算内，rss 仍包含共享系统框架页，因此两者同时保留。

GPUI UI feature 的真实构建命令是

```text
cargo check --manifest-path spikes/gpui-gate/Cargo.toml --features gpui-ui
```

真实阻断来自 `gpui_platform_apple 0.3.0` 的 Metal build script。

```text
metal shader compilation failed
cannot execute tool 'metal' due to missing Metal Toolchain
use: xcodebuild -downloadComponent MetalToolchain
```

因此 GPUI UI 没有真实启动、IME、VoiceOver 或 NSPanel 运行时数据。headless benchmark 只证明 GPUI crate 与搜索基准代码可编译运行。

原生 AppKit 默认窗口真实启动并保持事件循环。日志确认了 `Accessory` 激活策略、`Borderless`、`NonactivatingPanel`、浮动层级、38 px `NSTextField`、视口内四行和显式 accessibility label。根据 AppKit 规范，`CanJoinAllSpaces` 与 `MoveToActiveSpace` 互斥。实现已改为 `CanJoinAllSpaces | FullScreenAuxiliary | Transient | IgnoresCycle`，没有调用会抢前台焦点的 `app.activate()`。UI 模式不再生成 50,000 条 fixture，也没有 `Box::leak`。50k 数据只在 `--bench` 路径按需加载。

## 3. 七项一票否决 Gate

状态含义只使用 `PASS`、`FAIL`、`BLOCKED` 和 `NEEDS_WINDOWS_VERIFY`。`BLOCKED` 表示当前环境或缺少真机工具导致没有可宣称的实测结论。

| Gate | GPUI | macOS 原生薄壳 | 真实依据 |
| --- | --- | --- | --- |
| 1. macOS 全屏浮窗与焦点回贴 | **BLOCKED** | **BLOCKED** | GPUI UI 被 Metal 阻断。原生 panel 真实显示并使用 `CanJoinAllSpaces | FullScreenAuxiliary | Transient | IgnoresCycle` 与 `Accessory`，但 Esc 后原窗口焦点回贴没有被物理注入验证。 |
| 2. Windows 异构 DPI 与稳态内存 | **NEEDS_WINDOWS_VERIFY** | **NEEDS_WINDOWS_VERIFY** | 本机没有 Windows 100%/150% 双屏环境。macOS 原生 UI 的 phys_footprint 约 51.4 MiB，不能替代 Windows RSS 结论。 |
| 3. CJK IME 组合态压力 | **BLOCKED** | **BLOCKED** | GPUI UI 未运行，且 Spike 没有可核验的 markedText 事件回放。原生使用 NSTextField 原生输入客户端，但拼音、双拼、Enter、Esc、方向键压力没有在本次会话注入。 |
| 4. 50,000 条真实混合虚拟列表 | **FAIL** | **FAIL** | 两端都完成 50k 过滤基准，但 p50 分别为 39.431 ms 和 18.584 ms，均高于 8.33 ms 的 120 FPS 单次更新预算。GPUI 窗口本身未运行，原生窗口只渲染视口内四行，未完成滚动帧率录制。 |
| 5. macOS VoiceOver | **BLOCKED** | **BLOCKED** | GPUI 无运行时无障碍树可检查。原生为搜索框、列表、选中行和动作卡设置了 accessibilityLabel，但本次没有启动 VoiceOver 并读取实际播报树。 |
| 6. Windows Narrator | **NEEDS_WINDOWS_VERIFY** | **NEEDS_WINDOWS_VERIFY** | 没有 Windows UIA/Narrator 真机。 |
| 7. 托盘、弹窗与生命周期 | **BLOCKED** | **BLOCKED** | GPUI UI 未构建。原生 panel 真实显示，且 SIGTERM 后进程退出，但没有托盘菜单、真正 Action Popover 边界和幽灵窗口检查的完整演示。 |

## 4. API 能力观察

### GPUI

当前可编译的 crate 是 `gpui 0.3.0`。Spike 使用 `WindowKind::Floating`、GPUI view、焦点句柄、三态键盘 reducer 和 50k headless benchmark。`WindowOptions` 探针没有给出 `NSPanel` 的 `nonactivatingPanel`、collection behavior 或焦点回贴配置入口。GPUI UI 还没有进入可执行阶段，所以不能把 crate 中的 accesskit 或 IME 相关依赖当作 VoiceOver 或 markedText 实测通过。

### macOS AppKit

原生代码显式构造 `NSPanel`，使用 `Borderless | NonactivatingPanel`，设置 `Accessory` 激活策略和浮动层级，创建 38 px `NSTextField`，并给搜索框、列表、选中行和动作确认卡设置 accessibilityLabel。collection behavior 使用 `CanJoinAllSpaces | FullScreenAuxiliary | Transient | IgnoresCycle`。`KeyboardMode` 单测覆盖列表、Action Popover、权限确认三态，保证 Enter 在确认态不会和列表态重复解释。UI 路径只创建四个视口行，50k fixture 仅由 benchmark 路径加载。

## 5. M0 裁决

M0 的七项 Gate 没有全量通过，GPUI 不能进入 M1 主线。建议 M1 立即锁定双端原生薄壳路线。

- macOS 采用 AppKit `NSPanel`、`Accessory` 激活策略、正确的全屏 collection behavior、原生 `NSTextField` 和 VoiceOver 语义节点。phys_footprint 已在约 51.4 MiB 的实测值内。
- Windows 采用计划中的 Win32、Direct2D、DirectWrite、DirectComposition、原生 Edit/RichEdit 与 UIA。Windows DPI、微软拼音、微信输入法、Narrator 和托盘必须在 Windows 真机 Gate 重新执行。
- GPUI Spike 保留为实验基线。若未来补齐 Metal Toolchain，仍需重新跑 7 项 Gate，尤其是 markedText、VoiceOver、Windows Narrator 和全屏焦点回贴，不能只凭当前 headless benchmark 翻案。

这个结论遵循 V1_FULL_PLAN.md 的一票否决规则。当前数据足够做路线拍板，但不足以宣称 Windows 或 VoiceOver 已经通过。
