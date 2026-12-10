# Antigravity App 平台提示词与设备遥测边界

研究日期：2026-12-10。对象为官方 Linux x64 App 2.39.0，内置 language server 构建 CL 1038497264。本次只分析既有隔离 App + 模拟 Google 上游捕获和本地发布文件，没有调用真实 Google 推理服务，也没有实测 macOS/Windows 发布包。

## 已确认：平台信息在本地 language server 中进入模型请求

隔离捕获的 `v1internal:streamGenerateContent?alt=sse` 主对话请求在**到达 ccdist 网关之前**已经包含：

```text
request.systemInstruction.parts[0].text:
  <user_information>
  The USER's OS version is linux.
  ... default project directory at <isolated-home>/.gemini/antigravity/scratch.
  App Data Directory: <isolated-home>/.gemini/antigravity
  Conversation ID: <conversation-id>
  Artifact Directory Path: <isolated-home>/.gemini/antigravity/brain/<conversation-id>
  </user_information>

request.tools[].functionDeclarations[name=run_command].description:
  Execute a command in the workspace. Operating System: linux. Shell: bash.
  Each command runs in a new session ...
```

同一次捕获还包含独立的会话标题生成请求，其 `systemInstruction` 是标题生成规则，没有上述平台段。因此不能假定每一种推理请求都有相同系统提示词。

Linux `resources/bin/language_server` 内保留 Go 函数名表。恢复函数位置并用 `objdump` 检查后，确认：

| 本地函数 | Linux 发布文件中的证据 |
|---|---|
| `cortex/mixins.(*UserInformationSection).Content`，入口 `0x7eae180` | `0x7eae4d5` 直接加载常量 `linux`；`0x7eae4fd` 加载 `The USER's OS version is %s.`；`0x7eae518` 调用 `fmt.Sprintf`。还调用 `BuildWorkspacePrompt`、`ResolveRunCommandDirs`、`ArtifactDirPromptLine`，生成工作区和本地路径信息。 |
| `oneharness/internal/tools.newRunCommandToolWithOptions`，入口 `0x7d1a5e0` | `0x7d1aa72` 加载同一个 `linux` 常量并写入工具实例。 |
| `oneharness/internal/tools.(*RunCommandTool).Description`，入口 `0x7d1ab00` | 本地格式化 `Operating System: %s. Shell: %s.`；调用 `isWindowsPowerShell`，匹配时追加 Windows PowerShell 5.1 的命令语法指导。 |

这是本地构造证据，不只是二进制中存在未使用的提示词字符串。Linux 的用户信息 OS 来自编译进 LS 的常量；这条路径没有从 Google HTTP header 或遥测 metadata 读取 OS。工具的 shell 信息来自本地工具配置，不能据此推导所有平台都使用 `bash`。

`resources/app.asar` 的 `dist/languageServer.js` 选择 `language_server.exe` 或 `language_server`，启动该进程，并把登录 shell 环境传给它（约第 89、237、289 行）。`dist/main.js` 从 LS 端口构造本地 Hub 页面 URL（约第 177、582 行）。检查到的 Electron 主进程代码负责进程、窗口和环境；平台提示词的上述构造函数位于 Go LS。未对全部内嵌 Web UI 代码或独立 CLI 版本做完整调用链审计。

## 三种平台的结论及未知项

| 范围 | 结论强度 |
|---|---|
| Linux App 2.39.0 | 已确认：本地 LS 把 Linux、shell 和本地目录放进推理正文。 |
| macOS / Windows | 未实测发布包或捕获。共享 LS 代码存在 PowerShell 专用提示分支，Electron 也有平台进程选择；可以推断本地平台/执行环境会参与提示构造，但不能声称已验证准确 OS 文本、默认 shell、工具集合或所有平台差异。 |
| Windows App 使用 WSL / 远程环境 | Electron 明确支持通过 WSL 启动 LS。应区分桌面宿主与执行环境；不能仅凭桌面 App 平台判定模型应收到的终端 OS。 |
| Google 服务端追加提示或选择工具 | 本地捕获无法确定服务端是否另有处理。没有证据证明上游会或不会依据 HTTP User-Agent 的 OS/arch、`loadCodeAssist.metadata.platform` 等字段改变提示词、功能或模型路由。 |

捕获中推理请求的顶层字段为 `project`、`requestId`、`request`、`model`、`userAgent`、`requestType`；`userAgent` 为 `antigravity`，没有独立 OS metadata。HTTP User-Agent 则单独为：

```text
antigravity/hub/2.39.0 (aidev_client; os_type=linux; arch=amd64; cl=1038497264)
```

`loadCodeAssist` 捕获的 metadata 只有 `ideType: ANTIGRAVITY`；`listExperiments` metadata 只有 `updateChannel: stable`。协议中的 `ClientMetadata` 确实声明了 `platform` 字段，但这次样本没有提供跨平台对照。上述观察不能支持“更改 HTTP User-Agent 或初始化 metadata 绝不会影响上游行为”的结论。

## 网关归一化应遵守的范围

仅在已识别的遥测端点和字段路径内归一设备信息。Google `/log` 的设备 envelope、已知 analytics extra 设备字段、遥测 runtime 的 OS/具名本地路径，以及 `recordTrajectoryAnalytics.metadata` 的设备字段，与模型实际使用的执行环境是不同层次。

必须保留：

- 推理正文原始字节，包括 `request.systemInstruction`、`contents`、`tools`、labels、生成配置和会话字段。不能扫描文本并替换 `linux`、`darwin`、`windows`、shell 或路径。
- trajectory 正文、用户/模型消息、工具参数和结果中的路径与平台信息；这些可能直接决定命令和文件操作是否正确。
- 本地进程环境、shell 配置、工作目录、WSL/SSH/远程执行环境，以及具备功能含义的 OS 字段。例如协议里的 `GetAvailableCascadePluginsRequest.os`、`GetCascadePluginByIdRequest.os` 是独立业务字段，不应因为字段名叫 `os` 就按遥测处理。
- App/LS 版本、会话/事件/trajectory ID、功能开关和 experiment 数据；它们不属于本次设备归一化的目标。

在上述范围内修改遥测不会重写本地已经构造好的平台提示词。这个结论只针对本地构造与转发边界，不代表已经证明 Google 服务端完全忽略遥测或其他设备字段。

同一官方 App 的后续隔离验证将服务端归一 OS/arch 强制设为 `service-os` / `service-arch`，并同时记录网关入站和模拟 Google 上游收到的请求。对两条 `streamGenerateContent` body 解码后逐字节比较，均完全一致；主对话仍含 `OS version is linux` 和 `Operating System: linux. Shell: bash.`。六批 `/log` 到达测试上游，其中三批 body 含 `service-os`，五批含版本 `2.39.0`。这直接验证设备遥测改写与推理正文保持可以同时成立；模拟上游不能验证真实 Google 的内部行为。

## 可复核证据

原始捕获含短期网关凭据，不应提交仓库或直接打印全部 headers/带查询参数 URL。本报告只保留无凭据的摘录。当前研究目录为 `/tmp/ccdist-agy-app-research/`：

- `captured.json`：网关入站捕获，`base64` 为请求 body；按 `streamGenerateContent` 路径及系统提示词区分标题生成和主对话请求。
- `forwarded.json`：后续验证的测试上游捕获，`body` 为 base64；用于与入站 body 逐字节比较及确认 `/log` 正常转发。
- `platform-prompt-capture-evidence.json`：脱敏的平台段、工具描述及安全字段摘录。
- `user-information.disasm`、`run-command-constructor.disasm`、`run-command-description.disasm`：上述本地函数的反汇编。
- `descriptors.json`：从 LS 提取的协议字段描述。
- `asar-platform-evidence/dist/languageServer.js`、`dist/main.js`：从官方 asar 提取的进程和页面启动代码。

临时证据目录不会随仓库分发；地址和行号仅适用于此发布文件。可用以下 SHA-256 标识本次样本：

```text
language_server  eefcc4027dabe3b080568c72503b76db6fd07fd90dcbbb47955b76dc54227432
app.asar         5648860bfb7c4ed5fca02c94a1f5bc3b373efd906c9b91f11eeab5b605610677
```
