# Antigravity Google 登录账号接入与实测

验证版本：Linux x64、原版 `agy 1.5.27`、Node.js 24.23.0。2026-12-09 在本机用官方 `agy update` 从 1.5.21 更新到 1.5.27，再次检查显示已是最新版。适配的是 **Antigravity Google 个人登录（consumer）**，通过同一网关把一个服务端托管账号分配给多个用户。Gemini API Key、ADC、企业登录和原生 LLM gateway 模式不在这个适配器的支持范围内。

## 管理员接入

构建并升级现有数据库；迁移 002 给已有账号增加 `provider=anthropic`，保留原有账号、加密凭据、会话和用量。新建 Google 账号使用 `provider=antigravity`，认证类型为 `oauth`。

```bash
npm run build
ccdist-server migrate
ccdist-server add-upstream --name google-pool --provider antigravity \
  --auth-type oauth --credential-file ./google-oauth.json
ccdist-server create-user --username alice
ccdist-server bind-upstream --username alice --account google-pool --binding-mode pool
ccdist-server issue-bootstrap-token --username alice
```

凭据文件使用 `0600` 权限，内容如下（值均为占位符）：

```json
{
  "access_token": "GOOGLE_ACCESS_TOKEN",
  "refresh_token": "GOOGLE_REFRESH_TOKEN",
  "expires_at": 1800000000000,
  "client_id": "DESKTOP_OAUTH_CLIENT_ID.apps.googleusercontent.com",
  "client_secret": "MATCHING_DESKTOP_OAUTH_APPLICATION_CONFIG",
  "profile": { "id": "GOOGLE_ACCOUNT_ID", "email": "pool@example.com", "name": "Pool" }
}
```

`expires_at` 为毫秒时间戳。`client_id` / `client_secret` 必须与签发此 refresh token 的原生 OAuth 应用匹配。个人账号的 `client_id` 省略时使用实测 1.5.27 的公开桌面应用 ID；`client_secret` 必填，随账号令牌一起加密保存，不出现在日志、客户端配置或账号摘要中。缺失时立即拒绝导入，避免账号只在 access token 过期前可用。

也接受原版文件登录 JSON 的 `{ "token": { "access_token", "refresh_token", "expiry" }, "auth_method": "consumer", "id_token_email": ... }` 格式，但需在**提供给管理员导入的文件**顶层补入对应的 `client_secret`。原生 token 文件通常位于 `~/.gemini/antigravity-cli/antigravity-oauth-token`。启动器不会自动读取或复制此真实文件，也不会自动导入本机账号。管理员通过 `--credential-file` 或 `--credential-stdin` 明确提供凭据；配置好后，真实 Google access/refresh token 只保存在服务端。

Google 上游 access token 接近过期时，服务端向固定的 `https://oauth2.googleapis.com/token` 发送表单刷新，保留未轮换的 refresh token；并发请求共用一次刷新，数据库 CAS 防止覆盖新凭据。`invalid_grant` 标记账号需要重新授权，临时错误沿用现有退避机制。

## 用户运行

```bash
ccdist login --server https://ccdist.example.com --token-stdin
ccdist status
ccdist run-agy
ccdist run-agy -p "reply ok"
ccdist run-agy --model gemini-3.1-pro-high --output-format json -p "reply ok"
ccdist run-agy models
ccdist run-agy usage
ccdist run-agy -- --help
ccdist usage --by-model
```

模型名以上游原生 `models` 返回结果为准。`run-agy` 后的参数原样交给 `agy`，开头可选的 `--` 被移除；只有单独的 `run-agy -h` / `--help` 显示启动器帮助。退出码、信号和终端由共用启动流程处理。`CCDIST_AGY_PATH` 覆盖可执行文件路径。客户端和服务端都限制已验证版本；日常经启动器运行时关闭原生自更新，直接运行 `agy update` 仍可由用户更新原版程序。

## 桌面 App

支持 Linux x64 与 Windows x64 的官方 Antigravity App 2.39.0。先自行安装 App，并使用已有的 `ccdist login` 或 `ccdist install` 配置网关登录，然后运行：

```bash
CCDIST_AGY_APP_PATH=/absolute/path/to/Antigravity-x64/antigravity ccdist run-agy-app
```

也可将 `antigravity` 可执行文件放在 `PATH` 中。启动器读取 App 的 `resources/app.asar` 版本元数据；其他版本会被拒绝。`run-agy-app --` 后的参数传给 App。保持启动器运行直到退出 App；退出后撤销本次会话并删除隔离数据。App 的设置、对话历史和首次使用引导目前不跨运行保存。CLI 的 `agy-settings.json` 不用于桌面 App。

Windows 会自动查找 `antigravity.exe` 和 `%LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe`。CLI 会自动查找 `%LOCALAPPDATA%\agy\bin\agy.exe` 或 `PATH` 上的 `agy.exe`；也可设置 `CCDIST_AGY_PATH` 或 `CCDIST_AGY_APP_PATH`。Windows 隔离登录使用本次 run 专属的 `USERPROFILE`、`APPDATA`、`LOCALAPPDATA` 和临时目录，网关状态根目录限制为当前 Windows 用户与 SYSTEM 可访问。系统 ACL 是文件保密边界，Windows 不使用 POSIX 文件模式位。Windows 本机未随附 OpenSSL 时，安装 OpenSSL 3 并设置 `$env:CCDIST_OPENSSL = 'C:\path\to\openssl.exe'`，然后运行 `ccdist run-agy` 或 `ccdist run-agy-app`。

桌面语言服务读取独立的 `.gemini/jetski-standalone-oauth-token`，启动器在私有 HOME 中写入本次 run 的令牌，真实 Google 凭据仍只在服务端。默认禁止非受控主机的原始代理隧道；需要外部网络功能时可明确设置 `CCDIST_TUNNEL_POLICY=public` 或使用 `CCDIST_TUNNEL_ALLOW`。桌面使用的 `aicode.googleapis.com` 和 `generativelanguage.googleapis.com` 也由代理拦截，未知路径不会直通；尚未适配的功能可能不可用。`www.googleapis.com/oauth2/v3/tokeninfo`、`buildWithGooglePlugins` 及 aicode 配置/扩展搜索采用精确路由转发；tokeninfo 只允许查询当前 run，服务端将查询令牌替换为固定账号的 Google access token。

已在虚拟显示器中用官方 App 和模拟网关完成登录、模型目录及界面问答；实测两次生成请求进入原有计量路径。另用服务端托管的真实 Google 账号启动 App，产生两条 completed/final 账本记录。运行期间的 App 子进程继承隔离 HOME 和代理，退出时清理 run。上面的验证使用测试环境作为 root，故仅在测试命令中传入了 Electron 的 `--no-sandbox`；普通用户无需该参数。

创建 run 时发送 `{ "client": "agy" }`，仅从该用户绑定的 Google 账号中选择并固定本次账号。`ccdist run` 发送 `client=claude`，只选择 Anthropic 账号。账号池可以同时绑定两种提供方；新老网关的默认上下文仍按 Anthropic 解释。

每次运行创建 `CCDIST_HOME/runs/<run-id>/agy-home/`。只有子进程的 HOME 和 XDG 目录指向此私有树；调用者的环境不变。原生文件登录里写入的是本 run 的 `ccd_acc_*` / `ccd_ref_*`，并强制文件存储，隔离系统 keyring。继承的 `AGY_*`、`ANTIGRAVITY_*`、Google/ADC/Gemini 密钥、外部模型网关和代理覆盖被清除，再设置本次回环代理与 CA。原生访问 `oauth2.googleapis.com/token` 时，网关本地轮换 run 令牌；不会把这个刷新请求送给 Google。隔离目录初始化本地外观引导状态，避免每次 run 都重新选择配色；Google 服务端的真实资格检查仍正常执行。

退出后撤销 run 并删除其私有树。权限 allow/ask/deny、agentMode、toolPermission、sandbox 和基础模型/主题偏好经过白名单过滤，另存为 `agy-settings.json`；并发修改加锁合并。不会持久化登录、ADC、modelProvider、hooks、MCP、插件配置或可执行辅助程序。原生会话历史随 run 删除，因此跨 run 的 `--continue` / `--resume` 不保留历史。

## 实测路由

本机 1.5.27 实际使用 `daily-cloudcode-pa.googleapis.com`；也管理稳定域名 `cloudcode-pa.googleapis.com`。只开放下列明确路径，不接受任意 Google URL。

| 主机 / 端点 | 行为 |
|---|---|
| 两个 Cloud Code 主机 `POST /v1internal:streamGenerateContent`、`:generateContent` | 注入固定 Google 账号凭据；原字节透传；配额和分用户计量 |
| `POST /v1internal:loadCodeAssist`、`:fetchUserInfo`、`:fetchAvailableModels`、`:retrieveUserQuotaSummary`、`:fetchAdminControls`、`:listExperiments` | 固定 Google 账号的原生资格、模型、用量和配置读取，不计模型 token |
| 两个 Cloud Code 主机 `GET /v1internal/cascadeNuxes` | 交互终端触发的原生引导提示读取，不计模型 token |
| 两个 Cloud Code 主机 `GET /v1internal/buildWithGooglePlugins` | 桌面插件目录读取，转发上游真实响应 |
| `GET aicode.googleapis.com/v1alpha:fetchConfig`、`/v1alpha/remote:searchExtensions` | 桌面配置及扩展搜索，使用固定 Google 账号；业务查询参数（包括平台选择）保持原值 |
| `POST /v1internal:countTokens` | 不计模型 token；此路由来自协议描述，当前 headless 实测没有触发 |
| `GET www.googleapis.com/oauth2/v2/userinfo` | 固定 Google 账号的个人信息 |
| `GET www.googleapis.com/oauth2/v3/tokeninfo` | 查询固定 Google 账号的真实令牌信息；不向 Google 发送网关令牌 |
| `POST oauth2.googleapis.com/token` | 本地 run 令牌轮换；接受原生表单，真实上游不会收到网关 refresh token |
| `POST play.googleapis.com/log` | 转发 protobuf 日志；服务端只归一已确认的具体设备字段，不计模型 token |
| `POST /v1internal:writeTrajectoryAcls` | 使用固定账号凭据转发真实 ACL 写入，原始请求体保持不变 |
| `POST /v1internal:recordTrajectoryAnalytics` | 转发真实轨迹上报；服务端只归一 metadata 的具体设备字段，轨迹正文保持不变 |

### 遥测与设备字段

客户端不执行设备特征归一，服务端网关统一处理。Google 遥测默认上传，不再在客户端或网关本地返回固定的 `200 {}`；上游成功、失败及响应体沿原转发链路返回。Google 路由不采用历史 `sink_200` 策略，该值在 Google 账号上按设备归一后转发处理。显式 `telemetry=forward` 保留请求体原字节；其他值只执行下面的设备字段归一。

`play.googleapis.com/log` 的 protobuf 字段来自官方 App 2.39.0 自带协议描述：`LogRequest.log_events(3)` → `LogEvent.source_extension(6)` → `JetskiTelemetryExtension`。只对日志源 2747 按此结构处理：OS(18)、arch(19)、host_identifier(34)，以及 analytics_event_metadata(6) 中 extra 的具名设备属性。机器/设备/安装标识归一为网关记录的安装 ID，OS/架构使用账号 `telemetryNormalization.os/arch` 配置（默认实际服务端 OS/架构）；具名设备路径按 `removeLocalPaths` 移除。RuntimeEnvironment 只处理 OS 和已确认的绝对可执行文件路径。

事件名称、时间、指标、App/IDE 版本、产品名称、会话 ID、用户信息、同意选项、实验和功能字段不变。其他日志源（例如 Clearcut 自身指标）、未知字段、重复字段及未知二进制载荷保留，不尝试用字符串全局替换。`recordTrajectoryAnalytics` 只处理顶层 metadata 及其 runtimeEnvironment 中的具名设备字段，不遍历 trajectory 步骤、文本或工具结果。Google 遥测及 gzip 解压后的正文均受 2 MiB 上限约束，非法报文明确报错，不伪造上游成功。

设备归一不会修改推理请求中的 `systemInstruction`、`tools`、shell、路径或平台运行配置；这些内容用于实际工具执行。平台提示词生成位置及验证边界见 [平台提示词研究](./antigravity-platform-prompts.md)。官方 App 的隔离动态验证中，将服务端遥测 OS/架构设置为独立值后，6 批二进制日志仍转发到测试上游；两条生成请求与客户端原始正文逐字节相同，主请求保留 Linux/bash 提示。模型目录的输出预算裁剪仍是网关实际限额，与设备归一无关。

2026-12-10 的真实 Google 桌面验收进一步确认：7 批 `/log`、轨迹分析、ACL 和 tokeninfo 均返回真实上游 200；主回复与标题生成分别产生 completed/final 账本记录，合计 13,366 token。补齐 aicode 路由后，独立启动验收确认配置和扩展搜索均返回真实上游 200，未再发送模型消息。脱敏结果见 [桌面遥测验收](./antigravity-app-telemetry-acceptance.json)。

上游凭据只注入相应提供方的允许主机。Google 账号不能访问 Anthropic 路由；Anthropic 账号不能访问 Google 路由。Google 本地刷新也拒绝控制会话和其他提供方的 refresh token，而且拒绝时不会消耗它。

原生生成请求结构为 `{ project, requestId, request, model, userAgent, requestType }`，内容、工具声明、模型配置及功能资格属性保持原样。网关只对有界副本检查模型和 `request.generationConfig.maxOutputTokens`；支持有界 gzip 解压检查。推理响应按 chunk 原字节传回，复用现有背压、取消、超时、撤销与幂等结算。

**模型目录公布网关限制**：真实 Gemini 4 模型的默认 `maxOutputTokens` 可达 262,144，高于网关默认的 128,000。`fetchAvailableModels` 的成功 JSON 响应经过有界解析，将超过网关限制的 `maxOutputTokens` 下调；模型标识、名称、版本与功能属性保留，压缩与长度/签名缓存头重新处理。原版 CLI 因而自行构造符合网关预算的请求，不必修改推理请求体或放宽配额。只有这个辅助目录响应使用完整缓冲，推理仍直接流式透传。

## 用量口径与验证

Google SSE 的 `data:` 是 `{ "response": { "candidates": [...], "usageMetadata": {...} } }`，与 Anthropic 的命名 SSE 事件不同。Google 计数是累计快照，每个新快照替换旧值，不相加。

- `input_tokens = promptTokenCount - cachedContentTokenCount`。
- `cache_read_input_tokens = cachedContentTokenCount`。
- `output_tokens = candidatesTokenCount + thoughtsTokenCount`，`thinking_tokens` 仅作为输出细分。
- 没有单独 cache creation 计费字段，相关桶为 0。账本总量为 input + output + cache creation + cache read。
- 缺少必要计数不会补成零；无终止标记的流保持 partial；非法计数、缓存大于输入或总数不一致会标记 accounting error，保留待核对状态。

1.5.27 的原生 JSON 显示总量不含缓存命中。在合成验收数据中，上游 prompt=100（含 cache=20）、candidates=5、thoughts=7、total=112；原生 CLI 显示 input=80、output=12、thinking=7、cache_read=20、total=92。网关按既有统一口径记为 **112**，既不丢弃缓存 token，也不再次累加 thinking。

验证命令：

```powershell
ccdist install C:\path\to\bundle.zip
$env:CCDIST_OPENSSL = 'C:\Program Files\OpenSSL-Win64\bin\openssl.exe'
ccdist run-agy -p "reply ok"
ccdist run-agy-app
```

Linux / macOS:

```bash
npm run build
node --test dist-tests/unit/antigravity.test.js dist-tests/integration/antigravity.test.js
CCDIST_TEST_AGY=/usr/local/bin/agy \
CCDIST_TEST_CLAUDE=/home/t3code/.local/share/claude/versions/2.1.337 npm test
```

自动化测试使用临时状态和本地模拟上游，不调用真实 Google 模型。真实 1.5.27 验收包含两用户并发共享账号、模型列表、完整问答、真实 PTY 交互终端启动与退出、原生过期令牌刷新、逐用户账本、状态权限、清理与日志脱敏，并通过 `strace` 检查原版进程没有访问真实 `~/.gemini` 或 `~/.config/antigravity`。原生模型目录 fixture 采用 262,144 输出预算，覆盖真实上游发现的兼容性差异。

用户另行明确允许消耗额度后，还通过临时网关导入本机 Google consumer 账号，进行真实上游交互和账本核对。这个人工验收不由 `npm test` 自动触发；真实令牌只用于临时网关的加密凭据存储，不写入仓库。原生会自动调用后台模型生成会话标题，这些请求也进入同一用户的账本，不能只统计主要回答。

2026-12-09 的真实 PTY 验收使用 `gemini-4-hydrogen-low`，返回 `CCDIST_AGY_REAL_INTERACTION_OK` 并正常退出。主请求 10,571 token，后台标题请求 172 token，本轮合计 10,743 token；均为 completed/final、HTTP 200，账本总数与 Google `usageMetadata.totalTokenCount` 一致。包含定位输出预算问题时的后台调用，整个真实验证累计观测 11,084 token。脱敏记录见 [真实验收结果](./antigravity-live-acceptance.json)。

官方资料：[认证](https://antigravity.google/docs/install.md)、[CLI 参考](https://antigravity.google/docs/cli/reference.md)、[设置](https://antigravity.google/docs/settings.md)。原生 LLM gateway 只支持 genai/openai 线协议，本适配不依赖该模式；实测使用原生 Google consumer OAuth 和 Cloud Code API。
