# ClaudeCodeDist 架构设计

版本：1.0；设计日期：2026-12-07。实施输入：[第一阶段实测调研](./protocol-research.md)，已完整阅读。本设计针对 Linux、Claude Code 2.1.337 原生可执行文件；其他版本/平台通过兼容性验收后再纳入支持范围。

2026-12-09 扩展：已增加原版 Antigravity CLI 1.5.27 的 Google consumer OAuth 适配，入口为 `ccdist run-agy`。账号增加 `provider`（迁移 002，历史账号默认为 Anthropic），run 按客户端选择相应提供方；Google 原生路由、文件登录隔离、双层 OAuth 刷新和用量换算见 [Antigravity 接入与实测](./antigravity.md)。两种客户端复用代理、配额、账本、背压和撤销机制。

## 1. 目标、证据与边界

产品由 `ccdist` 启动器、本地回环 CONNECT 代理、自建 HTTPS 网关、SQLite 用量库构成。原版 `claude` 不作修改；用户真实 `~/.claude/`、`~/.claude.json` 不作为凭据来源，也绝不写入、覆盖或复制到隔离环境。每个客户只持有自己的可撤销网关凭据；上游密钥和 OAuth refresh token 始终留在服务端。

核心交付是：隔离的原生登录上下文、完整交互式 TUI/非交互启动、账号绑定/池分配、可配置请求规范化、SSE 原字节流透传、按实际用户和每次上游尝试持久化用量。请求内容、身份字段及账户能力的兼容性不能由一次成功请求推导为普遍保证。

用户接入支持由服务端创建的 ZIP bundle：包内仅有服务端地址、用户名、一次性 bootstrap token、有效期和可选公开服务器 CA。客户端 `ccdist install <bundle.zip>` 校验受限 ZIP 与 manifest 后复用登录链路，原子保存控制会话；ZIP 不携带任何上游凭据或私钥。

证据等级必须贯穿代码与验收：

| 项目 | 已知事实 | 实施要求 |
|---|---|---|
| 环境 | 本机 Node 24.23.0、npm 11.21.3（需求按 11.21 系列）、OpenSSL 3.0.13；无 Go/Rust | Node 24 + TypeScript，不引入原生扩展编译链 |
| 代理与信任 | 研究中的原生 CC 经 HTTP CONNECT、HTTP/1.1、TLS 1.3 成功；两种 CA 环境变量受支持 | 按此实现；HTTP/2、WebSocket、其他子进程网络路径另验收 |
| 登录 | 隔离保存的 `claudeAiOauth` + `oauthAccount` 可报告 `claude.ai`；单独 token 只证明 `oauth_token` | 禁用凭据来源冲突；用版本化适配器生成两份文件 |
| 续期 | 客户端 refresh 请求/响应只经合成 fixture 验证 | 服务自有 token 兼容此协议；上游真实 refresh 另做获准验收 |
| 身份/计费字段 | 未知 `cch` 算法和身份修改约束 | 默认保留，不伪造设备/订阅身份；normalize 必须显式启用 |
| 用量 | start 与最后 delta 重复计数值 | checkpoint 覆盖；缓存分档单列；不能相加 |

`oauth` 适配器面向有权托管的上游账号；`api_key` 面向服务拥有的 API 账户。API key 本身不提供原生订阅 profile/MCP/settings 权限，不能凭空声明这些能力。实现可支持两种模式，但“完整原生登录与账户功能”的验收需要 OAuth/获准网关真实提供相应端点。API key 纯推理模式要在 capabilities 中如实报告限制，不能通过虚构订阅类型通过验收。

## 2. 总体组件与技术栈

```mermaid
flowchart LR
    CLI[ccdist CLI] -->|控制 API / 客户端 token| GW[HTTPS 服务网关]
    CLI -->|spawn / 隔离配置 / stdio| CC[原版 claude]
    CC -->|HTTP CONNECT + 目标 TLS| LP[127.0.0.1 随机端口代理]
    LP -->|目标请求 / HTTPS 封装| GW
    LP -->|其他主机原始 TCP 隧道| EXT[其他 HTTPS 服务]
    GW --> AUTH[用户 / token / 配额 / 路由]
    AUTH --> NORM[Header & Body Pipeline]
    NORM --> UP[OAuth 或 API key 上游]
    UP -->|原始 SSE 字节| TAP[流式透传 + 旁路用量解析]
    TAP --> LP
    AUTH --> DB[(node:sqlite)]
    TAP --> DB
```

服务是单 Node 进程，TLS 可由 `node:https` 直接终止，也可由已有反向代理终止；后者必须关闭响应缓冲/压缩，保留断开传播。首版不部署多 worker、多实例共享 SQLite，避免 OAuth refresh、令牌轮换和配额在进程间产生竞争。

| 功能 | 实现 |
|---|---|
| HTTP/TLS/TCP | `node:http`、`node:https`、`node:net`、`node:tls`；Node Streams |
| 数据库 | Node 24 `node:sqlite` 的 `DatabaseSync` + SQL migration；不使用 `better-sqlite3`/ORM |
| 加密/ID/密码 | `node:crypto`：AES-256-GCM、SHA-256、randomBytes/randomUUID、异步 scrypt |
| 配置、CLI、进程 | `node:util.parseArgs`、`node:fs/promises`、`node:os`、`node:child_process` |
| 证书 | 系统 `openssl` 3.0，通过 `execFile`/`spawn` 参数数组调用，不经过 shell |
| 构建 | `typescript` 的 `tsc -b`，ESM + `NodeNext`，输出 `dist/`；生产不运行 TS loader |
| 测试 | `node:test`、`node:assert/strict`、真实本地 HTTPS fixture、临时 SQLite；无测试框架运行时依赖 |

第三方依赖最小集：根 devDependencies 仅 `typescript`、`@types/node`（24 系列）；可选开发 `tsx`，默认不用。三个 package 的运行时第三方依赖为零，workspaces 内部依赖除外。无 Web 框架、JWT 库、证书签发 npm 包、数据库原生扩展、外部数据库。OpenSSL 是必须检查的系统依赖，非 npm 依赖。`package-lock.json` 入库，用 `npm ci`；工具链版本写入 README、CI 与 `engines.node: ">=24.23.0 <25"`。

### 2.1 Monorepo 与模块边界

```text
package.json                 # private:true, type:module, workspaces:[packages/*]
package-lock.json
tsconfig.base.json           # strict, noUncheckedIndexedAccess, composite, NodeNext
tsconfig.json                # references 三个包
packages/
  shared/
    package.json             # @ccdist/shared
    src/{contracts,errors,validation,usage,redaction}.ts
    src/protocol/{forward,oauth,capabilities}.ts
  server/
    package.json             # @ccdist/server
    src/main.ts
    src/http/{router,auth,abort,errors}.ts
    src/auth/{password,tokens,sessions}.ts
    src/upstream/{repository,crypto,oauth-refresh,scheduler,adapters}.ts
    src/gateway/{forward,routes,headers,body,profiles}.ts
    src/usage/{sse-tap,json-extractor,repository,quota,queries}.ts
    src/db/{connection,migrations}.ts
    src/admin/{users,accounts,audit}.ts
    migrations/001_init.sql
  client/
    package.json             # @ccdist/client, bin: {ccdist:dist/main.js}
    src/main.ts              # 带 #!/usr/bin/env node
    src/commands/{login,run,status,usage,logout}.ts
    src/state/{paths,atomic-store,lock,control-session}.ts
    src/proxy/{listener,connect,certificates,forward,tunnel}.ts
    src/claude/{launch,environment,adapter-2.1.337}.ts
tests/{fixtures,integration,e2e}/
docs/{protocol-research,architecture}.md
```

`shared` 只定义 wire types、验证函数、错误码、纯用量规则，不引用 client/server，不包含密钥或数据库。server/client 单向依赖 shared。所有网络 JSON 都从 `unknown` 经运行时校验，不把 TypeScript 类型当校验器。小型显式验证函数足够，无需引入 schema 框架。

根脚本契约：`build: tsc -b`，`typecheck: tsc -b --pretty false`，`test: npm run build && node --test dist-tests/...`（实施时用显式测试文件/glob），`dev:server` 使用 `tsc -b --watch` 与 `node --watch packages/server/dist/main.js`，`start:server` 运行已构建 JS，`test:e2e` 默认只使用 fixture；真实外网验收必须显式开关。构建包 exports 指向 `dist`，项目引用保证 shared 先构建。

## 3. 配置与能力模型

服务配置包括监听地址、外部 HTTPS URL、数据库路径、管理员引导、令牌寿命、受管主机/端点表、上游连接超时、SSE 限制、配额、日志脱敏、出口 profile。配置文件不含明文上游凭据；主密钥由 `CCDIST_MASTER_KEY` 提供。

```ts
interface EgressProfile {
  id: string;
  version: number;
  mode: 'passthrough' | 'normalize';
  headers: {
    sdkIdentity: 'preserve' | 'gateway';
    anthropicVersion?: string;
    betaAllowlist?: string[];
    betaRequired?: string[];
    requestClass: 'preserve' | 'drop';
    correlation: 'preserve' | 'pseudonymize';
  };
  body: {
    metadataIdentity: 'preserve' | 'service_owned';
    billingHeader: 'preserve' | 'reject_if_rewrite_needed' | 'rewrite_authorized';
    malformedUserId: 'preserve' | 'reject';
  };
  telemetry: 'normalize' | 'forward' | 'sink_200';
  telemetryNormalization: { os, arch, platform, runtime, cliVersion, terminal, removeLocalPaths };
}
```

缺省 profile：`passthrough`、metadata/billing 均 preserve。normalize 的保守缺省仍保留身份、billing、版本及 beta；只有明确的字段级配置才改变协议上下文。`mode` 不控制认证和网络安全清洗，它们始终执行。`rewrite_authorized` 不是通用算法：没有经过验证且与供应方约定的转换插件时配置启动失败。

每个 `upstream_account` 保存 `mode`、出口 profile 快照/版本与 capabilities：`messages`、`nativeProfile`、`remoteSettings`、`policyLimits`、`mcpCatalog`、`mcpProxy`、`nativeStoredLogin`。login 返回经白名单过滤的客户端配置：协议版本、server URL、受管 host 列表、路由能力、大小限制、CC 兼容版本、账户上下文与有效期。不得返回出口密钥、上游 token、主密钥或完整服务端配置。

## 4. 客户端状态、命令契约与隔离

### 4.1 本地目录及权限

```text
~/.ccdist/                              # 0700
  config.json                          # 0600：server URL、配置版本、非敏感能力
  credentials.json                     # 0600：控制会话的网关 access/refresh token
  installation.json                    # 0600：服务自有随机 installation/device ID
  claude-settings.json                 # 0600：独立非凭据用户权限/偏好
  ca/                                  # 0700
    ca.key.pem                         # 0600
    ca.cert.pem                        # 0600（公开证书也按统一策略限制）
    bundle.pem                         # 0600：系统根 + 专用 CA
  locks/                               # 0700：短期状态/CA 创建锁
  runs/<run-id>/                       # 0700，每次 run 独立
    owner.json                         # 0600：pid、启动时间、session ID，不含凭据
    claude/                            # 0700
      .credentials.json                # 0600：本次子会话网关 token
      .claude.json                     # 0600：本次 oauthAccount/userID/machineID
      settings.json                    # 0600：从独立用户偏好载入，退出前过滤回写
    cert-work/                         # 0700：签发中短暂文件，随后删除
```

进程 `umask(0o077)`；文件以 `O_CREAT|O_EXCL`/`O_NOFOLLOW` 创建，校验目录属于当前 UID、不允许符号链接。写入采用同目录临时文件→chmod→fsync→rename→目录 fsync，读取大小设上限，不能用 chmod 修复后继续接受未知所有者的目录。目录权限 0700，不能错误设置为 0600。文件锁用 mkdir/O_EXCL，携带 PID + 进程启动标识，清理陈旧锁前验证拥有者已退出；同用户恶意进程不在文件权限隔离能力内。

### 4.2 命令

| 命令 | 行为与输出 |
|---|---|
| `ccdist login --server <https-url> --token <client_token>` | 仅接受可信 HTTPS URL；bootstrap token 经控制 API 验证，换取自己的 access/refresh、配置与账户上下文；原子写入 ~/.ccdist；不保存引导 token |
| `ccdist login --server <url> --username <name>` | 可选凭据入口；交互隐藏输入密码，不在命令行传密码；请求同一登录服务，服务端 scrypt 校验 |
| `ccdist run [--] [<claude args...>]` | 检查 CLI/openssl/配置→必要时刷新控制 token→创建独立 run 子会话→签发 CA/启动代理→写隔离登录文件→spawn 原版 claude→清理；命令后参数逐项原样传给 claude，仅移除开头可选的 `--`；单独 `-h` / `--help` 显示本命令帮助 |
| `ccdist status [--json]` | 显示 server、当前用户、控制 token 过期时间、CC 版本、CA 有效期、能力、活跃 run、在线验证结果；绝不显示 token |
| `ccdist usage [--from <ISO8601>] [--to <ISO8601>] [--by-model]` | 调 `/api/me/usage/summary`；默认当前 UTC 月至现在；from 包含、to 不含；列出完整/部分/未知记录与缓存分档 |
| `ccdist logout` | 吊销控制会话及所有子会话；终止当前安装活跃 run、删除凭据和隔离 run 文件；保留不含凭据的 config；`--purge-ca` 额外删除 CA（无活跃 run 时） |

login 的 `--token` 满足命令契约，但可能进入 shell history/process list；同时提供 `--token-stdin` 作为实际操作首选，日志中两者都不得回显。离线 logout 必须先删除本地凭据并明确输出“远端撤销未完成”；短期 access 仍可能存活至过期，不能报告远端撤销成功。正常 logout 先远端成功再清本地；进程不响应时有有界终止机制。

退出码：0 成功（run 直接传播 claude exit code），2 用法错误，3 未登录/被撤销，4 网络或兼容性错误，5 本地存储/证书错误；claude 被信号结束时启动器完成清理后重发信号给自身，保留 shell 语义。

### 4.3 登录 API 与每次 run 的 token 隔离

1. `POST /api/auth/login`，JSON `{bootstrap_token, installation_id}` 或 `{username,password,installation_id}`。bootstrap token 是管理员签发的单次/短期令牌，仅能登录，不能直接转发推理。数据库同样只存其 SHA-256。
2. 返回 `{user, access_token, refresh_token, expires_in, refresh_token_expires_in, scope, session_id, client_config, account_context}`，`Cache-Control: no-store`。控制会话负责 status/usage/run，不能与 CC 同时竞争同一 refresh token。
3. `POST /api/client/run-sessions` 使用控制 access token，生成新 `session_id`、`run_id`、`context_version`、独立 access/refresh、固定的上游账号和账户上下文。每个 run 的 native CC 与代理只使用这个子会话。
4. `POST /api/auth/refresh` 刷新控制会话；CC 子会话通过原生 `/v1/oauth/token` 协议刷新。二者共用内部 token service，彼此不共享 rotating refresh token。
5. run 的最新 token 由 CC 自行保存到该 run 的凭据文件；代理每次请求使用 CC 实际携带的 access token，不把启动时 token 固定在闭包。启动器不把 run 凭据拷回控制凭据。run 结束调用独立控制身份撤销子会话，然后删除 run 文件。

控制会话默认 access 15 分钟、refresh 滑动 30 天且绝对上限 90 天；run 会话 refresh 绝对上限不超过父会话，默认 7 天。长交互会话可正常轮换 access；会话绝对期限必须返回明确需重新登录错误。父会话撤销、用户停用、账号禁用均立即阻断新转发/refresh，并取消正在运行的相关网关请求。

### 4.4 原生 CC 存储适配器

针对 2.1.337，设 `CLAUDE_CONFIG_DIR=<run>/claude`；Linux 凭据路径 `<dir>/.credentials.json`，全局配置 `<dir>/.claude.json`。补充静态核查发现此构建凭据目录还受 `CLAUDE_SECURESTORAGE_CONFIG_DIR` 影响，必须将它显式设为同一个隔离目录，不能继承用户值。全局配置可能有版本/渠道后缀，因此路径拼接集中在 `adapter-2.1.337.ts`，用隔离 fixture 验证，不对未来构建猜测路径。

凭据文件逻辑模板（字段为此适配器 schema，不是跨版本承诺）：

```json
{
  "claudeAiOauth": {
    "accessToken": "<本次网关 access token>",
    "refreshToken": "<本次网关 refresh token>",
    "expiresAt": 1900000000000,
    "refreshTokenExpiresAt": 1900600000000,
    "scopes": ["user:inference", "user:profile"],
    "clientId": "<适配器识别的客户端 ID>",
    "subscriptionType": null,
    "rateLimitTier": null,
    "accountUuid": "<context.accountUuid>",
    "organizationUuid": "<context.organizationUuid>"
  }
}
```

`expiresAt`/`refreshTokenExpiresAt` 使用毫秒，OAuth wire 的 `expires_in` 使用秒。示例 null 不表示实际账户无订阅：`subscriptionType`、`subscriptionTypeSource`、验证时间、rateLimitTier 等可选字段必须由经验证的 account_context 和版本 schema 决定，不伪造 `sign_in` 来源。scope 是网关赋予的能力，不允许客户端通过 scope 请求扩权；兼容客户端 ID 是协议常量，不是上游 secret。

全局配置包含 `{oauthAccount:{accountUuid,emailAddress,organizationUuid,displayName,...}, userID, machineID}`；profile 中的 snake_case 字段由适配器转为该构建所需 camelCase。只输出白名单字段，account/org 必须与该 run 被固定的 profile 一致；userID/machineID 来自 CCDist 隔离身份，不读取用户真实 CC 身份。订阅/组织权限按真实 profile 缓存投影，不将本地“已登录”标志等同上游授权。

只生成最小必要设置，不复制真实 CC settings、插件、hooks、MCP 配置或信任状态，不预先把所有项目标为 trusted。项目目录仍保留用户原 cwd，项目级配置按 CC 本身机制加载；客户端文档应说明这不提供项目文件沙箱。对首次欢迎/条款/项目授权 UI，由真实 CLI 正常处理，验收不得通过伪造全局接受状态掩盖问题。

在声明支持一个 CC 版本前，合成环境执行 `claude auth status --json`，要求 `loggedIn:true`、`authMethod:claude.ai`、`apiProvider:firstParty`，再执行 refresh→profile→settings/MCP→消息完整链。API key 后端若不能满足此链，显式标 `nativeStoredLogin:false`，不能把合成 fixture 成功当真实账户成功。

### 4.5 子进程、环境与生命周期

用 `spawn(absoluteClaudePath, args, {cwd: originalCwd, env: childEnv, stdio:'inherit', shell:false})`。Linux 交互模式让父子位于同一前台进程组，不创建 PTY、不重设 raw mode，终端大小/TTY 由真实 claude 继承；`-p` 模式同样继承管道/重定向。stdout 专用于 claude 输出，ccdist 状态写 stderr，避免污染 `--output-format json`。不接受通过 shell 拼接命令；解析 claude 的真实可执行路径，避免调用到 `ccdist` 自身。

子进程环境覆盖：

```text
HTTPS_PROXY=http://ccdist:<本次随机代理口令>@127.0.0.1:<port>
HTTP_PROXY=同上
https_proxy=同上
http_proxy=同上
NO_PROXY=localhost,127.0.0.1,::1
no_proxy=同上
NODE_EXTRA_CA_CERTS=<~/.ccdist/ca/ca.cert.pem>
SSL_CERT_FILE=<~/.ccdist/ca/bundle.pem>
CLAUDE_CONFIG_DIR=<run>/claude
CLAUDE_SECURESTORAGE_CONFIG_DIR=<run>/claude
```

清除继承的 `ALL_PROXY/all_proxy`、`CLAUDE_CODE_OAUTH_TOKEN`、`ANTHROPIC_API_KEY`、`ANTHROPIC_AUTH_TOKEN`、API key/OAuth FD 注入变量、第三方 provider 切换/base URL/UNIX socket 覆盖、外部 credential helper 注入变量及另一个 secure storage override；具体名字维护为版本适配器列表。清除 CC 子进程的 `NODE_TLS_REJECT_UNAUTHORIZED` 与 `NODE_OPTIONS` 等潜在 TLS 绕过项；不设置不安全的 TLS 开关。其他 shell/PATH/TERM/语言环境保留。只改传给 spawn 的 env 对象，不永久改用户 shell 环境或 HOME。不得依赖把系统 HOME 改为隔离目录，因为会破坏项目工具链。

代理到网关的 HTTPS 连接使用自己的受信根配置/HTTPS agent，不读取传给 CC 的代理环境，避免递归代理；`SSL_CERT_FILE` bundle 包含系统根和本地 CA，不能因只信任本地 CA 破坏其他站点隧道 TLS。CC 使用额外 CA 不安装到系统信任库。若用户自定义企业 CA，显式导入验证后的公开 PEM 到 bundle，不默默丢弃已有根。

SIGINT/TERM：终端交互 SIGINT 让 CC 自己处理，不重复转发同一前台组信号导致双中断；管理型 SIGTERM/退出清理有幂等状态机，必要时单次通知子进程。子进程退出→停止接收连接→取消在途转发→有界等待（例如 3 秒）→销毁残留 socket→撤销 run→删除其凭据与目录。被 SIGKILL 时无法执行清理，下次启动只清理确认不再存活的 run；服务端会话 TTL、请求 lease 和断链回收负责兜底。不在仍有子进程运行时删除其 CA/目录。并发 run 各用独立端口/子会话/目录。

## 5. 回环 CONNECT 与证书管理

### 5.1 协议澄清

“本地 HTTPS CONNECT 代理”指接受 HTTP `CONNECT host:443` 后代理 TLS 流量，入口是 `http://127.0.0.1:<随机端口>`，不是要求在代理控制连接外再套一层 TLS。`http.createServer().listen(0,'127.0.0.1')`，禁止 `0.0.0.0`、IPv6 wildcard 和固定公开端口。CONNECT 要求本次 run 随机 256-bit Proxy-Authorization，代理环境 URL 中携带该口令；口令只作本地代理认证，不发送到网关/上游。2.1.337 是否正确携带代理口令属于阶段 3B 必过项；若不支持，不能悄悄撤掉认证后发布，需调整适配与重新验收。

受管主机用精确小写 IDNA ASCII 名匹配，默认 `api.anthropic.com`、`platform.claude.com`、`mcp-proxy.anthropic.com`；不做含糊后缀匹配。拒绝控制字符、userinfo、非法端口、IP 写法歧义；每次 CONNECT/HTTP Host/SNI/请求 target 必须匹配既定 authority。受管目标仅接受 443，禁止任意目标端口和代理链协议。

### 5.2 受管主机 TLS 终止

1. 解析 CONNECT、校验认证及 authority，保留 Node `connect` 回调的 `head` 字节（不能丢掉提前到达的 ClientHello）。
2. 从 CA 管理器取得精确 SAN 的 `SecureContext`。同 host 并发签发 single-flight，证书只在内存 LRU 缓存。
3. 回复 `200 Connection Established` 后把 head 还给 socket，在其上构建服务端 `TLSSocket`；只协商 ALPN `http/1.1`。将解密后的 TLS socket 交给专用 `http.Server` 的 connection 处理器，复用 keep-alive；绑定 tunnel context 来校验每个 Host。
4. 每个解密请求按第 6 节封装到服务端。不向真实 Anthropic 建立第二条直连，不回退到直连泄漏网关 token。CONNECT 主机与 Host 不一致、Upgrade/WebSocket、无法支持的 HTTP/2 明确失败。

CA 默认 RSA-2048/SHA-256、有效期 365 天、`CA:TRUE,pathlen:0`、keyCertSign/cRLSign；叶子 RSA-2048、有效期最多 24 小时且不超过 CA、SAN DNS 精确主机、serverAuth、非 CA，随机至少 128-bit 正序列号。可用固定 OpenSSL 配置模板和参数数组，host 严格验证后只进入 SAN 数据文件，不进入 shell。

创建 CA 在临时私有目录完成，校验证书/私钥匹配、有效期与权限后原子发布；跨 run 有锁；到期前 30 天且无活跃 run 时轮换，活跃 run 继续信任启动时 CA 快照，不在中途覆盖其信任文件。首版只持有一代活跃 CA，必要时推迟轮换至 run 退出，临近硬到期拒绝新 run 并提示重启。叶子签发用 `cert-work` 临时 0600 文件（系统 openssl 需要路径），加载入内存后立即删除；不把叶子私钥长期落盘。LRU 上限 64、过期主动清除，CA 仅用于固定列表，不提供通用签发接口。

### 5.3 其他域名

非受管域名在认证后 `net.connect` 建立原始 TCP 隧道，双向 `pipe` + backpressure + half-close/close/error 联动，CONNECT head 原样写入上游，不解密、换证书、改 Header/Body 或注入任何网关认证。默认只允许端口 443；额外端口须显式配置。拒绝 loopback、私网、链路本地和云 metadata 地址，DNS 解析后固定连接到已校验地址，防止把回环代理变成内网探测入口。项目确需内网 MCP 时用管理员显式 host/IP allowlist，不放宽全部私网。

普通 absolute-form HTTP 请求：可对非受管公共目标按同一目的地址策略透传，剥离 proxy 认证和 hop-by-hop 头；受管主机明文 HTTP 拒绝，防止凭据降级。代理进程不递归使用自己的代理设置。其他域名隧道仍可能是 CC 自身网络路径，本地代理不声称已证明所有原生组件均遵从代理；阶段 4 对观测到的连接做验收。

## 6. 本地代理 → 网关封装协议 v1

采用路径映射而非 JSON/base64 整体封装，使请求和响应都可流式处理：

```http
POST /gateway/forward/v1/messages?beta=true HTTP/1.1
Host: gateway.example
Authorization: Bearer <CC 本次携带的网关 access token>
X-CCDist-Protocol: 1
X-CCDist-Target-Host: api.anthropic.com
X-CCDist-Run-Id: <run UUID>
X-CCDist-Context-Version: <固定账户上下文版本>
X-CCDist-Client-Request-Id: <本次本地 HTTP 请求 UUID>
Content-Type: application/json
Accept-Encoding: identity

<原请求 body 字节；允许服务端显式 JSON normalization>
```

外层 HTTP method 就是原 method；`/gateway/forward` 后的原始 origin-form path 与 query 直接拼接，不通过 URL decode/re-encode 重写 `%2F`、重复 query 或排序。service 从 `IncomingMessage.url` 原始值截取固定前缀，仅接受 `/` 开始且非 `//` 的有效 path，限制长度。path、host 独立验证，无绝对 URL/fragment/CRLF。主机 + method + path 必须命中路由表，不能成为任意 URL fetch。

认证字段不是“原样转发”的例外漏洞：本地仅接受此 run 的网关 bearer，对其进行转运；不发送用户其他 Authorization。原始 `Authorization` 被解析为网关认证，网关按授权用户/session 验证后删除，再注入上游凭据。客户端的 `x-api-key`、cookie、Proxy-Authorization、`X-CCDist-*` 伪造值均移除；run/context/请求 ID 由本地重新建立。session/run/账户绑定以数据库为准，不能相信 Header 中的 user ID。对 refresh 请求，外层 Authorization 可能过期或缺失，改由 body 的网关 refresh token 验证（只允许该固定路由）。

普通 end-to-end 请求头保留其语义值/重复值顺序；HTTP 头大小写与原始 HTTP framing 不承诺逐字节保留。剥离 `Connection` 及它提名的头、`Keep-Alive`、`Proxy-Authenticate`、`Proxy-Authorization`、`TE`、`Trailer`、`Transfer-Encoding`、`Upgrade`；Host 由固定上游主机设置，传输层 Content-Length 由实际 body 决定，拒绝 TE/CL 歧义。解析过的 body 修改后移除旧 Content-Length/Content-MD5/Digest（若请求依赖签名，拒绝修改）。请求 trailers 首版明确不支持，不能静默遗失。

网关响应：保留 status、Content-Type、Retry-After、经白名单允许的 rate-limit/request-id 等 end-to-end 头；删除 hop-by-hop、服务基础设施 cookie、上游敏感认证头。返回 `X-CCDist-Request-Id`、`X-CCDist-Attempt-Id` 供诊断。SSE 加 `Cache-Control:no-cache,no-transform`、`X-Accel-Buffering:no`，不压缩、不缓存、不重组事件；不强制 SSE Content-Length。其他响应在安全头处理后原样流式返回。

网关上游使用 `https.request`，避免 fetch 自动解压后 Header 不匹配和重定向自动跟随；强制 `Accept-Encoding:identity`。若上游仍返回压缩 SSE，转发压缩字节保持一致，旁路用 `node:zlib` 有界解压副本解析；不改写主流 Content-Encoding。压缩副本的膨胀/事件上限超出则标 accounting error/partial，并按配额策略终止，不能无限缓存。

零缓冲指无整条响应/整条 SSE 事件的发送缓冲；网络和 backpressure 必然有有界 chunk 缓冲。代理和网关每个 chunk 立即写下游，write 返回 false 时暂停上游，drain 恢复。`res.flushHeaders()` 在首个合法上游响应头到达时执行，不提前承诺成功。SSE 建议 socket `setNoDelay(true)`、无短 idle timeout，使用可配置心跳/idle watchdog（例如 120 秒）与整请求上限；不把心跳插入上游流。

断开链：CC 请求 aborted/响应 close 且未 finish→代理 AbortController→销毁网关 request→网关检测下游 close→abort 上游 request/response→先 finalize 已观测用量再清资源。请求 `req.close` 本身也会在正常读取完 body 出现，不能误判为客户端断开；检查 `req.aborted`、response 的 `writableFinished` 等状态。一个幂等 finalizer 统一处理 finish/error/timeout/abort，最多结算一次。

## 7. 服务端身份、令牌与权限

### 7.1 用户与 RBAC

用户 role 为 `admin | member`、status 为 `active | disabled`。member 只能访问自己的 session、配置、用量和配额；admin 可创建/停用用户、签发引导 token、管理上游和绑定、查询全体统计、撤销会话。所有查询都从认证上下文注入 `user_id` 条件，不接受 member 通过 query/header 指定其他 user。admin 操作也记录 actor、对象、结果，日志不带 secret。

密码可选；使用异步 scrypt、独立随机盐和版本化参数，数据库保存 `scrypt$v1$N$r$p$salt$hash`，timingSafeEqual 比较等长派生值；例如 N=32768,r=8,p=1,maxmem≥64MiB，限制并发，登录限速，不在事件循环同步执行 scrypt。初始管理员使用一次性本地 provisioning 命令创建；不提供缺省密码。

### 7.2 不透明 token

token 为 `ccd_<用途前缀>_<32 字节 base64url 随机值>`，随机值至少 256 bit；用途 `boot/acc/ref`。数据库只保存完整 token 的 SHA-256 hex、用途、用户、会话、scope、有效期、轮换/撤销状态，不能保存可还原 token。无 JWT 自包含长期权限，立即撤销由数据库判断。TLS 全程启用；响应 no-store；日志 mask bearer/refresh/API key。不存在“用网关 token 直接调用 Anthropic”的路线。

access 验证：格式→hash 查找→kind/access/expires/revoked→user/session/父会话状态→scope/context/account 可用性。少量数据库查询可合并；如增加缓存必须有同步撤销失效，首版不缓存授权结果。

### 7.3 `POST /v1/oauth/token` 由网关本地处理

经 `platform.claude.com` 的受管代理映射进入网关，也提供同名根端点便于 fixture/API 测试；处理器相同。只接受 JSON、`grant_type:refresh_token`，限制 body ≤16KiB；字段 `refresh_token`、`client_id`、空格分隔 scope、可选 expires_in。grant_type、scope、client_id 均验证，客户端不能要求更长 TTL 或更大权限。用 refresh 的 token hash 找到真实会话，不要求 access 未过期。**绝不把这条 body 或 refresh token 送到上游 OAuth 服务。**

在一个 `BEGIN IMMEDIATE` 事务中验证旧 refresh 未用/未过期，生成新 refresh + access 的 hash 记录，将旧 refresh 标记 rotated 并指向新记录。事务 commit 后才向客户端一次性返回：

```json
{
  "access_token": "ccd_acc_...",
  "refresh_token": "ccd_ref_...",
  "expires_in": 900,
  "refresh_token_expires_in": 604800,
  "scope": "user:inference user:profile"
}
```

旧 access 在原 15 分钟有效期内继续被允许以完成已有并发请求；撤销会话则全部失效。旧 refresh 不能重复换 token。重复使用在短竞争窗口（例如 10 秒）只返回 `invalid_grant`，不误撤销赢家的新会话；超过窗口的已轮换 token 重放撤销该会话/其子会话。无论窗口长短都不返回已签发明文 token。客户端控制会话通过本地锁串行 refresh；原生 CC 会话之间独立，CC 内部同会话刷新竞争列入验收。

只存 hash 带来的明确权衡：成功 rotate 后响应丢失，旧 token 无法恢复新 token；客户端必须重新登录/由仍有效父控制会话重建 run，不能通过数据库明文缓存“恢复”。不要设计需要解密 token 的幂等 refresh 缓存而违反只存 hash 约束。接口区分 `invalid_grant`、`access_denied`、`temporarily_unavailable`，不泄漏 token 是否存在于其他用户。

## 8. 上游凭证托管、续期与调度

### 8.1 加密包

`CCDIST_MASTER_KEY` 是 base64 编码的精确 32 字节随机主密钥；启动 decode 并校验长度，缺失/错误直接拒绝启动，绝不随机生成临时替代后写库。AES-256-GCM 每次加密生成独立 12 字节 nonce，16 字节 tag；AAD 为 UTF-8 `ccdist:upstream:<account-id>:credentials:v1:<key-id>`，防止密文跨行替换。库中保存 ciphertext/nonce/tag/key_id/version，JSON 明文只在需要时解密到内存。

OAuth secret payload：`{access_token,refresh_token,expires_at,refresh_expires_at?,scope,client_id,profile_cache,profile_fetched_at}`；API key payload：`{api_key}`。profile 包含 PII，同包加密；客户端只取得经过白名单过滤的 account_context。不可从管理 API GET 返回解密后的 secret，只返回尾号/更新时间/类型/健康状态。内存 Buffer 尽量 fill(0)，JS 字符串无法保证可靠擦除，因此禁止 heap dump/secret 日志，不承诺绝对内存清零。

密钥轮换使用维护命令：通过另一个受控环境变量注入旧 key ring 和新 `CCDIST_MASTER_KEY_ID`/新主密钥，按 key_id 解密→新 nonce 重加密→事务替换，全部完成并验证后移除旧钥；中断可重入。备份数据库不包含主密钥，恢复必须配对密钥。数据库/备份目录 0700、DB/WAL/SHM/备份文件 0600。

### 8.2 OAuth single-flight

`getValidCredential(accountId)`：

1. 解密读取最新 credential version；`expires_at > now+120s` 直接使用。
2. 否则按 accountId 查 `Map<string,Promise<Credential>>`，已有 refresh promise 就 await；创建 promise 前后不得有异步竞态。上游令牌刷新不受某一个等待客户端 abort 直接取消，但有自己的短超时。
3. 取得任务后重读 DB 版本和有效期，向账号配置固定的上游 token endpoint 发 refresh（真实 refresh 只在这里使用），禁止重定向/任意 URL，校验返回字段和时间单位。
4. 新 access、可选替换 refresh、到期时间一起 AES-GCM 加密；SQL `UPDATE ... WHERE credential_version=?` CAS 事务更新。若 CAS 失败，读取赢家；不要覆盖已轮换 refresh。
5. finally 删除 single-flight。`invalid_grant` 标记账号 `reauth_required`，停止再分配；临时错误短期指数退避 + 抖动，保留旧密文，不向客户端泄漏 refresh 响应。profile TTL 默认 5 分钟，独立 single-flight；refresh 后必要时失效/更新 profile。

上游响应 401 时可以让服务下一次请求触发强制 refresh，但**不自动重放已经送出的 messages POST**；即使 401 看似安全，也应按明确适配器规则另开 attempt。首版在发送上游请求前完成 refresh，对已发送推理不做隐藏重试。多进程不是首版部署模式；CAS 本身不能防止两进程同时消耗一次性 refresh，未来扩展必须新增跨进程租约/单独凭据服务。

### 8.3 绑定与账号池

`user_upstream_bindings` 将用户映射到获准账号集合；`exclusive` 为固定绑定，`pool` 为可用池。建立控制/运行会话时在事务中选择 active、有能力、未达到并发限制、未在 backoff 的账号，按 priority→least-active→稳定 account ID 排序；增加 in-flight admission 使用配额 reservation。选择结果固定在 session。

原生 profile、MCP 目录、metadata account_uuid 与推理必须来自同一个固定账号和 context_version。不得在同一次会话中因 429/失败偷偷换池账号，导致 profile/org/MCP 交叉污染。账号不可用时返回可重试错误；需要切换时创建新 session、重新拉 profile、重建隔离目录/登录上下文。不同账号的 MCP server ID 不可混用；mcp 路径按绑定账号权限校验。池调度分摊的是服务获准账号资源，不将多个设备改写为一个订阅用户。

## 9. Header & Body Normalization Pipeline

执行顺序固定，策略每次从绑定账号的 versioned profile 快照读取：

```text
验证 envelope/用户/session/大小
→ 端点与能力校验
→ 获取绑定账号及真实凭据
→ 传输/安全头清洗（始终）
→ auth replacement（始终）
→ header policy
→ 必要时仅针对 messages 解析并转换 JSON body
→ quota admission + 创建 attempt
→ 请求上游
→ 响应流 tap + 用量落库
```

`passthrough` 指兼容字段保留，不是允许客户端提供上游凭证。`normalize` 也不得通过填入他人的 CLI/OS/设备信息伪装身份。profile schema 不允许任意字符串 Header 模板访问密钥。禁止从 client Header 接收 egress profile ID。

### 9.1 第 4 节已观察 Header 的逐项策略

| Header | passthrough | normalize |
|---|---|---|
| `authorization` | 校验网关 token 后删除；OAuth 注入真实 Bearer | 相同；api_key 模式删除 Bearer，注入 `x-api-key` |
| `user-agent` | 保留实际 CC 值 | 默认保留；`sdkIdentity:gateway` 时使用真实 `ccdist-gateway/<version>`，不伪造 CC/OS 版本 |
| `x-stainless-lang` | 保留 | preserve 保留；gateway 设置 `js`（实际实现语言） |
| `x-stainless-os` | 保留 | preserve 保留；gateway 设置实际网关 OS 对应 SDK 格式 |
| `x-stainless-arch` | 保留 | preserve 保留；gateway 设置实际网关架构 |
| `x-stainless-runtime` | 保留 | preserve 保留；gateway 设置 `node` |
| `x-stainless-runtime-version` | 保留 | preserve 保留；gateway 设置实际 Node 版本 |
| `x-stainless-package-version` | 保留 | preserve 保留；gateway 删除（网关无 Stainless SDK，不编造 SDK 版本） |
| `x-stainless-timeout` | 保留合法数值 | 保留并按服务器最大超时 clamp，不延长服务端 deadline |
| `x-stainless-retry-count` | 保留合法非负整数 | 保留为客户端重试次数；不能伪称内部 retry 次数；内部 attempt 独立记录 |
| `x-app` | 保留 | 默认保留；有约定可设置服务自己的标识，未获端点支持时拒绝该配置 |
| `anthropic-version` | 保留 | 默认保留；允许配置经过测试的固定版本，缺省不升级 |
| `anthropic-beta` | 保留 token 顺序/语义 | 默认保留；显式 allowlist 过滤、required 合并去重；缺失所需功能直接报错，不静默降级 |
| `content-type` | 保留/验证 | 相同；JSON 改写后设 `application/json`，不转换非 JSON 内容 |
| `x-client-request-id` | 保留有效相关 ID | preserve 保留；pseudonymize 映射为本次 attempt 的 UUID，原 ID 只留 hash |
| `x-claude-code-session-id` | 保留 | 默认保留；显式 pseudonymize 使用会话稳定映射，与 body session_id 一致 |
| `x-claude-code-prompt-id` | 保留 | 默认保留；若请求 billing 归属也依赖此字段，只有联合授权插件才能改写；否则拒绝该改写配置 |
| `x-claude-code-request-class` | 保留 | requestClass 默认 preserve；显式 drop 前验证不影响所用端点 |
| `x-claude-1p-request-class` | 保留 | 同上，不凭空填写 first-party 特权标识 |
| `x-claude-code-sandy-plover` | 保留，语义未确证 | 保留；无已验证适配器禁止改写 |
| `anthropic-dangerous-direct-browser-access` | 兼容保留合法值 | 服务器出口删除（本服务不是浏览器），若上游要求则由适配器明确验证 |

额外安全头：客户端 `x-api-key`、cookie、`Forwarded`/`X-Forwarded-*`、`Proxy-*`、`X-CCDist-*` 不进入上游；源站 Host、SNI 固定；未知 `x-claude-code-*` 在两种模式默认保留并只记录头名，不能一刀切删除破坏新协议。未知普通 end-to-end 头默认保留，但先经过大小/字符校验与显式敏感头 denylist。若目标主机属于不同 API adapter，认证注入由它定义，不能把 API key 发到不需要它的遥测主机。

### 9.2 Body、metadata 与一致性

只对支持的 messages JSON body 进行选择性解析；最大 32MiB（含图片/工具），超限 413，不无限缓存。passthrough 无需为了记录 token 而解析请求内容，仅以有界扫描/JSON 读取必要 requested model 或按配置解析；统计来源是响应。normalize 若要改 body 则先完整验证再发送上游，无法无损处理的字段保持原 JSON 值，不重排数组/system blocks，不动工具参数、messages、cache_control、模型/effort 等业务字段。正文可在内存暂存，但禁止持久化 prompt。

`metadata.user_id` 是 JSON **字符串**，内部对象包含 `device_id`、`account_uuid`、`session_id`；不是把 metadata.user_id 直接换成对象。解析失败按 `malformedUserId` preserve/reject，默认 preserve 且不猜测格式。未知内部字段保留。

| 字段 | preserve | service_owned 显式模式 |
|---|---|---|
| `device_id` | 保留隔离 CC 真实生成的值 | 每个服务用户 + installation 的独立 32 字节随机值以 64 hex 保存；绝不所有用户共用一个设备 ID |
| `account_uuid` | 保留，校验其与固定 profile 一致；若冲突拒绝并要求重建上下文 | 只能设为服务实际有权使用且 profile 确认的账号 UUID；API key 无此身份时保留空或按已验证协议省略，不编造 subscriber UUID |
| `session_id` | 保留 CC 会话 ID | 对每个 `(服务 session, 原 session_id)` 生成稳定 UUID；与 `x-claude-code-session-id` 同步，不能每请求随机或把一次 run 中不同 CC 子会话全部合并 |

映射在 `identity_mappings` 中按账号/session 隔离，原标识只存 SHA-256。安装设备 ID 存在 client_sessions 的 device_id，是服务自有 ID；映射只为稳定性/隐私或获准协议适配，不用来伪装其他订阅设备。账号/org 的所有读取和写入取自同一 context_version；切换账号必须新建 run。

系统内容中的 `x-anthropic-billing-header:` 必须按文本/块原结构保留；其 `cc_version`、`cc_entrypoint`、`cc_prompt_id`、`cc_turn_origin`、`cc_prompt_index`、`cc_turn_index` 和 **`cch`** 可能有未公开关联。研究只见到五位 hex `cch`，没有验证规则；不能清零、截断、重新“算一个”或视为无意义字段。

默认 `billingHeader:preserve`，同时保留关联 prompt 身份字段；若拟议转换会要求更改 billing attribution，则 `reject_if_rewrite_needed` 拒绝该请求/配置。仅 `rewrite_authorized` + 经过验证的插件可同时处理相关字段；缺少算法/授权时拒绝启用。即使保留 billing 字段，其他 metadata 改动是否被上游允许仍是未知风险，normalize 身份改写默认关闭并单独验收。修改 JSON 也可能影响未知完整性校验，因此允许账号 profile 强制 body 全字节 passthrough。

## 10. 端点路由表与账户上下文

按 **host + method + path** 匹配；query 原样保留。未知受管路径返回可诊断 404/unsupported_endpoint，不默认转到任意上游。允许更新受管路由配置以适应 CC 新版本。

| 目标主机 / 端点 | 网关处理 | 认证/用量 |
|---|---|---|
| api / `POST /v1/messages`（含 `?beta=true`） | 经 pipeline 转发固定 api origin；SSE 或 JSON tap | 网关 access→绑定账号 OAuth/API key；逐 attempt 统计 |
| platform / `POST /v1/oauth/token` | 本地 token service，永不 forward | body 网关 refresh；不算推理 |
| api / `GET /api/oauth/profile` | OAuth：同一账号 profile 缓存/条件刷新并输出兼容 schema；API key：仅获准 capability adapter，否则明确 unsupported | access + profile scope；返回值不含任何 token |
| api / `GET /api/claude_code/settings` | 默认同一 OAuth 账号 forward；可有获准缓存；不可无依据伪造 flags | access；不计 token |
| api / `GET /api/claude_code/policy_limits` | 同一账号 forward；可用本服务配额补充独立 API，不伪造提供方签名/策略 | access；不计 token |
| api / `GET /v1/mcp_servers` | 按固定账号 forward，query 保留；能力关闭时仅在明确 disabled MCP 模式返回合规空目录 | access + mcp scope；不计推理 |
| mcp-proxy / `/v1/mcp/*` | POST/GET/DELETE 等方法由已验证 MCP adapter 显式白名单支持；路径不可逃逸；流式结果原样转发 | access + mcp scope + 账号授权；默认不解析为 Anthropic message 用量 |
| 已配置 telemetry host/path | `forward` 使用该路由的无密钥/授权策略；或 `sink_200` 返回固定 `200 application/json {}` | 不统计推理；sink 也必须经 run 认证 |
| api / `GET\|POST /api/eval/sdk-*`、`GET /api/claude_cli/bootstrap`、`GET /api/claude_code_penguin_mode`、`GET /api/directory/server-urls` | 2.1.337 实测辅助端点（阶段 4 补齐）；能力 `ccAuxiliary` 关闭时 409 | 任意有效 run 会话；上游认证 `mirror`：仅当 CLI 自带 Bearer 时注入账号 OAuth，匿名请求干净转发；API Key 永不发送；不计 token |
| api / `POST /api/event_logging/v2/batch` | 2.1.337 遥测批量上报；缺省 `normalize`：有界解析、清理本机元数据并以 `mirror` 策略上送；`forward` 原样转发；`sink_200` 在本地应答 | 不统计推理；三种模式都要求 run 认证 |

表中的 api/platform/mcp-proxy 分别是 `api.anthropic.com`/`platform.claude.com`/`mcp-proxy.anthropic.com`。`/v1/mcp/*` 可能包含 SSE/长连接，复用取消/背压，但不要把 MCP 内容中的 usage 字样误算为模型用量；协议返回真正模型计费信息时需新增明确适配器。

阶段 3B 实测中，2.1.337 的 `-p` 运行会向 `api.anthropic.com` 发送上表中的 5 类辅助/遥测请求，其中 `GET /api/directory/server-urls` 不带 `Authorization`。对 CLI 未带网关 Bearer 的受管请求，本地代理在发往网关的外层请求上附带本 run 当前有效的网关 access token（初始为 run 会话令牌；网关接受了 CLI 的新 Bearer，或本地 `/v1/oauth/token` 刷新成功后更新），并发送 `X-CCDist-Auth-Source: run`，网关据此按路由的 `mirror` 策略不注入上游凭据。该令牌只出现在发往网关的请求中，不进入原始隧道、非受管域名或上游；刷新端点永不附带。
`/api/event_logging/v2/batch` 的 `normalize` 默认限制 body 为 2 MiB（gzip 解压同样有界），要求 `{events:[...]}` 结构；畸形或超限请求会拒绝，不会回退原样发送。事件中的设备/用户/账号/组织/会话 ID 及 OS、架构、平台、运行时、版本、终端字段按账号 `telemetryNormalization` 统一；会话 ID 使用 `identity_mappings`，与 messages body 和 `x-claude-code-session-id` 一致。绝对路径、主机名、PID 等本机字段会移除。`/api/eval/sdk-*` 是功能资格与 rollout evaluation，请求体原样转发，避免归一化用户身份、平台或 CLI 版本后改变上游功能判定。旧 profile 中显式 `forward` 和 `sink_200` 继续适用于 event logging。其他独立 telemetry 主机仍需管理员配置路由；不受管域名保持原始隧道。

profile 取同一 pinned 账号真实缓存的白名单投影，`oauthAccount` 初始化和 GET 返回保持 account/org/tier 一致。网关自有 user_id 与上游 account UUID 分属不同身份域，统计始终使用认证 user_id。平台本地 refresh 只替换客户端 token，不改变 pinned account。原生登录适配器需要哪些 profile 可选字段由 fixture schema 和版本验收确定，不能从报告中未记录的值构造“实测完整字段”。

## 11. 精确 Token 用量：流式旁路解析与状态机

### 11.1 请求、attempt、上游 message 三种 ID

- `gateway_request_id`：一次收到的客户 HTTP messages 请求，服务生成；CC 的 retry 是新请求，可有关联 hash，但不据此删除用量。
- `attempt_id`：每次真正尝试上游请求前生成的 UUID，写库唯一键。默认一次网关请求只有一次 attempt；明确允许的内部重试创建新 attempt/attempt_no。
- `upstream_message_id`：响应 `message_start.message.id` 或 JSON `id`；可能为空/重复，作诊断/对账字段，不作为全局去重键。

每次 attempt 发送前先写 `usage_records(status=in_progress)`，再发网络请求；所有后续 checkpoint/finalize 只更新该行。attempt_id 唯一约束 + 终态 CAS 防止同一次 attempt 多次 finalize/结算；不同 attempt 即使 message ID 相同也保留证据，不能按 prompt/request-id 擅自抹掉可能产生费用的尝试。首版不在 5xx/超时/输出开始后自动重试 messages，客户端 retry 自然形成独立记录。

### 11.2 零延迟旁路 tap

实现一个 Node `Transform` 或等价手写 pump：原始 `Buffer` 一到，先交给主流下游，旁路立即做有界纯 CPU 解析，不等待 DB/计费网络；绝不先拼出完整 SSE event 再向客户端发送。不得以 `ReadableStream.tee()` 接上无界慢消费者。DB checkpoint 从 parser 状态快照定时/按事件小批提交（例如 250ms），只有 finalizer 等待最后一次写入；`DatabaseSync` 查询本身同步，应保持小事务，禁止每一行 SSE 同步落库。

旁路用 streaming UTF-8 `StringDecoder`/`TextDecoder(...,{stream:true})`，仅处理自己的副本，支持 UTF-8 字符跨 chunk、LF/CRLF/CR、BOM、空行分隔、`:` 注释、同 event 多个 data 行以 `\n` 连接、event 字段缺省及无最终空行的截断流。以 payload.type 与 event 名交叉验证；不对 `[DONE]` 当 JSON。仅解析 `message_start/message_delta/message_stop/error`；内容 delta 不保留。每 event 最大 2MiB、行最大 1MiB（可配置）；超限或 JSON 错误不修改已送字节，记录 parser error，最终 usage_state 降级且无法精确计费时按服务策略中断后续流。未知合法事件忽略，未知 usage 字段保留。

### 11.3 checkpoint 合并规则（不得相加）

parser 状态：`startUsage`、`lastDeltaUsage`、`resolvedUsage`、`upstreamModel`、`upstreamMessageId`、`stopReason`、`sawMessageStop`、`error`。数字只接受安全范围内非负整数；缺失不是零，不使用 JS 浮点不安全值。超过 `Number.MAX_SAFE_INTEGER` 或类型非法标异常并保留 raw；公共 API 数字仅覆盖可安全整数范围。

1. `message_start`：取 `message.id`、`message.model`、`message.usage` 作为初始 checkpoint，若含 stop 字段也记录。不是一次额外 charge。
2. 每个 `message_delta`：用此次 usage 覆盖之前对应汇总值；`lastDeltaUsage` 保存最后一份完整 delta 原对象。当前最新对象出现的数字字段 **replace**，不做 `+=`。若最终 delta 包含 input/output/cache 总数，就全部采用该值。
3. 对协议允许 delta 省略的字段，以 start checkpoint 或之前 delta 最近已知值补足，保留 provenance；不能用缺失值覆盖为零。最后 delta 有明确 null/非法值则标未知/异常，不静默回退装作已确认。raw 同时保留 start、last delta 与 resolved，不能把兼容 fallback 声称为最后 delta 实际提供。
4. `cache_creation_input_tokens` 是创建缓存的总量；`cache_creation.ephemeral_5m_input_tokens` 与 `ephemeral_1h_input_tokens` 是子分档，单独存储；它们**不再加到总量**。若分档之和与总量不符，保留数值并标记 mismatch，不擅自“修正”总数。
5. `output_tokens_details.thinking_tokens` 独立存储，是 output 的细分，不能再加到 output；`delta.stop_reason` 记录终止原因，stop_sequence 属敏感正文相关字段，默认仅记录是否存在。
6. `service_tier`、`inference_geo`、`speed` 与未来未知字段进入 `raw_usage_json`；分析列取最新有效值，保留该 attempt 实际上游 model，而非只记录请求 alias。

原始用量 JSON 的存储结构（不含内容）：

```json
{
  "message_start": {"input_tokens":2,"output_tokens":4},
  "last_message_delta": {"input_tokens":2,"output_tokens":4},
  "resolved": {"input_tokens":2,"output_tokens":4},
  "field_sources": {"input_tokens":"message_delta","output_tokens":"message_delta"},
  "delta_usage_event_count": 1,
  "parser_errors": []
}
```

如需完整用量事件审计，将每次 start/delta usage append 到 `usage_events`，不存 content block/prompt；snapshot 字段保留最后 checkpoint 即可查询。`raw_usage_json` 与事件均保留所有未来 usage key，对可疑 secret 形态的未知值执行脱敏并标记，不能借“raw”绕开 secret 清洗。

研究实测验算：input=2，output=4，cache_creation=6042，cache_read=9382，5m=0，1h=6042。最后 delta 重复总量时，最终四类仍为 2/4/6042/9382，token 合计为 **15430**（2+4+6042+9382）；不是 30860，也不再加 6042 子分档。CLI `modelUsage`/输出 JSON 包装只作展示，不再次入账。

### 11.4 完整性、错误与断开

HTTP 状态与账务完整性分开：

| 情况 | request status | usage_state / source | 处理 |
|---|---|---|---|
| message_delta 最终用量 + message_stop | `completed` | `final` / `message_delta` | 最后 delta 覆盖；入账一次 |
| start 后断开，无最终 delta | `client_aborted` | `partial` / `message_start` | checkpoint 下界，不将缺失 token 当 0 |
| 最终 delta 已到，客户端断开/未到 stop | `client_aborted` 或 `partial` | 若 delta 含 stop_reason/已知终止语义，`final`；否则 `partial` | 保留 final 数字，即使未送达客户端；delivery_complete=false |
| SSE error/上游连接失败/HTTP 4xx/5xx | `upstream_error` | 有可靠终值则 final，只有 checkpoint 则 partial，全无则 unknown | 保存 HTTP/error type，不把无 usage 标 0 |
| 上游 EOF 无 message_stop | `partial` | 有可靠终值则 final，否则 partial/unknown | protocol_complete=false；不伪装成功 |
| 本地网关超时/进程重启 | `timeout` / `interrupted` | checkpoint/unknown | 重启将 in_progress 记录收敛，reservation 转待对账 |

最后 delta 不一定证明全部账务终结，只有已验证协议的终止 delta（例如带 stop_reason）或正常 stop/完整 JSON 才标 final；对未知未来协议保守标 partial。`message_stop` 但没有任何 usage 也不能凭空标 final 零消耗。`client_aborted` 描述请求交付，`partial` 描述用量不完整，必须允许 `client_aborted + final`。

JSON 非流式：只对 messages 正常响应 JSON 解析 `id/model/usage/stop_reason`，采用同样字段映射与 raw；有界旁路收集（默认最大 8MiB，可配置），同时原样转发。超过上限/非法 JSON 标 accounting error/unknown，不无限缓存；不从文本猜 token。错误 JSON 的 request_id/error.type 可保存，不记录 error.message 中潜在 prompt/secret。提供方未来对账来源可填 reconciliation 字段，原始观测不可被覆盖；没有对账来源则保持未决。

## 12. SQLite schema 与持久化

连接初始化：`PRAGMA foreign_keys=ON; journal_mode=WAL; synchronous=FULL; busy_timeout=5000;`。下方时间全部 UTC epoch **毫秒**，token 为非负整数，NULL 表示未知，不能默认 0。启动 migration 使用显式事务和 schema_migrations，不把网络请求包含在数据库事务中。`DatabaseSync` 不通过 `await` 假装异步；首版小型单机服务中限制查询范围/页大小/批量写入，后续读负载需要时迁移 worker，而非引入另一套数据库。

下列 SQL 是首版完整建表基线，可直接作为 `001_init.sql`（PRAGMA 在事务外设置）。JSON 列有 json_valid 校验；`STRICT` 表不使用自造 BOOLEAN/DATETIME 类型。

```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;

CREATE TABLE schema_migrations (
  version INTEGER PRIMARY KEY,
  applied_at INTEGER NOT NULL
) STRICT;

CREATE TABLE users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL COLLATE NOCASE UNIQUE,
  password_hash TEXT,
  role TEXT NOT NULL CHECK(role IN ('admin','member')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
  quota_daily_tokens INTEGER CHECK(quota_daily_tokens IS NULL OR quota_daily_tokens >= 0),
  quota_monthly_tokens INTEGER CHECK(quota_monthly_tokens IS NULL OR quota_monthly_tokens >= 0),
  max_concurrent_requests INTEGER NOT NULL DEFAULT 4 CHECK(max_concurrent_requests > 0),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE upstream_accounts (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  auth_type TEXT NOT NULL CHECK(auth_type IN ('oauth','api_key')),
  status TEXT NOT NULL DEFAULT 'active'
    CHECK(status IN ('active','disabled','reauth_required')),
  mode TEXT NOT NULL DEFAULT 'passthrough' CHECK(mode IN ('passthrough','normalize')),
  egress_profile_json TEXT NOT NULL CHECK(json_valid(egress_profile_json)),
  capabilities_json TEXT NOT NULL CHECK(json_valid(capabilities_json)),
  credential_ciphertext BLOB NOT NULL,
  credential_nonce BLOB NOT NULL CHECK(length(credential_nonce)=12),
  credential_tag BLOB NOT NULL CHECK(length(credential_tag)=16),
  key_id TEXT NOT NULL,
  credential_version INTEGER NOT NULL DEFAULT 1 CHECK(credential_version > 0),
  access_expires_at INTEGER,
  last_refreshed_at INTEGER,
  backoff_until INTEGER,
  last_error_code TEXT,
  max_concurrency INTEGER NOT NULL DEFAULT 8 CHECK(max_concurrency > 0),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE user_upstream_bindings (
  user_id TEXT NOT NULL REFERENCES users(id),
  upstream_account_id TEXT NOT NULL REFERENCES upstream_accounts(id),
  binding_mode TEXT NOT NULL CHECK(binding_mode IN ('exclusive','pool')),
  priority INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(user_id, upstream_account_id)
) STRICT;

CREATE TABLE client_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  parent_session_id TEXT REFERENCES client_sessions(id),
  upstream_account_id TEXT NOT NULL REFERENCES upstream_accounts(id),
  kind TEXT NOT NULL CHECK(kind IN ('control','run')),
  run_id TEXT UNIQUE,
  installation_id TEXT NOT NULL,
  device_id TEXT NOT NULL CHECK(length(device_id)=64),
  context_version INTEGER NOT NULL DEFAULT 1,
  account_context_json TEXT NOT NULL CHECK(json_valid(account_context_json)),
  scope_json TEXT NOT NULL CHECK(json_valid(scope_json)),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  revoke_reason TEXT,
  CHECK((kind='control' AND parent_session_id IS NULL AND run_id IS NULL)
     OR (kind='run' AND parent_session_id IS NOT NULL AND run_id IS NOT NULL))
) STRICT;

CREATE TABLE client_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  session_id TEXT REFERENCES client_sessions(id),
  kind TEXT NOT NULL CHECK(kind IN ('bootstrap','access','refresh')),
  token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
  scope_json TEXT NOT NULL CHECK(json_valid(scope_json)),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_used_at INTEGER,
  used_at INTEGER,
  rotated_to_id TEXT REFERENCES client_tokens(id),
  revoked_at INTEGER,
  revoke_reason TEXT,
  CHECK((kind='bootstrap' AND session_id IS NULL)
     OR (kind IN ('access','refresh') AND session_id IS NOT NULL))
) STRICT;

CREATE TABLE identity_mappings (
  session_id TEXT NOT NULL REFERENCES client_sessions(id),
  field TEXT NOT NULL CHECK(field IN ('session_id','prompt_id')),
  source_hash TEXT NOT NULL CHECK(length(source_hash)=64),
  mapped_value TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(session_id, field, source_hash)
) STRICT;

CREATE TABLE usage_records (
  attempt_id TEXT PRIMARY KEY,
  gateway_request_id TEXT NOT NULL,
  attempt_no INTEGER NOT NULL CHECK(attempt_no > 0),
  user_id TEXT NOT NULL REFERENCES users(id),
  client_session_id TEXT NOT NULL REFERENCES client_sessions(id),
  upstream_account_id TEXT NOT NULL REFERENCES upstream_accounts(id),
  client_request_id_hash TEXT,
  upstream_request_id TEXT,
  upstream_message_id TEXT,
  requested_model TEXT,
  upstream_model TEXT,
  target_host TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  profile_version INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN
    ('in_progress','completed','client_aborted','partial','upstream_error',
     'timeout','interrupted','gateway_error')),
  usage_state TEXT NOT NULL DEFAULT 'unknown' CHECK(usage_state IN ('unknown','partial','final')),
  usage_source TEXT CHECK(usage_source IN ('message_start','message_delta','json','reconciled')),
  http_status INTEGER,
  error_code TEXT,
  input_tokens INTEGER CHECK(input_tokens IS NULL OR input_tokens >= 0),
  output_tokens INTEGER CHECK(output_tokens IS NULL OR output_tokens >= 0),
  cache_creation_input_tokens INTEGER CHECK(cache_creation_input_tokens IS NULL OR cache_creation_input_tokens >= 0),
  cache_read_input_tokens INTEGER CHECK(cache_read_input_tokens IS NULL OR cache_read_input_tokens >= 0),
  cache_creation_5m_input_tokens INTEGER CHECK(cache_creation_5m_input_tokens IS NULL OR cache_creation_5m_input_tokens >= 0),
  cache_creation_1h_input_tokens INTEGER CHECK(cache_creation_1h_input_tokens IS NULL OR cache_creation_1h_input_tokens >= 0),
  thinking_tokens INTEGER CHECK(thinking_tokens IS NULL OR thinking_tokens >= 0),
  stop_reason TEXT,
  service_tier TEXT,
  raw_usage_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(raw_usage_json)),
  protocol_complete INTEGER NOT NULL DEFAULT 0 CHECK(protocol_complete IN (0,1)),
  delivery_complete INTEGER NOT NULL DEFAULT 0 CHECK(delivery_complete IN (0,1)),
  accounting_error INTEGER NOT NULL DEFAULT 0 CHECK(accounting_error IN (0,1)),
  started_at INTEGER NOT NULL,
  first_byte_at INTEGER,
  finished_at INTEGER,
  finalized_at INTEGER,
  reconciliation_state TEXT NOT NULL DEFAULT 'not_needed'
    CHECK(reconciliation_state IN ('not_needed','pending','resolved','unavailable')),
  reconciled_at INTEGER,
  reconciliation_json TEXT CHECK(reconciliation_json IS NULL OR json_valid(reconciliation_json)),
  UNIQUE(gateway_request_id, attempt_no)
) STRICT;

CREATE TABLE usage_events (
  attempt_id TEXT NOT NULL REFERENCES usage_records(attempt_id),
  seq INTEGER NOT NULL CHECK(seq >= 0),
  event_type TEXT NOT NULL CHECK(event_type IN ('message_start','message_delta','json')),
  observed_at INTEGER NOT NULL,
  usage_json TEXT NOT NULL CHECK(json_valid(usage_json)),
  PRIMARY KEY(attempt_id, seq)
) STRICT;

CREATE TABLE quota_reservations (
  attempt_id TEXT PRIMARY KEY REFERENCES usage_records(attempt_id),
  user_id TEXT NOT NULL REFERENCES users(id),
  day_start INTEGER NOT NULL,
  month_start INTEGER NOT NULL,
  reserved_tokens INTEGER NOT NULL CHECK(reserved_tokens >= 0),
  settled_tokens INTEGER CHECK(settled_tokens IS NULL OR settled_tokens >= 0),
  state TEXT NOT NULL CHECK(state IN ('active','settled','pending','released')),
  created_at INTEGER NOT NULL,
  lease_expires_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE audit_events (
  id INTEGER PRIMARY KEY,
  actor_user_id TEXT REFERENCES users(id),
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  result TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(detail_json)),
  created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_bindings_account ON user_upstream_bindings(upstream_account_id, priority);
CREATE INDEX idx_sessions_user ON client_sessions(user_id, created_at DESC);
CREATE INDEX idx_sessions_parent ON client_sessions(parent_session_id);
CREATE INDEX idx_sessions_account ON client_sessions(upstream_account_id, revoked_at, expires_at);
CREATE INDEX idx_tokens_user_session ON client_tokens(user_id, session_id, kind);
CREATE INDEX idx_tokens_session ON client_tokens(session_id, revoked_at, expires_at);
CREATE INDEX idx_tokens_expiry ON client_tokens(expires_at);
CREATE INDEX idx_usage_user_time ON usage_records(user_id, started_at DESC, attempt_id DESC);
CREATE INDEX idx_usage_user_model_time ON usage_records(user_id, upstream_model, started_at DESC);
CREATE INDEX idx_usage_time_user ON usage_records(started_at, user_id);
CREATE INDEX idx_usage_model_time ON usage_records(upstream_model, started_at);
CREATE INDEX idx_usage_account_time ON usage_records(upstream_account_id, started_at DESC);
CREATE INDEX idx_usage_upstream_message ON usage_records(upstream_account_id, upstream_message_id);
CREATE INDEX idx_usage_upstream_request ON usage_records(upstream_account_id, upstream_request_id);
CREATE INDEX idx_usage_pending ON usage_records(started_at) WHERE status='in_progress';
CREATE INDEX idx_quota_user_period ON quota_reservations(user_id, day_start, month_start, state);
CREATE INDEX idx_quota_lease ON quota_reservations(state, lease_expires_at);
CREATE INDEX idx_audit_time ON audit_events(created_at DESC);
```

`client_tokens.user_id` 必须与引用 session 相同，run 的 parent/user/upstream 关系、profile_version/mode 一致性在同一事务的 repository 中验证（SQL FK 本身不保证跨表身份匹配）。不做级联删除历史用量；用户“删除”先停用、脱敏用户名并撤销，保留审计身份键。usage/日志保留期按配置执行，删除前处理 pending 对账；如需更强 SQL 级不变量可添加复合唯一键/FK，不由散落路由手工拼写 SQL。

每次 attempt finalize 的事务：`UPDATE usage_records ... WHERE attempt_id=? AND finalized_at IS NULL`，只有 changes=1 的赢家才能结算 reservation；checkpoint 也加 finalized_at IS NULL 条件，避免晚到异步写覆盖终态。usage_events 用 `(attempt_id,seq)` 去重 insert，event 缺少 content，不承担响应转发。进程 crash 时已有 checkpoint 可用，最后尚未提交的 250ms 事件可能丢失，必须标 interrupted/partial，不声称 SQLite 可重建未落盘网络事件。

## 13. 统计、分页、配额与管理 API

### 13.1 时间、计数与返回语义

所有统计以 `started_at` 归属 UTC 日期/月，from 包含、to 不含，RFC3339 带时区输入转换为 epoch ms；不接受无时区日期。可选用户 UI 时区只影响展示，UTC 配额窗口不随客户端修改。bucket 支持 hour/day/month，首版仅 UTC；不同 timezone 聚合未来显式扩展。

总 token = input + output + cache_creation + cache_read（这是本服务明确的“token 工作量”口径，不是价格加权账单）；thinking、5m/1h 不再叠加。费用若未来加入，使用单独版本化模型价格表与缓存价，不从 token 总量推导固定单价。本服务统计记录所有上游 attempt，不以客户是否收到答案决定上游成本；客户计费减免/credit 是另一套显式账务调整。

summary 返回 `final_usage` 和 `partial_usage` 两套数字、`unknown_records`、`accounting_error_records`、各状态 request/attempt 数、缺失字段计数和 `has_unresolved`，不能 SQL `COALESCE(...,0)` 后把未知当精确零值。每个统计列可给 known_sum + unknown_count；默认 final_usage 只含 usage_state=final，且保留 final 中个别字段缺失标记。`upstream_model` 缺失统一 `unknown` 组，同时展示 requested_model，不拿 alias 冒充真实模型。

### 13.2 用户端

| API | 契约 |
|---|---|
| `GET /api/me` | user、role、session、能力及账户上下文白名单 |
| `GET /api/client/config` | 配置版本/受管 host/协议/兼容 CC/capabilities；no secret |
| `GET /api/me/usage/summary?from=&to=&group_by=model` | 范围汇总；group_by 可省略或 model |
| `GET /api/me/usage/timeseries?from=&to=&bucket=day&group_by=model` | 日期/小时/月序列，固定 UTC，显式返回零数据 bucket 与未知计数 |
| `GET /api/me/usage/requests?from=&to=&model=&status=&limit=50&cursor=` | 请求 attempt 明细，最多 200 条，keyset cursor，不用 OFFSET 扫描大表 |
| `GET /api/me/usage/requests/:attempt_id` | 本人单条 detail，含 raw_usage_json；不含 prompt/secret/其他用户信息 |
| `GET /api/me/quota` | 日/月 limit、settled、reserved、pending、available、UTC reset_at、并发使用量 |
| `POST /api/auth/logout` | 撤销当前控制会话及子会话；幂等 204 |
| `DELETE /api/client/run-sessions/:id` | 仅本人父控制会话可撤销其 run；幂等 204 |

cursor 是带 HMAC 的 base64url `{started_at,attempt_id,filter_hash,viewer_user_id}`，使用独立 `CCDIST_CURSOR_KEY`（32 bytes，不能复用主密钥），绑定查询条件及当前用户防止跨租户复用。翻页条件 `(started_at < ? OR (started_at=? AND attempt_id<?))` 配合 DESC 排序。统计默认 31 天、单次最多 366 天；分页明细每页稳定，响应标明数据在持续更新，不能跨页承诺同一事务快照。

示例响应骨架：

```json
{
  "from":"2026-12-01T00:00:00Z",
  "to":"2027-01-01T00:00:00Z",
  "timezone":"UTC",
  "final_usage":{"input_tokens":2,"output_tokens":4,"cache_creation_input_tokens":6042,"cache_read_input_tokens":9382,"total_tokens":15430},
  "partial_usage":{"known_total_tokens":0,"records":0},
  "unknown_records":0,
  "has_unresolved":false,
  "attempts":1,
  "groups":[]
}
```

### 13.3 管理端

- `POST/GET /api/admin/users`、`PATCH /api/admin/users/:id`：role/status/quota；更新 role/status 后即时撤销或校验权限。
- `POST /api/admin/users/:id/bootstrap-tokens`：返回一次性明文引导 token，数据库只存 hash；响应 no-store，审计不存 token。
- `GET/DELETE /api/admin/users/:id/sessions[/:session_id]`：查询/撤销；不可返回 token hash 或明文。
- `POST/GET/PATCH /api/admin/upstream-accounts[/:id]`：创建/替换 secret、更新 profile/mode/health；密文写入，读只返回摘要；所有 secret 入参脱敏。
- `PUT /api/admin/users/:id/upstream-bindings`：事务替换绑定集合，检查 active run；影响原生上下文的修改不就地切账号。
- `GET /api/admin/usage/summary?from=&to=&group_by=user|model|user,model&user_id=`、`.../timeseries?bucket=day&group_by=user|model&user_id=`：按用户/模型/日期聚合。
- `GET /api/admin/usage/requests` 与 `.../requests/:attempt_id`：同用户分页契约，支持 user_id/account_id/model/status；admin-only 更高但有界范围。
- `GET /api/admin/quotas?user_id=`、`GET /api/admin/audit`、`POST /api/admin/usage/requests/:attempt_id/reconcile`：人工/外部证据对账，保留原值、操作者和证据，不覆盖观察原文。

HTTP 错误结构 `{error:{code,message,request_id,retryable}}`；消息不含 token/SQL/堆栈。配额超限 429 + Retry-After，无权限 403，账号/能力不支持 409/503，参数错误 400；messages 路由在尚未发送响应头时转成 CC 可识别的 API error envelope。SSE 已开始后的异常使用关闭上游/流的原协议行为，不能拼接普通 JSON 破坏 SSE。

### 13.4 并发安全配额

不能采用“查总量→无锁放行”，也不能用尚未知最终 input 的保留量承诺严格 token 上限。首版策略如下：

1. 读取最近已结算日/月消耗和 active/pending reservations，在一个 `BEGIN IMMEDIATE` 事务内检查用户并发数、日/月余额；插入 usage_records + reservation 后 commit，再发上游。事务中无 await/网络。
2. reservation = 配置的模型输入预算上限（包含工具/system/缓存潜在输入）+ 已验证请求 max_tokens 的输出预算；每模型 adapter 明确 token 上界，拒绝超出支持范围的输入或 max_tokens，不能用字符串长度粗估后宣称精确。
3. 如果没有可证明的输入上界/供应方 token count 接口，提供 **soft token quota** + 硬并发/请求数限制，响应 quota API 明确 `enforcement:soft`；需要严格 cap 的租户必须启用经过验证的 count_tokens/模型上下界 adapter，或暂不开放该模型。不能凭预估量保证严格不超支。
4. final 用量在同事务中结算真实四类总数，释放多余 reservation。若某字段未知则不能进入精确 settled；partial/unknown 保留 pending reservation，等待对账或管理员明确策略处置，不能客户端一断开就返还全部额度。
5. active lease 随活跃请求续租；重启/lease 超时标 interrupted + pending，限制依赖确定活动 socket 的并发计数；旧 pending 仍占 token 预算但不永久占并发槽。月/日归属用 attempt started_at 固定，不在午夜重置后把旧 reservation 错算到新窗。
6. unknown 可配置 fail-closed（默认：暂保留预算直至对账）或管理员一次性释放/记账，审计其不确定性。没有对账 API 的上游必须暴露 pending 状态，不能宣传可恢复所有失联消耗。

硬配额适配器验证总预算足够后才 admission；若上游真实用量违反已知上界，标 accounting_error 并冻结该适配器新请求，保留真实观测而不是截断数字。client retry 每个 attempt 都独立 reservation，不能复用一个名额绕过配额。

## 14. 安全、脱敏与运行保障

所有 secret 路径都要在 JSON 解析前后有相应日志策略：request logging 仅记录内部 ID、route key、用户 ID、status、latency、byte count；默认完全不记录请求/响应 body，不记录原始 query（MCP query 可能携带 secret）、Authorization、cookie、Proxy-Authorization、refresh_token、access_token、x-api-key、密码、CA 私钥。Header 日志只允许固定安全名；未知字段默认不输出值。上游异常采用类型/状态码摘要，不打印 request options/完整 error 对象，避免其中含 auth/body。审计 secret 更新只记 key_id/version/成功与否。

控制 API 只对 HTTPS 提供；无基于浏览器 cookie 的鉴权，CORS 默认关闭；bootstrap/login/admin 限流与 body/头大小上限统一设置。server 可只监听 loopback 交给受控 TLS reverse proxy；仅信任显式代理 CIDR 的转发地址，不能用客户端 X-Forwarded-For 绕过限流。上游 origin、OAuth URL、遥测目的地由管理员 allowlist 控制，不接受请求内 URL，redirect 默认拒绝，避免跨主机 auth 泄漏。

本地 CA 不安装到系统，不分发给别的机器；私钥 0600，按安装独立。回环监听 + 每 run 代理口令限制同机误用，但同 UID 恶意代码可读取本地凭据，不能声称操作系统未提供的边界；运行真实 claude 的工具/插件也可能继承代理环境，这是启动进程树的作用域。普通非受管隧道不得附带网关 token，受管请求不得失败回落直连。

服务关闭流程：停止 admission→等待有界请求 drain→abort 剩余上游→幂等 finalize 部分用量与 reservation→checkpoint WAL/close DB。启动恢复 in_progress、过期 lease、旧 token 清理。热路径不跑 VACUUM/大统计；在线备份使用 node:sqlite backup API（实施按该 Node 版本验证）或维护期 `VACUUM INTO` 的一致快照，不直接复制活跃 DB 忽略 WAL。恢复测试涵盖密钥和未决账务。

运维健康：`/healthz` 不读 secret，只报告存活；`/readyz` 验证 DB/migration、主密钥配置、必要上游可用性摘要，不返回账号详情。指标：active requests、first-byte latency、stream abort、usage partial/unknown、refresh failure、SQLite busy、quota rejection、parser error；指标标签不含 prompt/token/account email，高基数 attempt ID 不作指标 label。

## 15. 分阶段实施与交付边界

### 阶段 3A：Monorepo + shared + server 核心与统计

1. 建立 workspaces/TS references/ESM/build/test/migrations，验证 `node:sqlite` DatabaseSync 可用，锁文件固定依赖；无原生编译。
2. shared wire/errors/usage reducer/redaction；server HTTPS/router、用户/RBAC、bootstrap/access/refresh 轮换/撤销、控制/run session。
3. AES-GCM credential repository、OAuth single-flight、API key adapter、账号绑定/池选择、versioned profile。
4. 固定 forward endpoint + host/path 路由 + header/body pipeline；使用本地 fixture 完成 SSE 原始字节透传/abort。
5. usage_records/events/finalizer、非流式 extractor、配额 reservations、用户/admin 统计/分页 API、重启恢复。

3A 可交付契约：无需真实 CC 或真实上游密钥，用 fixture 能完成 login→run-session→messages→usage→refresh→revoke；实测数值 fixture 必须得出 15430 且按用户严格分离。账户兼容 profile 与 API key capabilities 的差异在接口上可见。server 不依赖 client 私有实现，3B 可只依据 shared contracts 编码。

### 阶段 3B：client CLI + 本地 HTTPS 代理

1. 命令解析、原子状态存储、本地锁、login/status/usage/logout，控制会话与 run token 分离。
2. OpenSSL CA/叶子管理、回环随机端口、代理认证、CONNECT head/keep-alive、Host/SNI 约束与非目标原始隧道。
3. forward 封装、stream pump/backpressure/abort、压缩旁路兼容与错误映射。
4. 2.1.337 隔离目录/凭据/global profile 适配；清理环境冲突；原 stdio/TTY spawn、信号及 crash 清理。
5. 根据 synthetic auth status + refresh fixture 调整适配器；绝不读取真实凭据来补齐缺字段。完成完整原生 stored-login 与账户 bootstrap 回归后，才能标该版本 nativeStoredLogin 支持。

3B 可交付契约：`ccdist run -- -p ...` 与 TUI 都通过本地受控 fixture；真实原版二进制 SHA-256 不变、真实配置路径零写入。代理认证不兼容、配置仍落到真实 HOME、网关 token 意外直连外部任一项都阻断发布。

### 阶段 4：单元测试 + 隔离环境端到端验收

此阶段集中补齐矩阵/故障测试；3A/3B 的关键协议单元和 fixture 检查应随实现完成，不能把所有验证推迟到最后。

| 验收组 | 必须覆盖与判定 |
|---|---|
| SSE 解析/reducer | 任意 chunk 边界/UTF-8/多 data/CRLF/心跳/未知字段/截断/坏 JSON/超限；start=2/4/6042/9382、最后 delta 同值只算一次；多个 delta 覆盖、缺省字段来源、5m+1h 不重复、thinking 不叠加 |
| 原字节与背压 | fixture 按固定节拍发 SSE，逐字节 hash 比对 client 收到字节；首 chunk 不等待事件结束/DB；慢客户端有界内存；两跳无 gzip/缓存缓冲；压缩副本解析与主流一致 |
| 账务故障 | start 前断开、start 后断开、final delta 后断开、SSE error、HTTP 429/5xx、EOF 无 stop、超时、JSON、进程 crash、重复 finalize/event；状态/未知/partial 正确且 reservation 不被误释放 |
| 去重与用户隔离 | 同 attempt 二次回调只结算一次；不同 attempt 即使 request/message ID 相同也分别记录；user A 不能查询 B 的摘要/明细/cursor/raw；admin 聚合与逐用户相加一致 |
| token/refresh | 到期、scope、禁用、父撤销、rotate 并发赢家、旧 refresh 重放、响应丢失；DB 只有 hash；客户端刷新永不到上游 token endpoint；原生 CC 接收新 refresh 并保存 |
| 上游托管 | AES tag/AAD/nonce/key-id 篡改失败、密钥轮换/恢复；100 个并发过期请求每账号只有一次 refresh；refresh invalid_grant/backoff/CAS；API key 认证不泄漏到 platform/MCP/telemetry |
| normalization | 每个已观察 Header 的 preserve/gateway/drop 断言；metadata JSON-string 形态、设备/会话稳定映射、账号 context 一致；billing/cch 默认完整保留，未支持 rewrite 明确拒绝 |
| 配额 | 并发 admission 不穿透、UTC 边界、最后计数覆盖、partial pending、lease 恢复、soft 与 hard 明确区分；未知数不变成零 |
| 代理/TLS | 仅 127.0.0.1 随机端口；无代理认证拒绝；SAN/SNI/Host/port 校验、CONNECT head、keep-alive、CA 到期/并发生成、非目标 TLS 字节透明、私网/DNS 重绑定拒绝、无 TLS 信任开关时应失败 |
| 隔离与真实 CC | 新建测试 HOME/配置 fixture，不复制真实 secret；auth status=claude.ai；过期网关 token 触发本地 refresh 后完整 bootstrap/消息；并发 run 无 token/配置串扰；TUI 输入/resize/中断、-p 管道/JSON stdout/exit code |
| 清理/权限/日志 | 所有 secret 文件 0600、目录 0700、symlink 攻击拒绝、正常/信号/crash 残留恢复；日志扫描不存在任何 fixture secret/prompt；启动/退出不写真实 ~/.claude 与 ~/.claude.json |

真实 CC 验收分两级：先全部合成 fixture、无真实上游凭据；再使用明确提供给测试的 OAuth/API key 和隔离安装，以最小单次消息验证获准上游。真实 refresh 是独立可控验收项，报告中并未证明，不能静默消耗/复制用户现有 refresh token。验证前后对原版 claude 和真实配置可选做只读 SHA-256 审计，不读取/复制其中内容；更可靠的文件写入监测应验证整个真实配置目录没有落盘操作。

每次验收产物只保留：版本/环境、路由与能力结果、已脱敏 usage 事件、状态码、字节 hash、时延/内存指标、文件权限与未修改结论；不保留原始 prompt、Bearer、账号邮箱、CA 私钥或上游 refresh token。当前文档规定验收标准，未声称这些未来实现已通过。

## 16. 实现前必须固定的接口与开放项

- shared 协议 v1、错误码、时间单位、nullable 用量字段、scope 与上下文 schema 在 3A 起始固定；forward 用真实 method + 原始 path/query，不再切换为整包 JSON。
- 2.1.337 的 profile/credential 可选字段、代理口令支持、global config 渠道后缀、TTY 信号语义由隔离 fixture 确认。静态信息只用于定位，不替代运行验收。
- `cch` 与其他身份/订阅检查未知：默认不改。没有受支持的转换插件就没有 billing rewrite 功能，不以“待实现哈希算法”绕开风险。
- API key 不能自动获得原生账户/MCP 能力；按 capabilities 降级或拒绝需要完整原生账户的 run。OAuth 托管能力与受权凭据独立验收。
- 单实例 SQLite、小型查询和批量 checkpoint 是首版容量边界；多机需要租约/数据库/凭据协调的独立升级设计，不能直接加 cluster workers。
- 中断后的精确上游费用在没有对账源时不可证明；保留 partial/unknown 与 pending，而不是输出看似精确的零。

完成上述阶段后，项目具备可审计的用户身份边界、可撤销的客户端凭据、与用户真实 CC 配置分离的运行环境，以及不重复计算 SSE checkpoint 的统计基础。

### 2.1.337 原生交互兼容修正

`GET api.anthropic.com/api/hello`、预热 `HEAD /api/hello` 和 `GET platform.claude.com/v1/oauth/hello` 是独立连通性路由。外层仍要求有效 run，会话固定上游，但向上游永不附带凭据，无额外 scope/capability。`GET /api/oauth/usage` 透传 5h/7d/额外用量和原始查询参数，使用 `user:profile` + `nativeProfile`，仅 OAuth 可访问；这与本服务的 `ccdist usage` token 账本不同。

`CC_ACCOUNT_ROUTES` 统一描述只读账户路由（usage、account、account/settings、roles、Grove、首次 token 日期、通知、skills、metrics_enabled，以及 POST validate/org 查询）和非记账推理辅助路由（POST count_tokens、GET models、GET model ID）。账户路由 `account` 认证、OAuth-only，推理辅助路由要求 `user:inference` + `messages`。API key 注入另按 path 白名单限定为 messages/count_tokens/models，防止能力配置失误将密钥发送到 `/api/oauth/*` 或非推理路径。上游账户写操作仍不登记；完整 host/method/path 清单与二进制证据见 protocol-research 文档的端点盘点。

响应头已有 `anthropic-`、`x-ratelimit-`、`ratelimit-` 前缀和 `retry-after` 白名单，完整保留 unified 限额头。默认 passthrough/normalize 保留原生 `anthropic-beta`；即使运营配置过滤可选 beta，网关注入 OAuth 凭据所必需的 `oauth-2025-04-20` 仍会补齐。`CCDIST_LOG_REQUESTS=1/true` 开启时每个转发请求只输出一行 host/method/path/status/error_code，包含 404 unsupported_endpoint，去掉 query 并清理已知 token 格式，不记录头或 body。

独立 `claude-settings.json` 仅保存白名单：permissions.defaultMode/allow/deny/ask/additionalDirectories、禁用危险/auto 模式设置、权限 opt-in 确认布尔值、模型/输出/语言/effort 及有限显示偏好。所有 env、凭据助手、hooks、插件、MCP 和身份字段都丢弃，不复制真实 Claude 配置。启动载入时再次过滤，退出删除 run 之前读取本 run 设置；只在安全字段变化时加 `claude-settings` 跨进程锁，基于启动快照对当前文件应用三方差异并原子写回 0600。数组保留并发独立添加/删除，标量冲突最后写入胜出；损坏/越界/符号链接输入拒绝，记录警告并继续清理，不覆盖已有偏好。CLI 临时 flags 不由 CCDist 强行变成持久偏好。

原生 `claude auth login` 成功会设置 `.claude.json.hasCompletedOnboarding=true`。适配器在已发放隔离登录后写入同样标记，避免每次重新进入登录流程并覆盖 run 凭据；不设置工作区信任或自动批准权限，不伪造账户能力。CC 的远端 settings 是管理员策略，policy_limits 是组织约束，可能合法限制权限模式；原样转发并保留其权威性。`/api/oauth/account/settings` 是账号功能偏好（如 Grove），不是本地 permissions 持久化文件。
