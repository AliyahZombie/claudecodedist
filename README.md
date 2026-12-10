<img src="assets/icon.svg" width="64" height="64" alt="">

# ClaudeCodeDist

ClaudeCodeDist（`ccdist`）让多个用户通过一个自托管网关，使用**未经修改的原版 Claude Code CLI**，共享由管理员托管的上游账号。系统按用户精确统计 token 用量。用户只持有网关签发的短期令牌；上游 OAuth / API Key 只以加密形式保存在服务端，绝不下发到客户端。

同时支持 **Antigravity CLI (`agy`) 1.5.27 和 Desktop 2.39.0 的 Google 个人登录账号共享**，客户端支持 Linux、macOS 和 Windows。CLI 使用 `ccdist run-agy`，Desktop 使用 `ccdist run-agy-app`；运行态和账号隔离、服务端凭据托管、流式透传并按用户计量。Windows 客户端需要 OpenSSL 3 并通过 `CCDIST_OPENSSL` 指定其绝对路径。Google 与 Anthropic 账号分别调度，凭据不会跨提供方注入。配置及实测协议见 [Antigravity 接入](docs/antigravity.md)。

- 零运行时第三方依赖：仅用 Node.js 24 标准库（`node:sqlite`、`node:https`、`node:crypto` …）和系统 OpenSSL 3.0
- 原版 CLI 不修改、不注入。`ccdist run` 为其准备隔离的配置目录与登录态，并通过回环 HTTPS 代理把受管请求转交给网关
- 流式响应逐 chunk 原字节透传，支持背压，不整包缓冲；旁路解析 SSE 精确记账

完整设计见 [`docs/architecture.md`](docs/architecture.md)，协议实测记录见 [`docs/protocol-research.md`](docs/protocol-research.md)。

### 一键接入

管理员可在创建用户时直接绑定上游并导出仅含一次性引导令牌的 ZIP：

```bash
ccdist-server create-user --username bob --account team-pool \
  --bundle-out bob.zip --server-url https://ccdist.example
```

通过安全渠道交付 ZIP 后，用户运行 `ccdist install bob.zip --delete-bundle`。也可用 `ccdist-server export-bundle --username bob --out bob.zip` 为已有用户签发新包。服务端可通过 `CCDIST_PUBLIC_URL` 和 `CCDIST_SERVER_CA_CERT` 设置默认地址与公开 CA 证书。ZIP 不包含任何上游凭据或私钥；一次性令牌用后立即失效。

## 架构

```text
 claude 2.1.337 (原版, 隔离 CLAUDE_CONFIG_DIR)
      │  HTTPS_PROXY=http://ccdist:<256-bit>@127.0.0.1:<随机端口>
      ▼
 ccdist 本地代理 ── 非受管域名: 原始 TCP 隧道（不解密, 不附带任何网关凭据）
      │  受管域名 (api.anthropic.com / platform.claude.com / mcp-proxy.anthropic.com):
      │  本地 CA 终止 TLS → POST https://<网关>/gateway/forward/<原 path+query>
      │  Authorization: Bearer <run 网关令牌>   X-CCDist-*: 协议/目标/run/上下文
      ▼
 ccdist-server 网关 ── 鉴权(run 会话) → 路由表 → 账号能力 → 头/体规范化 → 配额
      │  注入固定账号的真实上游凭据（按路由认证策略）
      ▼
 上游 (Anthropic)  ── 响应原字节流式回传，SSE 旁路解析 → usage_records
```

### 目录结构

```text
packages/
  shared/   线协议、错误码、用量 reducer、脱敏、egress profile / capabilities、路由目录
  server/   网关与管理端：HTTP(S) 路由、用户/RBAC/令牌、上游凭据加密与续期、
            forward 管道（headers/body/routes）、用量与配额、运维 CLI (ccdist-server)
  client/   用户 CLI (ccdist)：login/run/status/usage/logout、原子状态存储、
            OpenSSL CA 与叶子证书、回环 CONNECT 代理、2.1.337 隔离适配器
tests/
  unit/         协议/SSE/规范化/代理/状态/路由 单元测试
  integration/  e2e、故障注入、OAuth 上游、运维 CLI、真实 CC 与阶段 4 验收矩阵
  helpers/      mock 上游、测试网关 harness、TLS/代理/CLI 工具
docs/           架构与协议研究
```

## 环境要求

| 组件 | 版本 |
|---|---|
| Node.js | `>= 24.23.0 < 25`（需要 `node:sqlite`） |
| OpenSSL | 3.0.x（客户端签发本地 CA / 叶子证书，`openssl` 在 PATH 中或由 `CCDIST_OPENSSL` 指定） |
| Claude Code | `2.1.337`（客户端适配器所验证的版本；其他版本会被 `ccdist run` 拒绝） |
| Antigravity（可选） | `1.5.27`，Google 个人登录；使用 `ccdist run-agy` |
| 操作系统 | 客户端：Linux / macOS / Windows；服务端推荐 Linux（部署在 TLS 反向代理之后，或直接配置证书） |

## 快速上手

### 1. 构建

```bash
npm ci
npm run build
# 服务端运维 CLI:  node packages/server/dist/cli.js   (bin: ccdist-server)
# 服务端入口:      node packages/server/dist/main.js  (npm run start:server)
# 客户端 CLI:      node packages/client/dist/main.js  (bin: ccdist)
```

### 2. 服务端初始化

所有密钥都从环境变量、文件或 stdin 读取，不会出现在命令行参数里。

```bash
alias ccdist-server='node packages/server/dist/cli.js'
umask 077
export CCDIST_DB_PATH=/var/lib/ccdist/ccdist.sqlite

# ① 生成两把不同的 32 字节密钥（妥善保存，主密钥丢失则上游凭据无法解密）
export CCDIST_MASTER_KEY="$(ccdist-server generate-key)"   # AES-256-GCM 加密上游凭据
export CCDIST_CURSOR_KEY="$(ccdist-server generate-key)"   # 分页游标 HMAC，必须与主密钥不同

# ② 建表 / 升级 schema
ccdist-server migrate

# ③ 首个管理员（输出一次性 bootstrap_token，用于 ccdist login）
ccdist-server bootstrap-admin --username root
```

### 3. 添加上游账号与特征策略

```bash
# OAuth 订阅账号（凭据 JSON：access_token / refresh_token / expires_at[ms]，可含 profile）
ccdist-server add-upstream --name pool-1 --auth-type oauth --credential-file ./pool-1.json \
  --profile-json '{"telemetry":"sink_200"}'

# API Key 账号（凭据 JSON：{"api_key":"sk-ant-..."}，仅用于消息/token 计数/模型查询）
ccdist-server add-upstream --name key-1 --auth-type api_key --credential-stdin < key-1.json

# 查看 / 调整（每次 profile 变更都会递增 version；list 不需要主密钥、不输出密钥）
ccdist-server profile-template --preset normalize > normalize.json
ccdist-server update-upstream --account pool-1 --mode normalize --profile-file normalize.json
ccdist-server update-upstream --account pool-1 --capabilities-json '{"mcpProxy":false}'
ccdist-server update-upstream --account pool-1 --status disabled
ccdist-server list-upstreams
```

**egress_profile 字段**（未知字段会被拒绝，省略的字段取默认值）：

| 字段 | 取值（**默认**） | 说明 |
|---|---|---|
| `mode` | **`passthrough`** / `normalize` | `normalize` 只应用下列显式配置项；认证替换与安全头清洗在两种模式下都始终执行 |
| `headers.sdkIdentity` | **`preserve`** / `gateway` | `gateway` 使用网关真实的 UA 与 `x-stainless-*`，不伪造 CLI/OS 版本 |
| `headers.correlation` | **`preserve`** / `pseudonymize` | 映射 `x-client-request-id`，并稳定映射会话 ID |
| `headers.requestClass` | **`preserve`** / `drop` | 处理 `x-claude-code-request-class`、`x-claude-1p-request-class` |
| `headers.anthropicVersion` / `betaAllowlist` / `betaRequired` | 未设置 | 固定 `anthropic-version`；过滤或补齐 beta token |
| `body.metadataIdentity` | **`preserve`** / `service_owned` | 改写 `metadata.user_id` 内的 device/session（JSON 字符串形态） |
| `body.billingHeader` | **`preserve`** / `reject_if_rewrite_needed` | `x-anthropic-billing-header` 与 `cch` 默认逐字节保留；`rewrite_authorized` 会被拒绝 |
| `body.malformedUserId` | **`preserve`** / `reject` | |
| `body.forceBytePassthrough` | `false` | 设为 `true` 时请求体逐字节透传，不做任何修改 |
| `telemetry` | **`normalize`** / `forward` / `sink_200` | 遥测策略：默认解析并归一客户端特征后上送；`forward` 原样转发；`sink_200` 本地返回 `200 {}` |
| `telemetryNormalization` | `os`、`arch`、`platform`、`runtime`、`cliVersion`、`terminal`、`removeLocalPaths` | 账号级规范值和本机路径清理策略；省略时使用网关统一值 |

**capabilities**：`messages`、`nativeProfile`、`remoteSettings`、`policyLimits`、`mcpCatalog`、`mcpProxy`、`nativeStoredLogin`、`ccAuxiliary`。OAuth 账号默认开启除 `nativeStoredLogin` 之外的全部能力。API Key 账号默认只开 `messages`，可以另外开启 `ccAuxiliary`（辅助端点绝不会收到 API Key）。

### 4. 创建用户、绑定账号、签发引导令牌

```bash
ccdist-server create-user --username alice --quota-daily 2000000 --max-concurrent 4
ccdist-server bind-upstream --username alice --account pool-1 --binding-mode exclusive
ccdist-server issue-bootstrap-token --username alice --ttl-seconds 86400
# → {"bootstrap_token":"ccd_boot_…"}  一次性令牌，通过安全渠道交给用户；库中只存 SHA-256
```

### 5. 启动网关

```bash
export CCDIST_LISTEN_HOST=0.0.0.0 CCDIST_LISTEN_PORT=8443
export CCDIST_TLS_CERT=/etc/ccdist/tls.crt CCDIST_TLS_KEY=/etc/ccdist/tls.key   # 或置于 TLS 反向代理之后
export CCDIST_PUBLIC_URL=https://ccdist.example.com
npm run start:server            # GET /healthz, /readyz
```

非密钥配置可以写进 JSON 文件，通过 `CCDIST_CONFIG=/etc/ccdist/config.json` 加载（含 key/secret/token/password 字样的字段会被拒绝），例如 `telemetryRoutes`、超时、SSE 限制、配额预算、`logRequests`。

### 6. 客户端（用户侧）

```bash
alias ccdist='node packages/client/dist/main.js'

ccdist login --server https://ccdist.example.com --token-stdin [--server-ca ./ca.pem]   # 粘贴 bootstrap token
ccdist status [--json]          # 登录状态、在线检查、claude/openssl 版本、活动 run
ccdist run                      # 交互式 TUI
ccdist run -p "reply ok"        # 参数原样透传给 claude；退出码与信号原样传回
ccdist run --permission-mode auto -p "reply ok"
ccdist run -- --help            # 原版 Claude 帮助；run --help 查看 ccdist 帮助
ccdist run-agy -p "reply ok"     # 原版 Antigravity；需绑定 Google Antigravity 上游
ccdist run-agy models           # 原版模型列表；参数原样透传
ccdist usage [--from 2026-12-01T00:00:00Z] [--to …] [--by-model] [--json]
ccdist logout [--purge-ca]      # 吊销控制会话及其全部 run 会话，删除本地凭据
```

`ccdist run` 的流程：检查 claude 2.1.337 / OpenSSL 和登录状态 → 回收崩溃残留 → 申请 run 子会话 → 生成隔离的 `CLAUDE_CONFIG_DIR`（写入 claude.ai 登录态）→ 在 127.0.0.1 随机端口启动带 256 位口令的代理 → 启动原版 claude → 退出后吊销 run 会话并删除 run 目录。

`run` 后所有参数逐项原样传给 Claude，开头可选的 `--` 会被移除，后续分隔符保持原样。仅单独的 `run -h` / `run --help` 显示 ccdist 帮助。权限、工具列表、`--settings`、`--model` 和 `-p` 都由原版 Claude 解析。

权限设置保存在独立的 `CCDIST_HOME/claude-settings.json`（默认 `~/.ccdist/claude-settings.json`，0600）。每次启动载入隔离 `settings.json`，退出前白名单过滤后加锁、合并并原子回写，保留权限模式与 allow/deny/ask 规则、额外目录、原生权限确认状态，以及支持的模型/输出偏好。不会导入真实 `~/.claude*`，不会保存 `env`、`apiKeyHelper`、hooks、插件、MCP、账户或 token。并发运行合并独立修改；同一标量冲突由最后结束的修改覆盖。工作区信任由原版 CLI 确认；临时命令行参数遵循 Claude 自己的持久化规则。

客户端环境变量：`CCDIST_HOME`（默认 `~/.ccdist`）、`CCDIST_CLAUDE_PATH`、`CCDIST_LOG=debug`（只输出到 stderr，并统计代理路由与状态码）、`CCDIST_TUNNEL_POLICY=public|deny`、`CCDIST_TUNNEL_ALLOW`、`CCDIST_TUNNEL_PORTS`、`CCDIST_OPENSSL`。

`CCDIST_AGY_PATH` 可指定原版 `agy` 的绝对路径，默认从 PATH 查找。Antigravity 使用每次 run 独立的 HOME/XDG 目录及文件登录存储；权限与基础偏好另存为 `CCDIST_HOME/agy-settings.json`。完整接入步骤见 [Antigravity 文档](docs/antigravity.md)。

## 受管路由（Claude Code 2.1.337）

| 端点 | 网关处理 | 上游认证 |
|---|---|---|
| `POST api/v1/messages` | 规范化管道 + 配额 + SSE/JSON 旁路记账 | 账号凭据（OAuth Bearer / API Key） |
| `GET/HEAD api/api/hello`、`GET platform/v1/oauth/hello` | 原生连通性检查；有效 run 即可，不计 token | `none`（始终匿名） |
| `POST api/v1/messages/count_tokens`、`GET api/v1/models`、`GET api/v1/models/*` | token 计数与模型查询，能力 `messages`，不计 token | 账号 OAuth / API Key |
| `GET api/api/oauth/usage` | 5h/7d/额外用量，保留原始查询参数与限额响应头；与 `ccdist usage` 的本服务 token 统计不同 | 账号 OAuth |
| `GET /api/oauth/account/settings`、`/api/oauth/account`、`/api/oauth/claude_cli/roles`；`POST /api/oauth/validate`、`/api/oauth/org`（api 主机） | 只读账户、令牌验证与组织查询；API key 账号拒绝 | 账号 OAuth |
| `GET /api/claude_code_grove`、`/api/organization/claude_code_first_token_date`、`/api/claude_code/notification/preferences`、`/api/claude_code/skills`、`/api/claude_code/organizations/metrics_enabled`（api 主机） | 条件触发的原生只读辅助功能，能力 `nativeProfile` | 账号 OAuth |
| `GET api/api/oauth/profile` | 账号 profile 缓存（白名单投影，不含 token） | 账号 OAuth |
| `GET api/api/claude_code/settings`、`/policy_limits`、`GET api/v1/mcp_servers`、`mcp-proxy /v1/mcp/*` | 按能力转发 | 账号 OAuth |
| `POST platform/v1/oauth/token` | **本地**令牌服务，轮换网关 refresh，永不访问上游 | 无 |
| `GET\|POST api/api/eval/sdk-*`（feature flags） | 转发（能力 `ccAuxiliary`） | `mirror` |
| `GET api/api/claude_cli/bootstrap` | 转发（`ccAuxiliary`） | `mirror` |
| `GET api/api/claude_code_penguin_mode` | 转发（`ccAuxiliary`） | `mirror` |
| `GET api/api/directory/server-urls` | 转发（`ccAuxiliary`） | `mirror` |
| `POST api.anthropic.com/api/event_logging/v2/batch` | `telemetry`：默认 `normalize` 后转发；`forward` 原样转发，`sink_200` 返回 `200 {}` | `mirror` |

`mirror`：只有原版 CLI 自己携带了 Bearer 的请求，网关才会注入账号的 OAuth 凭据；CLI 匿名发出的请求（2.1.337 的 `server-urls` 就是这样）会被干净地转发，不附带任何上游凭据。API Key 仅允许发给消息、token 计数与模型查询端点，绝不发送到 `/api/oauth/*` 或其他账户/遥测接口。

对于 CLI 没有携带 Bearer 的受管请求，本地代理会在发往网关的**外层**请求上附带本 run 当前有效的网关令牌，并标记 `X-CCDist-Auth-Source: run`，使网关仍能完成 run 级鉴权。这个令牌的初始值来自 run 会话。之后网关接受了 CLI 发出的新 Bearer，或经本地 `/v1/oauth/token` 刷新成功时，代理会随之更新。该令牌只会出现在发往网关的请求里，不会进入原始隧道、非受管域名或上游。

未列出的受管路径返回 404 `unsupported_endpoint`，网关不会成为任意 URL 代理。

服务端设置 `CCDIST_LOG_REQUESTS=1` 或 `true` 可输出转发诊断：host、method、不含查询字符串的 path、status 和 error_code；请求头、token、查询值与 body 不记录。OAuth 必需的 `anthropic-beta: oauth-2025-04-20` 在注入凭据后保留；`anthropic-ratelimit-*`（含 unified）、`x-ratelimit-*`、`ratelimit-*` 和 `retry-after` 响应头完整透传。

## 分用户 Token 统计与管理 API 速查

用量以上游响应为准：SSE 的 `message_start` 加最后一个 `message_delta` 按"最后值覆盖"合并，同值不会重复计数；thinking 不叠加；未知值不会被当作 0。每次 attempt 单独落库，按认证用户归属。

```text
用户（控制会话令牌）
  GET  /api/me                                    用户、会话、账号上下文、能力
  GET  /api/me/usage/summary?from&to&group_by=model
  GET  /api/me/usage/timeseries?bucket=hour|day|month&group_by=model
  GET  /api/me/usage/requests?limit&cursor        仅本人明细（HMAC 游标）
  GET  /api/me/quota
认证
  POST /api/auth/login        {bootstrap_token|username+password, installation_id}
  POST /api/auth/refresh      控制令牌轮换（旧 refresh 重放 → 整个会话吊销）
  POST /api/auth/logout
  POST /api/client/run-sessions          DELETE /api/client/run-sessions/:id
管理员
  POST/GET/PATCH /api/admin/users[/:id]             含配额、角色、禁用
  POST   /api/admin/users/:id/bootstrap-tokens      一次性明文，仅返回一次
  GET/DELETE /api/admin/users/:id/sessions[/:sid]   吊销会中断进行中的请求
  PUT    /api/admin/users/:id/upstream-bindings
  POST/GET/PATCH /api/admin/upstream-accounts[/:id] 凭据只写；egress_profile / capabilities / status
  GET    /api/admin/usage/summary?group_by=user,model   管理员汇总 = 各用户之和
  GET    /api/admin/usage/timeseries | /requests[/:attempt_id]
  POST   /api/admin/usage/requests/:attempt_id/reconcile
  GET    /api/admin/quotas   GET /api/admin/audit
```

## 开发、构建与测试

```bash
npm run build       # tsc -b（packages + tests → dist / dist-tests）
npm run typecheck   # tsc -b --pretty false
npm test            # 构建后用 node --test 运行全部单元与集成测试
npm run clean
```

测试一律使用临时 `CCDIST_HOME` / 临时 SQLite 和本地 mock 上游，不消耗真实额度。如果本机装有原版 Claude Code 2.1.337（`~/.local/bin/claude`，或通过 `CCDIST_TEST_CLAUDE` 指定）和 `strace`，会额外运行真实 CLI 验收：login、auth status、`-p`、过期令牌本地刷新、两个用户并发 run、5 个辅助/遥测端点、logout。真实 CLI 在 `strace` 下运行，用来证明它从未打开或写入用户真实的 `~/.claude*`。测试不读取或哈希真实 `~/.claude*`；只对 CLI 二进制做只读 SHA-256 前后比对。

真实 TTY 测试使用 Python 3 标准库 PTY（仅测试依赖），覆盖两条 hello 预检、`/status` / `/usage`，并验证 auto / bypass 权限参数及跨 run 权限恢复。运行时仍无第三方依赖。指定 `CCDIST_TEST_CLAUDE=/home/t3code/.local/share/claude/versions/2.1.337 npm test` 运行完整原版验收。

阶段 4 验收矩阵在 `tests/integration/phase4-acceptance.test.ts`，覆盖辅助/遥测路由、两跳原字节 SHA-256 与慢客户端背压、run bearer、多用户并发隔离与用量汇总、日志/审计/用量表脱敏扫描，以及状态目录权限。

## 安全注意事项

- **密钥管理**：`CCDIST_MASTER_KEY` 加密全部上游凭据（AES-256-GCM，AAD 绑定账号与 key id），`CCDIST_CURSOR_KEY` 只用于游标签名，两者必须不同。不要把它们写进 `CCDIST_CONFIG` 或命令行参数。
- **令牌**：数据库只保存 bootstrap/access/refresh 令牌的 SHA-256；refresh 每次轮换，旧 refresh 被重放会导致整个会话吊销。网关令牌永远不会发往上游。客户端的 `x-api-key`、cookie、`Proxy-*`、伪造的 `X-CCDist-*` 头都会被剥离。
- **日志脱敏**：服务端只记录内部 ID、路由与状态；客户端日志会抹除 Bearer/refresh/API Key/私钥模式以及本 run 的代理口令。prompt 原文不会落盘。
- **本地文件权限**：`~/.ccdist` 下的目录为 `0700`，文件（凭据、CA 私钥、run 配置）为 `0600`。网关令牌只写入本 run 的隔离配置目录，run 结束后删除。
- **本地代理**：只监听 `127.0.0.1` 的随机端口，必须提供 256 位代理口令；只对受管域名终止 TLS，并校验 SNI、Host 和端口；默认拒绝私网地址或 DNS 重绑定目标的原始隧道。
- **真实配置隔离**：`ccdist` 不读取、复制或修改用户的 `~/.claude`、`~/.claude.json`、`~/.claude/.credentials.json`。仍需注意：2.1.337 还会读取隔离目录之外的一些凭据来源，例如 `ANTHROPIC_API_KEY` 等环境变量。`ccdist run` 会在启动子进程前清除这些变量；如果检测到外部凭据文件存在，会发出警告（只检查文件是否存在，不读取内容）。
- **遥测**：`POST /api/event_logging/v2/batch` 默认有界解析并归一设备、会话、账号、组织和环境特征后送到上游；本机路径等字段会移除。`forward` 保留原样透传兼容，`sink_200` 则完全在网关应答。`/api/eval/sdk-*` 的请求体原样转发，确保上游按原生 CLI 属性计算功能资格与 rollout。
