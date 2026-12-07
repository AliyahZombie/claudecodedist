# Claude Code protocol research (first phase)

Research date: 2026-12-07. CLI observed: Claude Code 2.1.337, native Linux x86-64 executable.

## Scope and limits

This report records one short, first-party Haiku conversation observed through a temporary local HTTPS inspection proxy, plus synthetic isolated-config checks. The proxy used a temporary CA and temporary configuration directory. The isolated CLI used placeholder credentials; the proxy substituted the real access token only on outbound Anthropic first-party requests. No real credential file was copied. One prompt (`reply ok`) was sent upstream. The response completed successfully. Its reported cost was about USD 0.0013. Credentials and raw identity values were scrubbed before writing the temporary event log. The temporary CA private key and test configuration directories were deleted after the run. SHA-256 checks before and after showed the original `~/.claude.json`, `~/.claude/.credentials.json`, and `~/.claude/settings.json` were unchanged.

The single real request is useful evidence for the observed CLI build and environment. It does not establish behavior across every CLI version, OS, proxy setup, account, or request type. The experiment intentionally did not test whether subscription credentials can be shared or whether identity/device fields can be altered while preserving eligibility. This report therefore does not specify a subscription-token relay or a recipe for disguising clients as a different account. For a supported multi-user product, use Anthropic's API credentials and approved API/gateway integration, and account for usage returned by that API.

## 1. Local CLI and toolchain

| Item | Observation |
|---|---|
| `claude` | `/home/t3code/.local/bin/claude` |
| Resolved executable | `/home/t3code/.local/share/claude/versions/2.1.337` |
| Version / format | `2.1.337`; 64-bit Linux ELF, standalone native executable, not an npm-launched Node script |
| Runtime clues | Binary contains Bun runtime and bundled application code; `NODE_EXTRA_CA_CERTS` is read by its bundled TLS implementation |
| Node / npm | Node `v24.23.0`, npm `11.21.0` |
| Python / OpenSSL | Python `3.12.3`, OpenSSL `3.0.13` |
| Go / Rust / TypeScript / Bun CLI | Go and Rust compilers, `tsc`, and a standalone `bun` command were not found on `PATH` |
| Other useful tools | `git`, `strace`, `tcpdump`, and `openssl` are installed |

Python is immediately usable for a local prototype and capture tooling. Node/npm are present for a TypeScript service after installing a compiler. The project currently has only a short README and no existing Go, Rust, or Node application scaffold.

## 2. Proxy and certificate observations

The temporary proxy handled HTTP `CONNECT`, issued per-host leaf certificates from a temporary local CA, and forwarded HTTP/1.1 requests. For the one real CLI run, `HTTPS_PROXY` and `HTTP_PROXY` pointed to the local listener. `strace` showed the CLI process's observed TCP connections went to that listener; the proxy then opened upstream connections. In this run, requests for the API and MCP proxy passed through the listener. This is evidence that this build honored the process proxy for the observed requests, not proof of universal 100% proxy compliance.

With the temporary CA trusted through `NODE_EXTRA_CA_CERTS` (and also `SSL_CERT_FILE` in the real run), TLS interception succeeded. In synthetic runs, `SSL_CERT_FILE` alone also sufficed; removing both trust settings caused the CLI to fail with `tls_untrusted_ca` / `UNABLE_TO_VERIFY_LEAF_SIGNATURE`. This confirms certificate verification was active. The proxy negotiated TLS 1.3; the observed HTTP exchanges used HTTP/1.1. No WebSocket upgrade was observed. No HTTP/2 negotiation was observed in these requests. These results do not cover alternate networking paths or all subprocesses.

### Observed request inventory

The inventory below is limited to this startup and one conversation. A missing response status means the capture did not establish it in this run; it should not be read as an HTTP failure. MCP server IDs and per-server URL paths are deliberately omitted.

| Host | Method and path | Observed result | Purpose |
|---|---|---:|---|
| `api.anthropic.com` | `GET /api/oauth/profile` | 200 | Account/organization profile and subscription capability data |
| `api.anthropic.com` | `GET /v1/mcp_servers?limit=1000&include_additional_installs=true` | 200 | Account MCP server discovery |
| `mcp-proxy.anthropic.com` | `POST /v1/mcp/<server-id>` | 3 requests; status varied by synthetic run | MCP discovery / connected-server calls |
| `api.anthropic.com` | `POST /v1/messages?beta=true` | 200 | Model inference; SSE response |
| `api.anthropic.com` | `GET /api/claude_code/settings` | Requested in synthetic runs | Remote settings/bootstrap |
| `api.anthropic.com` | `GET /api/claude_code/policy_limits` | Requested in synthetic runs | Policy/limits bootstrap |
| `platform.claude.com` | `POST /v1/oauth/token` | 200 in synthetic refresh fixture | OAuth refresh path; request was answered by local fixture, not Anthropic |

No Statsig, GrowthBook, Sentry, OTel, standalone telemetry, or version-check host was seen in the captured inference run. `auth status --json` did not add an inference request. Nonessential analytics were reported disabled by the CLI in these non-interactive test runs, so this run cannot inventory analytics traffic. Do not assume these services are absent in an interactive session or another build.

## Event logging and evaluation payloads

The isolated Claude Code 2.1.337 run uses the real executable with `CCDIST_HOME` and XDG directories rooted in a throwaway test directory. The configured HTTPS proxy terminates at the local gateway and the only upstream is the local mock. Captures contain no credentials and no real user config is read.

In this isolated run, observed calls were `POST /api/event_logging/v2/batch` and `POST /api/eval/sdk-<opaque-id>`; no eval GET was emitted. The eval POST had no query parameters and a JSON `attributes` object. Neither request used `Content-Encoding` (identity encoding); both had `application/json`. The event POST also carried `x-service-name`. Standard request headers included `accept`, `accept-encoding`, `anthropic-beta`, `authorization`, `content-length`, `content-type`, `host`, and `user-agent`. The gateway's own `x-ccdist-*` authentication/envelope headers were present only on ingress and stripped before the mock upstream. Credential/header values, opaque SDK identifiers, and any machine-specific strings are omitted here. Other builds may use gzip, which the gateway decodes within a 2 MiB output bound and removes stale framing/encoding headers after reserialization.

The captured event envelope is an object with `events[]`; each event has `event_type` and `event_data`. Captured `event_data` keys were `event_name`, `client_timestamp`, `model`, `session_id`, `user_type`, `betas`, `env`, `entrypoint`, `is_interactive`, `client_type`, `process`, `additional_metadata`, `auth`, `event_id`, and `device_id`. `env` keys were `platform`, `node_version`, `terminal`, `package_managers`, `runtimes`, `is_running_with_bun`, `is_ci`, `is_claubbit`, `is_github_action`, `is_claude_code_action`, `is_claude_ai_auth`, `version`, `arch`, `is_claude_code_remote`, `deployment_environment`, `is_conductor`, `version_base`, `build_time`, `is_local_agent_mode`, `linux_distro_id`, `linux_distro_version`, `linux_kernel`, `platform_raw`, and `shell`. `auth` contained `organization_uuid` and `account_uuid`; `process` and `additional_metadata` were JSON-encoded strings in the captured build. The captured eval attributes were `id`, `sessionId`, `deviceID`, `platform`, `organizationUUID`, `accountUUID`, `userType`, `rateLimitTier`, `appVersion`, and `entrypoint`; sibling fields were `forcedVariations`, `forcedFeatures`, and `url`. The schema is extensible, so unknown business fields are preserved while known client-feature fields are rewritten and local machine fields are removed. Example, with all values replaced by schema labels:

```json
{
  "events": [
    {
      "event_type": "<event type>",
      "event_data": {
        "event_name": "<event name>",
        "client_timestamp": "<timestamp>",
        "model": "<model>",
        "session_id": "<session identifier>",
        "env": { "platform": "<platform>", "node_version": "<runtime>", "terminal": "<terminal>", "version": "<CLI version>", "arch": "<architecture>" },
        "process": "<serialized process metadata>",
        "additional_metadata": "<serialized client metadata>",
        "auth": { "organization_uuid": "<organization UUID>", "account_uuid": "<account UUID>" },
        "device_id": "<device identifier>"
      }
    }
  ]
}
```

The ingress event body is not logged or persisted. Default `telemetry: "normalize"` maps device/user/account/organization identities to the service session and pinned account context, maps event session IDs through the same `identity_mappings` used by `/v1/messages` metadata and `x-claude-code-session-id`, normalizes environment values using account profile policy, and removes host/path/PID fields. Explicit legacy `forward` and `sink_200` values remain supported.

## 3. Credential loading findings

The installed build's `claude auth status --json` distinguished these isolated states:

| Isolated state | `loggedIn` | `authMethod` | `apiProvider` |
|---|---:|---|---|
| Stored `claudeAiOauth` credential plus account context | true | `claude.ai` | `firstParty` |
| `CLAUDE_CODE_OAUTH_TOKEN` only | true | `oauth_token` | `firstParty` |
| No token or stored credential | false | `none` | `firstParty` |

The token-only result is accepted as OAuth authentication, but it does not establish a complete account-backed subscription experience: it lacks the saved profile, organization, rate-limit tier, and subscription context shown in the stored-login state. A bare token should not be described as verified native subscription mode.

The credential file observed on this Linux installation is `~/.claude/.credentials.json`, with a `claudeAiOauth` object. Its fields included access and refresh tokens, expiry timestamps, scopes, subscription type/source, rate-limit tier, and account/organization UUIDs. The file is handled by Claude Code's credential storage code; platform keychain/secure-storage behavior can differ. The global `~/.claude.json` held a separate `oauthAccount` profile cache, `userID`, and `machineID`, among other state. Exact identity values are intentionally excluded here.

The isolated stored-login state required a credential object and matching account context to report `authMethod: claude.ai`. The CLI also made profile and MCP discovery requests before inference. This does not prove those endpoints are the minimum set for all normal CC features. `--bare` explicitly documents that OAuth and keychain credentials are not read, so it is unsuitable for testing normal saved-login behavior.

### Refresh behavior

Static inspection of the installed binary and a synthetic expired-token run support this observed refresh contract:

* Refresh endpoint: `POST https://platform.claude.com/v1/oauth/token`.
* Request content type: `application/json`.
* Request fields observed in bundled code: `grant_type: "refresh_token"`, `refresh_token`, `client_id`, and space-separated `scope`; `expires_in` may be included.
* Response fields consumed in bundled code: `access_token`, optional replacement `refresh_token`, `expires_in`, optional `refresh_token_expires_in`, and `scope`.
* The synthetic fixture returned these fields and the isolated CLI proceeded to profile/bootstrap and a successful synthetic message response.

No real refresh was attempted. The real credential was valid during the live run, and the temporary proxy explicitly refused any refresh request that carried the real refresh token. Exact refresh scheduling and race/retry timing were not measured. Refresh tokens are rotating credentials and must not be copied into a shared client distribution.

## 4. Request identity and client fields

The observed `/v1/messages` request included these header names (values are omitted where they identify a session or request):

`authorization`, `user-agent`, `anthropic-version`, `anthropic-beta`, `content-type`, `x-app`, `x-stainless-lang`, `x-stainless-os`, `x-stainless-arch`, `x-stainless-runtime`, `x-stainless-runtime-version`, `x-stainless-package-version`, `x-stainless-timeout`, `x-stainless-retry-count`, `x-client-request-id`, `x-claude-code-session-id`, `x-claude-code-prompt-id`, `x-claude-code-request-class`, `x-claude-1p-request-class`, `x-claude-code-sandy-plover`, and `anthropic-dangerous-direct-browser-access`.

The `User-Agent` and `x-stainless-*` fields identify the CLI/library/runtime and platform. `x-app` identifies the app. Request and session IDs are correlation identifiers. Beta and Claude-specific request-class headers affect feature negotiation and routing. Treat these as protocol context and privacy-sensitive metadata; do not falsify or normalize them to impersonate another person or device.

The observed message body had a `metadata.user_id` JSON string with this shape:

```json
{"device_id":"<64-hex-character value>","account_uuid":"<UUID or empty>","session_id":"<UUID>"}
```

Its system content included an attribution line beginning `x-anthropic-billing-header:`. Observed components included `cc_version`, `cc_entrypoint`, `cch`, `cc_prompt_id`, `cc_turn_origin`, `cc_prompt_index`, and `cc_turn_index`. In this build `cch` was a five-hex-character value. The body also carried the selected model, streaming flag, tool definitions, context-management settings, output effort, and prompt/system content. Cache-control markers appeared on system blocks.

The captured body contained no separate visible full-body signature field. The capture does not establish how `cch` is derived or validated, whether other server-side checks bind it to request content, or whether any identifier can safely be changed. Do not infer that an opaque short field is harmless or forgeable. A compatible client should preserve upstream request fields and use documented identity/credential mechanisms instead of rewriting account/device attribution.

The observed inference request included a connected MCP catalog and triggered calls to the MCP proxy. An implementation that aims to behave like a complete interactive CLI must account for account features beyond `/v1/messages`; simply mocking profile, flags, or MCP discovery can change the available product behavior. The captured run is not a complete map of the user's account features.

## 5. Usage accounting from the SSE response

The real response used `Content-Type: text/event-stream; charset=utf-8` and standard SSE `event:` / `data:` records. Observed events were:

| Event | Usage fields observed |
|---|---|
| `message_start` | Nested `message.model`, message ID, role, stop fields, and `message.usage`: `input_tokens`, `output_tokens`, `cache_creation_input_tokens`, `cache_read_input_tokens`, `cache_creation.ephemeral_5m_input_tokens`, `cache_creation.ephemeral_1h_input_tokens`, `service_tier`, `inference_geo`, and `speed` |
| `content_block_start` / `content_block_delta` / `content_block_stop` | Content only; text delta in this short response |
| `message_delta` | `delta.stop_reason`, `delta.stop_sequence`, and final `usage` including input, output, cache creation/read, plus `output_tokens_details.thinking_tokens` |
| `message_stop` | Stream completion marker |

For the live response, `message_start` usage reported 2 input, 4 output, 6,042 cache-creation input, and 9,382 cache-read input tokens; its cache-creation breakdown was 0 for five minutes and 6,042 for one hour. The final `message_delta` repeated the aggregate input/output/cache figures. This repetition means consumers must not add `message_start` and `message_delta` usage together. The non-streaming `--output-format json` wrapper separately returned a `usage` object and per-model `modelUsage` totals; these are CLI presentation data derived from the response, not additional upstream usage.

Suggested accounting for an API-compatible, authorized integration:

1. Assign each upstream attempt a unique internal request ID and persist raw usage events by attempt, tenant, selected/upstream model, and timestamp. Deduplicate retries by attempt/request ID, not merely by user prompt.
2. Keep the latest `message_delta.usage` as the final total when received, and retain `message_start.usage` as an initial checkpoint. Store cache-creation sub-buckets separately; do not add them again to `cache_creation_input_tokens`.
3. On client disconnect, record whether the stream ended before `message_delta`/`message_stop`. If a final usage event arrived, use it even if delivery to the client failed. If it did not, mark usage as partial/unknown unless the upstream API exposes a reconciliation source.
4. Record retry attempts separately because the upstream may have processed and billed an earlier attempt even if the client saw no response. Define product charging policy separately from upstream cost accounting.
5. Preserve unknown future usage keys as JSON so model-specific fields are not lost. Store the exact model returned by the upstream, not only the requested alias.

## 6. Product architecture recommendation

For a supported multi-user service, use a documented Anthropic API or approved gateway integration with credentials issued for that service. Do not distribute a shared Claude Code subscription access token or build identity rewriting intended to make many clients appear to be one subscriber. A supported API-key/API-token path can retain the unmodified Claude Code CLI while giving each customer a service-owned credential and a clear, auditable usage boundary.

Recommended components:

* **Client launcher:** a small native launcher or Node/TypeScript command that authenticates the customer to the service, stores only the customer's revocable service token in the OS credential store, starts the installed CLI with documented environment configuration, and never reads or overwrites the user's regular Claude configuration. If a separate config directory is needed, create it explicitly and make lifecycle/cleanup visible.
* **Local forwarding:** avoid TLS interception where an officially supported base URL, API key, or gateway setting can be used. If a local adapter is required for compatibility, keep it loopback-only, preserve SSE bytes and cancellation, redact logs, and use a locally generated CA only in a separately managed test environment with explicit cleanup.
* **Service API:** authenticate each client token, enforce tenant quotas, pass requests to the supported upstream API, stream responses with backpressure/cancellation, and attach an internal request ID. Avoid changing opaque client identity fields unless the provider documents the behavior.
* **Usage database:** append one record per upstream attempt and final usage observation. PostgreSQL is a sensible initial store; use integer token counts, a JSONB field for forward-compatible usage detail, and indexes on tenant, request time, model, and upstream request ID. Add a reconciliation state for interrupted streams.
* **Operations:** separate credential encryption/key rotation from the application database, use short-lived scoped service credentials, audit administrative access, redact prompt and token data from logs, and expose tenant-scoped usage queries and exports.

Python 3.12 can support a first prototype using FastAPI/AnyIO and PostgreSQL. Node 24 with TypeScript is a strong option if the team wants the existing JavaScript ecosystem and streaming libraries; Go would also suit a small streaming gateway but is not installed here. Pick one service stack and keep the wire-facing stream parser independent from accounting persistence.

Suggested phases:

1. Build a supported API-key/gateway proof of concept that launches the unchanged CLI in an isolated config directory and streams one response.
2. Add robust SSE parsing, request/attempt IDs, disconnect handling, and usage persistence using the returned upstream usage fields.
3. Add tenant credential management, quotas, admin usage reporting, and operational audit controls.
4. Validate upgrades against a small, consented CLI version matrix and provider documentation. Keep subscription login, refresh-token custody, or client fingerprint rewriting outside the product unless Anthropic explicitly authorizes that integration.

## Evidence and reproducibility notes

The temporary live capture observed the API profile, MCP catalog, and one `/v1/messages` stream. Synthetic tests showed: saved-login status reports `claude.ai`; a token-only environment reports `oauth_token`; no credential reports signed out; `SSL_CERT_FILE`-only trust worked; absent CA trust failed with `tls_untrusted_ca`; and an expired synthetic credential called the refresh endpoint and continued against synthetic profile/message fixtures. Synthetic checks did not consume subscription usage. The original account configuration hashes matched before and after the live experiment.

Raw capture files and the temporary CA were not retained in the repository. Any exact identities, email addresses, bearer values, and account UUIDs are omitted or represented by placeholders throughout this document.

## 2026-12-07: Claude Code 2.1.337 endpoint inventory and isolated regression

The executable inspected read-only was `/home/t3code/.local/share/claude/versions/2.1.337`, SHA-256 `e102f5752019657477a0f39f9c8eed2bab7bf99e6adbbe4be10f939a8990e282`. Its embedded Bun modules contain readable JavaScript as well as runtime strings; arbitrary binary string matches alone were not treated as callable endpoint evidence.

The exact terminal 404 cause is the native preflight function `aKi` (embedded source around byte 377665938). It builds `${BASE_API_URL}/api/hello` and `${new URL(TOKEN_URL).origin}/v1/oauth/hello`; `H` fetches each with GET and User-Agent, no Authorization, and `P` requires HTTP 200. The former route was missing and produced `Failed to connect to api.anthropic.com: Status 404`; the latter was missing too and would fail next. Another source call preconnects with HEAD `/api/hello`. A real PTY first-start regression removes only the isolated fixture's onboarding flag to invoke this exact checker, captures both GETs at the mock upstream and verifies HTTP 200 and absence of upstream credentials. Normal managed login now sets the onboarding-complete marker just as native auth login does, without copying trust/permission consent.

All paths below are matched without query normalization. `api` means **api.anthropic.com**, `platform` means **platform.claude.com**, and `mcp` means **mcp-proxy.anthropic.com**. `account` injects the pinned credential, `mirror` injects OAuth only when native CC sent its own bearer, and `none` never injects credentials. Every route still requires a valid gateway run (except the refresh-token-authenticated token exchange).

| Host | Method | Exact path / constrained pattern | upstreamAuth | Gate / evidence |
|---|---|---|---|---|
| api | GET, HEAD | `/api/hello` | none | Any run; preflight GET observed in native PTY, HEAD in source |
| platform | GET | `/v1/oauth/hello` | none | Any run; native PTY |
| api | POST | `/v1/messages` | account | messages + user:inference; native print/interactive/tool turns |
| api | POST | `/v1/messages/count_tokens` | account | messages + user:inference; native SDK `countTokens` POST, optional beta=true, mock gateway regression |
| api | GET | `/v1/models` | account | messages + user:inference; SDK list / conditional gateway discovery, beta/limit query supported |
| api | GET | `/v1/models/[A-Za-z0-9._-]{1,128}` | account | messages + user:inference; SDK retrieve, mock regression |
| api | GET | `/api/oauth/profile` | account | OAuth, nativeProfile + user:profile; native startup |
| api | GET | `/api/oauth/usage` | account | OAuth, nativeProfile + user:profile; native PTY /usage displays 5h 12%, 7d 34% fixture |
| api | GET | `/api/oauth/claude_cli/roles` | account | OAuth, nativeProfile + user:profile; source `Vn.get(wn().ROLES_URL)` |
| api | POST | `/api/oauth/validate` | account | OAuth, nativeProfile + user:profile; source token validation lookup, not account mutation |
| api | POST | `/api/oauth/org` | account | OAuth, nativeProfile + user:profile; source organization lookup |
| api | GET | `/api/oauth/account` | account | OAuth, nativeProfile + user:profile; conditional membership reads in source |
| api | GET | `/api/oauth/account/settings` | account | OAuth, nativeProfile + user:profile; source Grove/account feature settings |
| api | GET | `/api/claude_code_grove` | account | OAuth, nativeProfile + user:profile; conditional source |
| api | GET | `/api/organization/claude_code_first_token_date` | account | OAuth, nativeProfile + user:profile; conditional source |
| api | GET | `/api/claude_code/notification/preferences` | account | OAuth, nativeProfile + user:profile; source GET |
| api | GET | `/api/claude_code/skills` | account | OAuth, nativeProfile + user:profile; feature-gated skill health source |
| api | GET | `/api/claude_code/organizations/metrics_enabled` | account | OAuth, nativeProfile + user:profile; source metrics opt-out lookup |
| api | GET | `/api/claude_code/settings` | account | OAuth, remoteSettings + user:profile; native startup |
| api | GET | `/api/claude_code/policy_limits` | account | OAuth, policyLimits + user:profile; native startup |
| api | GET | `/v1/mcp_servers` | account | OAuth, mcpCatalog + user:mcp_servers; native interactive startup |
| mcp | GET, POST, DELETE | `/v1/mcp/<server-id>[/<bounded-segments>]` | account | mcpProxy + user:mcp_servers; existing constrained MCP transport |
| platform | POST | `/v1/oauth/token` | none | Local gateway refresh exchange, no upstream credential/request |
| api | GET, POST | `/api/eval/sdk-[A-Za-z0-9_-]{1,128}` | mirror | ccAuxiliary; native feature flags |
| api | GET | `/api/claude_cli/bootstrap` | mirror | ccAuxiliary; native startup with entrypoint/model/program_badges query |
| api | GET | `/api/claude_code_penguin_mode` | mirror | ccAuxiliary; native startup |
| api | GET | `/api/directory/server-urls` | mirror | ccAuxiliary; native anonymous startup |
| api | POST | `/api/event_logging/v2/batch` | mirror | Any run; native telemetry, existing normalization policy |

New registrations are both hello paths (GET/HEAD as above), all 14 `CC_ACCOUNT_ROUTES` reads/helpers, including model ID, usage, roles and conditional account reads. Source-confirmed conditional endpoints are covered by mock gateway tests; they are not claimed to all execute on every native session. Dynamic PTY startup, /status and /usage observed settings/profile/policy, feature flags/bootstrap/penguin/server-urls/MCP catalog/event logging and usage; print and a harmless native Bash tool turn use messages. Some model menus resolve from bootstrap/cached metadata rather than issuing GET /v1/models; /context may estimate locally if token counting is unavailable.

There is **no** `/api/oauth/claude_cli/client_data` path in this binary. `client_data` appears inside bootstrap/model metadata, not as that guessed route. `/api/claude_cli_profile` uses an API key in a separate native auth flow; this gateway intentionally does not forward API keys to that non-inference endpoint. Account mutation routes (PATCH account settings/notification preferences, API-key creation, rate-limit reset, credits, feedback/transcript uploads), remote pairing/runners and other opt-in products are outside this read/interactive route catalog and remain unsupported; no broad `/api/*` passthrough was added.

Usage source `yt` constructs GET `/api/oauth/usage` with optional `kind_fountain`, `skip_spend`, `cedar_ember`, `at_wall` and `starry_waterfall` query variants. The proxy/gateway preserves query bytes and OAuth beta headers; the mock regression includes repeated/encoded query keys. OAuth account endpoints reject API key accounts before loading/forwarding credentials. The auth adapter separately checks path before injecting any x-api-key: only messages/count_tokens/models are eligible. Anonymous hello probes never load account secrets.

Response filtering already allowed the entire `anthropic-`, `x-ratelimit-`, `ratelimit-` families and `retry-after`; the bug was missing routes, not the unified-header prefix. Added integration assertions cover unified status/5h utilization, request limits, reset and retry-after in both passthrough and normalize. OAuth auth beta `oauth-2025-04-20` is injected as a protocol requirement even if an operator's optional beta allowlist filters it.

Permission findings: the old launcher rejected every argument before `--`; the main parser already dispatches on the first command and never needed a global parseArgs pass. It now forwards all arguments, stripping only an initial compatibility `--`; a lone run -h/--help displays local help. Real native stream-json init events confirm `auto` and `bypassPermissions` with both spellings. In the test execution sandbox root bypass validation uses CC's own `IS_SANDBOX=1` marker only in the fixture; production never adds it.

The old adapter wrote `{}` settings and deleted them at exit, so native user permissions and confirmation preferences were lost each run. CCDist now stores a narrow non-credential whitelist in 0600 `CCDIST_HOME/claude-settings.json`, loads it into each run, and merges actual changes under the existing process-identity file lock before atomic replacement. Tests cover concurrency, deletions, unsafe keys, symlinks, defaultMode/allow/deny and a second native run whose init mode is acceptEdits and whose persisted Bash allow rule authorizes a harmless tool. No real ~/.claude* is imported. A CLI flag remains a transient override unless native CC itself writes settings.

Remote settings are a separate administrator-controlled input and can legitimately constrain permissions; policy_limits carries organization restrictions. The mock now follows the actual native schemas (`{uuid,checksum,settings}` and `{restrictions,compliance_taints,monitoring_notice,defaults}`), avoiding synthetic parse failures that themselves make CC fall back to manual mode. Production forwards these upstream responses unchanged. `.claude.json` carries identity/onboarding/trust bookkeeping; settings.json holds user permission settings. No bypass-consent or workspace-trust bit is fabricated by the adapter.
