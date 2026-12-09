/**
 * Managed auxiliary / telemetry routes observed for Claude Code 2.1.337 and the
 * upstream-auth policy vocabulary shared by the local proxy and the gateway.
 *
 * Phase 3B live runs showed that, besides inference/profile/settings/policy/MCP,
 * 2.1.337 talks to five more `api.anthropic.com` endpoints during start-up and a
 * turn — some of them WITHOUT an `Authorization` header:
 *
 *   GET|POST /api/eval/sdk-<client key>       feature flags (remote evaluation)
 *   GET      /api/claude_cli/bootstrap        CLI bootstrap data
 *   GET      /api/claude_code_penguin_mode    org setting probe
 *   GET      /api/directory/server-urls       directory / server URL list
 *   POST     /api/event_logging/v2/batch      telemetry batch upload
 *
 * Every managed request still has to be authenticated at the gateway as a run.
 * When the native CLI sent no gateway bearer, the local proxy attaches the run's
 * current gateway bearer to the OUTER gateway request and tells the gateway so
 * with `X-CCDist-Auth-Source: run`; the gateway then applies the route's
 * `upstreamAuth` policy (`mirror`: inject the account credential only when the
 * CLI itself authenticated the request), so an endpoint the CLI calls
 * anonymously is forwarded anonymously.
 */
import type { Capabilities } from './capabilities.js';
import { MANAGED_HOSTS } from './forward.js';
import { OAUTH_TOKEN_PATH } from './oauth.js';

/** How the gateway authenticates a forwarded request towards the upstream. */
export type UpstreamAuthPolicy =
  /** always inject the pinned account's credential (inference / account APIs) */
  | 'account'
  /** inject the account credential only if the native CLI sent Authorization itself */
  | 'mirror'
  /** never inject an upstream credential */
  | 'none';

/** Values of `X-CCDist-Auth-Source`. */
export const AUTH_SOURCES = ['client', 'run'] as const;
export type AuthSource = (typeof AUTH_SOURCES)[number];

export interface ManagedRouteSpec {
  /** stable identifier used in docs/diagnostics */
  id: string;
  host: string;
  methods: readonly string[];
  /** exact path or anchored pattern (origin-form path, query excluded) */
  path: string | RegExp;
  /** human readable path for client config / docs */
  display: string;
  /**
   * `auxiliary` / `telemetry`: CC helpers that may be called anonymously (`mirror`).
   * `account`: subscription/account reads that always carry the pinned OAuth
   * account credential. `inference_aux`: non-metered inference API helpers.
   */
  kind: 'auxiliary' | 'telemetry' | 'account' | 'inference_aux';
  upstreamAuth: UpstreamAuthPolicy;
  /** capability gate (null: telemetry, no gate beyond a run session) */
  capability: keyof Capabilities | null;
  /** required gateway token scope (null: any valid run session) */
  scope: string | null;
  /**
   * The endpoint only exists for claude.ai OAuth subscriptions: requests pinned
   * to an `api_key` account are refused (409) before any credential is loaded,
   * so an API key can never reach `/api/oauth/*`.
   */
  oauthOnly: boolean;
}

/** `/api/eval/sdk-<key>`: the key is an opaque SDK client key (no separators). */
export const EVAL_SDK_PATH_RE = /^\/api\/eval\/sdk-[A-Za-z0-9_-]{1,128}$/;
export const EVENT_LOGGING_BATCH_PATH = '/api/event_logging/v2/batch';

export const CC_AUXILIARY_ROUTES: readonly ManagedRouteSpec[] = [
  { id: 'api_hello', host: MANAGED_HOSTS.api, methods: ['GET', 'HEAD'], path: '/api/hello', display: '/api/hello', kind: 'auxiliary', upstreamAuth: 'none', capability: null, scope: null, oauthOnly: false },
  { id: 'oauth_hello', host: MANAGED_HOSTS.platform, methods: ['GET'], path: '/v1/oauth/hello', display: '/v1/oauth/hello', kind: 'auxiliary', upstreamAuth: 'none', capability: null, scope: null, oauthOnly: false },
  { id: 'feature_flags', host: MANAGED_HOSTS.api, methods: ['GET', 'POST'], path: EVAL_SDK_PATH_RE, display: '/api/eval/sdk-*', kind: 'auxiliary', upstreamAuth: 'mirror', capability: 'ccAuxiliary', scope: null, oauthOnly: false },
  { id: 'cli_bootstrap', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/claude_cli/bootstrap', display: '/api/claude_cli/bootstrap', kind: 'auxiliary', upstreamAuth: 'mirror', capability: 'ccAuxiliary', scope: null, oauthOnly: false },
  { id: 'penguin_mode', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/claude_code_penguin_mode', display: '/api/claude_code_penguin_mode', kind: 'auxiliary', upstreamAuth: 'mirror', capability: 'ccAuxiliary', scope: null, oauthOnly: false },
  { id: 'server_urls', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/directory/server-urls', display: '/api/directory/server-urls', kind: 'auxiliary', upstreamAuth: 'mirror', capability: 'ccAuxiliary', scope: null, oauthOnly: false },
  { id: 'event_logging', host: MANAGED_HOSTS.api, methods: ['POST'], path: EVENT_LOGGING_BATCH_PATH, display: EVENT_LOGGING_BATCH_PATH, kind: 'telemetry', upstreamAuth: 'mirror', capability: null, scope: null, oauthOnly: false },
];

/** Subscription usage / rate-limit windows (5h / 7d / overage) shown by `/usage` and the status line. */
export const OAUTH_USAGE_PATH = '/api/oauth/usage';
export const COUNT_TOKENS_PATH = '/v1/messages/count_tokens';
export const MODELS_PATH = '/v1/models';

/**
 * Read-only account and inference helper endpoints CC 2.1.337 calls during an
 * interactive session (static analysis of the 2.1.337 executable, see
 * docs/protocol-research.md §"Endpoint inventory"). All of them carry the pinned
 * account credential (`account`):
 *
 *   GET  /api/oauth/usage[?skip_spend=1|at_wall=1&…]   subscription limits (5h/7d/overage)
 *   GET  /api/oauth/account/settings                   account settings (Grove)
 *   GET  /api/claude_code_grove                        Grove notice config
 *   GET  /api/organization/claude_code_first_token_date
 *   GET  /api/claude_code/notification/preferences
 *   POST /v1/messages/count_tokens[?beta=true]         token counting (not metered)
 *   GET  /v1/models[?beta=true&limit=1000]             model capabilities list
 *
 * Writes that would change the SHARED upstream account (grove_notice_viewed,
 * notification preference PATCH, reset_rate_limits, overage/credit grants,
 * create_api_key, feedback/transcript uploads, …) are deliberately NOT managed.
 */
export const CC_ACCOUNT_ROUTES: readonly ManagedRouteSpec[] = [
  { id: 'roles', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/oauth/claude_cli/roles', display: '/api/oauth/claude_cli/roles', kind: 'account', upstreamAuth: 'account', capability: 'nativeProfile', scope: 'user:profile', oauthOnly: true },
  { id: 'oauth_validate', host: MANAGED_HOSTS.api, methods: ['POST'], path: '/api/oauth/validate', display: '/api/oauth/validate', kind: 'account', upstreamAuth: 'account', capability: 'nativeProfile', scope: 'user:profile', oauthOnly: true },
  { id: 'oauth_org', host: MANAGED_HOSTS.api, methods: ['POST'], path: '/api/oauth/org', display: '/api/oauth/org', kind: 'account', upstreamAuth: 'account', capability: 'nativeProfile', scope: 'user:profile', oauthOnly: true },
  { id: 'oauth_account', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/oauth/account', display: '/api/oauth/account', kind: 'account', upstreamAuth: 'account', capability: 'nativeProfile', scope: 'user:profile', oauthOnly: true },
  { id: 'skills', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/claude_code/skills', display: '/api/claude_code/skills', kind: 'account', upstreamAuth: 'account', capability: 'nativeProfile', scope: 'user:profile', oauthOnly: true },
  { id: 'metrics_enabled', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/claude_code/organizations/metrics_enabled', display: '/api/claude_code/organizations/metrics_enabled', kind: 'account', upstreamAuth: 'account', capability: 'nativeProfile', scope: 'user:profile', oauthOnly: true },
  { id: 'oauth_usage', host: MANAGED_HOSTS.api, methods: ['GET'], path: OAUTH_USAGE_PATH, display: OAUTH_USAGE_PATH, kind: 'account', upstreamAuth: 'account', capability: 'nativeProfile', scope: 'user:profile', oauthOnly: true },
  { id: 'account_settings', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/oauth/account/settings', display: '/api/oauth/account/settings', kind: 'account', upstreamAuth: 'account', capability: 'nativeProfile', scope: 'user:profile', oauthOnly: true },
  { id: 'grove_config', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/claude_code_grove', display: '/api/claude_code_grove', kind: 'account', upstreamAuth: 'account', capability: 'nativeProfile', scope: 'user:profile', oauthOnly: true },
  { id: 'first_token_date', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/organization/claude_code_first_token_date', display: '/api/organization/claude_code_first_token_date', kind: 'account', upstreamAuth: 'account', capability: 'nativeProfile', scope: 'user:profile', oauthOnly: true },
  { id: 'notification_preferences', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/claude_code/notification/preferences', display: '/api/claude_code/notification/preferences', kind: 'account', upstreamAuth: 'account', capability: 'nativeProfile', scope: 'user:profile', oauthOnly: true },
  { id: 'count_tokens', host: MANAGED_HOSTS.api, methods: ['POST'], path: COUNT_TOKENS_PATH, display: COUNT_TOKENS_PATH, kind: 'inference_aux', upstreamAuth: 'account', capability: 'messages', scope: 'user:inference', oauthOnly: false },
  { id: 'models', host: MANAGED_HOSTS.api, methods: ['GET'], path: MODELS_PATH, display: MODELS_PATH, kind: 'inference_aux', upstreamAuth: 'account', capability: 'messages', scope: 'user:inference', oauthOnly: false },
  { id: 'model', host: MANAGED_HOSTS.api, methods: ['GET'], path: /^\/v1\/models\/[A-Za-z0-9._-]{1,128}$/, display: '/v1/models/*', kind: 'inference_aux', upstreamAuth: 'account', capability: 'messages', scope: 'user:inference', oauthOnly: false },
];

export function routePathMatches(p: string | RegExp, path: string): boolean {
  return typeof p === 'string' ? p === path : p.test(path);
}

/**
 * The refresh endpoint authenticates with the gateway refresh token in its body;
 * the proxy never attaches a run bearer to it.
 */
export function isOAuthTokenRoute(host: string, method: string | undefined, path: string): boolean {
  return method === 'POST' && ((host === MANAGED_HOSTS.platform && path === OAUTH_TOKEN_PATH) || (host === 'oauth2.googleapis.com' && path === '/token'));
}
