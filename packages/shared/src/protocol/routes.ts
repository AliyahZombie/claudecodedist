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
  kind: 'auxiliary' | 'telemetry';
  upstreamAuth: UpstreamAuthPolicy;
  /** capability gate: `ccAuxiliary` for account-scoped helpers, null for telemetry */
  capability: 'ccAuxiliary' | null;
}

/** `/api/eval/sdk-<key>`: the key is an opaque SDK client key (no separators). */
export const EVAL_SDK_PATH_RE = /^\/api\/eval\/sdk-[A-Za-z0-9_-]{1,128}$/;
export const EVENT_LOGGING_BATCH_PATH = '/api/event_logging/v2/batch';

export const CC_AUXILIARY_ROUTES: readonly ManagedRouteSpec[] = [
  { id: 'feature_flags', host: MANAGED_HOSTS.api, methods: ['GET', 'POST'], path: EVAL_SDK_PATH_RE, display: '/api/eval/sdk-*', kind: 'auxiliary', upstreamAuth: 'mirror', capability: 'ccAuxiliary' },
  { id: 'cli_bootstrap', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/claude_cli/bootstrap', display: '/api/claude_cli/bootstrap', kind: 'auxiliary', upstreamAuth: 'mirror', capability: 'ccAuxiliary' },
  { id: 'penguin_mode', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/claude_code_penguin_mode', display: '/api/claude_code_penguin_mode', kind: 'auxiliary', upstreamAuth: 'mirror', capability: 'ccAuxiliary' },
  { id: 'server_urls', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/directory/server-urls', display: '/api/directory/server-urls', kind: 'auxiliary', upstreamAuth: 'mirror', capability: 'ccAuxiliary' },
  { id: 'event_logging', host: MANAGED_HOSTS.api, methods: ['POST'], path: EVENT_LOGGING_BATCH_PATH, display: EVENT_LOGGING_BATCH_PATH, kind: 'telemetry', upstreamAuth: 'mirror', capability: null },
];

export function routePathMatches(p: string | RegExp, path: string): boolean {
  return typeof p === 'string' ? p === path : p.test(path);
}

/**
 * The refresh endpoint authenticates with the gateway refresh token in its body;
 * the proxy never attaches a run bearer to it.
 */
export function isOAuthTokenRoute(host: string, method: string | undefined, path: string): boolean {
  return host === MANAGED_HOSTS.platform && method === 'POST' && path === OAUTH_TOKEN_PATH;
}
