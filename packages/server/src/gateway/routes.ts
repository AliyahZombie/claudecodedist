/**
 * Managed endpoint table: host + method + path. Anything else is
 * `unsupported_endpoint`; the gateway is never an arbitrary URL fetcher.
 *
 * Besides the core inference/account/MCP routes, the table includes the CC
 * 2.1.337 auxiliary and telemetry endpoints (`CC_AUXILIARY_ROUTES`) and the
 * read-only account / inference helpers such as the subscription usage endpoint
 * `GET /api/oauth/usage` (`CC_ACCOUNT_ROUTES`) from `@ccdist/shared`, each with
 * its own upstream auth policy, capability gate and token scope.
 */
import {
  CC_ACCOUNT_ROUTES,
  AGY_CODE_HOSTS, AGY_OAUTH_HOST, AGY_OAUTH_PATH, AGY_USERINFO_HOST, AGY_USERINFO_PATH, AGY_TELEMETRY_HOST, AGY_AICODE_HOST,
  CC_AUXILIARY_ROUTES,
  MANAGED_HOSTS,
  OAUTH_TOKEN_PATH,
  routePathMatches,
  type Capabilities,
  type ClientConfig,
  type UpstreamAuthPolicy,
  type UpstreamProvider,
} from '@ccdist/shared';
import type { ServerConfig } from '../config.js';

export type RouteKind = 'messages' | 'oauth_token' | 'profile' | 'settings' | 'policy_limits' | 'mcp_catalog' | 'mcp_proxy' | 'auxiliary' | 'telemetry' | 'account' | 'inference_aux' | 'agy_inference';

export interface RouteMatch {
  provider: UpstreamProvider | null;
  kind: RouteKind;
  /** stable route identifier (diagnostics) */
  id: string;
  host: string;
  /** required token scope (null: none beyond a valid run session) */
  scope: string | null;
  capability: keyof Capabilities | null;
  /** how the upstream request is authenticated */
  upstreamAuth: UpstreamAuthPolicy;
  /** usage accounting applies */
  metered: boolean;
  /** only served for OAuth (subscription) accounts; never for `api_key` */
  oauthOnly: boolean;
}

interface StaticRoute {
  provider?: UpstreamProvider;
  id: string;
  host: string;
  methods: readonly string[];
  path: string | RegExp;
  kind: RouteKind;
  scope: string | null;
  capability: keyof Capabilities | null;
  upstreamAuth: UpstreamAuthPolicy;
  display: string;
  oauthOnly?: boolean;
}

const MCP_PATH_RE = /^\/v1\/mcp\/[A-Za-z0-9_-]{1,128}(\/[A-Za-z0-9._~-]{1,128}){0,8}$/;

const agyRoute = (host: string, path: string, kind: RouteKind, capability: keyof Capabilities | null, scope: string | null, upstreamAuth: UpstreamAuthPolicy): StaticRoute => ({
  provider: 'antigravity', id: `agy_${path.split(':').at(-1)?.replace(/\W/g, '_')}`, host, methods: ['POST'], path, display: path, kind, capability, scope, upstreamAuth, oauthOnly: true,
});

export const AGY_ROUTES: readonly StaticRoute[] = [
  ...AGY_CODE_HOSTS.flatMap((host) => [
    ...['streamGenerateContent', 'generateContent'].map((name) => agyRoute(host, `/v1internal:${name}`, 'agy_inference', 'messages', 'user:inference', 'account')),
    agyRoute(host, '/v1internal:countTokens', 'inference_aux', 'messages', 'user:inference', 'account'),
    ...['loadCodeAssist', 'fetchUserInfo', 'fetchAdminControls', 'fetchAvailableModels', 'retrieveUserQuotaSummary', 'listExperiments'].map((name) => agyRoute(host, `/v1internal:${name}`, 'auxiliary', 'nativeProfile', 'user:profile', 'account')),
    { ...agyRoute(host, '/v1internal/cascadeNuxes', 'auxiliary', 'nativeProfile', 'user:profile', 'account'), methods: ['GET'] },
    { ...agyRoute(host, '/v1internal/buildWithGooglePlugins', 'auxiliary', 'nativeProfile', 'user:profile', 'account'), methods: ['GET'] },
    agyRoute(host, '/v1internal:writeTrajectoryAcls', 'auxiliary', 'nativeProfile', 'user:profile', 'account'),
    agyRoute(host, '/v1internal:recordTrajectoryAnalytics', 'telemetry', 'nativeProfile', 'user:profile', 'account'),
  ]),
  agyRoute(AGY_OAUTH_HOST, AGY_OAUTH_PATH, 'oauth_token', null, null, 'none'),
  { ...agyRoute(AGY_USERINFO_HOST, AGY_USERINFO_PATH, 'account', 'nativeProfile', 'user:profile', 'account'), methods: ['GET'] },
  { ...agyRoute(AGY_USERINFO_HOST, '/oauth2/v3/tokeninfo', 'account', 'nativeProfile', 'user:profile', 'account'), id: 'agy_tokeninfo', methods: ['GET'] },
  agyRoute(AGY_TELEMETRY_HOST, '/log', 'telemetry', null, null, 'none'),
  ...['/v1alpha:fetchConfig', '/v1alpha/remote:searchExtensions'].map((path) => ({ ...agyRoute(AGY_AICODE_HOST, path, 'auxiliary', 'nativeProfile', 'user:profile', 'account'), methods: ['GET'] })),
];

export const STATIC_ROUTES: readonly StaticRoute[] = [
  ...AGY_ROUTES,
  { id: 'messages', host: MANAGED_HOSTS.api, methods: ['POST'], path: '/v1/messages', kind: 'messages', scope: 'user:inference', capability: 'messages', upstreamAuth: 'account', display: '/v1/messages' },
  { id: 'profile', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/oauth/profile', kind: 'profile', scope: 'user:profile', capability: 'nativeProfile', upstreamAuth: 'account', display: '/api/oauth/profile', oauthOnly: true },
  { id: 'settings', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/claude_code/settings', kind: 'settings', scope: 'user:profile', capability: 'remoteSettings', upstreamAuth: 'account', display: '/api/claude_code/settings', oauthOnly: true },
  { id: 'policy_limits', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/api/claude_code/policy_limits', kind: 'policy_limits', scope: 'user:profile', capability: 'policyLimits', upstreamAuth: 'account', display: '/api/claude_code/policy_limits', oauthOnly: true },
  { id: 'mcp_catalog', host: MANAGED_HOSTS.api, methods: ['GET'], path: '/v1/mcp_servers', kind: 'mcp_catalog', scope: 'user:mcp_servers', capability: 'mcpCatalog', upstreamAuth: 'account', display: '/v1/mcp_servers', oauthOnly: true },
  { id: 'oauth_token', host: MANAGED_HOSTS.platform, methods: ['POST'], path: OAUTH_TOKEN_PATH, kind: 'oauth_token', scope: null, capability: null, upstreamAuth: 'none', display: OAUTH_TOKEN_PATH },
  { id: 'mcp_proxy', host: MANAGED_HOSTS.mcpProxy, methods: ['GET', 'POST', 'DELETE'], path: MCP_PATH_RE, kind: 'mcp_proxy', scope: 'user:mcp_servers', capability: 'mcpProxy', upstreamAuth: 'account', display: '/v1/mcp/*' },
  // CC 2.1.337 auxiliary + telemetry endpoints (any valid run session) and
  // read-only account / inference helpers (usage limits, count_tokens, models, …)
  ...[...CC_AUXILIARY_ROUTES, ...CC_ACCOUNT_ROUTES].map((r) => ({
    id: r.id,
    host: r.host,
    methods: r.methods,
    path: r.path,
    kind: r.kind,
    scope: r.scope,
    capability: r.capability,
    upstreamAuth: r.upstreamAuth,
    display: r.display,
    oauthOnly: r.oauthOnly,
  })),
];

export function matchRoute(config: ServerConfig, host: string, method: string, path: string): RouteMatch | 'method' | null {
  let methodMismatch = false;
  if (config.managedHosts.includes(host)) {
    for (const r of STATIC_ROUTES) {
      if (r.host !== host || !routePathMatches(r.path, path)) continue;
      if (!r.methods.includes(method)) {
        methodMismatch = true;
        continue;
      }
      return { provider: r.provider ?? 'anthropic', kind: r.kind, id: r.id, host, scope: r.scope, capability: r.capability, upstreamAuth: r.upstreamAuth, metered: r.kind === 'messages' || r.kind === 'agy_inference', oauthOnly: r.oauthOnly === true };
    }
  }
  for (const t of config.telemetryRoutes) {
    if (t.host !== host) continue;
    const ok = t.path.endsWith('*') ? path.startsWith(t.path.slice(0, -1)) : path === t.path;
    if (!ok) continue;
    if (!t.methods.includes(method)) {
      methodMismatch = true;
      continue;
    }
    // administrator-configured telemetry hosts never receive upstream credentials
    return { provider: null, kind: 'telemetry', id: 'configured_telemetry', host, scope: null, capability: null, upstreamAuth: 'none', metered: false, oauthOnly: false };
  }
  return methodMismatch ? 'method' : null;
}

export function allManagedHosts(config: ServerConfig, provider?: UpstreamProvider): string[] {
  if (provider) return [...new Set(clientRoutes(config, provider).map((r) => r.host))];
  return [...new Set([...config.managedHosts, ...config.telemetryRoutes.map((t) => t.host)])];
}

export function clientRoutes(config: ServerConfig, provider?: UpstreamProvider): ClientConfig['routes'] {
  const out: ClientConfig['routes'] = [];
  for (const r of STATIC_ROUTES) {
    if (!config.managedHosts.includes(r.host)) continue;
    if (provider && (r.provider ?? 'anthropic') !== provider) continue;
    for (const m of r.methods) out.push({ host: r.host, method: m, path: r.display, capability: r.capability });
  }
  for (const t of config.telemetryRoutes) for (const m of t.methods) out.push({ host: t.host, method: m, path: t.path, capability: null });
  return out;
}
