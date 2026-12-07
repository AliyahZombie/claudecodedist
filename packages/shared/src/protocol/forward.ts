/**
 * Local proxy -> gateway forward protocol v1 (path mapping, not JSON envelopes).
 *
 *   <METHOD> /gateway/forward<original origin-form path+query>
 *   Authorization: Bearer <run access token carried by the native CLI>
 *   X-CCDist-Protocol: 1
 *   X-CCDist-Target-Host: api.anthropic.com
 *   X-CCDist-Run-Id: <run UUID>
 *   X-CCDist-Context-Version: <int>
 *   X-CCDist-Client-Request-Id: <UUID>
 */

export const FORWARD_PREFIX = '/gateway/forward';
export const MAX_FORWARD_TARGET_LENGTH = 8192;

export const FORWARD_HEADERS = {
  protocol: 'x-ccdist-protocol',
  targetHost: 'x-ccdist-target-host',
  runId: 'x-ccdist-run-id',
  contextVersion: 'x-ccdist-context-version',
  clientRequestId: 'x-ccdist-client-request-id',
  /** `client`: the native CLI sent the gateway bearer; `run`: the proxy attached the run bearer */
  authSource: 'x-ccdist-auth-source',
} as const;

export const RESPONSE_HEADERS = {
  requestId: 'x-ccdist-request-id',
  attemptId: 'x-ccdist-attempt-id',
} as const;

export const MANAGED_HOSTS = {
  api: 'api.anthropic.com',
  platform: 'platform.claude.com',
  mcpProxy: 'mcp-proxy.anthropic.com',
} as const;

export const DEFAULT_MANAGED_HOSTS: readonly string[] = [MANAGED_HOSTS.api, MANAGED_HOSTS.platform, MANAGED_HOSTS.mcpProxy];

export interface ForwardTarget {
  /** origin-form path exactly as received (no decode/re-encode) */
  path: string;
  /** raw query string without the leading '?', or null when absent */
  query: string | null;
  /** path + ('?' + query) exactly as received */
  target: string;
}

export type ForwardTargetResult = { ok: true; value: ForwardTarget } | { ok: false; reason: string };

/**
 * Slice the original origin-form target off the raw request URL. The value is
 * never URL-decoded or normalised: `%2F`, duplicate query keys and ordering are
 * preserved byte-for-byte.
 */
export function parseForwardTarget(rawUrl: string): ForwardTargetResult {
  if (!rawUrl.startsWith(FORWARD_PREFIX)) return { ok: false, reason: 'missing forward prefix' };
  const target = rawUrl.slice(FORWARD_PREFIX.length);
  if (target.length === 0 || target[0] !== '/') return { ok: false, reason: 'target must start with /' };
  if (target.startsWith('//')) return { ok: false, reason: 'target must not start with //' };
  if (target.length > MAX_FORWARD_TARGET_LENGTH) return { ok: false, reason: 'target too long' };
  // Visible ASCII only: no CR/LF/space/controls/non-ASCII, no fragment, no backslash.
  for (let i = 0; i < target.length; i++) {
    const c = target.charCodeAt(i);
    if (c <= 0x20 || c >= 0x7f || c === 0x23 /* # */ || c === 0x5c /* \ */) {
      return { ok: false, reason: 'target contains an illegal character' };
    }
  }
  const q = target.indexOf('?');
  const path = q === -1 ? target : target.slice(0, q);
  const query = q === -1 ? null : target.slice(q + 1);
  if (/^\/[a-z][a-z0-9+.-]*:/i.test(path) && path.includes('://')) return { ok: false, reason: 'absolute URL not allowed' };
  const segments = path.split('/').slice(1);
  for (const seg of segments) {
    if (seg === '.' || seg === '..') return { ok: false, reason: 'dot segments not allowed' };
    if (/%(2e|2f|5c|00)/i.test(seg)) return { ok: false, reason: 'encoded separators not allowed' };
  }
  return { ok: true, value: { path, query, target } };
}

/** Exact lower-case DNS name (IDNA ASCII), no port, no userinfo, no IP literals. */
const HOST_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
export function isValidTargetHost(host: string): boolean {
  if (!HOST_RE.test(host)) return false;
  if (/^[0-9.]+$/.test(host)) return false;
  return true;
}

export function buildForwardUrl(gatewayBase: string, target: string): string {
  return gatewayBase.replace(/\/+$/, '') + FORWARD_PREFIX + target;
}
