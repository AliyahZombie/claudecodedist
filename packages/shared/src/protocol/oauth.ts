/** Native-CLI-compatible OAuth refresh contract (served locally by the gateway). */
import { isRecord } from '../validation.js';

export const OAUTH_TOKEN_PATH = '/v1/oauth/token';
/** `anthropic-beta` token api.anthropic.com requires next to an OAuth bearer (CC 2.1.337 `uh`). */
export const OAUTH_BETA = 'oauth-2025-04-20';
export const MAX_OAUTH_BODY_BYTES = 16 * 1024;

/** Protocol constant used by the native CLI; not an upstream secret. Configurable on the server. */
export const DEFAULT_NATIVE_CLIENT_ID = '9d1c250a-e61b-44d9-88ed-5944d1962f5e';

export type OAuthErrorCode =
  | 'invalid_request'
  | 'invalid_grant'
  | 'invalid_client'
  | 'invalid_scope'
  | 'unsupported_grant_type'
  | 'access_denied'
  | 'temporarily_unavailable';

export interface OAuthErrorResponse {
  error: OAuthErrorCode;
  error_description: string;
}

export interface OAuthRefreshRequest {
  grant_type: 'refresh_token';
  refresh_token: string;
  client_id: string;
  scope: string[] | null;
  expires_in: number | null;
}

export interface OAuthTokenResponse {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  refresh_token_expires_in: number;
  scope: string;
  token_type: 'Bearer';
}

const SCOPE_TOKEN_RE = /^[\x21\x23-\x5b\x5d-\x7e]{1,128}$/;

export type ParseResult<T> = { ok: true; value: T } | { ok: false; error: OAuthErrorCode; description: string };

export function parseScopeString(s: string): string[] | null {
  const parts = s.split(' ').filter((p) => p.length > 0);
  if (parts.length > 32) return null;
  for (const p of parts) if (!SCOPE_TOKEN_RE.test(p)) return null;
  return parts;
}

export function parseRefreshRequest(body: unknown): ParseResult<OAuthRefreshRequest> {
  if (!isRecord(body)) return { ok: false, error: 'invalid_request', description: 'body must be a JSON object' };
  if (body['grant_type'] !== 'refresh_token') {
    return { ok: false, error: 'unsupported_grant_type', description: 'only refresh_token is supported' };
  }
  const rt = body['refresh_token'];
  if (typeof rt !== 'string' || rt.length < 8 || rt.length > 512) {
    return { ok: false, error: 'invalid_request', description: 'refresh_token is required' };
  }
  const cid = body['client_id'];
  if (typeof cid !== 'string' || cid.length < 1 || cid.length > 256) {
    return { ok: false, error: 'invalid_client', description: 'client_id is required' };
  }
  let scope: string[] | null = null;
  if (body['scope'] !== undefined) {
    if (typeof body['scope'] !== 'string') return { ok: false, error: 'invalid_scope', description: 'scope must be a string' };
    scope = parseScopeString(body['scope']);
    if (scope === null) return { ok: false, error: 'invalid_scope', description: 'malformed scope' };
  }
  let expiresIn: number | null = null;
  if (body['expires_in'] !== undefined) {
    const e = body['expires_in'];
    if (typeof e !== 'number' || !Number.isSafeInteger(e) || e <= 0) {
      return { ok: false, error: 'invalid_request', description: 'expires_in must be a positive integer' };
    }
    expiresIn = e;
  }
  return { ok: true, value: { grant_type: 'refresh_token', refresh_token: rt, client_id: cid, scope, expires_in: expiresIn } };
}

/** Validate an upstream OAuth refresh response (used for upstream credential custody). */
export interface UpstreamTokenResponse {
  access_token: string;
  refresh_token: string | null;
  expires_in: number;
  scope: string | null;
}

export function parseUpstreamTokenResponse(body: unknown): UpstreamTokenResponse | null {
  if (!isRecord(body)) return null;
  const at = body['access_token'];
  const ei = body['expires_in'];
  if (typeof at !== 'string' || at.length < 8 || at.length > 8192) return null;
  if (typeof ei !== 'number' || !Number.isSafeInteger(ei) || ei <= 0 || ei > 400 * 24 * 3600) return null;
  const rt = body['refresh_token'];
  if (rt !== undefined && rt !== null && (typeof rt !== 'string' || rt.length < 8 || rt.length > 8192)) return null;
  const sc = body['scope'];
  if (sc !== undefined && sc !== null && typeof sc !== 'string') return null;
  return { access_token: at, refresh_token: typeof rt === 'string' ? rt : null, expires_in: ei, scope: typeof sc === 'string' ? sc : null };
}
