/**
 * Local `POST /v1/oauth/token` (native CLI refresh of a run session). Reached via
 * the platform.claude.com forward mapping or the root endpoint. The body and the
 * client refresh token are NEVER sent to any upstream OAuth service.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { AGY_OAUTH_CLIENT_ID, CcdError, MAX_OAUTH_BODY_BYTES, parseRefreshRequest, type OAuthErrorCode, type OAuthTokenResponse, type UpstreamProvider } from '@ccdist/shared';
import type { Services } from '../context.js';
import { readBody, sendJson } from '../http/errors.js';

const STATUS: Record<OAuthErrorCode, number> = {
  invalid_request: 400,
  invalid_grant: 400,
  invalid_client: 401,
  invalid_scope: 400,
  unsupported_grant_type: 400,
  access_denied: 403,
  temporarily_unavailable: 503,
};

function oauthError(res: ServerResponse, error: OAuthErrorCode, description: string): void {
  sendJson(res, STATUS[error], { error, error_description: description }, { pragma: 'no-cache' });
}

export async function handleOAuthToken(s: Services, req: IncomingMessage, res: ServerResponse, provider: UpstreamProvider = 'anthropic'): Promise<void> {
  const ct = (req.headers['content-type'] ?? '').toLowerCase();
  const formEncoded = provider === 'antigravity' && ct.startsWith('application/x-www-form-urlencoded');
  if (!formEncoded && !ct.startsWith('application/json')) {
    req.resume();
    oauthError(res, 'invalid_request', 'unsupported token request content-type');
    return;
  }
  let body: Buffer;
  try {
    body = await readBody(req, MAX_OAUTH_BODY_BYTES);
  } catch (e) {
    oauthError(res, 'invalid_request', e instanceof CcdError && e.code === 'payload_too_large' ? 'body too large' : 'unreadable body');
    return;
  }
  let json: unknown;
  try {
    if (formEncoded) {
      const params = new URLSearchParams(body.toString('utf8'));
      for (const key of params.keys()) if (params.getAll(key).length !== 1) throw new Error('duplicate form field');
      json = Object.fromEntries(params);
    } else json = JSON.parse(body.toString('utf8'));
  } catch {
    oauthError(res, 'invalid_request', 'body is not valid JSON');
    return;
  }
  const parsed = parseRefreshRequest(json);
  if (!parsed.ok) {
    oauthError(res, parsed.error, parsed.description);
    return;
  }
  if (provider === 'antigravity' ? parsed.value.client_id !== AGY_OAUTH_CLIENT_ID : !s.config.nativeClientIds.includes(parsed.value.client_id)) {
    oauthError(res, 'invalid_client', 'unknown client_id');
    return;
  }
  let result;
  try {
    result = s.tokens.rotate(parsed.value.refresh_token, 'run', s.clock.now(), provider);
  } catch {
    oauthError(res, 'temporarily_unavailable', 'try again');
    return;
  }
  if (!result.ok) {
    if (result.revokedSessions && result.revokedSessions.length > 0) {
      s.registry.abortSessions(result.revokedSessions, 'refresh_token_replay');
      s.audit.record(
        { actorUserId: null, action: 'session.revoke_replay', resourceType: 'client_session', resourceId: result.revokedSessions[0] ?? null, result: 'success', detail: { sessions: result.revokedSessions.length } },
        s.clock.now(),
      );
    }
    oauthError(res, result.error, result.description);
    return;
  }
  // The granted scope is the session's scope: a client cannot widen it via `scope`.
  const out: OAuthTokenResponse = { ...result.pair, token_type: 'Bearer' };
  sendJson(res, 200, out, { pragma: 'no-cache' });
}
