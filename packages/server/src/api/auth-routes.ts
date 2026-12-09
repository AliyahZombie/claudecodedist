/** /api/auth/* and /api/client/run-sessions. */
import {
  CcdError,
  expectRecord,
  INSTALLATION_ID_RE,
  isRecord,
  readString,
  toIso,
  type LoginResponse,
  type RunSessionResponse,
} from '@ccdist/shared';
import { verifyPassword } from '../auth/password.js';
import { getSession, sessionAccountContext, type SessionRow } from '../auth/sessions.js';
import { userView, type UserRow } from '../auth/users.js';
import type { Services } from '../context.js';
import { immediate } from '../db/connection.js';
import { requireAuth, requireControl } from '../http/auth.js';
import { readJson, sendJson, sendNoContent } from '../http/errors.js';
import type { Router } from '../http/router.js';
import { RateLimiter } from '../util.js';
import { buildClientConfig } from './client-config.js';

const MAX_JSON = 64 * 1024;

export function registerAuthRoutes(router: Router, s: Services): void {
  const limiter = new RateLimiter(s.config.loginRateLimitPerMinute, 60_000, s.clock);

  router.post('/api/auth/login', async ({ req, res }) => {
    const ip = req.socket.remoteAddress ?? 'unknown';
    const wait = limiter.hit(`login:${ip}`);
    if (wait > 0) throw new CcdError('rate_limited', 'too many login attempts', { retryAfter: wait });
    const body = expectRecord(await readJson(req, MAX_JSON));
    const installationId = readString(body, 'installation_id', { pattern: INSTALLATION_ID_RE, max: 128 });
    let userId: string | null = null;
    let user: UserRow | undefined;
    if (typeof body['bootstrap_token'] === 'string') {
      // consumed inside the session transaction below
    } else if (typeof body['username'] === 'string' && typeof body['password'] === 'string') {
      const username = readString(body, 'username', { max: 64 });
      const password = readString(body, 'password', { max: 1024 });
      if (limiter.hit(`login-user:${username.toLowerCase()}`) > 0) throw new CcdError('rate_limited', 'too many login attempts', { retryAfter: 60 });
      user = s.users.byUsername(username);
      const ok = await verifyPassword(password, user?.password_hash ?? null, s.config.scryptParams);
      if (!ok || !user) throw new CcdError('invalid_credentials', 'invalid username or password');
      userId = user.id;
    } else {
      throw new CcdError('validation_failed', 'provide bootstrap_token or username+password');
    }
    const now = s.clock.now();
    const result = immediate(s.db, () => {
      const uid = userId ?? s.tokens.consumeBootstrap(body['bootstrap_token'] as string, now);
      const u = s.users.get(uid);
      if (!u) throw new CcdError('invalid_credentials', 'invalid credentials');
      if (u.status !== 'active') throw new CcdError('user_disabled', 'user is disabled');
      const session = s.sessions.createControlSession(uid, installationId, now);
      const pair = s.tokens.issuePair(session, now);
      return { u, session, pair };
    });
    const { refreshId: _r, ...pair } = result.pair;
    const ctx = sessionAccountContext(result.session);
    const out: LoginResponse = {
      ...pair,
      user: userView(result.u),
      session_id: result.session.id,
      client_config: buildClientConfig(s.config, ctx, result.session.expires_at),
      account_context: ctx,
    };
    s.audit.record({ actorUserId: result.u.id, action: 'auth.login', resourceType: 'client_session', resourceId: result.session.id, result: 'success', detail: { method: userId ? 'password' : 'bootstrap' } }, now);
    sendJson(res, 200, out);
  });

  router.post('/api/auth/refresh', async ({ req, res }) => {
    const body = expectRecord(await readJson(req, 16 * 1024));
    const rt = readString(body, 'refresh_token', { max: 512 });
    const r = s.tokens.rotate(rt, 'control', s.clock.now());
    if (!r.ok) {
      if (r.revokedSessions) s.registry.abortSessions(r.revokedSessions, 'refresh_token_replay');
      throw new CcdError(r.error === 'access_denied' ? 'user_disabled' : 'invalid_token', r.description);
    }
    sendJson(res, 200, { ...r.pair, session_id: r.session.id });
  });

  router.post('/api/auth/logout', ({ req, res }) => {
    const auth = requireAuth(req, s.tokens, s.clock.now());
    requireControl(auth);
    req.resume();
    s.revokeSessions([auth.session.id], 'logout');
    s.audit.record({ actorUserId: auth.user.id, action: 'auth.logout', resourceType: 'client_session', resourceId: auth.session.id, result: 'success' }, s.clock.now());
    sendNoContent(res);
  });

  router.post('/api/client/run-sessions', async ({ req, res }) => {
    const now = s.clock.now();
    const auth = requireAuth(req, s.tokens, now);
    requireControl(auth);
    let client: 'claude' | 'agy' | undefined;
    if ((req.headers['content-length'] ?? '0') !== '0' || req.headers['transfer-encoding']) {
      const b = await readJson(req, MAX_JSON);
      if (!isRecord(b)) throw new CcdError('validation_failed', 'body must be an object');
      if (b['client'] !== undefined) {
        if (b['client'] !== 'claude' && b['client'] !== 'agy') throw new CcdError('validation_failed', 'client must be claude or agy');
        client = b['client'];
      }
    } else req.resume();
    const { session, pair } = immediate(s.db, () => {
      const parent = getSession(s.db, auth.session.id) as SessionRow;
      const session = s.sessions.createRunSession(parent, now, client === 'agy' ? 'antigravity' : client === 'claude' ? 'anthropic' : undefined);
      return { session, pair: s.tokens.issuePair(session, now) };
    });
    const { refreshId: _r, ...wire } = pair;
    const ctx = sessionAccountContext(session);
    const out: RunSessionResponse = {
      ...wire,
      session_id: session.id,
      run_id: session.run_id as string,
      context_version: session.context_version,
      device_id: session.device_id,
      session_expires_at: toIso(session.expires_at),
      account_context: ctx,
      client_config: buildClientConfig(s.config, ctx, session.expires_at),
    };
    sendJson(res, 201, out);
  });

  router.delete('/api/client/run-sessions/:id', ({ req, res, params }) => {
    const auth = requireAuth(req, s.tokens, s.clock.now());
    requireControl(auth);
    const id = params['id'] as string;
    const row = s.db
      .prepare("SELECT * FROM client_sessions WHERE (id=? OR run_id=?) AND kind='run' AND parent_session_id=? AND user_id=?")
      .get(id, id, auth.session.id, auth.user.id) as SessionRow | undefined;
    if (!row) throw new CcdError('not_found', 'run session not found');
    if (row.revoked_at === null) s.revokeSessions([row.id], 'run_ended');
    sendNoContent(res);
  });
}

