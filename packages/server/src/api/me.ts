/** Member-facing APIs. Every query is scoped to the authenticated user; no user_id input is accepted. */
import { CcdError, toIso, type MeResponse } from '@ccdist/shared';
import { sessionAccountContext } from '../auth/sessions.js';
import { userView } from '../auth/users.js';
import type { Services } from '../context.js';
import { requireAuth, requireControl } from '../http/auth.js';
import { sendJson } from '../http/errors.js';
import type { RouteCtx, Router } from '../http/router.js';
import { quotaView } from '../usage/quota.js';
import { parseGroupBy, parseModel, parseStatus, parseTimeRange } from '../usage/queries.js';
import { buildClientConfig } from './client-config.js';

export function parseLimit(q: URLSearchParams, dflt = 50, max = 200): number {
  const v = q.get('limit');
  if (v === null) return dflt;
  if (!/^\d{1,4}$/.test(v)) throw new CcdError('validation_failed', 'limit must be an integer');
  const n = Number(v);
  if (n < 1 || n > max) throw new CcdError('validation_failed', `limit must be between 1 and ${max}`);
  return n;
}

export function parseBucket(v: string | null): 'hour' | 'day' | 'month' {
  if (v === null) return 'day';
  if (v !== 'hour' && v !== 'day' && v !== 'month') throw new CcdError('validation_failed', 'bucket must be hour, day or month');
  return v;
}

/** Reject member attempts to address other users through query parameters. */
function rejectUserParams(q: URLSearchParams): void {
  for (const k of ['user_id', 'account_id']) if (q.has(k)) throw new CcdError('forbidden', `${k} is not accepted on /api/me endpoints`);
}

export function registerMeRoutes(router: Router, s: Services): void {
  const auth = (ctx: RouteCtx) => {
    const a = requireAuth(ctx.req, s.tokens, s.clock.now());
    requireControl(a);
    return a;
  };

  router.get('/api/me', (ctx) => {
    const a = auth(ctx);
    const account_context = sessionAccountContext(a.session);
    const out: MeResponse = {
      user: userView(a.user),
      session: { id: a.session.id, kind: a.session.kind, expires_at: toIso(a.session.expires_at), scope: a.scopes },
      account_context,
      capabilities: account_context.capabilities,
    };
    sendJson(ctx.res, 200, out);
  });

  router.get('/api/client/config', (ctx) => {
    const a = auth(ctx);
    sendJson(ctx.res, 200, buildClientConfig(s.config, sessionAccountContext(a.session), a.session.expires_at));
  });

  router.get('/api/me/usage/summary', (ctx) => {
    const a = auth(ctx);
    rejectUserParams(ctx.query);
    const range = parseTimeRange(ctx.query, s.clock.now());
    const groupBy = parseGroupBy(ctx.query.get('group_by'), ['model']);
    sendJson(ctx.res, 200, s.queries.summary({ range, userId: a.user.id }, groupBy));
  });

  router.get('/api/me/usage/timeseries', (ctx) => {
    const a = auth(ctx);
    rejectUserParams(ctx.query);
    const range = parseTimeRange(ctx.query, s.clock.now());
    const groupBy = parseGroupBy(ctx.query.get('group_by'), ['model']);
    sendJson(ctx.res, 200, s.queries.timeseries({ range, userId: a.user.id }, parseBucket(ctx.query.get('bucket')), groupBy));
  });

  router.get('/api/me/usage/requests', (ctx) => {
    const a = auth(ctx);
    rejectUserParams(ctx.query);
    const range = parseTimeRange(ctx.query, s.clock.now());
    const filter = { range, userId: a.user.id, model: parseModel(ctx.query.get('model')), status: parseStatus(ctx.query.get('status')) };
    sendJson(ctx.res, 200, s.queries.requests('me', a.user.id, filter, parseLimit(ctx.query), ctx.query.get('cursor')));
  });

  router.get('/api/me/usage/requests/:attempt_id', (ctx) => {
    const a = auth(ctx);
    sendJson(ctx.res, 200, s.queries.detail(ctx.params['attempt_id'] as string, a.user.id));
  });

  router.get('/api/me/quota', (ctx) => {
    const a = auth(ctx);
    sendJson(ctx.res, 200, quotaView(s.db, a.user, s.clock.now()));
  });
}
