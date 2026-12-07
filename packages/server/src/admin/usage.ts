/** Admin: usage statistics, quotas, audit, reconciliation. */
import { CcdError, expectRecord, isSafeNonNegInt, readEnum, readOptionalEnum, readString, rejectUnknownKeys } from '@ccdist/shared';
import { parseBucket, parseLimit } from '../api/me.js';
import type { Services } from '../context.js';
import { getRow, immediate, run } from '../db/connection.js';
import { requireAdmin, requireAuth } from '../http/auth.js';
import { readJson, sendJson } from '../http/errors.js';
import type { RouteCtx, Router } from '../http/router.js';
import { quotaView } from '../usage/quota.js';
import { parseGroupBy, parseModel, parseStatus, parseTimeRange, type UsageRecordRow } from '../usage/queries.js';

function optId(q: URLSearchParams, k: string): string | undefined {
  const v = q.get(k);
  if (v === null) return undefined;
  if (!/^[A-Za-z0-9-]{1,64}$/.test(v)) throw new CcdError('validation_failed', `invalid ${k}`);
  return v;
}

export function registerAdminUsageRoutes(router: Router, s: Services): void {
  const admin = (ctx: RouteCtx) => {
    const a = requireAuth(ctx.req, s.tokens, s.clock.now());
    requireAdmin(a);
    return a;
  };

  router.get('/api/admin/usage/summary', (ctx) => {
    admin(ctx);
    const range = parseTimeRange(ctx.query, s.clock.now());
    const groupBy = parseGroupBy(ctx.query.get('group_by'), ['user', 'model']);
    sendJson(ctx.res, 200, s.queries.summary({ range, userId: optId(ctx.query, 'user_id'), accountId: optId(ctx.query, 'account_id') }, groupBy));
  });

  router.get('/api/admin/usage/timeseries', (ctx) => {
    admin(ctx);
    const range = parseTimeRange(ctx.query, s.clock.now());
    const groupBy = parseGroupBy(ctx.query.get('group_by'), ['user', 'model']);
    sendJson(ctx.res, 200, s.queries.timeseries({ range, userId: optId(ctx.query, 'user_id'), accountId: optId(ctx.query, 'account_id') }, parseBucket(ctx.query.get('bucket')), groupBy));
  });

  router.get('/api/admin/usage/requests', (ctx) => {
    const a = admin(ctx);
    const range = parseTimeRange(ctx.query, s.clock.now());
    const filter = {
      range,
      userId: optId(ctx.query, 'user_id'),
      accountId: optId(ctx.query, 'account_id'),
      model: parseModel(ctx.query.get('model')),
      status: parseStatus(ctx.query.get('status')),
    };
    sendJson(ctx.res, 200, s.queries.requests('admin', a.user.id, filter, parseLimit(ctx.query), ctx.query.get('cursor')));
  });

  router.get('/api/admin/usage/requests/:attempt_id', (ctx) => {
    admin(ctx);
    sendJson(ctx.res, 200, s.queries.detail(ctx.params['attempt_id'] as string, null));
  });

  router.get('/api/admin/quotas', (ctx) => {
    admin(ctx);
    const uid = optId(ctx.query, 'user_id');
    const now = s.clock.now();
    const users = uid ? [s.users.get(uid)].filter((u) => u !== undefined) : s.users.list();
    if (uid && users.length === 0) throw new CcdError('not_found', 'user not found');
    sendJson(ctx.res, 200, { items: users.map((u) => quotaView(s.db, u, now)) });
  });

  router.get('/api/admin/audit', (ctx) => {
    admin(ctx);
    const before = ctx.query.get('before_id');
    if (before !== null && !/^\d{1,15}$/.test(before)) throw new CcdError('validation_failed', 'invalid before_id');
    sendJson(ctx.res, 200, { items: s.audit.list({ limit: parseLimit(ctx.query, 100, 500), beforeId: before === null ? null : Number(before), actorUserId: optId(ctx.query, 'actor_user_id') }) });
  });

  /**
   * Manual/external-evidence reconciliation. Observed columns are never
   * overwritten; the resolution, actor and evidence go to reconciliation_json.
   */
  router.post('/api/admin/usage/requests/:attempt_id/reconcile', async (ctx) => {
    const a = admin(ctx);
    const attemptId = ctx.params['attempt_id'] as string;
    const b = expectRecord(await readJson(ctx.req, 64 * 1024));
    rejectUnknownKeys(b, ['resolution', 'usage', 'evidence', 'reservation_action']);
    const resolution = readEnum(b, 'resolution', ['resolved', 'unavailable'] as const);
    const evidence = readString(b, 'evidence', { max: 2000 });
    const action = readOptionalEnum(b, 'reservation_action', ['settle_usage', 'release', 'charge_reserved', 'keep'] as const) ?? (resolution === 'resolved' ? 'settle_usage' : 'keep');
    let usage: Record<string, number> | null = null;
    let total: number | null = null;
    if (b['usage'] !== undefined) {
      const u = expectRecord(b['usage'], 'usage');
      usage = {};
      for (const k of ['input_tokens', 'output_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens']) {
        if (!isSafeNonNegInt(u[k])) throw new CcdError('validation_failed', `usage.${k} must be a non-negative integer`);
        usage[k] = u[k] as number;
      }
      total = Object.values(usage).reduce((x, y) => x + y, 0);
    }
    if (resolution === 'resolved' && usage === null) throw new CcdError('validation_failed', 'resolved reconciliation requires usage');
    if (action === 'settle_usage' && total === null) throw new CcdError('validation_failed', 'settle_usage requires usage');
    const now = s.clock.now();
    immediate(s.db, () => {
      const row = getRow<UsageRecordRow>(s.db, 'SELECT * FROM usage_records WHERE attempt_id=?', attemptId);
      if (!row) throw new CcdError('not_found', 'usage record not found');
      if (row.finalized_at === null) throw new CcdError('conflict', 'attempt is still in progress');
      const rec = { resolution, usage, total_tokens: total, evidence, actor_user_id: a.user.id, at: new Date(now).toISOString(), previous_state: row.reconciliation_state };
      run(s.db, 'UPDATE usage_records SET reconciliation_state=?, reconciled_at=?, reconciliation_json=? WHERE attempt_id=?', resolution, now, JSON.stringify(rec), attemptId);
      if (action === 'settle_usage') {
        run(s.db, "UPDATE quota_reservations SET state='settled', settled_tokens=?, updated_at=? WHERE attempt_id=? AND state IN ('pending','active')", total, now, attemptId);
      } else if (action === 'release') {
        run(s.db, "UPDATE quota_reservations SET state='released', settled_tokens=0, updated_at=? WHERE attempt_id=? AND state IN ('pending','active')", now, attemptId);
      } else if (action === 'charge_reserved') {
        run(s.db, "UPDATE quota_reservations SET state='settled', settled_tokens=reserved_tokens, updated_at=? WHERE attempt_id=? AND state IN ('pending','active')", now, attemptId);
      }
    });
    s.audit.record({ actorUserId: a.user.id, action: 'usage.reconcile', resourceType: 'usage_record', resourceId: attemptId, result: 'success', detail: { resolution, reservation_action: action, total_tokens: total } }, now);
    sendJson(ctx.res, 200, s.queries.detail(attemptId, null));
  });
}
