/** Admin: users, bootstrap tokens, sessions, bindings. */
import {
  CcdError,
  expectRecord,
  readNullableInt,
  readOptionalEnum,
  readOptionalInt,
  readOptionalString,
  readString,
  rejectUnknownKeys,
  toIso,
  USERNAME_RE,
  type BootstrapTokenResponse,
  type Role,
  createClientBundleZip,
  validateBundleCa,
} from '@ccdist/shared';
import { hashPassword } from '../auth/password.js';
import { sessionView } from '../auth/sessions.js';
import { userView } from '../auth/users.js';
import type { Services } from '../context.js';
import { allRows, getRow, immediate, run } from '../db/connection.js';
import { requireAdmin, requireAuth } from '../http/auth.js';
import { readJson, sendJson, sendNoContent } from '../http/errors.js';
import { readFileSync } from 'node:fs';
import type { RouteCtx, Router } from '../http/router.js';

const MAX_JSON = 64 * 1024;

export function registerAdminUserRoutes(router: Router, s: Services): void {
  const admin = (ctx: RouteCtx) => {
    const a = requireAuth(ctx.req, s.tokens, s.clock.now());
    requireAdmin(a);
    return a;
  };
  const userOr404 = (id: string) => {
    const u = s.users.get(id);
    if (!u) throw new CcdError('not_found', 'user not found');
    return u;
  };

  router.post('/api/admin/users', async (ctx) => {
    const a = admin(ctx);
    const b = expectRecord(await readJson(ctx.req, MAX_JSON));
    rejectUnknownKeys(b, ['username', 'role', 'password', 'quota_daily_tokens', 'quota_monthly_tokens', 'max_concurrent_requests']);
    const username = readString(b, 'username', { pattern: USERNAME_RE, max: 64 });
    const role = readOptionalEnum<Role>(b, 'role', ['admin', 'member']) ?? 'member';
    const password = readOptionalString(b, 'password', { min: 8, max: 1024 });
    const passwordHash = password ? await hashPassword(password, s.config.scryptParams) : null;
    const now = s.clock.now();
    const u = s.users.create({
      username,
      role,
      passwordHash,
      quotaDaily: readNullableInt(b, 'quota_daily_tokens') ?? null,
      quotaMonthly: readNullableInt(b, 'quota_monthly_tokens') ?? null,
      maxConcurrent: readOptionalInt(b, 'max_concurrent_requests', { min: 1, max: 1000 }) ?? 4,
      now,
    });
    s.audit.record({ actorUserId: a.user.id, action: 'user.create', resourceType: 'user', resourceId: u.id, result: 'success', detail: { role } }, now);
    sendJson(ctx.res, 201, userView(u));
  });

  router.get('/api/admin/users', (ctx) => {
    admin(ctx);
    sendJson(ctx.res, 200, { items: s.users.list().map(userView) });
  });

  router.get('/api/admin/users/:id', (ctx) => {
    admin(ctx);
    sendJson(ctx.res, 200, userView(userOr404(ctx.params['id'] as string)));
  });

  router.patch('/api/admin/users/:id', async (ctx) => {
    const a = admin(ctx);
    const id = ctx.params['id'] as string;
    const before = userOr404(id);
    const b = expectRecord(await readJson(ctx.req, MAX_JSON));
    rejectUnknownKeys(b, ['role', 'status', 'password', 'quota_daily_tokens', 'quota_monthly_tokens', 'max_concurrent_requests']);
    const role = readOptionalEnum<Role>(b, 'role', ['admin', 'member']);
    const status = readOptionalEnum(b, 'status', ['active', 'disabled'] as const);
    const password = b['password'] === null ? null : readOptionalString(b, 'password', { min: 8, max: 1024 });
    const passwordHash = password === undefined ? undefined : password === null ? null : await hashPassword(password, s.config.scryptParams);
    const now = s.clock.now();
    const demoting = before.role === 'admin' && ((role && role !== 'admin') || status === 'disabled');
    if (demoting) {
      const others = getRow<{ n: number }>(s.db, "SELECT COUNT(*) AS n FROM users WHERE role='admin' AND status='active' AND id<>?", id)?.n ?? 0;
      if (others === 0) throw new CcdError('conflict', 'cannot remove the last active admin');
    }
    const u = s.users.update(
      id,
      {
        ...(role !== undefined ? { role } : {}),
        ...(status !== undefined ? { status } : {}),
        ...(passwordHash !== undefined ? { passwordHash } : {}),
        ...(b['quota_daily_tokens'] !== undefined ? { quotaDaily: readNullableInt(b, 'quota_daily_tokens') ?? null } : {}),
        ...(b['quota_monthly_tokens'] !== undefined ? { quotaMonthly: readNullableInt(b, 'quota_monthly_tokens') ?? null } : {}),
        ...(b['max_concurrent_requests'] !== undefined ? { maxConcurrent: readOptionalInt(b, 'max_concurrent_requests', { min: 1, max: 1000 }) as number } : {}),
      },
      now,
    );
    if (status === 'disabled' && before.status !== 'disabled') {
      const ids = allRows<{ id: string }>(s.db, 'SELECT id FROM client_sessions WHERE user_id=? AND revoked_at IS NULL', id).map((r) => r.id);
      s.revokeSessions(ids, 'user_disabled');
      s.registry.abortWhere((r) => r.userId === id, 'user_disabled');
      run(s.db, "UPDATE client_tokens SET revoked_at=?, revoke_reason='user_disabled' WHERE user_id=? AND kind='bootstrap' AND used_at IS NULL AND revoked_at IS NULL", now, id);
    }
    s.audit.record(
      { actorUserId: a.user.id, action: 'user.update', resourceType: 'user', resourceId: id, result: 'success', detail: { fields: Object.keys(b).filter((k) => k !== 'password'), password_changed: password !== undefined } },
      now,
    );
    sendJson(ctx.res, 200, userView(u));
  });

  router.post('/api/admin/users/:id/bootstrap-tokens', async (ctx) => {
    const a = admin(ctx);
    const u = userOr404(ctx.params['id'] as string);
    if (u.status !== 'active') throw new CcdError('user_disabled', 'user is disabled');
    const b = (ctx.req.headers['content-length'] ?? '0') === '0' ? {} : expectRecord(await readJson(ctx.req, MAX_JSON));
    rejectUnknownKeys(b, ['ttl_seconds']);
    const ttl = readOptionalInt(b, 'ttl_seconds', { min: 60, max: 30 * 24 * 3600 }) ?? s.config.bootstrapTokenTtlSec;
    const now = s.clock.now();
    const t = s.tokens.issueBootstrap(u.id, ttl, now);
    s.audit.record({ actorUserId: a.user.id, action: 'bootstrap_token.issue', resourceType: 'user', resourceId: u.id, result: 'success', detail: { token_id: t.id, ttl_seconds: ttl } }, now);
    const out: BootstrapTokenResponse = { id: t.id, user_id: u.id, bootstrap_token: t.token, expires_at: toIso(t.expiresAt) };
    sendJson(ctx.res, 201, out);
  });

  router.post('/api/admin/users/:id/bundle', async (ctx) => {
    const a=admin(ctx); const u=userOr404(ctx.params['id'] as string); if(u.status!=='active') throw new CcdError('user_disabled','user is disabled');
    const b=(ctx.req.headers['content-length']??'0')==='0'?{}:expectRecord(await readJson(ctx.req,MAX_JSON)); rejectUnknownKeys(b,['ttl_seconds','server_url']);
    const ttl=readOptionalInt(b,'ttl_seconds',{min:60,max:30*24*3600})??s.config.bootstrapTokenTtlSec;
    const rawUrl=readOptionalString(b,'server_url',{max:2048})??s.config.publicUrl; if(!rawUrl) throw new CcdError('validation_failed','server_url is required (or configure CCDIST_PUBLIC_URL)');
    let url:URL; try{url=new URL(rawUrl);}catch{throw new CcdError('validation_failed','server_url must be an absolute https URL');}
    if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash) throw new CcdError('validation_failed','server_url must be an absolute https URL without credentials, query, or fragment');
    const ca=s.config.serverCaCertPath?validateBundleCa(readFileSync(s.config.serverCaCertPath,'utf8')):null; const now=s.clock.now(); const t=s.tokens.issueBootstrap(u.id,ttl,now); const expires=toIso(t.expiresAt);
    const zip=createClientBundleZip({schema_version:1,kind:'ccdist-client-bundle',server_url:url.toString().replace(/\/$/,''),username:u.username,bootstrap_token:t.token,expires_at:expires,created_at:toIso(now),server_ca_file:ca?'server-ca.cert.pem':null},ca);
    s.audit.record({actorUserId:a.user.id,action:'bundle.export',resourceType:'user',resourceId:u.id,result:'success',detail:{token_id:t.id,ttl_seconds:ttl,has_server_ca:!!ca}},now);
    const safe=u.username.replace(/[^A-Za-z0-9._-]/g,'_'); ctx.res.writeHead(200,{'content-type':'application/zip','content-disposition':`attachment; filename="ccdist-${safe}-bundle.zip"`,'cache-control':'no-store','content-length':String(zip.length),'x-content-type-options':'nosniff'}); ctx.res.end(zip);
  });

  router.get('/api/admin/users/:id/sessions', (ctx) => {
    admin(ctx);
    const u = userOr404(ctx.params['id'] as string);
    sendJson(ctx.res, 200, { items: s.sessions.listForUser(u.id).map(sessionView) });
  });

  router.delete('/api/admin/users/:id/sessions', (ctx) => {
    const a = admin(ctx);
    const u = userOr404(ctx.params['id'] as string);
    const ids = allRows<{ id: string }>(s.db, 'SELECT id FROM client_sessions WHERE user_id=? AND revoked_at IS NULL', u.id).map((r) => r.id);
    s.revokeSessions(ids, 'admin_revoked');
    s.audit.record({ actorUserId: a.user.id, action: 'session.revoke_all', resourceType: 'user', resourceId: u.id, result: 'success', detail: { count: ids.length } }, s.clock.now());
    sendNoContent(ctx.res);
  });

  router.delete('/api/admin/users/:id/sessions/:session_id', (ctx) => {
    const a = admin(ctx);
    const u = userOr404(ctx.params['id'] as string);
    const sid = ctx.params['session_id'] as string;
    const row = getRow<{ id: string; revoked_at: number | null }>(s.db, 'SELECT id, revoked_at FROM client_sessions WHERE id=? AND user_id=?', sid, u.id);
    if (!row) throw new CcdError('not_found', 'session not found');
    if (row.revoked_at === null) s.revokeSessions([sid], 'admin_revoked');
    s.audit.record({ actorUserId: a.user.id, action: 'session.revoke', resourceType: 'client_session', resourceId: sid, result: 'success' }, s.clock.now());
    sendNoContent(ctx.res);
  });

  router.put('/api/admin/users/:id/upstream-bindings', async (ctx) => {
    const a = admin(ctx);
    const u = userOr404(ctx.params['id'] as string);
    const b = expectRecord(await readJson(ctx.req, MAX_JSON));
    rejectUnknownKeys(b, ['bindings']);
    const list = b['bindings'];
    if (!Array.isArray(list) || list.length > 64) throw new CcdError('validation_failed', 'bindings must be an array (<=64)');
    const bindings = list.map((x) => {
      const o = expectRecord(x, 'binding');
      rejectUnknownKeys(o, ['upstream_account_id', 'binding_mode', 'priority'], 'binding');
      return {
        accountId: readString(o, 'upstream_account_id', { max: 64 }),
        mode: readOptionalEnum(o, 'binding_mode', ['exclusive', 'pool'] as const) ?? 'pool',
        priority: readOptionalInt(o, 'priority', { min: -1000, max: 1000 }) ?? 0,
      };
    });
    const now = s.clock.now();
    immediate(s.db, () => {
      for (const x of bindings) if (!s.upstream.get(x.accountId)) throw new CcdError('validation_failed', `unknown upstream account ${x.accountId}`);
      run(s.db, 'DELETE FROM user_upstream_bindings WHERE user_id=?', u.id);
      for (const x of bindings) {
        run(s.db, 'INSERT INTO user_upstream_bindings(user_id,upstream_account_id,binding_mode,priority,created_at) VALUES (?,?,?,?,?)', u.id, x.accountId, x.mode, x.priority, now);
      }
    });
    // Existing sessions stay pinned to their account; changes apply to new sessions only.
    const activeRuns = getRow<{ n: number }>(s.db, "SELECT COUNT(*) AS n FROM client_sessions WHERE user_id=? AND kind='run' AND revoked_at IS NULL AND expires_at > ?", u.id, now)?.n ?? 0;
    s.audit.record({ actorUserId: a.user.id, action: 'bindings.replace', resourceType: 'user', resourceId: u.id, result: 'success', detail: { count: bindings.length } }, now);
    sendJson(ctx.res, 200, {
      user_id: u.id,
      bindings: bindings.map((x) => ({ upstream_account_id: x.accountId, binding_mode: x.mode, priority: x.priority })),
      active_runs_unchanged: activeRuns,
    });
  });
}
