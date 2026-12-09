/** Admin: upstream accounts. Secrets are write-only; reads return summaries. */
import {
  CcdError,
  expectRecord,
  parseCapabilities,
  readOptionalEnum,
  readOptionalInt,
  readOptionalString,
  readEnum,
  readString,
  rejectUnknownKeys,
  type AuthType,
} from '@ccdist/shared';
import type { Services } from '../context.js';
import { validateProfile } from '../gateway/profiles.js';
import { requireAdmin, requireAuth } from '../http/auth.js';
import { readJson, sendJson } from '../http/errors.js';
import type { RouteCtx, Router } from '../http/router.js';
import { parseSecretInput } from '../upstream/repository.js';

const MAX_JSON = 256 * 1024;
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export function registerAdminAccountRoutes(router: Router, s: Services): void {
  const admin = (ctx: RouteCtx) => {
    const a = requireAuth(ctx.req, s.tokens, s.clock.now());
    requireAdmin(a);
    return a;
  };

  router.post('/api/admin/upstream-accounts', async (ctx) => {
    const a = admin(ctx);
    const b = expectRecord(await readJson(ctx.req, MAX_JSON));
    rejectUnknownKeys(b, ['name', 'provider', 'auth_type', 'credential', 'mode', 'egress_profile', 'capabilities', 'max_concurrency']);
    const provider = readOptionalEnum(b, 'provider', ['anthropic', 'antigravity'] as const) ?? 'anthropic';
    const authType = readEnum<AuthType>(b, 'auth_type', ['oauth', 'api_key']);
    const name = readString(b, 'name', { pattern: NAME_RE, max: 64 });
    const secret = parseSecretInput(authType, b['credential'], provider);
    const mode = readOptionalEnum(b, 'mode', ['passthrough', 'normalize'] as const);
    const now = s.clock.now();
    const row = s.upstream.create({
      name,
      provider,
      authType,
      secret,
      profile: validateProfile(b['egress_profile'], authType),
      ...(mode ? { mode } : {}),
      capabilities: b['capabilities'],
      maxConcurrency: readOptionalInt(b, 'max_concurrency', { min: 1, max: 10_000 }) ?? 8,
      now,
    });
    s.audit.record(
      { actorUserId: a.user.id, action: 'upstream.create', resourceType: 'upstream_account', resourceId: row.id, result: 'success', detail: { auth_type: authType, key_id: row.key_id, credential_version: row.credential_version } },
      now,
    );
    sendJson(ctx.res, 201, s.upstream.summary(row));
  });

  router.get('/api/admin/upstream-accounts', (ctx) => {
    admin(ctx);
    sendJson(ctx.res, 200, { items: s.upstream.list().map((r) => s.upstream.summary(r)) });
  });

  router.get('/api/admin/upstream-accounts/:id', (ctx) => {
    admin(ctx);
    const row = s.upstream.get(ctx.params['id'] as string);
    if (!row) throw new CcdError('not_found', 'account not found');
    sendJson(ctx.res, 200, s.upstream.summary(row));
  });

  router.patch('/api/admin/upstream-accounts/:id', async (ctx) => {
    const a = admin(ctx);
    const id = ctx.params['id'] as string;
    const row = s.upstream.get(id);
    if (!row) throw new CcdError('not_found', 'account not found');
    const b = expectRecord(await readJson(ctx.req, MAX_JSON));
    rejectUnknownKeys(b, ['name', 'status', 'mode', 'egress_profile', 'capabilities', 'credential', 'max_concurrency']);
    const now = s.clock.now();
    const status = readOptionalEnum(b, 'status', ['active', 'disabled'] as const);
    const mode = readOptionalEnum(b, 'mode', ['passthrough', 'normalize'] as const);
    const name = readOptionalString(b, 'name', { pattern: NAME_RE, max: 64 });
    let profile = b['egress_profile'] !== undefined ? validateProfile(b['egress_profile'], row.auth_type) : undefined;
    if (mode && !profile) profile = { ...s.upstream.profileOf(row), mode };
    if (profile) {
      if (mode) profile.mode = mode;
      const old = s.upstream.profileOf(row);
      // profile snapshots are versioned: every change bumps the version
      profile.version = Math.max(profile.version, old.version + 1);
    }
    if (b['credential'] !== undefined) s.upstream.replaceSecret(id, parseSecretInput(row.auth_type, b['credential'], row.provider), now);
    s.upstream.update(
      id,
      {
        ...(status ? { status } : {}),
        ...(profile ? { profile } : {}),
        ...(b['capabilities'] !== undefined ? { capabilities: parseCapabilities(b['capabilities'], row.auth_type, row.provider) } : {}),
        ...(b['max_concurrency'] !== undefined ? { maxConcurrency: readOptionalInt(b, 'max_concurrency', { min: 1, max: 10_000 }) as number } : {}),
        ...(name ? { name } : {}),
      },
      now,
    );
    if (status === 'disabled') s.registry.abortWhere((r) => r.accountId === id, 'account_disabled');
    const updated = s.upstream.get(id);
    s.audit.record(
      {
        actorUserId: a.user.id,
        action: 'upstream.update',
        resourceType: 'upstream_account',
        resourceId: id,
        result: 'success',
        detail: { fields: Object.keys(b).filter((k) => k !== 'credential'), credential_replaced: b['credential'] !== undefined, key_id: updated?.key_id, credential_version: updated?.credential_version },
      },
      now,
    );
    sendJson(ctx.res, 200, s.upstream.summary(updated as NonNullable<typeof updated>));
  });
}
