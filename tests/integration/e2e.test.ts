import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { DEFAULT_NATIVE_CLIENT_ID } from '@ccdist/shared';
import { record, reservation, waitFinal } from '../helpers/db.js';
import { BILLING_LINE, CC_SESSION_ID, EXPECTED_TOTAL, fullSse, messagesBody, OBSERVED_CC_HEADERS } from '../helpers/fixtures.js';
import { httpRequest, json, startHarness, type Harness, type HttpResult } from '../helpers/harness.js';
import { sleep, UPSTREAM_PROFILE } from '../helpers/mock-upstream.js';

const ACCOUNT_UUID = UPSTREAM_PROFILE.account.uuid;
const ccHeaders = { ...OBSERVED_CC_HEADERS };

describe('end-to-end: login → run-session → messages → usage (two users)', () => {
  let h: Harness;
  let A: Awaited<ReturnType<Harness['createMember']>>;
  let B: Awaited<ReturnType<Harness['createMember']>>;
  const attemptsA: string[] = [];
  const attemptsB: string[] = [];

  before(async () => {
    h = await startHarness();
    const acct = await h.addAccount({ name: 'pool-1' });
    A = await h.createMember('alice', acct.id);
    B = await h.createMember('bob', acct.id);
  });
  after(async () => h.close());

  it('login returns whitelisted config/context and never secrets', () => {
    assert.match(A.login.access_token, /^ccd_acc_[A-Za-z0-9_-]{43}$/);
    assert.match(A.login.refresh_token, /^ccd_ref_[A-Za-z0-9_-]{43}$/);
    assert.equal(A.login.expires_in, 900);
    assert.equal(A.login.account_context.account_uuid, ACCOUNT_UUID);
    assert.equal(A.login.account_context.organization_uuid, UPSTREAM_PROFILE.organization.uuid);
    assert.equal(A.login.client_config.protocol_version, 1);
    assert.ok(A.login.client_config.managed_hosts.includes('api.anthropic.com'));
    const text = JSON.stringify(A.login) + JSON.stringify(A.run);
    assert.ok(!text.includes('upstream-access'), 'no upstream token in client payloads');
    assert.ok(!text.includes('upstream-refresh'));
    assert.equal(A.run.scope, 'user:inference user:profile user:mcp_servers');
    assert.match(A.run.device_id, /^[0-9a-f]{64}$/);
    assert.notEqual(A.run.device_id, B.run.device_id, 'device ids are per user');
    // DB stores only hashes
    const rows = h.app.services.db.prepare('SELECT token_hash FROM client_tokens').all() as { token_hash: string }[];
    for (const r of rows) assert.match(r.token_hash, /^[0-9a-f]{64}$/);
    const dump = JSON.stringify(h.app.services.db.prepare('SELECT * FROM client_tokens').all());
    assert.ok(!dump.includes(A.login.access_token.slice(8)));
  });

  it('streams SSE byte-for-byte with chunked delivery and records 15430 for A', async () => {
    const body = messagesBody({ accountUuid: ACCOUNT_UUID });
    const r = await h.forward(A.run, { body, headers: { ...ccHeaders, 'x-test-message-id': 'msg_A1' } });
    assert.equal(r.status, 200);
    assert.ok(r.body.equals(Buffer.from(fullSse('msg_A1', '\r\n'))), 'client bytes identical to upstream bytes');
    assert.ok(r.chunks.length > 1, 'delivered incrementally');
    assert.match(String(r.headers['content-type']), /text\/event-stream/);
    assert.equal(r.headers['cache-control'], 'no-cache, no-transform');
    assert.equal(r.headers['x-accel-buffering'], 'no');
    assert.equal(r.headers['set-cookie'], undefined, 'infrastructure cookies stripped');
    assert.equal(r.headers['request-id'], 'req_upstream_1');
    const attemptId = String(r.headers['x-ccdist-attempt-id']);
    attemptsA.push(attemptId);

    const up = h.mock.messagesRequests().at(-1)!;
    assert.equal(up.headers.authorization, 'Bearer upstream-access-initial-pool-1', 'upstream credential injected');
    assert.equal(up.headers.host, 'api.anthropic.com');
    assert.equal(up.url, '/v1/messages?beta=true');
    assert.ok(up.body.equals(Buffer.from(body)), 'passthrough body byte-identical');
    assert.ok(!JSON.stringify(up.headers).includes('ccd_'), 'no gateway token upstream');
    assert.equal(up.headers['x-ccdist-run-id'], undefined);
    for (const [k, v] of Object.entries(ccHeaders)) assert.equal(up.headers[k], v, `passthrough ${k}`);

    const rec = await waitFinal(h, attemptId);
    assert.equal(rec.user_id, A.user.id);
    assert.equal(rec.status, 'completed');
    assert.equal(rec.usage_state, 'final');
    assert.equal(rec.usage_source, 'message_delta');
    assert.deepEqual(
      [rec.input_tokens, rec.output_tokens, rec.cache_creation_input_tokens, rec.cache_read_input_tokens, rec.cache_creation_5m_input_tokens, rec.cache_creation_1h_input_tokens, rec.thinking_tokens],
      [2, 4, 6042, 9382, 0, 6042, 0],
    );
    assert.equal(rec.protocol_complete, 1);
    assert.equal(rec.delivery_complete, 1);
    assert.equal(rec.upstream_message_id, 'msg_A1');
    assert.equal(rec.upstream_request_id, 'req_upstream_1');
    assert.equal(reservation(h, attemptId)?.state, 'settled');
    assert.equal(reservation(h, attemptId)?.settled_tokens, 15430);
    const events = h.app.services.db.prepare('SELECT event_type FROM usage_events WHERE attempt_id=? ORDER BY seq').all(attemptId) as { event_type: string }[];
    assert.deepEqual(events.map((e) => e.event_type), ['message_start', 'message_delta']);
  });

  it('forwards non-streaming JSON for B and extracts usage', async () => {
    const r = await h.forward(B.run, { body: messagesBody({ stream: false }), headers: { 'x-test-scenario': 'json' } });
    assert.equal(r.status, 200);
    assert.equal(json(r).id, 'msg_01JSON');
    const id = String(r.headers['x-ccdist-attempt-id']);
    attemptsB.push(id);
    const rec = await waitFinal(h, id);
    assert.equal(rec.usage_source, 'json');
    assert.equal(rec.usage_state, 'final');
    assert.equal(rec.status, 'completed');
    assert.equal(rec.input_tokens! + rec.output_tokens! + rec.cache_creation_input_tokens! + rec.cache_read_input_tokens!, 100);
    // two SSE requests for B as well
    for (const m of ['msg_B1', 'msg_B2']) {
      const s = await h.forward(B.run, { body: messagesBody(), headers: { 'x-test-message-id': m } });
      assert.equal(s.status, 200);
      attemptsB.push(String(s.headers['x-ccdist-attempt-id']));
    }
    for (const a of attemptsB) await waitFinal(h, a);
  });

  it('per-user statistics are strictly isolated', async () => {
    const sa = await h.api(A.login.access_token, 'GET', '/api/me/usage/summary?group_by=model');
    assert.equal(sa.status, 200);
    assert.equal(sa.body.final_usage.total_tokens, EXPECTED_TOTAL);
    assert.equal(sa.body.final_usage.input_tokens, 2);
    assert.equal(sa.body.final_usage.cache_creation_1h_input_tokens, 6042);
    assert.equal(sa.body.attempts, 1);
    assert.equal(sa.body.has_unresolved, false);
    assert.equal(sa.body.groups[0].key.model, 'claude-haiku-4-5-20251001');

    const sb = await h.api(B.login.access_token, 'GET', '/api/me/usage/summary');
    assert.equal(sb.body.final_usage.total_tokens, 100 + 2 * EXPECTED_TOTAL);
    assert.equal(sb.body.attempts, 3);

    // A cannot see B's records, details or reuse cursors
    const la = await h.api(A.login.access_token, 'GET', '/api/me/usage/requests');
    assert.deepEqual(la.body.items.map((i: { attempt_id: string }) => i.attempt_id), attemptsA);
    assert.equal((await h.api(A.login.access_token, 'GET', `/api/me/usage/requests/${attemptsB[0]}`)).status, 404);
    const own = await h.api(A.login.access_token, 'GET', `/api/me/usage/requests/${attemptsA[0]}`);
    assert.equal(own.status, 200);
    assert.equal(own.body.raw_usage_json.resolved.input_tokens, 2);
    assert.equal(own.body.events.length, 2);
    assert.equal((await h.api(A.login.access_token, 'GET', `/api/me/usage/summary?user_id=${B.user.id}`)).status, 403, 'no user_id override for members');

    const pb = await h.api(B.login.access_token, 'GET', '/api/me/usage/requests?limit=1');
    assert.equal(pb.body.items.length, 1);
    assert.ok(pb.body.next_cursor);
    const pb2 = await h.api(B.login.access_token, 'GET', `/api/me/usage/requests?limit=1&cursor=${pb.body.next_cursor}`);
    assert.equal(pb2.status, 200);
    assert.notEqual(pb2.body.items[0].attempt_id, pb.body.items[0].attempt_id);
    const pb3 = await h.api(B.login.access_token, 'GET', `/api/me/usage/requests?limit=1&cursor=${pb2.body.next_cursor}`);
    assert.equal(pb3.body.next_cursor, null);
    const all = [pb, pb2, pb3].flatMap((p) => p.body.items.map((i: { attempt_id: string }) => i.attempt_id)).sort();
    assert.deepEqual(all, [...attemptsB].sort(), 'keyset pages cover every record exactly once');
    const stolen = await h.api(A.login.access_token, 'GET', `/api/me/usage/requests?limit=1&cursor=${pb.body.next_cursor}`);
    assert.equal(stolen.status, 400);
    assert.equal(stolen.body.error.code, 'invalid_cursor');
    const tampered = await h.api(B.login.access_token, 'GET', `/api/me/usage/requests?limit=1&status=completed&cursor=${pb.body.next_cursor}`);
    assert.equal(tampered.body.error.code, 'invalid_cursor', 'cursor bound to the filter');

    // run tokens cannot call control APIs; members cannot call admin APIs
    assert.equal((await h.api(A.run.access_token, 'GET', '/api/me/usage/summary')).status, 403);
    assert.equal((await h.api(A.login.access_token, 'GET', '/api/admin/usage/summary')).status, 403);
  });

  it('admin aggregates equal the sum of users', async () => {
    const s = await h.api(h.adminToken, 'GET', '/api/admin/usage/summary?group_by=user');
    assert.equal(s.status, 200);
    const byUser = Object.fromEntries(s.body.groups.map((g: any) => [g.key.user_id, g.final_usage.total_tokens]));
    assert.equal(byUser[A.user.id], EXPECTED_TOTAL);
    assert.equal(byUser[B.user.id], 100 + 2 * EXPECTED_TOTAL);
    assert.equal(s.body.final_usage.total_tokens, byUser[A.user.id] + byUser[B.user.id]);
    const um = await h.api(h.adminToken, 'GET', '/api/admin/usage/summary?group_by=user,model');
    assert.equal(um.body.groups.length, 2);
    const ts = await h.api(h.adminToken, 'GET', '/api/admin/usage/timeseries?bucket=day&group_by=user');
    assert.equal(ts.status, 200);
    const tsTotal = ts.body.series.flatMap((x: any) => x.buckets).reduce((n: number, b: any) => n + b.final_total_tokens, 0);
    assert.equal(tsTotal, s.body.final_usage.total_tokens);
    assert.ok(ts.body.series[0].buckets.length >= 31, 'zero buckets are explicit');
    const me = await h.api(A.login.access_token, 'GET', '/api/me/usage/timeseries?bucket=hour&from=' + new Date(Date.now() - 3 * 3600_000).toISOString());
    assert.equal(me.body.series[0].buckets.length, 4);
    const reqs = await h.api(h.adminToken, 'GET', `/api/admin/usage/requests?user_id=${B.user.id}&limit=200`);
    assert.equal(reqs.body.items.length, 3);
    const detail = await h.api(h.adminToken, 'GET', `/api/admin/usage/requests/${attemptsA[0]}`);
    assert.equal(detail.body.user_id, A.user.id);
    const quotas = await h.api(h.adminToken, 'GET', `/api/admin/quotas?user_id=${A.user.id}`);
    assert.equal(quotas.body.items[0].daily.settled, EXPECTED_TOTAL);
    const mq = await h.api(A.login.access_token, 'GET', '/api/me/quota');
    assert.equal(mq.body.enforcement, 'soft');
    assert.equal(mq.body.monthly.settled, EXPECTED_TOTAL);
    const audit = await h.api(h.adminToken, 'GET', '/api/admin/audit');
    assert.ok(audit.body.items.some((e: any) => e.action === 'bootstrap_token.issue'));
    assert.ok(!JSON.stringify(audit.body).includes('ccd_boot_'), 'audit never stores tokens');
  });

  it('GET /api/me and /api/client/config are secret-free', async () => {
    const me = await h.api(A.login.access_token, 'GET', '/api/me');
    assert.equal(me.body.user.username, 'alice');
    assert.equal(me.body.account_context.account_uuid, ACCOUNT_UUID);
    const cfg = await h.api(A.login.access_token, 'GET', '/api/client/config');
    assert.ok(cfg.body.routes.some((r: any) => r.path === '/v1/messages'));
    assert.ok(!JSON.stringify(cfg.body).match(/upstream-access|master|cursor_key/));
  });
});

describe('native /v1/oauth/token refresh (served locally)', () => {
  let h: Harness;
  before(async () => {
    h = await startHarness({ refreshReuseWindowMs: 200 });
  });
  after(async () => h.close());

  const refreshVia = (path: 'forward' | 'root', refresh: string, run?: { run_id: string }) =>
    httpRequest(h.base, path === 'forward' ? '/gateway/forward/v1/oauth/token' : '/v1/oauth/token', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(path === 'forward' ? { 'x-ccdist-protocol': '1', 'x-ccdist-target-host': 'platform.claude.com', 'x-ccdist-run-id': run?.run_id ?? '' } : {}),
      },
      body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: refresh, client_id: DEFAULT_NATIVE_CLIENT_ID, scope: 'user:inference user:profile user:sessions:claude_code' }),
    });

  it('rotates atomically, rejects replays, revokes after the race window, and never reaches upstream', async () => {
    const acct = await h.addAccount({ name: 'p' });
    const { run, login } = await h.createMember('carol', acct.id);
    const oauthBefore = h.mock.oauthCalls;

    const r1 = await refreshVia('forward', run.refresh_token, run);
    assert.equal(r1.status, 200);
    assert.equal(r1.headers['cache-control'], 'no-store');
    const t1 = json(r1);
    assert.match(t1.access_token, /^ccd_acc_/);
    assert.match(t1.refresh_token, /^ccd_ref_/);
    assert.equal(t1.expires_in, 900);
    assert.ok(t1.refresh_token_expires_in > 0 && t1.refresh_token_expires_in <= 7 * 24 * 3600);
    assert.equal(t1.scope, 'user:inference user:profile user:mcp_servers', 'requested scope cannot widen the grant');

    // old access still valid (in-flight requests), new access valid
    const runNew = { ...run, access_token: t1.access_token };
    assert.equal((await h.forward(run, { method: 'GET', path: '/api/claude_code/policy_limits' })).status, 200);
    assert.equal((await h.forward(runNew, { method: 'GET', path: '/api/claude_code/policy_limits' })).status, 200);

    // replay inside race window: invalid_grant but the winner is not revoked
    const dup = await refreshVia('root', run.refresh_token);
    assert.equal(dup.status, 400);
    assert.equal(json(dup).error, 'invalid_grant');
    assert.equal((await h.forward(runNew, { method: 'GET', path: '/api/claude_code/policy_limits' })).status, 200);

    // second rotation through the root endpoint
    const r2 = await refreshVia('root', t1.refresh_token);
    assert.equal(r2.status, 200);
    const t2 = json(r2);

    // replay after the window: session revoked (and all its tokens)
    await sleep(260);
    const replay = await refreshVia('root', run.refresh_token);
    assert.equal(json(replay).error, 'invalid_grant');
    assert.equal((await h.forward({ ...run, access_token: t2.access_token }, { method: 'GET', path: '/api/claude_code/policy_limits' })).status, 401);
    assert.equal(json(await refreshVia('root', t2.refresh_token)).error, 'invalid_grant');
    // the parent control session is unaffected
    assert.equal((await h.api(login.access_token, 'GET', '/api/me')).status, 200);

    // never forwarded to the upstream OAuth service
    assert.equal(h.mock.oauthCalls, oauthBefore);
    for (const rq of h.mock.requests) {
      assert.ok(!rq.body.toString().includes('ccd_ref_'), 'client refresh token never sent upstream');
      assert.ok(!JSON.stringify(rq.headers).includes('ccd_'), 'no gateway token in upstream headers');
    }
  });

  it('separates control and run refresh tokens; validates client_id/grant/content-type', async () => {
    const acct = await h.addAccount({ name: 'p2' });
    const { run, login } = await h.createMember('dave', acct.id);
    // run refresh cannot refresh the control session and vice versa
    assert.equal((await h.api(null, 'POST', '/api/auth/refresh', { refresh_token: run.refresh_token })).status, 401);
    assert.equal(json(await refreshVia('root', login.refresh_token)).error, 'invalid_grant');
    const c = await h.api(null, 'POST', '/api/auth/refresh', { refresh_token: login.refresh_token });
    assert.equal(c.status, 200);
    assert.match(c.body.access_token, /^ccd_acc_/);

    const bad = await httpRequest(h.base, '/v1/oauth/token', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: run.refresh_token, client_id: 'evil' }) });
    assert.equal(json(bad).error, 'invalid_client');
    const form = await httpRequest(h.base, '/v1/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'grant_type=refresh_token' });
    assert.equal(json(form).error, 'invalid_request');
    const big = await httpRequest(h.base, '/v1/oauth/token', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ pad: 'x'.repeat(20_000) }) });
    assert.equal(json(big).error, 'invalid_request');
  });

  it('run-session revocation and logout cascade', async () => {
    const acct = await h.addAccount({ name: 'p3' });
    const { run, login } = await h.createMember('erin', acct.id);
    const run2 = await h.createRun(login.access_token);
    assert.equal((await h.api(login.access_token, 'DELETE', `/api/client/run-sessions/${run.run_id}`)).status, 204);
    assert.equal((await h.api(login.access_token, 'DELETE', `/api/client/run-sessions/${run.run_id}`)).status, 204, 'idempotent');
    assert.equal((await h.forward(run, { method: 'GET', path: '/api/claude_code/settings' })).status, 401);
    assert.equal((await h.forward(run2, { method: 'GET', path: '/api/claude_code/settings' })).status, 200);
    // another user's run cannot be revoked
    const other = await h.createMember('frank', acct.id);
    assert.equal((await h.api(login.access_token, 'DELETE', `/api/client/run-sessions/${other.run.session_id}`)).status, 404);
    // logout revokes control + children
    assert.equal((await h.api(login.access_token, 'POST', '/api/auth/logout')).status, 204);
    assert.equal((await h.forward(run2, { method: 'GET', path: '/api/claude_code/settings' })).status, 401);
    assert.equal((await h.api(login.access_token, 'GET', '/api/me')).status, 401);
    // bootstrap tokens are single use
    const u = await h.api(h.adminToken, 'POST', '/api/admin/users', { username: 'gina' });
    await h.api(h.adminToken, 'PUT', `/api/admin/users/${u.body.id}/upstream-bindings`, { bindings: [{ upstream_account_id: acct.id }] });
    const t = await h.api(h.adminToken, 'POST', `/api/admin/users/${u.body.id}/bootstrap-tokens`, {});
    assert.equal((await h.api(null, 'POST', '/api/auth/login', { bootstrap_token: t.body.bootstrap_token, installation_id: 'install-gina-01' })).status, 200);
    assert.equal((await h.api(null, 'POST', '/api/auth/login', { bootstrap_token: t.body.bootstrap_token, installation_id: 'install-gina-01' })).status, 401);
    // admin session listing never leaks tokens
    const sess = await h.api(h.adminToken, 'GET', `/api/admin/users/${u.body.id}/sessions`);
    assert.equal(sess.body.items.length, 1);
    assert.ok(!JSON.stringify(sess.body).match(/token|hash/));
  });

  it('password login with async scrypt', async () => {
    const acct = await h.addAccount({ name: 'p4' });
    const u = await h.api(h.adminToken, 'POST', '/api/admin/users', { username: 'hank', password: 'correct horse battery' });
    await h.api(h.adminToken, 'PUT', `/api/admin/users/${u.body.id}/upstream-bindings`, { bindings: [{ upstream_account_id: acct.id }] });
    assert.equal((await h.api(null, 'POST', '/api/auth/login', { username: 'hank', password: 'wrong password', installation_id: 'install-hank-01' })).status, 401);
    const ok = await h.api(null, 'POST', '/api/auth/login', { username: 'hank', password: 'correct horse battery', installation_id: 'install-hank-01' });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.user.has_password, true);
    // disabling the user blocks everything immediately
    await h.api(h.adminToken, 'PATCH', `/api/admin/users/${u.body.id}`, { status: 'disabled' });
    assert.equal((await h.api(ok.body.access_token, 'GET', '/api/me')).status, 401);
  });
});

describe('managed routes, capabilities and normalization through the gateway', () => {
  let h: Harness;
  before(async () => {
    h = await startHarness();
  });
  after(async () => h.close());

  it('routes profile/settings/policy/mcp/telemetry and rejects everything else', async () => {
    // telemetry defaults to sink_200; this account explicitly forwards it
    const acct = await h.addAccount({ name: 'r', egress_profile: { telemetry: 'forward' } });
    const { run, login } = await h.createMember('ivan', acct.id);
    const profile = await h.forward(run, { method: 'GET', path: '/api/oauth/profile' });
    assert.equal(profile.status, 200);
    assert.equal(json(profile).account.uuid, UPSTREAM_PROFILE.account.uuid);
    assert.ok(!profile.body.toString().includes('upstream-'), 'profile response carries no tokens');
    const n0 = h.mock.requests.length;
    await h.forward(run, { method: 'GET', path: '/api/oauth/profile' });
    assert.ok(h.mock.requests.length - n0 <= 1, 'profile is cached (TTL)');

    assert.deepEqual(json(await h.forward(run, { method: 'GET', path: '/api/claude_code/settings' })).settings, {});
    assert.equal(h.mock.requests.at(-1)?.headers.authorization, 'Bearer upstream-access-initial-r');
    assert.equal((await h.forward(run, { method: 'GET', path: '/api/claude_code/policy_limits' })).status, 200);
    const mcp = await h.forward(run, { method: 'GET', path: '/v1/mcp_servers?limit=1000&include_additional_installs=true&limit=5' });
    assert.equal(json(mcp).query, 'limit=1000&include_additional_installs=true&limit=5', 'query preserved verbatim');

    const proxy = await h.forward(run, { host: 'mcp-proxy.anthropic.com', path: '/v1/mcp/srv_1', body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' });
    assert.equal(proxy.status, 200);
    assert.equal(proxy.headers['mcp-session-id'], 'mcp-1');
    assert.equal(proxy.headers['cache-control'], 'no-cache, no-transform');
    const mcpUp = h.mock.requests.at(-1)!;
    assert.equal(mcpUp.host, 'mcp-proxy.anthropic.com');
    assert.equal(mcpUp.headers.authorization, 'Bearer upstream-access-initial-r');

    const tel = await h.forward(run, { host: 'telemetry.example.test', path: '/telemetry/v1/events', body: '{}' });
    assert.equal(tel.status, 202);
    assert.equal(h.mock.requests.at(-1)!.headers.authorization, undefined, 'no upstream credential to telemetry');

    // MCP proxy content containing "usage" is never metered
    const ivanId = (await h.api(login.access_token, 'GET', '/api/me')).body.user.id;
    const cnt = h.app.services.db.prepare('SELECT COUNT(*) AS n FROM usage_records WHERE user_id=?').get(ivanId) as { n: number };
    assert.equal(cnt.n, 0);

    const expectErr = async (p: Promise<HttpResult>, status: number, type?: string) => {
      const r = await p;
      assert.equal(r.status, status);
      if (type) assert.equal(json(r).error.type, type);
    };
    assert.equal((await h.forward(run, { method: 'GET', path: '/v1/models' })).status, 200);
    await expectErr(h.forward(run, { method: 'GET', path: '/v1/unknown' }), 404, 'not_found_error');
    await expectErr(h.forward(run, { method: 'GET', path: '/v1/messages' }), 405);
    await expectErr(h.forward(run, { host: 'evil.example.com', method: 'GET', path: '/x' }), 404);
    await expectErr(h.forward(run, { host: 'mcp-proxy.anthropic.com', path: '/v1/mcp/../../admin', body: '{}' }), 400);
    await expectErr(h.forward(run, { headers: { 'x-ccdist-protocol': '2' }, body: messagesBody() }), 400);
    await expectErr(h.forward({ ...run, run_id: '00000000-0000-4000-8000-000000000000' }, { body: messagesBody() }), 403, 'permission_error');
    await expectErr(h.forward({ ...run, context_version: 9 }, { body: messagesBody() }), 409);
    await expectErr(h.forward({ ...run, access_token: login.access_token }, { body: messagesBody() }), 403, 'permission_error');
    await expectErr(h.forward({ ...run, access_token: 'ccd_acc_' + 'x'.repeat(43) }, { body: messagesBody() }), 401, 'authentication_error');
    await expectErr(h.forward(run, { body: 'not json' }), 400, 'invalid_request_error');
    await expectErr(h.forward(run, { body: messagesBody({ maxTokens: 10_000_000 }) }), 400);

    // sink_200 telemetry via profile
    await h.api(h.adminToken, 'PATCH', `/api/admin/upstream-accounts/${acct.id}`, { egress_profile: { telemetry: 'sink_200' } });
    const before = h.mock.requests.length;
    const sink = await h.forward(run, { host: 'telemetry.example.test', path: '/telemetry/v1/events', body: '{"a":1}' });
    assert.equal(sink.status, 200);
    assert.deepEqual(json(sink), {});
    assert.equal(h.mock.requests.length, before, 'sink_200 never contacts upstream');
  });

  it('api_key accounts: x-api-key only to the API host; account features unsupported', async () => {
    const acct = await h.addAccount({ name: 'k', auth_type: 'api_key' });
    assert.equal(acct.capabilities.nativeProfile, false);
    assert.equal(acct.secret_hint, '…0000');
    assert.ok(!JSON.stringify(acct).includes('sk-ant-api03'));
    const { run } = await h.createMember('judy', acct.id);
    assert.equal(run.scope, 'user:inference user:profile', 'no MCP scope without MCP capability');
    assert.equal(run.account_context.account_uuid, null);
    const r = await h.forward(run, { body: messagesBody(), headers: { 'x-test-scenario': 'json' } });
    assert.equal(r.status, 200);
    const up = h.mock.messagesRequests().at(-1)!;
    assert.equal(up.headers['x-api-key'], 'sk-ant-api03-test-k-0000');
    assert.equal(up.headers.authorization, undefined);
    const prof = await h.forward(run, { method: 'GET', path: '/api/oauth/profile' });
    assert.equal(prof.status, 409);
    const bad = await h.api(h.adminToken, 'POST', '/api/admin/upstream-accounts', { name: 'k2', auth_type: 'api_key', credential: { api_key: 'sk-ant-xxxxxxxxxx' }, capabilities: { nativeProfile: true } });
    assert.equal(bad.status, 400);
    const rw = await h.api(h.adminToken, 'POST', '/api/admin/upstream-accounts', { name: 'k3', auth_type: 'api_key', credential: { api_key: 'sk-ant-xxxxxxxxxx' }, egress_profile: { body: { billingHeader: 'rewrite_authorized' } } });
    assert.equal(rw.status, 400, 'rewrite_authorized fails closed');
  });

  it('passthrough vs normalize: headers/metadata rewritten only when configured; billing/cch preserved', async () => {
    const pass = await h.addAccount({ name: 'n-pass' });
    const norm = await h.addAccount({
      name: 'n-norm',
      egress_profile: {
        id: 'norm-v1',
        mode: 'normalize',
        headers: { sdkIdentity: 'gateway', correlation: 'pseudonymize', requestClass: 'drop', betaRequired: ['context-1m-2025-08-07'] },
        body: { metadataIdentity: 'service_owned', billingHeader: 'preserve' },
      },
    });
    const P = await h.createMember('kate', pass.id);
    const N = await h.createMember('leo', norm.id);
    const body = messagesBody({ accountUuid: ACCOUNT_UUID });

    await h.forward(P.run, { body, headers: ccHeaders });
    const upP = h.mock.messagesRequests().at(-1)!;
    assert.ok(upP.body.equals(Buffer.from(body)));
    assert.equal(upP.headers['user-agent'], ccHeaders['user-agent']);
    assert.equal(upP.headers['x-claude-code-session-id'], CC_SESSION_ID);

    await h.forward(N.run, { body, headers: ccHeaders });
    const upN1 = h.mock.messagesRequests().at(-1)!;
    await h.forward(N.run, { body, headers: ccHeaders });
    const upN2 = h.mock.messagesRequests().at(-1)!;
    const text = upN1.body.toString('utf8');
    assert.ok(text.includes(JSON.stringify(BILLING_LINE)), 'billing header block untouched');
    assert.ok(text.includes('cch=1f2e3'));
    assert.ok(text.includes('"big": 12345678901234567890'));
    const uid = JSON.parse(JSON.parse(text).metadata.user_id);
    assert.equal(uid.device_id, N.run.device_id, 'service-owned device id');
    assert.equal(uid.account_uuid, ACCOUNT_UUID);
    assert.notEqual(uid.session_id, CC_SESSION_ID);
    assert.equal(upN1.headers['x-claude-code-session-id'], uid.session_id, 'header and body session ids stay consistent');
    assert.equal(upN2.headers['x-claude-code-session-id'], uid.session_id, 'stable mapping across requests');
    assert.equal(upN1.headers['x-claude-code-prompt-id'], 'prompt-1');
    assert.match(String(upN1.headers['user-agent']), /^ccdist-gateway\//);
    assert.equal(upN1.headers['x-stainless-package-version'], undefined);
    assert.equal(upN1.headers['x-claude-code-request-class'], undefined);
    assert.ok(String(upN1.headers['anthropic-beta']).endsWith('context-1m-2025-08-07'));
    assert.notEqual(upN1.headers['x-client-request-id'], 'req-client-0001');
    assert.equal(Number(upN1.headers['content-length']), upN1.body.length);
    const mapped = h.app.services.db.prepare('SELECT source_hash, mapped_value FROM identity_mappings').all() as { source_hash: string; mapped_value: string }[];
    assert.ok(mapped.every((m) => /^[0-9a-f]{64}$/.test(m.source_hash) && m.source_hash !== CC_SESSION_ID));

    // reject_if_rewrite_needed blocks the request instead of touching billing attribution
    await h.api(h.adminToken, 'PATCH', `/api/admin/upstream-accounts/${norm.id}`, {
      egress_profile: { mode: 'normalize', body: { metadataIdentity: 'service_owned', billingHeader: 'reject_if_rewrite_needed' } },
    });
    const rej = await h.forward(N.run, { body, headers: ccHeaders });
    assert.equal(rej.status, 409);
    const summary = await h.api(h.adminToken, 'GET', `/api/admin/upstream-accounts/${norm.id}`);
    assert.equal(summary.body.egress_profile.version, 2, 'profile changes bump the version');
  });

  it('zero buffering: the first SSE chunk reaches the client before upstream finishes', async () => {
    const acct = await h.addAccount({ name: 'z' });
    const { run } = await h.createMember('mona', acct.id);
    h.mock.armHold();
    let firstAt = 0;
    let releasedAt = 0;
    const p = h.forward(run, {
      body: messagesBody(),
      headers: { 'x-test-scenario': 'hold' },
      onFirstChunk: () => {
        firstAt = Date.now();
      },
    });
    await h.mock.heldStarted;
    // wait until the client has the message_start bytes while upstream is still open
    for (let i = 0; i < 200 && firstAt === 0; i++) await sleep(5);
    assert.ok(firstAt > 0, 'first chunk delivered while upstream still streaming');
    // checkpoint persisted before finalization
    const r0 = h.app.services.db.prepare("SELECT * FROM usage_records WHERE status='in_progress' AND user_id=(SELECT id FROM users WHERE username='mona')").get() as any;
    for (let i = 0; i < 100 && (record(h, r0.attempt_id)?.input_tokens ?? null) === null; i++) await sleep(5);
    assert.equal(record(h, r0.attempt_id)?.input_tokens, 2, 'checkpoint written mid-stream');
    assert.equal(record(h, r0.attempt_id)?.usage_state, 'partial');
    releasedAt = Date.now();
    h.mock.releaseHolds();
    const r = await p;
    assert.ok(firstAt < releasedAt);
    assert.ok(r.body.equals(Buffer.from(fullSse('msg_hold'))));
    const rec = await waitFinal(h, String(r.headers['x-ccdist-attempt-id']));
    assert.equal(rec.status, 'completed');
    assert.equal(rec.input_tokens! + rec.output_tokens! + rec.cache_creation_input_tokens! + rec.cache_read_input_tokens!, 15430);
  });

  it('compressed SSE is forwarded untouched while the side copy is inflated and parsed', async () => {
    const acct = await h.addAccount({ name: 'gz' });
    const { run } = await h.createMember('nina', acct.id);
    const r = await h.forward(run, { body: messagesBody(), headers: { 'x-test-scenario': 'gzip' } });
    assert.equal(r.headers['content-encoding'], 'gzip');
    const zlib = await import('node:zlib');
    assert.equal(zlib.gunzipSync(r.body).toString('utf8'), fullSse('msg_gzip'));
    const rec = await waitFinal(h, String(r.headers['x-ccdist-attempt-id']));
    assert.equal(rec.usage_state, 'final');
    assert.equal(rec.status, 'completed');
    assert.equal(rec.upstream_message_id, 'msg_gzip');
  });

  it('readiness and health endpoints', async () => {
    const hz = await h.api(null, 'GET', '/healthz');
    assert.deepEqual(hz.body, { status: 'ok' });
    const rz = await h.api(null, 'GET', '/readyz');
    assert.equal(rz.body.status, 'ready');
    assert.equal(rz.body.schema_version, 1);
    assert.ok(!JSON.stringify(rz.body).includes('pool'), 'no account details');
  });
});
