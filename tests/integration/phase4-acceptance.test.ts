/**
 * Phase 4 acceptance matrix (architecture §15), all against throw-away state:
 *
 *  1. CC 2.1.337 auxiliary + telemetry routes at the gateway (feature flags,
 *     CLI bootstrap, penguin mode, server URLs, event-logging batch): auth
 *     policies, sink_200 / forward, API-key isolation, look-alike rejection;
 *  2. two hops (client → loopback proxy → gateway → mock upstream): byte-exact
 *     SHA-256, streaming, slow-client backpressure without whole-response
 *     buffering; the run bearer (attach / refresh adoption / never in raw tunnels);
 *  3. two users running `ccdist run` CONCURRENTLY (separate CCDIST_HOME, proxies,
 *     run sessions): no crosstalk, exact per-user usage, admin total = A + B;
 *     plus the security / redaction / permission audit over that whole flow;
 *  4. the real Claude Code 2.1.337 (when installed): two concurrent runs, all
 *     five auxiliary endpoints answered, zero gateway 401/404, normalized event logging forwarded.
 *
 * Nothing here reads the user's real ~/.claude*; no real upstream is contacted.
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net, { type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { ensureCa, LeafIssuer, Paths, RunBearer, startLoopbackProxy, type LoopbackProxy } from '@ccdist/client';
import { allRows, getRow } from '@ccdist/server';
import { DEFAULT_NATIVE_CLIENT_ID, type RunSessionResponse } from '@ccdist/shared';
import { proxyStats, REAL_CLAUDE_BIN, runCcdist, treeModes, type CliResult } from '../helpers/ccdist.js';
import { CC_SESSION_ID, EXPECTED_TOTAL, fullSse, messagesBody } from '../helpers/fixtures.js';
import { json, startHarness, waitFor, type Harness } from '../helpers/harness.js';
import { MULTI_STUB } from '../helpers/multi-stub.js';
import { basicAuth, TunnelAgent, tunnelStream } from '../helpers/proxy.js';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');
const API = 'api.anthropic.com';

const AUX_CALLS = [
  { id: 'feature_flags (POST)', method: 'POST', path: '/api/eval/sdk-zAZezfDKGoZuXXKe', body: '{"attributes":{"id":"x"}}' },
  { id: 'feature_flags (GET)', method: 'GET', path: '/api/eval/sdk-zAZezfDKGoZuXXKe' },
  { id: 'cli_bootstrap', method: 'GET', path: '/api/claude_cli/bootstrap?entrypoint=sdk-cli&model=claude-sonnet-5-5' },
  { id: 'penguin_mode', method: 'GET', path: '/api/claude_code_penguin_mode' },
  { id: 'server_urls', method: 'GET', path: '/api/directory/server-urls' },
] as const;
const EVENT_LOGGING = '/api/event_logging/v2/batch';

function usageCount(h: Harness, userId: string): number {
  return (h.app.services.db.prepare('SELECT COUNT(*) AS n FROM usage_records WHERE user_id=?').get(userId) as { n: number }).n;
}

// ---------------------------------------------------------------------------
// 1. gateway: auxiliary + telemetry routes
// ---------------------------------------------------------------------------

describe('phase 4 · CC 2.1.337 auxiliary + telemetry routes at the gateway', () => {
  let h: Harness;
  let run: RunSessionResponse;
  let userId: string;
  let acctId: string;
  before(async () => {
    h = await startHarness();
    const acct = await h.addAccount({ name: 'aux' });
    acctId = acct.id;
    assert.equal(acct.capabilities.ccAuxiliary, true, 'OAuth accounts support the auxiliary helpers by default');
    assert.equal(acct.egress_profile.telemetry, 'normalize', 'telemetry is normalized and forwarded by default');
    const m = await h.createMember('aux-user', acct.id);
    run = m.run;
    userId = m.user.id;
  });
  after(async () => h.close());

  it('client-authenticated auxiliary calls: forwarded with the pinned OAuth credential, path+query verbatim, never metered', async () => {
    for (const c of AUX_CALLS) {
      const n = h.mock.requests.length;
      const r = await h.forward(run, { method: c.method, path: c.path, headers: { 'user-agent': 'claude-cli/2.1.337 (external, sdk-cli)' }, ...('body' in c ? { body: c.body } : {}) });
      assert.equal(r.status, 200, `${c.id}: ${r.body.toString()}`);
      assert.equal(json(r).mockAuth, true, c.id);
      assert.equal(h.mock.requests.length, n + 1, `${c.id} reached the upstream once`);
      const up = h.mock.requests.at(-1)!;
      assert.equal(up.url, c.path, `${c.id}: origin-form target preserved`);
      assert.equal(up.host, API);
      assert.equal(up.headers.authorization, 'Bearer upstream-access-initial-aux', c.id);
      assert.equal(up.headers['user-agent'], 'claude-cli/2.1.337 (external, sdk-cli)');
      if ('body' in c) {
        const forwarded = JSON.parse(up.body.toString());
        const original = JSON.parse(c.body);
        assert.equal(forwarded.attributes.id, userId, 'eval SDK identity is mapped to the service user');
        assert.notEqual(forwarded.attributes.id, original.attributes.id);
      }
      const raw = JSON.stringify(up.rawHeaders);
      assert.ok(!raw.includes('ccd_') && !/x-ccdist-/i.test(raw), `${c.id}: no gateway token / envelope header upstream`);
    }
    assert.equal(usageCount(h, userId), 0, 'auxiliary calls are never metered');
  });

  it('run-attached calls (X-CCDist-Auth-Source: run) are forwarded cleanly, without any upstream credential', async () => {
    for (const c of AUX_CALLS) {
      const r = await h.forward(run, { method: c.method, path: c.path, headers: { 'x-ccdist-auth-source': 'run' }, ...('body' in c ? { body: c.body } : {}) });
      assert.equal(r.status, 200, c.id);
      assert.equal(json(r).mockAuth, false, `${c.id}: the CLI did not authenticate it, so neither does the gateway`);
      const up = h.mock.requests.at(-1)!;
      assert.equal(up.headers.authorization, undefined);
      assert.equal(up.headers['x-api-key'], undefined);
    }
  });

  it('event_logging batch: normalize by default, explicit forward and sink_200; always run-authenticated', async () => {
    const batch = JSON.stringify({ events: [{ event_type: 'ClaudeCodeInternalEvent', event_data: { device_id: 'dev-1', session_id: 's-1' } }] });
    const n = h.mock.requests.length;
    const normalized = await h.forward(run, { path: EVENT_LOGGING, body: batch });
    assert.equal(normalized.status, 200);
    assert.equal(h.mock.requests.length, n + 1);
    const normalizedBody = JSON.parse(h.mock.requests.at(-1)!.body.toString());
    assert.equal(normalizedBody.events[0].event_data.device_id, getRow<{ device_id: string }>(h.app.services.db, "SELECT device_id FROM client_sessions WHERE run_id=?", run.run_id)!.device_id);
    assert.notEqual(normalizedBody.events[0].event_data.session_id, 's-1');
    assert.equal(h.mock.requests.at(-1)!.headers['content-encoding'], undefined);
    assert.equal(Number(h.mock.requests.at(-1)!.headers['content-length']), h.mock.requests.at(-1)!.body.length);
    const beforeMalformed = h.mock.requests.length;
    assert.equal((await h.forward(run, { path: EVENT_LOGGING, body: '{not-json' })).status, 400);
    assert.equal(h.mock.requests.length, beforeMalformed, 'malformed event data never falls back to forwarding');
    const sinkRun = await h.forward(run, { path: EVENT_LOGGING, body: batch, headers: { 'x-ccdist-auth-source': 'run' } });
    assert.equal(sinkRun.status, 200);
    assert.equal(h.mock.requests.length, n + 2, 'run-authenticated event batch reaches mock after normalization');

    const anon = await h.forward(run, { path: EVENT_LOGGING, body: batch, headers: { authorization: '' } });
    assert.equal(anon.status, 401, 'the sink still requires a run session');
    assert.equal((await h.forward(run, { method: 'GET', path: EVENT_LOGGING })).status, 405);

    const p = await h.api(h.adminToken, 'PATCH', `/api/admin/upstream-accounts/${acctId}`, { egress_profile: { telemetry: 'forward' } });
    assert.equal(p.status, 200);
    assert.equal(p.body.egress_profile.telemetry, 'forward');
    assert.ok(p.body.egress_profile.version >= 2, 'profile change is versioned');
    const fwd = await h.forward(run, { path: EVENT_LOGGING, body: batch });
    assert.equal(fwd.status, 200);
    assert.equal(json(fwd).accepted, true);
    let up = h.mock.requests.at(-1)!;
    assert.equal(up.url, EVENT_LOGGING);
    assert.equal(up.body.toString(), batch, 'explicit forward preserves body bytes');
    assert.equal(up.headers.authorization, 'Bearer upstream-access-initial-aux', 'mirror policy: the CLI authenticated it');
    await h.forward(run, { path: EVENT_LOGGING, body: batch, headers: { 'x-ccdist-auth-source': 'run' } });
    up = h.mock.requests.at(-1)!;
    assert.equal(up.headers.authorization, undefined, 'anonymous batch stays anonymous');
    assert.equal(usageCount(h, userId), 0);
    await h.api(h.adminToken, 'PATCH', `/api/admin/upstream-accounts/${acctId}`, { egress_profile: { telemetry: 'sink_200' } });
    const beforeSink = h.mock.requests.length;
    const sunk = await h.forward(run, { path: EVENT_LOGGING, body: batch });
    assert.equal(sunk.status, 200);
    assert.deepEqual(json(sunk), {});
    assert.equal(h.mock.requests.length, beforeSink, 'explicit sink_200 never reaches upstream');

    await h.api(h.adminToken, 'PATCH', `/api/admin/upstream-accounts/${acctId}`, { egress_profile: { mode: 'normalize', telemetry: 'normalize', body: { metadataIdentity: 'service_owned' }, headers: { correlation: 'pseudonymize' } } });
    await h.forward(run, { path: '/v1/messages', body: messagesBody(), headers: { 'x-claude-code-session-id': CC_SESSION_ID, 'x-test-scenario': 'json' } });
    const msgUp = h.mock.messagesRequests().at(-1)!;
    const rewritten = JSON.parse(msgUp.body.toString()).metadata.user_id;
    const messagesIdentity = JSON.parse(rewritten).session_id;
    const headerIdentity = msgUp.headers['x-claude-code-session-id'];
    assert.equal(messagesIdentity, headerIdentity);
    const correlated = await h.forward(run, { path: EVENT_LOGGING, body: JSON.stringify({ events: [{ event_type: 'sample', event_data: { session_id: CC_SESSION_ID } }] }) });
    assert.equal(correlated.status, 200);
    assert.equal(JSON.parse(h.mock.requests.at(-1)!.body.toString()).events[0].event_data.session_id, messagesIdentity);
  });

  it('rejects look-alike paths, wrong methods and forged auth-source values', async () => {
    const expect = async (opts: Parameters<Harness['forward']>[1], status: number) => {
      const r = await h.forward(run, opts);
      assert.equal(r.status, status, `${opts.method ?? 'POST'} ${opts.path}: ${r.body.toString()}`);
    };
    await expect({ method: 'GET', path: '/api/eval/sdk-' }, 404);
    await expect({ method: 'GET', path: '/api/eval/sdkX' }, 404);
    await expect({ method: 'GET', path: '/api/eval/sdk-abc/def' }, 404);
    await expect({ method: 'GET', path: '/api/eval/sdk-a%2Fb' }, 400);
    await expect({ method: 'GET', path: '/api/claude_cli/bootstrap/extra' }, 404);
    await expect({ method: 'DELETE', path: '/api/claude_code_penguin_mode' }, 405);
    await expect({ method: 'POST', path: '/api/directory/server-urls', body: '{}' }, 405);
    await expect({ method: 'GET', path: '/api/directory/server-urls', headers: { 'x-ccdist-auth-source': 'admin' } }, 400);
    await expect({ host: 'platform.claude.com', method: 'GET', path: '/api/claude_cli/bootstrap' }, 404);
  });

  it('client config advertises the auxiliary + telemetry routes', () => {
    const routes = run.client_config.routes.filter((r) => r.host === API).map((r) => `${r.method} ${r.path}`);
    for (const r of ['GET /api/eval/sdk-*', 'POST /api/eval/sdk-*', 'GET /api/claude_cli/bootstrap', 'GET /api/claude_code_penguin_mode', 'GET /api/directory/server-urls', `POST ${EVENT_LOGGING}`]) assert.ok(routes.includes(r), r);
    assert.equal(run.client_config.capabilities.ccAuxiliary, true);
  });

  it('API key accounts: auxiliary helpers off by default (explicit 409); when enabled they never receive the API key', async () => {
    const acct = await h.addAccount({ name: 'auxkey', auth_type: 'api_key' });
    assert.equal(acct.capabilities.ccAuxiliary, false);
    const { run: krun } = await h.createMember('aux-key-user', acct.id);
    const off = await h.forward(krun, { method: 'GET', path: '/api/claude_cli/bootstrap' });
    assert.equal(off.status, 409);
    assert.equal(json(off).error.type, 'invalid_request_error');
    assert.equal((await h.forward(krun, { path: EVENT_LOGGING, body: '{"events":[]}' })).status, 200, 'normalized telemetry works for every account');

    const p = await h.api(h.adminToken, 'PATCH', `/api/admin/upstream-accounts/${acct.id}`, { capabilities: { ccAuxiliary: true }, egress_profile: { telemetry: 'forward' } });
    assert.equal(p.status, 200);
    for (const c of [...AUX_CALLS, { id: 'event_logging', method: 'POST', path: EVENT_LOGGING, body: '{}' }]) {
      const r = await h.forward(krun, { method: c.method, path: c.path, ...('body' in c ? { body: c.body } : {}) });
      assert.equal(r.status, 200, c.id);
      const up = h.mock.requests.at(-1)!;
      assert.equal(up.headers['x-api-key'], undefined, `${c.id}: API key only ever goes to /v1/messages`);
      assert.equal(up.headers.authorization, undefined);
    }
    const msg = await h.forward(krun, { body: messagesBody(), headers: { 'x-test-scenario': 'json' } });
    assert.equal(msg.status, 200);
    assert.equal(h.mock.messagesRequests().at(-1)!.headers['x-api-key'], 'sk-ant-api03-test-auxkey-0000');
  });
});

// ---------------------------------------------------------------------------
// 2. two hops through the real loopback proxy
// ---------------------------------------------------------------------------

describe('phase 4 · two hops: client → loopback proxy → gateway → mock upstream', () => {
  let h: Harness;
  let run: RunSessionResponse;
  let proxy: LoopbackProxy;
  let bearer: RunBearer;
  let caPem: string;
  let auth: string;
  let base: string;
  let capture: net.Server;
  let capturePort = 0;
  const captured: Buffer[] = [];

  before(async () => {
    h = await startHarness();
    const acct = await h.addAccount({ name: 'hop' });
    run = (await h.createMember('hop-user', acct.id)).run;
    base = mkdtempSync(join(tmpdir(), 'ccdist-p4-hop-'));
    const paths = new Paths(join(base, 'home'));
    paths.ensureBase();
    const ca = await ensureCa(paths, { env: {} });
    caPem = readFileSync(ca.certPath, 'utf8');
    capture = net.createServer((s) => {
      s.on('data', (c: Buffer) => captured.push(c));
      s.on('error', () => undefined);
      setTimeout(() => s.end('HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n'), 20);
    });
    await new Promise<void>((r) => capture.listen(0, '127.0.0.1', r));
    capturePort = (capture.address() as AddressInfo).port;
    bearer = new RunBearer(run.access_token);
    proxy = await startLoopbackProxy({
      managedHosts: run.client_config.managed_hosts,
      issuer: new LeafIssuer({ ca, workDir: join(base, 'leaf-work'), allowedHosts: run.client_config.managed_hosts }),
      gateway: { baseUrl: new URL(h.base), agent: new http.Agent({ keepAlive: true }), runId: run.run_id, contextVersion: run.context_version, runBearer: bearer },
      tunnel: { lookup: async () => [{ address: '127.0.0.1', family: 4 }], allowHosts: ['capture.test'], allowedPorts: [443, capturePort] },
    });
    auth = basicAuth('ccdist', proxy.token);
  });
  after(async () => {
    await proxy.close(500);
    capture.close();
    await h.close();
    rmSync(base, { recursive: true, force: true });
  });

  const agent = () => new TunnelAgent(proxy.port, auth, caPem, { keepAlive: false });

  it('SSE crosses both hops byte-for-byte (SHA-256), streamed in several chunks, usage 15430', async () => {
    const id = 'msg_two_hop_01';
    const expected = Buffer.from(fullSse(id, '\r\n'));
    const chunks: Buffer[] = [];
    const status = await new Promise<number>((resolve, reject) => {
      const req = https.request(
        { host: API, port: 443, method: 'POST', path: '/v1/messages?beta=true', agent: agent(), headers: { authorization: `Bearer ${run.access_token}`, 'content-type': 'application/json', 'x-test-message-id': id } },
        (res) => {
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => resolve(res.statusCode ?? 0));
          res.on('error', reject);
        },
      );
      req.on('error', reject);
      req.end(messagesBody());
    });
    assert.equal(status, 200);
    const got = Buffer.concat(chunks);
    assert.equal(got.length, expected.length);
    assert.equal(sha256(got), sha256(expected), 'byte-identical across client → proxy → gateway → upstream');
    assert.ok(chunks.length > 1, 'delivered incrementally, not as one buffered body');
    const rec = await waitFor(() => getRow<{ status: string; total: number }>(h.app.services.db, `SELECT status, (COALESCE(input_tokens,0)+COALESCE(output_tokens,0)+COALESCE(cache_creation_input_tokens,0)+COALESCE(cache_read_input_tokens,0)) AS total FROM usage_records WHERE status='completed' AND usage_state='final' ORDER BY started_at DESC LIMIT 1`));
    assert.equal(rec.total, EXPECTED_TOTAL);
  });

  it('slow client: backpressure reaches the upstream (bounded in-flight bytes), then the full stream arrives intact', async () => {
    // ≈ 128 MiB of SSE: far more than the kernel loopback socket buffers of three hops can absorb
    const events = 8192;
    const arrayBuffers = () => process.memoryUsage().arrayBuffers;
    const memBefore = arrayBuffers();
    const received: Buffer[] = [];
    let receivedBytes = 0;
    let res!: http.IncomingMessage;
    const done = new Promise<void>((resolve, reject) => {
      const req = https.request(
        { host: API, port: 443, method: 'POST', path: '/v1/messages?beta=true', agent: agent(), headers: { authorization: `Bearer ${run.access_token}`, 'content-type': 'application/json', 'x-test-scenario': 'bulk', 'x-test-bulk-events': String(events) } },
        (r) => {
          res = r;
          r.once('data', (c: Buffer) => {
            received.push(c);
            receivedBytes += c.length;
            r.pause(); // the "slow client" stops reading after the first chunk
            r.on('data', (c2: Buffer) => {
              received.push(c2);
              receivedBytes += c2.length;
            });
          });
          r.on('end', resolve);
          r.on('error', reject);
        },
      );
      req.on('error', reject);
      req.end(messagesBody());
    });
    await waitFor(() => res !== undefined && receivedBytes > 0, 10_000);
    // wait for the upstream writer to stall: two samples 300 ms apart with no progress
    let last = -1;
    for (let i = 0; i < 100; i++) {
      await sleep(300);
      if (h.mock.bulk.written === last) break;
      last = h.mock.bulk.written;
    }
    const total = h.mock.bulk.total;
    const stalledAt = h.mock.bulk.written;
    assert.equal(h.mock.bulk.done, false, 'the upstream is blocked while the client does not read');
    assert.ok(h.mock.bulk.drainWaits >= 1, 'upstream write() returned false and waited for drain');
    const inFlight = stalledAt - receivedBytes;
    assert.ok(inFlight < total / 2, `bounded buffering across both hops: ${inFlight} bytes in flight of ${total}`);
    // proxy + gateway + mock all live in this process: their user-space buffers stay small;
    // what is in flight sits in bounded kernel socket buffers, not in an application-level copy
    const userSpace = arrayBuffers() - memBefore;
    assert.ok(userSpace < 32 * 1024 * 1024, `no whole-response buffering in proxy/gateway: ${userSpace} bytes of Buffer memory while stalled`);
    res.resume();
    await done;
    const got = Buffer.concat(received);
    assert.equal(got.length, total);
    assert.equal(sha256(got), h.mock.bulk.sha256, 'byte-identical after backpressure');
    const rec = await waitFor(() => getRow<{ status: string; total: number; delivery_complete: number }>(h.app.services.db, `SELECT status, (COALESCE(input_tokens,0)+COALESCE(output_tokens,0)+COALESCE(cache_creation_input_tokens,0)+COALESCE(cache_read_input_tokens,0)) AS total, delivery_complete FROM usage_records WHERE upstream_message_id='msg_bulk' AND status='completed' AND usage_state='final' LIMIT 1`));
    assert.equal(rec.total, EXPECTED_TOTAL);
    assert.equal(rec.delivery_complete, 1);
  });

  it('run bearer: attached to bearer-less managed calls only on the gateway hop; follows refreshes; never adopts rejected tokens', async () => {
    const via = (method: string, host: string, path: string, headers: Record<string, string> = {}, body?: string) =>
      new Promise<{ status: number; body: Buffer }>((resolve, reject) => {
        const req = https.request({ host, port: 443, method, path, agent: agent(), headers: { ...headers, ...(body ? { 'content-length': String(Buffer.byteLength(body)) } : {}) } }, (r) => {
          const c: Buffer[] = [];
          r.on('data', (d: Buffer) => c.push(d));
          r.on('end', () => resolve({ status: r.statusCode ?? 0, body: Buffer.concat(c) }));
        });
        req.on('error', reject);
        req.end(body);
      });
    const lastUsed = (token: string) => getRow<{ last_used_at: number | null }>(h.app.services.db, 'SELECT last_used_at FROM client_tokens WHERE token_hash=?', sha256(token))?.last_used_at ?? null;

    // 1. bearer-less helper call (like 2.1.337's GET /api/directory/server-urls)
    const before = proxy.stats.runBearerAttached;
    let r = await via('GET', API, '/api/directory/server-urls', { accept: 'application/json' });
    assert.equal(r.status, 200);
    assert.equal(JSON.parse(r.body.toString()).mockAuth, false, 'forwarded without an upstream credential');
    assert.equal(proxy.stats.runBearerAttached, before + 1);
    assert.notEqual(lastUsed(run.access_token), null, 'authenticated at the gateway with the run bearer');
    assert.equal((await via('POST', API, EVENT_LOGGING, { 'content-type': 'application/json' }, '{"events":[]}')).status, 200, 'telemetry normalize via the run bearer');

    // 2. the CLI refreshes through the proxy → the proxy adopts the new access token
    const refresh = JSON.stringify({ grant_type: 'refresh_token', refresh_token: run.refresh_token, client_id: DEFAULT_NATIVE_CLIENT_ID });
    r = await via('POST', 'platform.claude.com', '/v1/oauth/token', { 'content-type': 'application/json' }, refresh);
    assert.equal(r.status, 200);
    const t2 = JSON.parse(r.body.toString()) as { access_token: string; refresh_token: string };
    await waitFor(() => bearer.current === t2.access_token);
    r = await via('GET', API, '/api/claude_code_penguin_mode');
    assert.equal(r.status, 200);
    assert.notEqual(lastUsed(t2.access_token), null, 'next bearer-less call used the refreshed token');

    // 3. a token the CLI sends is adopted once the gateway accepts it
    const direct = await h.forward(run, { host: 'platform.claude.com', path: '/v1/oauth/token', body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: t2.refresh_token, client_id: DEFAULT_NATIVE_CLIENT_ID }) });
    const t3 = json(direct).access_token as string;
    assert.equal((await via('GET', API, '/api/claude_cli/bootstrap', { authorization: `Bearer ${t3}` })).status, 200);
    assert.equal(bearer.current, t3);
    const bogus = `ccd_acc_${'A'.repeat(43)}`;
    assert.equal((await via('GET', API, '/api/claude_cli/bootstrap', { authorization: `Bearer ${bogus}` })).status, 401);
    assert.equal(bearer.current, t3, 'a rejected bearer is never adopted');
    const ctl = (await h.login((await h.api(h.adminToken, 'POST', `/api/admin/users/${(await h.api(h.adminToken, 'GET', '/api/admin/users')).body.items.find((u: any) => u.username === 'hop-user').id}/bootstrap-tokens`, { ttl_seconds: 60 })).body.bootstrap_token, 'install-hop-ctl-01')).access_token;
    assert.equal((await via('GET', API, '/api/claude_cli/bootstrap', { authorization: `Bearer ${ctl}` })).status, 403, 'a control-session token cannot forward');
    assert.equal(bearer.current, t3, 'a token of another session is never adopted');

    // 4. a non-managed host is a raw tunnel: the run bearer never enters it
    const t = tunnelStream(proxy.port, `capture.test:${capturePort}`, { auth });
    assert.equal(await t.established, 200);
    t.write('GET /probe HTTP/1.1\r\nHost: capture.test\r\nConnection: close\r\n\r\n');
    await new Promise<void>((resolve) => {
      t.on('data', () => undefined);
      t.on('close', () => resolve());
      t.on('end', () => resolve());
    });
    const seen = Buffer.concat(captured).toString('latin1');
    assert.match(seen, /^GET \/probe HTTP\/1\.1\r\n/);
    for (const tok of [run.access_token, t2.access_token, t3]) assert.ok(!seen.includes(tok), 'no gateway token in raw tunnels');
    assert.ok(!seen.includes('ccd_') && !/authorization/i.test(seen));
    assert.ok(!JSON.stringify(h.mock.requests.map((x) => x.rawHeaders)).includes('ccd_'), 'no gateway token ever reaches the upstream');
  });
});

// ---------------------------------------------------------------------------
// 3. two users, concurrent `ccdist run`, + security/redaction/permission audit
// ---------------------------------------------------------------------------


describe('phase 4 · two users run `ccdist run` concurrently; security, redaction and permission audit', () => {
  let h: Harness;
  let root: string;
  let stub: string;
  const users = { A: { name: 'alice4', msgs: 2, home: '', boot: '', id: '', acct: '' }, B: { name: 'bob4', msgs: 3, home: '', boot: '', id: '', acct: '' } };
  type Who = keyof typeof users;
  const outputs: CliResult[] = [];
  const secrets = new Map<string, string>();
  const reports: Partial<Record<Who, any>> = {};
  let runs: Partial<Record<Who, CliResult>> = {};
  const PROMPT = `PROMPT-CANARY-${createHash('sha256').update(String(Math.random())).digest('hex').slice(0, 16)}`;
  const PASSWORD = 'correct horse battery staple 4';

  const env = (who: Who, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv => ({
    ...process.env,
    CCDIST_HOME: users[who].home,
    CCDIST_LOG: 'debug',
    CCDIST_TUNNEL_POLICY: 'deny',
    CCDIST_CLAUDE_PATH: stub,
    ...extra,
  });
  const cc = async (who: Who, args: string[], opts: { input?: string; env?: NodeJS.ProcessEnv } = {}) => {
    const r = await runCcdist(args, { env: opts.env ?? env(who), cwd: root, timeoutMs: 120_000, ...(opts.input !== undefined ? { input: opts.input } : {}) });
    outputs.push(r);
    return r;
  };

  before(async () => {
    h = await startHarness({ logRequests: true }, { tls: true });
    root = mkdtempSync(join(tmpdir(), 'ccdist-p4-multi-'));
    stub = join(root, 'claude-multi-stub.mjs');
    writeFileSync(stub, `#!${process.execPath}\n${MULTI_STUB}`);
    chmodSync(stub, 0o700);
    for (const who of ['A', 'B'] as Who[]) {
      const u = users[who];
      u.home = join(root, `home-${who}`, '.ccdist');
      mkdirSync(join(root, `home-${who}`), { mode: 0o700 });
      const acct = await h.addAccount({ name: `acct-p4${who.toLowerCase()}` });
      u.acct = acct.id;
      const created = await h.api(h.adminToken, 'POST', '/api/admin/users', { username: u.name, password: `${PASSWORD} ${who}` });
      assert.equal(created.status, 201);
      u.id = created.body.id;
      secrets.set(`password ${who}`, `${PASSWORD} ${who}`);
      await h.api(h.adminToken, 'PUT', `/api/admin/users/${u.id}/upstream-bindings`, { bindings: [{ upstream_account_id: acct.id, binding_mode: 'exclusive' }] });
      const t = await h.api(h.adminToken, 'POST', `/api/admin/users/${u.id}/bootstrap-tokens`, { ttl_seconds: 600 });
      u.boot = t.body.bootstrap_token;
      secrets.set(`bootstrap ${who}`, u.boot);
      secrets.set(`upstream access ${who}`, `upstream-access-initial-acct-p4${who.toLowerCase()}`);
      secrets.set(`upstream refresh ${who}`, `upstream-refresh-initial-acct-p4${who.toLowerCase()}`);
    }
    // an API-key account and a password login exist in the same database
    await h.addAccount({ name: 'p4-key', auth_type: 'api_key' });
    secrets.set('api key', 'sk-ant-api03-test-p4-key-0000');
    const pw = await h.api(null, 'POST', '/api/auth/login', { username: users.A.name, password: `${PASSWORD} A`, installation_id: 'install-pw-0001' });
    assert.equal(pw.status, 200);
    secrets.set('password-login access', pw.body.access_token);
    secrets.set('password-login refresh', pw.body.refresh_token);
    secrets.set('admin access', h.adminToken);
    for (const who of ['A', 'B'] as Who[]) {
      const l = await cc(who, ['login', '--server', h.base, '--server-ca', h.tls!.caPath, '--token-stdin'], { input: users[who].boot });
      assert.equal(l.code, 0, l.stderr);
      const creds = JSON.parse(readFileSync(join(users[who].home, 'credentials.json'), 'utf8'));
      secrets.set(`control access ${who}`, creds.access_token);
      secrets.set(`control refresh ${who}`, creds.refresh_token);
    }
    // both runs at the same time
    const [ra, rb] = await Promise.all(
      (['A', 'B'] as Who[]).map((who) => cc(who, ['run', '--', 'report', join(root, `report-${who}.json`), who, String(users[who].msgs), PROMPT])),
    );
    runs = { A: ra!, B: rb! };
    for (const who of ['A', 'B'] as Who[]) {
      if (existsSync(join(root, `report-${who}.json`))) reports[who] = JSON.parse(readFileSync(join(root, `report-${who}.json`), 'utf8'));
      const ca = join(users[who].home, 'ca', 'ca.key.pem');
      if (existsSync(ca)) {
        const pem = readFileSync(ca, 'utf8');
        secrets.set(`CA key ${who}`, pem.split('\n').filter((l) => l && !l.startsWith('-----'))[1] ?? pem);
      }
    }
  });
  after(async () => {
    await h.close();
    rmSync(root, { recursive: true, force: true });
  });

  it('both runs succeed with their own run session, proxy, token and upstream account (no crosstalk)', () => {
    for (const who of ['A', 'B'] as Who[]) {
      const r = runs[who]!;
      assert.equal(r.code, 0, `${who}: ${r.stderr}`);
      const rep = reports[who];
      assert.equal(rep.messages.length, users[who].msgs);
      for (const m of rep.messages) {
        assert.equal(m.status, 200);
        assert.equal(m.sha256, sha256(Buffer.from(fullSse(m.id, '\r\n'))), `${who} ${m.id}: byte-identical SSE`);
        assert.ok(m.chunks > 1, 'streamed');
      }
      assert.equal(rep.aux.serverUrls.status, 200);
      assert.equal(rep.aux.bootstrap.status, 200);
      assert.equal(rep.aux.events.status, 200);
      const ps = proxyStats(r.stderr);
      assert.equal(ps.authRejected, 0);
      assert.ok(ps.runBearerAttached >= 1, 'bearer-less call got the run bearer');
      for (const [k, n] of Object.entries(ps.statuses)) assert.ok(!/ (401|404)$/.test(k), `${who}: gateway refused ${k} ×${n}`);
    }
    assert.notEqual(reports.A.run, reports.B.run, 'distinct run ids');
    assert.notEqual(reports.A.tokenSha, reports.B.tokenSha, 'distinct run tokens');
    const db = h.app.services.db;
    for (const who of ['A', 'B'] as Who[]) {
      const s = getRow<{ user_id: string; upstream_account_id: string }>(db, "SELECT user_id, upstream_account_id FROM client_sessions WHERE run_id=? AND kind='run'", reports[who].run);
      assert.equal(s?.user_id, users[who].id);
      assert.equal(s?.upstream_account_id, users[who].acct);
      const ups = h.mock.messagesRequests().filter((m) => String(m.headers['x-test-message-id']).startsWith(`msg_${who}_`));
      assert.equal(ups.length, users[who].msgs);
      for (const m of ups) assert.equal(m.headers.authorization, `Bearer upstream-access-initial-acct-p4${who.toLowerCase()}`, `${who}'s requests use ${who}'s account only`);
    }
    const realTelemetry = h.mock.requests.filter((m) => m.url.startsWith(EVENT_LOGGING));
    assert.ok(realTelemetry.length >= 1, 'normalized event logging reaches mock upstream');
    for (const m of realTelemetry) {
      const body = JSON.parse(m.body.toString());
      assert.ok(Array.isArray(body.events));
      assert.ok(!JSON.stringify(body).includes('/home/') && !JSON.stringify(body).includes('/Users/'));
    }
    const anon = h.mock.requests.filter((m) => m.url === '/api/directory/server-urls');
    assert.equal(anon.length, 2);
    for (const m of anon) assert.equal(m.headers.authorization, undefined);
  });

  it('usage is exact per user (ccdist usage), and the admin total equals A + B', async () => {
    const totals: Record<string, number> = {};
    for (const who of ['A', 'B'] as Who[]) {
      let u: any = null;
      for (let i = 0; i < 50; i++) {
        const r = await cc(who, ['usage', '--json']);
        assert.equal(r.code, 0, r.stderr);
        u = JSON.parse(r.stdout);
        if (u.final_usage.records === users[who].msgs) break;
        await sleep(100);
      }
      assert.equal(u.final_usage.records, users[who].msgs);
      assert.equal(u.final_usage.total_tokens, users[who].msgs * EXPECTED_TOTAL);
      assert.equal(u.has_unresolved, false);
      totals[users[who].id] = u.final_usage.total_tokens;
    }
    const s = await h.api(h.adminToken, 'GET', '/api/admin/usage/summary?group_by=user');
    assert.equal(s.status, 200);
    const byUser = Object.fromEntries(s.body.groups.map((g: any) => [g.key.user_id, g.final_usage.total_tokens]));
    assert.equal(byUser[users.A.id], 2 * EXPECTED_TOTAL);
    assert.equal(byUser[users.B.id], 3 * EXPECTED_TOTAL);
    assert.equal(s.body.final_usage.total_tokens, totals[users.A.id]! + totals[users.B.id]!, 'admin total = A + B');
    // each member only sees their own records
    const ra = await h.api(secrets.get('control access A')!, 'GET', '/api/me/usage/requests?limit=200');
    assert.equal(ra.body.items.length, 2);
    assert.ok(ra.body.items.every((x: any) => x.user_id === undefined || x.user_id === users.A.id));
  });

  it('state directories are 0700 and every file 0600 for both users (after login, run and usage)', () => {
    for (const who of ['A', 'B'] as Who[]) {
      const tree = treeModes(users[who].home);
      assert.ok(Object.keys(tree).length > 3);
      for (const [p, { type, mode }] of Object.entries(tree)) assert.equal(mode, type === 'dir' ? 0o700 : 0o600, `${who}: ${p} is ${mode.toString(8)}`);
      assert.ok(existsSync(join(users[who].home, 'ca', 'ca.key.pem')), 'CA private key present (0600 checked above)');
      assert.deepEqual(Object.keys(tree).filter((p) => p.startsWith('runs/') && p.split('/').length === 2), [], 'no run directory left');
    }
  });

  it('no secret or prompt text in any server log, ccdist stdout/stderr, audit_events or usage_records', async () => {
    for (const who of ['A', 'B'] as Who[]) {
      const r = await cc(who, ['logout']);
      assert.equal(r.code, 0, r.stderr);
    }
    assert.ok(h.logs.some((l) => l.startsWith('forward ') && l.includes('host=api.anthropic.com')), 'request logging was on');
    const db = h.app.services.db;
    const corpus: [string, string][] = [
      ['server log', h.logs.join('\n')],
      ...outputs.map((o, i): [string, string] => [`ccdist output #${i}`, `${o.stdout}\n${o.stderr}`]),
      ['audit_events', JSON.stringify(allRows(db, 'SELECT * FROM audit_events'))],
      ['usage_records', JSON.stringify(allRows(db, 'SELECT * FROM usage_records'))],
    ];
    assert.ok(allRows(db, 'SELECT * FROM audit_events').length > 5, 'audit trail exists');
    const needles: [string, string][] = [...secrets.entries(), ['prompt', PROMPT], ['stub run token (prefix)', 'ccd_acc_'], ['refresh token prefix', 'ccd_ref_'], ['bootstrap prefix', 'ccd_boot_'], ['private key', 'PRIVATE KEY']];
    for (const [where, text] of corpus) {
      for (const [what, needle] of needles) assert.ok(!text.includes(needle), `${what} leaked into ${where}`);
    }
  });
});

// ---------------------------------------------------------------------------
// 4. the real Claude Code 2.1.337: auxiliary endpoints + concurrent runs
// ---------------------------------------------------------------------------

const haveReal = existsSync(REAL_CLAUDE_BIN);

describe(`phase 4 · real Claude Code 2.1.337: auxiliary/telemetry endpoints, two concurrent users`, { skip: haveReal ? false : 'real claude binary not installed', timeout: 600_000 }, () => {
  let h: Harness;
  let root: string;
  const who = ['C', 'D'] as const;
  const homes: Record<string, string> = {};
  const ids: Record<string, string> = {};
  let results: Record<string, CliResult> = {};

  const env = (w: string): NodeJS.ProcessEnv => ({
    ...process.env,
    CCDIST_HOME: homes[w],
    CCDIST_LOG: 'debug',
    CCDIST_TUNNEL_POLICY: 'deny',
    CCDIST_CLAUDE_PATH: REAL_CLAUDE_BIN,
    XDG_CACHE_HOME: join(root, `xdg-${w}`, 'cache'),
    XDG_STATE_HOME: join(root, `xdg-${w}`, 'state'),
    XDG_CONFIG_HOME: join(root, `xdg-${w}`, 'config'),
  });

  before(async () => {
    h = await startHarness({}, { tls: true });
    root = mkdtempSync(join(tmpdir(), 'ccdist-p4-real-'));
    for (const w of who) {
      homes[w] = join(root, `home-${w}`);
      const acct = await h.addAccount({ name: `acct-real${w.toLowerCase()}` });
      const u = await h.api(h.adminToken, 'POST', '/api/admin/users', { username: `real${w.toLowerCase()}` });
      ids[w] = u.body.id;
      await h.api(h.adminToken, 'PUT', `/api/admin/users/${u.body.id}/upstream-bindings`, { bindings: [{ upstream_account_id: acct.id, binding_mode: 'exclusive' }] });
      const t = await h.api(h.adminToken, 'POST', `/api/admin/users/${u.body.id}/bootstrap-tokens`, { ttl_seconds: 600 });
      const l = await runCcdist(['login', '--server', h.base, '--server-ca', h.tls!.caPath, '--token-stdin'], { env: env(w), input: t.body.bootstrap_token, cwd: root });
      assert.equal(l.code, 0, l.stderr);
    }
    const rs = await Promise.all(who.map((w) => runCcdist(['run', '--', '-p', 'reply ok'], { env: env(w), cwd: root, timeoutMs: 240_000 })));
    results = Object.fromEntries(who.map((w, i) => [w, rs[i]!]));
  });
  after(async () => {
    await h.close();
    rmSync(root, { recursive: true, force: true });
  });

  it('both concurrent real CLIs answer; all five auxiliary endpoints succeed; zero gateway 401/404', () => {
    for (const w of who) {
      const r = results[w]!;
      assert.equal(r.code, 0, `${w}: ${r.stderr}`);
      assert.equal(r.stdout.trim(), 'ok — 好的 ✓ 🚀');
      const ps = proxyStats(r.stderr);
      assert.equal(ps.authRejected, 0);
      assert.equal(ps.gatewayErrors, 0);
      assert.equal(ps.rawTunnels, 0);
      const bad = Object.keys(ps.statuses).filter((k) => !/ 2\d\d$/.test(k));
      assert.deepEqual(bad, [], `${w}: every managed request succeeded at the gateway`);
      const ok = (re: RegExp) => Object.keys(ps.statuses).some((k) => re.test(k) && / 200$/.test(k));
      assert.ok(ok(/^(GET|POST) api\.anthropic\.com\/api\/eval\/sdk-[A-Za-z0-9_-]+ /), `${w}: feature flags`);
      assert.ok(ok(/^GET api\.anthropic\.com\/api\/claude_cli\/bootstrap /), `${w}: CLI bootstrap`);
      assert.ok(ok(/^GET api\.anthropic\.com\/api\/claude_code_penguin_mode /), `${w}: penguin mode`);
      assert.ok(ok(/^GET api\.anthropic\.com\/api\/directory\/server-urls /), `${w}: server URLs`);
      assert.ok(ok(/^POST api\.anthropic\.com\/api\/event_logging\/v2\/batch /), `${w}: event logging`);
      assert.ok(ps.runBearerAttached >= 1, `${w}: 2.1.337 sends at least one bearer-less helper call`);
      assert.equal(ps.routes['POST api.anthropic.com/v1/messages'], 1);
    }
  });

  it('upstream view: telemetry was normalized; anonymous helpers stayed anonymous; no gateway token upstream', () => {
    const reqs = h.mock.requests;
    const telemetry = reqs.filter((r) => r.url.startsWith(EVENT_LOGGING));
    assert.ok(telemetry.length >= 1);
    const serviceSessions = allRows<{ device_id: string; user_id: string; account_context_json: string }>(h.app.services.db, "SELECT device_id,user_id,account_context_json FROM client_sessions WHERE kind='run'");
    for (const r of telemetry) {
      const body = JSON.parse(r.body.toString());
      assert.ok(Array.isArray(body.events));
      for (const event of body.events) {
        const data = event.event_data;
        const owner = serviceSessions.find((s) => s.device_id === data.device_id);
        assert.ok(owner, 'event device ID belongs to a gateway run session');
        assert.equal(data.session_id.length > 0, true);
        const account = JSON.parse(owner.account_context_json);
        assert.equal(data.auth.account_uuid, account.account_uuid);
        assert.equal(data.auth.organization_uuid, account.organization_uuid);
        assert.equal(data.env.platform, 'ccdist');
        // Native events can omit optional runtime/version fields. The gateway
        // normalizes fields that exist; it does not invent producer metadata.
        for (const field of ['node_version', 'runtime', 'runtime_version']) if (field in data.env) assert.equal(data.env[field], 'node');
        for (const field of ['version', 'version_base', 'cli_version']) if (field in data.env) assert.equal(data.env[field], '0.1.0');
        assert.equal(data.env.arch, process.arch === 'ia32' ? 'x32' : process.arch);
        assert.equal(data.env.terminal, 'unknown');
        assert.equal(data.env.linux_distro_id, undefined);
        assert.equal(data.env.linux_kernel, undefined);
        assert.ok(!JSON.stringify(data).includes('/home/') && !JSON.stringify(data).includes('/Users/'));
      }
    }
    const evals = reqs.filter((r) => r.url.startsWith('/api/eval/sdk-'));
    assert.ok(evals.length >= 1);
    for (const r of evals) {
      const b = JSON.parse(r.body.toString());
      const owner = serviceSessions.find((s) => s.device_id === b.attributes.deviceID);
      assert.ok(owner);
      assert.equal(b.attributes.id, owner.user_id);
      assert.equal(b.attributes.organizationUUID, JSON.parse(owner.account_context_json).organization_uuid);
      assert.equal(b.attributes.accountUUID, JSON.parse(owner.account_context_json).account_uuid);
      assert.equal(b.attributes.platform, 'ccdist');
      assert.equal(b.attributes.appVersion, '0.1.0');
    }
    const anon = reqs.filter((r) => r.url === '/api/directory/server-urls');
    assert.equal(anon.length, 2);
    for (const r of anon) assert.equal(r.headers.authorization, undefined);
    const bearers = new Set(reqs.filter((r) => r.headers.authorization).map((r) => r.headers.authorization));
    assert.deepEqual([...bearers].sort(), ['Bearer upstream-access-initial-acct-realc', 'Bearer upstream-access-initial-acct-reald']);
    assert.ok(!JSON.stringify(reqs.map((r) => r.rawHeaders)).includes('ccd_'));
    assert.equal(h.mock.messagesRequests().length, 2);
  });

  it('usage: 15430 per user, admin total = C + D', async () => {
    for (const w of who) {
      let u: any = null;
      for (let i = 0; i < 50; i++) {
        u = JSON.parse((await runCcdist(['usage', '--json'], { env: env(w), cwd: root })).stdout);
        if (u.final_usage.records === 1) break;
        await sleep(100);
      }
      assert.equal(u.final_usage.total_tokens, EXPECTED_TOTAL);
    }
    const s = await h.api(h.adminToken, 'GET', '/api/admin/usage/summary?group_by=user');
    const byUser = Object.fromEntries(s.body.groups.map((g: any) => [g.key.user_id, g.final_usage.total_tokens]));
    assert.equal(byUser[ids['C']!], EXPECTED_TOTAL);
    assert.equal(byUser[ids['D']!], EXPECTED_TOTAL);
    assert.equal(s.body.final_usage.total_tokens, 2 * EXPECTED_TOTAL);
  });
});
