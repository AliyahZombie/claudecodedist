/**
 * Unit coverage for the CC 2.1.337 auxiliary/telemetry route catalog, the
 * upstream auth policies, and the local proxy's run bearer.
 */
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { describe, it } from 'node:test';
import { buildForwardHeaders, GATEWAY_ACCESS_TOKEN_RE, MAX_REFRESH_TAP_BYTES, RunBearer } from '@ccdist/client';
import { defaultConfig, matchRoute, needsUpstreamCredential, upstreamAuthHeaders, type RouteMatch } from '@ccdist/server';
import {
  CC_AUXILIARY_ROUTES,
  DEFAULT_EGRESS_PROFILE,
  EVAL_SDK_PATH_RE,
  isOAuthTokenRoute,
  parseCapabilities,
  parseEgressProfile,
} from '@ccdist/shared';

const cfg = defaultConfig({ dbPath: ':memory:', masterKeys: new Map([['k1', Buffer.alloc(32, 1)]]), masterKeyId: 'k1', cursorKey: Buffer.alloc(32, 2) });
const tok = () => `ccd_acc_${randomBytes(32).toString('base64url')}`;

describe('route catalog: CC 2.1.337 auxiliary + telemetry endpoints', () => {
  const m = (method: string, path: string, host = 'api.anthropic.com') => matchRoute(cfg, host, method, path);

  it('matches the five observed endpoints with their kinds and policies (no extra scope, never metered)', () => {
    const cases: [string, string, string, RouteMatch['kind']][] = [
      ['POST', '/api/eval/sdk-zAZezfDKGoZuXXKe', 'feature_flags', 'auxiliary'],
      ['GET', '/api/eval/sdk-zAZezfDKGoZuXXKe', 'feature_flags', 'auxiliary'],
      ['GET', '/api/claude_cli/bootstrap', 'cli_bootstrap', 'auxiliary'],
      ['GET', '/api/claude_code_penguin_mode', 'penguin_mode', 'auxiliary'],
      ['GET', '/api/directory/server-urls', 'server_urls', 'auxiliary'],
      ['POST', '/api/event_logging/v2/batch', 'event_logging', 'telemetry'],
    ];
    for (const [method, path, id, kind] of cases) {
      const r = m(method, path) as RouteMatch;
      assert.equal(typeof r, 'object', `${method} ${path}`);
      assert.equal(r.id, id);
      assert.equal(r.kind, kind);
      assert.equal(r.scope, null);
      assert.equal(r.metered, false);
      assert.equal(r.upstreamAuth, 'mirror');
      assert.equal(r.capability, kind === 'auxiliary' ? 'ccAuxiliary' : null);
    }
    assert.equal(CC_AUXILIARY_ROUTES.length, 5);
  });

  it('core routes keep the `account` policy; refresh and configured telemetry never get upstream credentials', () => {
    assert.equal((m('POST', '/v1/messages') as RouteMatch).upstreamAuth, 'account');
    assert.equal((m('GET', '/api/oauth/profile') as RouteMatch).upstreamAuth, 'account');
    assert.equal((m('POST', '/v1/oauth/token', 'platform.claude.com') as RouteMatch).upstreamAuth, 'none');
    const withTel = { ...cfg, telemetryRoutes: [{ host: 'telemetry.example.test', path: '/t/*', methods: ['POST'] }] };
    const t = matchRoute(withTel, 'telemetry.example.test', 'POST', '/t/x') as RouteMatch;
    assert.equal(t.kind, 'telemetry');
    assert.equal(t.upstreamAuth, 'none');
  });

  it('rejects look-alikes and wrong methods', () => {
    for (const p of ['/api/eval/sdk-', '/api/eval/sdk', '/api/eval/sdk-a/b', '/api/eval/sdk-a.b', '/api/claude_cli/bootstrap/', '/api/directory/server-urls/x', '/api/event_logging/v2/batch/x', '/api/event_logging/v3/batch'])
      assert.equal(m('GET', p) === null || m('POST', p) === null, true, p);
    assert.equal(m('DELETE', '/api/claude_code_penguin_mode'), 'method');
    assert.equal(m('GET', '/api/event_logging/v2/batch'), 'method');
    assert.equal(m('GET', '/api/claude_cli/bootstrap', 'platform.claude.com'), null, 'host-bound');
    assert.ok(EVAL_SDK_PATH_RE.test('/api/eval/sdk-AbC_12-z'));
    assert.ok(!EVAL_SDK_PATH_RE.test(`/api/eval/sdk-${'a'.repeat(129)}`));
  });

  it('isOAuthTokenRoute is exact', () => {
    assert.equal(isOAuthTokenRoute('platform.claude.com', 'POST', '/v1/oauth/token'), true);
    assert.equal(isOAuthTokenRoute('platform.claude.com', 'GET', '/v1/oauth/token'), false);
    assert.equal(isOAuthTokenRoute('api.anthropic.com', 'POST', '/v1/oauth/token'), false);
  });
});

describe('upstream auth policies', () => {
  const oauth = { accessToken: 'upstream-access-x' };
  const key = { apiKey: 'sk-ant-api03-x' };
  it('account / mirror / none', () => {
    assert.equal(needsUpstreamCredential('account', false), true);
    assert.equal(needsUpstreamCredential('mirror', true), true);
    assert.equal(needsUpstreamCredential('mirror', false), false);
    assert.equal(needsUpstreamCredential('none', true), false);
    assert.deepEqual(upstreamAuthHeaders('oauth', 'api.anthropic.com', oauth, cfg, 'mirror', true), [['authorization', 'Bearer upstream-access-x']]);
    assert.deepEqual(upstreamAuthHeaders('oauth', 'api.anthropic.com', oauth, cfg, 'mirror', false), []);
    assert.deepEqual(upstreamAuthHeaders('oauth', 'api.anthropic.com', oauth, cfg, 'none', true), []);
    assert.deepEqual(upstreamAuthHeaders('oauth', 'api.anthropic.com', oauth, cfg), [['authorization', 'Bearer upstream-access-x']], 'default = account');
  });
  it('an API key only ever goes to the inference API on `account` routes', () => {
    assert.deepEqual(upstreamAuthHeaders('api_key', 'api.anthropic.com', key, cfg, 'account', true), [['x-api-key', 'sk-ant-api03-x']]);
    assert.deepEqual(upstreamAuthHeaders('api_key', 'api.anthropic.com', key, cfg, 'mirror', true), []);
    assert.deepEqual(upstreamAuthHeaders('api_key', 'platform.claude.com', key, cfg, 'account', true), []);
    assert.deepEqual(upstreamAuthHeaders('api_key', 'mcp-proxy.anthropic.com', key, cfg, 'account', true), []);
    assert.deepEqual(upstreamAuthHeaders('oauth', 'telemetry.example.test', oauth, cfg, 'account', true), [], 'unmanaged host');
  });
  it('capabilities and profile defaults', () => {
    assert.equal(parseCapabilities(undefined, 'oauth').ccAuxiliary, true);
    assert.equal(parseCapabilities(undefined, 'api_key').ccAuxiliary, false);
    assert.equal(parseCapabilities({ ccAuxiliary: true }, 'api_key').ccAuxiliary, true, 'allowed: mirror never sends the key');
    assert.equal(parseCapabilities({ messages: true }, 'oauth').ccAuxiliary, true, 'stored capability JSON without the key keeps the default');
    assert.equal(DEFAULT_EGRESS_PROFILE.telemetry, 'normalize');
    assert.equal(parseEgressProfile({}).telemetry, 'normalize');
    assert.equal(parseEgressProfile({ telemetry: 'forward' }).telemetry, 'forward');
    assert.equal(parseEgressProfile(undefined).body.billingHeader, 'preserve', 'billing header / cch preserved by default');
  });
});

describe('local proxy: run bearer', () => {
  const ctx = { gatewayHost: 'gw:1', targetHost: 'api.anthropic.com', runId: 'r', contextVersion: 1, clientRequestId: 'c' };
  const pairs = (h: string[]) => {
    const out: [string, string][] = [];
    for (let i = 0; i < h.length; i += 2) out.push([h[i]!.toLowerCase(), h[i + 1]!]);
    return out;
  };

  it('the CLI bearer wins; the run bearer is attached only when the CLI sent none; other credentials never leave', () => {
    const cli = tok();
    const run = tok();
    let r = buildForwardHeaders(['Authorization', `Bearer ${cli}`], { ...ctx, runBearer: run });
    assert.deepEqual([r.bearer, r.clientBearer, r.authSource], [true, cli, 'client']);
    assert.deepEqual(pairs(r.headers).filter(([k]) => k === 'authorization' || k === 'x-ccdist-auth-source'), [['authorization', `Bearer ${cli}`], ['x-ccdist-auth-source', 'client']]);

    r = buildForwardHeaders(['Accept', '*/*', 'X-CCDist-Auth-Source', 'client'], { ...ctx, runBearer: run });
    assert.deepEqual([r.bearer, r.clientBearer, r.authSource], [false, null, 'run']);
    assert.deepEqual(pairs(r.headers).filter(([k]) => k === 'authorization' || k === 'x-ccdist-auth-source'), [['authorization', `Bearer ${run}`], ['x-ccdist-auth-source', 'run']], 'forged auth source dropped');

    r = buildForwardHeaders(['Authorization', 'Bearer sk-ant-oat01-real-oauth', 'x-api-key', 'sk-ant-api03-k'], { ...ctx, runBearer: run });
    assert.equal(r.authSource, 'run');
    assert.ok(!JSON.stringify(r.headers).includes('sk-ant-'), 'non-gateway credentials are replaced, never forwarded');

    r = buildForwardHeaders(['Accept', '*/*'], ctx);
    assert.equal(r.authSource, null);
    assert.ok(!pairs(r.headers).some(([k]) => k === 'authorization' || k === 'x-ccdist-auth-source'));
    r = buildForwardHeaders([], { ...ctx, runBearer: 'not-a-gateway-token' });
    assert.equal(r.authSource, null, 'only well-formed gateway tokens are ever attached');
  });

  it('RunBearer: confirm/adopt, refresh tap, rejects junk', () => {
    const a = tok();
    assert.throws(() => new RunBearer('sk-ant-oat01-x'));
    const b = new RunBearer(a);
    assert.equal(b.current, a);
    b.confirm('ccd_ref_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx');
    assert.equal(b.current, a, 'refresh tokens are never adopted');
    const c = tok();
    b.confirm(c);
    assert.equal(b.current, c);
    assert.equal(b.updates, 1);
    const d = tok();
    assert.equal(b.fromRefreshResponse(Buffer.from(JSON.stringify({ access_token: d, refresh_token: 'ccd_ref_x', expires_in: 900 }))), true);
    assert.equal(b.current, d);
    assert.equal(b.fromRefreshResponse(Buffer.from('{"access_token":"upstream-oauth"}')), false);
    assert.equal(b.fromRefreshResponse(Buffer.from('not json')), false);
    assert.equal(b.fromRefreshResponse(Buffer.alloc(MAX_REFRESH_TAP_BYTES + 1, 0x20)), false);
    assert.equal(b.current, d);
    assert.ok(GATEWAY_ACCESS_TOKEN_RE.test(d));
  });
});
