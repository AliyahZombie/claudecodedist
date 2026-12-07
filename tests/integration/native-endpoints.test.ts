import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { CC_ACCOUNT_ROUTES, OAUTH_BETA } from '@ccdist/shared';
import { allRows, configFromEnv, upstreamAuthHeaders } from '@ccdist/server';
import { json, startHarness, type Harness } from '../helpers/harness.js';

describe('native connectivity, usage and account endpoints', () => {
  let h: Harness;
  before(async () => { h = await startHarness({ logRequests: true }); });
  after(async () => { await h.close(); });

  it('forwards GET/HEAD connectivity probes anonymously for OAuth and API key accounts', async () => {
    for (const auth_type of ['oauth', 'api_key'] as const) {
      const a = await h.addAccount({ name: `hello-${auth_type}`, auth_type });
      const { run } = await h.createMember(`hello-${auth_type}`, a.id);
      for (const [host, method, path] of [['api.anthropic.com', 'GET', '/api/hello'], ['api.anthropic.com', 'HEAD', '/api/hello'], ['platform.claude.com', 'GET', '/v1/oauth/hello']]) {
        const r = await h.forward(run, { host, method, path, headers: { 'anthropic-beta': OAUTH_BETA } });
        assert.equal(r.status, 200);
        const up = h.mock.requests.at(-1)!;
        assert.equal(up.headers.authorization, undefined);
        assert.equal(up.headers['x-api-key'], undefined);
      }
    }
  });

  it('forwards the read-only catalog with pinned OAuth auth and exact queries; quota headers survive both modes', async () => {
    for (const mode of ['passthrough', 'normalize']) {
      const a = await h.addAccount({ name: `reads-${mode}`, egress_profile: { mode } });
      const { run, user } = await h.createMember(`reads-${mode}`, a.id);
      for (const spec of CC_ACCOUNT_ROUTES) {
        const path = `${spec.display.replace('*', 'claude-sonnet-4-6')}?skip_spend=1&opaque=%2F&opaque=b`;
        const r = await h.forward(run, { method: spec.methods[0]!, path, headers: { 'anthropic-beta': `${OAUTH_BETA},token-counting-2024-11-01`, ...(spec.id === 'count_tokens' ? { 'content-type': 'application/json' } : {}) }, ...(spec.id === 'count_tokens' ? { body: '{"model":"test","messages":[]}' } : {}) });
        assert.equal(r.status, 200, `${mode} ${spec.display}`);
        const up = h.mock.requests.at(-1)!;
        assert.equal(up.url, path);
        assert.equal(up.host, 'api.anthropic.com');
        assert.equal(up.headers.authorization, `Bearer upstream-access-initial-reads-${mode}`);
        assert.equal(up.headers['x-api-key'], undefined);
        assert.equal(up.headers['anthropic-beta'], `${OAUTH_BETA},token-counting-2024-11-01`);
        if (spec.id === 'oauth_usage') {
          assert.equal(json(r).five_hour.utilization, 12);
          assert.equal(json(r).seven_day.utilization, 34);
          for (const name of ['anthropic-ratelimit-unified-status', 'anthropic-ratelimit-unified-5h-utilization', 'anthropic-ratelimit-requests-limit', 'x-ratelimit-limit', 'ratelimit-reset', 'retry-after']) assert.ok(r.headers[name], name);
        }
      }
      assert.equal(allRows(h.app.services.db, 'SELECT attempt_id FROM usage_records WHERE user_id=?', user.id).length, 0, 'read-only helpers are unmetered');
    }
  });

  it('rejects every OAuth-only endpoint on API key accounts before forwarding, but permits inference helpers', async () => {
    const a = await h.addAccount({ name: 'key-reads', auth_type: 'api_key', capabilities: { ccAuxiliary: true } });
    const { run } = await h.createMember('key-reads', a.id);
    for (const spec of CC_ACCOUNT_ROUTES) {
      const before = h.mock.requests.length;
      const r = await h.forward(run, { method: spec.methods[0]!, path: spec.display.replace('*', 'claude-sonnet-4-6'), ...(spec.id === 'count_tokens' ? { body: '{}', headers: { 'content-type': 'application/json' } } : {}) });
      assert.equal(r.status, spec.oauthOnly ? 409 : 200, spec.id);
      if (spec.oauthOnly) assert.equal(h.mock.requests.length, before);
      else assert.equal(h.mock.requests.at(-1)?.headers['x-api-key'], 'sk-ant-api03-test-key-reads-0000');
      if (spec.oauthOnly) assert.deepEqual(upstreamAuthHeaders('api_key', spec.host, { apiKey: 'secret' }, h.config, 'account', true, spec.display), []);
    }
  });

  it('keeps OAuth authentication beta even when normalization filters optional betas', async () => {
    const a = await h.addAccount({ name: 'beta-reads', egress_profile: { mode: 'normalize', headers: { betaAllowlist: [] } } });
    const { run } = await h.createMember('beta-reads', a.id);
    assert.equal((await h.forward(run, { method: 'GET', path: '/api/oauth/usage', headers: { 'anthropic-beta': OAUTH_BETA } })).status, 200);
    assert.equal(h.mock.requests.at(-1)?.headers['anthropic-beta'], OAUTH_BETA);
  });

  it('CCDIST_LOG_REQUESTS accepts 1/true and logs a redacted single line for forwarded and unsupported requests', async () => {
    const env = { CCDIST_MASTER_KEY: Buffer.alloc(32, 1).toString('base64'), CCDIST_CURSOR_KEY: Buffer.alloc(32, 2).toString('base64') };
    for (const v of ['1', 'true', 'TRUE']) assert.equal(configFromEnv({ ...env, CCDIST_LOG_REQUESTS: v }).logRequests, true);
    for (const v of [undefined, 'false', '0']) assert.equal(configFromEnv({ ...env, CCDIST_LOG_REQUESTS: v }).logRequests, false);
    const a = await h.addAccount({ name: 'logs' });
    const { run } = await h.createMember('logs', a.id);
    const start = h.logs.length;
    assert.equal((await h.forward(run, { method: 'GET', path: '/api/hello?token=secret-query', headers: { 'x-secret': 'secret-header' } })).status, 200);
    assert.equal((await h.forward(run, { method: 'GET', path: '/unsupported?token=secret-query', headers: { 'x-secret': 'secret-header' } })).status, 404);
    const logs = h.logs.slice(start).filter((s) => s.startsWith('forward '));
    assert.equal(logs.length, 2);
    assert.match(logs[0]!, /host=api.anthropic.com method=GET path=\/api\/hello status=200 error_code=none$/);
    assert.match(logs[1]!, /path=\/unsupported status=404 error_code=unsupported_endpoint$/);
    assert.ok(!logs.join('').includes('secret') && !logs.join('').includes(run.access_token) && !logs.join('').includes('?'));
  });
});
