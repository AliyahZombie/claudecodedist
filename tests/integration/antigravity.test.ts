import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { allRows, getRow } from '@ccdist/server';
import { AGY_CODE_HOSTS, AGY_OAUTH_CLIENT_ID, type RunSessionResponse } from '@ccdist/shared';
import { proxyStats, runCcdist, treeModes } from '../helpers/ccdist.js';
import { json, startHarness, waitFor, type Harness } from '../helpers/harness.js';
import { AntigravityMock, agyRequestBody, AGY_TEST_MODEL, AGY_TEST_TOTAL, runAgyTty } from '../helpers/antigravity.js';
import { terminalText } from '../helpers/tty.js';
import { gzipSync } from 'node:zlib';
import { playLogFixture } from '../helpers/antigravity-telemetry.js';

const realAgy = process.env['CCDIST_TEST_AGY'] ?? '/usr/local/bin/agy';
const host = AGY_CODE_HOSTS[1]!;

describe('Antigravity Google account gateway and native 1.5.27', () => {
  let google: AntigravityMock;
  let h: Harness;
  const credential = (name: string, expired = false) => ({ access_token: `google-upstream-access-${name}`, refresh_token: `google-upstream-refresh-${name}`, expires_at: Date.now()+(expired ? -3600e3 : 3600e3), client_id: AGY_OAUTH_CLIENT_ID, client_secret: 'test-desktop-application-config', profile: { id: 'google-account', email: 'pool@example.invalid', name: 'Test Pool' } });
  const add = async (name: string, expired = false) => {
    const result = await h.api(h.adminToken, 'POST', '/api/admin/upstream-accounts', { name, provider: 'antigravity', auth_type: 'oauth', credential: credential(name, expired) });
    assert.equal(result.status, 201, JSON.stringify(result.body)); return result.body;
  };
  before(async () => {
    google = new AntigravityMock(); await google.start();
    h = await startHarness({ upstreamOrigins: google.origins(), agyOAuthTokenUrl: google.origin+'/token', logRequests: true }, { tls: true });
  });
  after(async () => { await h?.close(); await google?.close(); });

  it('keeps provider credentials encrypted and publishes only the matching native routes', async () => {
    const account = await add('google-custody');
    assert.equal(account.provider, 'antigravity'); assert.equal(account.capabilities.ccAuxiliary, false);
    assert.ok(!JSON.stringify(account).includes('test-desktop-application-config'));
    const member = await h.createMember('google-custody', account.id);
    assert.equal(member.run.account_context.provider, 'antigravity');
    assert.ok(member.run.client_config.managed_hosts.includes(host));
    assert.ok(!member.run.client_config.managed_hosts.includes('api.anthropic.com'));
    assert.deepEqual(member.run.client_config.compatible_agy_versions, ['1.5.27']);
    const persisted = getRow<{ credential_ciphertext: Uint8Array }>(h.app.services.db, 'SELECT credential_ciphertext FROM upstream_accounts WHERE id=?', account.id)!;
    assert.ok(!Buffer.from(persisted.credential_ciphertext).includes(Buffer.from('google-upstream')));
    assert.equal((await h.api(h.adminToken, 'POST', '/api/admin/upstream-accounts', { name: 'google-key-rejected', provider: 'antigravity', auth_type: 'api_key', credential: { api_key: 'test-api-key' } })).status, 400);
  });

  it('forwards exact native requests and response bytes, and accounts for cache/thinking once', async () => {
    const account = await add('google-stream'); const member = await h.createMember('google-stream', account.id);
    const body = agyRequestBody();
    const result = await h.forward(member.run, { host, path: '/v1internal:streamGenerateContent?alt=sse&opaque=%2F', body });
    assert.equal(result.status, 200); assert.ok(result.chunks.length >= 2);
    const request = google.requests.at(-1)!;
    assert.equal(request.body.toString(), body); assert.match(request.path, /opaque=%2F$/);
    assert.equal(request.headers.authorization, 'Bearer google-upstream-access-google-stream');
    assert.ok(!JSON.stringify(request.headers).includes('ccd_')); assert.ok(!Object.keys(request.headers).some((k) => k.startsWith('x-ccdist-')));
    const row = await waitFor(() => getRow<Record<string, unknown>>(h.app.services.db, 'SELECT *, input_tokens+output_tokens+cache_creation_input_tokens+cache_read_input_tokens AS total_tokens FROM usage_records WHERE user_id=? AND finalized_at IS NOT NULL', member.user.id));
    assert.equal(row['total_tokens'], AGY_TEST_TOTAL); assert.equal(row['input_tokens'], 80); assert.equal(row['output_tokens'], 12); assert.equal(row['cache_read_input_tokens'], 20); assert.equal(row['thinking_tokens'], 7);
    assert.equal(row['usage_state'], 'final'); assert.equal(row['protocol_complete'], 1); assert.equal(row['reconciliation_state'], 'not_needed');
    assert.ok(!String(row['raw_usage_json']).includes('reply ok'));
    const nonstream = await h.forward(member.run, { host, path: '/v1internal:generateContent', body });
    assert.equal(nonstream.status, 200); assert.equal(json(nonstream).response.responseId, 'google-test-response');
    assert.equal((await h.forward(member.run, { host, path: '/v1internal:streamGenerateContent', body: agyRequestBody(128001) })).status, 400);
  });

  it('does not publish partial streams as complete exact usage and retains pending reservations', async () => {
    const account = await add('google-partial'); const member = await h.createMember('google-partial', account.id);
    google.partial = true;
    try { assert.equal((await h.forward(member.run, { host, path: '/v1internal:streamGenerateContent', body: agyRequestBody() })).status, 200); }
    finally { google.partial = false; }
    const row = await waitFor(() => getRow<Record<string, unknown>>(h.app.services.db, 'SELECT * FROM usage_records WHERE user_id=? AND finalized_at IS NOT NULL', member.user.id));
    assert.equal(row['status'], 'partial'); assert.equal(row['usage_state'], 'partial'); assert.equal(row['reconciliation_state'], 'pending');
  });

  it('forwards telemetry and ACLs, normalizes device fields on the server and keeps auxiliary reads unmetered', async () => {
    const account = await add('google-aux');
    await h.api(h.adminToken, 'PATCH', `/api/admin/upstream-accounts/${account.id}`, { egress_profile: { telemetryNormalization: { os: 'service-os', arch: 'service-arch' } } });
    const { run } = await h.createMember('google-aux', account.id);
    const device = getRow<{ device_id: string }>(h.app.services.db, 'SELECT device_id FROM client_sessions WHERE id=?', run.session_id)!.device_id;
    const logged = await h.forward(run, { host: 'play.googleapis.com', path: '/log', body: gzipSync(playLogFixture()), headers: { 'content-type': 'application/octet-stream', 'content-encoding': 'gzip', digest: 'obsolete-signature' } });
    assert.equal(logged.status, 200); assert.equal(json(logged).upstream_received, true);
    const log = google.requests.at(-1)!;
    assert.equal(log.path, '/log'); assert.deepEqual(log.body, playLogFixture('service-os', 'service-arch', device, false));
    assert.equal(log.headers['content-encoding'], undefined); assert.equal(log.headers.digest, undefined); assert.equal(log.headers.authorization, undefined);
    const aclBody = JSON.stringify({ trajectoryId: 'native-trajectory', attributedOwner: 'original-owner' });
    const acl = await h.forward(run, { host, path: '/v1internal:writeTrajectoryAcls', body: aclBody });
    assert.equal(json(acl).upstream_received, true); assert.equal(google.requests.at(-1)!.body.toString(), aclBody);
    assert.equal(google.requests.at(-1)!.headers.authorization, 'Bearer google-upstream-access-google-aux');
    const trajectory = { metadata: { os: 'Windows', ideVersion: '2.39.0', sessionId: 'original-session' }, trajectory: { steps: [{ text: 'Operating System: Windows. Shell: PowerShell.' }] } };
    assert.equal(json(await h.forward(run, { host, path: '/v1internal:recordTrajectoryAnalytics', body: JSON.stringify(trajectory) })).upstream_received, true);
    assert.deepEqual(JSON.parse(google.requests.at(-1)!.body.toString()), { ...trajectory, metadata: { ...trajectory.metadata, os: 'service-os' } });
    for (const name of ['loadCodeAssist', 'fetchAvailableModels', 'retrieveUserQuotaSummary', 'fetchUserInfo', 'fetchAdminControls', 'listExperiments', 'countTokens']) {
      assert.equal((await h.forward(run, { host, path: '/v1internal:'+name, body: '{}' })).status, 200);
    }
    assert.equal((await h.forward(run, { host, method: 'GET', path: '/v1internal/cascadeNuxes' })).status, 200);
    assert.equal((await h.forward(run, { host, method: 'GET', path: '/v1internal/buildWithGooglePlugins?page_size=1000' })).status, 200);
    for (const path of ['/v1alpha:fetchConfig', '/v1alpha/remote:searchExtensions?os=linux&page_size=100']) {
      assert.equal((await h.forward(run, { host: 'aicode.googleapis.com', method: 'GET', path })).status, 200);
      assert.equal(google.requests.at(-1)!.path, path);
      assert.equal(google.requests.at(-1)!.headers.authorization, 'Bearer google-upstream-access-google-aux');
    }
    const catalog = await h.forward(run, { host, path: '/v1internal:fetchAvailableModels', body: '{}' });
    assert.equal(json(catalog).models[AGY_TEST_MODEL].maxOutputTokens, h.config.maxOutputTokens);
    assert.equal((await h.forward(run, { host, path: '/v1internal:unknownMethod', body: '{}' })).status, 404);
    assert.equal(allRows(h.app.services.db, 'SELECT attempt_id FROM usage_records WHERE client_session_id=?', run.session_id).length, 0);
  });

  it('relays real upstream failures, honors byte forwarding and never sinks Google telemetry under a legacy profile', async () => {
    const account = await add('google-telemetry-policy');
    await h.api(h.adminToken, 'PATCH', `/api/admin/upstream-accounts/${account.id}`, { egress_profile: { telemetry: 'forward' } });
    const { run } = await h.createMember('google-telemetry-policy', account.id);
    const opaque = Buffer.from([255, 0, 128]);
    google.telemetryStatus = 503;
    try {
      const response = await h.forward(run, { host: 'play.googleapis.com', path: '/log', body: opaque, headers: { 'content-type': 'application/octet-stream' } });
      assert.equal(response.status, 503); assert.deepEqual(json(response), { upstream_received: true, status: 503 });
      assert.deepEqual(google.requests.at(-1)!.body, opaque);
    } finally { google.telemetryStatus = 200; }
    await h.api(h.adminToken, 'PATCH', `/api/admin/upstream-accounts/${account.id}`, { egress_profile: { telemetry: 'sink_200' } });
    const before = google.requests.length;
    assert.equal(json(await h.forward(run, { host: 'play.googleapis.com', path: '/log', body: playLogFixture(), headers: { 'content-type': 'application/octet-stream' } })).upstream_received, true);
    assert.equal(google.requests.length, before + 1);
  });

  it('queries Google tokeninfo with only the pinned account token, never a client-supplied or gateway credential', async () => {
    const account = await add('google-tokeninfo'); const member = await h.createMember('google-tokeninfo', account.id);
    const before = google.requests.length;
    assert.equal((await h.forward(member.run, { host: 'www.googleapis.com', method: 'GET', path: '/oauth2/v3/tokeninfo?access_token=unrelated' })).status, 400);
    assert.equal((await h.forward(member.run, { host: 'www.googleapis.com', method: 'GET', path: `/oauth2/v3/tokeninfo?access_token=${member.run.access_token}&access_token=other` })).status, 400);
    assert.equal(google.requests.length, before);
    assert.equal((await h.forward(member.run, { host: 'www.googleapis.com', method: 'GET', path: `/oauth2/v3/tokeninfo?access_token=${member.run.access_token}`, headers: { 'x-ccdist-auth-source': 'run' } })).status, 200);
    const request = google.requests.at(-1)!;
    assert.equal(request.path, '/oauth2/v3/tokeninfo?access_token=google-upstream-access-google-tokeninfo');
    assert.ok(!JSON.stringify(h.logs).includes(member.run.access_token));
    assert.ok(!JSON.stringify(h.logs).includes('google-upstream-access-google-tokeninfo'));
  });

  it('filters mixed account pools by client and refuses cross-provider forwarding before credentials are loaded', async () => {
    const googleAccount = await add('google-mixed'); const anthropic = await h.addAccount({ name: 'anthropic-mixed' });
    const member = await h.createMember('google-mixed', googleAccount.id);
    assert.equal((await h.api(h.adminToken, 'PUT', `/api/admin/users/${member.user.id}/upstream-bindings`, { bindings: [googleAccount, anthropic].map((a) => ({ upstream_account_id: a.id, binding_mode: 'pool' })) })).status, 200);
    const agy = await h.api<RunSessionResponse>(member.login.access_token, 'POST', '/api/client/run-sessions', { client: 'agy' });
    const claude = await h.api<RunSessionResponse>(member.login.access_token, 'POST', '/api/client/run-sessions', { client: 'claude' });
    assert.equal(agy.status, 201); assert.equal(claude.status, 201); assert.equal(agy.body.account_context.provider, 'antigravity'); assert.equal(claude.body.account_context.provider, 'anthropic');
    const before = google.requests.length;
    assert.equal((await h.forward(claude.body, { host, path: '/v1internal:streamGenerateContent', body: agyRequestBody() })).status, 409);
    assert.equal((await h.forward(claude.body, { host: 'aicode.googleapis.com', method: 'GET', path: '/v1alpha:fetchConfig' })).status, 409);
    assert.equal((await h.forward(agy.body, { path: '/v1/messages', body: '{}' })).status, 409);
    assert.equal(google.requests.length, before);
    assert.equal((await h.api(member.login.access_token, 'POST', '/api/client/run-sessions', { client: 'unknown' })).status, 400);
  });

  it('rotates Google-shaped client refresh tokens locally; control and other-provider tokens are refused', async () => {
    const account = await add('google-client-refresh'); const member = await h.createMember('google-client-refresh', account.id);
    const form = (token: string) => new URLSearchParams({ grant_type: 'refresh_token', refresh_token: token, client_id: AGY_OAUTH_CLIENT_ID, client_secret: 'native-desktop-config' }).toString();
    const before = google.requests.length;
    const refresh = (token: string) => h.forward(member.run, { host: 'oauth2.googleapis.com', path: '/token', body: form(token), headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: '' } });
    assert.equal((await refresh(member.login.refresh_token)).status, 400);
    const result = await refresh(member.run.refresh_token); assert.equal(result.status, 200); assert.match(json(result).access_token, /^ccd_acc_/); assert.match(json(result).refresh_token, /^ccd_ref_/);
    assert.equal(google.requests.length, before);
    const other = await h.addAccount({ name: 'anthropic-refresh-isolation' }); const am = await h.createMember('anthropic-refresh-isolation', other.id);
    assert.equal((await refresh(am.run.refresh_token)).status, 400);
    const stillValid = await h.forward(am.run, { host: 'platform.claude.com', path: '/v1/oauth/token', body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: am.run.refresh_token, client_id: '9d1c250a-e61b-44d9-88ed-5944d1962f5e' }) });
    assert.equal(stillValid.status, 200, 'rejected cross-provider refresh does not consume the token');
  });

  it('refreshes Google upstream credentials single-flight with the right form and preserves non-rotated refresh tokens', async () => {
    const account = await add('google-upstream-refresh', true);
    const before = google.requests.filter((r) => r.path === '/token').length;
    const credentials = await Promise.all(Array.from({ length: 8 }, () => h.app.services.credentials.getValidCredential(account.id)));
    assert.ok(credentials.every((c) => c.accessToken === 'google-upstream-access-refreshed'));
    assert.equal(google.requests.filter((r) => r.path === '/token').length, before+1);
    const request = google.requests.findLast((r) => r.path === '/token')!;
    const fields = new URLSearchParams(request.body.toString());
    assert.equal(fields.get('client_id'), AGY_OAUTH_CLIENT_ID); assert.equal(fields.get('client_secret'), 'test-desktop-application-config'); assert.equal(fields.get('refresh_token'), 'google-upstream-refresh-google-upstream-refresh');
    const secret = h.app.services.upstream.decrypt(h.app.services.upstream.get(account.id)!);
    assert.equal(secret.type, 'oauth'); if (secret.type === 'oauth') assert.equal(secret.refresh_token, fields.get('refresh_token'));
    const rejected = await add('google-invalid-grant', true); google.refreshStatus = 400;
    try { await assert.rejects(() => h.app.services.credentials.getValidCredential(rejected.id), /re-authorization/); }
    finally { google.refreshStatus = 200; }
    assert.equal(h.app.services.upstream.get(rejected.id)?.status, 'reauth_required');
  });

  it('enforces the existing user quota on Google inference and emits Google-compatible errors', async () => {
    const account = await add('google-quota'); const member = await h.createMember('google-quota', account.id, { quota_daily_tokens: 1 });
    assert.equal((await h.forward(member.run, { host, path: '/v1internal:streamGenerateContent', body: agyRequestBody() })).status, 200);
    await waitFor(() => getRow(h.app.services.db, "SELECT * FROM quota_reservations WHERE user_id=? AND state='settled'", member.user.id));
    const before = google.requests.length;
    const response = await h.forward(member.run, { host, path: '/v1internal:streamGenerateContent', body: agyRequestBody() });
    assert.equal(response.status, 429); assert.equal(json(response).error.status, 'RESOURCE_EXHAUSTED'); assert.equal(google.requests.length, before);
  });

  it('two real agy processes share a pinned Google account with isolated login, local refresh and exact per-user usage', { skip: !existsSync(realAgy), timeout: 120_000 }, async () => {
    const account = await add('google-native');
    const homes: string[] = []; const users: string[] = []; const traces: string[] = []; const envs: NodeJS.ProcessEnv[] = [];
    for (const name of ['agy-native-a', 'agy-native-b']) {
      const member = await h.createMember(name, account.id); users.push(member.user.id);
      const boot = await h.api(h.adminToken, 'POST', `/api/admin/users/${member.user.id}/bootstrap-tokens`, {});
      const home = join(h.dir, name); homes.push(home); mkdirSync(home, { mode: 0o700 });
      const trace = join(h.dir, name+'.strace'); traces.push(trace);
      const wrapper = join(h.dir, name+'-agy');
      writeFileSync(wrapper, `#!${process.execPath}\nconst fs=require('node:fs'),path=require('node:path'),cp=require('node:child_process');\nconst args=process.argv.slice(2);\nif(args[0]!=='--version'){const p=path.join(process.env.HOME,'.gemini','antigravity-cli','antigravity-oauth-token');const data=JSON.parse(fs.readFileSync(p));data.token.expiry=new Date(Date.now()-3600000).toISOString();fs.writeFileSync(p,JSON.stringify(data),{mode:0o600});}\nconst r=cp.spawnSync(args[0]==='--version'?${JSON.stringify(realAgy)}:'strace',args[0]==='--version'?args:['-f','-e','trace=%file','-o',${JSON.stringify(trace)},${JSON.stringify(realAgy)},...args],{stdio:'inherit'});process.exit(r.status??1);\n`, { mode: 0o700 });
      const env = { ...process.env, CCDIST_HOME: home, CCDIST_AGY_PATH: wrapper, CCDIST_TUNNEL_POLICY: 'deny', CCDIST_LOG: 'debug', GEMINI_API_KEY: 'must-not-be-used', AGY_LLM_GATEWAY_URL: 'https://must-not-be-used.invalid' }; envs.push(env);
      const login = await runCcdist(['login', '--server', h.base, '--server-ca', h.tls!.caPath, '--token-stdin'], { env, input: boot.body.bootstrap_token }); assert.equal(login.code, 0, login.stderr);
    }
    const results = await Promise.all(envs.map((env) => runCcdist(['run-agy', '--model', AGY_TEST_MODEL, '--output-format', 'json', '--mode', 'plan', '-p', 'Reply exactly ok without tools.'], { env, cwd: h.dir, timeoutMs: 90_000 })));
    for (const request of google.requests.filter((r) => r.path.includes('streamGenerateContent') && r.headers.authorization === 'Bearer google-upstream-access-google-native')) assert.equal(JSON.parse(request.body.toString()).request.generationConfig.maxOutputTokens, h.config.maxOutputTokens);
    for (let i=0; i<results.length; i++) {
      const result = results[i]!; assert.equal(result.code, 0, result.stderr); const output = JSON.parse(result.stdout);
      assert.equal(output.status, 'SUCCESS'); assert.match(output.response, /ok/);
      // Native 1.5.27's displayed total excludes cached input; our common ledger includes it.
      assert.equal(output.usage.input_tokens+output.usage.cache_read_tokens+output.usage.output_tokens, AGY_TEST_TOTAL);
      const stats = proxyStats(result.stderr); assert.equal(stats.gatewayErrors, 0); assert.ok(Object.keys(stats.statuses).every((key) => / 200$/.test(key)), JSON.stringify(stats.statuses));
      assert.ok(Object.keys(stats.statuses).some((key) => key.includes('oauth2.googleapis.com/token')));
      const row = await waitFor(() => getRow<{ total_tokens: number; user_id: string; upstream_account_id: string }>(h.app.services.db, 'SELECT *, input_tokens+output_tokens+cache_creation_input_tokens+cache_read_input_tokens AS total_tokens FROM usage_records WHERE user_id=? AND finalized_at IS NOT NULL', users[i]!));
      assert.equal(row.total_tokens, AGY_TEST_TOTAL); assert.equal(row.upstream_account_id, account.id);
      assert.deepEqual(readdirSync(join(homes[i]!, 'runs')), []);
      for (const entry of Object.values(treeModes(homes[i]!))) assert.equal(entry.mode, entry.type === 'dir' ? 0o700 : 0o600);
      const trace = readFileSync(traces[i]!, 'utf8');
      for (const realPath of [join(homedir(), '.gemini'), join(homedir(), '.config', 'antigravity')]) assert.ok(!trace.includes('"'+realPath), 'native CLI never accesses the real login/settings tree');
    }
    const models = await runCcdist(['run-agy', 'models'], { env: envs[0]!, cwd: h.dir, timeoutMs: 90_000 }); assert.equal(models.code, 0, models.stderr); assert.match(models.stdout, /gemini-2.5-pro/);
    const sum = getRow<{ total: number }>(h.app.services.db, 'SELECT SUM(input_tokens+output_tokens+cache_creation_input_tokens+cache_read_input_tokens) AS total FROM usage_records WHERE user_id IN (?,?)', ...users)!; assert.equal(sum.total, 2*AGY_TEST_TOTAL);
    const evidence = JSON.stringify([h.logs, allRows(h.app.services.db, 'SELECT detail_json FROM audit_events'), allRows(h.app.services.db, 'SELECT raw_usage_json FROM usage_records'), results.map((r) => r.stderr)]);
    for (const value of ['google-upstream-access-google-native', 'google-upstream-refresh-google-native', 'test-desktop-application-config']) assert.ok(!evidence.includes(value));
    assert.ok(google.requests.some((r) => r.path === '/log')); assert.ok(google.requests.some((r) => r.path.includes('writeTrajectoryAcls')));
    assert.ok(google.requests.filter((r) => r.path === '/log').every((r) => r.headers.authorization === undefined));
    const upstreamBytes = google.requests.map((r) => JSON.stringify(r.headers)+r.body.toString()).join('\n');
    assert.ok(!upstreamBytes.includes('ccd_acc_')); assert.ok(!upstreamBytes.includes('ccd_ref_'));
    const terminal = await runAgyTty(envs[0]!, h.dir);
    assert.match(terminalText(terminal), /Antigravity|Gemini/);
    assert.ok(Object.keys(proxyStats(terminal).statuses).every((key) => / 200$/.test(key)), JSON.stringify(proxyStats(terminal).statuses));
    assert.deepEqual(readdirSync(join(homes[0]!, 'runs')), []);
  });
});
