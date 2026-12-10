import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { gzipSync } from 'node:zlib';
import { AntigravityUsageAccumulator, DEFAULT_AGY_CAPABILITIES, redactString, SseUsageTap, type RunSessionResponse } from '@ccdist/shared';
import { agyAppVersion, buildAgyChildEnv, sanitizeAgySettings, writeIsolatedAgyAppLogin, writeIsolatedAgyLogin } from '@ccdist/client';
import { constrainAntigravityModels, inspectAntigravityBody, parseSecretInput } from '@ccdist/server';
import { agyRequestBody, agyResponse, AGY_TEST_TOTAL } from '../helpers/antigravity.js';

function reduce(body: string, split = 1) {
  const acc = new AntigravityUsageAccumulator(); const tap = new SseUsageTap({}, acc);
  const bytes = Buffer.from(body); for (let i = 0; i < bytes.length; i += split) tap.push(bytes.subarray(i, i + split));
  tap.end(); return acc.snapshot();
}
const event = (value: unknown) => `data: ${JSON.stringify(value)}\r\n\r\n`;

describe('Antigravity token accounting', () => {
  it('uses cumulative checkpoints once; cached input and thinking are not double counted', () => {
    const snapshot = reduce('\uFEFF: heartbeat\r\n\r\n'+event(agyResponse(false))+event(agyResponse())+event(agyResponse()));
    assert.equal(snapshot.total_tokens, AGY_TEST_TOTAL);
    assert.equal(snapshot.usage.input_tokens, 80);
    assert.equal(snapshot.usage.output_tokens, 12);
    assert.equal(snapshot.usage.cache_read_input_tokens, 20);
    assert.equal(snapshot.usage.thinking_tokens, 7);
    assert.equal(snapshot.usage_state, 'final'); assert.equal(snapshot.saw_message_stop, true);
    assert.equal(snapshot.accounting_error, false);
  });
  it('keeps unknown, partial, truncated and complete responses distinct', () => {
    assert.equal(reduce(event({ response: { candidates: [] } })).usage_state, 'unknown');
    assert.equal(reduce(event(agyResponse(false))).usage_state, 'partial');
    const truncated = reduce('data: '+JSON.stringify(agyResponse()));
    assert.equal(truncated.usage_state, 'partial'); assert.equal(truncated.saw_message_stop, false); assert.equal(truncated.accounting_error, true);
    const acc = new AntigravityUsageAccumulator(); acc.onJsonMessage(agyResponse());
    assert.equal(acc.snapshot().usage_source, 'json'); assert.equal(acc.snapshot().total_tokens, 112);
  });
  it('rejects invalid counts and declared totals instead of silently recording exact usage', () => {
    for (const metadata of [{ promptTokenCount: -1, candidatesTokenCount: 2 }, { promptTokenCount: 1, cachedContentTokenCount: 2, candidatesTokenCount: 2 }, { promptTokenCount: 1, candidatesTokenCount: 2, totalTokenCount: 100 }, { promptTokenCount: Number.MAX_SAFE_INTEGER+1, candidatesTokenCount: 2 }]) {
      const response = agyResponse(); Object.assign(response.response, { usageMetadata: metadata });
      assert.equal(reduce(event(response)).accounting_error, true);
    }
    const unknown = reduce(event({ response: { usageMetadata: { thoughtsTokenCount: 3 } } }));
    assert.equal(unknown.total_tokens, null);
  });
  it('never retains response content, arbitrary usage strings, or upstream error messages', () => {
    const response = agyResponse(); response.response.candidates[0]!.content.parts[0]!.text = 'private response content';
    Object.assign(response.response.usageMetadata, { arbitrary: 'private secret' });
    assert.ok(!JSON.stringify(reduce(event(response))).includes('private'));
    const snapshot = reduce(event({ error: { code: 429, status: 'RESOURCE_EXHAUSTED', message: 'private prompt' } }));
    assert.equal(snapshot.error_type, 'RESOURCE_EXHAUSTED'); assert.ok(!JSON.stringify(snapshot).includes('private'));
  });
  it('recognizes protobuf zero counters only when the declared total establishes them', () => {
    const acc = new AntigravityUsageAccumulator();
    acc.onJsonMessage({ response: { usageMetadata: { totalTokenCount: 0 } } });
    assert.equal(acc.snapshot().total_tokens, 0); assert.equal(acc.snapshot().accounting_error, false);
    const unknown = new AntigravityUsageAccumulator(); unknown.onJsonMessage({ response: { usageMetadata: {} } });
    assert.equal(unknown.snapshot().total_tokens, null);
  });
});

describe('Antigravity request and isolation adapter', () => {
  it('checks desktop metadata without launching it and writes the desktop login privately', () => {
    const root = mkdtempSync(join(tmpdir(), 'ccdist-agy-app-'));
    try {
      mkdirSync(join(root, 'resources'));
      const pkg = Buffer.from(JSON.stringify({ name: 'antigravity', version: '2.39.0' }));
      const headerJson = Buffer.from(JSON.stringify({ files: { 'package.json': { size: pkg.length, offset: '0' } } }));
      const headerSize = 8 + ((headerJson.length + 3) & ~3);
      const archive = Buffer.alloc(8 + headerSize + pkg.length);
      archive.writeUInt32LE(4, 0); archive.writeUInt32LE(headerSize, 4); archive.writeUInt32LE(headerSize - 4, 8); archive.writeUInt32LE(headerJson.length, 12);
      headerJson.copy(archive, 16); pkg.copy(archive, 8 + headerSize);
      writeFileSync(join(root, 'resources', 'app.asar'), archive);
      writeFileSync(join(root, 'antigravity'), '');
      assert.equal(agyAppVersion(join(root, 'antigravity')), '2.39.0');
      const run = { access_token: 'ccd_acc_'+'a'.repeat(43), refresh_token: 'ccd_ref_'+'r'.repeat(43), expires_in: 900, session_expires_at: new Date(Date.now()+3600e3).toISOString(), account_context: { provider: 'antigravity', auth_type: 'oauth', email_address: null, capabilities: DEFAULT_AGY_CAPABILITIES } } as RunSessionResponse;
      const home = join(root, 'home'); writeIsolatedAgyAppLogin(home, run);
      const path = join(home, '.gemini', 'jetski-standalone-oauth-token');
      const token = JSON.parse(readFileSync(path, 'utf8'));
      assert.equal(token.token.access_token, run.access_token); assert.equal(token.token.refresh_token, run.refresh_token); if (process.platform !== 'win32') assert.equal(statSync(path).mode & 0o777, 0o600);
      archive.fill(0, 0, 16); writeFileSync(join(root, 'resources', 'app.asar'), archive);
      assert.throws(() => agyAppVersion(join(root, 'antigravity')), /cannot verify/);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
  it('advertises the gateway output ceiling without changing model identity or feature attributes', () => {
    const catalog = { models: { large: { maxOutputTokens: 262144, displayName: 'Original', supportsThinking: true }, small: { maxOutputTokens: 8192 } }, defaultAgentModelId: 'large' };
    const constrained = JSON.parse(constrainAntigravityModels(gzipSync(Buffer.from(JSON.stringify(catalog))), 'gzip', 128000, 10000).toString());
    assert.equal(constrained.models.large.maxOutputTokens, 128000); assert.equal(constrained.models.small.maxOutputTokens, 8192);
    assert.equal(constrained.models.large.displayName, 'Original'); assert.equal(constrained.models.large.supportsThinking, true); assert.equal(constrained.defaultAgentModelId, 'large');
    assert.throws(() => constrainAntigravityModels(Buffer.from('{}'), undefined, 128000, 10000));
  });
  it('inspects native and gzip requests without changing their bytes; bounds decompression', () => {
    const original = Buffer.from(agyRequestBody()); const compressed = gzipSync(original);
    assert.deepEqual(inspectAntigravityBody(original, undefined, 10000), { model: 'gemini-2.5-pro', maxTokens: 1024 });
    assert.deepEqual(inspectAntigravityBody(compressed, 'gzip', 10000), inspectAntigravityBody(original, undefined, 10000));
    assert.throws(() => inspectAntigravityBody(compressed, 'gzip', 10));
    assert.throws(() => inspectAntigravityBody(Buffer.from('{}'), undefined, 1000));
  });
  it('isolates HOME/XDG and drops account credentials, endpoint overrides and keyring access', () => {
    const parent = { HOME: '/real', PATH: '/usr/bin', TERM: 'xterm', GEMINI_API_KEY: 'secret', GOOGLE_APPLICATION_CREDENTIALS: '/real/adc', AGY_LLM_GATEWAY_URL: 'https://external', ANTIGRAVITY_LS_ADDRESS: '127.0.0.1:1', DBUS_SESSION_BUS_ADDRESS: 'real-dbus', ALL_PROXY: 'external', HTTPS_PROXY: 'external', CCDIST_HOME: '/real' };
    const env = buildAgyChildEnv(parent, { configDir: '/isolated', proxyUrl: 'http://127.0.0.1:1234', caCertPath: '/ca', bundlePath: '/bundle' });
    for (const key of ['GEMINI_API_KEY', 'GOOGLE_APPLICATION_CREDENTIALS', 'AGY_LLM_GATEWAY_URL', 'ANTIGRAVITY_LS_ADDRESS', 'DBUS_SESSION_BUS_ADDRESS', 'ALL_PROXY', 'CCDIST_HOME']) assert.equal(env[key], undefined, key);
    const isolated = process.platform === 'win32' ? '\\isolated' : '/isolated';
    assert.equal(env['HOME'], isolated); assert.equal(env['XDG_CONFIG_HOME'], join(isolated, '.config')); assert.equal(env['HTTPS_PROXY'], 'http://127.0.0.1:1234');
    if (process.platform === 'win32') { assert.equal(env['USERPROFILE'], isolated); assert.equal(env['APPDATA'], join(isolated, 'AppData', 'Roaming')); assert.equal(env['LOCALAPPDATA'], join(isolated, 'AppData', 'Local')); }
    assert.equal(env['AGY_CLI_FORCE_FILE_TOKEN_STORAGE'], 'true'); assert.equal(parent.HOME, '/real');
  });
  it('writes only service-owned tokens in the native consumer envelope, with private permissions', () => {
    const root = mkdtempSync(join(tmpdir(), 'ccdist-agy-adapter-'));
    try {
      const now = Date.now();
      const run = { access_token: 'ccd_acc_'+'a'.repeat(43), refresh_token: 'ccd_ref_'+'r'.repeat(43), expires_in: 900, session_expires_at: new Date(now+3600e3).toISOString(), account_context: { provider: 'antigravity', auth_type: 'oauth', email_address: null, capabilities: DEFAULT_AGY_CAPABILITIES } } as RunSessionResponse;
      const files = writeIsolatedAgyLogin(join(root, 'home'), run, now, { model: 'test', modelProvider: 'gemini', hooks: {} });
      const stored = JSON.parse(readFileSync(files.tokenPath, 'utf8'));
      assert.equal(stored.auth_method, 'consumer'); assert.equal(stored.token.access_token, run.access_token); assert.equal(stored.token.refresh_token, run.refresh_token);
      assert.equal(Date.parse(stored.token.expiry), now+900e3);
      if (process.platform !== 'win32') { assert.equal(statSync(files.tokenPath).mode & 0o777, 0o600); assert.equal(statSync(files.configDir).mode & 0o777, 0o700); }
      assert.deepEqual(JSON.parse(readFileSync(files.settingsPath, 'utf8')), { model: 'test' });
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
  it('requires the Google OAuth application config for refresh and imports the native token envelope', () => {
    const token = { access_token: 'google-test-access', refresh_token: 'google-test-refresh', expiry: new Date(Date.now()+3600e3).toISOString() };
    assert.throws(() => parseSecretInput('oauth', { token, auth_method: 'consumer' }, 'antigravity'), /client_secret/);
    const parsed = parseSecretInput('oauth', { token, auth_method: 'consumer', client_secret: 'desktop-app-config', id_token_email: 'test@example.invalid' }, 'antigravity');
    assert.equal(parsed.type, 'oauth'); if (parsed.type !== 'oauth') return;
    assert.equal(parsed.expires_at, Date.parse(token.expiry)); assert.equal(parsed.client_secret, 'desktop-app-config');
    assert.ok(!JSON.stringify(sanitizeAgySettings({ modelProvider: 'gemini', env: { GEMINI_API_KEY: 'secret' }, hooks: {}, permissions: { allow: ['command(git status)'] }, model: 'gemini-2.5-pro' })).includes('secret'));
  });
  it('redacts bare Google credentials and rejects them in persisted preferences', () => {
    for (const token of ['ya29.'+'a'.repeat(40), '1//'+'r'.repeat(40), 'GOCSPX-'+'s'.repeat(28)]) {
      assert.ok(!redactString('error '+token).includes(token));
      assert.deepEqual(sanitizeAgySettings({ model: token, permissions: { allow: ['command(echo '+token+')'] } }), {});
    }
  });
});
