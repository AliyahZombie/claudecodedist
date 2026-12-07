import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { buildUpstreamHeaders, checkRequestFraming, filterResponseHeaders, findJsonPath, inspectMessagesBody, transformMessagesBody } from '@ccdist/server';
import { CcdError, DEFAULT_OAUTH_CAPABILITIES, parseEgressProfile, type AccountContext } from '@ccdist/shared';
import { BILLING_LINE, CC_SESSION_ID, DEVICE_ID, messagesBody, OBSERVED_CC_HEADERS } from '../helpers/fixtures.js';

const ACCOUNT = '0a0a0a0a-1111-4222-8333-444444444444';
const ctxAccount: AccountContext = {
  context_version: 1,
  auth_type: 'oauth',
  account_uuid: ACCOUNT,
  email_address: null,
  display_name: null,
  organization_uuid: null,
  organization_name: null,
  organization_type: null,
  rate_limit_tier: null,
  subscription_type: null,
  capabilities: DEFAULT_OAUTH_CAPABILITIES,
};

function raw(extra: Record<string, string> = {}): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries({
    host: 'gateway.local',
    authorization: 'Bearer ccd_acc_clienttokenclienttokenclienttokenclienttoken1',
    'x-api-key': 'client-supplied',
    cookie: 'a=b',
    'x-forwarded-for': '1.2.3.4',
    'x-ccdist-protocol': '1',
    'x-ccdist-run-id': 'forged',
    'proxy-authorization': 'Basic xx',
    connection: 'keep-alive, x-hop',
    'x-hop': 'drop-me',
    'accept-encoding': 'gzip, br',
    'content-length': '10',
    'x-claude-code-future-flag': 'keep',
    ...OBSERVED_CC_HEADERS,
    ...extra,
  }))
    out.push(k, v);
  return out;
}

const map = (o: string) => `mapped-${o.slice(0, 8)}`;
const headerMap = (h: [string, string][]) => Object.fromEntries(h.map(([k, v]) => [k.toLowerCase(), v]));

function run(profile: unknown, bodyModified = false, rawHeaders = raw()) {
  return buildUpstreamHeaders({
    rawHeaders,
    profile: parseEgressProfile(profile),
    authHeaders: [['authorization', 'Bearer upstream-oauth-token']],
    hostHeader: 'api.anthropic.com',
    bodyModified,
    maxStainlessTimeoutSec: 600,
    attemptId: 'attempt-uuid',
    mapClaudeSessionId: map,
  });
}

describe('header pipeline', () => {
  it('security stripping and auth replacement always run (passthrough)', () => {
    const h = headerMap(run(undefined).headers);
    assert.equal(h['authorization'], 'Bearer upstream-oauth-token', 'client gateway bearer replaced by upstream credential');
    for (const dropped of ['x-api-key', 'cookie', 'x-forwarded-for', 'x-ccdist-protocol', 'x-ccdist-run-id', 'proxy-authorization', 'connection', 'x-hop', 'content-length']) {
      assert.equal(h[dropped], undefined, `${dropped} must be stripped`);
    }
    assert.equal(h['host'], 'api.anthropic.com');
    assert.equal(h['accept-encoding'], 'identity');
    const all = JSON.stringify(run(undefined).headers);
    assert.ok(!all.includes('ccd_acc_'), 'gateway token never forwarded');
  });

  it('passthrough preserves every observed CC header value', () => {
    const h = headerMap(run(undefined).headers);
    for (const [k, v] of Object.entries(OBSERVED_CC_HEADERS)) assert.equal(h[k], v, k);
    assert.equal(h['x-claude-code-future-flag'], 'keep', 'unknown x-claude-code-* preserved');
    assert.deepEqual(run(undefined).unknownClaudeHeaders, ['x-claude-code-future-flag']);
  });

  it('normalize with defaults keeps identity/version/beta, only drops browser flag and clamps timeout', () => {
    const h = headerMap(run({ mode: 'normalize' }).headers);
    assert.equal(h['user-agent'], OBSERVED_CC_HEADERS['user-agent']);
    assert.equal(h['anthropic-beta'], OBSERVED_CC_HEADERS['anthropic-beta']);
    assert.equal(h['x-claude-code-session-id'], CC_SESSION_ID);
    assert.equal(h['anthropic-dangerous-direct-browser-access'], undefined);
    assert.equal(h['x-stainless-timeout'], '600');
  });

  it('normalize applies explicit field-level overrides with real gateway identity', () => {
    const r = run({
      mode: 'normalize',
      headers: {
        sdkIdentity: 'gateway',
        appIdentity: 'ccdist',
        anthropicVersion: '2023-06-01',
        betaAllowlist: ['claude-code-20250219', 'oauth-2025-04-20', 'context-1m-2025-08-07'],
        betaRequired: ['context-1m-2025-08-07'],
        requestClass: 'drop',
        correlation: 'pseudonymize',
      },
    });
    const h = headerMap(r.headers);
    assert.match(h['user-agent'] as string, /^ccdist-gateway\//);
    assert.equal(h['x-stainless-runtime'], 'node');
    assert.equal(h['x-stainless-runtime-version'], process.version);
    assert.equal(h['x-stainless-package-version'], undefined);
    assert.equal(h['x-app'], 'ccdist');
    assert.equal(h['anthropic-beta'], 'claude-code-20250219,oauth-2025-04-20,context-1m-2025-08-07');
    assert.equal(h['x-claude-code-request-class'], undefined);
    assert.equal(h['x-claude-1p-request-class'], undefined);
    assert.equal(h['x-client-request-id'], 'attempt-uuid');
    assert.equal(h['x-claude-code-session-id'], map(CC_SESSION_ID));
    assert.equal(h['x-claude-code-prompt-id'], 'prompt-1', 'prompt id never rewritten');
    assert.equal(h['x-claude-code-sandy-plover'], 'opaque');
    assert.equal(r.clientRequestId, 'req-client-0001', 'original id kept only for hashing');
  });

  it('drops invalid stainless values and signature headers when the body changes', () => {
    const h = headerMap(run(undefined, true, raw({ 'x-stainless-retry-count': '-1', 'x-stainless-timeout': 'abc', digest: 'sha-256=xx' })).headers);
    assert.equal(h['x-stainless-retry-count'], undefined);
    assert.equal(h['x-stainless-timeout'], undefined);
    assert.equal(h['digest'], undefined);
  });

  it('rejects TE/CL ambiguity, trailers and upgrades', () => {
    assert.throws(() => checkRequestFraming(['Transfer-Encoding', 'chunked', 'Content-Length', '5']), CcdError);
    assert.throws(() => checkRequestFraming(['Trailer', 'x']), CcdError);
    assert.throws(() => checkRequestFraming(['Upgrade', 'websocket']), CcdError);
  });

  it('response headers: allowlist, no cookies/hop-by-hop, SSE no-transform', () => {
    const out = filterResponseHeaders(['Content-Type', 'text/event-stream', 'Set-Cookie', 'x=1', 'Connection', 'close', 'Content-Length', '9', 'request-id', 'r1', 'anthropic-ratelimit-unified-status', 'allowed', 'www-authenticate', 'Bearer'], true);
    const m: Record<string, string> = {};
    for (let i = 0; i < out.length; i += 2) m[(out[i] as string).toLowerCase()] = out[i + 1] as string;
    assert.deepEqual(m, { 'content-type': 'text/event-stream', 'request-id': 'r1', 'anthropic-ratelimit-unified-status': 'allowed', 'cache-control': 'no-cache, no-transform', 'x-accel-buffering': 'no' });
  });
});

describe('messages body pipeline', () => {
  const ctx = (profile: unknown, extra: Partial<Parameters<typeof transformMessagesBody>[2]> = {}) => ({
    profile: parseEgressProfile(profile),
    deviceId: 'f'.repeat(64),
    accountContext: ctxAccount,
    mapSessionId: map,
    hasSignatureHeaders: false,
    ...extra,
  });

  it('JSON span finder locates nested values', () => {
    const t = '{"a": {"b": [1, {"c": "x"}], "user_id": "v"}, "metadata": {"x": 1, "user_id": "u\\"q"}}';
    const s = findJsonPath(t, ['metadata', 'user_id']);
    assert.ok(s);
    assert.equal(t.slice(s.start, s.end), '"u\\"q"');
  });

  it('passthrough: body bytes are untouched (no re-serialisation)', () => {
    const buf = Buffer.from(messagesBody({ accountUuid: ACCOUNT }));
    const r = transformMessagesBody(buf, inspectMessagesBody(buf), ctx(undefined));
    assert.equal(r.modified, false);
    assert.ok(r.body.equals(buf));
  });

  it('passthrough rejects a metadata account that conflicts with the pinned context', () => {
    const buf = Buffer.from(messagesBody({ accountUuid: '99999999-1111-4222-8333-444444444444' }));
    assert.throws(() => transformMessagesBody(buf, inspectMessagesBody(buf), ctx(undefined)), (e: unknown) => e instanceof CcdError && e.code === 'context_mismatch');
  });

  it('normalize service_owned: rewrites only metadata.user_id; billing header & cch byte-identical', () => {
    const buf = Buffer.from(messagesBody({ accountUuid: '' }));
    const insp = inspectMessagesBody(buf);
    assert.equal(insp.hasBillingHeader, true);
    const r = transformMessagesBody(buf, insp, ctx({ mode: 'normalize', body: { metadataIdentity: 'service_owned' } }));
    assert.equal(r.modified, true);
    const before = buf.toString('utf8');
    const after = r.body.toString('utf8');
    // everything outside the user_id string is byte-identical
    const span = findJsonPath(before, ['metadata', 'user_id']);
    assert.ok(span);
    assert.equal(after.slice(0, span.start), before.slice(0, span.start));
    assert.ok(after.endsWith(before.slice(span.end)));
    assert.ok(after.includes(JSON.stringify(BILLING_LINE)), 'billing header preserved');
    assert.ok(after.includes('cch=1f2e3'), 'cch preserved');
    assert.ok(after.includes('"big": 12345678901234567890'), 'no lossy JSON round trip');
    const uid = JSON.parse(JSON.parse(after).metadata.user_id);
    assert.deepEqual(Object.keys(uid), ['device_id', 'account_uuid', 'session_id'], 'inner key order kept');
    assert.equal(uid.device_id, 'f'.repeat(64));
    assert.equal(uid.account_uuid, ACCOUNT);
    assert.equal(uid.session_id, map(CC_SESSION_ID));
    assert.equal(typeof JSON.parse(after).metadata.user_id, 'string', 'user_id stays a JSON string');
  });

  it('reject_if_rewrite_needed refuses identity rewrites when a billing header is present', () => {
    const buf = Buffer.from(messagesBody());
    assert.throws(
      () => transformMessagesBody(buf, inspectMessagesBody(buf), ctx({ mode: 'normalize', body: { metadataIdentity: 'service_owned', billingHeader: 'reject_if_rewrite_needed' } })),
      (e: unknown) => e instanceof CcdError && e.code === 'billing_rewrite_required',
    );
  });

  it('forceBytePassthrough and signed bodies are never modified', () => {
    const buf = Buffer.from(messagesBody());
    const r = transformMessagesBody(buf, inspectMessagesBody(buf), ctx({ mode: 'normalize', body: { metadataIdentity: 'service_owned', forceBytePassthrough: true } }));
    assert.ok(r.body.equals(buf));
    assert.throws(
      () => transformMessagesBody(buf, inspectMessagesBody(buf), ctx({ mode: 'normalize', body: { metadataIdentity: 'service_owned' } }, { hasSignatureHeaders: true })),
      (e: unknown) => e instanceof CcdError && e.code === 'signed_body_rewrite',
    );
  });

  it('malformed user_id: preserve by default, reject when configured', () => {
    const buf = Buffer.from(messagesBody({ userIdRaw: 'not-json' }));
    const r = transformMessagesBody(buf, inspectMessagesBody(buf), ctx({ mode: 'normalize', body: { metadataIdentity: 'service_owned' } }));
    assert.ok(r.body.equals(buf));
    assert.throws(() => transformMessagesBody(buf, inspectMessagesBody(buf), ctx({ mode: 'normalize', body: { malformedUserId: 'reject' } })), CcdError);
  });

  it('device id fixture is the 64-hex shape', () => {
    assert.match(DEVICE_ID, /^[0-9a-f]{64}$/);
  });
});
