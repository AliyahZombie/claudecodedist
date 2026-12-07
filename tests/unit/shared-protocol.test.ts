import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  CcdError,
  isValidTargetHost,
  makeErrorEnvelope,
  parseCapabilities,
  parseEgressProfile,
  parseForwardTarget,
  parseRefreshRequest,
  parseRfc3339,
  redactHeaders,
  redactString,
  redactValue,
} from '@ccdist/shared';

describe('forward protocol v1', () => {
  it('keeps the original origin-form target byte-for-byte', () => {
    const r = parseForwardTarget('/gateway/forward/v1/messages?beta=true&b=2&b=1&x=%2F');
    assert.ok(r.ok);
    assert.equal(r.value.path, '/v1/messages');
    assert.equal(r.value.query, 'beta=true&b=2&b=1&x=%2F');
    assert.equal(r.value.target, '/v1/messages?beta=true&b=2&b=1&x=%2F');
  });

  it('rejects invalid targets', () => {
    for (const bad of [
      '/gateway/forward',
      '/gateway/forward//evil.com/x',
      '/gateway/forwardv1/messages',
      '/gateway/forward/v1/../admin',
      '/gateway/forward/v1/%2e%2e/admin',
      '/gateway/forward/v1/mcp/a%2Fb',
      '/gateway/forward/v1/messages#frag',
      '/gateway/forward/v1/mes sages',
      '/gateway/forward/v1/messages\r\nX: y',
      '/gateway/forward/' + 'a'.repeat(9000),
    ]) {
      assert.equal(parseForwardTarget(bad).ok, false, bad);
    }
  });

  it('validates target hosts strictly', () => {
    assert.ok(isValidTargetHost('api.anthropic.com'));
    for (const bad of ['API.anthropic.com', 'api.anthropic.com:443', 'user@api.anthropic.com', '127.0.0.1', 'localhost', 'a..b', '-a.com', 'api.anthropic.com.']) {
      assert.equal(isValidTargetHost(bad), false, bad);
    }
  });
});

describe('oauth refresh contract', () => {
  it('parses a native refresh request', () => {
    const r = parseRefreshRequest({ grant_type: 'refresh_token', refresh_token: 'ccd_ref_xxxxxxxxxxxx', client_id: 'cid', scope: 'user:inference user:profile', expires_in: 3600 });
    assert.ok(r.ok);
    assert.deepEqual(r.value.scope, ['user:inference', 'user:profile']);
  });
  it('rejects other grants and malformed fields', () => {
    assert.deepEqual(parseRefreshRequest({ grant_type: 'password' }), { ok: false, error: 'unsupported_grant_type', description: 'only refresh_token is supported' });
    assert.equal((parseRefreshRequest({ grant_type: 'refresh_token', refresh_token: 'ccd_ref_xxxxxxxx' }) as { error: string }).error, 'invalid_client');
    assert.equal((parseRefreshRequest({ grant_type: 'refresh_token', refresh_token: 'ccd_ref_xxxxxxxx', client_id: 'c', scope: 'a"b' }) as { error: string }).error, 'invalid_scope');
    assert.equal((parseRefreshRequest({ grant_type: 'refresh_token', refresh_token: 'ccd_ref_xxxxxxxx', client_id: 'c', expires_in: -1 }) as { error: string }).error, 'invalid_request');
  });
});

describe('capabilities & egress profiles', () => {
  it('api_key accounts cannot claim subscription/account capabilities', () => {
    assert.deepEqual(parseCapabilities(undefined, 'api_key').nativeProfile, false);
    assert.throws(() => parseCapabilities({ mcpProxy: true }, 'api_key'), CcdError);
    assert.equal(parseCapabilities({ nativeStoredLogin: true }, 'oauth').nativeStoredLogin, true);
  });

  it('defaults are conservative passthrough/preserve', () => {
    const p = parseEgressProfile(undefined);
    assert.equal(p.mode, 'passthrough');
    assert.equal(p.body.billingHeader, 'preserve');
    assert.equal(p.body.metadataIdentity, 'preserve');
    assert.equal(p.headers.sdkIdentity, 'preserve');
    const n = parseEgressProfile({ mode: 'normalize' });
    assert.equal(n.body.billingHeader, 'preserve', 'normalize keeps billing by default');
    assert.equal(n.headers.correlation, 'preserve');
  });

  it('rewrite_authorized without a verified plugin fails closed; unknown fields rejected', () => {
    assert.throws(() => parseEgressProfile({ body: { billingHeader: 'rewrite_authorized' } }), /plugin/);
    assert.throws(() => parseEgressProfile({ headers: { template: '{{secret}}' } }), /unknown field/);
    assert.throws(() => parseEgressProfile({ headers: { betaAllowlist: ['a'], betaRequired: ['b'] } }), /not in betaAllowlist/);
  });
});

describe('errors, validation, redaction', () => {
  it('error envelope shape', () => {
    assert.deepEqual(makeErrorEnvelope('quota_exceeded', 'no budget', 'r1'), { error: { code: 'quota_exceeded', message: 'no budget', request_id: 'r1', retryable: true } });
    assert.equal(new CcdError('quota_exceeded').status, 429);
  });

  it('RFC 3339 requires an explicit timezone', () => {
    assert.equal(parseRfc3339('2026-12-01T00:00:00Z'), Date.UTC(2026, 11, 1));
    assert.equal(parseRfc3339('2026-12-01T08:00:00+08:00'), Date.UTC(2026, 11, 1));
    assert.equal(parseRfc3339('2026-12-01T00:00:00'), null);
    assert.equal(parseRfc3339('2026-12-01'), null);
  });

  it('redacts bearer / refresh / api keys / secret fields', () => {
    const s = redactString('Authorization: Bearer ccd_acc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA refresh_token=ccd_ref_BBBBBBBBBBBB key sk-ant-api03-CCCCCCCCCCCC');
    assert.ok(!s.includes('AAAAAAAA'));
    assert.ok(!s.includes('BBBBBBBB'));
    assert.ok(!s.includes('CCCCCCCC'));
    const h = redactHeaders({ authorization: 'Bearer x', 'x-api-key': 'k', cookie: 'c', 'content-type': 'application/json', 'x-unknown': 'v' });
    assert.deepEqual(h, { authorization: '[REDACTED]', 'x-api-key': '[REDACTED]', cookie: '[REDACTED]', 'content-type': 'application/json', 'x-unknown': '[REDACTED]' });
    const v = redactValue({ refresh_token: 'r', nested: { api_key: 'k', client_secret: 's', password: 'p', ok: 'fine' }, list: ['Bearer abc.def'] }) as any;
    assert.equal(v.refresh_token, '[REDACTED]');
    assert.equal(v.nested.api_key, '[REDACTED]');
    assert.equal(v.nested.client_secret, '[REDACTED]');
    assert.equal(v.nested.password, '[REDACTED]');
    assert.equal(v.nested.ok, 'fine');
    assert.equal(v.list[0], 'Bearer [REDACTED]');
  });
});
