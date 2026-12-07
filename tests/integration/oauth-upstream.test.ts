import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { CcdError } from '@ccdist/shared';
import { waitFinal } from '../helpers/db.js';
import { messagesBody } from '../helpers/fixtures.js';
import { startHarness, type Harness } from '../helpers/harness.js';

describe('upstream OAuth custody: single-flight refresh, CAS, invalid_grant, backoff', () => {
  let h: Harness;
  before(async () => {
    h = await startHarness();
  });
  after(async () => h.close());

  it('100 concurrent callers with an expired credential trigger exactly one upstream refresh', async () => {
    const acct = await h.addAccount({ name: 'exp-1', expires_at: Date.now() - 1000 });
    const calls0 = h.mock.oauthCalls;
    const creds = await Promise.all(Array.from({ length: 100 }, () => h.app.services.credentials.getValidCredential(acct.id)));
    assert.equal(h.mock.oauthCalls - calls0, 1);
    assert.equal(new Set(creds.map((c) => c.accessToken)).size, 1);
    assert.match(creds[0]!.accessToken!, /^upstream-access-\d+-/);
    assert.deepEqual(h.mock.oauthRefreshTokensSeen.at(-1), 'upstream-refresh-initial-exp-1', 'only the server-held upstream refresh token is used');
    const row = h.app.services.upstream.get(acct.id)!;
    assert.equal(row.credential_version, 2);
    assert.ok(row.access_expires_at! > Date.now() + 3_000_000);
    // rotated refresh token persisted encrypted
    const secret = h.app.services.upstream.decrypt(row);
    assert.equal(secret.type === 'oauth' && secret.refresh_token.startsWith('upstream-refresh-'), true);
    // still valid now: no further refresh
    await h.app.services.credentials.getValidCredential(acct.id);
    assert.equal(h.mock.oauthCalls - calls0, 1);
  });

  it('concurrent gateway messages with an expired account refresh once and all use the new bearer', async () => {
    const acct = await h.addAccount({ name: 'exp-2', expires_at: Date.now() - 1000 });
    const U = await h.createMember('vic', acct.id, { max_concurrent_requests: 20 });
    const calls0 = h.mock.oauthCalls;
    const n0 = h.mock.messagesRequests().length;
    const results = await Promise.all(Array.from({ length: 8 }, () => h.forward(U.run, { body: messagesBody() })));
    assert.ok(results.every((r) => r.status === 200));
    assert.equal(h.mock.oauthCalls - calls0, 1);
    const ups = h.mock.messagesRequests().slice(n0);
    assert.equal(ups.length, 8);
    assert.equal(new Set(ups.map((u) => u.headers.authorization)).size, 1);
    assert.notEqual(ups[0]!.headers.authorization, 'Bearer upstream-access-initial-exp-2');
    for (const r of results) await waitFinal(h, String(r.headers['x-ccdist-attempt-id']));
  });

  it('CAS rejects a stale writer', () => {
    const s = h.app.services;
    const acct = s.upstream.getByName('exp-1')!;
    const secret = s.upstream.decrypt(acct);
    assert.equal(s.upstream.casUpdateSecret(acct, secret, Date.now()), true);
    assert.equal(s.upstream.casUpdateSecret(acct, secret, Date.now()), false, 'second write with the old version loses');
  });

  it('invalid_grant marks the account reauth_required and stops further refresh attempts', async () => {
    const acct = await h.addAccount({ name: 'exp-3', expires_at: Date.now() - 1000 });
    const U = await h.createMember('wes', acct.id);
    h.mock.oauthBehavior = 'invalid_grant';
    try {
      const calls0 = h.mock.oauthCalls;
      const r = await h.forward(U.run, { body: messagesBody() });
      assert.equal(r.status, 503);
      assert.equal(h.app.services.upstream.get(acct.id)!.status, 'reauth_required');
      assert.equal(h.app.services.upstream.get(acct.id)!.last_error_code, 'invalid_grant');
      const r2 = await h.forward(U.run, { body: messagesBody() });
      assert.equal(r2.status, 503);
      assert.equal(h.mock.oauthCalls - calls0, 1, 'no refresh storm after invalid_grant');
      const sum = await h.api(h.adminToken, 'GET', `/api/admin/upstream-accounts/${acct.id}`);
      assert.equal(sum.body.status, 'reauth_required');
      // admin replaces the credential → active again
      const fixed = await h.api(h.adminToken, 'PATCH', `/api/admin/upstream-accounts/${acct.id}`, {
        credential: { access_token: 'upstream-access-reauthed-1', refresh_token: 'upstream-refresh-reauthed-1', expires_at: Date.now() + 3_600_000 },
      });
      assert.equal(fixed.body.status, 'active');
      assert.ok(!JSON.stringify(fixed.body).includes('reauthed'), 'secrets are write-only');
    } finally {
      h.mock.oauthBehavior = 'ok';
    }
  });

  it('transient refresh errors back off exponentially and keep the old ciphertext', async () => {
    const acct = await h.addAccount({ name: 'exp-4', expires_at: Date.now() - 1000 });
    h.mock.oauthBehavior = 'error500';
    try {
      const s = h.app.services;
      const before = s.upstream.get(acct.id)!;
      const calls0 = h.mock.oauthCalls;
      await assert.rejects(s.credentials.getValidCredential(acct.id), (e: unknown) => e instanceof CcdError && e.code === 'temporarily_unavailable');
      const row = s.upstream.get(acct.id)!;
      assert.ok(row.backoff_until! > Date.now());
      assert.equal(row.credential_version, before.credential_version);
      assert.equal(row.status, 'active');
      await assert.rejects(s.credentials.getValidCredential(acct.id), (e: unknown) => e instanceof CcdError && e.code === 'temporarily_unavailable' && e.retryAfter !== undefined);
      assert.equal(h.mock.oauthCalls - calls0, 1, 'no upstream call during backoff');
    } finally {
      h.mock.oauthBehavior = 'ok';
    }
  });
});
