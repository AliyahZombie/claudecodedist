import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { getRow, openDatabase, run as dbRun } from '@ccdist/server';
import { UsageAccumulator } from '@ccdist/shared';
import { record, reservation, waitFinal } from '../helpers/db.js';
import { messagesBody } from '../helpers/fixtures.js';
import { json, startHarness, waitFor, type Harness } from '../helpers/harness.js';
import { sleep } from '../helpers/mock-upstream.js';

describe('accounting state machine under aborts and upstream failures', () => {
  let h: Harness;
  let R: Awaited<ReturnType<Harness['createMember']>>;
  let accountId: string;
  before(async () => {
    h = await startHarness();
    accountId = (await h.addAccount({ name: 'f' })).id;
    R = await h.createMember('quinn', accountId, { max_concurrent_requests: 10 });
  });
  after(async () => h.close());

  const send = (scenario: string, onFirstChunk?: Parameters<Harness['forward']>[1]['onFirstChunk']) =>
    h.forward(R.run, { body: messagesBody(), headers: { 'x-test-scenario': scenario }, ...(onFirstChunk ? { onFirstChunk } : {}) });

  async function abortAfterFirstChunk(scenario: string): Promise<string> {
    let attemptId = '';
    await send(scenario, (req, res) => {
      attemptId = String(res.headers['x-ccdist-attempt-id']);
      // give the delta (if any) time to arrive, then hang up
      setTimeout(() => req.destroy(), 40);
    });
    return attemptId;
  }

  it('client abort after message_start → client_aborted + partial; reservation stays pending; upstream cancelled', async () => {
    const before = h.mock.requests.length;
    const id = await abortAfterFirstChunk('abort-after-start');
    const rec = await waitFinal(h, id);
    assert.equal(rec.status, 'client_aborted');
    assert.equal(rec.usage_state, 'partial');
    assert.equal(rec.usage_source, 'message_start');
    assert.equal(rec.input_tokens, 2, 'checkpoint kept as lower bound, not zero');
    assert.equal(rec.delivery_complete, 0);
    assert.equal(rec.protocol_complete, 0);
    assert.equal(rec.reconciliation_state, 'pending');
    assert.equal(reservation(h, id)?.state, 'pending', 'partial usage never releases the budget');
    assert.equal(h.mock.requests.length, before + 1);
    assert.equal(h.app.services.registry.size, 0, 'no leaked in-flight entries');
  });

  it('client abort after the final delta → client_aborted + final; settled once', async () => {
    const id = await abortAfterFirstChunk('abort-after-delta');
    const rec = await waitFinal(h, id);
    assert.equal(rec.status, 'client_aborted');
    assert.equal(rec.usage_state, 'final');
    assert.equal(rec.usage_source, 'message_delta');
    assert.equal(reservation(h, id)?.state, 'settled');
    assert.equal(reservation(h, id)?.settled_tokens, 15430);
    // idempotent finalizer: a second finalize is a no-op
    const again = h.app.services.usage.finalize(
      id,
      new UsageAccumulator().snapshot(),
      { status: 'gateway_error', httpStatus: null, errorCode: 'late', upstreamRequestId: null, protocolComplete: false, deliveryComplete: false, notSent: false },
      null,
      Date.now(),
      { seq: 99, events: [] },
    );
    assert.equal(again, false);
    assert.equal(record(h, id)?.status, 'client_aborted');
  });

  it('HTTP 500 from upstream → upstream_error + unknown; body/status passed through; message not stored', async () => {
    const r = await send('http-500');
    assert.equal(r.status, 500);
    assert.equal(json(r).error.type, 'api_error');
    const id = String(r.headers['x-ccdist-attempt-id']);
    const rec = await waitFinal(h, id);
    assert.equal(rec.status, 'upstream_error');
    assert.equal(rec.usage_state, 'unknown');
    assert.equal(rec.http_status, 500);
    assert.equal(rec.error_code, 'api_error');
    assert.equal(rec.input_tokens, null, 'unknown is not zero');
    assert.ok(!rec.raw_usage_json.includes('prompt said'), 'error.message is never persisted');
    assert.equal(reservation(h, id)?.state, 'pending');
  });

  it('HTTP 429 passes through Retry-After', async () => {
    const r = await send('http-429');
    assert.equal(r.status, 429);
    assert.equal(r.headers['retry-after'], '7');
    const rec = await waitFinal(h, String(r.headers['x-ccdist-attempt-id']));
    assert.equal(rec.status, 'upstream_error');
    assert.equal(rec.error_code, 'rate_limit_error');
  });

  it('SSE error event → upstream_error with partial checkpoint', async () => {
    const r = await send('sse-error');
    const rec = await waitFinal(h, String(r.headers['x-ccdist-attempt-id']));
    assert.equal(rec.status, 'upstream_error');
    assert.equal(rec.error_code, 'overloaded_error');
    assert.equal(rec.usage_state, 'partial');
  });

  it('EOF without message_stop → partial, protocol incomplete', async () => {
    const r = await send('eof');
    assert.equal(r.status, 200);
    const rec = await waitFinal(h, String(r.headers['x-ccdist-attempt-id']));
    assert.equal(rec.status, 'partial');
    assert.equal(rec.error_code, 'eof_without_message_stop');
    assert.equal(rec.protocol_complete, 0);
    assert.equal(rec.usage_state, 'partial');
  });

  it('upstream connection dropped mid-stream → upstream_error, client stream terminated', async () => {
    const r = await send('destroy-after-start');
    const id = String(r.headers['x-ccdist-attempt-id']);
    const rec = await waitFinal(h, id);
    assert.equal(rec.status, 'upstream_error');
    assert.equal(rec.error_code, 'upstream_stream_aborted');
    assert.equal(rec.usage_state, 'partial');
  });

  it('upstream unreachable before sending → 502 envelope, reservation released', async () => {
    const saved = h.config.upstreamOrigins['api.anthropic.com'];
    h.config.upstreamOrigins['api.anthropic.com'] = 'http://127.0.0.1:1';
    try {
      const r = await send('sse');
      assert.equal(r.status, 502);
      assert.equal(json(r).type, 'error');
      const row = await waitFor(() =>
        getRow<{ attempt_id: string; status: string; usage_state: string; error_code: string; finalized_at: number }>(
          h.app.services.db,
          "SELECT * FROM usage_records WHERE error_code='upstream_connect_failed' AND finalized_at IS NOT NULL",
        ),
      );
      assert.equal(row.status, 'upstream_error');
      assert.equal(row.usage_state, 'unknown');
      assert.equal(reservation(h, row.attempt_id)?.state, 'released', 'never sent → budget released');
    } finally {
      h.config.upstreamOrigins['api.anthropic.com'] = saved as string;
    }
  });

  it('revoking the session mid-stream aborts the request (interrupted)', async () => {
    const S = await h.createMember('rita', accountId);
    let attemptId = '';
    const p = h.forward(S.run, {
      body: messagesBody(),
      headers: { 'x-test-scenario': 'abort-after-start' },
      onFirstChunk: (_req, res) => {
        attemptId = String(res.headers['x-ccdist-attempt-id']);
      },
    });
    await waitFor(() => attemptId);
    assert.equal((await h.api(h.adminToken, 'DELETE', `/api/admin/users/${S.user.id}/sessions`)).status, 204);
    await p;
    const rec = await waitFinal(h, attemptId);
    assert.equal(rec.status, 'interrupted');
    assert.equal(rec.error_code, 'session_revoked');
  });

  it('admin reconciliation keeps observed values and settles the reservation', async () => {
    const id = await abortAfterFirstChunk('abort-after-start');
    await waitFinal(h, id);
    const r = await h.api(h.adminToken, 'POST', `/api/admin/usage/requests/${id}/reconcile`, {
      resolution: 'resolved',
      evidence: 'provider console export #42',
      usage: { input_tokens: 2, output_tokens: 50, cache_creation_input_tokens: 6042, cache_read_input_tokens: 9382 },
    });
    assert.equal(r.status, 200);
    assert.equal(r.body.reconciliation_state, 'resolved');
    assert.equal(r.body.output_tokens, 4, 'observed columns untouched');
    assert.equal(r.body.reconciliation.total_tokens, 15476);
    assert.equal(reservation(h, id)?.state, 'settled');
    assert.equal(reservation(h, id)?.settled_tokens, 15476);
  });
});

describe('quota admission', () => {
  let h: Harness;
  before(async () => {
    h = await startHarness();
  });
  after(async () => h.close());

  it('daily token quota (soft) rejects once exhausted with Retry-After', async () => {
    const acct = await h.addAccount({ name: 'q' });
    const U = await h.createMember('sam', acct.id, { quota_daily_tokens: 1000 });
    const r1 = await h.forward(U.run, { body: messagesBody() });
    assert.equal(r1.status, 200);
    await waitFinal(h, String(r1.headers['x-ccdist-attempt-id']));
    const r2 = await h.forward(U.run, { body: messagesBody() });
    assert.equal(r2.status, 429);
    assert.equal(json(r2).error.type, 'rate_limit_error');
    assert.ok(Number(r2.headers['retry-after']) > 0);
    const q = await h.api(U.login.access_token, 'GET', '/api/me/quota');
    assert.equal(q.body.daily.limit, 1000);
    assert.equal(q.body.daily.settled, 15430);
    assert.equal(q.body.daily.available, 0);
  });

  it('hard per-user concurrency limit', async () => {
    const acct = await h.addAccount({ name: 'c' });
    const U = await h.createMember('tina', acct.id, { max_concurrent_requests: 1 });
    let first = '';
    const p = h.forward(U.run, {
      body: messagesBody(),
      headers: { 'x-test-scenario': 'abort-after-start' },
      onFirstChunk: (req, res) => {
        first = String(res.headers['x-ccdist-attempt-id']);
        setTimeout(() => req.destroy(), 150);
      },
    });
    await waitFor(() => first);
    const r2 = await h.forward(U.run, { body: messagesBody() });
    assert.equal(r2.status, 429);
    await p;
    await waitFinal(h, first);
    const r3 = await h.forward(U.run, { body: messagesBody() });
    assert.equal(r3.status, 200, 'slot is freed after the first attempt finalizes');
  });
});

describe('restart recovery', () => {
  it('converges in_progress attempts and active leases after a crash', async () => {
    const h = await startHarness();
    try {
      const acct = await h.addAccount({ name: 'rr' });
      const U = await h.createMember('uma', acct.id);
      const r = await h.forward(U.run, { body: messagesBody() });
      const id = String(r.headers['x-ccdist-attempt-id']);
      await waitFinal(h, id);
      // simulate a crash mid-attempt: row + active reservation left behind on disk
      await h.restart(() => {
        const db = openDatabase(h.config.dbPath);
        dbRun(db, "UPDATE usage_records SET status='in_progress', finalized_at=NULL, usage_state='partial' WHERE attempt_id=?", id);
        dbRun(db, "UPDATE quota_reservations SET state='active', settled_tokens=NULL WHERE attempt_id=?", id);
        db.close();
      });
      assert.deepEqual(h.app.recovered, [id]);
      const rec = record(h, id);
      assert.equal(rec?.status, 'interrupted');
      assert.equal(rec?.reconciliation_state, 'pending');
      assert.equal(rec?.input_tokens, 2);
      assert.equal(reservation(h, id)?.state, 'pending');
      // the restarted server keeps serving the same sessions
      const r2 = await h.forward(U.run, { body: messagesBody() });
      assert.equal(r2.status, 200);
      await sleep(10);
    } finally {
      await h.close();
    }
  });
});
