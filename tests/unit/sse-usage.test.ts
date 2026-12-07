import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { computeTotal, reduceSseBytes, SseParser, UsageAccumulator, type SseEvent } from '@ccdist/shared';
import { DELTA_USAGE, EXPECTED_TOTAL, fullSse, jsonMessage, messageDelta, messageStart, sseEvent, START_USAGE } from '../helpers/fixtures.js';

const enc = (s: string) => Buffer.from(s, 'utf8');

function parseAll(chunks: Buffer[]): SseEvent[] {
  const p = new SseParser();
  const out: SseEvent[] = [];
  for (const c of chunks) out.push(...p.push(c));
  out.push(...p.end());
  return out;
}

describe('SseParser', () => {
  it('produces identical events for every possible single split point (LF, CRLF, CR)', () => {
    for (const eol of ['\n', '\r\n', '\r']) {
      const text = fullSse('msg_x', eol).replaceAll('\n', eol === '\n' ? '\n' : eol).replace(/\r\r\n/g, '\r\n');
      const bytes = enc(text);
      const reference = parseAll([bytes]);
      assert.ok(reference.length >= 7, `expected events for eol ${JSON.stringify(eol)}`);
      for (let i = 1; i < bytes.length; i++) {
        const got = parseAll([bytes.subarray(0, i), bytes.subarray(i)]);
        assert.deepEqual(got, reference, `split at ${i} eol=${JSON.stringify(eol)}`);
      }
    }
  });

  it('handles byte-by-byte delivery including multibyte UTF-8 split across chunks', () => {
    const bytes = enc(fullSse('msg_utf8', '\r\n'));
    const singles = [...bytes].map((b) => Buffer.from([b]));
    const events = parseAll(singles);
    const delta = events.find((e) => e.event === 'content_block_delta');
    assert.ok(delta);
    assert.match(delta.data, /ok — 好的 ✓ 🚀/);
  });

  it('joins multiple data lines with \\n, ignores comments/heartbeats, strips BOM, keeps event name', () => {
    const text = '\uFEFF: keepalive\n\nevent: custom\ndata: line1\ndata:line2\nid: 7\nretry: 100\n\n:\n\ndata: no-event-name\n\n';
    const events = parseAll([enc(text)]);
    assert.deepEqual(events, [
      { event: 'custom', data: 'line1\nline2', truncated: false },
      { event: null, data: 'no-event-name', truncated: false },
    ]);
  });

  it('dispatches a truncated final event without the terminating blank line', () => {
    const events = parseAll([enc('event: message_delta\ndata: {"type":"message_delta"}')]);
    assert.deepEqual(events, [{ event: 'message_delta', data: '{"type":"message_delta"}', truncated: true }]);
  });

  it('enforces line and event size limits without crashing', () => {
    const p = new SseParser({ maxLineBytes: 64, maxEventBytes: 100 });
    const long = 'data: ' + 'x'.repeat(200) + '\n\n';
    const big = 'data: ' + 'y'.repeat(50) + '\n' + 'data: ' + 'y'.repeat(50) + '\n\n';
    const ok = 'data: fine\n\n';
    const out = [...p.push(enc(long)), ...p.push(enc(big)), ...p.push(enc(ok)), ...p.end()];
    assert.deepEqual(out, [{ event: null, data: 'fine', truncated: false }]);
    assert.deepEqual(p.errors, ['line_too_long', 'event_too_large']);
  });
});

describe('UsageAccumulator (checkpoint merge rules)', () => {
  it('researched live numbers: start + repeated final delta = 15430, never 30860', () => {
    const snap = reduceSseBytes([enc(fullSse())]);
    assert.equal(snap.usage.input_tokens, 2);
    assert.equal(snap.usage.output_tokens, 4);
    assert.equal(snap.usage.cache_creation_input_tokens, 6042);
    assert.equal(snap.usage.cache_read_input_tokens, 9382);
    assert.equal(snap.usage.cache_creation_5m_input_tokens, 0);
    assert.equal(snap.usage.cache_creation_1h_input_tokens, 6042);
    assert.equal(snap.usage.thinking_tokens, 0);
    assert.equal(snap.total_tokens, 15430);
    assert.equal(snap.total_tokens, EXPECTED_TOTAL);
    assert.notEqual(snap.total_tokens, 30860);
    assert.notEqual(snap.total_tokens, 15430 + 6042, 'cache sub-buckets must not be added again');
    assert.equal(snap.usage_state, 'final');
    assert.equal(snap.usage_source, 'message_delta');
    assert.equal(snap.stop_reason, 'end_turn');
    assert.equal(snap.saw_message_stop, true);
    assert.equal(snap.upstream_model, 'claude-haiku-4-5-20251001');
    assert.equal(snap.upstream_message_id, 'msg_01FIXTURE');
    assert.equal(snap.service_tier, 'standard');
    assert.equal(snap.delta_usage_event_count, 1);
    // raw keeps start, last delta, resolved, provenance and unknown future keys
    assert.deepEqual((snap.raw['message_start'] as Record<string, unknown>)['inference_geo'], 'us');
    assert.deepEqual((snap.raw['message_start'] as Record<string, unknown>)['speed'], 'standard');
    assert.deepEqual(snap.raw['last_message_delta'], DELTA_USAGE);
    assert.equal((snap.raw['field_sources'] as Record<string, string>)['input_tokens'], 'message_delta');
    assert.equal((snap.raw['field_sources'] as Record<string, string>)['cache_creation_1h_input_tokens'], 'message_start');
    assert.equal(snap.raw['cache_creation_breakdown_mismatch'], undefined);
  });

  it('is independent of chunking (every split point yields the same snapshot)', () => {
    const bytes = enc(fullSse('msg_chunk', '\r\n'));
    const ref = reduceSseBytes([bytes]);
    for (let i = 1; i < bytes.length; i += 3) {
      const s = reduceSseBytes([bytes.subarray(0, i), bytes.subarray(i)]);
      assert.deepEqual(s.usage, ref.usage);
      assert.equal(s.total_tokens, 15430);
    }
  });

  it('multiple deltas REPLACE (latest wins), never accumulate', () => {
    const s = reduceSseBytes([
      enc(messageStart('m', { input_tokens: 10, output_tokens: 1 })),
      enc(messageDelta({ output_tokens: 50 }, null)),
      enc(messageDelta({ output_tokens: 120 }, null)),
      enc(messageDelta({ input_tokens: 10, output_tokens: 130, cache_creation_input_tokens: 0, cache_read_input_tokens: 0 }, 'max_tokens')),
      enc(sseEvent('message_stop', { type: 'message_stop' })),
    ]);
    assert.equal(s.usage.output_tokens, 130);
    assert.equal(s.usage.input_tokens, 10);
    assert.equal(s.total_tokens, 140);
    assert.equal(s.delta_usage_event_count, 3);
    assert.equal(s.stop_reason, 'max_tokens');
  });

  it('fields omitted by a delta keep the last known value and its provenance; missing is not zero', () => {
    const s = reduceSseBytes([enc(messageStart('m', { input_tokens: 7, cache_read_input_tokens: 3, output_tokens: 1 })), enc(messageDelta({ output_tokens: 9 }))]);
    assert.equal(s.usage.input_tokens, 7);
    assert.equal(s.field_sources.input_tokens, 'message_start');
    assert.equal(s.usage.output_tokens, 9);
    assert.equal(s.field_sources.output_tokens, 'message_delta');
    assert.equal(s.usage.cache_creation_input_tokens, null, 'never observed -> unknown, not 0');
    assert.equal(s.total_tokens, null);
    assert.equal(s.usage_state, 'final');
  });

  it('explicit null / invalid values in the last delta become unknown + anomaly', () => {
    const s = reduceSseBytes([enc(messageStart('m', START_USAGE)), enc(messageDelta({ ...DELTA_USAGE, output_tokens: null, input_tokens: -1 }))]);
    assert.equal(s.usage.output_tokens, null);
    assert.equal(s.usage.input_tokens, null);
    assert.ok(s.anomalies.includes('null:output_tokens@message_delta'));
    assert.ok(s.anomalies.includes('invalid:input_tokens@message_delta'));
    assert.equal(s.accounting_error, true);
    assert.equal(s.total_tokens, null);
  });

  it('thinking tokens are a breakdown of output and are never added', () => {
    const s = reduceSseBytes([enc(messageStart('m', { input_tokens: 1, output_tokens: 1, cache_creation_input_tokens: 0, cache_read_input_tokens: 0 })), enc(messageDelta({ output_tokens: 100, output_tokens_details: { thinking_tokens: 60 } }))]);
    assert.equal(s.usage.thinking_tokens, 60);
    assert.equal(s.usage.output_tokens, 100);
    assert.equal(s.total_tokens, 101);
  });

  it('flags a cache breakdown mismatch without "fixing" the total', () => {
    const s = reduceSseBytes([enc(messageStart('m', { input_tokens: 1, output_tokens: 1, cache_creation_input_tokens: 10, cache_read_input_tokens: 0, cache_creation: { ephemeral_5m_input_tokens: 3, ephemeral_1h_input_tokens: 3 } }))]);
    assert.equal(s.usage.cache_creation_input_tokens, 10);
    assert.equal(s.raw['cache_creation_breakdown_mismatch'], true);
  });

  it('start only (client abort) = partial checkpoint lower bound', () => {
    const s = reduceSseBytes([enc(messageStart())]);
    assert.equal(s.usage_state, 'partial');
    assert.equal(s.usage_source, 'message_start');
    assert.equal(s.total_tokens, 15430);
  });

  it('message_stop without any usage is never final zero', () => {
    const s = reduceSseBytes([enc(sseEvent('message_stop', { type: 'message_stop' }))]);
    assert.equal(s.usage_state, 'unknown');
    assert.equal(s.total_tokens, null);
  });

  it('delta without stop_reason stays partial; error events keep only the type', () => {
    const s = reduceSseBytes([enc(messageStart()), enc(messageDelta(DELTA_USAGE, null)), enc(sseEvent('error', { type: 'error', error: { type: 'overloaded_error', message: 'secret prompt' } }))]);
    assert.equal(s.usage_state, 'partial');
    assert.equal(s.error_type, 'overloaded_error');
    assert.ok(!JSON.stringify(s.raw).includes('secret prompt'));
  });

  it('bad JSON / type mismatch are parser errors that never touch numbers', () => {
    const s = reduceSseBytes([enc(messageStart()), enc('event: message_delta\ndata: {not json\n\n'), enc('event: message_delta\ndata: {"type":"message_start"}\n\n'), enc('data: [DONE]\n\n')]);
    assert.equal(s.total_tokens, 15430);
    assert.deepEqual(s.parser_errors, ['invalid_json:message_delta', 'event_type_mismatch:message_delta']);
    assert.equal(s.accounting_error, true);
  });

  it('events without an event: field are typed from the payload', () => {
    const text = fullSse().replace(/^event: .*\n/gm, '');
    const s = reduceSseBytes([enc(text)]);
    assert.equal(s.total_tokens, 15430);
    assert.equal(s.usage_state, 'final');
  });

  it('redacts secret-looking unknown usage values in raw', () => {
    const s = reduceSseBytes([enc(messageStart('m', { ...START_USAGE, future_field: 'Bearer ccd_acc_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG', other: { x: 1 } }))]);
    const raw = JSON.stringify(s.raw);
    assert.ok(!raw.includes('ccd_acc_abcdefghij'));
    assert.ok(raw.includes('"other":{"x":1}'));
  });

  it('non-streaming JSON extractor uses the same field mapping', () => {
    const acc = new UsageAccumulator();
    acc.onJsonMessage(jsonMessage());
    const s = acc.snapshot();
    assert.equal(s.usage_state, 'final');
    assert.equal(s.usage_source, 'json');
    assert.equal(s.total_tokens, 100);
    assert.equal(s.usage.cache_creation_5m_input_tokens, 30);
    assert.equal(computeTotal(s.usage), 100);
  });
});
