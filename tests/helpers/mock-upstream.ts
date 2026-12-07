/**
 * Local mock of every managed upstream host (api / platform / mcp-proxy /
 * telemetry). The gateway maps each managed host to this origin; the original
 * host arrives in the Host header. Scenarios are chosen with `x-test-scenario`.
 */
import { createHash } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import zlib from 'node:zlib';
import { fullSse, jsonMessage, messageDelta, messageStart, sseEvent } from './fixtures.js';

export interface RecordedRequest {
  host: string;
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  rawHeaders: string[];
  body: Buffer;
}

export const UPSTREAM_PROFILE = {
  account: { uuid: '0a0a0a0a-1111-4222-8333-444444444444', email_address: 'pool-1@example.test', display_name: 'Pool One', has_claude_max: true },
  organization: { uuid: '0b0b0b0b-1111-4222-8333-444444444444', name: 'Example Org', organization_type: 'claude_max', rate_limit_tier: 'default_claude_max_20x' },
};

export class MockUpstream {
  readonly server: http.Server;
  readonly requests: RecordedRequest[] = [];
  origin = '';
  oauthCalls = 0;
  oauthRefreshTokensSeen: string[] = [];
  oauthBehavior: 'ok' | 'invalid_grant' | 'error500' = 'ok';
  oauthDelayMs = 50;
  oauthIssued = 0;
  /** resolves held SSE streams (scenario `hold`) */
  private holds: (() => void)[] = [];
  heldStarted: Promise<void> = Promise.resolve();
  /** scenario `bulk`: bytes written so far, SHA-256 and size of everything sent */
  bulk = { written: 0, total: 0, sha256: '', done: false, drainWaits: 0 };
  private heldStartedResolve: (() => void) | null = null;

  constructor() {
    this.server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const rec: RecordedRequest = {
          host: String(req.headers.host ?? ''),
          method: req.method ?? '',
          url: req.url ?? '',
          headers: req.headers,
          rawHeaders: req.rawHeaders,
          body: Buffer.concat(chunks),
        };
        this.requests.push(rec);
        void this.route(rec, req, res);
      });
    });
  }

  async start(): Promise<void> {
    await new Promise<void>((r) => this.server.listen(0, '127.0.0.1', r));
    this.origin = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }

  async close(): Promise<void> {
    for (const h of this.holds) h();
    this.server.closeAllConnections();
    await new Promise<void>((r) => this.server.close(() => r()));
  }

  armHold(): void {
    this.heldStarted = new Promise((r) => (this.heldStartedResolve = r));
  }

  releaseHolds(): void {
    const h = this.holds;
    this.holds = [];
    for (const f of h) f();
  }

  messagesRequests(): RecordedRequest[] {
    return this.requests.filter((r) => r.url.startsWith('/v1/messages'));
  }

  private async route(rec: RecordedRequest, req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const path = rec.url.split('?')[0];
    if (path === '/api/hello' || path === '/v1/oauth/hello') return json(res, 200, { hello: true });
    if (rec.method === 'POST' && path === '/v1/messages/count_tokens') return json(res, 200, { input_tokens: 42 });
    if (rec.method === 'GET' && path === '/v1/models') return json(res, 200, { data: [{ id: 'claude-sonnet-4-6', type: 'model', display_name: 'Claude Sonnet 4.6', created_at: '2026-01-01T00:00:00Z' }], has_more: false });
    if (rec.method === 'GET' && path?.startsWith('/v1/models/')) return json(res, 200, { id: path.slice('/v1/models/'.length), type: 'model', display_name: 'Test model', created_at: '2026-01-01T00:00:00Z' });
    if (rec.method === 'POST' && path === '/api/oauth/validate') return json(res, 200, { valid: true });
    if (rec.method === 'POST' && path === '/api/oauth/org') return json(res, 200, { organization_uuid: UPSTREAM_PROFILE.organization.uuid });
    if (rec.method === 'GET' && path === '/api/oauth/account') return json(res, 200, { memberships: [] });
    if (rec.method === 'GET' && path === '/api/claude_code/skills') return json(res, 200, { skills: [] });
    if (rec.method === 'GET' && path === '/api/claude_code/organizations/metrics_enabled') return json(res, 200, { enabled: false });
    if (rec.method === 'GET' && path === '/api/oauth/usage') return json(res, 200, { five_hour: { utilization: 12, resets_at: '2099-01-01T00:00:00Z' }, seven_day: { utilization: 34, resets_at: '2099-01-07T00:00:00Z' }, extra_usage: { is_enabled: false } }, { 'anthropic-ratelimit-unified-status': 'allowed', 'anthropic-ratelimit-unified-5h-utilization': '0.12', 'anthropic-ratelimit-requests-limit': '100', 'x-ratelimit-limit': '100', 'ratelimit-reset': '123', 'retry-after': '7' });
    if (rec.method === 'GET' && path === '/api/oauth/claude_cli/roles') return json(res, 200, { account: { role: 'user' }, organization: { role: 'user' } });
    if (rec.method === 'GET' && path === '/api/oauth/account/settings') return json(res, 200, { grove_enabled: false });
    if (rec.method === 'GET' && path === '/api/claude_code_grove') return json(res, 200, {});
    if (rec.method === 'GET' && path === '/api/organization/claude_code_first_token_date') return json(res, 200, { first_token_date: null });
    if (rec.method === 'GET' && path === '/api/claude_code/notification/preferences') return json(res, 200, {});
    if (rec.method === 'POST' && path === '/v1/oauth/token') return this.oauth(rec, res);
    if (rec.method === 'POST' && path === '/v1/messages') return this.messages(rec, req, res);
    if (rec.method === 'GET' && path === '/api/oauth/profile') return json(res, 200, UPSTREAM_PROFILE);
    if (rec.method === 'GET' && path === '/api/claude_code/settings') return json(res, 200, { uuid: 'mock-settings', checksum: 'mock-empty', settings: {} });
    if (rec.method === 'GET' && path === '/api/claude_code/policy_limits') return json(res, 200, { restrictions: {}, compliance_taints: [], monitoring_notice: null, defaults: {} }, { 'request-id': 'req_policy_fixture' });
    if (rec.method === 'GET' && path === '/v1/mcp_servers') return json(res, 200, { data: [{ id: 'srv_1' }], has_more: false, query: rec.url.split('?')[1] ?? null });
    if (path?.startsWith('/v1/mcp/')) {
      res.writeHead(200, { 'content-type': 'text/event-stream', 'mcp-session-id': 'mcp-1' });
      res.end(sseEvent('message', { jsonrpc: '2.0', id: 1, result: { usage: { input_tokens: 999 } } }));
      return;
    }
    if (path?.startsWith('/telemetry')) return json(res, 202, { accepted: true });
    // CC 2.1.337 auxiliary endpoints (synthetic, minimal shapes); `auth` echoes whether a credential arrived
    const auth = Boolean(rec.headers.authorization || rec.headers['x-api-key']);
    if (path !== undefined && /^\/api\/eval\/sdk-[A-Za-z0-9_-]+$/.test(path) && (rec.method === 'GET' || rec.method === 'POST')) return json(res, 200, { features: {}, mockAuth: auth });
    if (rec.method === 'GET' && path === '/api/claude_cli/bootstrap') return json(res, 200, { mockAuth: auth });
    if (rec.method === 'GET' && path === '/api/claude_code_penguin_mode') return json(res, 200, { enabled: false, mockAuth: auth });
    if (rec.method === 'GET' && path === '/api/directory/server-urls') return json(res, 200, { mockAuth: auth });
    if (rec.method === 'POST' && path === '/api/event_logging/v2/batch') return json(res, 200, { accepted: true, mockAuth: auth });
    json(res, 404, { type: 'error', error: { type: 'not_found_error', message: 'mock: no route' } });
  }

  private async oauth(rec: RecordedRequest, res: http.ServerResponse): Promise<void> {
    this.oauthCalls++;
    try {
      const b = JSON.parse(rec.body.toString('utf8')) as { refresh_token?: string };
      if (b.refresh_token) this.oauthRefreshTokensSeen.push(b.refresh_token);
    } catch {
      /* ignore */
    }
    await sleep(this.oauthDelayMs);
    if (this.oauthBehavior === 'invalid_grant') return json(res, 400, { error: 'invalid_grant', error_description: 'revoked' });
    if (this.oauthBehavior === 'error500') return json(res, 500, { error: 'server_error' });
    this.oauthIssued++;
    json(res, 200, { access_token: `upstream-access-${this.oauthIssued}-xxxxxxxx`, refresh_token: `upstream-refresh-${this.oauthIssued}-yyyyyyyy`, expires_in: 3600, scope: 'user:inference user:profile' });
  }

  private async messages(rec: RecordedRequest, req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    // Native tool acceptance fixture: a harmless Bash call, then the normal answer
    // once the unmodified CLI sends its actual tool_result back upstream.
    if (rec.body.includes('ccdist native tool fixture') && !rec.body.includes('tool_result')) {
      res.writeHead(200, { 'content-type': 'text/event-stream', 'request-id': 'req_native_tool' });
      res.end(messageStart('msg_native_tool')
        + sseEvent('content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'tool_ccdist_fixture', name: 'Bash', input: {} } })
        + sseEvent('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: JSON.stringify({ command: 'printf ccdist-native-tool-ok', description: 'Print a test fixture marker' }) } })
        + sseEvent('content_block_stop', { type: 'content_block_stop', index: 0 })
        + sseEvent('message_delta', { type: 'message_delta', delta: { stop_reason: 'tool_use', stop_sequence: null }, usage: { output_tokens: 20 } })
        + sseEvent('message_stop', { type: 'message_stop' }));
      return;
    }
    const scenario = String(rec.headers['x-test-scenario'] ?? 'sse');
    const sseHead = { 'content-type': 'text/event-stream; charset=utf-8', 'request-id': 'req_upstream_1', 'anthropic-ratelimit-unified-status': 'allowed', 'set-cookie': 'infra=1' };
    switch (scenario) {
      case 'json':
        return json(res, 200, jsonMessage(), { 'request-id': 'req_upstream_json' });
      case 'http-500':
        return json(res, 500, { type: 'error', error: { type: 'api_error', message: 'internal: prompt said reply ok' }, request_id: 'req_err' });
      case 'http-429':
        return json(res, 429, { type: 'error', error: { type: 'rate_limit_error', message: 'slow down' } }, { 'retry-after': '7' });
      case 'gzip': {
        const gz = zlib.gzipSync(Buffer.from(fullSse('msg_gzip')));
        res.writeHead(200, { ...sseHead, 'content-encoding': 'gzip' });
        // send in 3 pieces to exercise streaming inflate
        const a = Math.floor(gz.length / 3);
        res.write(gz.subarray(0, a));
        await sleep(5);
        res.write(gz.subarray(a, 2 * a));
        await sleep(5);
        res.end(gz.subarray(2 * a));
        return;
      }
      case 'sse-error':
        res.writeHead(200, sseHead);
        res.write(messageStart('msg_err'));
        await sleep(5);
        res.end(sseEvent('error', { type: 'error', error: { type: 'overloaded_error', message: 'Overloaded: prompt text' } }));
        return;
      case 'eof':
        res.writeHead(200, sseHead);
        res.write(messageStart('msg_eof'));
        await sleep(5);
        res.end(sseEvent('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'partial' } }));
        return;
      case 'abort-after-start':
      case 'abort-after-delta':
      case 'destroy-after-start': {
        res.writeHead(200, sseHead);
        res.write(messageStart('msg_abort'));
        if (scenario === 'abort-after-delta') res.write(messageDelta());
        if (scenario === 'destroy-after-start') {
          await sleep(20);
          res.socket?.destroy();
          return;
        }
        // hang until the client goes away
        await new Promise<void>((r) => {
          req.socket.once('close', () => r());
          this.holds.push(r);
        });
        return;
      }
      case 'bulk': {
        // a large SSE stream that honours backpressure (write() false → wait for drain); the
        // same delta buffer is reused, so the mock itself holds O(1) memory regardless of size
        const events = Number(rec.headers['x-test-bulk-events'] ?? 512);
        const start = Buffer.from(messageStart('msg_bulk'));
        const delta = Buffer.from(sseEvent('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'x'.repeat(16 * 1024 - 1) + '\u597d' } }));
        const end = Buffer.from(messageDelta() + sseEvent('message_stop', { type: 'message_stop' }));
        const h = createHash('sha256');
        this.bulk = { written: 0, total: start.length + events * delta.length + end.length, sha256: '', done: false, drainWaits: 0 };
        res.writeHead(200, sseHead);
        for (let i = -1; i <= events; i++) {
          if (res.destroyed) return;
          const b = i === -1 ? start : i === events ? end : delta;
          h.update(b);
          const ok = res.write(b);
          this.bulk.written += b.length;
          if (!ok) {
            this.bulk.drainWaits++;
            await new Promise<void>((r) => {
              res.once('drain', r);
              res.once('close', r);
            });
          }
        }
        this.bulk.sha256 = h.digest('hex');
        res.end();
        this.bulk.done = true;
        return;
      }
      case 'hold': {
        res.writeHead(200, sseHead);
        res.write(messageStart('msg_hold'));
        this.heldStartedResolve?.();
        await new Promise<void>((r) => this.holds.push(r));
        const rest = fullSse('msg_hold').slice(messageStart('msg_hold').length);
        res.end(rest);
        return;
      }
      default: {
        // `sse`: the researched stream, split at awkward boundaries (mid-line,
        // mid-multibyte UTF-8 sequence, between CR and LF) with small delays.
        res.writeHead(200, sseHead);
        const id = String(rec.headers['x-test-message-id'] ?? 'msg_01FIXTURE');
        const bytes = Buffer.from(fullSse(id, '\r\n'));
        const cuts = [7, 31, 200, 333, bytes.indexOf(Buffer.from('好')) + 1, bytes.indexOf(Buffer.from('🚀')) + 2, bytes.length - 40, bytes.length - 3];
        let prev = 0;
        for (const c of [...new Set(cuts)].filter((x) => x > 0 && x < bytes.length).sort((a, b) => a - b)) {
          res.write(bytes.subarray(prev, c));
          prev = c;
          await sleep(2);
        }
        res.end(bytes.subarray(prev));
      }
    }
  }
}

function json(res: http.ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  const b = Buffer.from(JSON.stringify(body));
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': String(b.length), ...headers });
  res.end(b);
}

export function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}
