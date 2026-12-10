/** Test harness: temp SQLite, random keys, gateway + mock upstream, HTTP helpers. */
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApp, defaultConfig, runCli, type App, type ServerConfig } from '@ccdist/server';
import type { LoginResponse, RunSessionResponse } from '@ccdist/shared';
import { MockUpstream } from './mock-upstream.js';
import { createTestServerTls, type TestTls } from './tls.js';

export interface HttpResult {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
  /** wall-clock arrival of each chunk */
  chunks: { at: number; data: Buffer }[];
}

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
  /** called with the raw request when the first response chunk arrives */
  onFirstChunk?: (req: http.ClientRequest, res: http.IncomingMessage) => void;
  /** trusted CA for https:// bases */
  ca?: string;
}

export function httpRequest(base: string, path: string, opts: RequestOptions = {}): Promise<HttpResult> {
  const url = new URL(base);
  return new Promise((resolve, reject) => {
    const body = opts.body === undefined ? undefined : Buffer.isBuffer(opts.body) ? opts.body : Buffer.from(opts.body);
    const mod = url.protocol === 'https:' ? https : http;
    const req = mod.request(
      {
        ...(url.protocol === 'https:' ? { ca: opts.ca ?? defaultCa } : {}),
        hostname: url.hostname,
        port: url.port,
        method: opts.method ?? 'GET',
        path,
        headers: { ...(opts.headers ?? {}), ...(body ? { 'content-length': String(body.length) } : {}) },
        agent: false,
      },
      (res) => {
        const chunks: { at: number; data: Buffer }[] = [];
        let first = true;
        res.on('data', (c: Buffer) => {
          chunks.push({ at: Date.now(), data: c });
          if (first) {
            first = false;
            opts.onFirstChunk?.(req, res);
          }
        });
        const done = () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks.map((c) => c.data)), chunks });
        res.on('end', done);
        res.on('error', done);
        res.on('close', done);
      },
    );
    req.on('error', (e) => {
      if ((e as NodeJS.ErrnoException).code === 'ECONNRESET' || req.destroyed) resolve({ status: 0, headers: {}, body: Buffer.alloc(0), chunks: [] });
      else reject(e);
    });
    req.end(body);
  });
}

let defaultCa: string | undefined;

export function json<T = any>(r: HttpResult): T {
  return JSON.parse(r.body.toString('utf8')) as T;
}

export interface Harness {
  app: App;
  base: string;
  mock: MockUpstream;
  config: ServerConfig;
  dir: string;
  adminToken: string;
  /** server TLS material when started with `{ tls: true }` */
  tls: TestTls | null;
  /** every line the server logged (kept for redaction audits) */
  logs: string[];
  api<T = any>(token: string | null, method: string, path: string, body?: unknown): Promise<{ status: number; body: T; headers: http.IncomingHttpHeaders }>;
  addAccount(input: { name: string; auth_type?: 'oauth' | 'api_key'; egress_profile?: unknown; expires_at?: number; capabilities?: unknown; max_concurrency?: number }): Promise<any>;
  createMember(username: string, accountId: string, extra?: Record<string, unknown>): Promise<{ user: any; login: LoginResponse; run: RunSessionResponse }>;
  login(bootstrapToken: string, installationId?: string): Promise<LoginResponse>;
  createRun(controlAccess: string): Promise<RunSessionResponse>;
  forward(run: { access_token: string; run_id: string; context_version: number }, opts: { host?: string; method?: string; path?: string; body?: string | Buffer; headers?: Record<string, string>; onFirstChunk?: RequestOptions['onFirstChunk'] }): Promise<HttpResult>;
  /** graceful close, optional offline DB mutation (crash simulation), start again */
  restart(whileStopped?: () => void): Promise<void>;
  close(): Promise<void>;
}

export function randomKey(): string {
  return randomBytes(32).toString('base64');
}

export async function startHarness(overrides: Partial<ServerConfig> = {}, opts: { tls?: boolean } = {}): Promise<Harness> {
  const tls = opts.tls ? createTestServerTls() : null;
  if (tls) defaultCa = tls.caPem;
  const mock = new MockUpstream();
  await mock.start();
  const dir = mkdtempSync(join(tmpdir(), 'ccdist-test-'));
  const dbPath = join(dir, 'db', 'ccdist.sqlite');
  const masterKey = randomKey();
  const config = defaultConfig({
    dbPath,
    masterKeys: new Map([['k1', Buffer.from(masterKey, 'base64')]]),
    masterKeyId: 'k1',
    cursorKey: randomBytes(32),
    allowInsecureUpstream: true,
    upstreamOrigins: {
      'api.anthropic.com': mock.origin,
      'platform.claude.com': mock.origin,
      'mcp-proxy.anthropic.com': mock.origin,
      'telemetry.example.test': mock.origin,
    },
    upstreamOAuthTokenUrl: `${mock.origin}/v1/oauth/token`,
    telemetryRoutes: [{ host: 'telemetry.example.test', path: '/telemetry/*', methods: ['POST'] }],
    scryptParams: { N: 1024, r: 8, p: 1, maxmem: 64 * 1024 * 1024 },
    checkpointIntervalMs: 20,
    loginRateLimitPerMinute: 1000,
    ...(tls ? { tls: { certPath: tls.certPath, keyPath: tls.keyPath } } : {}),
    ...overrides,
  });

  // Provision the first admin through the real operator CLI.
  const cli = await runCli(['bootstrap-admin', '--db', dbPath, '--username', 'root'], { CCDIST_MASTER_KEY: masterKey });
  if (cli.code !== 0) throw new Error(`cli failed: ${cli.stdout}`);
  const adminBoot = (JSON.parse(cli.stdout) as { bootstrap_token: string }).bootstrap_token;
  const env = { CCDIST_MASTER_KEY: masterKey };
  const { UPSTREAM_PROFILE } = await import('./mock-upstream.js');
  const add = await runCli(['add-upstream', '--db', dbPath, '--name', 'admin-pool', '--auth-type', 'oauth', '--credential-stdin'], env, () =>
    JSON.stringify({ access_token: 'upstream-access-admin-pool', refresh_token: 'upstream-refresh-admin-pool', expires_at: Date.now() + 3_600_000, profile: UPSTREAM_PROFILE }),
  );
  if (add.code !== 0) throw new Error(`cli add-upstream failed: ${add.stdout}`);
  const bind = await runCli(['bind-upstream', '--db', dbPath, '--username', 'root', '--account', 'admin-pool'], env);
  if (bind.code !== 0) throw new Error(`cli bind-upstream failed: ${bind.stdout}`);

  const logs: string[] = [];
  const log = (m: string) => {
    logs.push(m);
  };
  let app = createApp(config, { log });
  const scheme = tls ? 'https' : 'http';
  let base = `${scheme}://127.0.0.1:${(await app.listen(0, '127.0.0.1')).port}`;

  const h: Harness = {
    get app() {
      return app;
    },
    get base() {
      return base;
    },
    mock,
    config,
    dir,
    tls,
    logs,
    adminToken: '',
    async api(token, method, path, body) {
      const headers: Record<string, string> = {};
      if (token) headers['authorization'] = `Bearer ${token}`;
      if (body !== undefined) headers['content-type'] = 'application/json';
      const r = await httpRequest(base, path, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
      const text = r.body.toString('utf8');
      return { status: r.status, headers: r.headers, body: text ? JSON.parse(text) : null };
    },
    async login(bootstrapToken, installationId = 'install-test-0001') {
      const r = await h.api<LoginResponse>(null, 'POST', '/api/auth/login', { bootstrap_token: bootstrapToken, installation_id: installationId });
      if (r.status !== 200) throw new Error(`login failed ${r.status} ${JSON.stringify(r.body)}`);
      return r.body;
    },
    async createRun(controlAccess) {
      const r = await h.api<RunSessionResponse>(controlAccess, 'POST', '/api/client/run-sessions');
      if (r.status !== 201) throw new Error(`run-session failed ${r.status} ${JSON.stringify(r.body)}`);
      return r.body;
    },
    async addAccount(input) {
      const authType = input.auth_type ?? 'oauth';
      const credential =
        authType === 'oauth'
          ? { access_token: `upstream-access-initial-${input.name}`, refresh_token: `upstream-refresh-initial-${input.name}`, expires_at: input.expires_at ?? Date.now() + 3_600_000, profile: (await import('./mock-upstream.js')).UPSTREAM_PROFILE }
          : { api_key: `sk-ant-api03-test-${input.name}-0000` };
      const r = await h.api(h.adminToken, 'POST', '/api/admin/upstream-accounts', {
        name: input.name,
        auth_type: authType,
        credential,
        ...(input.egress_profile !== undefined ? { egress_profile: input.egress_profile } : {}),
        ...(input.capabilities !== undefined ? { capabilities: input.capabilities } : {}),
        ...(input.max_concurrency !== undefined ? { max_concurrency: input.max_concurrency } : {}),
      });
      if (r.status !== 201) throw new Error(`add account failed ${r.status} ${JSON.stringify(r.body)}`);
      return r.body;
    },
    async createMember(username, accountId, extra = {}) {
      const u = await h.api(h.adminToken, 'POST', '/api/admin/users', { username, ...extra });
      if (u.status !== 201) throw new Error(`create user failed ${JSON.stringify(u.body)}`);
      const b = await h.api(h.adminToken, 'PUT', `/api/admin/users/${u.body.id}/upstream-bindings`, { bindings: [{ upstream_account_id: accountId, binding_mode: 'exclusive' }] });
      if (b.status !== 200) throw new Error(`bind failed ${JSON.stringify(b.body)}`);
      const t = await h.api(h.adminToken, 'POST', `/api/admin/users/${u.body.id}/bootstrap-tokens`, { ttl_seconds: 600 });
      if (t.status !== 201) throw new Error(`bootstrap failed ${JSON.stringify(t.body)}`);
      const login = await h.login(t.body.bootstrap_token, `install-${username}-0001`);
      const run = await h.createRun(login.access_token);
      return { user: u.body, login, run };
    },
    forward(run, opts) {
      const headers: Record<string, string> = {
        authorization: `Bearer ${run.access_token}`,
        'x-ccdist-protocol': '1',
        'x-ccdist-target-host': opts.host ?? 'api.anthropic.com',
        'x-ccdist-run-id': run.run_id,
        'x-ccdist-context-version': String(run.context_version),
        'x-ccdist-client-request-id': '00000000-0000-4000-8000-000000000001',
        ...(opts.body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...(opts.headers ?? {}),
      };
      return httpRequest(base, `/gateway/forward${opts.path ?? '/v1/messages?beta=true'}`, {
        method: opts.method ?? 'POST',
        headers,
        ...(opts.body !== undefined ? { body: opts.body } : {}),
        ...(opts.onFirstChunk ? { onFirstChunk: opts.onFirstChunk } : {}),
      });
    },
    async restart(whileStopped) {
      await app.close();
      whileStopped?.();
      app = createApp(config, { log });
      base = `${scheme}://127.0.0.1:${(await app.listen(0, '127.0.0.1')).port}`;
    },
    async close() {
      await app.close();
      await mock.close();
      rmSync(dir, { recursive: true, force: true });
      tls?.cleanup();
    },
  };
  const adminLogin = await h.login(adminBoot, 'install-admin-0001');
  h.adminToken = adminLogin.access_token;
  return h;
}

/** Wait until `fn` returns a truthy value (polling, bounded). */
export async function waitFor<T>(fn: () => T | undefined | null | false, timeoutMs = 3000): Promise<T> {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const v = fn();
    if (v) return v;
    if (Date.now() > end) throw new Error('waitFor timed out');
    await new Promise((r) => setTimeout(r, 10));
  }
}
