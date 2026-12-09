/**
 * Control-plane client. Talks HTTPS to the ccdist server with its own agent and
 * trust store (system roots + optional custom server CA). It never reads the
 * proxy environment handed to the native CLI, so it can never recurse through
 * the local loopback proxy. Plain HTTP is only accepted for loopback servers
 * behind the explicit test switch `CCDIST_ALLOW_INSECURE_HTTP=1`.
 *
 * Control tokens are refreshed (`POST /api/auth/refresh`) under a cross-process
 * lock so concurrent ccdist processes never race the same rotating refresh token.
 */
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import {
  isRecord,
  PROTOCOL_VERSION,
  type AccountContext,
  type ClientConfig,
  type LoginResponse,
  type MeResponse,
  type RunSessionResponse,
  type UsageSummaryResponse,
} from '@ccdist/shared';
import { authError, CliError, EXIT, networkError, storageError, usageError } from '../errors.js';
import { log } from '../log.js';
import { withLock } from './lock.js';
import type { Paths } from './paths.js';
import {
  ACCESS_TOKEN_RE,
  loadConfig,
  loadCredentials,
  loadServerCa,
  REFRESH_TOKEN_RE,
  requireCredentials,
  saveCredentials,
  type StoredConfig,
  type StoredCredentials,
} from './store.js';

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
/** refresh the control access token when it expires within this window */
export const REFRESH_SKEW_MS = 60_000;

export interface ServerTrust {
  serverUrl: URL;
  /** custom CA PEM (appended to the default roots) */
  caPem: string | null;
  insecureHttp: boolean;
}

export function insecureHttpAllowed(env: NodeJS.ProcessEnv = process.env): boolean {
  return env['CCDIST_ALLOW_INSECURE_HTTP'] === '1';
}

/** Validate a server URL: https (or loopback http behind the test switch), no userinfo/query/fragment. */
export function parseServerUrl(raw: string, env: NodeJS.ProcessEnv = process.env): { url: URL; insecure: boolean } {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw usageError('--server must be an absolute https:// URL');
  }
  if (u.username || u.password) throw usageError('--server must not contain credentials');
  if (u.search || u.hash) throw usageError('--server must not contain a query or fragment');
  if (u.protocol === 'https:') return { url: normalize(u), insecure: false };
  if (u.protocol === 'http:') {
    if (!insecureHttpAllowed(env)) throw usageError('--server must use https:// (plain http is only allowed for loopback test servers with CCDIST_ALLOW_INSECURE_HTTP=1)');
    if (!LOOPBACK.has(u.hostname)) throw usageError('plain http is only allowed for loopback test servers');
    return { url: normalize(u), insecure: true };
  }
  throw usageError('--server must be an https:// URL');
}

/** URL path prefix without trailing slash ('' for the root). */
export function basePath(u: URL): string {
  return u.pathname.replace(/\/+$/, '');
}

function normalize(u: URL): URL {
  const out = new URL(u.toString());
  out.pathname = out.pathname.replace(/\/+$/, '');
  return out;
}

export function trustFromState(paths: Paths, cfg: StoredConfig): ServerTrust {
  const caPem = cfg.server_ca ? loadServerCa(paths) : null;
  if (cfg.server_ca && caPem === null) throw storageError('server-ca.pem is missing; log in again with --server-ca');
  const { url, insecure } = parseServerUrl(cfg.server_url);
  if (insecure !== cfg.insecure_http) throw storageError('stored server URL scheme does not match the stored trust mode');
  return { serverUrl: url, caPem, insecureHttp: insecure };
}

function defaultRoots(): string[] {
  const g = (tls as unknown as { getCACertificates?: (k: string) => string[] }).getCACertificates;
  if (typeof g === 'function') {
    try {
      return g('default');
    } catch {
      /* fall through */
    }
  }
  return [...tls.rootCertificates];
}

/** Dedicated agent: explicit trust roots, keep-alive, never env-proxy aware. */
export function createServerAgent(trust: ServerTrust, opts: { keepAlive?: boolean; maxSockets?: number } = {}): http.Agent {
  if (trust.serverUrl.protocol === 'http:') return new http.Agent({ keepAlive: opts.keepAlive ?? true, maxSockets: opts.maxSockets ?? 64 });
  return new https.Agent({
    keepAlive: opts.keepAlive ?? true,
    maxSockets: opts.maxSockets ?? 64,
    minVersion: 'TLSv1.2',
    ...(trust.caPem ? { ca: [...defaultRoots(), trust.caPem] } : {}),
  });
}

export interface ApiResult {
  status: number;
  body: unknown;
  headers: http.IncomingHttpHeaders;
}

export class ApiClient {
  readonly trust: ServerTrust;
  private readonly agent: http.Agent;
  private readonly timeoutMs: number;

  constructor(trust: ServerTrust, opts: { timeoutMs?: number } = {}) {
    this.trust = trust;
    this.agent = createServerAgent(trust, { keepAlive: false });
    this.timeoutMs = opts.timeoutMs ?? 20_000;
  }

  close(): void {
    this.agent.destroy();
  }

  request(method: string, path: string, opts: { token?: string; body?: unknown } = {}): Promise<ApiResult> {
    const base = this.trust.serverUrl;
    const mod = base.protocol === 'https:' ? https : http;
    const payload = opts.body === undefined ? undefined : Buffer.from(JSON.stringify(opts.body), 'utf8');
    const headers: Record<string, string> = { accept: 'application/json', 'user-agent': `ccdist/${PROTOCOL_VERSION}` };
    if (opts.token) headers['authorization'] = `Bearer ${opts.token}`;
    if (payload) {
      headers['content-type'] = 'application/json';
      headers['content-length'] = String(payload.length);
    } else if (method === 'POST' || method === 'DELETE') headers['content-length'] = '0';
    return new Promise<ApiResult>((resolve, reject) => {
      const req = mod.request(
        {
          protocol: base.protocol,
          hostname: base.hostname.replace(/^\[|\]$/g, ''),
          port: base.port || (base.protocol === 'https:' ? 443 : 80),
          method,
          path: `${basePath(base)}${path}`,
          headers,
          agent: this.agent,
          timeout: this.timeoutMs,
          ...(base.protocol === 'https:' && !/^\d+\.\d+\.\d+\.\d+$|:/.test(base.hostname) ? { servername: base.hostname } : {}),
        },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (c: Buffer) => {
            size += c.length;
            if (size > MAX_RESPONSE_BYTES) {
              req.destroy(new Error('response too large'));
              return;
            }
            chunks.push(c);
          });
          res.on('end', () => {
            const text = Buffer.concat(chunks).toString('utf8');
            let body: unknown = null;
            if (text.length > 0) {
              try {
                body = JSON.parse(text) as unknown;
              } catch {
                body = null;
              }
            }
            resolve({ status: res.statusCode ?? 0, body, headers: res.headers });
          });
          res.on('error', reject);
        },
      );
      req.on('timeout', () => req.destroy(new Error('request timed out')));
      req.on('error', (e) => reject(networkError(`cannot reach the ccdist server: ${describeNetError(e)}`, { cause: e })));
      req.end(payload);
    });
  }
}

function describeNetError(e: unknown): string {
  const err = e as NodeJS.ErrnoException;
  return err.code ? `${err.code}` : (err.message ?? 'error').slice(0, 120);
}

export function apiErrorCode(body: unknown): { code: string | undefined; message: string | undefined } {
  if (isRecord(body) && isRecord(body['error'])) {
    const e = body['error'];
    return { code: typeof e['code'] === 'string' ? e['code'] : undefined, message: typeof e['message'] === 'string' ? e['message'].slice(0, 300) : undefined };
  }
  return { code: undefined, message: undefined };
}

/** Map an API error response to the CLI exit-code contract. */
export function toCliError(r: ApiResult, what: string): CliError {
  const { code, message } = apiErrorCode(r.body);
  const detail = `${what} failed: HTTP ${r.status}${code ? ` ${code}` : ''}${message ? ` (${message})` : ''}`;
  const o = { httpStatus: r.status, ...(code ? { apiCode: code } : {}) };
  if (r.status === 401 || code === 'user_disabled' || code === 'session_expired') return authError(detail, o);
  if (r.status === 400) return new CliError(EXIT.usage, detail, o);
  return networkError(detail, o);
}

// ---------------------------------------------------------------------------
// Response validation (every network JSON value starts as `unknown`)
// ---------------------------------------------------------------------------

function need(cond: unknown, what: string): asserts cond {
  if (!cond) throw networkError(`incompatible server response: ${what}`);
}

export interface WireTokenPair {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  refresh_token_expires_in: number;
  scope: string;
}

export function parseTokenPair(b: unknown): WireTokenPair {
  need(isRecord(b), 'token response is not an object');
  const at = b['access_token'];
  const rt = b['refresh_token'];
  const ei = b['expires_in'];
  const rei = b['refresh_token_expires_in'];
  need(typeof at === 'string' && ACCESS_TOKEN_RE.test(at), 'access_token');
  need(typeof rt === 'string' && REFRESH_TOKEN_RE.test(rt), 'refresh_token');
  need(typeof ei === 'number' && Number.isSafeInteger(ei) && ei > 0, 'expires_in');
  need(typeof rei === 'number' && Number.isSafeInteger(rei) && rei > 0, 'refresh_token_expires_in');
  return { access_token: at, refresh_token: rt, expires_in: ei, refresh_token_expires_in: rei, scope: typeof b['scope'] === 'string' ? b['scope'] : '' };
}

export function parseClientConfig(v: unknown): ClientConfig {
  need(isRecord(v), 'client_config');
  need(v['protocol_version'] === PROTOCOL_VERSION, `unsupported protocol_version ${String(v['protocol_version'])}`);
  const hosts = v['managed_hosts'];
  need(Array.isArray(hosts) && hosts.length <= 64 && hosts.every((h) => typeof h === 'string' && /^[a-z0-9.-]{1,253}$/.test(h)), 'managed_hosts');
  need(Array.isArray(v['compatible_claude_code_versions']), 'compatible_claude_code_versions');
  if (v['compatible_agy_versions'] !== undefined) need(Array.isArray(v['compatible_agy_versions']) && v['compatible_agy_versions'].every((x: unknown) => typeof x === 'string' && /^\d+\.\d+\.\d+$/.test(x)), 'compatible_agy_versions');
  need(isRecord(v['capabilities']), 'capabilities');
  return v as unknown as ClientConfig;
}

export function parseAccountContext(v: unknown): AccountContext {
  need(isRecord(v), 'account_context');
  need(typeof v['context_version'] === 'number', 'account_context.context_version');
  need(v['auth_type'] === 'oauth' || v['auth_type'] === 'api_key', 'account_context.auth_type');
  need(v['provider'] === undefined || v['provider'] === 'anthropic' || v['provider'] === 'antigravity', 'account_context.provider');
  for (const k of ['account_uuid', 'email_address', 'display_name', 'organization_uuid', 'organization_name', 'organization_type', 'rate_limit_tier', 'subscription_type']) {
    const x = v[k];
    need(x === null || x === undefined || (typeof x === 'string' && x.length <= 512), `account_context.${k}`);
  }
  need(isRecord(v['capabilities']), 'account_context.capabilities');
  return v as unknown as AccountContext;
}

export function parseLoginResponse(b: unknown): LoginResponse {
  const pair = parseTokenPair(b);
  need(isRecord(b) && typeof b['session_id'] === 'string', 'session_id');
  const user = b['user'];
  need(isRecord(user) && typeof user['id'] === 'string' && typeof user['username'] === 'string', 'user');
  return { ...(b as unknown as LoginResponse), ...pair, client_config: parseClientConfig(b['client_config']), account_context: parseAccountContext(b['account_context']) };
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export function parseRunSession(b: unknown): RunSessionResponse {
  const pair = parseTokenPair(b);
  need(isRecord(b), 'run session');
  need(typeof b['session_id'] === 'string', 'session_id');
  need(typeof b['run_id'] === 'string' && UUID_RE.test(b['run_id']), 'run_id');
  need(typeof b['context_version'] === 'number' && Number.isSafeInteger(b['context_version']), 'context_version');
  need(typeof b['device_id'] === 'string' && /^[0-9a-f]{64}$/.test(b['device_id']), 'device_id');
  need(typeof b['session_expires_at'] === 'string', 'session_expires_at');
  return { ...(b as unknown as RunSessionResponse), ...pair, client_config: parseClientConfig(b['client_config']), account_context: parseAccountContext(b['account_context']) };
}

// ---------------------------------------------------------------------------
// Control session
// ---------------------------------------------------------------------------

export function credentialsFromPair(serverUrl: string, sessionId: string, userId: string, p: WireTokenPair, now = Date.now()): StoredCredentials {
  return {
    version: 1,
    server_url: serverUrl,
    session_id: sessionId,
    user_id: userId,
    access_token: p.access_token,
    access_expires_at_ms: now + p.expires_in * 1000,
    refresh_token: p.refresh_token,
    refresh_expires_at_ms: now + p.refresh_token_expires_in * 1000,
    scope: p.scope,
  };
}

export class ControlSession {
  readonly paths: Paths;
  readonly config: StoredConfig;
  readonly api: ApiClient;
  private creds: StoredCredentials;

  private constructor(paths: Paths, config: StoredConfig, creds: StoredCredentials, api: ApiClient) {
    this.paths = paths;
    this.config = config;
    this.creds = creds;
    this.api = api;
  }

  /** Load config + credentials; exit code 3 when not logged in. */
  static load(paths: Paths, opts: { timeoutMs?: number } = {}): ControlSession {
    const config = loadConfig(paths);
    const creds = requireCredentials(paths);
    if (!config) throw authError('not logged in (config.json missing); run `ccdist login`');
    if (config.server_url !== creds.server_url) throw authError('credentials belong to a different server; run `ccdist login` again');
    return new ControlSession(paths, config, creds, new ApiClient(trustFromState(paths, config), opts));
  }

  get credentials(): Readonly<StoredCredentials> {
    return this.creds;
  }

  close(): void {
    this.api.close();
  }

  /** A control access token valid for at least REFRESH_SKEW_MS (refreshing under lock). */
  async accessToken(force = false): Promise<string> {
    if (!force && this.creds.access_expires_at_ms - Date.now() > REFRESH_SKEW_MS) return this.creds.access_token;
    const stale = this.creds.access_token;
    await withLock(this.paths.locksDir, 'control-refresh', async () => {
      // another ccdist process may have refreshed while we waited for the lock
      const disk = loadCredentials(this.paths);
      if (!disk) throw authError('logged out by another ccdist process');
      this.creds = disk;
      const fresh = disk.access_token !== stale && disk.access_expires_at_ms - Date.now() > REFRESH_SKEW_MS;
      if (fresh) return;
      if (disk.refresh_expires_at_ms <= Date.now()) throw authError('control session expired; run `ccdist login` again');
      const r = await this.api.request('POST', '/api/auth/refresh', { body: { refresh_token: disk.refresh_token } });
      if (r.status !== 200) {
        const e = toCliError(r, 'control token refresh');
        if (r.status === 401 || r.status === 403) throw authError('control session expired or revoked; run `ccdist login` again', { httpStatus: r.status, ...(e.apiCode ? { apiCode: e.apiCode } : {}) });
        throw e;
      }
      const pair = parseTokenPair(r.body);
      const sid = isRecord(r.body) && typeof r.body['session_id'] === 'string' ? r.body['session_id'] : disk.session_id;
      this.creds = credentialsFromPair(disk.server_url, sid, disk.user_id, pair);
      saveCredentials(this.paths, this.creds);
      log.debug('control access token refreshed');
    });
    return this.creds.access_token;
  }

  /** Authenticated call; one transparent refresh+retry on 401. */
  async call(method: string, path: string, body?: unknown): Promise<ApiResult> {
    let token = await this.accessToken();
    let r = await this.api.request(method, path, { token, ...(body !== undefined ? { body } : {}) });
    if (r.status === 401) {
      token = await this.accessToken(true);
      r = await this.api.request(method, path, { token, ...(body !== undefined ? { body } : {}) });
    }
    return r;
  }

  async me(): Promise<MeResponse> {
    const r = await this.call('GET', '/api/me');
    if (r.status !== 200) throw toCliError(r, 'GET /api/me');
    need(isRecord(r.body) && isRecord(r.body['user']), 'me.user');
    return r.body as unknown as MeResponse;
  }

  async clientConfig(): Promise<ClientConfig> {
    const r = await this.call('GET', '/api/client/config');
    if (r.status !== 200) throw toCliError(r, 'GET /api/client/config');
    return parseClientConfig(r.body);
  }

  async usageSummary(q: { from: string; to: string; byModel: boolean }): Promise<UsageSummaryResponse> {
    const qs = new URLSearchParams({ from: q.from, to: q.to });
    if (q.byModel) qs.set('group_by', 'model');
    const r = await this.call('GET', `/api/me/usage/summary?${qs.toString()}`);
    if (r.status !== 200) throw toCliError(r, 'GET /api/me/usage/summary');
    need(isRecord(r.body) && isRecord(r.body['final_usage']), 'usage summary');
    return r.body as unknown as UsageSummaryResponse;
  }

  async createRun(client?: 'claude' | 'agy'): Promise<RunSessionResponse> {
    const r = await this.call('POST', '/api/client/run-sessions', client ? { client } : {});
    if (r.status !== 201) throw toCliError(r, 'POST /api/client/run-sessions');
    return parseRunSession(r.body);
  }

  /** Idempotent revoke of a run session (204; 404 means already gone). */
  async deleteRun(id: string): Promise<void> {
    const r = await this.call('DELETE', `/api/client/run-sessions/${encodeURIComponent(id)}`);
    if (r.status !== 204 && r.status !== 404) throw toCliError(r, 'DELETE /api/client/run-sessions');
  }

  async logout(): Promise<void> {
    const r = await this.call('POST', '/api/auth/logout');
    if (r.status !== 204 && r.status !== 200) throw toCliError(r, 'POST /api/auth/logout');
  }
}
