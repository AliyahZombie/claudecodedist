/** Application wiring: database, migrations, recovery, services, routes, HTTP(S) server. */
import { readFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { CcdError, FORWARD_PREFIX, OAUTH_TOKEN_PATH, summarizeError } from '@ccdist/shared';
import { registerAdminAccountRoutes } from './admin/accounts.js';
import { AuditLog } from './admin/audit.js';
import { registerAdminUsageRoutes } from './admin/usage.js';
import { registerAdminUserRoutes } from './admin/users.js';
import { registerAuthRoutes } from './api/auth-routes.js';
import { registerMeRoutes } from './api/me.js';
import { revokeSessionCascade, SessionService } from './auth/sessions.js';
import { TokenService } from './auth/tokens.js';
import { UserRepository } from './auth/users.js';
import type { ServerConfig } from './config.js';
import type { Services } from './context.js';
import { getRow, immediate, openDatabase, type Db } from './db/connection.js';
import { currentSchemaVersion, loadMigrations, migrate } from './db/migrations.js';
import { handleForward } from './gateway/forward.js';
import { handleOAuthToken } from './gateway/oauth-token.js';
import { ActiveRequestRegistry } from './http/abort.js';
import { sendError, sendJson } from './http/errors.js';
import { Router } from './http/router.js';
import { CredentialCipher } from './upstream/crypto.js';
import { CredentialProvider } from './upstream/oauth-refresh.js';
import { UpstreamRepository } from './upstream/repository.js';
import { UsageQueries } from './usage/queries.js';
import { UsageRepository } from './usage/repository.js';
import { systemClock, uuid, type Clock } from './util.js';

export interface AppOptions {
  clock?: Clock;
  log?: (msg: string) => void;
}

export interface App {
  services: Services;
  server: http.Server | https.Server;
  listen(port?: number, host?: string): Promise<AddressInfo>;
  close(): Promise<void>;
  /** startup recovery result: attempts converged to interrupted */
  recovered: string[];
}

export function buildServices(config: ServerConfig, opts: AppOptions = {}, db: Db = openDatabase(config.dbPath)): Services {
  const clock = opts.clock ?? systemClock;
  const log = opts.log ?? ((m: string) => process.stderr.write(`[ccdist-server] ${m}\n`));
  const cipher = new CredentialCipher(config.masterKeys, config.masterKeyId);
  const upstream = new UpstreamRepository(db, cipher);
  const registry = new ActiveRequestRegistry();
  const s: Services = {
    db,
    config,
    clock,
    users: new UserRepository(db),
    tokens: new TokenService(db, config),
    sessions: new SessionService(db, config, upstream),
    upstream,
    credentials: new CredentialProvider(upstream, config, clock, log),
    usage: new UsageRepository(db),
    queries: new UsageQueries(db, config.cursorKey),
    audit: new AuditLog(db),
    registry,
    liveAttempts: new Set(),
    log,
    revokeSessions: (ids, reason) => {
      const now = clock.now();
      const all = immediate(db, () => ids.flatMap((id) => revokeSessionCascade(db, id, reason, now)));
      registry.abortSessions(all, reason);
    },
  };
  return s;
}

export function createApp(config: ServerConfig, opts: AppOptions = {}): App {
  const db = openDatabase(config.dbPath);
  migrate(db);
  const s = buildServices(config, opts, db);
  // Restart recovery: in_progress attempts converge to interrupted; leases go pending.
  const recovered = s.usage.recoverInterrupted(s.clock.now());
  if (recovered.length > 0) s.log(`recovered ${recovered.length} interrupted attempt(s)`);

  const router = new Router();
  registerAuthRoutes(router, s);
  registerMeRoutes(router, s);
  registerAdminUserRoutes(router, s);
  registerAdminAccountRoutes(router, s);
  registerAdminUsageRoutes(router, s);
  const latestSchema = Math.max(...loadMigrations().map((m) => m.version));

  const handler = async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    const requestId = uuid();
    const started = Date.now();
    const rawUrl = req.url ?? '/';
    if (config.logRequests && !(rawUrl === FORWARD_PREFIX || rawUrl.startsWith(`${FORWARD_PREFIX}/`))) {
      // Attach before handlers can finish a short response and emit `close`.
      // Log only the route key/path, method, status and internal request id.
      res.once('close', () => s.log(`req=${requestId} ${req.method} ${(req.url ?? '').split('?')[0]?.slice(0, 128)} status=${res.statusCode} ms=${Date.now() - started}`));
    }
    try {
      if (rawUrl === FORWARD_PREFIX || rawUrl.startsWith(`${FORWARD_PREFIX}/`)) {
        await handleForward(s, req, res);
        return;
      }
      if (rawUrl.length > 8192) throw new CcdError('bad_request', 'URL too long');
      const url = new URL(rawUrl, 'http://gateway.invalid');
      const method = req.method ?? 'GET';
      if (url.pathname === OAUTH_TOKEN_PATH && method === 'POST') {
        await handleOAuthToken(s, req, res);
        return;
      }
      if (url.pathname === '/healthz' && method === 'GET') {
        sendJson(res, 200, { status: 'ok' });
        return;
      }
      if (url.pathname === '/readyz' && method === 'GET') {
        const ok = getRow<{ v: number }>(db, 'SELECT 1 AS v')?.v === 1;
        const schema = currentSchemaVersion(db);
        const counts = getRow<{ active: number; reauth: number }>(
          db,
          "SELECT SUM(CASE WHEN status='active' THEN 1 ELSE 0 END) AS active, SUM(CASE WHEN status='reauth_required' THEN 1 ELSE 0 END) AS reauth FROM upstream_accounts",
        );
        const ready = ok && schema === latestSchema;
        sendJson(res, ready ? 200 : 503, {
          status: ready ? 'ready' : 'not_ready',
          database: ok,
          schema_version: schema,
          master_key_configured: true,
          upstream: { active_accounts: counts?.active ?? 0, reauth_required_accounts: counts?.reauth ?? 0 },
        });
        return;
      }
      const m = router.match(method, url.pathname);
      if (m === null) throw new CcdError('not_found', 'not found');
      if (m === 'method') throw new CcdError('method_not_allowed', 'method not allowed');
      await m.handler({ req, res, params: m.params, query: url.searchParams, requestId });
    } catch (e) {
      if (!(e instanceof CcdError)) s.log(`unhandled error ${req.method} route: ${summarizeError(e)}`);
      if (!res.headersSent) {
        req.resume();
        sendError(res, e, requestId);
      } else res.destroy();
    }
  };

  const server: http.Server | https.Server = config.tls
    ? https.createServer({ cert: readFileSync(config.tls.certPath), key: readFileSync(config.tls.keyPath), minVersion: 'TLSv1.2' }, (req, res) => void handler(req, res))
    : http.createServer((req, res) => void handler(req, res));
  server.on('clientError', (_err, socket) => {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    else socket.destroy();
  });
  server.keepAliveTimeout = 65_000;

  const sweep = setInterval(() => {
    try {
      const n = s.usage.sweepExpiredLeases(s.clock.now(), (id) => s.liveAttempts.has(id));
      if (n.length > 0) s.log(`lease sweep converged ${n.length} attempt(s)`);
    } catch (e) {
      s.log(`lease sweep failed: ${summarizeError(e)}`);
    }
  }, Math.max(1000, config.leaseTtlMs));
  sweep.unref();

  let closed = false;
  return {
    services: s,
    server,
    recovered,
    listen(port = config.listenPort, host = config.listenHost) {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => resolve(server.address() as AddressInfo));
      });
    },
    async close() {
      if (closed) return;
      closed = true;
      clearInterval(sweep);
      // stop admission → abort remaining upstreams → finalize → close DB
      const closing = new Promise<void>((r) => server.close(() => r()));
      s.registry.abortAll('shutdown');
      const deadline = Date.now() + 3000;
      while (s.liveAttempts.size > 0 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
      server.closeAllConnections();
      await closing;
      s.usage.recoverInterrupted(s.clock.now(), (id) => s.liveAttempts.has(id));
      try {
        db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
      } catch {
        /* ignore */
      }
      db.close();
    },
  };
}
