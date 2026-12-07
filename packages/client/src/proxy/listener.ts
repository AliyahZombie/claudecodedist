/**
 * Loopback CONNECT proxy entry point: `http://ccdist:<token>@127.0.0.1:<random>`.
 * Binds 127.0.0.1 only (never 0.0.0.0 / ::), port chosen by the kernel. Every
 * CONNECT and absolute-form request must carry this run's 256-bit proxy token.
 * Decrypted managed traffic is handled by an internal, never-listening
 * `http.Server` (keep-alive per tunnel).
 */
import { randomBytes } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo, Socket } from 'node:net';
import { isValidTargetHost } from '@ccdist/shared';
import { log } from '../log.js';
import { handleConnect, PROXY_USER, writeProxyError } from './connect.js';
import { handleManagedRequest } from './forward.js';
import type { RunBearer } from './run-bearer.js';
import { defaultLookup, handlePlainHttp, type LookupAll } from './tunnel.js';

export interface LeafSource {
  get(host: string): Promise<{ context: import('node:tls').SecureContext }>;
}

export interface GatewayTarget {
  baseUrl: URL;
  agent: http.Agent;
  runId: string;
  contextVersion: number;
  /** the run's current gateway bearer; attached to managed requests the CLI sends without one */
  runBearer?: RunBearer;
}

export interface TunnelPolicy {
  policy: 'public' | 'deny';
  allowedPorts: Set<number>;
  allowedPlainPorts: Set<number>;
  /** explicit administrator allow-list (hosts or IPs) that bypasses the public-address check */
  allowHosts: Set<string>;
  lookup: LookupAll;
}

export interface ProxyStats {
  authOk: number;
  authRejected: number;
  managedTunnels: number;
  managedRequests: number;
  withoutBearer: number;
  /** managed requests that went out with the run bearer attached by the proxy */
  runBearerAttached: number;
  rawTunnels: number;
  plainHttp: number;
  denied: number;
  gatewayErrors: number;
  hosts: Set<string>;
  routes: Map<string, number>;
  /** `<route> <gateway status>` → count */
  statuses: Map<string, number>;
}

export interface ProxyContext {
  token: string;
  managedHosts: ReadonlySet<string>;
  issuer: LeafSource;
  gateway: GatewayTarget;
  tunnel: TunnelPolicy;
  stats: ProxyStats;
  inner: http.Server;
  track(s: Socket): void;
  trackRequest(abort: () => void): () => void;
}

export interface LoopbackProxyOptions {
  managedHosts: Iterable<string>;
  issuer: LeafSource;
  gateway: GatewayTarget;
  token?: string;
  tunnel?: Partial<Omit<TunnelPolicy, 'allowedPorts' | 'allowedPlainPorts' | 'allowHosts'>> & {
    allowedPorts?: Iterable<number>;
    allowedPlainPorts?: Iterable<number>;
    allowHosts?: Iterable<string>;
  };
}

export interface LoopbackProxy {
  port: number;
  host: '127.0.0.1';
  token: string;
  /** proxy URL with credentials, for HTTPS_PROXY & co. */
  url: string;
  stats: ProxyStats;
  /** stop accepting, abort in-flight forwards, wait ≤ graceMs, destroy leftovers */
  close(graceMs?: number): Promise<void>;
}

export function newProxyToken(): string {
  return randomBytes(32).toString('hex'); // 256-bit, URL-userinfo safe
}

export function emptyStats(): ProxyStats {
  return { authOk: 0, authRejected: 0, managedTunnels: 0, managedRequests: 0, withoutBearer: 0, runBearerAttached: 0, rawTunnels: 0, plainHttp: 0, denied: 0, gatewayErrors: 0, hosts: new Set(), routes: new Map(), statuses: new Map() };
}

export async function startLoopbackProxy(opts: LoopbackProxyOptions): Promise<LoopbackProxy> {
  const token = opts.token ?? newProxyToken();
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('proxy token must be 256-bit hex');
  const managed = new Set<string>();
  for (const h of opts.managedHosts) {
    const l = h.toLowerCase();
    if (!isValidTargetHost(l)) throw new Error(`invalid managed host ${h}`);
    managed.add(l);
  }
  const sockets = new Set<Socket>();
  const inflight = new Set<() => void>();
  const inner = http.createServer({ requestTimeout: 0, keepAliveTimeout: 30_000 });
  const stats = emptyStats();
  const t = opts.tunnel ?? {};
  const ctx: ProxyContext = {
    token,
    managedHosts: managed,
    issuer: opts.issuer,
    gateway: opts.gateway,
    tunnel: {
      policy: t.policy ?? 'public',
      allowedPorts: new Set(t.allowedPorts ?? [443]),
      allowedPlainPorts: new Set(t.allowedPlainPorts ?? [80]),
      allowHosts: new Set([...(t.allowHosts ?? [])].map((h) => h.toLowerCase())),
      lookup: t.lookup ?? defaultLookup,
    },
    stats,
    inner,
    track(s) {
      sockets.add(s);
      s.once('close', () => sockets.delete(s));
    },
    trackRequest(abort) {
      inflight.add(abort);
      return () => inflight.delete(abort);
    },
  };

  inner.on('request', (req, res) => handleManagedRequest(ctx, req, res));
  inner.on('upgrade', (_req, socket: Socket) => writeProxyError(socket, 501, 'Not Implemented'));
  inner.on('clientError', (_e, socket: Socket) => {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    socket.destroy();
  });

  const outer = http.createServer({ requestTimeout: 0 });
  outer.on('connection', (s: Socket) => ctx.track(s));
  outer.on('connect', (req: http.IncomingMessage, socket: Socket, head: Buffer) => {
    handleConnect(ctx, req, socket, head).catch((e: unknown) => {
      log.debug(`CONNECT handling failed: ${(e as Error).message}`);
      writeProxyError(socket, 502, 'Bad Gateway');
    });
  });
  outer.on('request', (req, res) => {
    handlePlainHttp(ctx, req, res).catch(() => res.destroy());
  });
  outer.on('upgrade', (_req, socket: Socket) => writeProxyError(socket, 501, 'Not Implemented'));
  outer.on('clientError', (_e, socket: Socket) => {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    socket.destroy();
  });

  await new Promise<void>((resolve, reject) => {
    outer.once('error', reject);
    outer.listen({ host: '127.0.0.1', port: 0, exclusive: true }, () => resolve());
  });
  const addr = outer.address() as AddressInfo;
  if (addr.address !== '127.0.0.1') {
    outer.close();
    throw new Error('proxy did not bind to 127.0.0.1');
  }
  let closing: Promise<void> | null = null;
  return {
    port: addr.port,
    host: '127.0.0.1',
    token,
    url: `http://${PROXY_USER}:${token}@127.0.0.1:${addr.port}`,
    stats,
    close(graceMs = 3000) {
      if (closing) return closing;
      closing = (async () => {
        const closed = new Promise<void>((r) => outer.close(() => r()));
        for (const abort of [...inflight]) abort();
        inner.closeIdleConnections();
        outer.closeIdleConnections();
        const deadline = Date.now() + graceMs;
        while (sockets.size > 0 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 25));
        for (const s of sockets) s.destroy();
        outer.closeAllConnections();
        await closed;
        opts.gateway.agent.destroy();
      })();
      return closing;
    },
  };
}
