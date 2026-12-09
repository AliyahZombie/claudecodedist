/**
 * Decrypted managed request → gateway, protocol v1 (architecture §6):
 *
 *   <METHOD> <gateway>/gateway/forward<original origin-form path+query>
 *   Authorization: Bearer <the gateway access token THIS request carries>
 *   X-CCDist-Protocol / -Target-Host / -Run-Id / -Context-Version / -Client-Request-Id
 *
 * The bearer is taken from each request as the native CLI sent it (so a token the
 * CLI refreshed is used immediately), and only if it is a ccdist gateway access
 * token; any other Authorization, x-api-key, cookie, proxy and X-CCDist-* header
 * is dropped. Managed requests the CLI sends WITHOUT a gateway bearer (CC 2.1.337
 * feature-flag / bootstrap / telemetry calls) get the run's current gateway
 * bearer (`RunBearer`) on the outer gateway request, flagged with
 * `X-CCDist-Auth-Source: run` so the gateway does not attach an upstream
 * credential the CLI itself did not use. The refresh endpoint is never given a
 * run bearer (it authenticates with the refresh token in its body). Bodies and responses are piped chunk by chunk (no buffering,
 * backpressure via pipe), aborts propagate both ways, and a failed gateway hop
 * is reported as an error — the proxy never falls back to a direct upstream
 * connection.
 */
import { randomUUID } from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import https from 'node:https';
import { AGY_MANAGED_HOSTS, FORWARD_HEADERS, FORWARD_PREFIX, isOAuthTokenRoute, makeGoogleErrorEnvelope, makeAnthropicErrorEnvelope, parseForwardTarget, type AuthSource } from '@ccdist/shared';
import { log } from '../log.js';
import { tunnelHost } from './connect.js';
import type { ProxyContext } from './listener.js';
import { MAX_REFRESH_TAP_BYTES } from './run-bearer.js';

const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host']);
const REQUEST_DROP = new Set(['x-api-key', 'cookie', 'forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'accept-encoding']);
const GATEWAY_BEARER_RE = /^Bearer (ccd_acc_[A-Za-z0-9_-]{32,128})$/;
/** time allowed for the gateway to start responding (body upload + upstream first byte) */
export const GATEWAY_HEADERS_TIMEOUT_MS = 10 * 60_000;

function sendLocalError(res: ServerResponse, status: number, message: string, requestId: string, host?: string): void {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const body = JSON.stringify(host && AGY_MANAGED_HOSTS.includes(host) ? makeGoogleErrorEnvelope(status, `ccdist: ${message}`) : makeAnthropicErrorEnvelope(status, `ccdist: ${message}`, null));
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)), 'x-ccdist-client-request-id': requestId });
  res.end(body);
}

function connectionTokens(v: string | string[] | undefined): Set<string> {
  const s = Array.isArray(v) ? v.join(',') : (v ?? '');
  return new Set(
    s
      .split(',')
      .map((x) => x.trim().toLowerCase())
      .filter(Boolean),
  );
}

export interface ForwardHeaders {
  headers: string[];
  /** the native CLI sent a gateway bearer itself */
  bearer: boolean;
  /** that bearer (to adopt as the run's current token once the gateway accepts it) */
  clientBearer: string | null;
  /** who authenticated the outer request; null when it carries no bearer at all */
  authSource: AuthSource | null;
}

/** Build the outgoing header list (flat raw form, order + duplicates preserved). */
export function buildForwardHeaders(
  rawHeaders: string[],
  ctx: {
    gatewayHost: string;
    targetHost: string;
    runId: string;
    contextVersion: number;
    clientRequestId: string;
    /** the run's current gateway bearer, attached only when the CLI sent none */
    runBearer?: string | undefined;
  },
): ForwardHeaders {
  const out: string[] = ['Host', ctx.gatewayHost];
  const conn = new Set<string>();
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    if ((rawHeaders[i] as string).toLowerCase() === 'connection') for (const t of connectionTokens(rawHeaders[i + 1])) conn.add(t);
  }
  let clientBearer: string | null = null;
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const name = rawHeaders[i] as string;
    const value = rawHeaders[i + 1] as string;
    const k = name.toLowerCase();
    if (HOP_BY_HOP.has(k) || conn.has(k) || REQUEST_DROP.has(k) || k.startsWith('x-ccdist-')) continue;
    if (k === 'authorization') {
      const m = clientBearer === null ? GATEWAY_BEARER_RE.exec(value.trim()) : null;
      if (m) {
        out.push(name, value.trim());
        clientBearer = m[1] as string;
      }
      continue; // non-gateway credentials never leave the machine
    }
    out.push(name, value);
  }
  let authSource: AuthSource | null = clientBearer !== null ? 'client' : null;
  if (clientBearer === null && ctx.runBearer && GATEWAY_BEARER_RE.test(`Bearer ${ctx.runBearer}`)) {
    out.push('Authorization', `Bearer ${ctx.runBearer}`);
    authSource = 'run';
  }
  if (authSource) out.push('X-CCDist-Auth-Source', authSource);
  out.push(
    'X-CCDist-Protocol', '1',
    'X-CCDist-Target-Host', ctx.targetHost,
    'X-CCDist-Run-Id', ctx.runId,
    'X-CCDist-Context-Version', String(ctx.contextVersion),
    'X-CCDist-Client-Request-Id', ctx.clientRequestId,
    'Accept-Encoding', 'identity',
  );
  return { headers: out, bearer: clientBearer !== null, clientBearer, authSource };
}

const RESPONSE_DROP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'set-cookie']);

export function filterGatewayResponseHeaders(raw: string[]): string[] {
  const conn = new Set<string>();
  for (let i = 0; i + 1 < raw.length; i += 2) if ((raw[i] as string).toLowerCase() === 'connection') for (const t of connectionTokens(raw[i + 1])) conn.add(t);
  const out: string[] = [];
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const k = (raw[i] as string).toLowerCase();
    if (RESPONSE_DROP.has(k) || conn.has(k)) continue;
    out.push(raw[i] as string, raw[i + 1] as string);
  }
  return out;
}

function hostHeaderMatches(v: string | undefined, host: string): boolean {
  if (!v) return false;
  const h = v.trim().toLowerCase();
  return h === host || h === `${host}:443`;
}

/** Bounded side copy of a local refresh response; the response itself is piped untouched. */
function tapRefresh(gwRes: IncomingMessage, runBearer: import('./run-bearer.js').RunBearer): void {
  const chunks: Buffer[] = [];
  let size = 0;
  gwRes.on('data', (c: Buffer) => {
    size += c.length;
    if (size <= MAX_REFRESH_TAP_BYTES) chunks.push(c);
  });
  gwRes.on('end', () => {
    if (size <= MAX_REFRESH_TAP_BYTES && runBearer.fromRefreshResponse(Buffer.concat(chunks))) log.debug('run bearer updated from a local token refresh');
  });
}

export function handleManagedRequest(ctx: ProxyContext, req: IncomingMessage, res: ServerResponse): void {
  const clientRequestId = randomUUID();
  const host = tunnelHost.get(req.socket);
  if (!host) {
    req.resume();
    sendLocalError(res, 400, 'request did not arrive through a managed tunnel', clientRequestId, host);
    return;
  }
  const rawUrl = req.url ?? '';
  if (!rawUrl.startsWith('/')) {
    req.resume();
    sendLocalError(res, 400, 'only origin-form request targets are supported', clientRequestId, host);
    return;
  }
  if (!hostHeaderMatches(req.headers.host, host)) {
    ctx.stats.denied++;
    req.resume();
    sendLocalError(res, 421, 'Host header does not match the CONNECT authority', clientRequestId, host);
    return;
  }
  if (req.headers.upgrade !== undefined) {
    req.resume();
    sendLocalError(res, 501, 'protocol upgrades (WebSocket/h2c) are not supported', clientRequestId, host);
    return;
  }
  if (req.headers.trailer !== undefined) {
    req.resume();
    sendLocalError(res, 400, 'request trailers are not supported', clientRequestId, host);
    return;
  }
  const target = parseForwardTarget(FORWARD_PREFIX + rawUrl);
  if (!target.ok) {
    req.resume();
    sendLocalError(res, 400, `invalid request target (${target.reason})`, clientRequestId, host);
    return;
  }
  const gw = ctx.gateway;
  const isRefresh = isOAuthTokenRoute(host, req.method, target.value.path);
  const { headers, bearer, clientBearer, authSource } = buildForwardHeaders(req.rawHeaders, {
    gatewayHost: gw.baseUrl.host,
    targetHost: host,
    runId: gw.runId,
    contextVersion: gw.contextVersion,
    clientRequestId,
    runBearer: isRefresh ? undefined : gw.runBearer?.current,
  });
  if (!bearer) ctx.stats.withoutBearer++;
  if (authSource === 'run') ctx.stats.runBearerAttached++;
  ctx.stats.managedRequests++;
  const routeKey = `${req.method} ${host}${target.value.path}`;
  ctx.stats.routes.set(routeKey, (ctx.stats.routes.get(routeKey) ?? 0) + 1);
  log.debug(`forward ${routeKey} id=${clientRequestId} auth=${authSource ?? 'none'}`);

  const mod = gw.baseUrl.protocol === 'https:' ? https : http;
  const gwReq = mod.request({
    protocol: gw.baseUrl.protocol,
    hostname: gw.baseUrl.hostname.replace(/^\[|\]$/g, ''),
    port: gw.baseUrl.port || (gw.baseUrl.protocol === 'https:' ? 443 : 80),
    method: req.method,
    path: `${gw.baseUrl.pathname.replace(/\/+$/, '')}${FORWARD_PREFIX}${rawUrl}`,
    headers,
    setHost: false,
    agent: gw.agent,
    ...(gw.baseUrl.protocol === 'https:' && !/^\d+\.\d+\.\d+\.\d+$|:/.test(gw.baseUrl.hostname) ? { servername: gw.baseUrl.hostname } : {}),
  });
  const untrack = ctx.trackRequest(() => {
    gwReq.destroy(new Error('proxy shutting down'));
    res.destroy();
  });
  let responded = false;
  gwReq.setTimeout(GATEWAY_HEADERS_TIMEOUT_MS, () => gwReq.destroy(new Error('gateway response timeout')));

  gwReq.on('response', (gwRes) => {
    responded = true;
    gwReq.setTimeout(0);
    const status = gwRes.statusCode ?? 502;
    ctx.stats.statuses.set(`${routeKey} ${status}`, (ctx.stats.statuses.get(`${routeKey} ${status}`) ?? 0) + 1);
    // the gateway accepted the CLI's own bearer as this run's token (401: invalid/expired,
    // 403: valid but not this run's session) → it is the run's current token now
    if (clientBearer !== null && status !== 401 && status !== 403) gw.runBearer?.confirm(clientBearer);
    if (isRefresh && status === 200 && gw.runBearer) tapRefresh(gwRes, gw.runBearer);
    try {
      res.writeHead(status, filterGatewayResponseHeaders(gwRes.rawHeaders));
      res.flushHeaders();
    } catch {
      gwRes.destroy();
      res.destroy();
      return;
    }
    gwRes.pipe(res);
    gwRes.on('aborted', () => res.destroy());
    gwRes.on('error', () => res.destroy());
  });
  gwReq.on('error', (e) => {
    ctx.stats.gatewayErrors++;
    log.debug(`gateway hop failed for ${routeKey}: ${(e as NodeJS.ErrnoException).code ?? e.message}`);
    if (!responded) {
      req.resume();
      sendLocalError(res, 502, 'the ccdist gateway is unreachable', clientRequestId, host);
    } else res.destroy();
  });
  // client (native CLI) went away before the response completed → abort the gateway hop
  res.on('close', () => {
    untrack();
    if (!res.writableFinished) gwReq.destroy();
  });
  req.on('error', () => gwReq.destroy());
  req.pipe(gwReq);
}
