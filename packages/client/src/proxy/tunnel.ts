/**
 * Raw TCP tunnels for non-managed destinations: no decryption, no certificate
 * substitution, no header/body changes, no gateway credentials. Default ports:
 * 443 only. The destination name is resolved once, every resolved address must
 * be public (see address-policy), and the connection is pinned to the validated
 * address so DNS rebinding cannot redirect it to an internal service. Explicit
 * allow-listed hosts/IPs (administrator opt-in) bypass the public-address check.
 */
import dns from 'node:dns';
import type { IncomingMessage, ServerResponse } from 'node:http';
import http from 'node:http';
import net, { type Socket } from 'node:net';
import { log } from '../log.js';
import { isPublicAddress } from './address-policy.js';
import { checkProxyAuth, writeProxyError, type Authority } from './connect.js';
import type { ProxyContext } from './listener.js';

export type LookupAll = (host: string) => Promise<{ address: string; family: number }[]>;

export const defaultLookup: LookupAll = (host) => dns.promises.lookup(host, { all: true, verbatim: true });

export type ResolveResult = { ok: true; address: string; family: number } | { ok: false; status: number; reason: string };

/** Resolve + validate a destination. Never returns a non-public address unless allow-listed. */
export async function resolveDestination(ctx: Pick<ProxyContext, 'tunnel'>, auth: Authority): Promise<ResolveResult> {
  const t = ctx.tunnel;
  const allowListed = t.allowHosts.has(auth.host);
  let addrs: { address: string; family: number }[];
  if (auth.kind === 'ipv4') addrs = [{ address: auth.host, family: 4 }];
  else if (auth.kind === 'ipv6') addrs = [{ address: auth.host, family: 6 }];
  else {
    try {
      addrs = await t.lookup(auth.host);
    } catch {
      return { ok: false, status: 502, reason: 'Bad Gateway' };
    }
  }
  if (addrs.length === 0) return { ok: false, status: 502, reason: 'Bad Gateway' };
  if (!allowListed) {
    const blocked = addrs.find((a) => !isPublicAddress(a.address) && !t.allowHosts.has(a.address));
    if (blocked) return { ok: false, status: 403, reason: 'Forbidden' };
  }
  const first = addrs[0] as { address: string; family: number };
  return { ok: true, address: first.address, family: first.family };
}

export async function openTunnel(ctx: ProxyContext, client: Socket, head: Buffer, auth: Authority): Promise<void> {
  const t = ctx.tunnel;
  if (t.policy === 'deny' && !t.allowHosts.has(auth.host)) {
    ctx.stats.denied++;
    ctx.stats.hosts.add(`${auth.host}:${auth.port} (denied by policy)`);
    writeProxyError(client, 403, 'Forbidden');
    return;
  }
  if (!t.allowedPorts.has(auth.port)) {
    ctx.stats.denied++;
    ctx.stats.hosts.add(`${auth.host}:${auth.port} (port denied)`);
    writeProxyError(client, 403, 'Forbidden');
    return;
  }
  const dest = await resolveDestination(ctx, auth);
  if (!dest.ok) {
    ctx.stats.denied++;
    ctx.stats.hosts.add(`${auth.host}:${auth.port} (${dest.status === 403 ? 'non-public address' : 'unresolvable'})`);
    writeProxyError(client, dest.status, dest.reason);
    return;
  }
  if (client.destroyed) return;
  const upstream = net.connect({ host: dest.address, port: auth.port, family: dest.family });
  ctx.track(upstream);
  let established = false;
  const connectTimer = setTimeout(() => upstream.destroy(new Error('connect timeout')), 15_000);
  upstream.once('connect', () => {
    clearTimeout(connectTimer);
    established = true;
    ctx.stats.rawTunnels++;
    ctx.stats.hosts.add(`${auth.host}:${auth.port} (raw tunnel)`);
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head.length > 0) upstream.write(head);
    // bidirectional pump with backpressure; FIN propagates through pipe's end()
    client.pipe(upstream);
    upstream.pipe(client);
  });
  upstream.on('error', (e) => {
    clearTimeout(connectTimer);
    if (!established) {
      log.debug(`tunnel to ${auth.host}:${auth.port} failed: ${(e as NodeJS.ErrnoException).code ?? e.message}`);
      writeProxyError(client, 502, 'Bad Gateway');
    } else client.destroy();
    upstream.destroy();
  });
  client.on('error', () => upstream.destroy());
  client.on('close', () => {
    if (!upstream.destroyed && !upstream.writableEnded) upstream.end();
    setTimeout(() => upstream.destroy(), 5000).unref();
  });
  upstream.on('close', () => {
    if (!client.destroyed && !client.writableEnded) client.end();
    setTimeout(() => client.destroy(), 5000).unref();
  });
}

const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']);

/**
 * Absolute-form plain HTTP proxy requests (`GET http://host/ HTTP/1.1`). Managed
 * hosts are refused (no credential downgrade to cleartext); other public targets
 * are forwarded to the pinned validated address on allowed plain ports.
 */
export async function handlePlainHttp(ctx: ProxyContext, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const deny = (status: number, msg: string) => {
    req.resume();
    if (!res.headersSent) {
      res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', connection: 'close' });
      res.end(`${msg}\n`);
    } else res.destroy();
  };
  if (!checkProxyAuth(req.headers['proxy-authorization'], ctx.token)) {
    ctx.stats.authRejected++;
    req.resume();
    res.writeHead(407, { 'proxy-authenticate': 'Basic realm="ccdist"', 'content-type': 'text/plain', connection: 'close' });
    res.end('Proxy Authentication Required\n');
    return;
  }
  ctx.stats.authOk++;
  let url: URL;
  try {
    url = new URL(req.url ?? '');
  } catch {
    return deny(400, 'absolute-form http:// URL required');
  }
  if (url.protocol !== 'http:' || url.username || url.password) return deny(400, 'absolute-form http:// URL required');
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (ctx.managedHosts.has(host)) {
    ctx.stats.denied++;
    return deny(403, 'plaintext HTTP to a managed host is refused');
  }
  const port = url.port ? Number(url.port) : 80;
  if (ctx.tunnel.policy === 'deny' && !ctx.tunnel.allowHosts.has(host)) {
    ctx.stats.denied++;
    return deny(403, 'Forbidden');
  }
  if (!ctx.tunnel.allowedPlainPorts.has(port)) {
    ctx.stats.denied++;
    return deny(403, 'Forbidden');
  }
  const kind: Authority['kind'] = net.isIPv4(host) ? 'ipv4' : net.isIPv6(host) ? 'ipv6' : 'dns';
  const dest = await resolveDestination(ctx, { host, port, kind });
  if (!dest.ok) {
    ctx.stats.denied++;
    return deny(dest.status, dest.reason);
  }
  const headers: string[] = [];
  const connTokens = new Set(
    String(req.headers['connection'] ?? '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
  for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
    const k = (req.rawHeaders[i] as string).toLowerCase();
    if (HOP_BY_HOP.has(k) || connTokens.has(k)) continue;
    headers.push(req.rawHeaders[i] as string, req.rawHeaders[i + 1] as string);
  }
  ctx.stats.plainHttp++;
  const up = http.request({ host: dest.address, family: dest.family, port, method: req.method, path: `${url.pathname}${url.search}`, headers, setHost: false, agent: false });
  up.on('response', (r) => {
    const out: string[] = [];
    for (let i = 0; i + 1 < r.rawHeaders.length; i += 2) {
      const k = (r.rawHeaders[i] as string).toLowerCase();
      if (HOP_BY_HOP.has(k)) continue;
      out.push(r.rawHeaders[i] as string, r.rawHeaders[i + 1] as string);
    }
    res.writeHead(r.statusCode ?? 502, out);
    r.pipe(res);
    r.on('error', () => res.destroy());
  });
  up.on('error', () => deny(502, 'Bad Gateway'));
  res.on('close', () => {
    if (!res.writableFinished) up.destroy();
  });
  req.pipe(up);
}
