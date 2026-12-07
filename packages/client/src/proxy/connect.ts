/**
 * CONNECT handling: proxy authentication, strict authority parsing, managed-host
 * TLS termination (exact SAN leaf, ALPN http/1.1, SNI must equal the CONNECT
 * host) and dispatch of everything else to the raw tunnel.
 *
 * The `head` bytes Node hands to the `connect` event (e.g. a ClientHello sent
 * together with the CONNECT line) are preserved: they are unshifted back into the
 * socket before the TLS layer consumes it, or written first to a raw tunnel.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import { isIPv6, type Socket } from 'node:net';
import tls from 'node:tls';
import { isValidTargetHost } from '@ccdist/shared';
import { log } from '../log.js';
import { ipv4Bytes } from './address-policy.js';
import type { ProxyContext } from './listener.js';
import { openTunnel } from './tunnel.js';

export const PROXY_USER = 'ccdist';

export interface Authority {
  host: string;
  port: number;
  kind: 'dns' | 'ipv4' | 'ipv6';
}

/** `host:port` from a CONNECT request-target. Rejects userinfo, controls, ambiguous IPs. */
export function parseAuthority(raw: string): Authority | null {
  if (raw.length === 0 || raw.length > 300) return null;
  if (!/^[\x21-\x7e]+$/.test(raw) || raw.includes('@') || raw.includes('/') || raw.includes('\\')) return null;
  let host: string;
  let portStr: string;
  if (raw.startsWith('[')) {
    const end = raw.indexOf(']');
    if (end === -1 || raw[end + 1] !== ':') return null;
    host = raw.slice(1, end);
    portStr = raw.slice(end + 2);
    if (!isIPv6(host) || host.includes('%')) return null;
    if (!/^[1-9]\d{0,4}$/.test(portStr)) return null;
    const port = Number(portStr);
    return port <= 65535 ? { host: host.toLowerCase(), port, kind: 'ipv6' } : null;
  }
  const c = raw.lastIndexOf(':');
  if (c <= 0) return null;
  host = raw.slice(0, c).toLowerCase();
  portStr = raw.slice(c + 1);
  if (!/^[1-9]\d{0,4}$/.test(portStr)) return null;
  const port = Number(portStr);
  if (port > 65535) return null;
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (/^[0-9.]+$/.test(host)) {
    // only canonical dotted-quad; no short/octal forms
    return ipv4Bytes(host) ? { host, port, kind: 'ipv4' } : null;
  }
  if (/^0x|^[0-9a-f]+$/i.test(host) && !host.includes('.')) return null;
  if (!isValidTargetHost(host)) return null;
  return { host, port, kind: 'dns' };
}

/** Constant-time check of `Proxy-Authorization: Basic base64(ccdist:<token>)`. */
export function checkProxyAuth(header: string | string[] | undefined, token: string): boolean {
  if (typeof header !== 'string') return false;
  const m = /^Basic\s+([A-Za-z0-9+/=]{1,512})$/i.exec(header.trim());
  if (!m) return false;
  const decoded = Buffer.from(m[1] as string, 'base64').toString('utf8');
  const expected = `${PROXY_USER}:${token}`;
  const a = createHash('sha256').update(decoded).digest();
  const b = createHash('sha256').update(expected).digest();
  return timingSafeEqual(a, b);
}

export function writeProxyError(socket: Socket, status: number, reason: string, extra: Record<string, string> = {}): void {
  if (socket.destroyed) return;
  const body = `${reason}\n`;
  const headers = { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': String(Buffer.byteLength(body)), Connection: 'close', ...extra };
  const head = Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}\r\n`)
    .join('');
  socket.end(`HTTP/1.1 ${status} ${reason}\r\n${head}\r\n${body}`);
  setTimeout(() => socket.destroy(), 1000).unref();
}

/** The managed host bound to each decrypted TLS socket (Host/SNI checks). */
export const tunnelHost = new WeakMap<object, string>();

export async function handleConnect(ctx: ProxyContext, req: IncomingMessage, socket: Socket, head: Buffer): Promise<void> {
  socket.on('error', () => socket.destroy());
  if (!checkProxyAuth(req.headers['proxy-authorization'], ctx.token)) {
    ctx.stats.authRejected++;
    writeProxyError(socket, 407, 'Proxy Authentication Required', { 'Proxy-Authenticate': 'Basic realm="ccdist"' });
    return;
  }
  ctx.stats.authOk++;
  const auth = parseAuthority(req.url ?? '');
  if (!auth) {
    writeProxyError(socket, 400, 'Bad Request');
    return;
  }
  if (auth.kind === 'dns' && ctx.managedHosts.has(auth.host)) {
    if (auth.port !== 443) {
      ctx.stats.denied++;
      writeProxyError(socket, 403, 'Forbidden');
      return;
    }
    await terminateTls(ctx, socket, head, auth.host);
    return;
  }
  await openTunnel(ctx, socket, head, auth);
}

async function terminateTls(ctx: ProxyContext, socket: Socket, head: Buffer, host: string): Promise<void> {
  let leaf;
  try {
    leaf = await ctx.issuer.get(host);
  } catch (e) {
    log.error(`cannot issue a certificate for ${host}: ${(e as Error).message}`);
    writeProxyError(socket, 502, 'Bad Gateway');
    return;
  }
  if (socket.destroyed) return;
  ctx.stats.managedTunnels++;
  ctx.stats.hosts.add(`${host}:443 (managed)`);
  socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
  if (head.length > 0) socket.unshift(head);
  const context = leaf.context;
  const tlsSocket = new tls.TLSSocket(socket, {
    isServer: true,
    secureContext: context,
    ALPNProtocols: ['http/1.1'],
    SNICallback: (name, cb) => {
      if (name.toLowerCase() === host) cb(null, context);
      else cb(new Error('SNI does not match the CONNECT authority'), null as unknown as tls.SecureContext);
    },
  });
  ctx.track(tlsSocket);
  tunnelHost.set(tlsSocket, host);
  tlsSocket.on('error', (e) => {
    log.debug(`TLS error on managed tunnel ${host}: ${(e as NodeJS.ErrnoException).code ?? e.message}`);
    tlsSocket.destroy();
    socket.destroy();
  });
  tlsSocket.once('secure', () => {
    const sni = (tlsSocket as unknown as { servername?: string | false }).servername;
    if (typeof sni !== 'string' || sni.toLowerCase() !== host) {
      ctx.stats.denied++;
      log.warn(`rejected managed tunnel to ${host}: missing or mismatched SNI`);
      tlsSocket.destroy();
      return;
    }
    const alpn = tlsSocket.alpnProtocol;
    if (alpn !== false && alpn !== 'http/1.1') {
      tlsSocket.destroy();
      return;
    }
    ctx.inner.emit('connection', tlsSocket);
  });
}
