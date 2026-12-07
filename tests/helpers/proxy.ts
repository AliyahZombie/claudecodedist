/** Client-side helpers for exercising the ccdist loopback CONNECT proxy in tests. */
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { Duplex } from 'node:stream';
import tls from 'node:tls';

export function basicAuth(user: string, pass: string): string {
  return `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}`;
}

export interface TunnelStream extends Duplex {
  /** resolves with the proxy's CONNECT response status */
  established: Promise<number>;
  rawSocket: net.Socket;
}

/**
 * A Duplex speaking through `CONNECT authority`. With `coalesce`, the CONNECT
 * request and the first payload write (e.g. a TLS ClientHello) leave in ONE TCP
 * write, so the proxy receives the payload as the `head` of the connect event.
 */
export function tunnelStream(port: number, authority: string, opts: { auth?: string | null; coalesce?: boolean; extraHeaders?: string } = {}): TunnelStream {
  const raw = net.connect(port, '127.0.0.1');
  const header = Buffer.from(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${opts.auth ? `Proxy-Authorization: ${opts.auth}\r\n` : ''}${opts.extraHeaders ?? ''}\r\n`);
  let headerSent = false;
  let resolveStatus!: (n: number) => void;
  const established = new Promise<number>((r) => (resolveStatus = r));
  let pending: Buffer | null = Buffer.alloc(0);
  const d = new Duplex({
    write(chunk: Buffer, _enc, cb) {
      if (!headerSent) {
        headerSent = true;
        raw.write(Buffer.concat([header, chunk]), cb);
      } else raw.write(chunk, cb);
    },
    final(cb) {
      raw.end();
      cb();
    },
    read() {
      raw.resume();
    },
    destroy(err, cb) {
      raw.destroy();
      cb(err);
    },
  }) as TunnelStream;
  if (!opts.coalesce) {
    raw.once('connect', () => {
      if (!headerSent) {
        headerSent = true;
        raw.write(header);
      }
    });
  }
  raw.on('data', (c: Buffer) => {
    if (pending !== null) {
      pending = Buffer.concat([pending, c]);
      const end = pending.indexOf('\r\n\r\n');
      if (end === -1) return;
      const statusLine = pending.subarray(0, pending.indexOf('\r\n')).toString('latin1');
      const status = Number(/^HTTP\/1\.1 (\d{3})/.exec(statusLine)?.[1] ?? 0);
      const rest = pending.subarray(end + 4);
      pending = null;
      resolveStatus(status);
      if (status !== 200) {
        d.destroy(new Error(`CONNECT failed with ${status}`));
        return;
      }
      if (rest.length > 0 && !d.push(rest)) raw.pause();
      return;
    }
    if (!d.push(c)) raw.pause();
  });
  raw.on('end', () => d.push(null));
  raw.on('error', (e) => {
    resolveStatus(0);
    d.destroy(e);
  });
  raw.on('close', () => {
    resolveStatus(0);
    if (!d.destroyed) d.destroy();
  });
  d.on('error', () => undefined); // consumers observe `established` / their own TLS errors
  d.established = established;
  d.rawSocket = raw;
  return d;
}

/** Send a raw request to the proxy and return the status code (+ headers). */
export function rawProxyRequest(port: number, text: string): Promise<{ status: number; head: string }> {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1', () => s.write(text));
    let buf = '';
    s.on('data', (c: Buffer) => {
      buf += c.toString('latin1');
      const end = buf.indexOf('\r\n\r\n');
      if (end !== -1) {
        resolve({ status: Number(/^HTTP\/1\.1 (\d{3})/.exec(buf)?.[1] ?? 0), head: buf.slice(0, end) });
        s.destroy();
      }
    });
    s.on('error', reject);
    s.on('close', () => resolve({ status: 0, head: buf }));
  });
}

/** TLS over a CONNECT tunnel. */
export async function tlsOverTunnel(port: number, authority: string, opts: { auth: string; servername: string; ca: string | string[]; coalesce?: boolean }): Promise<tls.TLSSocket> {
  const t = tunnelStream(port, authority, { auth: opts.auth, coalesce: opts.coalesce ?? true });
  return new Promise((resolve, reject) => {
    const s = tls.connect({ socket: t, servername: opts.servername, ca: opts.ca, ALPNProtocols: ['http/1.1'] });
    s.once('secureConnect', () => resolve(s));
    s.once('error', reject);
    t.once('error', reject);
  });
}

/** https.Agent whose connections are TLS sessions inside CONNECT tunnels (keep-alive capable). */
export class TunnelAgent extends https.Agent {
  connections = 0;
  constructor(
    private readonly proxyPort: number,
    private readonly auth: string,
    private readonly caPem: string,
    opts: https.AgentOptions = {},
  ) {
    super({ keepAlive: true, maxSockets: 1, ...opts });
  }
  // SNI is always the CONNECT host (Node would otherwise derive it from a custom Host header)
  override createConnection(options: http.ClientRequestArgs, cb?: (err: Error | null, stream: Duplex) => void): Duplex | null | undefined {
    const host = String(options.host ?? options.hostname);
    const port = Number(options.port ?? 443);
    this.connections++;
    tlsOverTunnel(this.proxyPort, `${host}:${port}`, { auth: this.auth, servername: host, ca: this.caPem }).then(
      (s) => cb?.(null, s),
      (e: Error) => cb?.(e, undefined as unknown as Duplex),
    );
    return undefined;
  }
}

export interface SimpleResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
  chunks: { at: number; data: Buffer }[];
}

export function requestVia(agent: http.Agent, opts: { host: string; method?: string; path: string; headers?: Record<string, string | string[]>; body?: string | Buffer }): Promise<SimpleResponse> {
  return new Promise((resolve, reject) => {
    const req = https.request(
      { host: opts.host, port: 443, method: opts.method ?? 'GET', path: opts.path, headers: opts.headers ?? {}, agent },
      (res) => {
        const chunks: { at: number; data: Buffer }[] = [];
        res.on('data', (c: Buffer) => chunks.push({ at: Date.now(), data: c }));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks.map((c) => c.data)), chunks }));
        res.on('error', reject);
      },
    );
    req.on('error', reject);
    req.end(opts.body);
  });
}
