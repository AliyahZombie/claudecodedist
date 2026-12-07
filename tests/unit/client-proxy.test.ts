import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import net, { type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import tls from 'node:tls';
import { after, before, describe, it } from 'node:test';
import {
  buildForwardHeaders,
  CA_VALIDITY_DAYS,
  checkProxyAuth,
  ensureCa,
  filterGatewayResponseHeaders,
  isPublicAddress,
  LeafIssuer,
  newProxyToken,
  parseAuthority,
  Paths,
  PROXY_USER,
  startLoopbackProxy,
  type CaMaterial,
  type LoopbackProxy,
} from '@ccdist/client';
import { createTestServerTls, type TestTls } from '../helpers/tls.js';
import { basicAuth, rawProxyRequest, requestVia, tlsOverTunnel, TunnelAgent, tunnelStream } from '../helpers/proxy.js';

const MANAGED = ['api.anthropic.com', 'platform.claude.com', 'mcp-proxy.anthropic.com'];
const ACC = `ccd_acc_${'A'.repeat(43)}`;
const base = mkdtempSync(join(tmpdir(), 'ccdist-unit-proxy-'));
after(() => rmSync(base, { recursive: true, force: true }));
const mode = (p: string) => lstatSync(p).mode & 0o777;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------------------
// pure helpers
// ---------------------------------------------------------------------------

describe('proxy: authority parsing, proxy auth and address policy', () => {
  it('parses strict host:port authorities and rejects ambiguous forms', () => {
    assert.deepEqual(parseAuthority('api.anthropic.com:443'), { host: 'api.anthropic.com', port: 443, kind: 'dns' });
    assert.deepEqual(parseAuthority('API.Anthropic.COM.:443'), { host: 'api.anthropic.com', port: 443, kind: 'dns' });
    assert.deepEqual(parseAuthority('1.2.3.4:8443'), { host: '1.2.3.4', port: 8443, kind: 'ipv4' });
    assert.deepEqual(parseAuthority('[::1]:443'), { host: '::1', port: 443, kind: 'ipv6' });
    for (const bad of ['', 'api.anthropic.com', 'user@api.anthropic.com:443', 'a.b:0', 'a.b:65536', 'a.b:0443', '0x7f000001:443', '2130706433:443', '127.1:443', '017.0.0.1:443', '[::1%eth0]:443', 'a/b:443', 'a b:443', 'api.anthropic.com:443\r\nX: y', '[::1]443'])
      assert.equal(parseAuthority(bad), null, bad);
  });

  it('checks Proxy-Authorization in constant time against ccdist:<256-bit token>', () => {
    const t = newProxyToken();
    assert.match(t, /^[0-9a-f]{64}$/);
    assert.notEqual(newProxyToken(), t);
    assert.equal(PROXY_USER, 'ccdist');
    assert.equal(checkProxyAuth(basicAuth('ccdist', t), t), true);
    assert.equal(checkProxyAuth(`basic ${Buffer.from(`ccdist:${t}`).toString('base64')}`, t), true);
    assert.equal(checkProxyAuth(basicAuth('ccdist', `${t}x`), t), false);
    assert.equal(checkProxyAuth(basicAuth('other', t), t), false);
    assert.equal(checkProxyAuth(`Bearer ${t}`, t), false);
    assert.equal(checkProxyAuth(undefined, t), false);
    assert.equal(checkProxyAuth([basicAuth('ccdist', t)], t), false);
  });

  it('only public unicast destinations pass the tunnel address policy', () => {
    for (const ok of ['1.1.1.1', '8.8.8.8', '160.79.104.10', '2606:4700::1111', '::ffff:8.8.8.8', '64:ff9b::808:808'])
      assert.equal(isPublicAddress(ok), true, ok);
    for (const bad of [
      '127.0.0.1', '127.255.0.1', '10.0.0.1', '172.16.5.5', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', '198.18.0.1', '192.0.2.1',
      '::1', '::', 'fe80::1', 'fd00:ec2::254', 'fc00::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:169.254.169.254', '64:ff9b::a00:1', '2002:7f00:1::', '2001:db8::1', '::127.0.0.1', 'not-an-ip',
    ])
      assert.equal(isPublicAddress(bad), false, bad);
  });

  it('forward headers: only a ccdist gateway bearer survives; credentials, hop-by-hop and X-CCDist-* forgeries are dropped', () => {
    const raw = [
      'Host', 'api.anthropic.com',
      'Authorization', 'Bearer sk-ant-oat01-should-never-leave',
      'Authorization', `Bearer ${ACC}`,
      'X-Api-Key', 'sk-ant-api03-nope',
      'Cookie', 'a=b',
      'Proxy-Authorization', 'Basic xyz',
      'Connection', 'keep-alive, X-Drop-Me',
      'X-Drop-Me', '1',
      'Keep-Alive', 'timeout=5',
      'TE', 'trailers',
      'Transfer-Encoding', 'chunked',
      'Accept-Encoding', 'gzip, br',
      'X-CCDist-Run-Id', 'forged',
      'anthropic-beta', 'a',
      'anthropic-beta', 'b',
      'User-Agent', 'claude-cli/2.1.337 (external, cli)',
    ];
    const { headers, bearer } = buildForwardHeaders(raw, { gatewayHost: 'gw.example:8443', targetHost: 'api.anthropic.com', runId: 'run-1', contextVersion: 3, clientRequestId: 'cr-1' });
    assert.equal(bearer, true);
    const pairs: [string, string][] = [];
    for (let i = 0; i < headers.length; i += 2) pairs.push([headers[i]!.toLowerCase(), headers[i + 1]!]);
    const names = pairs.map(([k]) => k);
    assert.deepEqual(pairs[0], ['host', 'gw.example:8443']);
    assert.deepEqual(pairs.filter(([k]) => k === 'authorization'), [['authorization', `Bearer ${ACC}`]]);
    for (const k of ['x-api-key', 'cookie', 'proxy-authorization', 'connection', 'x-drop-me', 'keep-alive', 'te', 'transfer-encoding']) assert.ok(!names.includes(k), k);
    assert.deepEqual(pairs.filter(([k]) => k === 'anthropic-beta').map(([, v]) => v), ['a', 'b'], 'duplicates kept in order');
    assert.deepEqual(pairs.filter(([k]) => k === 'x-ccdist-run-id'), [['x-ccdist-run-id', 'run-1']]);
    assert.deepEqual(pairs.filter(([k]) => k === 'accept-encoding'), [['accept-encoding', 'identity']]);
    assert.ok(pairs.some(([k, v]) => k === 'x-ccdist-protocol' && v === '1'));
    assert.ok(pairs.some(([k, v]) => k === 'x-ccdist-context-version' && v === '3'));
    assert.equal(buildForwardHeaders(['Authorization', 'Bearer sk-ant-oat01-x'], { gatewayHost: 'g', targetHost: 't', runId: 'r', contextVersion: 1, clientRequestId: 'c' }).bearer, false);

    const resp = filterGatewayResponseHeaders(['Content-Type', 'text/event-stream', 'Connection', 'close, X-Hop', 'X-Hop', '1', 'Set-Cookie', 'infra=1', 'Transfer-Encoding', 'chunked', 'request-id', 'req_1']);
    assert.deepEqual(resp, ['Content-Type', 'text/event-stream', 'request-id', 'req_1']);
  });
});

// ---------------------------------------------------------------------------
// OpenSSL CA + leaf issuer
// ---------------------------------------------------------------------------

describe('proxy: OpenSSL CA and leaf certificates', () => {
  let paths: Paths;
  let ca: CaMaterial;
  before(async () => {
    paths = new Paths(join(base, 'ca-home'));
    paths.ensureBase();
    ca = await ensureCa(paths, { env: {} });
  });

  it('creates a 0600 RSA-2048/SHA-256 CA (CA:TRUE, pathlen:0, keyCertSign/cRLSign, 365 days) and a bundle with system roots', () => {
    assert.equal(mode(paths.caDir), 0o700);
    for (const f of [paths.caKey, paths.caCert, paths.caBundle]) assert.equal(mode(f), 0o600, f);
    assert.deepEqual(readdirSync(paths.caDir).sort(), ['bundle.pem', 'ca.cert.pem', 'ca.key.pem'], 'no temp work dirs left');
    const cert = new X509Certificate(readFileSync(paths.caCert));
    assert.equal(cert.ca, true);
    assert.equal(cert.publicKey.asymmetricKeyDetails?.modulusLength, 2048);
    const days = (Date.parse(cert.validTo) - Date.parse(cert.validFrom)) / 86_400_000;
    assert.ok(Math.abs(days - CA_VALIDITY_DAYS) < 1.01, `validity ${days}`);
    const text = execFileSync('openssl', ['x509', '-in', paths.caCert, '-noout', '-text'], { encoding: 'utf8' });
    assert.match(text, /Signature Algorithm: sha256WithRSAEncryption/);
    assert.match(text, /CA:TRUE, pathlen:0/);
    assert.match(text, /Certificate Sign, CRL Sign/);
    const bundle = readFileSync(paths.caBundle, 'utf8');
    assert.ok(bundle.includes(ca.certPem.trim()), 'bundle contains the local CA');
    assert.ok((bundle.match(/BEGIN CERTIFICATE/g) ?? []).length > 10, 'bundle keeps the system roots');
  });

  it('reuses a valid CA and regenerates a corrupt one', async () => {
    const again = await ensureCa(paths, { env: {} });
    assert.equal(again.fingerprint256, ca.fingerprint256);
    const p2 = new Paths(join(base, 'ca-home-2'));
    p2.ensureBase();
    const first = await ensureCa(p2, { env: {} });
    (await import('node:fs')).writeFileSync(p2.caCert, '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n', { mode: 0o600 });
    const regenerated = await ensureCa(p2, { env: {} });
    assert.notEqual(regenerated.fingerprint256, first.fingerprint256);
  });

  it('issues exact-SAN, non-CA, ≤24h serverAuth leaves signed by the CA with ≥128-bit serials; work files are deleted', async () => {
    const work = join(base, 'cert-work-1');
    const issuer = new LeafIssuer({ ca, workDir: work, allowedHosts: MANAGED });
    const leaf = await issuer.get('API.Anthropic.com');
    const cert = new X509Certificate(leaf.certPem);
    assert.equal(cert.subjectAltName, 'DNS:api.anthropic.com');
    assert.equal(cert.ca, false);
    assert.ok(cert.checkIssued(ca.cert) && cert.verify(ca.cert.publicKey));
    assert.ok(Date.parse(cert.validTo) - Date.parse(cert.validFrom) <= 24 * 3600_000 + 60_000);
    assert.ok(cert.keyUsage?.includes('1.3.6.1.5.5.7.3.1'), 'serverAuth EKU');
    assert.ok(cert.serialNumber.replace(/^0+/, '').length >= 32, `serial ${cert.serialNumber}`);
    assert.ok(Number.parseInt(cert.serialNumber.slice(0, 2), 16) < 0x80, 'positive serial');
    assert.deepEqual(readdirSync(work), [], 'leaf key/CSR never stay on disk');
    await assert.rejects(issuer.get('evil.example.com'), /unmanaged/);
  });

  it('single-flight per host and LRU eviction', async () => {
    const issuer = new LeafIssuer({ ca, workDir: join(base, 'cert-work-2'), allowedHosts: MANAGED, maxEntries: 2 });
    const all = await Promise.all(Array.from({ length: 6 }, () => issuer.get('api.anthropic.com')));
    assert.equal(issuer.issuedCount, 1, 'concurrent requests share one issuance');
    assert.ok(all.every((l) => l === all[0]));
    assert.equal(await issuer.get('api.anthropic.com'), all[0], 'cache hit');
    await issuer.get('platform.claude.com');
    await issuer.get('api.anthropic.com'); // bump api → platform is now LRU
    await issuer.get('mcp-proxy.anthropic.com');
    assert.equal(issuer.size, 2);
    assert.equal(issuer.issuedCount, 3);
    await issuer.get('api.anthropic.com');
    assert.equal(issuer.issuedCount, 3, 'recently used entry survived');
    await issuer.get('platform.claude.com');
    assert.equal(issuer.issuedCount, 4, 'least recently used entry was evicted and re-issued');
  });
});

// ---------------------------------------------------------------------------
// loopback proxy (real sockets)
// ---------------------------------------------------------------------------

interface GatewayHit {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  rawHeaders: string[];
  body: Buffer;
  aborted: boolean;
}

describe('proxy: loopback CONNECT proxy', () => {
  let paths: Paths;
  let ca: CaMaterial;
  let proxy: LoopbackProxy;
  let gateway: http.Server;
  let gatewayPort = 0;
  const hits: GatewayHit[] = [];
  let echo: net.Server;
  let echoPort = 0;
  let origin: tls.Server;
  let originPort = 0;
  let originTls: TestTls;
  let auth = '';

  before(async () => {
    paths = new Paths(join(base, 'proxy-home'));
    paths.ensureBase();
    ca = await ensureCa(paths, { env: {} });

    gateway = http.createServer((req, res) => {
      const hit: GatewayHit = { method: req.method ?? '', url: req.url ?? '', headers: req.headers, rawHeaders: req.rawHeaders, body: Buffer.alloc(0), aborted: false };
      hits.push(hit);
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      res.on('close', () => {
        if (!res.writableFinished) hit.aborted = true;
      });
      req.on('end', async () => {
        hit.body = Buffer.concat(chunks);
        if (req.url?.includes('/stream')) {
          res.writeHead(200, { 'content-type': 'text/event-stream', 'set-cookie': 'infra=1', 'request-id': 'req_s' });
          for (let i = 0; i < 4 && !res.destroyed; i++) {
            res.write(`event: ping\ndata: {"i":${i}}\n\n`);
            await sleep(80);
          }
          res.end();
          return;
        }
        if (req.url?.includes('/hang')) {
          res.writeHead(200, { 'content-type': 'text/event-stream' });
          res.write('event: ping\ndata: {}\n\n');
          return; // never ends; client aborts
        }
        const body = JSON.stringify({ ok: true, n: hits.length });
        res.writeHead(200, { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)) });
        res.end(body);
      });
    });
    await new Promise<void>((r) => gateway.listen(0, '127.0.0.1', r));
    gatewayPort = (gateway.address() as AddressInfo).port;

    echo = net.createServer((s) => s.pipe(s));
    await new Promise<void>((r) => echo.listen(0, '127.0.0.1', r));
    echoPort = (echo.address() as AddressInfo).port;

    originTls = createTestServerTls();
    origin = tls.createServer({ key: readFileSync(originTls.keyPath), cert: readFileSync(originTls.certPath) }, (s) => s.pipe(s));
    await new Promise<void>((r) => origin.listen(0, '127.0.0.1', r));
    originPort = (origin.address() as AddressInfo).port;

    const lookup = async (host: string) => {
      if (host === 'echo.test' || host === 'tls-origin.test' || host === 'rebind.test') return [{ address: '127.0.0.1', family: 4 }];
      if (host === 'internal.test') return [{ address: '8.8.8.8', family: 4 }, { address: '10.0.0.7', family: 4 }];
      if (host === 'metadata.test') return [{ address: '169.254.169.254', family: 4 }];
      if (host === 'public.test') return [{ address: '192.0.2.10', family: 4 }];
      throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
    };
    proxy = await startLoopbackProxy({
      managedHosts: MANAGED,
      issuer: new LeafIssuer({ ca, workDir: join(base, 'proxy-cert-work'), allowedHosts: MANAGED }),
      gateway: { baseUrl: new URL(`http://127.0.0.1:${gatewayPort}`), agent: new http.Agent({ keepAlive: true }), runId: '11111111-2222-4333-8444-555555555555', contextVersion: 7 },
      tunnel: { lookup, allowHosts: ['echo.test', 'tls-origin.test'], allowedPorts: [443, echoPort, originPort] },
    });
    auth = basicAuth('ccdist', proxy.token);
  });

  after(async () => {
    await proxy.close(500);
    gateway.closeAllConnections();
    await new Promise((r) => gateway.close(r));
    await new Promise((r) => echo.close(r));
    origin.close();
    originTls.cleanup();
  });

  it('binds 127.0.0.1 on a kernel-chosen port and exposes a credentialed proxy URL', () => {
    assert.equal(proxy.host, '127.0.0.1');
    assert.ok(proxy.port > 0);
    assert.match(proxy.token, /^[0-9a-f]{64}$/);
    assert.equal(proxy.url, `http://ccdist:${proxy.token}@127.0.0.1:${proxy.port}`);
  });

  it('requires Proxy-Authorization for CONNECT and absolute-form requests (407)', async () => {
    const before = proxy.stats.authRejected;
    const none = await rawProxyRequest(proxy.port, 'CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n');
    assert.equal(none.status, 407);
    assert.match(none.head, /Proxy-Authenticate: Basic realm="ccdist"/);
    assert.equal((await rawProxyRequest(proxy.port, `CONNECT api.anthropic.com:443 HTTP/1.1\r\nProxy-Authorization: ${basicAuth('ccdist', 'f'.repeat(64))}\r\n\r\n`)).status, 407);
    assert.equal((await rawProxyRequest(proxy.port, 'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n')).status, 407);
    assert.equal(proxy.stats.authRejected - before, 3);
  });

  it('terminates TLS for a managed host with the CA, forwards through the gateway protocol and keeps the tunnel alive', async () => {
    const agent = new TunnelAgent(proxy.port, auth, ca.certPem);
    const t0 = proxy.stats.managedTunnels;
    hits.length = 0;
    const body = '{"model": "x",  "stream": true}';
    const r1 = await requestVia(agent, {
      host: 'api.anthropic.com',
      method: 'POST',
      path: '/v1/messages?beta=true&x=%2F',
      headers: { authorization: `Bearer ${ACC}`, 'x-api-key': 'sk-ant-nope', 'content-type': 'application/json', 'anthropic-version': '2023-06-01', 'x-ccdist-run-id': 'forged' },
      body,
    });
    assert.equal(r1.status, 200);
    const r2 = await requestVia(agent, { host: 'api.anthropic.com', path: '/api/oauth/profile', headers: { authorization: `Bearer ${ACC}` } });
    assert.equal(r2.status, 200);
    assert.equal(agent.connections, 1, 'one TLS tunnel served both requests (keep-alive)');
    assert.equal(proxy.stats.managedTunnels - t0, 1);
    agent.destroy();

    const [h1, h2] = hits;
    assert.equal(h1!.method, 'POST');
    assert.equal(h1!.url, '/gateway/forward/v1/messages?beta=true&x=%2F', 'raw origin-form target, no re-encoding');
    assert.equal(h1!.headers.host, `127.0.0.1:${gatewayPort}`);
    assert.equal(h1!.headers.authorization, `Bearer ${ACC}`);
    assert.equal(h1!.headers['x-api-key'], undefined);
    assert.equal(h1!.headers['proxy-authorization'], undefined);
    assert.equal(h1!.headers['x-ccdist-protocol'], '1');
    assert.equal(h1!.headers['x-ccdist-target-host'], 'api.anthropic.com');
    assert.equal(h1!.headers['x-ccdist-run-id'], '11111111-2222-4333-8444-555555555555');
    assert.equal(h1!.headers['x-ccdist-context-version'], '7');
    assert.match(String(h1!.headers['x-ccdist-client-request-id']), /^[0-9a-f-]{36}$/);
    assert.equal(h1!.headers['accept-encoding'], 'identity');
    assert.equal(h1!.headers['anthropic-version'], '2023-06-01');
    assert.equal(h1!.body.toString(), body, 'body bytes unchanged');
    assert.ok(!JSON.stringify(h1!.rawHeaders).includes(proxy.token), 'proxy password never reaches the gateway');
    assert.equal(h2!.url, '/gateway/forward/api/oauth/profile');
  });

  it('preserves CONNECT head bytes: a ClientHello sent in the same packet as CONNECT still completes the handshake', async () => {
    const s = await tlsOverTunnel(proxy.port, 'platform.claude.com:443', { auth, servername: 'platform.claude.com', ca: ca.certPem, coalesce: true });
    assert.equal(s.alpnProtocol, 'http/1.1');
    const peer = s.getPeerX509Certificate();
    assert.equal(peer?.subjectAltName, 'DNS:platform.claude.com');
    assert.ok(peer?.checkIssued(ca.cert));
    s.destroy();
  });

  it('streams gateway responses chunk by chunk and drops hop-by-hop / cookie headers', async () => {
    const agent = new TunnelAgent(proxy.port, auth, ca.certPem);
    const r = await requestVia(agent, { host: 'api.anthropic.com', method: 'POST', path: '/v1/messages/stream', headers: { authorization: `Bearer ${ACC}` }, body: '{}' });
    agent.destroy();
    assert.equal(r.status, 200);
    assert.equal(r.headers['set-cookie'], undefined);
    assert.equal(r.headers['request-id'], 'req_s');
    assert.ok(r.chunks.length >= 3, `incremental delivery (${r.chunks.length} chunks)`);
    assert.ok(r.chunks.at(-1)!.at - r.chunks[0]!.at >= 150, 'first chunk arrived long before the end');
    assert.equal(r.body.toString(), [0, 1, 2, 3].map((i) => `event: ping\ndata: {"i":${i}}\n\n`).join(''));
  });

  it('propagates a client abort to the gateway hop', async () => {
    const s = await tlsOverTunnel(proxy.port, 'api.anthropic.com:443', { auth, servername: 'api.anthropic.com', ca: ca.certPem });
    const n = hits.length;
    s.write(`POST /v1/messages/hang HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer ${ACC}\r\nContent-Length: 2\r\n\r\n{}`);
    await new Promise<void>((r) => s.once('data', () => r()));
    s.destroy();
    const deadline = Date.now() + 3000;
    while (!(hits[n]?.aborted ?? false) && Date.now() < deadline) await sleep(20);
    assert.equal(hits[n]?.aborted, true, 'gateway request was torn down');
  });

  it('rejects Host/CONNECT mismatch (421), SNI mismatch, missing SNI and non-443 managed ports', async () => {
    const agent = new TunnelAgent(proxy.port, auth, ca.certPem);
    const r = await requestVia(agent, { host: 'api.anthropic.com', path: '/v1/models', headers: { host: 'platform.claude.com', authorization: `Bearer ${ACC}` } });
    agent.destroy();
    assert.equal(r.status, 421);
    assert.equal(JSON.parse(r.body.toString()).type, 'error');

    await assert.rejects(tlsOverTunnel(proxy.port, 'api.anthropic.com:443', { auth, servername: 'platform.claude.com', ca: ca.certPem }));
    // no SNI at all: the handshake completes only until the proxy checks the servername, then the socket is destroyed
    const noSni = await new Promise<string>((resolve) => {
      const t = tunnelStream(proxy.port, 'api.anthropic.com:443', { auth, coalesce: true });
      const s = tls.connect({ socket: t, ca: ca.certPem, checkServerIdentity: () => undefined });
      s.on('secureConnect', () => {
        s.write('GET / HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n');
      });
      s.on('data', () => resolve('served'));
      s.on('error', () => resolve('closed'));
      s.on('close', () => resolve('closed'));
    });
    assert.equal(noSni, 'closed');
    const st = await tunnelStream(proxy.port, 'api.anthropic.com:8443', { auth }).established;
    assert.equal(st, 403);
  });

  it('refuses plaintext HTTP to managed hosts and upgrades', async () => {
    const r = await rawProxyRequest(proxy.port, `GET http://api.anthropic.com/v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nProxy-Authorization: ${auth}\r\n\r\n`);
    assert.equal(r.status, 403);
    const agent = new TunnelAgent(proxy.port, auth, ca.certPem);
    const up = await requestVia(agent, { host: 'api.anthropic.com', path: '/ws', headers: { connection: 'Upgrade', upgrade: 'websocket', authorization: `Bearer ${ACC}` } }).catch(() => ({ status: 501 }));
    agent.destroy();
    assert.equal(up.status, 501);
  });

  it('raw tunnels to non-managed hosts are transparent: head bytes kept, origin certificate untouched', async () => {
    const t = tunnelStream(proxy.port, `echo.test:${echoPort}`, { auth, coalesce: true });
    const got = new Promise<string>((resolve) => {
      let buf = '';
      t.on('data', (c: Buffer) => {
        buf += c.toString();
        if (buf.includes('world')) resolve(buf);
      });
    });
    t.write('hello-in-head|');
    assert.equal(await t.established, 200);
    t.write('world');
    assert.equal(await got, 'hello-in-head|world', 'bytes that arrived with CONNECT were forwarded first');
    t.destroy();

    const before = proxy.stats.rawTunnels;
    const s = await tlsOverTunnel(proxy.port, `tls-origin.test:${originPort}`, { auth, servername: 'localhost', ca: originTls.caPem });
    const peer = s.getPeerX509Certificate()!;
    assert.equal(peer.fingerprint256, new X509Certificate(readFileSync(originTls.certPath)).fingerprint256, 'end-to-end TLS with the origin, no ccdist certificate');
    assert.ok(!peer.checkIssued(ca.cert));
    const payload = Buffer.from([0, 1, 2, 250, 251, 252, 13, 10, 0]);
    s.write(payload);
    const back = await new Promise<Buffer>((r) => s.once('data', r));
    assert.deepEqual(back, payload);
    s.destroy();
    assert.equal(proxy.stats.rawTunnels - before, 1);
  });

  it('refuses loopback / private / link-local / metadata destinations, DNS rebinding, bad ports and unresolvable names', async () => {
    const expect: [string, number][] = [
      ['127.0.0.1:443', 403],
      ['10.1.2.3:443', 403],
      ['192.168.0.1:443', 403],
      ['169.254.169.254:443', 403],
      ['[::1]:443', 403],
      ['[::ffff:127.0.0.1]:443', 403],
      ['[fd00:ec2::254]:443', 403],
      ['rebind.test:443', 403],
      ['internal.test:443', 403],
      ['metadata.test:443', 403],
      ['public.test:443', 403], // documentation range, also non-public
      ['8.8.8.8:22', 403],
      ['nowhere.test:443', 502],
      ['user@api.anthropic.com:443', 400],
      ['0x7f000001:443', 400],
    ];
    for (const [authority, status] of expect) assert.equal(await tunnelStream(proxy.port, authority, { auth }).established, status, authority);
    const plain = await rawProxyRequest(proxy.port, `GET http://127.0.0.1:${gatewayPort}/ HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Authorization: ${auth}\r\n\r\n`);
    assert.equal(plain.status, 403, 'plain HTTP to loopback refused');
  });

  it('reports an unreachable gateway as 502 and never connects upstream directly', async () => {
    const dead = await startLoopbackProxy({
      managedHosts: MANAGED,
      issuer: new LeafIssuer({ ca, workDir: join(base, 'dead-cert-work'), allowedHosts: MANAGED }),
      gateway: { baseUrl: new URL('http://127.0.0.1:9'), agent: new http.Agent(), runId: '11111111-2222-4333-8444-555555555555', contextVersion: 1 },
    });
    const agent = new TunnelAgent(dead.port, basicAuth('ccdist', dead.token), ca.certPem);
    const r = await requestVia(agent, { host: 'api.anthropic.com', path: '/v1/models', headers: { authorization: `Bearer ${ACC}` } });
    agent.destroy();
    assert.equal(r.status, 502);
    assert.match(JSON.parse(r.body.toString()).error.message, /gateway is unreachable/);
    assert.equal(dead.stats.gatewayErrors, 1);
    assert.equal(dead.stats.rawTunnels, 0);
    await dead.close(200);
    await assert.rejects(new Promise((res, rej) => net.connect(dead.port, '127.0.0.1').on('connect', res).on('error', rej)), 'listener closed');
  });

  it('deny policy blocks every non-managed tunnel', async () => {
    const p = await startLoopbackProxy({
      managedHosts: MANAGED,
      issuer: new LeafIssuer({ ca, workDir: join(base, 'deny-cert-work'), allowedHosts: MANAGED }),
      gateway: { baseUrl: new URL('http://127.0.0.1:9'), agent: new http.Agent(), runId: '11111111-2222-4333-8444-555555555555', contextVersion: 1 },
      tunnel: { policy: 'deny', lookup: async () => [{ address: '8.8.8.8', family: 4 }] },
    });
    assert.equal(await tunnelStream(p.port, 'example.com:443', { auth: basicAuth('ccdist', p.token) }).established, 403);
    await p.close(200);
  });
});
