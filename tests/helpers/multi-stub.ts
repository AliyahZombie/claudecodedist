/**
 * Stub `claude`: speaks HTTPS through the run's CONNECT proxy exactly like the real
 * CLI (Proxy-Authorization from HTTPS_PROXY userinfo, CA from NODE_EXTRA_CA_CERTS)
 * and reports what it received. argv: report <file> <tag> <messages> <prompt>
 * (no `agent` option: with `agent: false` Node would ignore `createConnection`.)
 */
export const MULTI_STUB = `
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import tls from 'node:tls';
const args = process.argv.slice(2);
if (args[0] === '--version') { process.stdout.write('2.1.337 (Claude Code)\\n'); process.exit(0); }
const [, report, tag, count, prompt] = args;
const pu = new URL(process.env.HTTPS_PROXY);
const proxyAuth = 'Basic ' + Buffer.from(decodeURIComponent(pu.username) + ':' + decodeURIComponent(pu.password)).toString('base64');
const ca = fs.readFileSync(process.env.NODE_EXTRA_CA_CERTS);
const cfg = process.env.CLAUDE_CONFIG_DIR;
const token = JSON.parse(fs.readFileSync(path.join(cfg, '.credentials.json'), 'utf8')).claudeAiOauth.accessToken;
// safety net: this stub must never resolve or reach a real host directly
const noDirect = (_h, _o, cb) => cb(new Error('direct connections are forbidden in tests'));
const connect = (host) => new Promise((resolve, reject) => {
  const r = http.request({ host: pu.hostname, port: pu.port, method: 'CONNECT', path: host + ':443', headers: { host: host + ':443', 'proxy-authorization': proxyAuth } });
  r.on('connect', (res, sock, head) => {
    if (res.statusCode !== 200) return reject(new Error('CONNECT ' + res.statusCode));
    if (head.length) sock.unshift(head);
    const t = tls.connect({ socket: sock, servername: host, ca, ALPNProtocols: ['http/1.1'] }, () => resolve(t));
    t.on('error', reject);
  });
  r.on('error', reject);
  r.end();
});
const call = async (method, host, p, headers, body) => {
  const sock = await connect(host);
  return new Promise((resolve, reject) => {
    const req = https.request({ host, port: 443, defaultPort: 443, method, path: p, createConnection: () => sock, lookup: noDirect, headers: { ...headers, ...(body ? { 'content-length': Buffer.byteLength(body) } : {}) } }, (res) => {
      const h = createHash('sha256'); let n = 0; let chunks = 0;
      res.on('data', (c) => { h.update(c); n += c.length; chunks++; });
      res.on('end', () => resolve({ status: res.statusCode, sha256: h.digest('hex'), bytes: n, chunks }));
      res.on('error', reject);
    });
    req.on('error', reject);
    req.end(body);
  });
};
const auth = { authorization: 'Bearer ' + token, 'user-agent': 'claude-cli/2.1.337 (external, sdk-cli)' };
const body = JSON.stringify({ model: 'claude-haiku-4-5-20251001', max_tokens: 64, stream: true, messages: [{ role: 'user', content: prompt }] });
const ids = Array.from({ length: Number(count) }, (_, i) => 'msg_' + tag + '_' + i);
const messages = await Promise.all(ids.map((id) => call('POST', 'api.anthropic.com', '/v1/messages?beta=true', { ...auth, 'content-type': 'application/json', 'x-test-message-id': id }, body).then((r) => ({ id, ...r }))));
const aux = {
  serverUrls: await call('GET', 'api.anthropic.com', '/api/directory/server-urls', { 'user-agent': auth['user-agent'] }),
  bootstrap: await call('GET', 'api.anthropic.com', '/api/claude_cli/bootstrap?entrypoint=sdk-cli', auth),
  events: await call('POST', 'api.anthropic.com', '/api/event_logging/v2/batch', { ...auth, 'content-type': 'application/json' }, JSON.stringify({ events: [{ prompt }] })),
};
fs.writeFileSync(report, JSON.stringify({ tag, run: path.basename(path.dirname(cfg)), tokenSha: createHash('sha256').update(token).digest('hex'), messages, aux }));
process.exit(messages.every((m) => m.status === 200) ? 0 : 9);
`;
