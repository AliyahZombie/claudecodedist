/** Synthetic Google consumer backend. No real Google endpoint or credential is used. */
import http, { type IncomingHttpHeaders } from 'node:http';
import type { AddressInfo } from 'node:net';
import { gunzipSync } from 'node:zlib';
import { AGY_MANAGED_HOSTS } from '@ccdist/shared';
import { spawn } from 'node:child_process';
import { CCDIST_MAIN } from './ccdist.js';

/** Open a real terminal, allow native startup, then exit using the native Ctrl-D binding. */
export function runAgyTty(env: NodeJS.ProcessEnv, cwd: string): Promise<string> {
  const driver = String.raw`
import os,pty,sys,select,time,fcntl,termios,struct,signal
pid,fd=pty.fork()
if pid==0:
 os.chdir(sys.argv[3]);os.execv(sys.argv[1],[sys.argv[1],sys.argv[2],'run-agy'])
fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',36,120,0,0))
start=time.monotonic();sent=set();status=None
try:
 while time.monotonic()-start<25:
  ready,_,_=select.select([fd],[],[],.1)
  if ready:
   try: data=os.read(fd,65536)
   except OSError: break
   if not data: break
   os.write(1,data)
  elapsed=time.monotonic()-start
  for sec in [6,9,12]:
   if elapsed>sec and sec not in sent: os.write(fd,b'\x04');sent.add(sec)
 else: raise Exception('native Antigravity terminal did not exit')
 _,status=os.waitpid(pid,0)
finally:
 if status is None:
  try: os.killpg(pid,signal.SIGKILL)
  except ProcessLookupError: pass
  os.waitpid(pid,0)
sys.exit(os.waitstatus_to_exitcode(status))
`;
  return new Promise((resolve, reject) => {
    const child = spawn('python3', ['-u', '-c', driver, process.execPath, CCDIST_MAIN, cwd], { env: { ...env, TERM: 'xterm-256color' }, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = ''; child.stdout.on('data', (c: Buffer) => output += c.toString()); child.stderr.on('data', (c: Buffer) => output += c.toString());
    child.on('error', reject); child.on('close', (code) => code === 0 ? resolve(output) : reject(new Error(`Antigravity terminal exit ${code}: ${output}`)));
  });
}

export const AGY_TEST_MODEL = 'gemini-2.5-pro';
export const AGY_TEST_TOTAL = 112;
export const AGY_TEST_USAGE = { promptTokenCount: 100, candidatesTokenCount: 5, thoughtsTokenCount: 7, cachedContentTokenCount: 20, totalTokenCount: AGY_TEST_TOTAL };
export const agyResponse = (finish = true) => ({ response: {
  candidates: [{ index: 0, content: { role: 'model', parts: [{ text: 'ok' }] }, ...(finish ? { finishReason: 'STOP' } : {}) }],
  responseId: 'google-test-response', modelVersion: AGY_TEST_MODEL, usageMetadata: AGY_TEST_USAGE,
} });
export const agyRequestBody = (maxTokens = 1024) => JSON.stringify({ project: 'ccdist-project', model: AGY_TEST_MODEL, request: { contents: [{ role: 'user', parts: [{ text: 'reply ok' }] }], generationConfig: { maxOutputTokens: maxTokens } } });

export class AntigravityMock {
  readonly requests: { host: string; path: string; method: string; headers: IncomingHttpHeaders; body: Buffer }[] = [];
  readonly server: http.Server;
  origin = '';
  refreshStatus = 200;
  telemetryStatus = 200;
  partial = false;
  constructor() {
    this.server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = []; for await (const c of req) chunks.push(c as Buffer);
      let body = Buffer.concat(chunks);
      if (req.headers['content-encoding'] === 'gzip') body = gunzipSync(body);
      const path = req.url ?? '/';
      this.requests.push({ host: req.headers.host ?? '', path, method: req.method ?? 'GET', headers: req.headers, body });
      if (path === '/log' || path.includes(':recordTrajectoryAnalytics') || path.includes(':writeTrajectoryAcls')) {
        res.writeHead(this.telemetryStatus, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ upstream_received: true, status: this.telemetryStatus })); return;
      }
      let response: unknown = {};
      if (path === '/token') {
        res.writeHead(this.refreshStatus, { 'content-type': 'application/json' });
        res.end(JSON.stringify(this.refreshStatus === 200 ? { access_token: 'google-upstream-access-refreshed', expires_in: 3600, token_type: 'Bearer' } : { error: 'invalid_grant' })); return;
      }
      if (path.includes('userinfo')) response = { id: 'google-account', email: 'pool@example.invalid', verified_email: true, name: 'Test Pool' };
      if (path.includes('loadCodeAssist')) response = { cloudaicompanionProject: 'ccdist-project', currentTier: { id: 'standard-tier', name: 'standard' }, allowedTiers: [{ id: 'standard-tier', name: 'standard' }] };
      if (path.includes('fetchAvailableModels')) response = {
        models: { [AGY_TEST_MODEL]: { displayName: 'Gemini 2.5 Pro', maxTokens: 1048576, maxOutputTokens: 262144, model: 'MODEL_GOOGLE_GEMINI_2_5_PRO', apiProvider: 'API_PROVIDER_GOOGLE_GEMINI', supportsImages: true } },
        defaultAgentModelId: AGY_TEST_MODEL, agentModelSorts: [{ displayName: 'Models', groups: [{ displayName: 'Gemini', modelIds: [AGY_TEST_MODEL] }] }],
      };
      if (path.includes('streamGenerateContent')) {
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        res.write('data: '+JSON.stringify({ response: { candidates: [{ index: 0, content: { role: 'model', parts: [{ text: '' }] } }] } })+'\n\n');
        setTimeout(() => res.end('data: '+JSON.stringify(agyResponse(!this.partial))+'\n\n'), 30); return;
      }
      if (path.includes(':generateContent')) response = agyResponse();
      res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(response));
    });
  }
  async start(): Promise<void> {
    await new Promise<void>((resolve) => this.server.listen(0, '127.0.0.1', resolve));
    this.origin = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }
  origins(): Record<string, string> { return Object.fromEntries(AGY_MANAGED_HOSTS.map((h) => [h, this.origin])); }
  async close(): Promise<void> { this.server.closeAllConnections(); await new Promise<void>((resolve) => this.server.close(() => resolve())); }
}
