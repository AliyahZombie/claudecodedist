/**
 * ccdist CLI ⇄ @ccdist/server (HTTPS) ⇄ mock upstream, end to end.
 *
 *  1. lifecycle with a stub `claude` (fast, deterministic): argv/exit code/signal
 *     propagation, the child environment, isolated files, stale-run reclaim, cleanup;
 *  2. the REAL, unmodified Claude Code 2.1.337 binary: login → status → auth status
 *     → `-p "reply ok"` (usage 15430) → expired gateway token refreshed locally →
 *     logout. The real CLI runs under `strace` (when available): no file syscall of
 *     the traced CLI may touch the user's real ~/.claude* paths. Tests compare only
 *     the installed binary/version file and inspect syscall logs; no ~/.claude* file
 *     is opened, hashed, copied, or modified by the test suite.
 *
 * Everything runs under a throw-away CCDIST_HOME in the OS temp dir; no real
 * upstream is contacted (non-managed tunnels are denied, managed hosts are served
 * by the local gateway whose upstream origins are the local mock).
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { allRows, getRow } from '@ccdist/server';
import { EXPECTED_TOTAL, fullSse } from '../helpers/fixtures.js';
import {
  auditHashes,
  proxyStats,
  REAL_CLAUDE_BIN,
  REAL_CLAUDE_FILES,
  REAL_CLAUDE_HASH_AUDIT_FILES,
  REAL_CLAUDE_VERSION_FILE,
  realConfigSyscalls,
  runCcdist,
  treeModes,
  type CliResult,
} from '../helpers/ccdist.js';
import { startHarness, type Harness } from '../helpers/harness.js';

const RUN_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function bootstrapToken(h: Harness, username: string): Promise<string> {
  const acct = await h.addAccount({ name: `acct-${username}` });
  const u = await h.api(h.adminToken, 'POST', '/api/admin/users', { username });
  assert.equal(u.status, 201);
  const b = await h.api(h.adminToken, 'PUT', `/api/admin/users/${u.body.id}/upstream-bindings`, { bindings: [{ upstream_account_id: acct.id, binding_mode: 'exclusive' }] });
  assert.equal(b.status, 200);
  const t = await h.api(h.adminToken, 'POST', `/api/admin/users/${u.body.id}/bootstrap-tokens`, { ttl_seconds: 600 });
  assert.equal(t.status, 201);
  return t.body.bootstrap_token as string;
}

/** Parent environment for ccdist: the real process env (possibly inside a CC session) + planted conflicts. */
function cliEnv(root: string, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    ...process.env,
    CCDIST_HOME: join(root, 'state'),
    CCDIST_LOG: 'debug',
    CCDIST_TUNNEL_POLICY: 'deny',
    // keep the real CLI's caches/locks/profile probes inside the test sandbox
    XDG_CACHE_HOME: join(root, 'xdg', 'cache'),
    XDG_STATE_HOME: join(root, 'xdg', 'state'),
    XDG_CONFIG_HOME: join(root, 'xdg', 'config'),
    // competing credential sources that must never reach the child
    ANTHROPIC_API_KEY: 'sk-ant-api03-planted-must-not-be-used',
    ANTHROPIC_AUTH_TOKEN: 'planted-auth-token',
    CLAUDE_CODE_OAUTH_TOKEN: 'sk-ant-oat01-planted-must-not-be-used',
    ANTHROPIC_BASE_URL: 'http://127.0.0.1:9',
    NODE_TLS_REJECT_UNAUTHORIZED: '0',
    ALL_PROXY: 'socks5://127.0.0.1:9',
    ...extra,
  };
}

function runsLeft(root: string): string[] {
  const d = join(root, 'state', 'runs');
  return existsSync(d) ? readdirSync(d) : [];
}

function runSessions(h: Harness): { id: string; run_id: string; revoked_at: number | null; revoke_reason: string | null }[] {
  return allRows(h.app.services.db, "SELECT id, run_id, revoked_at, revoke_reason FROM client_sessions WHERE kind='run' ORDER BY created_at");
}

function fail(r: CliResult, what: string): string {
  return `${what}: code=${r.code} signal=${r.signal}\nstdout:\n${r.stdout}\nstderr:\n${r.stderr}`;
}

// ---------------------------------------------------------------------------
// 1. lifecycle with a stub CLI
// ---------------------------------------------------------------------------

const STUB = `
const args = process.argv.slice(2);
const fs = await import('node:fs');
const path = await import('node:path');
if (args[0] === '--version') {
  process.stdout.write((process.env.STUB_VERSION || '2.1.337') + ' (Claude Code)\\n');
  process.exit(0);
}
if (process.env.STUB_ARGV_REPORT) fs.writeFileSync(process.env.STUB_ARGV_REPORT, JSON.stringify(args));
if (process.env.STUB_SETTINGS_REPORT) fs.writeFileSync(process.env.STUB_SETTINGS_REPORT, fs.readFileSync(path.join(process.env.CLAUDE_CONFIG_DIR, 'settings.json')));
if (process.env.STUB_SETTINGS_UPDATE) fs.writeFileSync(path.join(process.env.CLAUDE_CONFIG_DIR, 'settings.json'), process.env.STUB_SETTINGS_UPDATE, { mode: 0o600 });
if (args[0] === 'report') {
  const dir = process.env.CLAUDE_CONFIG_DIR;
  const files = {};
  for (const f of fs.readdirSync(dir)) files[f] = fs.lstatSync(path.join(dir, f)).mode & 0o777;
  const creds = JSON.parse(fs.readFileSync(path.join(dir, '.credentials.json'), 'utf8'));
  fs.writeFileSync(args[1] + '.tmp', JSON.stringify({ argv: args, cwd: process.cwd(), env: process.env, files, dirMode: fs.lstatSync(dir).mode & 0o777, accessToken: creds.claudeAiOauth.accessToken }));
  fs.renameSync(args[1] + '.tmp', args[1]);
  const action = args[2];
  if (action === 'exit') process.exit(Number(args[3]));
  if (action === 'signal') process.kill(process.pid, args[3]);
  if (action === 'wait') setInterval(() => {}, 1000);
}
`;

describe('ccdist run lifecycle (stub claude): argv, exit codes, signals, environment, cleanup', () => {
  let h: Harness;
  let root: string;
  let stub: string;
  let env: NodeJS.ProcessEnv;
  const work = () => join(root, 'work');

  before(async () => {
    h = await startHarness({}, { tls: true });
    root = mkdtempSync(join(tmpdir(), 'ccdist-e2e-stub-'));
    mkdirSync(work());
    stub = join(root, 'claude-stub.mjs');
    writeFileSync(stub, `#!${process.execPath}\n${STUB}`);
    chmodSync(stub, 0o700);
    env = cliEnv(root, { CCDIST_CLAUDE_PATH: stub });
    const token = await bootstrapToken(h, 'stubuser');
    const login = await runCcdist(['login', '--server', h.base, '--server-ca', h.tls!.caPath, '--token-stdin'], { env, input: `${token}\n`, cwd: work() });
    assert.equal(login.code, 0, fail(login, 'login'));
  });
  after(async () => {
    await h.close();
    rmSync(root, { recursive: true, force: true });
  });

  it('passes argv verbatim, propagates the exit code, isolates the environment and cleans up', async () => {
    const report = join(root, 'r1.json');
    const tricky = ['two words', `--flag=$HOME;rm -rf /`, '', '-p', 'ünïcødé ✓'];
    const r = await runCcdist(['run', '--', 'report', report, 'exit', '7', ...tricky], { env, cwd: work() });
    assert.equal(r.code, 7, fail(r, 'run'));
    const rep = JSON.parse(readFileSync(report, 'utf8'));
    assert.deepEqual(rep.argv, ['report', report, 'exit', '7', ...tricky]);
    assert.equal(rep.cwd, work());
    const e = rep.env as Record<string, string>;
    const cfgDir = e['CLAUDE_CONFIG_DIR']!;
    const m = new RegExp(`^${join(root, 'state', 'runs')}/([0-9a-f-]{36})/claude$`).exec(cfgDir);
    assert.ok(m && RUN_ID_RE.test(m[1]!), cfgDir);
    assert.equal(e['CLAUDE_SECURESTORAGE_CONFIG_DIR'], cfgDir);
    assert.match(e['HTTPS_PROXY']!, /^http:\/\/ccdist:[0-9a-f]{64}@127\.0\.0\.1:\d+$/);
    for (const k of ['HTTP_PROXY', 'https_proxy', 'http_proxy']) assert.equal(e[k], e['HTTPS_PROXY'], k);
    assert.equal(e['NO_PROXY'], 'localhost,127.0.0.1,::1');
    assert.equal(e['NODE_EXTRA_CA_CERTS'], join(root, 'state', 'ca', 'ca.cert.pem'));
    assert.equal(e['SSL_CERT_FILE'], join(root, 'state', 'ca', 'bundle.pem'));
    assert.equal(e['HOME'], process.env['HOME'], 'HOME is never redirected');
    for (const k of ['ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'CLAUDE_CODE_OAUTH_TOKEN', 'ANTHROPIC_BASE_URL', 'NODE_TLS_REJECT_UNAUTHORIZED', 'ALL_PROXY', 'CLAUDECODE', 'CLAUDE_CODE_SESSION_ID', 'CLAUDE_CODE_MESSAGING_SOCKET', 'CLAUDE_CODE_MESSAGING_TOKEN', 'CCDIST_HOME', 'CCDIST_CLAUDE_PATH'])
      assert.equal(e[k], undefined, `${k} must not reach claude`);
    assert.deepEqual(rep.files, { '.claude.json': 0o600, '.credentials.json': 0o600, 'settings.json': 0o600 });
    assert.equal(rep.dirMode, 0o700);
    assert.match(rep.accessToken, /^ccd_acc_/);
    const proxyToken = /ccdist:([0-9a-f]{64})@/.exec(e['HTTPS_PROXY']!)![1]!;
    assert.ok(!r.stderr.includes(proxyToken) && !r.stdout.includes(proxyToken), 'proxy password is never logged');
    assert.ok(!r.stderr.includes(rep.accessToken), 'run token is never logged');

    assert.deepEqual(runsLeft(root), [], 'run directory removed');
    const sessions = runSessions(h);
    assert.equal(sessions.length, 1);
    assert.equal(sessions[0]!.run_id, m![1]);
    assert.notEqual(sessions[0]!.revoked_at, null, 'run session revoked on exit');
  });

  it('claude killed by a signal → ccdist cleans up, then re-raises that signal on itself', async () => {
    const r = await runCcdist(['run', '--', 'report', join(root, 'r2.json'), 'signal', 'SIGTERM'], { env, cwd: work() });
    assert.equal(r.signal, 'SIGTERM', fail(r, 'run'));
    assert.deepEqual(runsLeft(root), []);
    assert.ok(runSessions(h).every((s) => s.revoked_at !== null));
  });

  it('SIGTERM to ccdist is forwarded to claude; cleanup still completes', async () => {
    const report = join(root, 'r3.json');
    const r = await runCcdist(['run', '--', 'report', report, 'wait'], {
      env,
      cwd: work(),
      onSpawn: (c) => {
        void (async () => {
          for (let i = 0; i < 400 && !existsSync(report); i++) await sleep(25);
          c.kill('SIGTERM');
        })();
      },
    });
    assert.ok(existsSync(report), 'claude was running');
    assert.equal(r.signal, 'SIGTERM', fail(r, 'run'));
    assert.deepEqual(runsLeft(root), []);
    assert.ok(runSessions(h).every((s) => s.revoked_at !== null));
  });

  it('a run left behind by a SIGKILLed launcher is reclaimed (dir removed, session revoked) by the next run', async () => {
    const creds = JSON.parse(readFileSync(join(root, 'state', 'credentials.json'), 'utf8'));
    const orphan = await h.createRun(creds.access_token);
    const dir = join(root, 'state', 'runs', orphan.run_id);
    mkdirSync(join(dir, 'claude'), { recursive: true, mode: 0o700 });
    writeFileSync(
      join(dir, 'owner.json'),
      JSON.stringify({ version: 1, run_id: orphan.run_id, session_id: orphan.session_id, pid: 2 ** 22 + 777, start: '1', host: (await import('node:os')).hostname(), started_at: new Date().toISOString(), child_pid: null, child_start: null, proxy_port: null }),
      { mode: 0o600 },
    );
    const r = await runCcdist(['run', '--', 'report', join(root, 'r4.json'), 'exit', '0'], { env, cwd: work() });
    assert.equal(r.code, 0, fail(r, 'run'));
    assert.deepEqual(runsLeft(root), []);
    const s = getRow<{ revoked_at: number | null }>(h.app.services.db, 'SELECT revoked_at FROM client_sessions WHERE id=?', orphan.session_id);
    assert.notEqual(s?.revoked_at, null, 'orphaned run session revoked');
  });

  it('an unsupported claude build is refused (exit 4) before any run session is created', async () => {
    const before = runSessions(h).length;
    const r = await runCcdist(['run', '--', '-p', 'x'], { env: { ...env, STUB_VERSION: '2.0.1' }, cwd: work() });
    assert.equal(r.code, 4, fail(r, 'run'));
    assert.match(r.stderr, /claude 2\.0\.1 is not supported/);
    assert.equal(runSessions(h).length, before);
    assert.deepEqual(runsLeft(root), []);
  });

  it('usage errors exit 2; commands without a login exit 3', async () => {
    assert.equal((await runCcdist(['run', 'oops'], { env, cwd: work() })).code, 0, 'bare arguments reach Claude');
    assert.equal((await runCcdist(['frobnicate'], { env, cwd: work() })).code, 2);
    const empty = cliEnv(join(root, 'nobody'), { CCDIST_CLAUDE_PATH: stub });
    for (const cmd of [['run', '--', 'x'], ['usage'], ['status', '--json']]) assert.equal((await runCcdist(cmd, { env: empty, cwd: work() })).code, 3, cmd.join(' '));
  });

  it('passes flags, prompts and separators unchanged through the main CLI, with or without a leading --', async () => {
    const report = join(root, 'argv.json');
    const cases = [
      ['--permission-mode', 'bypassPermissions'], ['--permission-mode', 'auto', '-p', 'hi'],
      ['--dangerously-skip-permissions', '-p', 'hi'],
      ['--allowedTools', 'Bash,Edit', '--disallowedTools', 'Write', '--settings', '{"model":"test"}', '--model', 'sonnet', '-p', 'two words'],
      ['--model', 'sonnet', '--', 'literal', '--help'], ['foo'], ['--help', 'with-extra'],
    ];
    for (const args of cases) for (const sep of [[], ['--']]) {
      const r = await runCcdist(['run', ...sep, ...args], { env: { ...env, STUB_ARGV_REPORT: report }, cwd: work() });
      assert.equal(r.code, 0, fail(r, args.join(' ')));
      assert.deepEqual(JSON.parse(readFileSync(report, 'utf8')), args);
    }
    const claudeHelp = await runCcdist(['run', '--', '--help'], { env: { ...env, STUB_ARGV_REPORT: report }, cwd: work() });
    assert.equal(claudeHelp.code, 0);
    assert.deepEqual(JSON.parse(readFileSync(report, 'utf8')), ['--help']);
    for (const args of [['run', '-h'], ['run', '--help'], ['--help']]) {
      const r = await runCcdist(args, { env: { ...env, CCDIST_HOME: join(root, 'help-without-login') }, cwd: work() });
      assert.equal(r.code, 0);
      assert.match(r.stdout, /ccdist run/);
    }
  });

  it('persists safe permissions after child exit and loads them into the next isolated run', async () => {
    const settings = { permissions: { defaultMode: 'acceptEdits', allow: ['Bash', 'Edit'], deny: ['Read(.env)'] }, apiKeyHelper: 'secret-helper', env: { ANTHROPIC_API_KEY: 'sk-ant-test-secret' }, hooks: { Stop: [] }, accessToken: 'secret' };
    const first = await runCcdist(['run', '-p', 'first'], { env: { ...env, STUB_SETTINGS_UPDATE: JSON.stringify(settings) }, cwd: work() });
    assert.equal(first.code, 0, fail(first, 'first run'));
    const saved = join(root, 'state', 'claude-settings.json');
    assert.deepEqual(JSON.parse(readFileSync(saved, 'utf8')), { permissions: settings.permissions });
    assert.equal(treeModes(join(root, 'state'))['claude-settings.json']?.mode, 0o600);
    const report = join(root, 'settings-report.json');
    const second = await runCcdist(['run', '--', '-p', 'second'], { env: { ...env, STUB_SETTINGS_REPORT: report }, cwd: work() });
    assert.equal(second.code, 0, fail(second, 'second run'));
    assert.deepEqual(JSON.parse(readFileSync(report, 'utf8')), { permissions: settings.permissions });
    assert.deepEqual(runsLeft(root), []);
  });
});

// ---------------------------------------------------------------------------
// 2. the real Claude Code 2.1.337
// ---------------------------------------------------------------------------

const haveReal = existsSync(REAL_CLAUDE_BIN);
const haveStrace = spawnSync('strace', ['-V'], { stdio: 'ignore' }).status === 0;
const AUDIT_FILES = [...REAL_CLAUDE_HASH_AUDIT_FILES, REAL_CLAUDE_BIN, REAL_CLAUDE_VERSION_FILE];

/** Test-only wrapper: runs the real CLI under strace (file syscalls of that child tree only). */
function straceWrapper(traceFile: string): string {
  return `#!${process.execPath}
import { spawnSync } from 'node:child_process';
const REAL = ${JSON.stringify(REAL_CLAUDE_BIN)};
const args = process.argv.slice(2);
if (args[0] === '--version') process.exit(spawnSync(REAL, args, { stdio: 'inherit' }).status ?? 1);
const r = ${JSON.stringify(haveStrace)}
  ? spawnSync('strace', ['-f', '-qq', '-e', 'trace=%file', '-o', ${JSON.stringify(traceFile)}, REAL, ...args], { stdio: 'inherit' })
  : spawnSync(REAL, args, { stdio: 'inherit' });
process.exit(r.status ?? 1);
`;
}

/** Test-only wrapper: backdates + invalidates the isolated access token, optionally under strace, and records token hashes. */
function refreshWrapper(reportBase: string): string {
  return `#!${process.execPath}
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const REAL = ${JSON.stringify(REAL_CLAUDE_BIN)};
const REPORT = ${JSON.stringify(reportBase)};
const STRACE = ${JSON.stringify(haveStrace)};
const args = process.argv.slice(2);
if (args[0] === '--version') process.exit(spawnSync(REAL, args, { stdio: 'inherit' }).status ?? 1);
const sha = (s) => createHash('sha256').update(s).digest('hex');
const credPath = join(process.env.CLAUDE_CONFIG_DIR, '.credentials.json');
const c = JSON.parse(readFileSync(credPath, 'utf8'));
const before = { access: sha(c.claudeAiOauth.accessToken), refresh: sha(c.claudeAiOauth.refreshToken) };
// the stored access token is expired AND unknown to the server: only a real refresh can succeed
c.claudeAiOauth.expiresAt = Date.now() - 60_000;
c.claudeAiOauth.accessToken = 'ccd_acc_' + randomBytes(32).toString('base64url');
writeFileSync(credPath, JSON.stringify(c), { mode: 0o600 });
const r = STRACE
  ? spawnSync('strace', ['-f', '-qq', '-e', 'trace=%file', '-o', REPORT + '.strace', REAL, ...args], { stdio: 'inherit' })
  : spawnSync(REAL, args, { stdio: 'inherit' });
const a = JSON.parse(readFileSync(credPath, 'utf8')).claudeAiOauth;
writeFileSync(REPORT + '.json', JSON.stringify({ before, after: { access: sha(a.accessToken), refresh: sha(a.refreshToken), expiresAt: a.expiresAt } }));
process.exit(r.status ?? 1);
`;
}

describe(`ccdist + @ccdist/server + real Claude Code 2.1.337 (${REAL_CLAUDE_BIN})`, { skip: haveReal ? false : 'real claude binary not installed', timeout: 600_000 }, () => {
  let h: Harness;
  let root: string;
  let env: NodeJS.ProcessEnv;
  let auditBefore: Record<string, string | null>;
  /** strace logs of the traced real-CLI runs */
  const traces: string[] = [];
  const work = () => join(root, 'work');
  const state = () => join(root, 'state');

  before(async () => {
    auditBefore = await auditHashes(AUDIT_FILES);
    h = await startHarness({}, { tls: true });
    root = mkdtempSync(join(tmpdir(), 'ccdist-e2e-real-'));
    mkdirSync(work());
    env = cliEnv(root, { CCDIST_CLAUDE_PATH: REAL_CLAUDE_BIN });
  });
  after(async () => {
    await h.close();
    rmSync(root, { recursive: true, force: true });
  });

  it('ccdist login (bootstrap token on stdin) → ccdist status --json', async () => {
    const token = await bootstrapToken(h, 'dora');
    const login = await runCcdist(['login', '--server', h.base, '--server-ca', h.tls!.caPath, '--token-stdin'], { env, input: token, cwd: work() });
    assert.equal(login.code, 0, fail(login, 'login'));
    assert.match(login.stdout, /Logged in to https:\/\/127\.0\.0\.1:\d+\/ as dora \(member\)/);
    assert.ok(!login.stdout.includes(token) && !login.stderr.includes(token));
    const files = treeModes(state());
    for (const [p, { type, mode }] of Object.entries(files)) assert.equal(mode, type === 'dir' ? 0o700 : 0o600, `${p} ${mode.toString(8)}`);
    assert.ok(!readFileSync(join(state(), 'credentials.json'), 'utf8').includes(token), 'bootstrap token is not stored');

    const st = await runCcdist(['status', '--json'], { env, cwd: work() });
    assert.equal(st.code, 0, fail(st, 'status'));
    const s = JSON.parse(st.stdout);
    assert.equal(s.logged_in, true);
    assert.equal(s.online.ok, true);
    assert.equal(s.user.username, 'dora');
    assert.equal(s.server_ca, true);
    assert.deepEqual(s.claude_code, { path: REAL_CLAUDE_BIN, version: '2.1.337', supported: true });
    assert.match(s.openssl, /^OpenSSL 3\./);
    assert.deepEqual(s.active_runs, []);
    assert.ok(!st.stdout.includes('ccd_acc_') && !st.stdout.includes('ccd_ref_'), 'status never prints tokens');
  });

  it('ccdist run -- auth status --json → loggedIn:true, authMethod:"claude.ai", apiProvider:"firstParty"', async () => {
    const r = await runCcdist(['run', '--', 'auth', 'status', '--json'], { env, cwd: work(), timeoutMs: 120_000 });
    assert.equal(r.code, 0, fail(r, 'run auth status'));
    const s = JSON.parse(r.stdout);
    assert.equal(s.loggedIn, true);
    assert.equal(s.authMethod, 'claude.ai');
    assert.equal(s.apiProvider, 'firstParty');
    assert.equal(s.storedClaudeAiLogin, true);
    assert.equal(s.email, 'pool-1@example.test');
    assert.match(s.configDirectory, new RegExp(`^${join(state(), 'runs')}/[0-9a-f-]{36}/claude$`), 'config comes from the isolated run dir');
    const ps = proxyStats(r.stderr);
    assert.equal(ps.authRejected, 0);
    assert.deepEqual(runsLeft(root), [], 'isolated run dir removed after exit');
    assert.ok(runSessions(h).every((x) => x.revoked_at !== null), 'run session revoked');
  });

  it('ccdist run -- -p "reply ok": real CC → loopback proxy (Proxy-Authorization) → gateway → mock SSE; usage = 15430', async () => {
    const wrapper = join(root, 'claude-strace-wrapper.mjs');
    const trace = join(root, 'print-run.strace');
    writeFileSync(wrapper, straceWrapper(trace));
    chmodSync(wrapper, 0o700);
    traces.push(trace);
    const r = await runCcdist(['run', '--', '-p', 'reply ok'], { env: { ...env, CCDIST_CLAUDE_PATH: wrapper }, cwd: work(), timeoutMs: 180_000 });
    assert.equal(r.code, 0, fail(r, 'run -p'));
    assert.equal(r.stdout.trim(), 'ok — 好的 ✓ 🚀', 'complete streamed answer printed by the real CLI');

    // 2.1.337 sends the HTTPS_PROXY userinfo as Proxy-Authorization on every CONNECT
    const ps = proxyStats(r.stderr);
    assert.ok(ps.authOk > 0, 'authenticated CONNECTs');
    assert.equal(ps.authRejected, 0, 'no CONNECT without the 256-bit proxy password');
    assert.ok(ps.managedTunnels > 0 && ps.managedTunnels <= ps.authOk);
    assert.equal(ps.rawTunnels, 0);
    assert.equal(ps.routes['POST api.anthropic.com/v1/messages'], 1);
    assert.ok((ps.routes['GET api.anthropic.com/api/oauth/profile'] ?? 0) >= 1, 'account bootstrap went through the gateway');
    assert.equal(ps.gatewayErrors, 0);
    const refused = Object.keys(ps.statuses).filter((k) => / (401|403|404|405|409)$/.test(k));
    assert.deepEqual(refused, [], 'no managed request (incl. CC 2.1.337 auxiliary/telemetry calls) was refused by the gateway');
    const telemetry = h.mock.requests.filter((x) => x.url.startsWith('/api/event_logging/'));
    assert.ok(telemetry.length >= 1, 'normalized event logging reaches the mock upstream by default');
    for (const event of telemetry) {
      const body = JSON.parse(event.body.toString());
      assert.ok(Array.isArray(body.events));
      assert.ok(!JSON.stringify(body).includes('/home/') && !JSON.stringify(body).includes('/Users/'));
    }

    const msgs = h.mock.messagesRequests();
    assert.equal(msgs.length, 1, 'exactly one inference reached the (mock) upstream');
    const up = msgs[0]!;
    assert.equal(up.headers.authorization, 'Bearer upstream-access-initial-acct-dora', 'upstream credential injected by the gateway');
    assert.match(String(up.headers['user-agent']), /^claude-cli\/2\.1\.337/);
    const upstreamHeaders = JSON.stringify(h.mock.requests.map((x) => x.rawHeaders));
    assert.ok(!upstreamHeaders.includes('ccd_'), 'gateway tokens never reach upstream');
    assert.ok(!upstreamHeaders.includes('Basic '), 'proxy credentials never reach upstream');
    assert.ok(!upstreamHeaders.includes('planted'), 'planted env credentials never used');
    assert.equal(h.mock.oauthCalls, 0);

    let usage: any = null;
    for (let i = 0; i < 50; i++) {
      const u = await runCcdist(['usage', '--json'], { env, cwd: work() });
      assert.equal(u.code, 0, fail(u, 'usage'));
      usage = JSON.parse(u.stdout);
      if (usage.final_usage.records === 1) break;
      await sleep(100);
    }
    assert.equal(usage.final_usage.total_tokens, EXPECTED_TOTAL);
    assert.equal(EXPECTED_TOTAL, 15430);
    assert.deepEqual(
      [usage.final_usage.input_tokens, usage.final_usage.output_tokens, usage.final_usage.cache_creation_input_tokens, usage.final_usage.cache_read_input_tokens, usage.final_usage.cache_creation_5m_input_tokens, usage.final_usage.cache_creation_1h_input_tokens],
      [2, 4, 6042, 9382, 0, 6042],
    );
    assert.equal(usage.has_unresolved, false);
    const rec = getRow<{ status: string; delivery_complete: number; protocol_complete: number }>(h.app.services.db, 'SELECT status, delivery_complete, protocol_complete FROM usage_records');
    assert.deepEqual({ ...rec }, { status: 'completed', delivery_complete: 1, protocol_complete: 1 }, 'the full SSE stream was delivered to the real CLI');
    assert.ok(fullSse().includes('ok — 好的 ✓ 🚀'));
    assert.deepEqual(runsLeft(root), []);
  });

  it('expired gateway token: real CC refreshes via POST platform.claude.com/v1/oauth/token at the local gateway, then completes the message', async () => {
    const reportBase = join(root, 'refresh-report');
    const wrapper = join(root, 'claude-refresh-wrapper.mjs');
    writeFileSync(wrapper, refreshWrapper(reportBase));
    chmodSync(wrapper, 0o700);
    const upstreamOAuthBefore = h.mock.oauthCalls;
    const r = await runCcdist(['run', '--', '-p', 'reply ok'], { env: { ...env, CCDIST_CLAUDE_PATH: wrapper }, cwd: work(), timeoutMs: 300_000 });
    assert.equal(r.code, 0, fail(r, 'run (expired token)'));
    assert.equal(r.stdout.trim(), 'ok — 好的 ✓ 🚀');

    const ps = proxyStats(r.stderr);
    assert.equal(ps.routes['POST platform.claude.com/v1/oauth/token'], 1, 'exactly one native refresh');
    assert.equal(ps.routes['POST api.anthropic.com/v1/messages'], 1);
    assert.equal(ps.authRejected, 0);
    assert.equal(h.mock.oauthCalls, upstreamOAuthBefore, 'the refresh never reached the upstream OAuth endpoint');
    assert.ok(!h.mock.requests.some((x) => x.url.startsWith('/v1/oauth/token')));

    const rep = JSON.parse(readFileSync(`${reportBase}.json`, 'utf8'));
    const db = h.app.services.db;
    const old = getRow<{ session_id: string; rotated_to_id: string | null }>(db, "SELECT session_id, rotated_to_id FROM client_tokens WHERE kind='refresh' AND token_hash=?", rep.before.refresh);
    assert.ok(old?.rotated_to_id, 'the run refresh token was rotated by the gateway');
    const next = getRow<{ token_hash: string }>(db, 'SELECT token_hash FROM client_tokens WHERE id=?', old!.rotated_to_id);
    assert.equal(next?.token_hash, rep.after.refresh, 'the CLI persisted the rotated refresh token');
    const acc = getRow<{ kind: string; session_id: string; last_used_at: number | null }>(db, 'SELECT kind, session_id, last_used_at FROM client_tokens WHERE token_hash=?', rep.after.access);
    assert.equal(acc?.kind, 'access');
    assert.equal(acc?.session_id, old!.session_id);
    assert.notEqual(acc?.last_used_at, null, 'the refreshed access token authorised the following requests');
    assert.ok(rep.after.expiresAt > Date.now(), 'new expiry stored in epoch ms');

    let usage: any = null;
    for (let i = 0; i < 50; i++) {
      usage = JSON.parse((await runCcdist(['usage', '--json'], { env, cwd: work() })).stdout);
      if (usage.final_usage.records === 2) break;
      await sleep(100);
    }
    assert.equal(usage.final_usage.total_tokens, 2 * EXPECTED_TOTAL, 'second message accounted separately (15430 each)');
    assert.deepEqual(runsLeft(root), []);

    if (haveStrace) traces.push(`${reportBase}.strace`);
  });

  it('ccdist logout revokes the control session, deletes credentials and leaves no run state', async () => {
    const creds = JSON.parse(readFileSync(join(state(), 'credentials.json'), 'utf8'));
    const r = await runCcdist(['logout'], { env, cwd: work() });
    assert.equal(r.code, 0, fail(r, 'logout'));
    assert.match(r.stdout, /Logged out: control session and its run sessions revoked/);
    assert.equal((await h.api(creds.access_token, 'GET', '/api/me')).status, 401, 'control session revoked server side');
    assert.ok(!existsSync(join(state(), 'credentials.json')));
    assert.ok(existsSync(join(state(), 'config.json')), 'non-secret config kept');
    assert.deepEqual(runsLeft(root), []);
    assert.deepEqual(readdirSync(join(state(), 'locks')), []);
    assert.ok(runSessions(h).every((s) => s.revoked_at !== null));
    const st = await runCcdist(['status', '--json'], { env, cwd: work() });
    assert.equal(st.code, 3);
    assert.equal(JSON.parse(st.stdout).logged_in, false);
    assert.equal((await runCcdist(['run', '--', '-p', 'x'], { env, cwd: work() })).code, 3);
    assert.equal(h.mock.messagesRequests().length, 2, 'nothing else reached upstream');
  });

  it("strace audit: the traced real CLI never opened, wrote or replaced ~/.claude.json, ~/.claude/ or its files", { skip: haveStrace ? false : 'strace not installed' }, () => {
    assert.equal(traces.length, 2, 'the -p run and the refresh run were traced');
    for (const t of traces) {
      const log = readFileSync(t, 'utf8');
      assert.ok(log.includes('openat('), `${t} is a real file-syscall trace`);
      assert.ok(log.includes(join(state(), 'runs')), 'the trace saw the isolated run config dir');
      const { touching, writes } = realConfigSyscalls(log);
      assert.deepEqual(writes, [], 'no write-type syscall on the real ~/.claude*');
      for (const f of REAL_CLAUDE_FILES) assert.ok(!touching.some((l) => l.includes(`"${f}"`)), `${f} is never even opened`);
    }
  });

  it('the installed Claude executable and version file are byte-identical (read-only SHA-256)', async () => {
    assert.deepEqual(await auditHashes(AUDIT_FILES), auditBefore);
  });
});
