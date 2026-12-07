import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { REAL_CLAUDE_BIN, runCcdist } from '../helpers/ccdist.js';
import { startHarness, type Harness } from '../helpers/harness.js';
import { runTty, terminalText } from '../helpers/tty.js';

describe('real Claude 2.1.337 native terminal and permissions', { skip: !existsSync(REAL_CLAUDE_BIN), timeout: 240_000 }, () => {
  let h: Harness;
  let root: string;
  let env: NodeJS.ProcessEnv;
  before(async () => {
    h = await startHarness({ logRequests: true }, { tls: true });
    root = mkdtempSync(join(tmpdir(), 'ccdist-native-tty-'));
    mkdirSync(join(root, 'work'));
    env = { ...process.env, CCDIST_HOME: join(root, 'state'), CCDIST_CLAUDE_PATH: REAL_CLAUDE_BIN, CCDIST_TUNNEL_POLICY: 'deny', CCDIST_LOG: 'debug', XDG_CONFIG_HOME: join(root, 'xdg/config'), XDG_STATE_HOME: join(root, 'xdg/state'), XDG_CACHE_HOME: join(root, 'xdg/cache'), TERM: 'xterm-256color' };
    const account = await h.addAccount({ name: 'native-terminal' });
    const u = await h.api(h.adminToken, 'POST', '/api/admin/users', { username: 'native-terminal' });
    await h.api(h.adminToken, 'PUT', `/api/admin/users/${u.body.id}/upstream-bindings`, { bindings: [{ upstream_account_id: account.id, binding_mode: 'exclusive' }] });
    const b = await h.api(h.adminToken, 'POST', `/api/admin/users/${u.body.id}/bootstrap-tokens`, { ttl_seconds: 600 });
    const login = await runCcdist(['login', '--server', h.base, '--server-ca', h.tls!.caPath, '--token-stdin'], { env, input: b.body.bootstrap_token, cwd: join(root, 'work') });
    assert.equal(login.code, 0, login.stderr);
  });
  after(async () => { await h.close(); rmSync(root, { recursive: true, force: true }); });

  function wrapper(name: string, code: string): string {
    const path = join(root, name + '.mjs');
    writeFileSync(path, `#!${process.execPath}\nimport { spawn } from 'node:child_process';\nimport { readFileSync, writeFileSync } from 'node:fs';\nimport { join } from 'node:path';\nconst args=process.argv.slice(2);\nif(args[0]!=='--version'){${code}}\nconst child=spawn(${JSON.stringify(REAL_CLAUDE_BIN)},args,{stdio:'inherit'});for(const s of ['SIGTERM','SIGHUP','SIGINT'])process.on(s,()=>child.kill(s));const code=await new Promise((resolve,reject)=>{child.once('error',reject);child.once('exit',(c)=>resolve(c??1));});process.exit(code);\n`, { mode: 0o700 });
    chmodSync(path, 0o700);
    return path;
  }

  it('native first-start connectivity checker performs both real hello GETs through proxy/gateway without a 404', async () => {
    const executable = wrapper('first-start', "const p=join(process.env.CLAUDE_CONFIG_DIR,'.claude.json');const c=JSON.parse(readFileSync(p,'utf8'));delete c.hasCompletedOnboarding;writeFileSync(p,JSON.stringify(c),{mode:0o600});");
    const before = h.mock.requests.length;
    const output = terminalText(await runTty({ ...env, CCDIST_CLAUDE_PATH: executable }, join(root, 'work'), 'preflight'));
    assert.match(output, /Choose the text style/);
    assert.doesNotMatch(output, /Failed to connect|Unable to connect|Status 404/);
    const requests = h.mock.requests.slice(before);
    for (const [host, path] of [['api.anthropic.com', '/api/hello'], ['platform.claude.com', '/v1/oauth/hello']]) {
      const req = requests.find((r) => r.method === 'GET' && r.host === host && r.url === path);
      assert.ok(req, `${host}${path}`);
      assert.equal(req.headers.authorization, undefined);
      assert.equal(req.headers['x-api-key'], undefined);
    }
    assert.deepEqual(readdirSync(join(root, 'state/runs')), []);
  });

  it('native interactive startup, /status and /usage render quota windows through the gateway', async () => {
    const before = h.mock.requests.length;
    const output = terminalText(await runTty(env, join(root, 'work'), 'interactive'));
    assert.doesNotMatch(output, /Failed to connect|Unable to connect|Status 404|Remote managed settings failed to load|Select login method/);
    assert.match(output, /Current ses/);
    assert.match(output, /12% used/);
    assert.match(output, /34% used/);
    const usage = h.mock.requests.slice(before).find((r) => r.method === 'GET' && r.url.startsWith('/api/oauth/usage'));
    assert.ok(usage);
    assert.equal(usage.headers.authorization, 'Bearer upstream-access-initial-native-terminal');
    assert.ok(String(usage.headers['anthropic-beta']).includes('oauth-2025-04-20'));
    assert.deepEqual(readdirSync(join(root, 'state/runs')), []);
  });

  it('real native permission flags work with and without --, including automatic and bypass modes', async () => {
    for (const [flag, value, mode] of [['--permission-mode', 'auto', 'auto'], ['--dangerously-skip-permissions', '', 'bypassPermissions']]) {
      for (const sep of [[], ['--']]) {
        const args = [flag!, ...(value ? [value] : []), '-p', 'reply ok', '--output-format', 'stream-json', '--verbose'];
        // Test fixture runs as root inside the execution sandbox; CC requires this
        // explicit test environment marker before honoring bypassPermissions.
        const r = await runCcdist(['run', ...sep, ...args], { env: { ...env, IS_SANDBOX: '1' }, cwd: join(root, 'work'), timeoutMs: 90_000 });
        assert.equal(r.code, 0, r.stderr);
        const events = r.stdout.trim().split('\n').map((s) => JSON.parse(s));
        const init = events.find((e) => e.type === 'system' && e.subtype === 'init');
        assert.equal(init?.permissionMode, mode, r.stdout);
        assert.equal(events.at(-1)?.is_error, false, r.stdout);
      }
    }
  });

  it('a permission edit in one native run is loaded and effective in the second native run', async () => {
    const executable = wrapper('edit-settings', "const p=join(process.env.CLAUDE_CONFIG_DIR,'settings.json');writeFileSync(p,JSON.stringify({permissions:{defaultMode:'acceptEdits',allow:['Bash','Edit'],deny:['Read(.env)']}}),{mode:0o600});");
    // `auth status` starts the unmodified CLI after the isolated user edit, without executing helpers.
    const first = await runCcdist(['run', 'auth', 'status', '--json'], { env: { ...env, CCDIST_CLAUDE_PATH: executable }, cwd: join(root, 'work') });
    assert.equal(first.code, 0, first.stderr);
    const saved = JSON.parse(readFileSync(join(root, 'state/claude-settings.json'), 'utf8'));
    assert.deepEqual(saved, { permissions: { defaultMode: 'acceptEdits', allow: ['Bash', 'Edit'], deny: ['Read(.env)'] } });
    const before = h.mock.requests.length;
    const second = await runCcdist(['run', '-p', 'ccdist native tool fixture', '--output-format', 'stream-json', '--verbose'], { env, cwd: join(root, 'work'), timeoutMs: 90_000 });
    assert.equal(second.code, 0, second.stderr);
    const init = second.stdout.trim().split('\n').map((s) => JSON.parse(s)).find((e) => e.type === 'system' && e.subtype === 'init');
    assert.equal(init?.permissionMode, 'acceptEdits', second.stdout);
    const toolResult = h.mock.requests.slice(before).find((r) => r.body.includes('tool_result') && r.body.includes('ccdist-native-tool-ok'));
    assert.ok(toolResult, 'persisted Bash allow rule permits a real harmless native tool call and its result returns through messages');
  });
});
