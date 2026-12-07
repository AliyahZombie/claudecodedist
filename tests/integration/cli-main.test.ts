import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { promisify } from 'node:util';
import { httpRequest, json } from '../helpers/harness.js';

const exec = promisify(execFile);
const ROOT = resolve(import.meta.dirname, '..', '..');
const CLI = join(ROOT, 'packages/server/dist/cli.js');
const MAIN = join(ROOT, 'packages/server/dist/main.js');

describe('operator CLI and server entry point (built JS)', () => {
  it('provisions admin, upstream, binding and bootstrap tokens; then main.js serves login', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ccdist-cli-'));
    try {
      const db = join(dir, 'state', 'ccdist.sqlite');
      const { stdout: key } = await exec(process.execPath, [CLI, 'generate-key']);
      assert.equal(Buffer.from(key.trim(), 'base64').length, 32);
      const env = { ...process.env, CCDIST_MASTER_KEY: key.trim(), CCDIST_DB_PATH: db };

      const admin = JSON.parse((await exec(process.execPath, [CLI, 'bootstrap-admin', '--username', 'root'], { env })).stdout);
      assert.equal(admin.user.role, 'admin');
      assert.match(admin.bootstrap_token, /^ccd_boot_/);
      await assert.rejects(exec(process.execPath, [CLI, 'bootstrap-admin', '--username', 'root2'], { env }), /an admin already exists/);

      const credFile = join(dir, 'cred.json');
      writeFileSync(credFile, JSON.stringify({ api_key: 'sk-ant-api03-cli-test-9999' }), { mode: 0o600 });
      const acct = JSON.parse((await exec(process.execPath, [CLI, 'add-upstream', '--name', 'cli-key', '--auth-type', 'api_key', '--credential-file', credFile], { env })).stdout);
      assert.equal(acct.auth_type, 'api_key');
      assert.ok(!JSON.stringify(acct).includes('cli-test'), 'summary never prints the secret');
      await exec(process.execPath, [CLI, 'bind-upstream', '--username', 'root', '--account', 'cli-key'], { env });
      const member = JSON.parse((await exec(process.execPath, [CLI, 'create-user', '--username', 'mem'], { env })).stdout);
      assert.equal(member.user.role, 'member');
      const boot = JSON.parse((await exec(process.execPath, [CLI, 'issue-bootstrap-token', '--username', 'root', '--ttl-seconds', '600'], { env })).stdout);
      assert.match(boot.bootstrap_token, /^ccd_boot_/);
      const usage = await exec(process.execPath, [CLI], { env }).catch((e: { stdout: string; code: number }) => e);
      assert.equal((usage as { code: number }).code, 2);

      // start the real entry point (start:server) on an ephemeral port
      const port = 20000 + Math.floor(Math.random() * 20000);
      const child = spawn(process.execPath, [MAIN], {
        env: { ...env, CCDIST_CURSOR_KEY: randomBytes(32).toString('base64'), CCDIST_LISTEN_PORT: String(port), CCDIST_LISTEN_HOST: '127.0.0.1' },
        stdio: ['ignore', 'ignore', 'pipe'],
      });
      try {
        let err = '';
        await new Promise<void>((resolveP, reject) => {
          const t = setTimeout(() => reject(new Error(`server did not start: ${err}`)), 10_000);
          child.stderr.on('data', (c: Buffer) => {
            err += c.toString();
            if (err.includes('listening')) {
              clearTimeout(t);
              resolveP();
            }
          });
          child.once('exit', (code) => reject(new Error(`exited ${code}: ${err}`)));
        });
        const base = `http://127.0.0.1:${port}`;
        assert.equal((await httpRequest(base, '/healthz')).status, 200);
        assert.equal(json(await httpRequest(base, '/readyz')).status, 'ready');
        const login = await httpRequest(base, '/api/auth/login', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ bootstrap_token: admin.bootstrap_token, installation_id: 'install-cli-0001' }),
        });
        assert.equal(login.status, 200);
        assert.equal(json(login).account_context.auth_type, 'api_key');
        assert.ok(!err.includes('ccd_'), 'server logs never contain tokens');
      } finally {
        child.kill('SIGTERM');
        await new Promise((r) => child.once('exit', r));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('full operator flow: generate-key → migrate → bootstrap-admin → add-upstream (profile JSON) → create-user → bind → issue token; update/list upstreams', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ccdist-cli-flow-'));
    try {
      const run = async (args: string[], env: NodeJS.ProcessEnv, input?: string) => {
        const p = exec(process.execPath, [CLI, ...args], { env });
        p.child.stdin?.end(input ?? '');
        const r = await p;
        return JSON.parse(r.stdout);
      };
      const master = (await exec(process.execPath, [CLI, 'generate-key'])).stdout.trim();
      const cursor = (await exec(process.execPath, [CLI, 'generate-key'])).stdout.trim();
      assert.notEqual(master, cursor);
      const env = { ...process.env, CCDIST_MASTER_KEY: master, CCDIST_DB_PATH: join(dir, 'ccdist.sqlite') };
      assert.deepEqual(await run(['migrate'], env), { ok: true });
      assert.match((await run(['bootstrap-admin', '--username', 'root'], env)).bootstrap_token, /^ccd_boot_/);

      const tpl = await run(['profile-template', '--preset', 'normalize'], env);
      assert.equal(tpl.mode, 'normalize');
      assert.equal(tpl.body.billingHeader, 'preserve', 'billing header / cch preserved even in the normalize preset');
      assert.equal(tpl.telemetry, 'normalize');
      assert.equal(tpl.telemetryNormalization.removeLocalPaths, true);
      assert.equal((await run(['profile-template'], env)).mode, 'passthrough');

      const cred = JSON.stringify({ access_token: 'upstream-access-cli-flow-1234', refresh_token: 'upstream-refresh-cli-flow-5678', expires_at: Date.now() + 3_600_000 });
      const acct = await run(['add-upstream', '--name', 'pool-1', '--auth-type', 'oauth', '--credential-stdin', '--profile-json', JSON.stringify({ telemetry: 'forward', headers: { sdkIdentity: 'preserve' } }), '--capabilities-json', '{"mcpProxy":false}'], env, cred);
      assert.equal(acct.egress_profile.telemetry, 'forward');
      assert.equal(acct.egress_profile.mode, 'passthrough');
      assert.equal(acct.capabilities.mcpProxy, false);
      assert.equal(acct.capabilities.ccAuxiliary, true);
      assert.ok(!JSON.stringify(acct).includes('cli-flow'), 'no secret in the summary');

      await run(['create-user', '--username', 'alice', '--quota-daily', '1000000'], env);
      assert.equal((await run(['bind-upstream', '--username', 'alice', '--account', 'pool-1', '--binding-mode', 'exclusive'], env)).binding_mode, 'exclusive');
      assert.match((await run(['issue-bootstrap-token', '--username', 'alice', '--ttl-seconds', '600'], env)).bootstrap_token, /^ccd_boot_/);

      const upd = await run(['update-upstream', '--account', 'pool-1', '--mode', 'normalize', '--profile-json', JSON.stringify({ headers: { correlation: 'pseudonymize' }, telemetry: 'sink_200' })], env);
      assert.equal(upd.egress_profile.mode, 'normalize');
      assert.equal(upd.egress_profile.headers.correlation, 'pseudonymize');
      assert.equal(upd.egress_profile.telemetry, 'sink_200');
      assert.equal(upd.egress_profile.body.billingHeader, 'preserve');
      assert.ok(upd.egress_profile.version >= 2, 'profile version bumped');
      const upd2 = await run(['update-upstream', '--account', 'pool-1', '--capabilities-json', '{"ccAuxiliary":false}', '--status', 'disabled'], env);
      assert.equal(upd2.capabilities.ccAuxiliary, false);
      assert.equal(upd2.status, 'disabled');
      assert.equal(upd2.egress_profile.version, upd.egress_profile.version, 'non-profile changes keep the profile version');

      await assert.rejects(run(['update-upstream', '--account', 'pool-1', '--profile-json', '{"body":{"billingHeader":"rewrite_authorized"}}'], env), /rewrite_authorized/);
      await assert.rejects(run(['update-upstream', '--account', 'pool-1', '--profile-json', '{"bogus":1}'], env), /unknown field bogus/);
      await assert.rejects(run(['update-upstream', '--account', 'nope', '--status', 'active'], env), /unknown --account/);

      // listing needs no master key and never prints secrets
      const { CCDIST_MASTER_KEY: _drop, ...noKey } = env;
      const list = await run(['list-upstreams'], noKey);
      assert.equal(list.items.length, 1);
      assert.equal(list.items[0].name, 'pool-1');
      assert.ok(!JSON.stringify(list).includes('cli-flow'));
      const help = await exec(process.execPath, [CLI, 'help']);
      for (const c of ['generate-key', 'migrate', 'bootstrap-admin', 'add-upstream', 'create-user', 'bind-upstream', 'issue-bootstrap-token', 'update-upstream', 'list-upstreams', 'profile-template', 'sink_200']) assert.ok(help.stdout.includes(c), c);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('refuses to start without a valid master key', async () => {
    const r = await exec(process.execPath, [MAIN], { env: { ...process.env, CCDIST_MASTER_KEY: 'short', CCDIST_CURSOR_KEY: randomBytes(32).toString('base64'), CCDIST_DB_PATH: ':memory:' } }).catch(
      (e: { code: number; stderr: string }) => e,
    );
    assert.equal((r as { code: number }).code, 1);
    assert.match((r as { stderr: string }).stderr, /CCDIST_MASTER_KEY/);
  });
});
