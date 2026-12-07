import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { after, describe, it } from 'node:test';
import {
  CliError,
  ensurePrivateDir,
  FileLock,
  isProcessAlive,
  listRuns,
  loadCredentials,
  loadOrCreateInstallation,
  requireCredentials,
  saveCredentials,
  newOwner,
  Paths,
  processStartId,
  readFileBounded,
  readJsonBounded,
  reclaimDeadRuns,
  resolveHome,
  withLock,
  writeFileAtomic,
  writeJsonAtomic,
  writeOwner,
} from '@ccdist/client';

const ROOT = resolve(import.meta.dirname, '..', '..');
const base = mkdtempSync(join(tmpdir(), 'ccdist-unit-state-'));
after(() => rmSync(base, { recursive: true, force: true }));
let n = 0;
const fresh = () => join(base, `t${n++}`);
const mode = (p: string) => lstatSync(p).mode & 0o777;

function storageErr(fn: () => unknown, re?: RegExp): void {
  assert.throws(fn, (e: unknown) => e instanceof CliError && e.exitCode === 5 && (!re || re.test(e.message)));
}

describe('client state: paths and permissions', () => {
  it('CCDIST_HOME overrides ~/.ccdist and must be absolute', () => {
    assert.equal(resolveHome({ CCDIST_HOME: '/tmp/x/y' }), '/tmp/x/y');
    assert.match(resolveHome({}), /\.ccdist$/);
    storageErr(() => resolveHome({ CCDIST_HOME: 'relative/dir' }), /absolute/);
  });

  it('creates home + fixed sub-directories as 0700 and applies umask 077', () => {
    const p = new Paths(join(fresh(), 'nested', 'home'));
    p.ensureBase();
    for (const d of [p.home, p.locksDir, p.runsDir]) assert.equal(mode(d), 0o700, d);
    assert.equal(process.umask() & 0o077, 0o077);
  });

  it('tightens a too-open directory it owns, rejects symlinks and non-directories', () => {
    const d = fresh();
    mkdirSync(d, { mode: 0o755 });
    chmodSync(d, 0o755);
    ensurePrivateDir(d);
    assert.equal(mode(d), 0o700);
    const target = fresh();
    mkdirSync(target, { mode: 0o700 });
    const link = fresh();
    symlinkSync(target, link);
    storageErr(() => ensurePrivateDir(link), /symlink/);
    const file = fresh();
    writeFileSync(file, 'x');
    storageErr(() => ensurePrivateDir(file), /not a directory/);
  });

  it('rejects a symlinked CCDIST_HOME', () => {
    const real = fresh();
    mkdirSync(real, { mode: 0o700 });
    const link = fresh();
    symlinkSync(real, link);
    storageErr(() => new Paths(link).ensureBase(), /symlink/);
  });
});

describe('client state: atomic store', () => {
  it('writes 0600 files atomically (no temp leftovers) and reads them back bounded', () => {
    const d = fresh();
    ensurePrivateDir(d);
    const f = join(d, 'state.json');
    writeJsonAtomic(f, { a: 1 });
    writeJsonAtomic(f, { a: 2, s: 'x'.repeat(100) });
    assert.equal(mode(f), 0o600);
    assert.deepEqual(readdirSync(d), ['state.json']);
    assert.deepEqual(readJsonBounded(f), { a: 2, s: 'x'.repeat(100) });
    storageErr(() => readFileBounded(f, 10), /exceeds/);
    assert.equal(readFileBounded(join(d, 'missing')), null);
  });

  it('refuses to read through symlinks and refuses group/other-readable files', () => {
    const d = fresh();
    ensurePrivateDir(d);
    const f = join(d, 'secret.json');
    writeFileAtomic(f, '{"x":1}');
    const link = join(d, 'link.json');
    symlinkSync(f, link);
    storageErr(() => readFileBounded(link), /symlink/);
    chmodSync(f, 0o644);
    storageErr(() => readFileBounded(f), /too open/);
  });

  it('a pre-planted symlink at the destination is replaced, never followed', () => {
    const d = fresh();
    ensurePrivateDir(d);
    const victim = join(fresh());
    writeFileSync(victim, 'untouched');
    const f = join(d, 'credentials.json');
    symlinkSync(victim, f);
    writeJsonAtomic(f, { token: 'x' });
    assert.equal(readFileSync(victim, 'utf8'), 'untouched');
    assert.ok(!lstatSync(f).isSymbolicLink());
  });

  it('installation.json is created once with random ids', () => {
    const p = new Paths(fresh());
    p.ensureBase();
    const a = loadOrCreateInstallation(p);
    const b = loadOrCreateInstallation(p);
    assert.deepEqual(a, b);
    assert.match(a.installation_id, /^ccd-inst-[0-9a-f]{32}$/);
    assert.match(a.machine_id, /^[0-9a-f]{64}$/);
    assert.equal(mode(p.installation), 0o600);
  });
});

describe('client state: typed state files fail closed', () => {
  it('round-trips control credentials and rejects malformed / foreign token values', () => {
    const p = new Paths(fresh());
    p.ensureBase();
    assert.throws(() => requireCredentials(p), (e: unknown) => e instanceof CliError && e.exitCode === 3, 'not logged in → exit 3');
    const good = {
      version: 1 as const,
      server_url: 'https://gw.example/',
      session_id: 's1',
      user_id: 'u1',
      access_token: `ccd_acc_${'a'.repeat(43)}`,
      access_expires_at_ms: Date.now() + 1000,
      refresh_token: `ccd_ref_${'b'.repeat(43)}`,
      refresh_expires_at_ms: Date.now() + 2000,
      scope: 'control',
    };
    saveCredentials(p, good);
    assert.equal(mode(p.credentials), 0o600);
    assert.deepEqual(loadCredentials(p), good);
    writeJsonAtomic(p.credentials, { ...good, access_token: 'sk-ant-oat01-not-a-gateway-token' });
    storageErr(() => loadCredentials(p), /access_token/);
    writeJsonAtomic(p.credentials, { ...good, version: 2 });
    storageErr(() => loadCredentials(p), /unsupported/);
    writeFileAtomic(p.credentials, '{not json');
    storageErr(() => loadCredentials(p), /corrupt/);
  });
});

describe('client state: cross-process lock', () => {
  it('reads a process start identity and detects dead / reused PIDs', () => {
    const me = processStartId(process.pid);
    assert.match(String(me), /^\d+$/);
    assert.equal(isProcessAlive({ pid: process.pid, start: me }), true);
    assert.equal(isProcessAlive({ pid: process.pid, start: `${me}9` }), false, 'start-time mismatch = PID reuse');
    assert.equal(isProcessAlive({ pid: 2 ** 22 + 12345, start: null }), false);
  });

  it('serialises critical sections across real processes', async () => {
    const p = new Paths(fresh());
    p.ensureBase();
    const log = join(p.home, 'log.txt');
    writeFileSync(log, '');
    const script = `
      const { withLock } = await import(${JSON.stringify(join(ROOT, 'packages/client/dist/index.js'))});
      const { appendFileSync } = await import('node:fs');
      await withLock(process.argv[1], 'x', async () => {
        appendFileSync(process.argv[2], 'in ' + process.pid + '\\n');
        await new Promise(r => setTimeout(r, 60));
        appendFileSync(process.argv[2], 'out ' + process.pid + '\\n');
      });`;
    await Promise.all(
      [0, 1, 2, 3].map(
        () =>
          new Promise<void>((res, rej) => {
            const c = spawn(process.execPath, ['--input-type=module', '-e', script, p.locksDir, log], { stdio: 'inherit' });
            c.on('exit', (code) => (code === 0 ? res() : rej(new Error(`child exited ${code}`))));
          }),
      ),
    );
    const lines = readFileSync(log, 'utf8').trim().split('\n');
    assert.equal(lines.length, 8);
    for (let i = 0; i < lines.length; i += 2) {
      const pid = (lines[i] as string).split(' ')[1];
      assert.equal(lines[i], `in ${pid}`);
      assert.equal(lines[i + 1], `out ${pid}`, 'no interleaving inside the lock');
    }
    assert.deepEqual(readdirSync(p.locksDir), []);
  });

  it('breaks a stale lock whose owner exited, but never a live one', async () => {
    const p = new Paths(fresh());
    p.ensureBase();
    const dir = join(p.locksDir, 'ca.lock');
    mkdirSync(dir, { mode: 0o700 });
    writeJsonAtomic(join(dir, 'owner.json'), { pid: 2 ** 22 + 4242, start: '1', host: (await import('node:os')).hostname(), created_at: Date.now() });
    let ran = false;
    await withLock(p.locksDir, 'ca', () => {
      ran = true;
    }, { timeoutMs: 2000 });
    assert.ok(ran);
    // live owner (this process) → acquisition times out instead of stealing
    const held = new FileLock(p.locksDir, 'live');
    await held.acquire();
    const other = new FileLock(p.locksDir, 'live');
    await assert.rejects(other.acquire({ timeoutMs: 300 }), /timed out/);
    held.release();
    await other.acquire({ timeoutMs: 300 });
    other.release();
    assert.ok(!existsSync(join(p.locksDir, 'live.lock')));
  });

  it('an ownerless lock (holder died between mkdir and owner.json) is reclaimed only after the grace period', async () => {
    const p = new Paths(fresh());
    p.ensureBase();
    mkdirSync(join(p.locksDir, 'orphan.lock'), { mode: 0o700 });
    await assert.rejects(withLock(p.locksDir, 'orphan', () => undefined, { timeoutMs: 200, ownerlessGraceMs: 60_000 }), /timed out/);
    let ran = false;
    await withLock(p.locksDir, 'orphan', () => {
      ran = true;
    }, { timeoutMs: 2000, ownerlessGraceMs: 0 });
    assert.ok(ran);
    assert.deepEqual(readdirSync(p.locksDir), []);
  });
});

describe('client state: run registry', () => {
  it('lists live runs and reclaims only runs whose launcher and child exited', async () => {
    const p = new Paths(fresh());
    p.ensureBase();
    const live = '11111111-2222-4333-8444-555555555555';
    const dead = '66666666-7777-4888-9999-aaaaaaaaaaaa';
    for (const id of [live, dead]) ensurePrivateDir(p.runDir(id));
    writeOwner(p, newOwner(live, 'sess-live'));
    writeOwner(p, { ...newOwner(dead, 'sess-dead'), pid: 2 ** 22 + 99, start: '1', child_pid: 2 ** 22 + 98, child_start: '1' });
    mkdirSync(join(p.runsDir, 'not-a-run-id'), { mode: 0o700 });
    const runs = listRuns(p);
    assert.deepEqual(runs.map((r) => [r.runId, r.live]).sort(), [[dead, false], [live, true]].sort());
    const revoked: string[] = [];
    const reclaimed = await reclaimDeadRuns(p, async (sid) => {
      revoked.push(sid);
    });
    assert.deepEqual(reclaimed, [dead]);
    assert.deepEqual(revoked, ['sess-dead']);
    assert.ok(existsSync(p.runDir(live)));
    assert.ok(!existsSync(p.runDir(dead)));
    assert.ok(existsSync(join(p.runsDir, 'not-a-run-id')), 'unknown entries are never touched');
  });
});
