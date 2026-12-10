/**
 * Local state layout (architecture §4.1). `CCDIST_HOME` overrides `~/.ccdist`.
 *
 *   <home>/                 0700
 *     config.json           0600  server URL, client config, non-secret context
 *     credentials.json      0600  control-session access/refresh token
 *     installation.json     0600  service-owned installation/machine id
 *     claude-settings.json  0600  whitelisted non-credential user preferences
 *     server-ca.pem         0600  optional custom CA for the control/gateway TLS
 *     ca/                   0700  ca.key.pem, ca.cert.pem, bundle.pem (0600)
 *     locks/                0700
 *     runs/<run-id>/        0700  owner.json, claude/, cert-work/
 *
 * Every directory must be owned by the current UID, must not be a symlink and
 * is (re)set to 0700 only when we own it. A directory owned by someone else is
 * rejected, never "repaired" with chmod.
 */
import { lstatSync, mkdirSync, chmodSync, type Stats } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { storageError } from '../errors.js';
import { execFileSync } from 'node:child_process';

export const DIR_MODE = 0o700;
export const FILE_MODE = 0o600;

export function currentUid(): number {
  return typeof process.getuid === 'function' ? process.getuid() : -1;
}

/** Restrictive umask for everything ccdist creates (idempotent). */
export function applyUmask(): void {
  process.umask(0o077);
}

export function resolveHome(env: NodeJS.ProcessEnv = process.env): string {
  const o = env['CCDIST_HOME'];
  if (o !== undefined && o !== '') {
    if (!isAbsolute(o)) throw storageError('CCDIST_HOME must be an absolute path');
    return resolve(o);
  }
  return join(homedir(), '.ccdist');
}

function checkOwnedDir(path: string, st: Stats): void {
  if (st.isSymbolicLink()) throw storageError(`refusing symlinked state directory: ${path}`);
  if (!st.isDirectory()) throw storageError(`state path is not a directory: ${path}`);
  const uid = currentUid();
  if (uid !== -1 && st.uid !== uid) throw storageError(`state directory is not owned by the current user: ${path}`);
}

/**
 * Create (mode 0700) or validate a private directory. Only the final component is
 * created: callers create parents through this same function, so every ccdist
 * directory is checked. The parent of `<home>` itself is not ccdist's to police.
 */
export function ensurePrivateDir(path: string, opts: { createParents?: boolean } = {}): void {
  let st: Stats | undefined;
  try {
    st = lstatSync(path);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw storageError(`cannot stat ${path}`, e);
  }
  if (!st) {
    try {
      mkdirSync(path, { mode: DIR_MODE, recursive: opts.createParents ?? false });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw storageError(`cannot create ${path}`, e);
    }
    st = lstatSync(path);
  }
  checkOwnedDir(path, st);
  if (process.platform !== 'win32' && (st.mode & 0o777) !== DIR_MODE) {
    try {
      chmodSync(path, DIR_MODE);
    } catch (e) {
      throw storageError(`cannot restrict permissions of ${path}`, e);
    }
  }
}

/** Validate an existing directory without creating it. Returns false when absent. */
export function checkPrivateDirIfExists(path: string): boolean {
  let st: Stats;
  try {
    st = lstatSync(path);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw storageError(`cannot stat ${path}`, e);
  }
  checkOwnedDir(path, st);
  if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) throw storageError(`state directory permissions are too open: ${path}`);
  return true;
}

const RUN_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export function isRunId(v: string): boolean {
  return RUN_ID_RE.test(v);
}

export class Paths {
  readonly home: string;
  constructor(home: string) {
    this.home = home;
  }
  static fromEnv(env: NodeJS.ProcessEnv = process.env): Paths {
    return new Paths(resolveHome(env));
  }
  get config(): string {
    return join(this.home, 'config.json');
  }
  get credentials(): string {
    return join(this.home, 'credentials.json');
  }
  get installation(): string {
    return join(this.home, 'installation.json');
  }
  get claudeSettings(): string {
    return join(this.home, 'claude-settings.json');
  }
  get agySettings(): string { return join(this.home, 'agy-settings.json'); }
  get serverCa(): string {
    return join(this.home, 'server-ca.pem');
  }
  get caDir(): string {
    return join(this.home, 'ca');
  }
  get caKey(): string {
    return join(this.caDir, 'ca.key.pem');
  }
  get caCert(): string {
    return join(this.caDir, 'ca.cert.pem');
  }
  get caBundle(): string {
    return join(this.caDir, 'bundle.pem');
  }
  get locksDir(): string {
    return join(this.home, 'locks');
  }
  get runsDir(): string {
    return join(this.home, 'runs');
  }
  runDir(runId: string): string {
    if (!isRunId(runId)) throw storageError('invalid run id');
    return join(this.runsDir, runId);
  }
  runOwner(runId: string): string {
    return join(this.runDir(runId), 'owner.json');
  }
  runClaudeDir(runId: string): string {
    return join(this.runDir(runId), 'claude');
  }
  runAgyHome(runId: string): string { return join(this.runDir(runId), 'agy-home'); }
  runCertWork(runId: string): string {
    return join(this.runDir(runId), 'cert-work');
  }

  /** Create `<home>` (with parents) and the fixed sub-directories, all 0700. */
  ensureBase(): void {
    applyUmask();
    ensurePrivateDir(this.home, { createParents: true });
    if (process.platform === 'win32') {
      try {
        const identity = execFileSync('whoami.exe', ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8', windowsHide: true });
        const sid = /S-1-\d+(?:-\d+)+/i.exec(identity)?.[0];
        if (!sid) throw new Error('cannot determine current user SID');
        execFileSync('icacls.exe', [this.home, '/inheritance:r', '/grant:r', `*${sid}:(OI)(CI)F`, '/grant:r', '*S-1-5-18:(OI)(CI)F'], { stdio: 'ignore', windowsHide: true });
      } catch (e) { throw storageError('cannot restrict Windows state directory ACL', e); }
    }
    ensurePrivateDir(this.locksDir);
    ensurePrivateDir(this.runsDir);
  }
}
