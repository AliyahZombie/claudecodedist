/**
 * Cross-process lock: `mkdir <locks>/<name>.lock` (atomic, 0700) + `owner.json`
 * (O_EXCL, 0600) carrying the PID and a process start identity. A lock is only
 * considered stale after verifying its owner has exited (PID gone, or the PID was
 * reused by a process with a different start time). Stale locks are first renamed
 * aside (atomic) so two cleaners can never delete a freshly re-acquired lock.
 *
 * Same-UID malicious processes are outside what file permissions can isolate.
 */
import { randomBytes } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { hostname } from 'node:os';
import { join } from 'node:path';
import { isRecord } from '@ccdist/shared';
import { storageError } from '../errors.js';
import { readJsonBounded, writeJsonAtomic } from './atomic-store.js';
import { DIR_MODE, ensurePrivateDir } from './paths.js';

export interface ProcessIdentity {
  pid: number;
  /** Linux: /proc/<pid>/stat starttime (clock ticks since boot); null elsewhere */
  start: string | null;
  host: string;
}

/** Process start time from /proc (field 22). Robust to spaces/parens in comm. */
export function processStartId(pid: number): string | null {
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
    const rest = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
    // rest[0] is field 3 (state) → starttime (field 22) is rest[19]
    const v = rest[19];
    return v && /^\d+$/.test(v) ? v : null;
  } catch {
    return null;
  }
}

export function selfIdentity(): ProcessIdentity {
  return { pid: process.pid, start: processStartId(process.pid), host: hostname() };
}

/** True when the identified process is (still) running. Unknown hosts count as alive. */
export function isProcessAlive(id: { pid: number; start: string | null; host?: string }): boolean {
  if (id.host !== undefined && id.host !== hostname()) return true;
  if (!Number.isSafeInteger(id.pid) || id.pid <= 0) return false;
  try {
    process.kill(id.pid, 0);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ESRCH') return false;
    // EPERM: exists but owned by someone else → not our process; treat as alive (conservative)
  }
  if (id.start !== null) {
    const now = processStartId(id.pid);
    if (now !== null && now !== id.start) return false; // PID reused
  }
  return true;
}

export function parseIdentity(v: unknown): ProcessIdentity | null {
  if (!isRecord(v)) return null;
  const pid = v['pid'];
  const start = v['start'];
  const host = v['host'];
  if (typeof pid !== 'number' || !Number.isSafeInteger(pid)) return null;
  if (start !== null && typeof start !== 'string') return null;
  if (typeof host !== 'string') return null;
  return { pid, start, host };
}

export interface LockOptions {
  timeoutMs?: number;
  /** a lock without a readable owner older than this is considered abandoned */
  ownerlessGraceMs?: number;
}

export class FileLock {
  readonly dir: string;
  private held = false;
  constructor(locksDir: string, name: string) {
    if (!/^[a-z0-9._-]{1,64}$/.test(name)) throw storageError('invalid lock name');
    this.dir = join(locksDir, `${name}.lock`);
  }

  private tryAcquire(): boolean {
    try {
      mkdirSync(this.dir, { mode: DIR_MODE });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw storageError(`cannot create lock ${this.dir}`, e);
    }
    try {
      writeJsonAtomic(join(this.dir, 'owner.json'), { ...selfIdentity(), created_at: Date.now() });
    } catch (e) {
      rmSync(this.dir, { recursive: true, force: true });
      throw e;
    }
    this.held = true;
    return true;
  }

  /** Inspect the current holder; break the lock only when the holder has exited. */
  private breakIfStale(ownerlessGraceMs: number): void {
    let owner: unknown = null;
    let created = Date.now();
    try {
      owner = readJsonBounded(join(this.dir, 'owner.json'), 4096);
      if (isRecord(owner) && typeof owner['created_at'] === 'number') created = owner['created_at'];
    } catch {
      owner = null;
    }
    const id = parseIdentity(owner);
    let stale: boolean;
    if (id) stale = !isProcessAlive(id);
    else {
      // owner.json not yet written (holder between mkdir and write) or corrupt
      let mtime = Date.now();
      try {
        mtime = lstatSync(this.dir).mtimeMs;
      } catch {
        /* ignore */
      }
      stale = Date.now() - Math.min(mtime, created) > ownerlessGraceMs;
    }
    if (!stale) return;
    const aside = `${this.dir}.stale-${randomBytes(6).toString('hex')}`;
    try {
      renameSync(this.dir, aside);
    } catch {
      return; // someone else broke/re-acquired it first
    }
    rmSync(aside, { recursive: true, force: true });
  }

  async acquire(opts: LockOptions = {}): Promise<void> {
    const timeoutMs = opts.timeoutMs ?? 30_000;
    const grace = opts.ownerlessGraceMs ?? 10_000;
    const deadline = Date.now() + timeoutMs;
    let delay = 10;
    for (;;) {
      if (this.tryAcquire()) return;
      this.breakIfStale(grace);
      if (this.tryAcquire()) return;
      if (Date.now() >= deadline) throw storageError(`timed out waiting for lock ${this.dir}`);
      await new Promise((r) => setTimeout(r, delay + Math.floor(Math.random() * delay)));
      delay = Math.min(delay * 2, 250);
    }
  }

  release(): void {
    if (!this.held) return;
    this.held = false;
    // rename aside first so a concurrent acquirer never observes a half-deleted lock
    const aside = `${this.dir}.release-${randomBytes(6).toString('hex')}`;
    try {
      renameSync(this.dir, aside);
      rmSync(aside, { recursive: true, force: true });
    } catch {
      /* already broken by someone who decided we were dead */
    }
  }
}

export async function withLock<T>(locksDir: string, name: string, fn: () => Promise<T> | T, opts: LockOptions = {}): Promise<T> {
  ensurePrivateDir(locksDir);
  const lock = new FileLock(locksDir, name);
  await lock.acquire(opts);
  try {
    return await fn();
  } finally {
    lock.release();
  }
}
