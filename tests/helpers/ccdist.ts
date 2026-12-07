/** Run the built `ccdist` CLI (packages/client/dist/main.js) as a real subprocess. */
import { spawn, type ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream, existsSync, lstatSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

export const ROOT = resolve(import.meta.dirname, '..', '..');
export const CCDIST_MAIN = join(ROOT, 'packages/client/dist/main.js');

export interface CliResult {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
}

export function runCcdist(
  args: string[],
  opts: { env: NodeJS.ProcessEnv; cwd?: string; input?: string; timeoutMs?: number; onSpawn?: (c: ChildProcess) => void },
): Promise<CliResult> {
  return new Promise((resolveP, reject) => {
    const c = spawn(process.execPath, [CCDIST_MAIN, ...args], { env: opts.env, cwd: opts.cwd, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    c.stdout.setEncoding('utf8').on('data', (d: string) => (stdout += d));
    c.stderr.setEncoding('utf8').on('data', (d: string) => (stderr += d));
    c.stdin.on('error', () => undefined);
    c.stdin.end(opts.input ?? '');
    const timer = setTimeout(() => {
      c.kill('SIGKILL');
      reject(new Error(`ccdist ${args.join(' ')} timed out\nstderr:\n${stderr}`));
    }, opts.timeoutMs ?? 60_000);
    c.on('error', reject);
    c.on('close', (code, signal) => {
      clearTimeout(timer);
      resolveP({ code, signal, stdout, stderr });
    });
    opts.onSpawn?.(c);
  });
}

/** The `proxy-stats` debug line ccdist prints after a run (CCDIST_LOG=debug). */
export interface ProxyStatsLine {
  authOk: number;
  authRejected: number;
  managedTunnels: number;
  managedRequests: number;
  withoutBearer: number;
  runBearerAttached: number;
  rawTunnels: number;
  denied: number;
  gatewayErrors: number;
  hosts: string[];
  routes: Record<string, number>;
  /** `<METHOD host/path> <gateway status>` → count */
  statuses: Record<string, number>;
}

export function proxyStats(stderr: string): ProxyStatsLine {
  const line = stderr.split('\n').find((l) => l.includes('proxy-stats '));
  if (!line) throw new Error(`no proxy-stats line in stderr:\n${stderr}`);
  return JSON.parse(line.slice(line.indexOf('proxy-stats ') + 'proxy-stats '.length)) as ProxyStatsLine;
}

/** Streamed SHA-256 (content is never kept in memory). null when the file is absent. */
export function sha256File(path: string): Promise<string | null> {
  if (!existsSync(path)) return Promise.resolve(null);
  return new Promise((res, rej) => {
    const h = createHash('sha256');
    createReadStream(path)
      .on('data', (c) => h.update(c))
      .on('end', () => res(h.digest('hex')))
      .on('error', rej);
  });
}

/** Recursive listing `relative path → { type, mode }` (lstat, no content reads). */
export function treeModes(dir: string): Record<string, { type: 'dir' | 'file' | 'other'; mode: number }> {
  const out: Record<string, { type: 'dir' | 'file' | 'other'; mode: number }> = {};
  const walk = (d: string, rel: string) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      const r = rel ? `${rel}/${name}` : name;
      const st = lstatSync(p);
      const type = st.isDirectory() ? 'dir' : st.isFile() ? 'file' : 'other';
      out[r] = { type, mode: st.mode & 0o777 };
      if (type === 'dir') walk(p, r);
    }
  };
  walk(dir, '');
  return out;
}

/**
 * The user's real Claude Code files. The CLI under test must never open or write
 * any of them; that is proven with a per-child `strace` file-syscall audit, which
 * only sees the traced CLI (other Claude sessions on this host legitimately
 * rewrite ~/.claude.json at any time, so its content hash is NOT a reliable signal).
 */
export const REAL_HOME = process.env['HOME'] ?? '/root';
/** Real Claude config paths are named only for syscall-log checks; tests never open or hash them. */
export const REAL_CLAUDE_FILES = [join(REAL_HOME, '.claude', '.credentials.json'), join(REAL_HOME, '.claude.json'), join(REAL_HOME, '.claude', 'settings.json')];
/** Intentionally empty: the integration suite must not read any real ~/.claude* file. */
export const REAL_CLAUDE_HASH_AUDIT_FILES: string[] = [];
export const REAL_CLAUDE_BIN = process.env['CCDIST_TEST_CLAUDE'] ?? join(REAL_HOME, '.local/bin/claude');
export const REAL_CLAUDE_VERSION_FILE = join(REAL_HOME, '.local/share/claude/versions/2.1.337');

export async function auditHashes(paths: string[]): Promise<Record<string, string | null>> {
  const out: Record<string, string | null> = {};
  for (const p of paths) out[p] = await sha256File(p);
  return out;
}

/** Lines of an `strace -e trace=%file` log that touch the real ~/.claude* paths, and the write-type subset. */
export function realConfigSyscalls(trace: string): { touching: string[]; writes: string[] } {
  const lines = trace.split('\n');
  const touching = lines.filter((l) => l.includes(`"${join(REAL_HOME, '.claude')}`));
  const writes = touching.filter((l) =>
    /O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|\b(mkdir|mkdirat|rename|renameat2?|unlink|unlinkat|rmdir|symlink|symlinkat|link|linkat|chmod|fchmodat|chown|fchownat|utimensat|truncate|setxattr)\(/.test(l),
  );
  return { touching, writes };
}
