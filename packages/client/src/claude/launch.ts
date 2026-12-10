/**
 * Locate and launch the real `claude` executable.
 *
 * spawn(absolutePath, args, { cwd, env, stdio: 'inherit', shell: false }): the
 * child shares the terminal/foreground process group, so TTY, raw mode and
 * window size are the CLI's own; `-p` pipes/redirections are inherited too.
 *
 * Signals:
 *  - SIGINT: when a terminal is attached the kernel already delivered it to the
 *    whole foreground group (claude included) → ccdist only survives it and lets
 *    claude decide. Without a terminal, ccdist forwards it once.
 *  - SIGTERM/SIGHUP/SIGQUIT: forwarded once; a repeat or a 10 s grace timeout
 *    escalates to SIGKILL.
 * After the child exits the caller cleans up and re-raises the child's signal on
 * itself (shell semantics) or exits with the child's code.
 */
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { accessSync, constants, realpathSync, statSync } from 'node:fs';
import { delimiter, isAbsolute, join } from 'node:path';
import { networkError } from '../errors.js';
import { log } from '../log.js';
import { parseClaudeVersion } from './adapter-2.1.337.js';

function isExecutableFile(p: string): boolean {
  try {
    if (!statSync(p).isFile()) return false;
    accessSync(p, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function safeRealpath(p: string): string | null {
  try {
    return realpathSync(p);
  } catch {
    return null;
  }
}

/** Paths that are ccdist itself (never launch ourselves as "claude"). */
export function selfPaths(): Set<string> {
  const out = new Set<string>();
  const argv1 = process.argv[1];
  if (argv1) {
    const r = safeRealpath(argv1);
    if (r) out.add(r);
  }
  const me = safeRealpath(new URL('../main.js', import.meta.url).pathname);
  if (me) out.add(me);
  return out;
}

export function resolveNativeExecutable(name: 'claude' | 'agy' | 'antigravity', env: NodeJS.ProcessEnv = process.env): string {
  const self = selfPaths();
  const key = name === 'agy' ? 'CCDIST_AGY_PATH' : name === 'antigravity' ? 'CCDIST_AGY_APP_PATH' : 'CCDIST_CLAUDE_PATH';
  const explicit = env[key];
  if (explicit) {
    if (!isAbsolute(explicit)) throw networkError(`${key} must be an absolute path`);
    if (!isExecutableFile(explicit)) throw networkError(`${key} is not an executable file: ${explicit}`);
    const r = safeRealpath(explicit);
    if (r && self.has(r)) throw networkError(`${key} points at ccdist itself`);
    return explicit;
  }
  for (const dir of (env['PATH'] ?? '').split(delimiter)) {
    if (!dir || !isAbsolute(dir)) continue; // relative PATH entries are ignored
    for (const candidate of process.platform === 'win32' && !name.endsWith('.exe') ? [`${name}.exe`, name] : [name]) {
      const cand = join(dir, candidate);
      if (!isExecutableFile(cand)) continue;
      const r = safeRealpath(cand);
      if (!r || self.has(r)) continue;
      return cand;
    }
  }
  if (process.platform === 'win32' && name === 'antigravity' && env['LOCALAPPDATA']) {
    const installed = join(env['LOCALAPPDATA'], 'Programs', 'Antigravity', 'Antigravity.exe');
    if (isExecutableFile(installed) && !self.has(safeRealpath(installed) ?? '')) return installed;
  }
  throw networkError(`could not find the \`${name}\` executable on PATH (set ${key})`);
}

export const resolveClaudeExecutable = (env: NodeJS.ProcessEnv = process.env): string => resolveNativeExecutable('claude', env);

/** `claude --version` with the given (isolated) environment. */
export function claudeVersion(path: string, env: NodeJS.ProcessEnv, timeoutMs = 30_000): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(path, ['--version'], { env, shell: false, timeout: timeoutMs, maxBuffer: 64 * 1024 }, (err, stdout) => {
      if (err) return reject(networkError(`\`claude --version\` failed: ${(err as NodeJS.ErrnoException).code ?? err.message}`));
      const v = parseClaudeVersion(String(stdout));
      if (!v) return reject(networkError('could not parse `claude --version` output'));
      resolve(v);
    });
  });
}

export interface ChildExit {
  code: number | null;
  signal: NodeJS.Signals | null;
}

export interface LaunchOptions {
  name?: 'claude' | 'agy' | 'antigravity';
  path: string;
  args: string[];
  env: NodeJS.ProcessEnv;
  cwd: string;
  onSpawn?: (child: ChildProcess) => void;
  /** treat SIGINT as terminal-generated (default: any stdio is a TTY) */
  interactive?: boolean;
  killGraceMs?: number;
}

const FORWARDED: NodeJS.Signals[] = ['SIGTERM', 'SIGHUP', 'SIGQUIT'];

export interface Launched {
  child: ChildProcess;
  exit: Promise<ChildExit>;
  /** remove every signal handler (call after cleanup, before exiting/re-raising) */
  dispose(): void;
}

export function launchNative(opts: LaunchOptions): Launched {
  const name = opts.name ?? 'claude';
  const interactive = opts.interactive ?? Boolean(process.stdin.isTTY || process.stdout.isTTY || process.stderr.isTTY);
  const grace = opts.killGraceMs ?? 10_000;
  let forwarded = false;
  let killTimer: NodeJS.Timeout | null = null;
  const handlers = new Map<NodeJS.Signals, () => void>();
  const child = spawn(opts.path, opts.args, { cwd: opts.cwd, env: opts.env, stdio: 'inherit', shell: false });
  const alive = () => child.exitCode === null && child.signalCode === null;
  const notify = (sig: NodeJS.Signals) => {
    if (!alive()) return;
    if (forwarded) {
      log.warn(`second termination signal: killing ${name}`);
      child.kill('SIGKILL');
      return;
    }
    forwarded = true;
    child.kill(sig);
    killTimer = setTimeout(() => {
      if (alive()) {
        log.warn(`${name} did not exit after the termination signal; killing it`);
        child.kill('SIGKILL');
      }
    }, grace);
    killTimer.unref();
  };
  // interactive SIGINT: the terminal already signalled claude's process group; ccdist just survives it
  handlers.set('SIGINT', () => {
    if (!interactive) notify('SIGINT');
  });
  for (const s of FORWARDED) handlers.set(s, () => notify(s));
  for (const [s, h] of handlers) process.on(s, h);
  const dispose = () => {
    for (const [s, h] of handlers) process.removeListener(s, h);
    handlers.clear();
    if (killTimer) clearTimeout(killTimer);
  };
  const exit = new Promise<ChildExit>((resolve, reject) => {
    child.once('spawn', () => opts.onSpawn?.(child));
    child.once('error', (e) => {
      dispose();
      reject(networkError(`failed to start ${name}: ${(e as NodeJS.ErrnoException).code ?? e.message}`));
    });
    child.once('exit', (code, signal) => {
      if (killTimer) clearTimeout(killTimer);
      // handlers stay installed (SIGINT ignored, SIGTERM no-op) until the caller finished cleanup
      resolve({ code, signal });
    });
  });
  return { child, exit, dispose };
}

export const launchClaude = launchNative;

/** Re-raise the child's terminating signal on ourselves (after cleanup). */
export function reraise(signal: NodeJS.Signals): void {
  process.removeAllListeners(signal);
  process.kill(process.pid, signal);
}

export const SIGNAL_EXIT_BASE = 128;
