/**
 * Run registry: `<home>/runs/<run-id>/owner.json` (0600, no credentials) records
 * the ccdist launcher process, its start identity, the run session id and the
 * native CLI child. A run is "live" while either process is alive; only runs
 * whose launcher AND child have both exited are reclaimed.
 */
import { lstatSync, readdirSync } from 'node:fs';
import { isRecord } from '@ccdist/shared';
import { log } from '../log.js';
import { readJsonBounded, removeTree, writeJsonAtomic } from './atomic-store.js';
import { isProcessAlive, processStartId, selfIdentity } from './lock.js';
import { ensurePrivateDir, isRunId, type Paths } from './paths.js';

export interface RunOwner {
  version: 1;
  run_id: string;
  session_id: string;
  pid: number;
  start: string | null;
  host: string;
  started_at: string;
  child_pid: number | null;
  child_start: string | null;
  proxy_port: number | null;
}

export function newOwner(runId: string, sessionId: string): RunOwner {
  const id = selfIdentity();
  return { version: 1, run_id: runId, session_id: sessionId, pid: id.pid, start: id.start, host: id.host, started_at: new Date().toISOString(), child_pid: null, child_start: null, proxy_port: null };
}

export function writeOwner(paths: Paths, o: RunOwner): void {
  writeJsonAtomic(paths.runOwner(o.run_id), o);
}

export function setChild(paths: Paths, o: RunOwner, childPid: number): RunOwner {
  const next = { ...o, child_pid: childPid, child_start: processStartId(childPid) };
  writeOwner(paths, next);
  return next;
}

export function readOwner(paths: Paths, runId: string): RunOwner | null {
  let v: unknown;
  try {
    v = readJsonBounded(paths.runOwner(runId), 16 * 1024);
  } catch {
    return null;
  }
  if (!isRecord(v) || v['version'] !== 1 || v['run_id'] !== runId) return null;
  if (typeof v['pid'] !== 'number' || typeof v['session_id'] !== 'string' || typeof v['host'] !== 'string') return null;
  return v as unknown as RunOwner;
}

export function isRunLive(o: RunOwner): boolean {
  if (isProcessAlive({ pid: o.pid, start: o.start, host: o.host })) return true;
  if (o.child_pid !== null && isProcessAlive({ pid: o.child_pid, start: o.child_start, host: o.host })) return true;
  return false;
}

export interface RunEntry {
  runId: string;
  owner: RunOwner | null;
  live: boolean;
}

export function listRuns(paths: Paths): RunEntry[] {
  let names: string[];
  try {
    names = readdirSync(paths.runsDir);
  } catch {
    return [];
  }
  const out: RunEntry[] = [];
  for (const name of names) {
    if (!isRunId(name)) continue; // never touch entries ccdist did not create
    const owner = readOwner(paths, name);
    let live: boolean;
    if (owner) live = isRunLive(owner);
    else {
      // owner.json not written yet (run starting) or corrupt: young dirs count as live
      try {
        live = Date.now() - lstatSync(paths.runDir(name)).mtimeMs < 10 * 60_000;
      } catch {
        live = false;
      }
    }
    out.push({ runId: name, owner, live });
  }
  return out;
}

export function activeRuns(paths: Paths, exceptRunId?: string): RunEntry[] {
  return listRuns(paths).filter((r) => r.live && r.runId !== exceptRunId);
}

/**
 * Reclaim runs whose launcher and child have exited (e.g. ccdist was SIGKILLed):
 * best-effort remote revoke of the run session, then delete the run directory.
 */
export async function reclaimDeadRuns(paths: Paths, revoke: ((sessionId: string) => Promise<void>) | null): Promise<string[]> {
  const reclaimed: string[] = [];
  for (const r of listRuns(paths)) {
    if (r.live) continue;
    if (r.owner && revoke) {
      try {
        await revoke(r.owner.session_id);
      } catch (e) {
        log.debug(`could not revoke stale run ${r.runId}: ${(e as Error).message}`);
      }
    }
    try {
      removeTree(paths.runDir(r.runId));
      reclaimed.push(r.runId);
    } catch (e) {
      log.warn(`could not remove stale run directory ${r.runId}: ${(e as Error).message}`);
    }
  }
  if (reclaimed.length > 0) log.info(`cleaned up ${reclaimed.length} stale run(s)`);
  return reclaimed;
}

export function createRunDirs(paths: Paths, runId: string): void {
  ensurePrivateDir(paths.runsDir);
  ensurePrivateDir(paths.runDir(runId));
  ensurePrivateDir(paths.runClaudeDir(runId));
  ensurePrivateDir(paths.runCertWork(runId));
}
