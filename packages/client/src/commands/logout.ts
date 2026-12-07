/**
 * ccdist logout [--purge-ca]
 *
 * Normal: revoke the control session (and, server side, all its run
 * sub-sessions) first, then terminate this installation's active runs and delete
 * local credentials and run directories. config.json (no credentials) is kept.
 * Offline: local credentials are still deleted, and the output says clearly that
 * remote revocation did NOT happen (exit 4). `--purge-ca` also deletes the local
 * CA when no run is active.
 */
import { isCliError } from '../errors.js';
import { log } from '../log.js';
import { purgeCa } from '../proxy/certificates.js';
import { removeTree } from '../state/atomic-store.js';
import { isProcessAlive } from '../state/lock.js';
import { ControlSession } from '../state/control-session.js';
import type { Paths } from '../state/paths.js';
import { activeRuns, listRuns } from '../state/runs.js';
import { deleteCredentials, loadCredentials } from '../state/store.js';
import { parse, type Out } from './common.js';

async function terminateRuns(paths: Paths, timeoutMs: number): Promise<number> {
  const live = activeRuns(paths).filter((r) => r.owner);
  for (const r of live) {
    const o = r.owner as NonNullable<typeof r.owner>;
    if (o.pid === process.pid) continue;
    if (isProcessAlive({ pid: o.pid, start: o.start, host: o.host })) {
      try {
        process.kill(o.pid, 'SIGTERM'); // the launcher forwards it to claude and cleans up
      } catch {
        /* gone */
      }
    } else if (o.child_pid !== null && isProcessAlive({ pid: o.child_pid, start: o.child_start, host: o.host })) {
      try {
        process.kill(o.child_pid, 'SIGTERM'); // orphaned claude whose launcher was killed
      } catch {
        /* gone */
      }
    }
  }
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline && activeRuns(paths).length > 0) await new Promise((r) => setTimeout(r, 100));
  return activeRuns(paths).length;
}

export async function logoutCommand(paths: Paths, args: string[], out: Out): Promise<number> {
  const { values } = parse(args, { 'purge-ca': { type: 'boolean' } });
  let remote: 'revoked' | 'already_invalid' | 'failed' | 'not_logged_in' = 'not_logged_in';
  let remoteError = '';
  if (loadCredentials(paths)) {
    let session: ControlSession | null = null;
    try {
      session = ControlSession.load(paths, { timeoutMs: 10_000 });
      await session.logout();
      remote = 'revoked';
    } catch (e) {
      if (isCliError(e) && e.exitCode === 3) remote = 'already_invalid';
      else {
        remote = 'failed';
        remoteError = (e as Error).message;
      }
    } finally {
      session?.close();
    }
  }
  const remaining = await terminateRuns(paths, 8000);
  deleteCredentials(paths);
  for (const r of listRuns(paths)) {
    if (r.live) continue;
    try {
      removeTree(paths.runDir(r.runId));
    } catch (e) {
      log.warn(`could not remove run directory ${r.runId}: ${(e as Error).message}`);
    }
  }
  if (remaining > 0) log.warn(`${remaining} run(s) are still shutting down; their credentials are revoked server side`);
  if (values['purge-ca']) {
    if (activeRuns(paths).length > 0) log.warn('local CA kept: runs are still active');
    else {
      purgeCa(paths);
      out.stdout('Local CA removed.\n');
    }
  }
  switch (remote) {
    case 'revoked':
      out.stdout('Logged out: control session and its run sessions revoked; local credentials deleted.\n');
      return 0;
    case 'already_invalid':
      out.stdout('Logged out: the session was already expired or revoked on the server; local credentials deleted.\n');
      return 0;
    case 'not_logged_in':
      out.stdout('Not logged in; nothing to revoke.\n');
      return 0;
    case 'failed':
      out.stderr(`ccdist: local credentials deleted, but REMOTE REVOCATION DID NOT COMPLETE (${remoteError}).\nccdist: already-issued access tokens stay valid until they expire; revoke the session from the server if needed.\n`);
      return 4;
  }
}
