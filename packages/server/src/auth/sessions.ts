/** Control/run session lifecycle. Control sessions and run sub-sessions never share refresh tokens. */
import { CcdError, CONTROL_SCOPES, RUN_SCOPES, toIso, toIsoOrNull, type AccountContext, type SessionKind, type SessionView } from '@ccdist/shared';
import type { ServerConfig } from '../config.js';
import { allRows, getRow, run, type Db } from '../db/connection.js';
import type { UpstreamRepository } from '../upstream/repository.js';
import { selectAccountForUser } from '../upstream/scheduler.js';
import { randomHex, uuid } from '../util.js';

export interface SessionRow {
  id: string;
  user_id: string;
  parent_session_id: string | null;
  upstream_account_id: string;
  kind: SessionKind;
  run_id: string | null;
  installation_id: string;
  device_id: string;
  context_version: number;
  account_context_json: string;
  scope_json: string;
  created_at: number;
  expires_at: number;
  revoked_at: number | null;
  revoke_reason: string | null;
}

export function sessionView(s: SessionRow): SessionView {
  return {
    id: s.id,
    kind: s.kind,
    parent_session_id: s.parent_session_id,
    run_id: s.run_id,
    upstream_account_id: s.upstream_account_id,
    installation_id: s.installation_id,
    context_version: s.context_version,
    created_at: toIso(s.created_at),
    expires_at: toIso(s.expires_at),
    revoked_at: toIsoOrNull(s.revoked_at),
    revoke_reason: s.revoke_reason,
  };
}

export function sessionScopes(s: SessionRow): string[] {
  return JSON.parse(s.scope_json) as string[];
}

export function sessionAccountContext(s: SessionRow): AccountContext {
  return JSON.parse(s.account_context_json) as AccountContext;
}

export function getSession(db: Db, id: string): SessionRow | undefined {
  return getRow<SessionRow>(db, 'SELECT * FROM client_sessions WHERE id=?', id);
}

/** Revoke a session, all of its descendants, and their tokens. Returns revoked session ids. */
export function revokeSessionCascade(db: Db, sessionId: string, reason: string, now: number): string[] {
  const ids: string[] = [];
  const queue = [sessionId];
  while (queue.length > 0) {
    const id = queue.shift() as string;
    ids.push(id);
    for (const c of allRows<{ id: string }>(db, 'SELECT id FROM client_sessions WHERE parent_session_id=?', id)) queue.push(c.id);
  }
  for (const id of ids) {
    run(db, 'UPDATE client_sessions SET revoked_at=?, revoke_reason=? WHERE id=? AND revoked_at IS NULL', now, reason, id);
    run(db, 'UPDATE client_tokens SET revoked_at=?, revoke_reason=? WHERE session_id=? AND revoked_at IS NULL', now, reason, id);
  }
  return ids;
}

export function revokeUserSessions(db: Db, userId: string, reason: string, now: number): string[] {
  const ids = allRows<{ id: string }>(db, 'SELECT id FROM client_sessions WHERE user_id=? AND revoked_at IS NULL', userId).map((r) => r.id);
  for (const id of ids) {
    run(db, 'UPDATE client_sessions SET revoked_at=?, revoke_reason=? WHERE id=? AND revoked_at IS NULL', now, reason, id);
    run(db, 'UPDATE client_tokens SET revoked_at=?, revoke_reason=? WHERE session_id=? AND revoked_at IS NULL', now, reason, id);
  }
  run(db, "UPDATE client_tokens SET revoked_at=?, revoke_reason=? WHERE user_id=? AND kind='bootstrap' AND revoked_at IS NULL AND used_at IS NULL", now, reason, userId);
  return ids;
}

export class SessionService {
  constructor(
    private readonly db: Db,
    private readonly config: ServerConfig,
    private readonly upstream: UpstreamRepository,
  ) {}

  /** Service-owned device id, stable per (user, installation), never shared across users. */
  private deviceIdFor(userId: string, installationId: string): string {
    const prev = getRow<{ device_id: string }>(
      this.db,
      'SELECT device_id FROM client_sessions WHERE user_id=? AND installation_id=? ORDER BY created_at DESC LIMIT 1',
      userId,
      installationId,
    );
    return prev?.device_id ?? randomHex(32);
  }

  /** Must be called inside a transaction. */
  createControlSession(userId: string, installationId: string, now: number): SessionRow {
    const accountId = selectAccountForUser(this.db, userId, now);
    const account = this.upstream.get(accountId);
    if (!account) throw new CcdError('no_upstream_account', 'upstream account vanished');
    const id = uuid();
    const ctx = this.upstream.accountContext(account, 1);
    run(
      this.db,
      `INSERT INTO client_sessions(id,user_id,parent_session_id,upstream_account_id,kind,run_id,installation_id,device_id,
         context_version,account_context_json,scope_json,created_at,expires_at)
       VALUES (?,?,NULL,?,'control',NULL,?,?,1,?,?,?,?)`,
      id,
      userId,
      accountId,
      installationId,
      this.deviceIdFor(userId, installationId),
      JSON.stringify(ctx),
      JSON.stringify(CONTROL_SCOPES),
      now,
      now + this.config.controlSessionMaxSec * 1000,
    );
    return getSession(this.db, id) as SessionRow;
  }

  /** Must be called inside a transaction. The run's absolute lifetime never exceeds its parent's. */
  createRunSession(parent: SessionRow, now: number, provider?: 'anthropic' | 'antigravity'): SessionRow {
    if (parent.kind !== 'control') throw new CcdError('forbidden', 'run sessions can only be created from a control session');
    const accountId = selectAccountForUser(this.db, parent.user_id, now, provider);
    const account = this.upstream.get(accountId);
    if (!account) throw new CcdError('no_upstream_account', 'upstream account vanished');
    const caps = this.upstream.capabilitiesOf(account);
    const scopes = RUN_SCOPES.filter((s) => s !== 'user:mcp_servers' || caps.mcpCatalog || caps.mcpProxy);
    const id = uuid();
    const runId = uuid();
    const ctx = this.upstream.accountContext(account, 1);
    run(
      this.db,
      `INSERT INTO client_sessions(id,user_id,parent_session_id,upstream_account_id,kind,run_id,installation_id,device_id,
         context_version,account_context_json,scope_json,created_at,expires_at)
       VALUES (?,?,?,?,'run',?,?,?,1,?,?,?,?)`,
      id,
      parent.user_id,
      parent.id,
      accountId,
      runId,
      parent.installation_id,
      parent.device_id,
      JSON.stringify(ctx),
      JSON.stringify(scopes),
      now,
      Math.min(now + this.config.runSessionMaxSec * 1000, parent.expires_at),
    );
    return getSession(this.db, id) as SessionRow;
  }

  listForUser(userId: string): SessionRow[] {
    return allRows<SessionRow>(this.db, 'SELECT * FROM client_sessions WHERE user_id=? ORDER BY created_at DESC LIMIT 500', userId);
  }
}
