/**
 * Account selection for a new session. Runs inside the caller's transaction.
 * exclusive bindings win over pool bindings; then priority (higher first) →
 * least active (in-flight attempts + live run sessions) → stable account id.
 * The result is pinned on the session and never switched mid-session.
 */
import { CcdError, type UpstreamProvider } from '@ccdist/shared';
import { allRows, type Db } from '../db/connection.js';

interface Candidate {
  provider: UpstreamProvider;
  id: string;
  binding_mode: 'exclusive' | 'pool';
  priority: number;
  capabilities_json: string;
  max_concurrency: number;
  in_flight: number;
  live_runs: number;
}

export function selectAccountForUser(db: Db, userId: string, now: number, provider?: UpstreamProvider): string {
  const rows = allRows<Candidate>(
    db,
    `SELECT a.id, a.provider, b.binding_mode, b.priority, a.capabilities_json, a.max_concurrency,
       (SELECT COUNT(*) FROM usage_records u WHERE u.upstream_account_id=a.id AND u.status='in_progress') AS in_flight,
       (SELECT COUNT(*) FROM client_sessions s WHERE s.upstream_account_id=a.id AND s.kind='run'
          AND s.revoked_at IS NULL AND s.expires_at > ?) AS live_runs
     FROM user_upstream_bindings b JOIN upstream_accounts a ON a.id=b.upstream_account_id
     WHERE b.user_id=? AND a.status='active' AND (a.backoff_until IS NULL OR a.backoff_until <= ?)`,
    now,
    userId,
    now,
  );
  const usable = rows.filter((r) => {
    if (provider && r.provider !== provider) return false;
    try {
      const caps = JSON.parse(r.capabilities_json) as { messages?: boolean };
      return caps.messages !== false && r.in_flight < r.max_concurrency;
    } catch {
      return false;
    }
  });
  const exclusive = usable.filter((r) => r.binding_mode === 'exclusive');
  const pool = exclusive.length > 0 ? exclusive : usable;
  pool.sort((a, b) => b.priority - a.priority || a.in_flight + a.live_runs - (b.in_flight + b.live_runs) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const pick = pool[0];
  if (!pick) throw new CcdError('no_upstream_account', 'no available upstream account is bound to this user');
  return pick.id;
}
