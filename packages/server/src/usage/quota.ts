/**
 * Concurrency-safe quota admission (architecture §13.4). Admission, the
 * `usage_records(in_progress)` row and the reservation are written in a single
 * `BEGIN IMMEDIATE` transaction before any upstream bytes are sent.
 *
 * Enforcement is `soft`: there is no verified count_tokens / model upper-bound
 * adapter, so the token budget is checked against settled + reserved usage but
 * cannot be promised as a strict cap. Concurrency limits are hard.
 */
import { CcdError, toIso, type QuotaResponse, type QuotaWindow } from '@ccdist/shared';
import type { UserRow } from '../auth/users.js';
import { getRow, immediate, run, type Db } from '../db/connection.js';
import { nextUtcMonthStart, utcDayStart, utcMonthStart } from '../util.js';

export interface AdmissionInput {
  attemptId: string;
  gatewayRequestId: string;
  attemptNo: number;
  user: UserRow;
  sessionId: string;
  accountId: string;
  accountMaxConcurrency: number;
  clientRequestIdHash: string | null;
  requestedModel: string | null;
  targetHost: string;
  endpoint: string;
  profileVersion: number;
  reservedTokens: number;
  leaseTtlMs: number;
  now: number;
}

interface WindowUse {
  settled: number;
  reserved: number;
  pending: number;
}

function windowUse(db: Db, userId: string, column: 'day_start' | 'month_start', start: number): WindowUse {
  const r = getRow<{ settled: number | null; reserved: number | null; pending: number | null }>(
    db,
    `SELECT SUM(CASE WHEN state='settled' THEN settled_tokens ELSE 0 END) AS settled,
            SUM(CASE WHEN state='active' THEN reserved_tokens ELSE 0 END) AS reserved,
            SUM(CASE WHEN state='pending' THEN reserved_tokens ELSE 0 END) AS pending
     FROM quota_reservations WHERE user_id=? AND ${column}=?`,
    userId,
    start,
  );
  return { settled: r?.settled ?? 0, reserved: r?.reserved ?? 0, pending: r?.pending ?? 0 };
}

function activeCount(db: Db, userId: string, now: number): number {
  return getRow<{ n: number }>(db, "SELECT COUNT(*) AS n FROM quota_reservations WHERE user_id=? AND state='active' AND lease_expires_at > ?", userId, now)?.n ?? 0;
}

export function admit(db: Db, input: AdmissionInput): void {
  immediate(db, () => {
    const { user, now } = input;
    const fresh = getRow<UserRow>(db, 'SELECT * FROM users WHERE id=?', user.id);
    if (!fresh || fresh.status !== 'active') throw new CcdError('user_disabled', 'user is disabled');
    if (activeCount(db, user.id, now) >= fresh.max_concurrent_requests) {
      throw new CcdError('concurrency_limit', 'too many concurrent requests for this user', { retryAfter: 1 });
    }
    const accountInFlight =
      getRow<{ n: number }>(db, "SELECT COUNT(*) AS n FROM usage_records WHERE upstream_account_id=? AND status='in_progress'", input.accountId)?.n ?? 0;
    if (accountInFlight >= input.accountMaxConcurrency) {
      throw new CcdError('account_unavailable', 'upstream account is at its concurrency limit', { retryAfter: 1 });
    }
    const day = utcDayStart(now);
    const month = utcMonthStart(now);
    if (fresh.quota_daily_tokens !== null) {
      const u = windowUse(db, user.id, 'day_start', day);
      if (u.settled + u.reserved + u.pending >= fresh.quota_daily_tokens) {
        throw new CcdError('quota_exceeded', 'daily token quota exhausted', { retryAfter: Math.ceil((day + 86_400_000 - now) / 1000) });
      }
    }
    if (fresh.quota_monthly_tokens !== null) {
      const u = windowUse(db, user.id, 'month_start', month);
      if (u.settled + u.reserved + u.pending >= fresh.quota_monthly_tokens) {
        throw new CcdError('quota_exceeded', 'monthly token quota exhausted', { retryAfter: Math.ceil((nextUtcMonthStart(now) - now) / 1000) });
      }
    }
    run(
      db,
      `INSERT INTO usage_records(attempt_id,gateway_request_id,attempt_no,user_id,client_session_id,upstream_account_id,client_request_id_hash,
         requested_model,target_host,endpoint,profile_version,status,usage_state,started_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,'in_progress','unknown',?)`,
      input.attemptId,
      input.gatewayRequestId,
      input.attemptNo,
      user.id,
      input.sessionId,
      input.accountId,
      input.clientRequestIdHash,
      input.requestedModel,
      input.targetHost,
      input.endpoint,
      input.profileVersion,
      now,
    );
    run(
      db,
      `INSERT INTO quota_reservations(attempt_id,user_id,day_start,month_start,reserved_tokens,state,created_at,lease_expires_at,updated_at)
       VALUES (?,?,?,?,?,'active',?,?,?)`,
      input.attemptId,
      user.id,
      day,
      month,
      input.reservedTokens,
      now,
      now + input.leaseTtlMs,
      now,
    );
  });
}

export function renewLease(db: Db, attemptId: string, leaseTtlMs: number, now: number): void {
  run(db, "UPDATE quota_reservations SET lease_expires_at=?, updated_at=? WHERE attempt_id=? AND state='active'", now + leaseTtlMs, now, attemptId);
}

function quotaWindow(limit: number | null, use: WindowUse, resetAt: number): QuotaWindow {
  return {
    limit,
    settled: use.settled,
    reserved: use.reserved,
    pending: use.pending,
    available: limit === null ? null : Math.max(0, limit - use.settled - use.reserved - use.pending),
    reset_at: toIso(resetAt),
  };
}

export function quotaView(db: Db, user: UserRow, now: number): QuotaResponse {
  const day = utcDayStart(now);
  const month = utcMonthStart(now);
  return {
    user_id: user.id,
    enforcement: 'soft',
    daily: quotaWindow(user.quota_daily_tokens, windowUse(db, user.id, 'day_start', day), day + 86_400_000),
    monthly: quotaWindow(user.quota_monthly_tokens, windowUse(db, user.id, 'month_start', month), nextUtcMonthStart(now)),
    concurrency: { limit: user.max_concurrent_requests, active: activeCount(db, user.id, now) },
  };
}
