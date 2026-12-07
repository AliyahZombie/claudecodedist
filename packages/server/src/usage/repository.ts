/**
 * usage_records / usage_events persistence: throttled checkpoints, idempotent
 * finalizer (`WHERE finalized_at IS NULL`), reservation settlement and restart
 * recovery. All writes are small synchronous transactions; no network inside.
 */
import type { UsageAccumulator, UsageEventRecord, UsageRecordStatus, UsageSnapshot } from '@ccdist/shared';
import { allRows, immediate, run, type Db } from '../db/connection.js';
import type { Clock } from '../util.js';
import { renewLease } from './quota.js';

export interface FinalizeOutcome {
  status: Exclude<UsageRecordStatus, 'in_progress'>;
  httpStatus: number | null;
  errorCode: string | null;
  upstreamRequestId: string | null;
  protocolComplete: boolean;
  deliveryComplete: boolean;
  /** request never reached the upstream: reservation can be released */
  notSent: boolean;
}

export class UsageRepository {
  constructor(private readonly db: Db) {}

  appendEvents(attemptId: string, startSeq: number, events: UsageEventRecord[], now: number): number {
    let seq = startSeq;
    const stmt = this.db.prepare('INSERT OR IGNORE INTO usage_events(attempt_id,seq,event_type,observed_at,usage_json) VALUES (?,?,?,?,?)');
    for (const e of events) {
      stmt.run(attemptId, seq, e.event_type, now, JSON.stringify(e.usage ?? {}));
      seq++;
    }
    return seq;
  }

  private snapshotParams(s: UsageSnapshot): (string | number | null)[] {
    return [
      s.upstream_message_id,
      s.upstream_model,
      s.usage_state,
      s.usage_source,
      s.usage.input_tokens,
      s.usage.output_tokens,
      s.usage.cache_creation_input_tokens,
      s.usage.cache_read_input_tokens,
      s.usage.cache_creation_5m_input_tokens,
      s.usage.cache_creation_1h_input_tokens,
      s.usage.thinking_tokens,
      s.stop_reason,
      s.service_tier,
      JSON.stringify({ ...s.raw, has_stop_sequence: s.has_stop_sequence, error_type: s.error_type, error_request_id: s.error_request_id }),
      s.accounting_error ? 1 : 0,
    ];
  }

  private static readonly SNAPSHOT_SET = `upstream_message_id=?, upstream_model=?, usage_state=?, usage_source=?,
    input_tokens=?, output_tokens=?, cache_creation_input_tokens=?, cache_read_input_tokens=?,
    cache_creation_5m_input_tokens=?, cache_creation_1h_input_tokens=?, thinking_tokens=?,
    stop_reason=?, service_tier=?, raw_usage_json=?, accounting_error=?`;

  checkpoint(attemptId: string, s: UsageSnapshot, firstByteAt: number | null): boolean {
    const r = run(
      this.db,
      `UPDATE usage_records SET ${UsageRepository.SNAPSHOT_SET}, first_byte_at=COALESCE(first_byte_at, ?)
       WHERE attempt_id=? AND finalized_at IS NULL`,
      ...this.snapshotParams(s),
      firstByteAt,
      attemptId,
    );
    return r.changes === 1;
  }

  /** Idempotent: only the first caller (changes=1) settles the reservation. */
  finalize(attemptId: string, s: UsageSnapshot, o: FinalizeOutcome, firstByteAt: number | null, now: number, pendingEvents: { seq: number; events: UsageEventRecord[] }): boolean {
    return immediate(this.db, () => {
      const total = s.total_tokens;
      const exact = s.usage_state === 'final' && total !== null && !s.accounting_error;
      const reconciliation = o.notSent ? 'not_needed' : exact ? 'not_needed' : 'pending';
      const r = run(
        this.db,
        `UPDATE usage_records SET ${UsageRepository.SNAPSHOT_SET}, status=?, http_status=?, error_code=?, upstream_request_id=COALESCE(?, upstream_request_id),
           protocol_complete=?, delivery_complete=?, first_byte_at=COALESCE(first_byte_at, ?), finished_at=?, finalized_at=?, reconciliation_state=?
         WHERE attempt_id=? AND finalized_at IS NULL`,
        ...this.snapshotParams(s),
        o.status,
        o.httpStatus,
        o.errorCode,
        o.upstreamRequestId,
        o.protocolComplete ? 1 : 0,
        o.deliveryComplete ? 1 : 0,
        firstByteAt,
        now,
        now,
        reconciliation,
        attemptId,
      );
      if (r.changes !== 1) return false;
      this.appendEvents(attemptId, pendingEvents.seq, pendingEvents.events, now);
      if (o.notSent) {
        run(this.db, "UPDATE quota_reservations SET state='released', settled_tokens=0, updated_at=? WHERE attempt_id=? AND state='active'", now, attemptId);
      } else if (exact) {
        run(this.db, "UPDATE quota_reservations SET state='settled', settled_tokens=?, updated_at=? WHERE attempt_id=? AND state IN ('active','pending')", total, now, attemptId);
      } else {
        // partial/unknown: keep the budget reserved until reconciliation
        run(this.db, "UPDATE quota_reservations SET state='pending', updated_at=? WHERE attempt_id=? AND state='active'", now, attemptId);
      }
      return true;
    });
  }

  /**
   * Converge attempts that can no longer finish: on startup every `in_progress`
   * row; during a sweep, rows whose lease expired and that are not live locally.
   */
  recoverInterrupted(now: number, isLive: (attemptId: string) => boolean = () => false): string[] {
    return immediate(this.db, () => {
      const rows = allRows<{ attempt_id: string }>(
        this.db,
        `SELECT u.attempt_id FROM usage_records u LEFT JOIN quota_reservations q ON q.attempt_id=u.attempt_id
         WHERE u.status='in_progress' AND u.finalized_at IS NULL`,
      ).filter((r) => !isLive(r.attempt_id));
      for (const { attempt_id } of rows) {
        run(
          this.db,
          `UPDATE usage_records SET status='interrupted', finished_at=COALESCE(finished_at, ?), finalized_at=?, reconciliation_state='pending'
           WHERE attempt_id=? AND finalized_at IS NULL`,
          now,
          now,
          attempt_id,
        );
        run(this.db, "UPDATE quota_reservations SET state='pending', updated_at=? WHERE attempt_id=? AND state='active'", now, attempt_id);
      }
      return rows.map((r) => r.attempt_id);
    });
  }

  /** Expired active leases whose attempt is not live in this process. */
  sweepExpiredLeases(now: number, isLive: (attemptId: string) => boolean): string[] {
    const expired = allRows<{ attempt_id: string }>(this.db, "SELECT attempt_id FROM quota_reservations WHERE state='active' AND lease_expires_at <= ?", now)
      .map((r) => r.attempt_id)
      .filter((id) => !isLive(id));
    if (expired.length === 0) return [];
    const set = new Set(expired);
    return this.recoverInterrupted(now, (id) => !set.has(id) || isLive(id));
  }
}

/**
 * Per-attempt recorder: throttles checkpoints (default 250 ms), renews the
 * reservation lease, and funnels every terminal path into one finalize call.
 */
export class AttemptRecorder {
  private seq = 0;
  private lastVersion = -1;
  private timer: NodeJS.Timeout | null = null;
  private leaseTimer: NodeJS.Timeout | null = null;
  private finalized = false;
  firstByteAt: number | null = null;

  constructor(
    private readonly db: Db,
    private readonly repo: UsageRepository,
    readonly attemptId: string,
    readonly acc: UsageAccumulator,
    private readonly clock: Clock,
    private readonly intervalMs: number,
    private readonly leaseTtlMs: number,
  ) {
    this.leaseTimer = setInterval(() => {
      try {
        renewLease(this.db, this.attemptId, this.leaseTtlMs, this.clock.now());
      } catch {
        /* best effort */
      }
    }, Math.max(1000, Math.floor(leaseTtlMs / 2)));
    this.leaseTimer.unref();
  }

  markFirstByte(): void {
    if (this.firstByteAt === null) this.firstByteAt = this.clock.now();
  }

  /** Called from the tap after parsing; never blocks the byte pump. */
  onProgress(): void {
    if (this.finalized || this.timer !== null || this.acc.version === this.lastVersion) return;
    this.timer = setTimeout(() => {
      this.timer = null;
      this.flush();
    }, this.intervalMs);
    this.timer.unref();
  }

  private flush(): void {
    if (this.finalized || this.acc.version === this.lastVersion) return;
    this.lastVersion = this.acc.version;
    try {
      const now = this.clock.now();
      const events = this.acc.drainEvents();
      immediate(this.db, () => {
        if (this.repo.checkpoint(this.attemptId, this.acc.snapshot(), this.firstByteAt)) {
          this.seq = this.repo.appendEvents(this.attemptId, this.seq, events, now);
        }
      });
    } catch {
      /* checkpoint failures must not break the stream; finalize retries the write */
    }
  }

  finalize(o: FinalizeOutcome): boolean {
    if (this.finalized) return false;
    this.finalized = true;
    if (this.timer) clearTimeout(this.timer);
    if (this.leaseTimer) clearInterval(this.leaseTimer);
    this.timer = null;
    this.leaseTimer = null;
    const events = this.acc.drainEvents();
    return this.repo.finalize(this.attemptId, this.acc.snapshot(), o, this.firstByteAt, this.clock.now(), { seq: this.seq, events });
  }

  get isFinalized(): boolean {
    return this.finalized;
  }
}
