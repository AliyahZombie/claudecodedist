/** Append-only audit log. Details are redacted; secrets are never recorded. */
import { redactValue, toIso } from '@ccdist/shared';
import { allRows, run, type Db } from '../db/connection.js';

export interface AuditEntry {
  actorUserId: string | null;
  action: string;
  resourceType: string;
  resourceId: string | null;
  result: 'success' | 'failure' | 'denied';
  detail?: Record<string, unknown>;
}

export class AuditLog {
  constructor(private readonly db: Db) {}

  record(e: AuditEntry, now: number): void {
    run(
      this.db,
      'INSERT INTO audit_events(actor_user_id,action,resource_type,resource_id,result,detail_json,created_at) VALUES (?,?,?,?,?,?,?)',
      e.actorUserId,
      e.action,
      e.resourceType,
      e.resourceId,
      e.result,
      JSON.stringify(redactValue(e.detail ?? {})),
      now,
    );
  }

  list(opts: { limit: number; beforeId: number | null; actorUserId?: string | undefined }): unknown[] {
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (opts.beforeId !== null) {
      where.push('id < ?');
      params.push(opts.beforeId);
    }
    if (opts.actorUserId) {
      where.push('actor_user_id = ?');
      params.push(opts.actorUserId);
    }
    const rows = allRows<{ id: number; actor_user_id: string | null; action: string; resource_type: string; resource_id: string | null; result: string; detail_json: string; created_at: number }>(
      this.db,
      `SELECT * FROM audit_events ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY id DESC LIMIT ?`,
      ...params,
      opts.limit,
    );
    return rows.map((r) => ({
      id: r.id,
      actor_user_id: r.actor_user_id,
      action: r.action,
      resource_type: r.resource_type,
      resource_id: r.resource_id,
      result: r.result,
      detail: JSON.parse(r.detail_json) as unknown,
      created_at: toIso(r.created_at),
    }));
  }
}
