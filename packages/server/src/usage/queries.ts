/**
 * Usage statistics, timeseries and keyset-paginated request listing.
 * Unknown values are never coalesced into zero: every bucket reports known sums
 * plus per-field missing counts, and final/partial/unknown are kept apart.
 * total = input + output + cache_creation + cache_read (sub-buckets/thinking excluded).
 */
import { createHmac } from 'node:crypto';
import {
  CcdError,
  computeTotal,
  isRecord,
  parseRfc3339,
  toIso,
  toIsoOrNull,
  USAGE_RECORD_STATUSES,
  type UsageNumberField,
  type UsageRecordDetail,
  type UsageRecordStatus,
  type UsageRecordView,
  type UsageRequestsResponse,
  type UsageSummaryGroup,
  type UsageSummaryResponse,
  type UsageTimeseriesBucket,
  type UsageTimeseriesResponse,
  type UsageTotals,
} from '@ccdist/shared';
import type { SQLInputValue } from 'node:sqlite';
import { allRows, getRow, type Db } from '../db/connection.js';
import { safeEqual, sha256Hex } from '../util.js';

const FIELDS: UsageNumberField[] = [
  'input_tokens',
  'output_tokens',
  'cache_creation_input_tokens',
  'cache_read_input_tokens',
  'cache_creation_5m_input_tokens',
  'cache_creation_1h_input_tokens',
  'thinking_tokens',
];

const DAY = 86_400_000;
export const DEFAULT_RANGE_MS = 31 * DAY;
export const MAX_RANGE_MS = 366 * DAY;

export interface UsageRecordRow {
  attempt_id: string;
  gateway_request_id: string;
  attempt_no: number;
  user_id: string;
  client_session_id: string;
  upstream_account_id: string;
  client_request_id_hash: string | null;
  upstream_request_id: string | null;
  upstream_message_id: string | null;
  requested_model: string | null;
  upstream_model: string | null;
  target_host: string;
  endpoint: string;
  profile_version: number;
  status: UsageRecordStatus;
  usage_state: 'unknown' | 'partial' | 'final';
  usage_source: 'message_start' | 'message_delta' | 'json' | 'reconciled' | null;
  http_status: number | null;
  error_code: string | null;
  input_tokens: number | null;
  output_tokens: number | null;
  cache_creation_input_tokens: number | null;
  cache_read_input_tokens: number | null;
  cache_creation_5m_input_tokens: number | null;
  cache_creation_1h_input_tokens: number | null;
  thinking_tokens: number | null;
  stop_reason: string | null;
  service_tier: string | null;
  raw_usage_json: string;
  protocol_complete: number;
  delivery_complete: number;
  accounting_error: number;
  started_at: number;
  first_byte_at: number | null;
  finished_at: number | null;
  finalized_at: number | null;
  reconciliation_state: 'not_needed' | 'pending' | 'resolved' | 'unavailable';
  reconciled_at: number | null;
  reconciliation_json: string | null;
}

export interface TimeRange {
  from: number;
  to: number;
  rawFrom: string | null;
  rawTo: string | null;
}

export function parseTimeRange(q: URLSearchParams, now: number): TimeRange {
  const rawFrom = q.get('from');
  const rawTo = q.get('to');
  const to = rawTo === null ? now : parseRfc3339(rawTo);
  if (to === null) throw new CcdError('invalid_time_range', 'to must be RFC 3339 with an explicit timezone');
  const from = rawFrom === null ? to - DEFAULT_RANGE_MS : parseRfc3339(rawFrom);
  if (from === null) throw new CcdError('invalid_time_range', 'from must be RFC 3339 with an explicit timezone');
  if (from >= to) throw new CcdError('invalid_time_range', 'from must be before to');
  if (to - from > MAX_RANGE_MS) throw new CcdError('invalid_time_range', 'range must not exceed 366 days');
  return { from, to, rawFrom, rawTo };
}

export interface UsageFilter {
  range: TimeRange;
  userId?: string | undefined;
  accountId?: string | undefined;
  model?: string | undefined;
  status?: UsageRecordStatus | undefined;
}

function where(f: UsageFilter): { sql: string; params: SQLInputValue[] } {
  const parts = ['started_at >= ?', 'started_at < ?'];
  const params: SQLInputValue[] = [f.range.from, f.range.to];
  if (f.userId !== undefined) {
    parts.push('user_id = ?');
    params.push(f.userId);
  }
  if (f.accountId !== undefined) {
    parts.push('upstream_account_id = ?');
    params.push(f.accountId);
  }
  if (f.model !== undefined) {
    if (f.model === 'unknown') parts.push('upstream_model IS NULL');
    else {
      parts.push('upstream_model = ?');
      params.push(f.model);
    }
  }
  if (f.status !== undefined) {
    parts.push('status = ?');
    params.push(f.status);
  }
  return { sql: parts.join(' AND '), params };
}

export function parseStatus(v: string | null): UsageRecordStatus | undefined {
  if (v === null) return undefined;
  if (!(USAGE_RECORD_STATUSES as readonly string[]).includes(v)) throw new CcdError('validation_failed', 'invalid status filter');
  return v as UsageRecordStatus;
}

export function parseModel(v: string | null): string | undefined {
  if (v === null) return undefined;
  if (v.length === 0 || v.length > 256 || /[\x00-\x1f]/.test(v)) throw new CcdError('validation_failed', 'invalid model filter');
  return v;
}

const GROUP_EXPR: Record<string, string> = {
  model: "COALESCE(upstream_model,'unknown')",
  user: 'user_id',
};
const GROUP_KEY: Record<string, string> = { model: 'model', user: 'user_id' };

export function parseGroupBy(v: string | null, allowed: string[]): string[] {
  if (v === null || v === '') return [];
  const parts = v.split(',').map((s) => s.trim());
  for (const p of parts) if (!allowed.includes(p)) throw new CcdError('validation_failed', `group_by must be one of ${allowed.join(',')}`);
  return [...new Set(parts)];
}

function aggColumns(): string {
  const cols: string[] = [
    'COUNT(*) AS attempts',
    'COUNT(DISTINCT gateway_request_id) AS requests',
    "SUM(CASE WHEN usage_state='unknown' THEN 1 ELSE 0 END) AS unknown_records",
    'SUM(accounting_error) AS accounting_error_records',
    "SUM(CASE WHEN status='in_progress' OR reconciliation_state='pending' THEN 1 ELSE 0 END) AS unresolved",
  ];
  for (const [p, state] of [
    ['f', 'final'],
    ['p', 'partial'],
  ] as const) {
    cols.push(`SUM(CASE WHEN usage_state='${state}' THEN 1 ELSE 0 END) AS ${p}_records`);
    for (const f of FIELDS) {
      cols.push(`SUM(CASE WHEN usage_state='${state}' THEN ${f} END) AS ${p}_${f}`);
      cols.push(`SUM(CASE WHEN usage_state='${state}' AND ${f} IS NULL THEN 1 ELSE 0 END) AS ${p}_missing_${f}`);
    }
  }
  return cols.join(',\n');
}

type AggRow = Record<string, number | string | null>;

function totals(row: AggRow, p: 'f' | 'p'): UsageTotals {
  const n = (k: string) => Number(row[k] ?? 0);
  const t = {} as UsageTotals;
  const missing = {} as Record<UsageNumberField, number>;
  for (const f of FIELDS) {
    t[f] = n(`${p}_${f}`);
    missing[f] = n(`${p}_missing_${f}`);
  }
  t.total_tokens = t.input_tokens + t.output_tokens + t.cache_creation_input_tokens + t.cache_read_input_tokens;
  t.records = n(`${p}_records`);
  t.missing = missing;
  return t;
}

function emptyGroup(key: Record<string, string>): UsageSummaryGroup {
  const zero: AggRow = {};
  return {
    key,
    final_usage: totals(zero, 'f'),
    partial_usage: totals(zero, 'p'),
    unknown_records: 0,
    accounting_error_records: 0,
    attempts: 0,
    requests: 0,
    status_counts: {},
    requested_models: [],
  };
}

export class UsageQueries {
  constructor(
    private readonly db: Db,
    private readonly cursorKey: Buffer,
  ) {}

  summary(f: UsageFilter, groupBy: string[]): UsageSummaryResponse {
    const w = where(f);
    const gexprs = groupBy.map((g, i) => `${GROUP_EXPR[g] as string} AS g${i}`);
    const keyOf = (row: AggRow): Record<string, string> => {
      const k: Record<string, string> = {};
      groupBy.forEach((g, i) => (k[GROUP_KEY[g] as string] = String(row[`g${i}`])));
      return k;
    };
    const gb = groupBy.length > 0 ? `GROUP BY ${groupBy.map((_, i) => `g${i}`).join(',')}` : '';
    const select = (extra: string[]) => [...gexprs, ...extra].join(', ');

    const overallRow = getRow<AggRow>(this.db, `SELECT ${aggColumns()} FROM usage_records WHERE ${w.sql}`, ...w.params) ?? {};
    const overall = this.toGroup({}, overallRow);
    const statusRows = allRows<AggRow>(this.db, `SELECT status, COUNT(*) AS n FROM usage_records WHERE ${w.sql} GROUP BY status`, ...w.params);
    for (const r of statusRows) overall.status_counts[r['status'] as UsageRecordStatus] = Number(r['n']);
    overall.requested_models = allRows<{ m: string }>(
      this.db,
      `SELECT DISTINCT requested_model AS m FROM usage_records WHERE ${w.sql} AND requested_model IS NOT NULL ORDER BY m LIMIT 50`,
      ...w.params,
    ).map((r) => r.m);

    const groups: UsageSummaryGroup[] = [];
    if (groupBy.length > 0) {
      const rows = allRows<AggRow>(this.db, `SELECT ${select([aggColumns()])} FROM usage_records WHERE ${w.sql} ${gb} ORDER BY ${groupBy.map((_, i) => `g${i}`).join(',')} LIMIT 1000`, ...w.params);
      const byKey = new Map<string, UsageSummaryGroup>();
      for (const r of rows) {
        const g = this.toGroup(keyOf(r), r);
        byKey.set(JSON.stringify(g.key), g);
        groups.push(g);
      }
      const sRows = allRows<AggRow>(this.db, `SELECT ${select(['status', 'COUNT(*) AS n'])} FROM usage_records WHERE ${w.sql} ${gb}, status`, ...w.params);
      for (const r of sRows) {
        const g = byKey.get(JSON.stringify(keyOf(r)));
        if (g) g.status_counts[r['status'] as UsageRecordStatus] = Number(r['n']);
      }
      const mRows = allRows<AggRow>(
        this.db,
        `SELECT ${select(['requested_model AS m'])} FROM usage_records WHERE ${w.sql} AND requested_model IS NOT NULL ${gb}, requested_model LIMIT 5000`,
        ...w.params,
      );
      for (const r of mRows) {
        const g = byKey.get(JSON.stringify(keyOf(r)));
        if (g && g.requested_models.length < 50) g.requested_models.push(String(r['m']));
      }
    }
    return {
      ...overall,
      from: toIso(f.range.from),
      to: toIso(f.range.to),
      timezone: 'UTC',
      has_unresolved: Number(overallRow['unresolved'] ?? 0) > 0,
      group_by: groupBy.map((g) => GROUP_KEY[g] as string),
      groups,
    };
  }

  private toGroup(key: Record<string, string>, row: AggRow): UsageSummaryGroup {
    const g = emptyGroup(key);
    g.final_usage = totals(row, 'f');
    g.partial_usage = totals(row, 'p');
    g.unknown_records = Number(row['unknown_records'] ?? 0);
    g.accounting_error_records = Number(row['accounting_error_records'] ?? 0);
    g.attempts = Number(row['attempts'] ?? 0);
    g.requests = Number(row['requests'] ?? 0);
    return g;
  }

  timeseries(f: UsageFilter, bucket: 'hour' | 'day' | 'month', groupBy: string[]): UsageTimeseriesResponse {
    const starts = bucketStarts(f.range.from, f.range.to, bucket);
    if (starts.length > 2000) throw new CcdError('invalid_time_range', 'too many buckets; use a coarser bucket');
    const w = where(f);
    const bexpr =
      bucket === 'hour'
        ? '(started_at / 3600000) * 3600000'
        : bucket === 'day'
          ? '(started_at / 86400000) * 86400000'
          : "CAST(strftime('%s', strftime('%Y-%m-01', started_at / 1000, 'unixepoch')) AS INTEGER) * 1000";
    const gexprs = groupBy.map((g, i) => `${GROUP_EXPR[g] as string} AS g${i}`);
    const rows = allRows<AggRow>(
      this.db,
      `SELECT ${[`${bexpr} AS b`, ...gexprs, aggColumns()].join(', ')} FROM usage_records WHERE ${w.sql}
       GROUP BY ${['b', ...groupBy.map((_, i) => `g${i}`)].join(',')}`,
      ...w.params,
    );
    const series = new Map<string, { key: Record<string, string>; buckets: Map<number, UsageTimeseriesBucket> }>();
    const ensure = (key: Record<string, string>) => {
      const k = JSON.stringify(key);
      let s = series.get(k);
      if (!s) {
        s = { key, buckets: new Map() };
        for (const st of starts) s.buckets.set(st, emptyBucket(st, key));
        series.set(k, s);
      }
      return s;
    };
    if (groupBy.length === 0) ensure({});
    for (const r of rows) {
      const key: Record<string, string> = {};
      groupBy.forEach((g, i) => (key[GROUP_KEY[g] as string] = String(r[`g${i}`])));
      const s = ensure(key);
      const b = Number(r['b']);
      const fin = totals(r, 'f');
      const part = totals(r, 'p');
      s.buckets.set(b, {
        start: toIso(b),
        key,
        final_total_tokens: fin.total_tokens,
        final_usage: fin,
        partial_known_total_tokens: part.total_tokens,
        partial_records: part.records,
        unknown_records: Number(r['unknown_records'] ?? 0),
        attempts: Number(r['attempts'] ?? 0),
      });
    }
    return {
      from: toIso(f.range.from),
      to: toIso(f.range.to),
      timezone: 'UTC',
      bucket,
      group_by: groupBy.map((g) => GROUP_KEY[g] as string),
      series: [...series.values()].map((s) => ({ key: s.key, buckets: [...s.buckets.values()].sort((a, b) => (a.start < b.start ? -1 : 1)) })),
    };
  }

  // -------------------------------------------------------------------------
  // keyset pagination with HMAC cursors bound to viewer + filter
  // -------------------------------------------------------------------------

  private filterHash(scope: 'me' | 'admin', f: UsageFilter): string {
    return sha256Hex(
      JSON.stringify({ scope, from: f.range.rawFrom, to: f.range.rawTo, user: f.userId ?? null, account: f.accountId ?? null, model: f.model ?? null, status: f.status ?? null }),
    );
  }

  private sign(payload: string): string {
    return createHmac('sha256', this.cursorKey).update(payload).digest('base64url');
  }

  encodeCursor(c: { s: number; a: string; f: string; v: string; fr: number; to: number }): string {
    const p = Buffer.from(JSON.stringify(c)).toString('base64url');
    return `${p}.${this.sign(p)}`;
  }

  decodeCursor(cursor: string, viewerUserId: string, filterHash: string): { s: number; a: string; fr: number; to: number } {
    const [p, sig] = cursor.split('.');
    if (!p || !sig || cursor.length > 1024) throw new CcdError('invalid_cursor', 'invalid cursor');
    if (!safeEqual(Buffer.from(sig), Buffer.from(this.sign(p)))) throw new CcdError('invalid_cursor', 'invalid cursor');
    let c: unknown;
    try {
      c = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
    } catch {
      throw new CcdError('invalid_cursor', 'invalid cursor');
    }
    if (!isRecord(c) || c['v'] !== viewerUserId || c['f'] !== filterHash) throw new CcdError('invalid_cursor', 'cursor does not belong to this viewer or filter');
    const s = c['s'];
    const a = c['a'];
    const fr = c['fr'];
    const to = c['to'];
    if (typeof s !== 'number' || typeof a !== 'string' || typeof fr !== 'number' || typeof to !== 'number') throw new CcdError('invalid_cursor', 'invalid cursor');
    return { s, a, fr, to };
  }

  requests(scope: 'me' | 'admin', viewerUserId: string, f: UsageFilter, limit: number, cursor: string | null): UsageRequestsResponse {
    const fh = this.filterHash(scope, f);
    let filter = f;
    let after: { s: number; a: string } | null = null;
    if (cursor) {
      const c = this.decodeCursor(cursor, viewerUserId, fh);
      // defaulted ranges are pinned by the first page so pages stay consistent
      filter = { ...f, range: { ...f.range, from: c.fr, to: c.to } };
      after = { s: c.s, a: c.a };
    }
    const w = where(filter);
    let sql = `SELECT * FROM usage_records WHERE ${w.sql}`;
    const params = [...w.params];
    if (after) {
      sql += ' AND (started_at < ? OR (started_at = ? AND attempt_id < ?))';
      params.push(after.s, after.s, after.a);
    }
    sql += ' ORDER BY started_at DESC, attempt_id DESC LIMIT ?';
    params.push(limit + 1);
    const rows = allRows<UsageRecordRow>(this.db, sql, ...params);
    const page = rows.slice(0, limit);
    const last = page[page.length - 1];
    const next =
      rows.length > limit && last
        ? this.encodeCursor({ s: last.started_at, a: last.attempt_id, f: fh, v: viewerUserId, fr: filter.range.from, to: filter.range.to })
        : null;
    return { items: page.map(recordView), next_cursor: next, live: true };
  }

  detail(attemptId: string, userId: string | null): UsageRecordDetail {
    const row =
      userId === null
        ? getRow<UsageRecordRow>(this.db, 'SELECT * FROM usage_records WHERE attempt_id=?', attemptId)
        : getRow<UsageRecordRow>(this.db, 'SELECT * FROM usage_records WHERE attempt_id=? AND user_id=?', attemptId, userId);
    if (!row) throw new CcdError('not_found', 'usage record not found');
    const events = allRows<{ seq: number; event_type: string; observed_at: number; usage_json: string }>(
      this.db,
      'SELECT seq, event_type, observed_at, usage_json FROM usage_events WHERE attempt_id=? ORDER BY seq LIMIT 1000',
      attemptId,
    );
    return {
      ...recordView(row),
      raw_usage_json: JSON.parse(row.raw_usage_json) as unknown,
      reconciliation: row.reconciliation_json ? (JSON.parse(row.reconciliation_json) as unknown) : null,
      events: events.map((e) => ({ seq: e.seq, event_type: e.event_type, observed_at: toIso(e.observed_at), usage: JSON.parse(e.usage_json) as unknown })),
    };
  }
}

export function recordView(r: UsageRecordRow): UsageRecordView {
  return {
    attempt_id: r.attempt_id,
    gateway_request_id: r.gateway_request_id,
    attempt_no: r.attempt_no,
    user_id: r.user_id,
    upstream_account_id: r.upstream_account_id,
    requested_model: r.requested_model,
    upstream_model: r.upstream_model,
    upstream_message_id: r.upstream_message_id,
    upstream_request_id: r.upstream_request_id,
    target_host: r.target_host,
    endpoint: r.endpoint,
    status: r.status,
    usage_state: r.usage_state,
    usage_source: r.usage_source,
    http_status: r.http_status,
    error_code: r.error_code,
    input_tokens: r.input_tokens,
    output_tokens: r.output_tokens,
    cache_creation_input_tokens: r.cache_creation_input_tokens,
    cache_read_input_tokens: r.cache_read_input_tokens,
    cache_creation_5m_input_tokens: r.cache_creation_5m_input_tokens,
    cache_creation_1h_input_tokens: r.cache_creation_1h_input_tokens,
    thinking_tokens: r.thinking_tokens,
    total_tokens: computeTotal(r),
    stop_reason: r.stop_reason,
    service_tier: r.service_tier,
    protocol_complete: r.protocol_complete === 1,
    delivery_complete: r.delivery_complete === 1,
    accounting_error: r.accounting_error === 1,
    reconciliation_state: r.reconciliation_state,
    started_at: toIso(r.started_at),
    first_byte_at: toIsoOrNull(r.first_byte_at),
    finished_at: toIsoOrNull(r.finished_at),
  };
}

function emptyBucket(start: number, key: Record<string, string>): UsageTimeseriesBucket {
  const z = totals({}, 'f');
  return { start: toIso(start), key, final_total_tokens: 0, final_usage: z, partial_known_total_tokens: 0, partial_records: 0, unknown_records: 0, attempts: 0 };
}

export function bucketStarts(from: number, to: number, bucket: 'hour' | 'day' | 'month'): number[] {
  const out: number[] = [];
  if (bucket === 'month') {
    const d = new Date(from);
    let y = d.getUTCFullYear();
    let m = d.getUTCMonth();
    for (;;) {
      const s = Date.UTC(y, m, 1);
      if (s >= to) break;
      out.push(s);
      m++;
      if (m === 12) {
        m = 0;
        y++;
      }
      if (out.length > 2001) break;
    }
    return out;
  }
  const step = bucket === 'hour' ? 3_600_000 : DAY;
  for (let s = Math.floor(from / step) * step; s < to; s += step) {
    out.push(s);
    if (out.length > 2001) break;
  }
  return out;
}
