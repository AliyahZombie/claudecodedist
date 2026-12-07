/**
 * Pure usage rules: a streaming SSE side-channel parser and the usage checkpoint
 * state machine. No I/O, no clock, no database.
 *
 * Merge rules (architecture §11.3):
 *  - `message_start.usage` is an initial checkpoint, never an extra charge.
 *  - every `message_delta.usage` REPLACES the fields it carries (never `+=`).
 *  - fields omitted by a delta keep the last known value and its provenance.
 *  - `cache_creation.ephemeral_{5m,1h}_input_tokens` are sub-buckets of
 *    `cache_creation_input_tokens` and are stored separately, never added again.
 *  - `output_tokens_details.thinking_tokens` is a breakdown of output, never added.
 *  - total = input + output + cache_creation + cache_read.
 */
import { looksLikeSecret, REDACTED } from './redaction.js';
import { isRecord } from './validation.js';

// ---------------------------------------------------------------------------
// SSE parser
// ---------------------------------------------------------------------------

export interface SseEvent {
  /** `event:` field, or null when absent */
  event: string | null;
  /** data lines joined with "\n" */
  data: string;
  /** dispatched at EOF without the terminating blank line */
  truncated: boolean;
}

export interface SseParserOptions {
  /** max characters per line (default 1 MiB) */
  maxLineBytes?: number;
  /** max data characters per event (default 2 MiB) */
  maxEventBytes?: number;
}

export const DEFAULT_SSE_MAX_LINE = 1024 * 1024;
export const DEFAULT_SSE_MAX_EVENT = 2 * 1024 * 1024;

/**
 * Incremental `text/event-stream` parser that only ever sees a *copy* of the
 * bytes. Handles arbitrary chunk boundaries, UTF-8 sequences split across chunks,
 * LF / CRLF / CR line endings (including CR|LF split across chunks), BOM, comment
 * and heartbeat lines, multi-line data and a truncated final event.
 */
export class SseParser {
  private readonly decoder = new TextDecoder('utf-8', { fatal: false, ignoreBOM: false });
  private readonly maxLine: number;
  private readonly maxEvent: number;
  private pending = '';
  private lastWasCR = false;
  private eventName: string | null = null;
  private dataLines: string[] = [];
  private dataSize = 0;
  private discardLine = false;
  private discardEvent = false;
  private ended = false;
  readonly errors: string[] = [];

  constructor(opts: SseParserOptions = {}) {
    this.maxLine = opts.maxLineBytes ?? DEFAULT_SSE_MAX_LINE;
    this.maxEvent = opts.maxEventBytes ?? DEFAULT_SSE_MAX_EVENT;
  }

  push(chunk: Uint8Array): SseEvent[] {
    if (this.ended) return [];
    return this.consume(this.decoder.decode(chunk, { stream: true }), false);
  }

  end(): SseEvent[] {
    if (this.ended) return [];
    this.ended = true;
    const out = this.consume(this.decoder.decode(), true);
    return out;
  }

  private consume(text: string, final: boolean): SseEvent[] {
    const out: SseEvent[] = [];
    let s = text;
    if (this.lastWasCR && s.length > 0) {
      if (s.charCodeAt(0) === 10) s = s.slice(1);
      this.lastWasCR = false;
    }
    let start = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c !== 10 && c !== 13) continue;
      const piece = s.slice(start, i);
      this.lineComplete(this.pending + piece, out);
      this.pending = '';
      if (c === 13) {
        if (i + 1 < s.length) {
          if (s.charCodeAt(i + 1) === 10) i++;
        } else {
          this.lastWasCR = true;
        }
      }
      start = i + 1;
    }
    const rest = s.slice(start);
    if (rest.length > 0) {
      if (this.discardLine) {
        // still skipping an oversize line
      } else if (this.pending.length + rest.length > this.maxLine) {
        this.errors.push('line_too_long');
        this.pending = '';
        this.discardLine = true;
        this.discardEvent = true;
      } else {
        this.pending += rest;
      }
    }
    if (final) {
      if (this.pending.length > 0) {
        this.lineComplete(this.pending, out);
        this.pending = '';
      }
      if (this.dataLines.length > 0 && !this.discardEvent) {
        out.push({ event: this.eventName, data: this.dataLines.join('\n'), truncated: true });
      }
      this.resetEvent();
    }
    return out;
  }

  private lineComplete(line: string, out: SseEvent[]): void {
    if (this.discardLine) {
      // the remainder of an oversize line ends here
      this.discardLine = false;
      return;
    }
    if (line.length > this.maxLine) {
      this.errors.push('line_too_long');
      this.discardEvent = true;
      return;
    }
    if (line.length === 0) {
      if (!this.discardEvent && this.dataLines.length > 0) {
        out.push({ event: this.eventName, data: this.dataLines.join('\n'), truncated: false });
      }
      this.resetEvent();
      return;
    }
    if (line.charCodeAt(0) === 58 /* : */) return; // comment / heartbeat
    const colon = line.indexOf(':');
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? '' : line.slice(colon + 1);
    if (value.charCodeAt(0) === 32) value = value.slice(1);
    if (field === 'event') {
      this.eventName = value;
    } else if (field === 'data') {
      if (this.discardEvent) return;
      this.dataSize += value.length + 1;
      if (this.dataSize > this.maxEvent) {
        this.errors.push('event_too_large');
        this.discardEvent = true;
        this.dataLines = [];
        return;
      }
      this.dataLines.push(value);
    }
    // id / retry / unknown fields are ignored
  }

  private resetEvent(): void {
    this.eventName = null;
    this.dataLines = [];
    this.dataSize = 0;
    this.discardEvent = false;
  }
}

// ---------------------------------------------------------------------------
// Usage state machine
// ---------------------------------------------------------------------------

export const USAGE_NUMBER_FIELDS = [
  'input_tokens',
  'output_tokens',
  'cache_creation_input_tokens',
  'cache_read_input_tokens',
  'cache_creation_5m_input_tokens',
  'cache_creation_1h_input_tokens',
  'thinking_tokens',
] as const;
export type UsageField = (typeof USAGE_NUMBER_FIELDS)[number];
export type UsageFieldSource = 'message_start' | 'message_delta' | 'json';

export type UsageNumbers = Record<UsageField, number | null>;

export interface UsageSnapshot {
  usage: UsageNumbers;
  field_sources: Partial<Record<UsageField, UsageFieldSource>>;
  total_tokens: number | null;
  service_tier: string | null;
  upstream_message_id: string | null;
  upstream_model: string | null;
  stop_reason: string | null;
  has_stop_sequence: boolean;
  saw_message_start: boolean;
  saw_message_stop: boolean;
  delta_usage_event_count: number;
  error_type: string | null;
  error_request_id: string | null;
  parser_errors: string[];
  anomalies: string[];
  accounting_error: boolean;
  usage_state: 'unknown' | 'partial' | 'final';
  usage_source: 'message_start' | 'message_delta' | 'json' | null;
  /** JSON-serialisable raw usage document for `raw_usage_json` (no content) */
  raw: Record<string, unknown>;
}

export interface UsageEventRecord {
  event_type: 'message_start' | 'message_delta' | 'json';
  usage: unknown;
}

const NUMERIC_PATHS: Record<UsageField, readonly string[]> = {
  input_tokens: ['input_tokens'],
  output_tokens: ['output_tokens'],
  cache_creation_input_tokens: ['cache_creation_input_tokens'],
  cache_read_input_tokens: ['cache_read_input_tokens'],
  cache_creation_5m_input_tokens: ['cache_creation', 'ephemeral_5m_input_tokens'],
  cache_creation_1h_input_tokens: ['cache_creation', 'ephemeral_1h_input_tokens'],
  thinking_tokens: ['output_tokens_details', 'thinking_tokens'],
};

type Observation = { kind: 'absent' } | { kind: 'value'; value: number } | { kind: 'null' } | { kind: 'invalid' };

function observe(usage: Record<string, unknown>, path: readonly string[]): Observation {
  let cur: unknown = usage;
  for (let i = 0; i < path.length; i++) {
    const key = path[i] as string;
    if (!isRecord(cur)) return { kind: 'absent' };
    if (!(key in cur)) return { kind: 'absent' };
    cur = cur[key];
    if (i < path.length - 1 && (cur === null || cur === undefined)) return { kind: 'absent' };
  }
  if (cur === null) return { kind: 'null' };
  if (typeof cur === 'number' && Number.isSafeInteger(cur) && cur >= 0) return { kind: 'value', value: cur };
  return { kind: 'invalid' };
}

/** Copy of a usage object with secret-looking string values masked. Unknown keys kept. */
export function sanitizeUsageObject(v: unknown, depth = 0): unknown {
  if (depth > 8) return null;
  if (typeof v === 'string') return looksLikeSecret(v) ? REDACTED : v.length > 512 ? v.slice(0, 512) : v;
  if (Array.isArray(v)) return v.slice(0, 64).map((x) => sanitizeUsageObject(x, depth + 1));
  if (isRecord(v)) {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v)) out[k] = sanitizeUsageObject(val, depth + 1);
    return out;
  }
  if (typeof v === 'number' && !Number.isFinite(v)) return null;
  return v;
}

export function computeTotal(u: Pick<UsageNumbers, 'input_tokens' | 'output_tokens' | 'cache_creation_input_tokens' | 'cache_read_input_tokens'>): number | null {
  const parts = [u.input_tokens, u.output_tokens, u.cache_creation_input_tokens, u.cache_read_input_tokens];
  let sum = 0;
  for (const p of parts) {
    if (p === null) return null;
    sum += p;
  }
  return Number.isSafeInteger(sum) ? sum : null;
}

function emptyNumbers(): UsageNumbers {
  return {
    input_tokens: null,
    output_tokens: null,
    cache_creation_input_tokens: null,
    cache_read_input_tokens: null,
    cache_creation_5m_input_tokens: null,
    cache_creation_1h_input_tokens: null,
    thinking_tokens: null,
  };
}

const INTERESTING = new Set(['message_start', 'message_delta', 'message_stop', 'error']);
const TYPE_SNIFF_RE = /"type"\s*:\s*"([A-Za-z0-9_]{1,64})"/;

export class UsageAccumulator {
  private resolved: UsageNumbers = emptyNumbers();
  private sources: Partial<Record<UsageField, UsageFieldSource>> = {};
  private startUsage: unknown = null;
  private lastDeltaUsage: unknown = null;
  private jsonUsage: unknown = null;
  private serviceTier: string | null = null;
  private messageId: string | null = null;
  private model: string | null = null;
  private stopReason: string | null = null;
  private hasStopSequence = false;
  private sawStart = false;
  private sawStop = false;
  private deltaUsageCount = 0;
  private jsonComplete = false;
  private errorType: string | null = null;
  private errorRequestId: string | null = null;
  private readonly parserErrors: string[] = [];
  private readonly anomalies: string[] = [];
  private accountingError = false;
  /** usage events not yet drained by the persistence layer */
  private eventQueue: UsageEventRecord[] = [];
  /** bumps whenever the checkpoint changes */
  version = 0;

  noteParserError(code: string): void {
    if (this.parserErrors.length < 32) this.parserErrors.push(code);
    this.accountingError = true;
    this.version++;
  }

  /** Feed one parsed SSE event. Content events are ignored without JSON parsing. */
  onSseEvent(ev: SseEvent): void {
    let type = ev.event;
    if (type === null) {
      const m = TYPE_SNIFF_RE.exec(ev.data.slice(0, 256));
      type = m ? (m[1] as string) : null;
    }
    if (type === null || !INTERESTING.has(type)) return;
    if (ev.data === '[DONE]') return;
    let payload: unknown;
    try {
      payload = JSON.parse(ev.data);
    } catch {
      this.noteParserError(`invalid_json:${type}`);
      return;
    }
    if (!isRecord(payload)) {
      this.noteParserError(`invalid_payload:${type}`);
      return;
    }
    const ptype = payload['type'];
    if (typeof ptype === 'string' && ev.event !== null && ptype !== ev.event) {
      this.noteParserError(`event_type_mismatch:${ev.event}`);
      return;
    }
    switch (type) {
      case 'message_start':
        this.onMessageStart(payload);
        break;
      case 'message_delta':
        this.onMessageDelta(payload);
        break;
      case 'message_stop':
        this.sawStop = true;
        this.version++;
        break;
      case 'error':
        this.onError(payload);
        break;
    }
  }

  private onMessageStart(payload: Record<string, unknown>): void {
    const msg = payload['message'];
    if (!isRecord(msg)) {
      this.noteParserError('message_start_without_message');
      return;
    }
    this.sawStart = true;
    if (typeof msg['id'] === 'string') this.messageId = msg['id'].slice(0, 256);
    if (typeof msg['model'] === 'string') this.model = msg['model'].slice(0, 256);
    if (typeof msg['stop_reason'] === 'string') this.stopReason = msg['stop_reason'];
    if (msg['stop_sequence'] !== undefined && msg['stop_sequence'] !== null) this.hasStopSequence = true;
    const usage = msg['usage'];
    if (isRecord(usage)) {
      this.startUsage = sanitizeUsageObject(usage);
      this.apply(usage, 'message_start');
      this.eventQueue.push({ event_type: 'message_start', usage: this.startUsage });
    }
    this.version++;
  }

  private onMessageDelta(payload: Record<string, unknown>): void {
    const delta = payload['delta'];
    if (isRecord(delta)) {
      if (typeof delta['stop_reason'] === 'string') this.stopReason = delta['stop_reason'];
      if (delta['stop_sequence'] !== undefined && delta['stop_sequence'] !== null) this.hasStopSequence = true;
    }
    const usage = payload['usage'];
    if (isRecord(usage)) {
      this.lastDeltaUsage = sanitizeUsageObject(usage);
      this.deltaUsageCount++;
      this.apply(usage, 'message_delta');
      this.eventQueue.push({ event_type: 'message_delta', usage: this.lastDeltaUsage });
    } else if (usage !== undefined && usage !== null) {
      this.noteParserError('message_delta_invalid_usage');
    }
    this.version++;
  }

  private onError(payload: Record<string, unknown>): void {
    const err = payload['error'];
    // error.message may contain prompt fragments: only the type is kept.
    this.errorType = isRecord(err) && typeof err['type'] === 'string' ? err['type'].slice(0, 128) : 'unknown_error';
    if (typeof payload['request_id'] === 'string') this.errorRequestId = payload['request_id'].slice(0, 256);
    this.version++;
  }

  /** Non-streaming JSON message (or error) body. */
  onJsonMessage(body: unknown): void {
    if (!isRecord(body)) {
      this.noteParserError('json_not_object');
      return;
    }
    if (body['type'] === 'error') {
      this.onError(body);
      return;
    }
    if (typeof body['id'] === 'string') this.messageId = body['id'].slice(0, 256);
    if (typeof body['model'] === 'string') this.model = body['model'].slice(0, 256);
    if (typeof body['stop_reason'] === 'string') this.stopReason = body['stop_reason'];
    if (body['stop_sequence'] !== undefined && body['stop_sequence'] !== null) this.hasStopSequence = true;
    const usage = body['usage'];
    if (isRecord(usage)) {
      this.jsonUsage = sanitizeUsageObject(usage);
      this.apply(usage, 'json');
      this.eventQueue.push({ event_type: 'json', usage: this.jsonUsage });
      this.jsonComplete = true;
    }
    this.version++;
  }

  private apply(usage: Record<string, unknown>, source: UsageFieldSource): void {
    for (const field of USAGE_NUMBER_FIELDS) {
      const obs = observe(usage, NUMERIC_PATHS[field]);
      switch (obs.kind) {
        case 'absent':
          break; // keep last known value + provenance; missing is not zero
        case 'value':
          this.resolved[field] = obs.value; // REPLACE, never +=
          this.sources[field] = source;
          break;
        case 'null':
          this.resolved[field] = null;
          this.sources[field] = source;
          if (source !== 'message_start') this.anomalies.push(`null:${field}@${source}`);
          break;
        case 'invalid':
          this.resolved[field] = null;
          this.sources[field] = source;
          this.anomalies.push(`invalid:${field}@${source}`);
          this.accountingError = true;
          break;
      }
    }
    const tier = usage['service_tier'];
    if (typeof tier === 'string') this.serviceTier = tier.slice(0, 64);
  }

  get hasAccountingError(): boolean {
    return this.accountingError;
  }

  drainEvents(): UsageEventRecord[] {
    const q = this.eventQueue;
    this.eventQueue = [];
    return q;
  }

  hasUsage(): boolean {
    return this.startUsage !== null || this.lastDeltaUsage !== null || this.jsonUsage !== null;
  }

  usageState(): 'unknown' | 'partial' | 'final' {
    if (!this.hasUsage()) return 'unknown';
    if (this.jsonUsage !== null && this.jsonComplete) return 'final';
    // Only a verified terminating delta (usage + stop_reason) makes the numbers final.
    if (this.deltaUsageCount > 0 && this.stopReason !== null) return 'final';
    return 'partial';
  }

  usageSource(): 'message_start' | 'message_delta' | 'json' | null {
    if (this.jsonUsage !== null) return 'json';
    if (this.lastDeltaUsage !== null) return 'message_delta';
    if (this.startUsage !== null) return 'message_start';
    return null;
  }

  snapshot(): UsageSnapshot {
    const usage = { ...this.resolved };
    const fieldSources = { ...this.sources };
    const raw: Record<string, unknown> = {
      message_start: this.startUsage,
      last_message_delta: this.lastDeltaUsage,
      resolved: usage,
      field_sources: fieldSources,
      delta_usage_event_count: this.deltaUsageCount,
      parser_errors: [...this.parserErrors],
    };
    if (this.jsonUsage !== null) raw['json'] = this.jsonUsage;
    if (this.anomalies.length > 0) raw['anomalies'] = [...this.anomalies];
    const c5 = usage.cache_creation_5m_input_tokens;
    const c1 = usage.cache_creation_1h_input_tokens;
    const cc = usage.cache_creation_input_tokens;
    if (c5 !== null && c1 !== null && cc !== null && c5 + c1 !== cc) raw['cache_creation_breakdown_mismatch'] = true;
    return {
      usage,
      field_sources: fieldSources,
      total_tokens: computeTotal(usage),
      service_tier: this.serviceTier,
      upstream_message_id: this.messageId,
      upstream_model: this.model,
      stop_reason: this.stopReason,
      has_stop_sequence: this.hasStopSequence,
      saw_message_start: this.sawStart,
      saw_message_stop: this.sawStop,
      delta_usage_event_count: this.deltaUsageCount,
      error_type: this.errorType,
      error_request_id: this.errorRequestId,
      parser_errors: [...this.parserErrors],
      anomalies: [...this.anomalies],
      accounting_error: this.accountingError,
      usage_state: this.usageState(),
      usage_source: this.usageSource(),
      raw,
    };
  }
}

/** Convenience: parser + accumulator for a byte stream copy. */
export class SseUsageTap {
  readonly parser: SseParser;
  readonly acc: UsageAccumulator;
  private reportedErrors = 0;

  constructor(opts: SseParserOptions = {}, acc: UsageAccumulator = new UsageAccumulator()) {
    this.parser = new SseParser(opts);
    this.acc = acc;
  }

  push(chunk: Uint8Array): void {
    for (const ev of this.parser.push(chunk)) this.acc.onSseEvent(ev);
    this.syncErrors();
  }

  end(): void {
    for (const ev of this.parser.end()) this.acc.onSseEvent(ev);
    this.syncErrors();
  }

  private syncErrors(): void {
    while (this.reportedErrors < this.parser.errors.length) {
      this.acc.noteParserError(this.parser.errors[this.reportedErrors] as string);
      this.reportedErrors++;
    }
  }
}

/** Reduce a complete SSE byte stream (testing / reconciliation helper). */
export function reduceSseBytes(chunks: Iterable<Uint8Array>, opts?: SseParserOptions): UsageSnapshot {
  const tap = new SseUsageTap(opts);
  for (const c of chunks) tap.push(c);
  tap.end();
  return tap.acc.snapshot();
}
