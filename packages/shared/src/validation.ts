/** Small explicit runtime validators. Every network JSON value starts as `unknown`. */
import { CcdError } from './errors.js';

export type JsonRecord = Record<string, unknown>;

export function isRecord(v: unknown): v is JsonRecord {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function fail(message: string): never {
  throw new CcdError('validation_failed', message);
}

export function expectRecord(v: unknown, what = 'body'): JsonRecord {
  if (!isRecord(v)) fail(`${what} must be a JSON object`);
  return v;
}

export function readString(o: JsonRecord, key: string, opts: { min?: number; max?: number; pattern?: RegExp } = {}): string {
  const v = o[key];
  if (typeof v !== 'string') fail(`${key} must be a string`);
  const min = opts.min ?? 1;
  const max = opts.max ?? 1024;
  if (v.length < min || v.length > max) fail(`${key} length must be between ${min} and ${max}`);
  if (opts.pattern && !opts.pattern.test(v)) fail(`${key} has an invalid format`);
  return v;
}

export function readOptionalString(o: JsonRecord, key: string, opts: { min?: number; max?: number; pattern?: RegExp } = {}): string | undefined {
  if (o[key] === undefined) return undefined;
  return readString(o, key, opts);
}

export function readNullableInt(o: JsonRecord, key: string, opts: { min?: number; max?: number } = {}): number | null | undefined {
  const v = o[key];
  if (v === undefined) return undefined;
  if (v === null) return null;
  return readInt(o, key, opts);
}

export function readInt(o: JsonRecord, key: string, opts: { min?: number; max?: number } = {}): number {
  const v = o[key];
  if (typeof v !== 'number' || !Number.isSafeInteger(v)) fail(`${key} must be an integer`);
  const n = v;
  const min = opts.min ?? 0;
  const max = opts.max ?? Number.MAX_SAFE_INTEGER;
  if (n < min || n > max) fail(`${key} must be between ${min} and ${max}`);
  return n;
}

export function readOptionalInt(o: JsonRecord, key: string, opts: { min?: number; max?: number } = {}): number | undefined {
  if (o[key] === undefined) return undefined;
  return readInt(o, key, opts);
}

export function readBoolean(o: JsonRecord, key: string): boolean {
  const v = o[key];
  if (typeof v !== 'boolean') fail(`${key} must be a boolean`);
  return v;
}

export function readOptionalBoolean(o: JsonRecord, key: string): boolean | undefined {
  if (o[key] === undefined) return undefined;
  return readBoolean(o, key);
}

export function readEnum<T extends string>(o: JsonRecord, key: string, values: readonly T[]): T {
  const v = o[key];
  if (typeof v !== 'string' || !(values as readonly string[]).includes(v)) fail(`${key} must be one of ${values.join(', ')}`);
  return v as T;
}

export function readOptionalEnum<T extends string>(o: JsonRecord, key: string, values: readonly T[]): T | undefined {
  if (o[key] === undefined) return undefined;
  return readEnum(o, key, values);
}

export function rejectUnknownKeys(o: JsonRecord, allowed: readonly string[], what = 'body'): void {
  for (const k of Object.keys(o)) {
    if (!allowed.includes(k)) fail(`${what} has unknown field ${JSON.stringify(k).slice(0, 64)}`);
  }
}

export function isSafeNonNegInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
}

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export function isUuid(v: unknown): v is string {
  return typeof v === 'string' && UUID_RE.test(v);
}

export const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const INSTALLATION_ID_RE = /^[A-Za-z0-9._:-]{8,128}$/;

/**
 * RFC 3339 timestamp with an explicit timezone (`Z` or `±hh:mm`). Dates without a
 * timezone are rejected so UTC accounting windows can never drift.
 */
const RFC3339_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/i;
export function parseRfc3339(v: string): number | null {
  const m = RFC3339_RE.exec(v);
  if (!m) return null;
  const ms = Date.parse(v);
  return Number.isFinite(ms) ? ms : null;
}

export function toIso(ms: number): string {
  return new Date(ms).toISOString();
}

export function toIsoOrNull(ms: number | null | undefined): string | null {
  return ms === null || ms === undefined ? null : new Date(ms).toISOString();
}

/** Parse a JSON buffer into `unknown`; invalid JSON -> CcdError(invalid_json). */
export function parseJsonBody(buf: Buffer | string): unknown {
  const text = typeof buf === 'string' ? buf : buf.toString('utf8');
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new CcdError('invalid_json', 'request body is not valid JSON');
  }
}
