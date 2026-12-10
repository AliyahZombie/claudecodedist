/** Antigravity 2.39.0 telemetry: edit known device fields, preserve all other data. */
import { release } from 'node:os';
import { gunzipSync } from 'node:zlib';
import { CcdError, isRecord } from '@ccdist/shared';
import { gatewayArch, gatewayOs } from './headers.js';
import { MAX_TELEMETRY_BYTES, type TelemetryContext } from './telemetry.js';

/** Actual device attributes only: versions, sessions, consent, experiments and content are not device identifiers. */
function deviceValue(key: string, value: string, ctx: TelemetryContext): string | null {
  if (!value) return value;
  const k = key.replace(/_/g, '').toLowerCase();
  const cfg = ctx.profile.telemetryNormalization;
  if (['os', 'operatingsystem', 'ostype'].includes(k)) return cfg.os === 'gateway' ? gatewayOs() : cfg.os === 'none' ? value : cfg.os;
  if (['arch', 'architecture', 'hardware', 'cpuarchitecture'].includes(k)) return cfg.arch === 'gateway' ? gatewayArch() : cfg.arch === 'none' ? value : cfg.arch;
  if (['osversion', 'osmajorversion', 'osfullversion'].includes(k)) return cfg.os === 'gateway' ? release() : value;
  if (['machineid', 'deviceid', 'devicefingerprint', 'installationid', 'antigravityideinstallationid', 'hostidentifier', 'hostname', 'computername', 'machinename'].includes(k)) return ctx.deviceId;
  if (cfg.removeLocalPaths && ['cwd', 'workingdirectory', 'homedir', 'homedirectory', 'extensionpath', 'executablepath', 'installpath', 'configdir', 'configdirectory'].includes(k)) return null;
  return value;
}

function decode(input: Buffer, encoding: string | undefined): Buffer {
  if (input.length > MAX_TELEMETRY_BYTES) throw new CcdError('payload_too_large', 'telemetry body exceeds limit');
  if (!encoding || encoding.toLowerCase() === 'identity') return input;
  if (encoding.toLowerCase() !== 'gzip') throw new CcdError('unsupported_media_type', 'unsupported telemetry content encoding');
  try { return gunzipSync(input, { maxOutputLength: MAX_TELEMETRY_BYTES }); }
  catch (e) {
    throw new CcdError((e as NodeJS.ErrnoException).code === 'ERR_BUFFER_TOO_LARGE' ? 'payload_too_large' : 'validation_failed', 'invalid or oversized compressed telemetry body');
  }
}

interface Field { number: number; wire: number; raw: Buffer; value: Buffer }
function invalid(): never { throw new CcdError('validation_failed', 'invalid telemetry protobuf'); }
function varint(b: Buffer, start: number): { value: bigint; end: number } {
  let value = 0n;
  for (let i = 0; i < 10 && start + i < b.length; i++) {
    const byte = b[start + i]!;
    if (i === 9 && byte > 1) invalid();
    value |= BigInt(byte & 127) << BigInt(i * 7);
    if (!(byte & 128)) return { value, end: start + i + 1 };
  }
  return invalid();
}
function encode(value: number): Buffer {
  const bytes: number[] = [];
  do { const byte = value % 128; value = Math.floor(value / 128); bytes.push(byte | (value ? 128 : 0)); } while (value);
  return Buffer.from(bytes);
}
function fields(b: Buffer, depth = 0): Field[] {
  if (depth > 32) invalid();
  const out: Field[] = [];
  let pos = 0;
  // Unknown groups are retained verbatim as well as ordinary unknown fields.
  function skipGroup(number: number, nesting: number): void {
    if (nesting > 32) invalid();
    while (pos < b.length) {
      const tag = varint(b, pos); pos = tag.end;
      const n = Number(tag.value >> 3n), w = Number(tag.value & 7n);
      if (!n || n > 0x1fffffff) invalid();
      if (w === 4) { if (n !== number) invalid(); return; }
      skip(n, w, nesting);
    }
    invalid();
  }
  function skip(number: number, wire: number, nesting: number): number {
    let valueStart = pos;
    if (wire === 0) pos = varint(b, pos).end;
    else if (wire === 1) pos += 8;
    else if (wire === 2) {
      const length = varint(b, pos); valueStart = length.end;
      if (length.value > BigInt(b.length - valueStart)) invalid();
      pos = valueStart + Number(length.value);
    } else if (wire === 3) skipGroup(number, nesting + 1);
    else if (wire === 5) pos += 4;
    else invalid();
    if (pos > b.length) invalid();
    return valueStart;
  }
  while (pos < b.length) {
    if (out.length >= 100_000) throw new CcdError('payload_too_large', 'telemetry protobuf field limit exceeded');
    const start = pos, tag = varint(b, pos); pos = tag.end;
    const number = Number(tag.value >> 3n), wire = Number(tag.value & 7n);
    if (!number || number > 0x1fffffff) invalid();
    const valueStart = skip(number, wire, depth);
    out.push({ number, wire, raw: b.subarray(start, pos), value: b.subarray(valueStart, pos) });
  }
  return out;
}
function replace(f: Field, value: Buffer): Buffer {
  return value.equals(f.value) ? f.raw : Buffer.concat([encode(f.number * 8 + 2), encode(value.length), value]);
}
function edit(b: Buffer, fn: (f: Field) => Buffer | null): Buffer {
  return Buffer.concat(fields(b).map(fn).filter((v): v is Buffer => v !== null));
}
function text(f: Field, key: string, ctx: TelemetryContext): Buffer | null {
  if (f.wire !== 2) return f.raw;
  const value = deviceValue(key, f.value.toString('utf8'), ctx);
  return value === null ? null : replace(f, Buffer.from(value));
}

/** LogRequest(3) -> LogEvent(6) -> JetskiTelemetryExtension, verified from native descriptors. */
function normalizePlayLog(b: Buffer, ctx: TelemetryContext): Buffer {
  const root = fields(b);
  const source = root.find((f) => f.number === 2 && f.wire === 0);
  // 2747 is the Jetski event source. Other sources (e.g. Clearcut's own metrics)
  // have different extension schemas and must remain byte-for-byte intact.
  if (!source || varint(source.value, 0).value !== 2747n) return b;
  return Buffer.concat(root.map((f) => f.number === 3 && f.wire === 2
    ? replace(f, edit(f.value, (event) => event.number === 6 && event.wire === 2 ? replace(event, extension(event.value, ctx)) : event.raw))
    : f.raw));
}
function extension(b: Buffer, ctx: TelemetryContext): Buffer {
  return edit(b, (f) => {
    const key = ({ 18: 'os', 19: 'arch', 34: 'hostIdentifier' } as Record<number, string>)[f.number];
    if (key) return text(f, key, ctx);
    if (f.number === 6 && f.wire === 2) return replace(f, edit(f.value, (analytics) => {
      if (analytics.number === 2 && analytics.wire === 2) {
        const entries = fields(analytics.value);
        const keyField = entries.find((e) => e.number === 1 && e.wire === 2);
        if (!keyField) return analytics.raw;
        const key = keyField.value.toString('utf8');
        const rewritten = entries.map((e) => e.number === 2 ? text(e, key, ctx) : e.raw);
        if (rewritten.some((e) => e === null)) return null; // only a named local path property
        return replace(analytics, Buffer.concat(rewritten as Buffer[]));
      }
      if (analytics.number === 4 && analytics.wire === 2) return replace(analytics, runtime(analytics.value, ctx));
      return analytics.raw;
    }));
    return f.raw;
  });
}
function runtime(b: Buffer, ctx: TelemetryContext): Buffer {
  return edit(b, (f) => {
    if (f.number === 5) return text(f, 'os', ctx);
    // RuntimeEnvironment.binary is a device path only when it is an absolute path.
    if (f.number === 2 && f.wire === 2 && ctx.profile.telemetryNormalization.removeLocalPaths && /^(?:\/|[A-Za-z]:\\)/.test(f.value.toString('utf8'))) return null;
    return f.raw;
  });
}

/** Only metadata describes the device; trajectory steps may contain arbitrary user content. */
function normalizeTrajectory(b: Buffer, ctx: TelemetryContext): Buffer {
  let value: unknown;
  try { value = JSON.parse(b.toString('utf8')); } catch { throw new CcdError('invalid_json', 'telemetry body is not valid JSON'); }
  if (!isRecord(value)) throw new CcdError('validation_failed', 'trajectory telemetry must be a JSON object');
  if (!isRecord(value['metadata'])) return b;
  const metadata = value['metadata'];
  let changed = false;
  const normalize = (record: Record<string, unknown>) => {
    for (const [key, raw] of Object.entries(record)) {
      if (typeof raw !== 'string') continue;
      const normalized = deviceValue(key, raw, ctx);
      if (normalized === raw) continue;
      if (normalized === null) delete record[key]; else record[key] = normalized;
      changed = true;
    }
  };
  normalize(metadata);
  for (const key of ['runtimeEnvironment', 'runtime_environment']) {
    if (isRecord(metadata[key])) normalize(metadata[key]);
  }
  return changed ? Buffer.from(JSON.stringify(value)) : b;
}

export function normalizeAntigravityTelemetry(input: Buffer, encoding: string | undefined, kind: 'play_log' | 'trajectory', ctx: TelemetryContext): Buffer {
  const body = decode(input, encoding);
  const output = kind === 'play_log' ? normalizePlayLog(body, ctx) : normalizeTrajectory(body, ctx);
  if (output.length > MAX_TELEMETRY_BYTES) throw new CcdError('payload_too_large', 'normalized telemetry body exceeds limit');
  return output;
}
