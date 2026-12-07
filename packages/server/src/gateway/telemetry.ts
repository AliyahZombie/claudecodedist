/** Bounded decoding and field-aware client feature normalization for CC telemetry. */
import { gunzipSync } from 'node:zlib';
import { CcdError, isRecord, type AccountContext, type EgressProfile } from '@ccdist/shared';
import { GATEWAY_VERSION } from './headers.js';

export const MAX_TELEMETRY_BYTES = 2 * 1024 * 1024;
const LOCAL_KEYS = /^(hostname|host_name|host_id|computer_name|machine_name|machine_id|machineid|cwd|working_directory|home|home_dir|home_directory|path|file_path|absolute_path|config_directory|config_dir|install_path|executable_path|process_id|pid|username|user_name|mac_address|serial_number|cpu_id|network_id)$/i;
const ENV_KEYS: Record<string, keyof EgressProfile['telemetryNormalization']> = {
  os: 'os', operating_system: 'os', arch: 'arch', architecture: 'arch', platform: 'platform', platform_raw: 'platform',
  runtime: 'runtime', runtime_name: 'runtime', runtime_version: 'runtime', node_version: 'runtime', runtimes: 'runtime', package_managers: 'runtime', cli_version: 'cliVersion', appversion: 'cliVersion', version_base: 'cliVersion', build_time: 'cliVersion',
  version: 'cliVersion', terminal: 'terminal', terminal_type: 'terminal', shell: 'terminal',
};

export interface TelemetryContext {
  profile: EgressProfile;
  deviceId: string;
  userId: string;
  account: AccountContext;
  mapSessionId: (original: string) => string;
}

/** Decompress, validate and normalize an event batch or an eval SDK JSON body. */
export function normalizeTelemetryBody(input: Buffer, contentEncoding: string | undefined, kind: 'events' | 'eval', ctx: TelemetryContext): Buffer {
  if (input.length > MAX_TELEMETRY_BYTES) throw new CcdError('payload_too_large', 'telemetry body exceeds limit');
  let decoded = input;
  if (contentEncoding) {
    if (contentEncoding.toLowerCase() !== 'gzip') throw new CcdError('unsupported_media_type', 'unsupported telemetry content encoding');
    try {
      decoded = gunzipSync(input, { maxOutputLength: MAX_TELEMETRY_BYTES });
    } catch (e) {
      const code = input.length >= MAX_TELEMETRY_BYTES || (typeof e === 'object' && e !== null && 'code' in e && e.code === 'ERR_BUFFER_TOO_LARGE') ? 'payload_too_large' : 'invalid_json';
      throw new CcdError(code, 'invalid or oversized compressed telemetry body');
    }
    if (decoded.length > MAX_TELEMETRY_BYTES) throw new CcdError('payload_too_large', 'telemetry body exceeds limit');
  }
  let parsed: unknown;
  try { parsed = JSON.parse(decoded.toString('utf8')) as unknown; }
  catch { throw new CcdError('invalid_json', 'telemetry body is not valid JSON'); }
  if (!isRecord(parsed)) throw new CcdError('validation_failed', 'telemetry body must be a JSON object');
  if (kind === 'events' && (!Array.isArray(parsed['events']) || parsed['events'].length > 1000 || parsed['events'].some((e) => !isRecord(e)))) {
    throw new CcdError('validation_failed', 'telemetry events must be an array of objects');
  }
  const normalized = normalizeValue(parsed, ctx, 0);
  if (kind === 'eval' && isRecord(normalized) && isRecord(normalized['attributes']) && 'id' in normalized['attributes']) normalized['attributes']['id'] = ctx.userId;
  return Buffer.from(JSON.stringify(normalized), 'utf8');
}

function normalizeValue(value: unknown, ctx: TelemetryContext, depth: number): unknown {
  if (depth > 32) throw new CcdError('validation_failed', 'telemetry nesting limit exceeded');
  if (Array.isArray(value)) return value.map((v) => normalizeValue(v, ctx, depth + 1));
  if (!isRecord(value)) return value;
  const out: Record<string, unknown> = {};
  const cfg = ctx.profile.telemetryNormalization;
  for (const [key, raw] of Object.entries(value)) {
    const lower = key.toLowerCase();
    if (/^(linux_distro_id|linux_distro_version|linux_kernel|url)$/.test(lower) || LOCAL_KEYS.test(key)) continue;
    if (cfg.removeLocalPaths && typeof raw === 'string' && isLocalPath(raw)) continue;
    if (['device_id', 'deviceid'].includes(lower)) { out[key] = ctx.deviceId; continue; }
    if (['user_id', 'userid'].includes(lower)) { out[key] = ctx.userId; continue; }
    if (lower === 'account_uuid' || lower === 'account_id') { out[key] = ctx.account.account_uuid ?? ''; continue; }
    if (lower === 'organization_uuid' || lower === 'organization_id') { out[key] = ctx.account.organization_uuid ?? ''; continue; }
    if (lower === 'organizationuuid') { out[key] = ctx.account.organization_uuid ?? ''; continue; }
    if (lower === 'accountuuid') { out[key] = ctx.account.account_uuid ?? ''; continue; }
    if (lower === 'ratelimittier') { out[key] = ctx.account.rate_limit_tier ?? 'unknown'; continue; }
    if (lower === 'session_id' || lower === 'sessionid') { out[key] = typeof raw === 'string' ? ctx.mapSessionId(raw) : ''; continue; }
    if (typeof raw === 'string' && (lower === 'process' || lower === 'additional_metadata')) {
      try { out[key] = JSON.stringify(normalizeValue(JSON.parse(raw) as unknown, ctx, depth + 1)); }
      catch { if (!cfg.removeLocalPaths || !/(?:\/home\/|\/Users\/|\\Users\\|[A-Za-z]:\\)/.test(raw)) out[key] = raw; }
      continue;
    }
    const envKey = ENV_KEYS[lower];
    if (envKey) {
      const configured = cfg[envKey];
      out[key] = configured === 'gateway' ? (envKey === 'os' ? gatewayOs() : envKey === 'arch' ? gatewayArch() : envKey === 'platform' ? 'ccdist' : envKey === 'cliVersion' ? GATEWAY_VERSION : 'unknown') : configured === 'none' ? 'unknown' : configured;
      continue;
    }
    out[key] = normalizeValue(raw, ctx, depth + 1);
  }
  return out;
}

function isLocalPath(s: string): boolean {
  return s.length < 2048 && (/^(?:\/|~\/|\.\.?[\\/]|[A-Za-z]:\\)/.test(s) || /(?:^|\s)(?:\/home\/|\/Users\/|\\Users\\)[^\s]*/.test(s));
}
function gatewayOs(): string { return process.platform === 'darwin' ? 'MacOS' : process.platform === 'win32' ? 'Windows' : 'Linux'; }
function gatewayArch(): string { return process.arch === 'ia32' ? 'x32' : process.arch; }
