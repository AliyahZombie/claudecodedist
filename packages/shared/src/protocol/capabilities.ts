/** Upstream account capabilities and the versioned egress (normalization) profile. */
import { CcdError } from '../errors.js';
import { isRecord, type JsonRecord } from '../validation.js';
import type { UpstreamProvider } from '../contracts.js';

export interface Capabilities {
  messages: boolean;
  nativeProfile: boolean;
  remoteSettings: boolean;
  policyLimits: boolean;
  mcpCatalog: boolean;
  mcpProxy: boolean;
  nativeStoredLogin: boolean;
  /** CC auxiliary account helpers: feature flags, CLI bootstrap, penguin mode, server URLs */
  ccAuxiliary: boolean;
}

export const CAPABILITY_KEYS: readonly (keyof Capabilities)[] = [
  'messages',
  'nativeProfile',
  'remoteSettings',
  'policyLimits',
  'mcpCatalog',
  'mcpProxy',
  'nativeStoredLogin',
  'ccAuxiliary',
];

/**
 * OAuth accounts may proxy the account endpoints. `nativeStoredLogin` stays false
 * until a CLI version passes the isolated stored-login acceptance run.
 */
export const DEFAULT_OAUTH_CAPABILITIES: Capabilities = {
  messages: true,
  nativeProfile: true,
  remoteSettings: true,
  policyLimits: true,
  mcpCatalog: true,
  mcpProxy: true,
  nativeStoredLogin: false,
  ccAuxiliary: true,
};

/**
 * An API key only provides inference; it cannot claim subscription/account
 * features. `ccAuxiliary` may be enabled for API key accounts: auxiliary routes
 * use the `mirror` auth policy, which never sends an API key off the inference API.
 */
export const DEFAULT_API_KEY_CAPABILITIES: Capabilities = {
  messages: true,
  nativeProfile: false,
  remoteSettings: false,
  policyLimits: false,
  mcpCatalog: false,
  mcpProxy: false,
  nativeStoredLogin: false,
  ccAuxiliary: false,
};

export const API_KEY_FORBIDDEN_CAPABILITIES: readonly (keyof Capabilities)[] = [
  'nativeProfile',
  'remoteSettings',
  'policyLimits',
  'mcpCatalog',
  'mcpProxy',
  'nativeStoredLogin',
];

export const DEFAULT_AGY_CAPABILITIES: Capabilities = {
  ...DEFAULT_API_KEY_CAPABILITIES, nativeProfile: true,
};

export function parseCapabilities(v: unknown, authType: 'oauth' | 'api_key', provider: UpstreamProvider = 'anthropic'): Capabilities {
  if (provider === 'antigravity' && authType !== 'oauth') throw new CcdError('validation_failed', 'Antigravity requires a Google OAuth account');
  const base = provider === 'antigravity' ? DEFAULT_AGY_CAPABILITIES : authType === 'oauth' ? DEFAULT_OAUTH_CAPABILITIES : DEFAULT_API_KEY_CAPABILITIES;
  if (v === undefined || v === null) return { ...base };
  if (!isRecord(v)) throw new CcdError('validation_failed', 'capabilities must be an object');
  const out: Capabilities = { ...base };
  for (const [k, val] of Object.entries(v)) {
    if (!(CAPABILITY_KEYS as readonly string[]).includes(k)) throw new CcdError('validation_failed', `unknown capability ${k}`);
    if (typeof val !== 'boolean') throw new CcdError('validation_failed', `capability ${k} must be boolean`);
    out[k as keyof Capabilities] = val;
  }
  if (provider === 'antigravity' && CAPABILITY_KEYS.some((k) => k !== 'messages' && k !== 'nativeProfile' && out[k])) {
    throw new CcdError('validation_failed', 'Antigravity only supports messages and nativeProfile capabilities');
  }
  if (authType === 'api_key') {
    for (const k of API_KEY_FORBIDDEN_CAPABILITIES) {
      if (out[k]) throw new CcdError('validation_failed', `api_key accounts cannot declare capability ${k}`);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Egress profile
// ---------------------------------------------------------------------------

export interface EgressProfile {
  id: string;
  version: number;
  mode: 'passthrough' | 'normalize';
  headers: {
    sdkIdentity: 'preserve' | 'gateway';
    /** optional service-owned x-app value (only with an agreed endpoint contract) */
    appIdentity?: string;
    anthropicVersion?: string;
    betaAllowlist?: string[];
    betaRequired?: string[];
    requestClass: 'preserve' | 'drop';
    correlation: 'preserve' | 'pseudonymize';
  };
  body: {
    metadataIdentity: 'preserve' | 'service_owned';
    billingHeader: 'preserve' | 'reject_if_rewrite_needed' | 'rewrite_authorized';
    malformedUserId: 'preserve' | 'reject';
    /** force byte-for-byte body passthrough regardless of other body settings */
    forceBytePassthrough?: boolean;
  };
  telemetryNormalization: {
    os: string;
    arch: string;
    platform: string;
    runtime: string;
    cliVersion: string;
    terminal: string;
    removeLocalPaths: boolean;
  };
  /**
   * Managed telemetry routes: normalize structured client features and send them,
   * relay explicitly, or answer locally without sending.
   */
  telemetry: 'normalize' | 'forward' | 'sink_200';
}

export const DEFAULT_EGRESS_PROFILE: EgressProfile = {
  id: 'default',
  version: 1,
  mode: 'passthrough',
  headers: { sdkIdentity: 'preserve', requestClass: 'preserve', correlation: 'preserve' },
  body: { metadataIdentity: 'preserve', billingHeader: 'preserve', malformedUserId: 'preserve' },
  telemetry: 'normalize',
  telemetryNormalization: { os: 'gateway', arch: 'gateway', platform: 'gateway', runtime: 'node', cliVersion: 'gateway', terminal: 'none', removeLocalPaths: true },
};

const HEADER_TOKEN_RE = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;
const VALUE_RE = /^[\x21-\x7e]([\x20-\x7e]{0,126}[\x21-\x7e])?$/;

function pickEnum<T extends string>(o: JsonRecord, key: string, values: readonly T[], dflt: T, path: string): T {
  const v = o[key];
  if (v === undefined) return dflt;
  if (typeof v !== 'string' || !(values as readonly string[]).includes(v)) {
    throw new CcdError('validation_failed', `${path}.${key} must be one of ${values.join('|')}`);
  }
  return v as T;
}

function pickTokenList(o: JsonRecord, key: string, path: string): string[] | undefined {
  const v = o[key];
  if (v === undefined) return undefined;
  if (!Array.isArray(v) || v.length > 64) throw new CcdError('validation_failed', `${path}.${key} must be an array (<=64)`);
  return v.map((x) => {
    if (typeof x !== 'string' || !HEADER_TOKEN_RE.test(x)) throw new CcdError('validation_failed', `${path}.${key} has an invalid token`);
    return x;
  });
}

function checkKeys(o: JsonRecord, allowed: string[], path: string): void {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) throw new CcdError('validation_failed', `${path} has unknown field ${k}`);
}

/**
 * Validate an egress profile. Profiles are pure policy data: there are no free-form
 * header templates, so a profile can never reference secrets.
 *
 * `billingHeader: rewrite_authorized` is rejected: no verified, provider-agreed
 * billing transformation plugin exists, so that configuration must fail closed.
 */
export function parseEgressProfile(v: unknown): EgressProfile {
  if (v === undefined || v === null) return structuredClone(DEFAULT_EGRESS_PROFILE);
  if (!isRecord(v)) throw new CcdError('validation_failed', 'egress_profile must be an object');
  checkKeys(v, ['id', 'version', 'mode', 'headers', 'body', 'telemetry', 'telemetryNormalization'], 'egress_profile');
  const id = v['id'] === undefined ? 'custom' : v['id'];
  if (typeof id !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(id)) throw new CcdError('validation_failed', 'egress_profile.id invalid');
  const version = v['version'] === undefined ? 1 : v['version'];
  if (typeof version !== 'number' || !Number.isSafeInteger(version) || version < 1) {
    throw new CcdError('validation_failed', 'egress_profile.version must be a positive integer');
  }
  const mode = pickEnum(v, 'mode', ['passthrough', 'normalize'] as const, 'passthrough', 'egress_profile');
  const h = v['headers'] === undefined ? {} : v['headers'];
  const b = v['body'] === undefined ? {} : v['body'];
  if (!isRecord(h) || !isRecord(b)) throw new CcdError('validation_failed', 'egress_profile.headers/body must be objects');
  checkKeys(h, ['sdkIdentity', 'appIdentity', 'anthropicVersion', 'betaAllowlist', 'betaRequired', 'requestClass', 'correlation'], 'egress_profile.headers');
  checkKeys(b, ['metadataIdentity', 'billingHeader', 'malformedUserId', 'forceBytePassthrough'], 'egress_profile.body');

  const headers: EgressProfile['headers'] = {
    sdkIdentity: pickEnum(h, 'sdkIdentity', ['preserve', 'gateway'] as const, 'preserve', 'egress_profile.headers'),
    requestClass: pickEnum(h, 'requestClass', ['preserve', 'drop'] as const, 'preserve', 'egress_profile.headers'),
    correlation: pickEnum(h, 'correlation', ['preserve', 'pseudonymize'] as const, 'preserve', 'egress_profile.headers'),
  };
  for (const key of ['appIdentity', 'anthropicVersion'] as const) {
    const val = h[key];
    if (val !== undefined) {
      if (typeof val !== 'string' || !VALUE_RE.test(val)) throw new CcdError('validation_failed', `egress_profile.headers.${key} invalid`);
      headers[key] = val;
    }
  }
  const allow = pickTokenList(h, 'betaAllowlist', 'egress_profile.headers');
  if (allow) headers.betaAllowlist = allow;
  const req = pickTokenList(h, 'betaRequired', 'egress_profile.headers');
  if (req) headers.betaRequired = req;

  const body: EgressProfile['body'] = {
    metadataIdentity: pickEnum(b, 'metadataIdentity', ['preserve', 'service_owned'] as const, 'preserve', 'egress_profile.body'),
    billingHeader: pickEnum(b, 'billingHeader', ['preserve', 'reject_if_rewrite_needed', 'rewrite_authorized'] as const, 'preserve', 'egress_profile.body'),
    malformedUserId: pickEnum(b, 'malformedUserId', ['preserve', 'reject'] as const, 'preserve', 'egress_profile.body'),
  };
  if (b['forceBytePassthrough'] !== undefined) {
    if (typeof b['forceBytePassthrough'] !== 'boolean') throw new CcdError('validation_failed', 'forceBytePassthrough must be boolean');
    body.forceBytePassthrough = b['forceBytePassthrough'];
  }
  if (body.billingHeader === 'rewrite_authorized') {
    throw new CcdError('validation_failed', 'billingHeader=rewrite_authorized requires a verified, provider-agreed transformation plugin; none is installed');
  }
  if (headers.betaAllowlist && headers.betaRequired) {
    for (const r of headers.betaRequired) {
      if (!headers.betaAllowlist.includes(r)) throw new CcdError('validation_failed', `betaRequired token ${r} is not in betaAllowlist`);
    }
  }
  const telemetry = pickEnum(v, 'telemetry', ['normalize', 'forward', 'sink_200'] as const, DEFAULT_EGRESS_PROFILE.telemetry, 'egress_profile');
  const tn = v['telemetryNormalization'] === undefined ? {} : v['telemetryNormalization'];
  if (!isRecord(tn)) throw new CcdError('validation_failed', 'egress_profile.telemetryNormalization must be an object');
  checkKeys(tn, ['os', 'arch', 'platform', 'runtime', 'cliVersion', 'terminal', 'removeLocalPaths'], 'egress_profile.telemetryNormalization');
  const telemetryNormalization = { ...DEFAULT_EGRESS_PROFILE.telemetryNormalization };
  for (const key of ['os', 'arch', 'platform', 'runtime', 'cliVersion', 'terminal'] as const) {
    if (tn[key] !== undefined) {
      if (typeof tn[key] !== 'string' || !VALUE_RE.test(tn[key] as string)) throw new CcdError('validation_failed', `egress_profile.telemetryNormalization.${key} invalid`);
      telemetryNormalization[key] = tn[key] as string;
    }
  }
  if (tn['removeLocalPaths'] !== undefined) {
    if (typeof tn['removeLocalPaths'] !== 'boolean') throw new CcdError('validation_failed', 'telemetryNormalization.removeLocalPaths must be boolean');
    telemetryNormalization.removeLocalPaths = tn['removeLocalPaths'];
  }
  return { id, version, mode, headers, body, telemetry, telemetryNormalization };
}
