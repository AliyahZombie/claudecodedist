/**
 * Header pipeline (architecture §9.1). Transport/security stripping and auth
 * replacement always run; `normalize` policies only apply explicit, field-level
 * profile settings. The client's gateway bearer is never forwarded upstream.
 */
import { CcdError, type EgressProfile } from '@ccdist/shared';

export const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'http2-settings']);

/** Never forwarded upstream regardless of mode. */
const ALWAYS_DROP = new Set([
  'host',
  'content-length',
  'authorization',
  'x-api-key',
  'cookie',
  'cookie2',
  'forwarded',
  'x-real-ip',
  'via',
  'accept-encoding',
  'expect',
  'origin',
  'referer',
]);
const DROP_PREFIXES = ['x-forwarded-', 'proxy-', 'x-ccdist-'];
const SIGNATURE_HEADERS = new Set(['content-md5', 'digest', 'content-digest', 'signature', 'signature-input', 'repr-digest']);

export const GATEWAY_VERSION = '0.1.0';

export function gatewayOs(): string {
  switch (process.platform) {
    case 'linux':
      return 'Linux';
    case 'darwin':
      return 'MacOS';
    case 'win32':
      return 'Windows';
    default:
      return `Other:${process.platform}`;
  }
}

export function gatewayArch(): string {
  switch (process.arch) {
    case 'x64':
      return 'x64';
    case 'arm64':
      return 'arm64';
    case 'ia32':
      return 'x32';
    default:
      return `other:${process.arch}`;
  }
}

export type HeaderPair = [string, string];

export interface HeaderPipelineInput {
  rawHeaders: readonly string[];
  profile: EgressProfile;
  /** upstream auth headers produced by the adapter for this account/host */
  authHeaders: HeaderPair[];
  /** Protocol requirements accompanying gateway-injected credentials; survive normalization. */
  requiredBetas?: readonly string[];
  hostHeader: string;
  bodyModified: boolean;
  maxStainlessTimeoutSec: number;
  /** attempt UUID for correlation pseudonymization */
  attemptId: string;
  /** stable session-id mapper (null when header/body consistency cannot be kept) */
  mapClaudeSessionId: ((orig: string) => string) | null;
}

export interface HeaderPipelineResult {
  headers: HeaderPair[];
  clientRequestId: string | null;
  unknownClaudeHeaders: string[];
}

export function toPairs(raw: readonly string[]): HeaderPair[] {
  const out: HeaderPair[] = [];
  for (let i = 0; i + 1 < raw.length; i += 2) out.push([raw[i] as string, raw[i + 1] as string]);
  return out;
}

export function hasSignatureHeaders(raw: readonly string[]): boolean {
  return toPairs(raw).some(([n]) => SIGNATURE_HEADERS.has(n.toLowerCase()));
}

const KNOWN_CLAUDE_HEADERS = new Set([
  'x-claude-code-session-id',
  'x-claude-code-prompt-id',
  'x-claude-code-request-class',
  'x-claude-code-sandy-plover',
]);

/** Validate request transport framing (TE/CL ambiguity, trailers, upgrades). */
export function checkRequestFraming(raw: readonly string[]): void {
  const names = toPairs(raw).map(([n]) => n.toLowerCase());
  const has = (n: string) => names.includes(n);
  if (has('transfer-encoding') && has('content-length')) throw new CcdError('bad_request', 'ambiguous Transfer-Encoding and Content-Length');
  if (has('trailer')) throw new CcdError('bad_request', 'request trailers are not supported');
  if (has('upgrade')) throw new CcdError('bad_request', 'protocol upgrades are not supported');
  if (names.filter((n) => n === 'content-length').length > 1) throw new CcdError('bad_request', 'duplicate Content-Length');
}

export function buildUpstreamHeaders(input: HeaderPipelineInput): HeaderPipelineResult {
  const pairs = toPairs(input.rawHeaders);
  const nominated = new Set<string>();
  for (const [n, v] of pairs) {
    if (n.toLowerCase() === 'connection') for (const t of v.split(',')) nominated.add(t.trim().toLowerCase());
  }
  const p = input.profile;
  const normalize = p.mode === 'normalize';
  let clientRequestId: string | null = null;
  const unknownClaude: string[] = [];
  let out: HeaderPair[] = [];

  for (const [name, value] of pairs) {
    const lc = name.toLowerCase();
    if (HOP_BY_HOP.has(lc) || nominated.has(lc) || ALWAYS_DROP.has(lc)) continue;
    if (input.bodyModified && (lc === 'content-encoding' || SIGNATURE_HEADERS.has(lc))) continue;
    if (DROP_PREFIXES.some((pre) => lc.startsWith(pre))) continue;
    if (input.bodyModified && SIGNATURE_HEADERS.has(lc)) continue;
    if (value.length > 8192) continue;

    if (lc === 'x-client-request-id') clientRequestId = value.slice(0, 256);
    if (lc.startsWith('x-claude-code-') && !KNOWN_CLAUDE_HEADERS.has(lc)) unknownClaude.push(lc);

    if (lc === 'x-stainless-timeout') {
      if (!/^\d{1,7}(\.\d{1,3})?$/.test(value)) continue;
      if (normalize) {
        const v = Math.min(Number(value), input.maxStainlessTimeoutSec);
        out.push([name, String(v)]);
        continue;
      }
    }
    if (lc === 'x-stainless-retry-count' && !/^\d{1,3}$/.test(value)) continue;

    if (normalize) {
      if (lc === 'anthropic-dangerous-direct-browser-access') continue; // gateway is not a browser
      if (p.headers.requestClass === 'drop' && (lc === 'x-claude-code-request-class' || lc === 'x-claude-1p-request-class')) continue;
      if (p.headers.correlation === 'pseudonymize') {
        if (lc === 'x-client-request-id') {
          out.push([name, input.attemptId]);
          continue;
        }
        if (lc === 'x-claude-code-session-id' && input.mapClaudeSessionId) {
          out.push([name, input.mapClaudeSessionId(value)]);
          continue;
        }
      }
    }
    out.push([name, value]);
  }

  if (normalize) {
    const set = (n: string, v: string | null) => {
      out = out.filter(([k]) => k.toLowerCase() !== n);
      if (v !== null) out.push([n, v]);
    };
    if (p.headers.sdkIdentity === 'gateway') {
      // real gateway identity: never a forged CLI/OS/device version
      set('user-agent', `ccdist-gateway/${GATEWAY_VERSION}`);
      set('x-stainless-lang', 'js');
      set('x-stainless-os', gatewayOs());
      set('x-stainless-arch', gatewayArch());
      set('x-stainless-runtime', 'node');
      set('x-stainless-runtime-version', process.version);
      set('x-stainless-package-version', null);
    }
    if (p.headers.appIdentity) set('x-app', p.headers.appIdentity);
    if (p.headers.anthropicVersion) set('anthropic-version', p.headers.anthropicVersion);
    if (p.headers.betaAllowlist || p.headers.betaRequired) {
      const tokens: string[] = [];
      for (const [k, v] of out) if (k.toLowerCase() === 'anthropic-beta') for (const t of v.split(',')) if (t.trim()) tokens.push(t.trim());
      let kept = p.headers.betaAllowlist ? tokens.filter((t) => (p.headers.betaAllowlist as string[]).includes(t)) : tokens;
      for (const r of p.headers.betaRequired ?? []) if (!kept.includes(r)) kept.push(r);
      kept = [...new Set(kept)];
      set('anthropic-beta', kept.length > 0 ? kept.join(',') : null);
    }
  }

  if (input.requiredBetas?.length) {
    const betas = out.filter(([n]) => n.toLowerCase() === 'anthropic-beta').flatMap(([, v]) => v.split(',').map((v) => v.trim()).filter(Boolean));
    out = out.filter(([n]) => n.toLowerCase() !== 'anthropic-beta');
    out.push(['anthropic-beta', [...new Set([...betas, ...input.requiredBetas])].join(',')]);
  }
  out.push(['host', input.hostHeader]);
  out.push(['accept-encoding', 'identity']);
  for (const h of input.authHeaders) out.push(h);
  return { headers: out, clientRequestId, unknownClaudeHeaders: unknownClaude };
}

const RESPONSE_ALLOW = new Set([
  'content-type',
  'content-encoding',
  'content-length',
  'content-language',
  'retry-after',
  'request-id',
  'x-request-id',
  'x-should-retry',
  'cache-control',
  'etag',
  'last-modified',
  'vary',
  'date',
  'expires',
  'mcp-session-id',
  'mcp-protocol-version',
]);
const RESPONSE_ALLOW_PREFIXES = ['anthropic-', 'x-ratelimit-', 'ratelimit-'];

/** Filter upstream response headers into a flat [k, v, k, v...] list. */
export function filterResponseHeaders(raw: readonly string[], isSse: boolean): string[] {
  const out: string[] = [];
  const nominated = new Set<string>();
  for (const [n, v] of toPairs(raw)) if (n.toLowerCase() === 'connection') for (const t of v.split(',')) nominated.add(t.trim().toLowerCase());
  for (const [n, v] of toPairs(raw)) {
    const lc = n.toLowerCase();
    if (HOP_BY_HOP.has(lc) || nominated.has(lc)) continue;
    if (!RESPONSE_ALLOW.has(lc) && !RESPONSE_ALLOW_PREFIXES.some((p) => lc.startsWith(p))) continue;
    if (isSse && (lc === 'content-length' || lc === 'cache-control')) continue;
    out.push(n, v);
  }
  if (isSse) out.push('cache-control', 'no-cache, no-transform', 'x-accel-buffering', 'no');
  return out;
}
