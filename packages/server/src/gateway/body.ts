/**
 * Messages body pipeline (architecture §9.2). The body is inspected for the
 * requested model / max_tokens; in `normalize` mode only `metadata.user_id` (a
 * JSON *string* containing {device_id, account_uuid, session_id}) may be
 * rewritten, and it is spliced in place so every other byte — system blocks,
 * the `x-anthropic-billing-header` line with its `cch`, tools, cache_control —
 * stays byte-identical. Prompt content is never persisted.
 */
import { CcdError, isRecord, type AccountContext, type EgressProfile } from '@ccdist/shared';

export const BILLING_HEADER_MARKER = 'x-anthropic-billing-header:';

export interface MessagesInspection {
  parsed: Record<string, unknown>;
  model: string | null;
  maxTokens: number | null;
  stream: boolean;
  hasBillingHeader: boolean;
}

export function inspectMessagesBody(buf: Buffer): MessagesInspection {
  let parsed: unknown;
  try {
    parsed = JSON.parse(buf.toString('utf8'));
  } catch {
    throw new CcdError('invalid_json', 'messages body is not valid JSON');
  }
  if (!isRecord(parsed)) throw new CcdError('validation_failed', 'messages body must be a JSON object');
  const model = typeof parsed['model'] === 'string' ? parsed['model'].slice(0, 256) : null;
  const mt = parsed['max_tokens'];
  const maxTokens = typeof mt === 'number' && Number.isSafeInteger(mt) && mt >= 0 ? mt : null;
  return { parsed, model, maxTokens, stream: parsed['stream'] === true, hasBillingHeader: containsBillingHeader(parsed['system']) };
}

export function containsBillingHeader(system: unknown): boolean {
  if (typeof system === 'string') return system.includes(BILLING_HEADER_MARKER);
  if (Array.isArray(system)) {
    return system.some((b) => isRecord(b) && typeof b['text'] === 'string' && b['text'].includes(BILLING_HEADER_MARKER));
  }
  return false;
}

// ---------------------------------------------------------------------------
// Minimal JSON scanner to locate a value span without re-serialising the doc.
// ---------------------------------------------------------------------------

function ws(s: string, i: number): number {
  while (i < s.length) {
    const c = s.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13) i++;
    else break;
  }
  return i;
}

function scanString(s: string, i: number): number {
  // s[i] === '"'
  i++;
  while (i < s.length) {
    const c = s.charCodeAt(i);
    if (c === 92) i += 2;
    else if (c === 34) return i + 1;
    else i++;
  }
  throw new Error('unterminated string');
}

function scanValue(s: string, i: number): number {
  i = ws(s, i);
  const c = s[i];
  if (c === '"') return scanString(s, i);
  if (c === '{' || c === '[') {
    const close = c === '{' ? '}' : ']';
    i = ws(s, i + 1);
    if (s[i] === close) return i + 1;
    for (;;) {
      if (c === '{') {
        i = ws(s, i);
        i = scanString(s, i);
        i = ws(s, i);
        if (s[i] !== ':') throw new Error('expected :');
        i++;
      }
      i = scanValue(s, i);
      i = ws(s, i);
      if (s[i] === ',') {
        i++;
        continue;
      }
      if (s[i] === close) return i + 1;
      throw new Error('expected , or close');
    }
  }
  // number / literal
  let j = i;
  while (j < s.length && /[-+0-9.eEtrufalsn]/.test(s[j] as string)) j++;
  if (j === i) throw new Error('unexpected token');
  return j;
}

/** Span [start, end) of the LAST occurrence of `key` in the object starting at `objStart`. */
function findKey(s: string, objStart: number, key: string): { start: number; end: number } | null {
  let i = ws(s, objStart);
  if (s[i] !== '{') return null;
  i = ws(s, i + 1);
  if (s[i] === '}') return null;
  let found: { start: number; end: number } | null = null;
  for (;;) {
    i = ws(s, i);
    const ks = i;
    i = scanString(s, i);
    const k = JSON.parse(s.slice(ks, i)) as string;
    i = ws(s, i);
    if (s[i] !== ':') throw new Error('expected :');
    i = ws(s, i + 1);
    const vs = i;
    i = scanValue(s, i);
    if (k === key) found = { start: vs, end: i };
    i = ws(s, i);
    if (s[i] === ',') {
      i++;
      continue;
    }
    if (s[i] === '}') return found;
    throw new Error('expected , or }');
  }
}

export function findJsonPath(s: string, path: string[]): { start: number; end: number } | null {
  let start = 0;
  let span: { start: number; end: number } | null = null;
  for (const key of path) {
    span = findKey(s, start, key);
    if (!span) return null;
    start = span.start;
  }
  return span;
}

// ---------------------------------------------------------------------------

export interface BodyTransformContext {
  profile: EgressProfile;
  deviceId: string;
  accountContext: AccountContext;
  /** stable per (service session, original session_id) */
  mapSessionId: (orig: string) => string;
  hasSignatureHeaders: boolean;
}

export interface BodyTransformResult {
  body: Buffer;
  modified: boolean;
}

/** May the body be rewritten under this profile at all? */
export function bodyRewriteAllowed(profile: EgressProfile): boolean {
  return profile.mode === 'normalize' && profile.body.forceBytePassthrough !== true;
}

export function transformMessagesBody(buf: Buffer, insp: MessagesInspection, ctx: BodyTransformContext): BodyTransformResult {
  const p = ctx.profile;
  const metadata = insp.parsed['metadata'];
  const userId = isRecord(metadata) ? metadata['user_id'] : undefined;

  let inner: Record<string, unknown> | null = null;
  if (typeof userId === 'string') {
    try {
      const v: unknown = JSON.parse(userId);
      inner = isRecord(v) ? v : null;
    } catch {
      inner = null;
    }
    if (inner === null && p.body.malformedUserId === 'reject') {
      throw new CcdError('validation_failed', 'metadata.user_id is not the expected JSON-string object');
    }
  }

  const rewriteIdentity = bodyRewriteAllowed(p) && p.body.metadataIdentity === 'service_owned';
  const rewriteSession = bodyRewriteAllowed(p) && (rewriteIdentity || p.headers.correlation === 'pseudonymize');

  // preserve: the claimed account must match the pinned profile
  if (inner && !rewriteIdentity) {
    const claimed = inner['account_uuid'];
    const pinned = ctx.accountContext.account_uuid;
    if (typeof claimed === 'string' && claimed !== '' && pinned !== null && claimed !== pinned) {
      throw new CcdError('context_mismatch', 'metadata account does not match the pinned account context; start a new run');
    }
  }
  if (!inner || (!rewriteIdentity && !rewriteSession)) return { body: buf, modified: false };

  const next: Record<string, unknown> = { ...inner };
  if (rewriteIdentity) {
    next['device_id'] = ctx.deviceId;
    if ('account_uuid' in next) next['account_uuid'] = ctx.accountContext.account_uuid ?? '';
  }
  if (rewriteSession && typeof next['session_id'] === 'string') next['session_id'] = ctx.mapSessionId(next['session_id']);
  const newUserId = JSON.stringify(next);
  if (newUserId === userId) return { body: buf, modified: false };

  if (insp.hasBillingHeader && p.body.billingHeader === 'reject_if_rewrite_needed') {
    throw new CcdError('billing_rewrite_required', 'identity rewrite would change billing attribution; rejected by profile');
  }
  if (ctx.hasSignatureHeaders) throw new CcdError('signed_body_rewrite', 'request body is signed; refusing to modify it');

  const text = buf.toString('utf8');
  let span: { start: number; end: number } | null;
  try {
    span = findJsonPath(text, ['metadata', 'user_id']);
  } catch {
    span = null;
  }
  if (!span) return { body: buf, modified: false };
  const out = text.slice(0, span.start) + JSON.stringify(newUserId) + text.slice(span.end);
  return { body: Buffer.from(out, 'utf8'), modified: true };
}
