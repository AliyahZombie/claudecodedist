/** Log redaction helpers: bearer/refresh/API keys/secret-bearing fields never reach logs. */

export const REDACTED = '[REDACTED]';

const SENSITIVE_KEY_RE =
  /(^|[_-])(authorization|proxy[_-]?authorization|cookie|set[_-]?cookie|password|passwd|secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|bootstrap[_-]?token|api[_-]?key|x[_-]?api[_-]?key|private[_-]?key|client[_-]?secret|credential|credentials|master[_-]?key|cursor[_-]?key)($|[_-])/i;

/** Header names whose values may be logged verbatim. Everything else is masked. */
export const SAFE_LOG_HEADERS: ReadonlySet<string> = new Set([
  'content-type',
  'content-length',
  'accept',
  'accept-encoding',
  'content-encoding',
  'user-agent',
  'anthropic-version',
  'anthropic-beta',
  'x-app',
  'retry-after',
  'request-id',
  'x-ccdist-protocol',
  'x-ccdist-target-host',
  'x-ccdist-request-id',
  'x-ccdist-attempt-id',
]);

const VALUE_PATTERNS: [RegExp, string][] = [
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, `$1 ${REDACTED}`],
  [/\bccd_(boot|acc|ref)_[A-Za-z0-9_-]{8,}/g, `ccd_$1_${REDACTED}`],
  [/\bsk-ant-[A-Za-z0-9_-]{6,}/g, `sk-ant-${REDACTED}`],
  [/\bya29\.[A-Za-z0-9._~-]{8,}/g, REDACTED],
  [/\b1\/\/[A-Za-z0-9._~-]{8,}/g, REDACTED],
  [/\bGOCSPX-[A-Za-z0-9_-]{8,}/g, REDACTED],
  [/\b(sk|rk|pk)-[A-Za-z0-9_-]{20,}/g, `$1-${REDACTED}`],
  [/("?(?:refresh_token|access_token|api_key|password|client_secret|bootstrap_token)"?\s*[:=]\s*"?)[^"&\s,}]+/gi, `$1${REDACTED}`],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, REDACTED],
];

export function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEY_RE.test(key);
}

export function redactString(s: string): string {
  let out = s;
  for (const [re, rep] of VALUE_PATTERNS) out = out.replace(re, rep);
  return out;
}

/** Mask header values; only whitelisted names keep their (still pattern-scrubbed) value. */
export function redactHeaders(headers: Record<string, string | string[] | number | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    const name = k.toLowerCase();
    const val = Array.isArray(v) ? v.join(', ') : String(v);
    out[name] = SAFE_LOG_HEADERS.has(name) ? redactString(val) : REDACTED;
  }
  return out;
}

/** Deep-redact a JSON-like value: sensitive keys are masked, string values pattern-scrubbed. */
export function redactValue(v: unknown, depth = 0): unknown {
  if (depth > 32) return REDACTED;
  if (typeof v === 'string') return redactString(v);
  if (Array.isArray(v)) return v.map((x) => redactValue(x, depth + 1));
  if (v !== null && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      out[k] = isSensitiveKey(k) && val !== null && val !== undefined ? REDACTED : redactValue(val, depth + 1);
    }
    return out;
  }
  return v;
}

/** Heuristic for "secret-looking" unknown values that must not be persisted in raw usage JSON. */
export function looksLikeSecret(s: string): boolean {
  if (/^(Bearer\s+)?(ccd_(boot|acc|ref)_|sk-ant-)/i.test(s)) return true;
  if (/^(ya29\.|1\/\/|GOCSPX-)/.test(s)) return true;
  if (/^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\./.test(s)) return true; // JWT
  return false;
}

/** Safe one-line summary of an error for logs (type/code/status only, never options/bodies). */
export function summarizeError(e: unknown): string {
  if (e && typeof e === 'object') {
    const o = e as { name?: unknown; code?: unknown; status?: unknown; message?: unknown };
    const parts = [typeof o.name === 'string' ? o.name : 'Error'];
    if (typeof o.code === 'string' || typeof o.code === 'number') parts.push(`code=${String(o.code)}`);
    if (typeof o.status === 'number') parts.push(`status=${o.status}`);
    if (typeof o.message === 'string') parts.push(redactString(o.message).slice(0, 200));
    return parts.join(' ');
  }
  return typeof e === 'string' ? redactString(e).slice(0, 200) : 'unknown error';
}
