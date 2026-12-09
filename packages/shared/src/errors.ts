/** Unified error codes and the API error envelope `{error:{code,message,request_id,retryable}}`. */

export const ERROR_CODES = {
  bad_request: { status: 400, retryable: false },
  invalid_json: { status: 400, retryable: false },
  validation_failed: { status: 400, retryable: false },
  invalid_cursor: { status: 400, retryable: false },
  invalid_time_range: { status: 400, retryable: false },
  unsupported_protocol: { status: 400, retryable: false },
  invalid_target: { status: 400, retryable: false },
  unauthenticated: { status: 401, retryable: false },
  invalid_token: { status: 401, retryable: false },
  token_expired: { status: 401, retryable: false },
  session_expired: { status: 401, retryable: false },
  invalid_credentials: { status: 401, retryable: false },
  forbidden: { status: 403, retryable: false },
  insufficient_scope: { status: 403, retryable: false },
  user_disabled: { status: 403, retryable: false },
  not_found: { status: 404, retryable: false },
  unsupported_endpoint: { status: 404, retryable: false },
  method_not_allowed: { status: 405, retryable: false },
  conflict: { status: 409, retryable: false },
  context_mismatch: { status: 409, retryable: false },
  unsupported_capability: { status: 409, retryable: false },
  billing_rewrite_required: { status: 409, retryable: false },
  signed_body_rewrite: { status: 409, retryable: false },
  payload_too_large: { status: 413, retryable: false },
  unsupported_media_type: { status: 415, retryable: false },
  quota_exceeded: { status: 429, retryable: true },
  concurrency_limit: { status: 429, retryable: true },
  rate_limited: { status: 429, retryable: true },
  internal_error: { status: 500, retryable: true },
  upstream_error: { status: 502, retryable: true },
  no_upstream_account: { status: 503, retryable: true },
  account_unavailable: { status: 503, retryable: true },
  account_reauth_required: { status: 503, retryable: false },
  temporarily_unavailable: { status: 503, retryable: true },
  not_ready: { status: 503, retryable: true },
  upstream_timeout: { status: 504, retryable: true },
} as const satisfies Record<string, { status: number; retryable: boolean }>;

export type ErrorCode = keyof typeof ERROR_CODES;

export interface ApiErrorEnvelope {
  error: {
    code: ErrorCode;
    message: string;
    request_id: string | null;
    retryable: boolean;
  };
}

export class CcdError extends Error {
  readonly code: ErrorCode;
  readonly status: number;
  readonly retryable: boolean;
  /** optional Retry-After seconds */
  readonly retryAfter: number | undefined;

  constructor(code: ErrorCode, message?: string, opts?: { retryAfter?: number; status?: number }) {
    super(message ?? code);
    this.name = 'CcdError';
    this.code = code;
    const def = ERROR_CODES[code];
    this.status = opts?.status ?? def.status;
    this.retryable = def.retryable;
    this.retryAfter = opts?.retryAfter;
  }
}

export function isCcdError(e: unknown): e is CcdError {
  return e instanceof CcdError;
}

export function makeErrorEnvelope(code: ErrorCode, message: string, requestId: string | null): ApiErrorEnvelope {
  return { error: { code, message, request_id: requestId, retryable: ERROR_CODES[code].retryable } };
}

/** Anthropic-API-shaped error (for forwarded API routes, so the native CLI can parse it). */
export interface AnthropicErrorEnvelope {
  type: 'error';
  error: { type: string; message: string };
  request_id: string | null;
}

export function anthropicErrorType(status: number): string {
  if (status === 400 || status === 409 || status === 413 || status === 415) return 'invalid_request_error';
  if (status === 401) return 'authentication_error';
  if (status === 403) return 'permission_error';
  if (status === 404) return 'not_found_error';
  if (status === 429) return 'rate_limit_error';
  if (status === 503 || status === 529) return 'overloaded_error';
  return 'api_error';
}

export function makeAnthropicErrorEnvelope(status: number, message: string, requestId: string | null): AnthropicErrorEnvelope {
  return { type: 'error', error: { type: anthropicErrorType(status), message }, request_id: requestId };
}

export function makeGoogleErrorEnvelope(status: number, message: string): unknown {
  const code = status === 401 ? 'UNAUTHENTICATED' : status === 403 ? 'PERMISSION_DENIED' : status === 404 ? 'NOT_FOUND' : status === 429 ? 'RESOURCE_EXHAUSTED' : status >= 500 ? 'UNAVAILABLE' : 'INVALID_ARGUMENT';
  return { error: { code: status, message, status: code } };
}
