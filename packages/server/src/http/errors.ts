/** JSON response helpers, bounded body reading and error envelopes. */
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  CcdError,
  isCcdError,
  makeAnthropicErrorEnvelope,
  makeErrorEnvelope,
  makeGoogleErrorEnvelope,
  parseJsonBody,
  type ErrorCode,
} from '@ccdist/shared';

export function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const buf = Buffer.from(JSON.stringify(body));
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(buf.length),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...headers,
  });
  res.end(buf);
}

export function sendNoContent(res: ServerResponse): void {
  res.writeHead(204, { 'cache-control': 'no-store' });
  res.end();
}

export function toCcdError(e: unknown): CcdError {
  if (isCcdError(e)) return e;
  return new CcdError('internal_error', 'internal error');
}

export function sendError(res: ServerResponse, e: unknown, requestId: string | null, style: 'api' | 'anthropic' | 'google' = 'api'): void {
  const err = toCcdError(e);
  const headers: Record<string, string> = {};
  if (err.retryAfter !== undefined) headers['retry-after'] = String(err.retryAfter);
  if (requestId) headers['x-ccdist-request-id'] = requestId;
  if (err.status === 401) headers['www-authenticate'] = 'Bearer realm="ccdist"';
  const message = err.code === 'internal_error' ? 'internal error' : err.message;
  const body = style === 'google' ? makeGoogleErrorEnvelope(err.status, message) : style === 'anthropic' ? makeAnthropicErrorEnvelope(err.status, message, requestId) : makeErrorEnvelope(err.code as ErrorCode, message, requestId);
  sendJson(res, err.status, body, headers);
}

/** Read a request body with a hard size cap (413 on overflow). */
export function readBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const declared = req.headers['content-length'];
    if (declared !== undefined && Number(declared) > maxBytes) {
      req.resume();
      reject(new CcdError('payload_too_large', `request body exceeds ${maxBytes} bytes`));
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    req.on('data', (c: Buffer) => {
      if (done) return;
      size += c.length;
      if (size > maxBytes) {
        done = true;
        chunks.length = 0;
        reject(new CcdError('payload_too_large', `request body exceeds ${maxBytes} bytes`));
        req.resume();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!done) {
        done = true;
        resolve(Buffer.concat(chunks));
      }
    });
    req.on('error', (e) => {
      if (!done) {
        done = true;
        reject(e);
      }
    });
    req.on('aborted', () => {
      if (!done) {
        done = true;
        reject(new CcdError('bad_request', 'client aborted request'));
      }
    });
  });
}

export async function readJson(req: IncomingMessage, maxBytes: number): Promise<unknown> {
  const ct = (req.headers['content-type'] ?? '').toLowerCase();
  if (!ct.startsWith('application/json')) throw new CcdError('unsupported_media_type', 'content-type must be application/json');
  const buf = await readBody(req, maxBytes);
  if (buf.length === 0) return {};
  return parseJsonBody(buf);
}
