import { gunzipSync, inflateSync, brotliDecompressSync } from 'node:zlib';
import { CcdError, isRecord } from '@ccdist/shared';

/** Inspect a bounded side copy; original request bytes and native attributes remain unchanged. */
export function inspectAntigravityBody(body: Buffer, encoding: string | undefined, maxBytes: number): { model: string; maxTokens: number | null } {
  let plain = body;
  const enc = (encoding ?? 'identity').trim().toLowerCase();
  if (enc === 'gzip') {
    try { plain = gunzipSync(body, { maxOutputLength: maxBytes }); }
    catch { throw new CcdError('bad_request', 'invalid or oversized gzip request'); }
  } else if (enc !== 'identity' && enc !== '') throw new CcdError('unsupported_media_type', 'unsupported Antigravity request encoding');
  let value: unknown;
  try { value = JSON.parse(plain.toString('utf8')); }
  catch { throw new CcdError('invalid_json', 'invalid Antigravity request JSON'); }
  if (!isRecord(value) || typeof value['model'] !== 'string' || !/^[A-Za-z0-9._@:/-]{1,256}$/.test(value['model']) || !isRecord(value['request']) || !Array.isArray(value['request']['contents'])) {
    throw new CcdError('validation_failed', 'expected a Cloud Code model and request.contents');
  }
  const config = value['request']['generationConfig'];
  if (config !== undefined && !isRecord(config)) throw new CcdError('validation_failed', 'invalid generationConfig');
  const max = isRecord(config) ? config['maxOutputTokens'] : undefined;
  if (max !== undefined && (typeof max !== 'number' || !Number.isSafeInteger(max) || max < 1)) throw new CcdError('validation_failed', 'invalid maxOutputTokens');
  return { model: value['model'], maxTokens: typeof max === 'number' ? max : null };
}

/** Advertise the gateway's actual output budget so native model defaults stay within policy. */
export function constrainAntigravityModels(body: Buffer, encoding: string | undefined, maxTokens: number, maxBytes: number): Buffer {
  const enc = (encoding ?? 'identity').trim().toLowerCase();
  let plain = body;
  try {
    if (enc === 'gzip') plain = gunzipSync(body, { maxOutputLength: maxBytes });
    else if (enc === 'deflate') plain = inflateSync(body, { maxOutputLength: maxBytes });
    else if (enc === 'br') plain = brotliDecompressSync(body, { maxOutputLength: maxBytes });
    else if (enc !== '' && enc !== 'identity') throw new Error('unsupported encoding');
    if (plain.length > maxBytes) throw new Error('catalog too large');
    const catalog: unknown = JSON.parse(plain.toString('utf8'));
    if (!isRecord(catalog) || !isRecord(catalog['models'])) throw new Error('invalid catalog');
    for (const model of Object.values(catalog['models'])) {
      if (!isRecord(model)) throw new Error('invalid model');
      const limit = model['maxOutputTokens'];
      if (typeof limit === 'number' && Number.isSafeInteger(limit) && limit > maxTokens) model['maxOutputTokens'] = maxTokens;
    }
    return Buffer.from(JSON.stringify(catalog));
  } catch { throw new CcdError('upstream_error', 'invalid or oversized Antigravity model catalog'); }
}
