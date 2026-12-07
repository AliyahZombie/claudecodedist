/**
 * Zero-latency side-channel tap. The forward pump writes each upstream chunk to
 * the client FIRST and then hands the same Buffer here; parsing is bounded,
 * synchronous CPU work on a copy and never waits on the database.
 *
 * Compressed responses (if the upstream ignores `Accept-Encoding: identity`) are
 * forwarded untouched; the tap inflates its own copy with a hard output cap.
 */
import zlib from 'node:zlib';
import { SseUsageTap, UsageAccumulator, type SseParserOptions } from '@ccdist/shared';
import { JsonUsageCollector } from './json-extractor.js';

export type TapKind = 'sse' | 'json';

export interface ResponseTapOptions {
  kind: TapKind;
  contentEncoding: string | undefined;
  maxInflatedBytes: number;
  maxJsonBytes: number;
  sse: SseParserOptions;
  onProgress: () => void;
  /** accumulator shared with the attempt recorder */
  acc?: UsageAccumulator;
}

export class ResponseTap {
  readonly acc: UsageAccumulator;
  private readonly sse: SseUsageTap | null;
  private readonly json: JsonUsageCollector | null;
  private readonly inflater: zlib.Inflate | zlib.Gunzip | zlib.BrotliDecompress | null = null;
  private inflated = 0;
  private inflateFailed = false;
  private inflateDone: Promise<void> | null = null;
  private ended = false;

  constructor(private readonly opts: ResponseTapOptions) {
    if (opts.kind === 'sse') {
      this.sse = new SseUsageTap(opts.sse, opts.acc);
      this.acc = this.sse.acc;
      this.json = null;
    } else {
      this.sse = null;
      this.acc = opts.acc ?? new UsageAccumulator();
      this.json = new JsonUsageCollector(this.acc, opts.maxJsonBytes);
    }
    const enc = (opts.contentEncoding ?? 'identity').trim().toLowerCase();
    if (enc !== 'identity' && enc !== '') {
      const z =
        enc === 'gzip' || enc === 'x-gzip'
          ? zlib.createGunzip()
          : enc === 'deflate'
            ? zlib.createInflate()
            : enc === 'br'
              ? zlib.createBrotliDecompress()
              : null;
      if (z === null) {
        this.acc.noteParserError(`unsupported_content_encoding:${enc.slice(0, 32)}`);
        this.inflateFailed = true;
      } else {
        this.inflater = z;
        this.inflateDone = new Promise<void>((resolve) => {
          z.on('data', (c: Buffer) => this.onPlain(c));
          z.on('end', resolve);
          z.on('close', resolve);
          z.on('error', () => {
            if (!this.ended) this.acc.noteParserError('inflate_error');
            this.inflateFailed = true;
            resolve();
          });
        });
      }
    }
  }

  private onPlain(chunk: Buffer): void {
    if (this.inflateFailed) return;
    if (this.inflater) {
      this.inflated += chunk.length;
      if (this.inflated > this.opts.maxInflatedBytes) {
        this.acc.noteParserError('inflate_limit_exceeded');
        this.inflateFailed = true;
        this.inflater.destroy();
        return;
      }
    }
    if (this.sse) this.sse.push(chunk);
    else this.json?.push(chunk);
    this.opts.onProgress();
  }

  /** Feed one raw upstream chunk (already forwarded downstream). */
  write(chunk: Buffer): void {
    if (this.ended) return;
    if (this.inflater) {
      if (!this.inflateFailed) this.inflater.write(chunk);
      return;
    }
    if (this.inflateFailed) return; // unsupported encoding: cannot parse
    this.onPlain(chunk);
  }

  /** Flush the parser. `truncated`: stream ended abnormally (abort/error). */
  async end(truncated: boolean): Promise<void> {
    if (this.ended) return;
    if (this.inflater && !this.inflateFailed) {
      if (truncated) this.ended = true; // errors from a truncated gzip are expected
      this.inflater.end();
      await Promise.race([this.inflateDone, new Promise((r) => setTimeout(r, 2000).unref())]);
    }
    this.ended = true;
    if (this.sse) this.sse.end();
    else if (!truncated) this.json?.end();
    else this.json?.abandon();
    this.opts.onProgress();
  }
}
