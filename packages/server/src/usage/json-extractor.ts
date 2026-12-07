/**
 * Bounded side-channel collector for non-streaming JSON responses. Only
 * `id/model/usage/stop_reason` (or `error.type`) are extracted; the body is
 * forwarded unchanged and never persisted.
 */
import type { UsageAccumulator } from '@ccdist/shared';

export class JsonUsageCollector {
  private chunks: Buffer[] = [];
  private size = 0;
  private overflow = false;

  constructor(
    private readonly acc: UsageAccumulator,
    private readonly maxBytes: number,
  ) {}

  push(chunk: Buffer): void {
    if (this.overflow) return;
    this.size += chunk.length;
    if (this.size > this.maxBytes) {
      this.overflow = true;
      this.chunks = [];
      this.acc.noteParserError('json_capture_limit_exceeded');
      return;
    }
    this.chunks.push(Buffer.from(chunk));
  }

  end(): void {
    if (this.overflow) return;
    const buf = Buffer.concat(this.chunks);
    this.chunks = [];
    if (buf.length === 0) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(buf.toString('utf8'));
    } catch {
      this.acc.noteParserError('invalid_json_body');
      return;
    }
    this.acc.onJsonMessage(parsed);
  }

  abandon(): void {
    this.chunks = [];
  }
}
