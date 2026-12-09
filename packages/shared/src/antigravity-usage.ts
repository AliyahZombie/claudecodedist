/** Cloud Code GenerateContent checkpoints reduced into the common per-attempt ledger. */
import { UsageAccumulator, type SseEvent, type UsageSnapshot } from './usage.js';
import { isRecord } from './validation.js';

const COUNT_KEYS = ['promptTokenCount', 'candidatesTokenCount', 'cachedContentTokenCount', 'thoughtsTokenCount', 'totalTokenCount', 'toolUsePromptTokenCount'] as const;

export class AntigravityUsageAccumulator extends UsageAccumulator {
  private finish: string | null = null;
  private nativeUsage: Record<string, number | null> | null = null;
  private id: string | undefined;
  private nativeModel: string | undefined;

  override onSseEvent(ev: SseEvent): void {
    if (ev.data === '[DONE]') return;
    let body: unknown;
    try { body = JSON.parse(ev.data); }
    catch { this.noteParserError('invalid_google_sse_json'); return; }
    if (ev.truncated) this.noteParserError('truncated_google_sse_event');
    this.accept(body, false, ev.truncated);
  }

  override onJsonMessage(body: unknown): void { this.accept(body, true, false); }

  private emit(type: string, payload: Record<string, unknown>): void {
    super.onSseEvent({ event: type, data: JSON.stringify({ type, ...payload }), truncated: false });
  }

  private accept(body: unknown, json: boolean, truncated: boolean): void {
    if (!isRecord(body)) { this.noteParserError('google_response_not_object'); return; }
    const response = isRecord(body['response']) ? body['response'] : body;
    const error = body['error'] ?? response['error'];
    if (isRecord(error)) {
      const status = error['status'];
      this.emit('error', { error: { type: typeof status === 'string' && /^[A-Z_]{1,64}$/.test(status) ? status : 'google_upstream_error' } });
      return;
    }
    if (typeof response['responseId'] === 'string') this.id = response['responseId'].slice(0, 256);
    if (typeof response['modelVersion'] === 'string') this.nativeModel = response['modelVersion'].slice(0, 256);
    const candidates = response['candidates'];
    if (Array.isArray(candidates)) {
      const finished = candidates.length > 0 && candidates.every((c) => isRecord(c) && typeof c['finishReason'] === 'string' && c['finishReason'] !== 'FINISH_REASON_UNSPECIFIED');
      if (finished && !truncated) this.finish = String((candidates[0] as Record<string, unknown>)['finishReason']).slice(0, 64);
    }
    const metadata = response['usageMetadata'];
    if (metadata !== undefined && !isRecord(metadata)) { this.noteParserError('invalid_google_usage_metadata'); return; }
    const usage = isRecord(metadata) ? this.mapUsage(metadata) : undefined;
    if (json) {
      super.onJsonMessage({ id: this.id, model: this.nativeModel, stop_reason: this.finish, ...(usage ? { usage } : {}) });
      return;
    }
    // Candidate text, thoughts, tools and prompts never enter the ledger.
    if (usage || this.id || this.nativeModel) this.emit('message_start', { message: { id: this.id, model: this.nativeModel } });
    if (usage) this.emit('message_delta', { usage, delta: { stop_reason: truncated ? null : this.finish } });
    if (this.finish && !truncated) this.emit('message_stop', {});
  }

  private mapUsage(raw: Record<string, unknown>): Record<string, unknown> {
    const counts: Record<string, number | null> = {};
    for (const key of COUNT_KEYS) {
      if (!(key in raw)) continue;
      const value = raw[key];
      if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) counts[key] = value;
      else { counts[key] = null; this.noteParserError(`invalid_google_usage:${key}`); }
    }
    this.nativeUsage = counts;
    let prompt = counts['promptTokenCount'] ?? null;
    const cached = 'cachedContentTokenCount' in counts ? counts['cachedContentTokenCount']! : 0;
    const thoughts = 'thoughtsTokenCount' in counts ? counts['thoughtsTokenCount']! : 0;
    let candidates = counts['candidatesTokenCount'] ?? null;
    // Protobuf omits zero values. A declared total can establish a zero-output result.
    if (!('promptTokenCount' in counts) && candidates !== null && thoughts !== null && counts['totalTokenCount'] === candidates + thoughts) prompt = 0;
    if (!('promptTokenCount' in counts) && !('candidatesTokenCount' in counts) && thoughts !== null && counts['totalTokenCount'] === thoughts) prompt = candidates = 0;
    if (!('candidatesTokenCount' in counts) && prompt !== null && thoughts !== null && counts['totalTokenCount'] === prompt + thoughts) candidates = 0;
    const input = prompt !== null && cached !== null && prompt >= cached ? prompt - cached : null;
    const output = candidates !== null && thoughts !== null && Number.isSafeInteger(candidates + thoughts) ? candidates + thoughts : null;
    if (prompt !== null && output !== null && !Number.isSafeInteger(prompt + output)) this.noteParserError('google_total_tokens_overflow');
    if (prompt !== null && cached !== null && cached > prompt) this.noteParserError('google_cached_tokens_exceed_prompt');
    if (prompt !== null && output !== null && typeof counts['totalTokenCount'] === 'number' && counts['totalTokenCount'] !== prompt + output) this.noteParserError('google_total_tokens_mismatch');
    return {
      input_tokens: input, output_tokens: output,
      cache_read_input_tokens: cached, cache_creation_input_tokens: 0,
      cache_creation: { ephemeral_5m_input_tokens: 0, ephemeral_1h_input_tokens: 0 },
      output_tokens_details: { thinking_tokens: thoughts },
    };
  }

  override snapshot(): UsageSnapshot {
    const snapshot = super.snapshot();
    return { ...snapshot, raw: { ...snapshot.raw, protocol: 'antigravity', google_usage: this.nativeUsage } };
  }
}
