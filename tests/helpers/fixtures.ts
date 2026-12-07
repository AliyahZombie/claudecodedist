/** Synthetic fixtures reproducing the researched live response shape (no real data). */

export const MODEL = 'claude-haiku-4-5-20251001';

export const START_USAGE = {
  input_tokens: 2,
  cache_creation_input_tokens: 6042,
  cache_read_input_tokens: 9382,
  cache_creation: { ephemeral_5m_input_tokens: 0, ephemeral_1h_input_tokens: 6042 },
  output_tokens: 4,
  service_tier: 'standard',
  inference_geo: 'us',
  speed: 'standard',
};

export const DELTA_USAGE = {
  input_tokens: 2,
  cache_creation_input_tokens: 6042,
  cache_read_input_tokens: 9382,
  output_tokens: 4,
  output_tokens_details: { thinking_tokens: 0 },
};

export function sseEvent(name: string, data: unknown, eol = '\n'): string {
  return `event: ${name}${eol}data: ${JSON.stringify(data)}${eol}${eol}`;
}

export function messageStart(id = 'msg_01FIXTURE', usage: unknown = START_USAGE): string {
  return sseEvent('message_start', {
    type: 'message_start',
    message: { id, type: 'message', role: 'assistant', model: MODEL, content: [], stop_reason: null, stop_sequence: null, usage },
  });
}

export function messageDelta(usage: unknown = DELTA_USAGE, stopReason: string | null = 'end_turn'): string {
  return sseEvent('message_delta', { type: 'message_delta', delta: { stop_reason: stopReason, stop_sequence: null }, usage });
}

/** The full researched stream: final delta repeats the start totals. Multibyte text included. */
export function fullSse(id = 'msg_01FIXTURE', eol = '\n'): string {
  return [
    messageStart(id),
    sseEvent('content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } }, eol),
    ': heartbeat comment' + eol + eol,
    sseEvent('ping', { type: 'ping' }, eol),
    sseEvent('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'ok — 好的 ✓ 🚀' } }, eol),
    sseEvent('content_block_stop', { type: 'content_block_stop', index: 0 }, eol),
    messageDelta(),
    sseEvent('message_stop', { type: 'message_stop' }, eol),
  ].join('');
}

export const EXPECTED_TOTAL = 2 + 4 + 6042 + 9382; // 15430, never 30860

export function jsonMessage(id = 'msg_01JSON'): Record<string, unknown> {
  return {
    id,
    type: 'message',
    role: 'assistant',
    model: MODEL,
    content: [{ type: 'text', text: 'ok' }],
    stop_reason: 'end_turn',
    stop_sequence: null,
    usage: { input_tokens: 10, output_tokens: 20, cache_creation_input_tokens: 30, cache_read_input_tokens: 40, cache_creation: { ephemeral_5m_input_tokens: 30, ephemeral_1h_input_tokens: 0 }, service_tier: 'standard' },
  };
}

export const BILLING_LINE = 'x-anthropic-billing-header: cc_version=2.1.337.abc; cc_entrypoint=cli; cch=1f2e3; cc_prompt_id=prompt-1; cc_turn_origin=user; cc_prompt_index=0; cc_turn_index=0;';

export const DEVICE_ID = 'a'.repeat(64);
export const CC_SESSION_ID = '11111111-2222-4333-8444-555555555555';

export function messagesBody(opts: { model?: string; stream?: boolean; accountUuid?: string; maxTokens?: number; userIdRaw?: string } = {}): string {
  const userId = opts.userIdRaw ?? JSON.stringify({ device_id: DEVICE_ID, account_uuid: opts.accountUuid ?? '', session_id: CC_SESSION_ID });
  // hand-formatted JSON with spacing to prove byte preservation
  return `{"model": ${JSON.stringify(opts.model ?? MODEL)}, "max_tokens": ${opts.maxTokens ?? 1024},
  "system": [{"type": "text", "text": ${JSON.stringify(BILLING_LINE)}}, {"type": "text", "text": "You are Claude Code.", "cache_control": {"type": "ephemeral", "ttl": "1h"}}],
  "messages": [{"role": "user", "content": "reply ok"}],
  "metadata": {"user_id": ${JSON.stringify(userId)}},
  "stream": ${opts.stream === false ? 'false' : 'true'}, "big": 12345678901234567890}`;
}

export const OBSERVED_CC_HEADERS: Record<string, string> = {
  'user-agent': 'claude-cli/2.1.337 (external, cli)',
  'anthropic-version': '2023-06-01',
  'anthropic-beta': 'claude-code-20250219,oauth-2025-04-20,interleaved-thinking-2025-05-14',
  'content-type': 'application/json',
  'x-app': 'cli',
  'x-stainless-lang': 'js',
  'x-stainless-os': 'Linux',
  'x-stainless-arch': 'x64',
  'x-stainless-runtime': 'node',
  'x-stainless-runtime-version': 'v24.3.0',
  'x-stainless-package-version': '0.60.0',
  'x-stainless-timeout': '3600',
  'x-stainless-retry-count': '0',
  'x-client-request-id': 'req-client-0001',
  'x-claude-code-session-id': CC_SESSION_ID,
  'x-claude-code-prompt-id': 'prompt-1',
  'x-claude-code-request-class': 'main',
  'x-claude-1p-request-class': 'cli',
  'x-claude-code-sandy-plover': 'opaque',
  'anthropic-dangerous-direct-browser-access': 'true',
};
