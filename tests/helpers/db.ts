import { getRow } from '@ccdist/server';
import type { Harness } from './harness.js';
import { waitFor } from './harness.js';

export interface RecordRow {
  attempt_id: string;
  user_id: string;
  status: string;
  usage_state: string;
  usage_source: string | null;
  http_status: number | null;
  error_code: string | null;
  input_tokens: number | null;
  output_tokens: number | null;
  cache_creation_input_tokens: number | null;
  cache_read_input_tokens: number | null;
  cache_creation_5m_input_tokens: number | null;
  cache_creation_1h_input_tokens: number | null;
  thinking_tokens: number | null;
  protocol_complete: number;
  delivery_complete: number;
  reconciliation_state: string;
  upstream_model: string | null;
  upstream_message_id: string | null;
  upstream_request_id: string | null;
  raw_usage_json: string;
  finalized_at: number | null;
}

export function record(h: Harness, attemptId: string): RecordRow | undefined {
  return getRow<RecordRow>(h.app.services.db, 'SELECT * FROM usage_records WHERE attempt_id=?', attemptId);
}

export function waitFinal(h: Harness, attemptId: string, timeoutMs = 4000): Promise<RecordRow> {
  return waitFor(() => {
    const r = record(h, attemptId);
    return r && r.finalized_at !== null ? r : undefined;
  }, timeoutMs);
}

export function reservation(h: Harness, attemptId: string): { state: string; reserved_tokens: number; settled_tokens: number | null } | undefined {
  return getRow(h.app.services.db, 'SELECT state, reserved_tokens, settled_tokens FROM quota_reservations WHERE attempt_id=?', attemptId);
}
