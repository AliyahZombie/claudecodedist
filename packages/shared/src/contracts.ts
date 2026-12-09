/**
 * ClaudeCodeDist wire contracts, protocol v1.
 *
 * Time units: every `*_at` field on the wire is an RFC 3339 UTC string unless the
 * name ends with `_ms`; OAuth `expires_in` values are seconds. Token counts are
 * non-negative safe integers; `null` means "unknown", never zero.
 */
import type { Capabilities, EgressProfile } from './protocol/capabilities.js';

export const PROTOCOL_VERSION = 1 as const;

export const TOKEN_PREFIX = {
  bootstrap: 'ccd_boot_',
  access: 'ccd_acc_',
  refresh: 'ccd_ref_',
} as const;
export type TokenKind = keyof typeof TOKEN_PREFIX;

/** Scopes granted to a control session (status/usage/run creation). */
export const CONTROL_SCOPES = ['ccdist:control'] as const;
/** Scopes granted to a run session (used by the native CLI via the proxy). */
export const RUN_SCOPES = ['user:inference', 'user:profile', 'user:mcp_servers'] as const;
export type Scope = (typeof CONTROL_SCOPES)[number] | (typeof RUN_SCOPES)[number];

export type Role = 'admin' | 'member';
export type UserStatus = 'active' | 'disabled';
export type AuthType = 'oauth' | 'api_key';
export type UpstreamProvider = 'anthropic' | 'antigravity';
export type AccountStatus = 'active' | 'disabled' | 'reauth_required';
export type BindingMode = 'exclusive' | 'pool';
export type SessionKind = 'control' | 'run';

export interface UserView {
  id: string;
  username: string;
  role: Role;
  status: UserStatus;
  quota_daily_tokens: number | null;
  quota_monthly_tokens: number | null;
  max_concurrent_requests: number;
  has_password: boolean;
  created_at: string;
  updated_at: string;
}

/**
 * Whitelisted projection of the pinned upstream account's profile. Never contains
 * secrets. Fields absent from the verified profile stay null; nothing is invented.
 */
export interface AccountContext {
  /** Missing on older gateways means anthropic. */
  provider?: UpstreamProvider;
  context_version: number;
  auth_type: AuthType;
  account_uuid: string | null;
  email_address: string | null;
  display_name: string | null;
  organization_uuid: string | null;
  organization_name: string | null;
  organization_type: string | null;
  rate_limit_tier: string | null;
  subscription_type: string | null;
  capabilities: Capabilities;
}

export interface ClientConfig {
  protocol_version: typeof PROTOCOL_VERSION;
  config_version: number;
  server_url: string | null;
  managed_hosts: string[];
  routes: { host: string; method: string; path: string; capability: keyof Capabilities | null }[];
  limits: { max_request_body_bytes: number; max_messages_body_bytes: number };
  compatible_claude_code_versions: string[];
  compatible_agy_versions?: string[];
  capabilities: Capabilities;
  expires_at: string;
}

export interface TokenPair {
  access_token: string;
  refresh_token: string;
  /** seconds */
  expires_in: number;
  /** seconds */
  refresh_token_expires_in: number;
  scope: string;
}

export interface LoginRequestBootstrap {
  bootstrap_token: string;
  installation_id: string;
}
export interface LoginRequestPassword {
  username: string;
  password: string;
  installation_id: string;
}
export type LoginRequest = LoginRequestBootstrap | LoginRequestPassword;

export interface LoginResponse extends TokenPair {
  user: UserView;
  session_id: string;
  client_config: ClientConfig;
  account_context: AccountContext;
}

export interface RefreshRequest {
  refresh_token: string;
}

export interface RunSessionRequest {
  client?: 'claude' | 'agy';
  /** optional client-side label, never trusted for identity */
  label?: string;
}

export interface RunSessionResponse extends TokenPair {
  session_id: string;
  run_id: string;
  context_version: number;
  /** service-owned 64-hex device id for this user + installation */
  device_id: string;
  session_expires_at: string;
  account_context: AccountContext;
  client_config: ClientConfig;
}

export interface MeResponse {
  user: UserView;
  session: { id: string; kind: SessionKind; expires_at: string; scope: string[] };
  account_context: AccountContext;
  capabilities: Capabilities;
}

// ---------------------------------------------------------------------------
// Usage
// ---------------------------------------------------------------------------

export type UsageRecordStatus =
  | 'in_progress'
  | 'completed'
  | 'client_aborted'
  | 'partial'
  | 'upstream_error'
  | 'timeout'
  | 'interrupted'
  | 'gateway_error';
export const USAGE_RECORD_STATUSES: readonly UsageRecordStatus[] = [
  'in_progress',
  'completed',
  'client_aborted',
  'partial',
  'upstream_error',
  'timeout',
  'interrupted',
  'gateway_error',
];
export type UsageState = 'unknown' | 'partial' | 'final';
export type UsageSource = 'message_start' | 'message_delta' | 'json' | 'reconciled';
export type ReconciliationState = 'not_needed' | 'pending' | 'resolved' | 'unavailable';

export interface UsageTotals {
  input_tokens: number;
  output_tokens: number;
  cache_creation_input_tokens: number;
  cache_read_input_tokens: number;
  cache_creation_5m_input_tokens: number;
  cache_creation_1h_input_tokens: number;
  thinking_tokens: number;
  /** input + output + cache_creation + cache_read; sub-buckets/thinking are NOT added */
  total_tokens: number;
  records: number;
  /** count of records in this bucket that lack each field (unknown, not zero) */
  missing: Record<UsageNumberField, number>;
}

export type UsageNumberField =
  | 'input_tokens'
  | 'output_tokens'
  | 'cache_creation_input_tokens'
  | 'cache_read_input_tokens'
  | 'cache_creation_5m_input_tokens'
  | 'cache_creation_1h_input_tokens'
  | 'thinking_tokens';

export interface UsageSummaryGroup {
  key: Record<string, string>;
  final_usage: UsageTotals;
  partial_usage: UsageTotals;
  unknown_records: number;
  accounting_error_records: number;
  attempts: number;
  requests: number;
  status_counts: Partial<Record<UsageRecordStatus, number>>;
  requested_models: string[];
}

export interface UsageSummaryResponse extends UsageSummaryGroup {
  from: string;
  to: string;
  timezone: 'UTC';
  has_unresolved: boolean;
  group_by: string[];
  groups: UsageSummaryGroup[];
}

export interface UsageTimeseriesBucket {
  start: string;
  key: Record<string, string>;
  final_total_tokens: number;
  final_usage: UsageTotals;
  partial_known_total_tokens: number;
  partial_records: number;
  unknown_records: number;
  attempts: number;
}

export interface UsageTimeseriesResponse {
  from: string;
  to: string;
  timezone: 'UTC';
  bucket: 'hour' | 'day' | 'month';
  group_by: string[];
  series: { key: Record<string, string>; buckets: UsageTimeseriesBucket[] }[];
}

export interface UsageRecordView {
  attempt_id: string;
  gateway_request_id: string;
  attempt_no: number;
  user_id: string;
  upstream_account_id: string;
  requested_model: string | null;
  upstream_model: string | null;
  upstream_message_id: string | null;
  upstream_request_id: string | null;
  target_host: string;
  endpoint: string;
  status: UsageRecordStatus;
  usage_state: UsageState;
  usage_source: UsageSource | null;
  http_status: number | null;
  error_code: string | null;
  input_tokens: number | null;
  output_tokens: number | null;
  cache_creation_input_tokens: number | null;
  cache_read_input_tokens: number | null;
  cache_creation_5m_input_tokens: number | null;
  cache_creation_1h_input_tokens: number | null;
  thinking_tokens: number | null;
  total_tokens: number | null;
  stop_reason: string | null;
  service_tier: string | null;
  protocol_complete: boolean;
  delivery_complete: boolean;
  accounting_error: boolean;
  reconciliation_state: ReconciliationState;
  started_at: string;
  first_byte_at: string | null;
  finished_at: string | null;
}

export interface UsageRecordDetail extends UsageRecordView {
  raw_usage_json: unknown;
  reconciliation: unknown;
  events: { seq: number; event_type: string; observed_at: string; usage: unknown }[];
}

export interface UsageRequestsResponse {
  items: UsageRecordView[];
  next_cursor: string | null;
  /** results are live; pages are stable by keyset but not a single snapshot */
  live: true;
}

export interface QuotaWindow {
  limit: number | null;
  settled: number;
  reserved: number;
  pending: number;
  available: number | null;
  reset_at: string;
}

export interface QuotaResponse {
  user_id: string;
  enforcement: 'soft';
  daily: QuotaWindow;
  monthly: QuotaWindow;
  concurrency: { limit: number; active: number };
}

// ---------------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------------

export interface UpstreamAccountSummary {
  provider: UpstreamProvider;
  id: string;
  name: string;
  auth_type: AuthType;
  status: AccountStatus;
  mode: 'passthrough' | 'normalize';
  egress_profile: EgressProfile;
  capabilities: Capabilities;
  credential_version: number;
  key_id: string;
  /** last 4 chars of the access token / API key, for identification only */
  secret_hint: string | null;
  access_expires_at: string | null;
  last_refreshed_at: string | null;
  backoff_until: string | null;
  last_error_code: string | null;
  max_concurrency: number;
  created_at: string;
  updated_at: string;
}

export interface SessionView {
  id: string;
  kind: SessionKind;
  parent_session_id: string | null;
  run_id: string | null;
  upstream_account_id: string;
  installation_id: string;
  context_version: number;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  revoke_reason: string | null;
}

export interface BootstrapTokenResponse {
  id: string;
  user_id: string;
  bootstrap_token: string;
  expires_at: string;
}
