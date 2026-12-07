PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;

CREATE TABLE schema_migrations (
  version INTEGER PRIMARY KEY,
  applied_at INTEGER NOT NULL
) STRICT;

CREATE TABLE users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL COLLATE NOCASE UNIQUE,
  password_hash TEXT,
  role TEXT NOT NULL CHECK(role IN ('admin','member')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
  quota_daily_tokens INTEGER CHECK(quota_daily_tokens IS NULL OR quota_daily_tokens >= 0),
  quota_monthly_tokens INTEGER CHECK(quota_monthly_tokens IS NULL OR quota_monthly_tokens >= 0),
  max_concurrent_requests INTEGER NOT NULL DEFAULT 4 CHECK(max_concurrent_requests > 0),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE upstream_accounts (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  auth_type TEXT NOT NULL CHECK(auth_type IN ('oauth','api_key')),
  status TEXT NOT NULL DEFAULT 'active'
    CHECK(status IN ('active','disabled','reauth_required')),
  mode TEXT NOT NULL DEFAULT 'passthrough' CHECK(mode IN ('passthrough','normalize')),
  egress_profile_json TEXT NOT NULL CHECK(json_valid(egress_profile_json)),
  capabilities_json TEXT NOT NULL CHECK(json_valid(capabilities_json)),
  credential_ciphertext BLOB NOT NULL,
  credential_nonce BLOB NOT NULL CHECK(length(credential_nonce)=12),
  credential_tag BLOB NOT NULL CHECK(length(credential_tag)=16),
  key_id TEXT NOT NULL,
  credential_version INTEGER NOT NULL DEFAULT 1 CHECK(credential_version > 0),
  access_expires_at INTEGER,
  last_refreshed_at INTEGER,
  backoff_until INTEGER,
  last_error_code TEXT,
  max_concurrency INTEGER NOT NULL DEFAULT 8 CHECK(max_concurrency > 0),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE user_upstream_bindings (
  user_id TEXT NOT NULL REFERENCES users(id),
  upstream_account_id TEXT NOT NULL REFERENCES upstream_accounts(id),
  binding_mode TEXT NOT NULL CHECK(binding_mode IN ('exclusive','pool')),
  priority INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(user_id, upstream_account_id)
) STRICT;

CREATE TABLE client_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  parent_session_id TEXT REFERENCES client_sessions(id),
  upstream_account_id TEXT NOT NULL REFERENCES upstream_accounts(id),
  kind TEXT NOT NULL CHECK(kind IN ('control','run')),
  run_id TEXT UNIQUE,
  installation_id TEXT NOT NULL,
  device_id TEXT NOT NULL CHECK(length(device_id)=64),
  context_version INTEGER NOT NULL DEFAULT 1,
  account_context_json TEXT NOT NULL CHECK(json_valid(account_context_json)),
  scope_json TEXT NOT NULL CHECK(json_valid(scope_json)),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  revoke_reason TEXT,
  CHECK((kind='control' AND parent_session_id IS NULL AND run_id IS NULL)
     OR (kind='run' AND parent_session_id IS NOT NULL AND run_id IS NOT NULL))
) STRICT;

CREATE TABLE client_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  session_id TEXT REFERENCES client_sessions(id),
  kind TEXT NOT NULL CHECK(kind IN ('bootstrap','access','refresh')),
  token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
  scope_json TEXT NOT NULL CHECK(json_valid(scope_json)),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_used_at INTEGER,
  used_at INTEGER,
  rotated_to_id TEXT REFERENCES client_tokens(id),
  revoked_at INTEGER,
  revoke_reason TEXT,
  CHECK((kind='bootstrap' AND session_id IS NULL)
     OR (kind IN ('access','refresh') AND session_id IS NOT NULL))
) STRICT;

CREATE TABLE identity_mappings (
  session_id TEXT NOT NULL REFERENCES client_sessions(id),
  field TEXT NOT NULL CHECK(field IN ('session_id','prompt_id')),
  source_hash TEXT NOT NULL CHECK(length(source_hash)=64),
  mapped_value TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(session_id, field, source_hash)
) STRICT;

CREATE TABLE usage_records (
  attempt_id TEXT PRIMARY KEY,
  gateway_request_id TEXT NOT NULL,
  attempt_no INTEGER NOT NULL CHECK(attempt_no > 0),
  user_id TEXT NOT NULL REFERENCES users(id),
  client_session_id TEXT NOT NULL REFERENCES client_sessions(id),
  upstream_account_id TEXT NOT NULL REFERENCES upstream_accounts(id),
  client_request_id_hash TEXT,
  upstream_request_id TEXT,
  upstream_message_id TEXT,
  requested_model TEXT,
  upstream_model TEXT,
  target_host TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  profile_version INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN
    ('in_progress','completed','client_aborted','partial','upstream_error',
     'timeout','interrupted','gateway_error')),
  usage_state TEXT NOT NULL DEFAULT 'unknown' CHECK(usage_state IN ('unknown','partial','final')),
  usage_source TEXT CHECK(usage_source IN ('message_start','message_delta','json','reconciled')),
  http_status INTEGER,
  error_code TEXT,
  input_tokens INTEGER CHECK(input_tokens IS NULL OR input_tokens >= 0),
  output_tokens INTEGER CHECK(output_tokens IS NULL OR output_tokens >= 0),
  cache_creation_input_tokens INTEGER CHECK(cache_creation_input_tokens IS NULL OR cache_creation_input_tokens >= 0),
  cache_read_input_tokens INTEGER CHECK(cache_read_input_tokens IS NULL OR cache_read_input_tokens >= 0),
  cache_creation_5m_input_tokens INTEGER CHECK(cache_creation_5m_input_tokens IS NULL OR cache_creation_5m_input_tokens >= 0),
  cache_creation_1h_input_tokens INTEGER CHECK(cache_creation_1h_input_tokens IS NULL OR cache_creation_1h_input_tokens >= 0),
  thinking_tokens INTEGER CHECK(thinking_tokens IS NULL OR thinking_tokens >= 0),
  stop_reason TEXT,
  service_tier TEXT,
  raw_usage_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(raw_usage_json)),
  protocol_complete INTEGER NOT NULL DEFAULT 0 CHECK(protocol_complete IN (0,1)),
  delivery_complete INTEGER NOT NULL DEFAULT 0 CHECK(delivery_complete IN (0,1)),
  accounting_error INTEGER NOT NULL DEFAULT 0 CHECK(accounting_error IN (0,1)),
  started_at INTEGER NOT NULL,
  first_byte_at INTEGER,
  finished_at INTEGER,
  finalized_at INTEGER,
  reconciliation_state TEXT NOT NULL DEFAULT 'not_needed'
    CHECK(reconciliation_state IN ('not_needed','pending','resolved','unavailable')),
  reconciled_at INTEGER,
  reconciliation_json TEXT CHECK(reconciliation_json IS NULL OR json_valid(reconciliation_json)),
  UNIQUE(gateway_request_id, attempt_no)
) STRICT;

CREATE TABLE usage_events (
  attempt_id TEXT NOT NULL REFERENCES usage_records(attempt_id),
  seq INTEGER NOT NULL CHECK(seq >= 0),
  event_type TEXT NOT NULL CHECK(event_type IN ('message_start','message_delta','json')),
  observed_at INTEGER NOT NULL,
  usage_json TEXT NOT NULL CHECK(json_valid(usage_json)),
  PRIMARY KEY(attempt_id, seq)
) STRICT;

CREATE TABLE quota_reservations (
  attempt_id TEXT PRIMARY KEY REFERENCES usage_records(attempt_id),
  user_id TEXT NOT NULL REFERENCES users(id),
  day_start INTEGER NOT NULL,
  month_start INTEGER NOT NULL,
  reserved_tokens INTEGER NOT NULL CHECK(reserved_tokens >= 0),
  settled_tokens INTEGER CHECK(settled_tokens IS NULL OR settled_tokens >= 0),
  state TEXT NOT NULL CHECK(state IN ('active','settled','pending','released')),
  created_at INTEGER NOT NULL,
  lease_expires_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE audit_events (
  id INTEGER PRIMARY KEY,
  actor_user_id TEXT REFERENCES users(id),
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  result TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(detail_json)),
  created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_bindings_account ON user_upstream_bindings(upstream_account_id, priority);
CREATE INDEX idx_sessions_user ON client_sessions(user_id, created_at DESC);
CREATE INDEX idx_sessions_parent ON client_sessions(parent_session_id);
CREATE INDEX idx_sessions_account ON client_sessions(upstream_account_id, revoked_at, expires_at);
CREATE INDEX idx_tokens_user_session ON client_tokens(user_id, session_id, kind);
CREATE INDEX idx_tokens_session ON client_tokens(session_id, revoked_at, expires_at);
CREATE INDEX idx_tokens_expiry ON client_tokens(expires_at);
CREATE INDEX idx_usage_user_time ON usage_records(user_id, started_at DESC, attempt_id DESC);
CREATE INDEX idx_usage_user_model_time ON usage_records(user_id, upstream_model, started_at DESC);
CREATE INDEX idx_usage_time_user ON usage_records(started_at, user_id);
CREATE INDEX idx_usage_model_time ON usage_records(upstream_model, started_at);
CREATE INDEX idx_usage_account_time ON usage_records(upstream_account_id, started_at DESC);
CREATE INDEX idx_usage_upstream_message ON usage_records(upstream_account_id, upstream_message_id);
CREATE INDEX idx_usage_upstream_request ON usage_records(upstream_account_id, upstream_request_id);
CREATE INDEX idx_usage_pending ON usage_records(started_at) WHERE status='in_progress';
CREATE INDEX idx_quota_user_period ON quota_reservations(user_id, day_start, month_start, state);
CREATE INDEX idx_quota_lease ON quota_reservations(state, lease_expires_at);
CREATE INDEX idx_audit_time ON audit_events(created_at DESC);
