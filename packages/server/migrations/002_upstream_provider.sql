ALTER TABLE upstream_accounts ADD COLUMN provider TEXT NOT NULL DEFAULT 'anthropic'
  CHECK(provider IN ('anthropic','antigravity'));
