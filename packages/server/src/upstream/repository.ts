/** Upstream account repository: encrypted credentials, CAS updates, summaries and account context. */
import {
  CcdError,
  isRecord,
  parseCapabilities,
  parseEgressProfile,
  toIsoOrNull,
  toIso,
  type AccountContext,
  type AccountStatus,
  type AuthType,
  type Capabilities,
  type EgressProfile,
  type UpstreamAccountSummary,
} from '@ccdist/shared';
import { allRows, getRow, run, type Db } from '../db/connection.js';
import { uuid } from '../util.js';
import type { CredentialCipher } from './crypto.js';

export interface AccountRow {
  id: string;
  name: string;
  auth_type: AuthType;
  status: AccountStatus;
  mode: 'passthrough' | 'normalize';
  egress_profile_json: string;
  capabilities_json: string;
  credential_ciphertext: Uint8Array;
  credential_nonce: Uint8Array;
  credential_tag: Uint8Array;
  key_id: string;
  credential_version: number;
  access_expires_at: number | null;
  last_refreshed_at: number | null;
  backoff_until: number | null;
  last_error_code: string | null;
  max_concurrency: number;
  created_at: number;
  updated_at: number;
}

export interface OAuthSecret {
  type: 'oauth';
  access_token: string;
  refresh_token: string;
  /** epoch ms */
  expires_at: number;
  refresh_expires_at: number | null;
  scope: string | null;
  client_id: string | null;
  profile_cache: unknown;
  profile_fetched_at: number | null;
}

export interface ApiKeySecret {
  type: 'api_key';
  api_key: string;
}

export type UpstreamSecret = OAuthSecret | ApiKeySecret;

/** Validate admin-supplied credential input (never logged). */
export function parseSecretInput(authType: AuthType, v: unknown): UpstreamSecret {
  if (!isRecord(v)) throw new CcdError('validation_failed', 'credential must be an object');
  if (authType === 'api_key') {
    const k = v['api_key'];
    if (typeof k !== 'string' || k.length < 8 || k.length > 512 || /\s/.test(k)) throw new CcdError('validation_failed', 'credential.api_key invalid');
    return { type: 'api_key', api_key: k };
  }
  const at = v['access_token'];
  const rt = v['refresh_token'];
  const exp = v['expires_at'];
  if (typeof at !== 'string' || at.length < 8 || at.length > 8192) throw new CcdError('validation_failed', 'credential.access_token invalid');
  if (typeof rt !== 'string' || rt.length < 8 || rt.length > 8192) throw new CcdError('validation_failed', 'credential.refresh_token invalid');
  if (typeof exp !== 'number' || !Number.isSafeInteger(exp) || exp <= 0) throw new CcdError('validation_failed', 'credential.expires_at must be epoch ms');
  const rexp = v['refresh_expires_at'];
  const scope = v['scope'];
  const cid = v['client_id'];
  const profile = v['profile'];
  return {
    type: 'oauth',
    access_token: at,
    refresh_token: rt,
    expires_at: exp,
    refresh_expires_at: typeof rexp === 'number' && Number.isSafeInteger(rexp) ? rexp : null,
    scope: typeof scope === 'string' ? scope : null,
    client_id: typeof cid === 'string' ? cid : null,
    profile_cache: isRecord(profile) ? profile : null,
    profile_fetched_at: isRecord(profile) ? 0 : null,
  };
}

export class UpstreamRepository {
  constructor(
    private readonly db: Db,
    private readonly cipher: CredentialCipher,
  ) {}

  create(input: {
    name: string;
    authType: AuthType;
    secret: UpstreamSecret;
    profile?: unknown;
    mode?: 'passthrough' | 'normalize';
    capabilities?: unknown;
    maxConcurrency?: number;
    now: number;
  }): AccountRow {
    const id = uuid();
    const profile = parseEgressProfile(input.profile);
    if (input.mode) profile.mode = input.mode;
    const caps = parseCapabilities(input.capabilities, input.authType);
    if (input.secret.type !== input.authType) throw new CcdError('validation_failed', 'credential type mismatch');
    const sealed = this.cipher.seal(id, input.secret);
    const exp = input.secret.type === 'oauth' ? input.secret.expires_at : null;
    if (getRow(this.db, 'SELECT id FROM upstream_accounts WHERE name=?', input.name)) throw new CcdError('conflict', 'account name already exists');
    run(
      this.db,
      `INSERT INTO upstream_accounts(id,name,auth_type,status,mode,egress_profile_json,capabilities_json,credential_ciphertext,
        credential_nonce,credential_tag,key_id,credential_version,access_expires_at,max_concurrency,created_at,updated_at)
       VALUES (?,?,?,'active',?,?,?,?,?,?,?,1,?,?,?,?)`,
      id,
      input.name,
      input.authType,
      profile.mode,
      JSON.stringify(profile),
      JSON.stringify(caps),
      sealed.ciphertext,
      sealed.nonce,
      sealed.tag,
      sealed.keyId,
      exp,
      input.maxConcurrency ?? 8,
      input.now,
      input.now,
    );
    return this.get(id) as AccountRow;
  }

  get(id: string): AccountRow | undefined {
    return getRow<AccountRow>(this.db, 'SELECT * FROM upstream_accounts WHERE id=?', id);
  }

  getByName(name: string): AccountRow | undefined {
    return getRow<AccountRow>(this.db, 'SELECT * FROM upstream_accounts WHERE name=?', name);
  }

  list(): AccountRow[] {
    return allRows<AccountRow>(this.db, 'SELECT * FROM upstream_accounts ORDER BY created_at, id');
  }

  decrypt(row: AccountRow): UpstreamSecret {
    const v = this.cipher.open(row.id, {
      ciphertext: row.credential_ciphertext,
      nonce: row.credential_nonce,
      tag: row.credential_tag,
      keyId: row.key_id,
    });
    if (!isRecord(v) || (v['type'] !== 'oauth' && v['type'] !== 'api_key')) throw new CcdError('internal_error', 'credential payload invalid');
    return v as unknown as UpstreamSecret;
  }

  /** Compare-and-swap on credential_version. Returns false when another writer won. */
  casUpdateSecret(row: AccountRow, secret: UpstreamSecret, now: number, extra: { refreshed?: boolean } = {}): boolean {
    const sealed = this.cipher.seal(row.id, secret);
    const exp = secret.type === 'oauth' ? secret.expires_at : null;
    const r = run(
      this.db,
      `UPDATE upstream_accounts SET credential_ciphertext=?, credential_nonce=?, credential_tag=?, key_id=?,
         credential_version=credential_version+1, access_expires_at=?,
         last_refreshed_at=CASE WHEN ? THEN ? ELSE last_refreshed_at END,
         backoff_until=CASE WHEN ? THEN NULL ELSE backoff_until END,
         last_error_code=CASE WHEN ? THEN NULL ELSE last_error_code END,
         updated_at=?
       WHERE id=? AND credential_version=?`,
      sealed.ciphertext,
      sealed.nonce,
      sealed.tag,
      sealed.keyId,
      exp,
      extra.refreshed ? 1 : 0,
      now,
      extra.refreshed ? 1 : 0,
      extra.refreshed ? 1 : 0,
      now,
      row.id,
      row.credential_version,
    );
    return r.changes === 1;
  }

  replaceSecret(id: string, secret: UpstreamSecret, now: number): void {
    const row = this.get(id);
    if (!row) throw new CcdError('not_found', 'account not found');
    if (secret.type !== row.auth_type) throw new CcdError('validation_failed', 'credential type mismatch');
    if (!this.casUpdateSecret(row, secret, now)) throw new CcdError('conflict', 'credential changed concurrently');
    run(this.db, "UPDATE upstream_accounts SET status=CASE WHEN status='reauth_required' THEN 'active' ELSE status END, backoff_until=NULL, last_error_code=NULL WHERE id=?", id);
  }

  markReauthRequired(id: string, code: string, now: number): void {
    run(this.db, "UPDATE upstream_accounts SET status='reauth_required', last_error_code=?, updated_at=? WHERE id=?", code, now, id);
  }

  setBackoff(id: string, until: number, code: string, now: number): void {
    run(this.db, 'UPDATE upstream_accounts SET backoff_until=?, last_error_code=?, updated_at=? WHERE id=?', until, code, now, id);
  }

  update(id: string, patch: { status?: AccountStatus; profile?: EgressProfile; capabilities?: Capabilities; maxConcurrency?: number; name?: string }, now: number): void {
    const sets: string[] = [];
    const params: (string | number)[] = [];
    if (patch.status) {
      sets.push('status=?');
      params.push(patch.status);
    }
    if (patch.profile) {
      sets.push('egress_profile_json=?', 'mode=?');
      params.push(JSON.stringify(patch.profile), patch.profile.mode);
    }
    if (patch.capabilities) {
      sets.push('capabilities_json=?');
      params.push(JSON.stringify(patch.capabilities));
    }
    if (patch.maxConcurrency !== undefined) {
      sets.push('max_concurrency=?');
      params.push(patch.maxConcurrency);
    }
    if (patch.name) {
      sets.push('name=?');
      params.push(patch.name);
    }
    if (sets.length === 0) return;
    sets.push('updated_at=?');
    params.push(now, id);
    run(this.db, `UPDATE upstream_accounts SET ${sets.join(', ')} WHERE id=?`, ...params);
  }

  profileOf(row: AccountRow): EgressProfile {
    return parseEgressProfile(JSON.parse(row.egress_profile_json));
  }

  capabilitiesOf(row: AccountRow): Capabilities {
    return parseCapabilities(JSON.parse(row.capabilities_json), row.auth_type);
  }

  summary(row: AccountRow): UpstreamAccountSummary {
    let hint: string | null = null;
    try {
      const s = this.decrypt(row);
      const v = s.type === 'oauth' ? s.access_token : s.api_key;
      hint = v.length >= 12 ? `…${v.slice(-4)}` : null;
    } catch {
      hint = null;
    }
    return {
      id: row.id,
      name: row.name,
      auth_type: row.auth_type,
      status: row.status,
      mode: row.mode,
      egress_profile: this.profileOf(row),
      capabilities: this.capabilitiesOf(row),
      credential_version: row.credential_version,
      key_id: row.key_id,
      secret_hint: hint,
      access_expires_at: toIsoOrNull(row.access_expires_at),
      last_refreshed_at: toIsoOrNull(row.last_refreshed_at),
      backoff_until: toIsoOrNull(row.backoff_until),
      last_error_code: row.last_error_code,
      max_concurrency: row.max_concurrency,
      created_at: toIso(row.created_at),
      updated_at: toIso(row.updated_at),
    };
  }

  /** Whitelisted, secret-free projection of the pinned account's cached profile. */
  accountContext(row: AccountRow, contextVersion: number): AccountContext {
    const caps = this.capabilitiesOf(row);
    const ctx: AccountContext = {
      context_version: contextVersion,
      auth_type: row.auth_type,
      account_uuid: null,
      email_address: null,
      display_name: null,
      organization_uuid: null,
      organization_name: null,
      organization_type: null,
      rate_limit_tier: null,
      subscription_type: null,
      capabilities: caps,
    };
    if (row.auth_type !== 'oauth') return ctx;
    let profile: unknown = null;
    try {
      const s = this.decrypt(row);
      if (s.type === 'oauth') profile = s.profile_cache;
    } catch {
      return ctx;
    }
    return { ...ctx, ...projectProfile(profile) };
  }
}

function str(o: unknown, key: string): string | null {
  if (!isRecord(o)) return null;
  const v = o[key];
  return typeof v === 'string' && v.length <= 512 ? v : null;
}

export function projectProfile(profile: unknown): Partial<AccountContext> {
  if (!isRecord(profile)) return {};
  const acct = profile['account'];
  const org = profile['organization'];
  return {
    account_uuid: str(acct, 'uuid'),
    email_address: str(acct, 'email_address') ?? str(acct, 'email'),
    display_name: str(acct, 'display_name') ?? str(acct, 'full_name'),
    organization_uuid: str(org, 'uuid'),
    organization_name: str(org, 'name'),
    organization_type: str(org, 'organization_type'),
    rate_limit_tier: str(org, 'rate_limit_tier'),
    subscription_type: str(org, 'subscription_type') ?? str(acct, 'subscription_type'),
  };
}
