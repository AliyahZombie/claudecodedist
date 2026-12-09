/**
 * Upstream credential custody: single-flight OAuth refresh with CAS persistence,
 * `invalid_grant` -> `reauth_required`, exponential backoff + jitter for transient
 * failures, and a single-flight profile cache. The real upstream refresh token is
 * only ever used here and never leaves the server.
 */
import { CcdError, isRecord, parseUpstreamTokenResponse, summarizeError } from '@ccdist/shared';
import type { ServerConfig } from '../config.js';
import type { Clock } from '../util.js';
import { resolveOrigin, simpleRequest } from './adapters.js';
import type { AccountRow, OAuthSecret, UpstreamRepository } from './repository.js';

export interface ValidCredential {
  accountId: string;
  authType: 'oauth' | 'api_key';
  accessToken?: string;
  apiKey?: string;
  credentialVersion: number;
  expiresAt: number | null;
}

export type Logger = (msg: string) => void;

export class CredentialProvider {
  private readonly inflight = new Map<string, Promise<ValidCredential>>();
  private readonly profileInflight = new Map<string, Promise<unknown>>();
  private readonly failures = new Map<string, number>();
  /** observable counter for tests/metrics */
  upstreamRefreshCalls = 0;

  constructor(
    private readonly repo: UpstreamRepository,
    private readonly config: ServerConfig,
    private readonly clock: Clock,
    private readonly log: Logger = () => {},
  ) {}

  private fromRow(row: AccountRow): { cred: ValidCredential; secret: ReturnType<UpstreamRepository['decrypt']> } {
    const secret = this.repo.decrypt(row);
    if (secret.type === 'api_key') {
      return { cred: { accountId: row.id, authType: 'api_key', apiKey: secret.api_key, credentialVersion: row.credential_version, expiresAt: null }, secret };
    }
    return {
      cred: { accountId: row.id, authType: 'oauth', accessToken: secret.access_token, credentialVersion: row.credential_version, expiresAt: secret.expires_at },
      secret,
    };
  }

  private loadActive(accountId: string): AccountRow {
    const row = this.repo.get(accountId);
    if (!row) throw new CcdError('account_unavailable', 'upstream account not found');
    if (row.status === 'reauth_required') throw new CcdError('account_reauth_required', 'upstream account requires re-authorization');
    if (row.status !== 'active') throw new CcdError('account_unavailable', 'upstream account is disabled');
    return row;
  }

  /** Returns a credential valid for at least `upstreamRefreshSkewMs`. */
  async getValidCredential(accountId: string, opts: { force?: boolean } = {}): Promise<ValidCredential> {
    const row = this.loadActive(accountId);
    const { cred } = this.fromRow(row);
    const now = this.clock.now();
    if (cred.authType === 'api_key') return cred;
    if (!opts.force && cred.expiresAt !== null && cred.expiresAt > now + this.config.upstreamRefreshSkewMs) return cred;
    if (row.backoff_until !== null && row.backoff_until > now) {
      if (!opts.force && cred.expiresAt !== null && cred.expiresAt > now) return cred; // still usable while backing off
      throw new CcdError('temporarily_unavailable', 'upstream credential refresh is backing off', { retryAfter: Math.ceil((row.backoff_until - now) / 1000) });
    }
    // Single-flight: the map lookup and insertion happen synchronously.
    let p = this.inflight.get(accountId);
    if (!p) {
      p = this.refresh(accountId, row.credential_version).finally(() => this.inflight.delete(accountId));
      this.inflight.set(accountId, p);
    }
    return p;
  }

  private async refresh(accountId: string, seenVersion: number): Promise<ValidCredential> {
    const row = this.loadActive(accountId);
    const { cred, secret } = this.fromRow(row);
    const now = this.clock.now();
    if (secret.type !== 'oauth') return cred;
    // Someone else already refreshed since we looked: use the winner.
    if (row.credential_version !== seenVersion && secret.expires_at > now + this.config.upstreamRefreshSkewMs) return cred;

    this.upstreamRefreshCalls++;
    let res;
    try {
      const google = row.provider === 'antigravity';
      const fields = {
          grant_type: 'refresh_token',
          refresh_token: secret.refresh_token,
          client_id: secret.client_id ?? this.config.upstreamOAuthClientId,
          ...(google && secret.client_secret ? { client_secret: secret.client_secret } : {}),
          ...(secret.scope ? { scope: secret.scope } : {}),
      };
      const body = Buffer.from(google ? new URLSearchParams(fields).toString() : JSON.stringify(fields));
      res = await simpleRequest(google ? this.config.agyOAuthTokenUrl : this.config.upstreamOAuthTokenUrl, {
        method: 'POST',
        headers: { 'content-type': google ? 'application/x-www-form-urlencoded' : 'application/json', accept: 'application/json' },
        body,
        timeoutMs: this.config.upstreamRefreshTimeoutMs,
        maxBytes: 64 * 1024,
        allowInsecure: this.config.allowInsecureUpstream,
      });
    } catch (e) {
      this.log(`upstream refresh transport error account=${accountId} ${summarizeError(e)}`);
      this.backoff(accountId, 'refresh_transport_error');
      throw new CcdError('temporarily_unavailable', 'upstream credential refresh failed');
    }

    let parsed: unknown = null;
    try {
      parsed = JSON.parse(res.body.toString('utf8'));
    } catch {
      parsed = null;
    }
    if (res.status >= 400) {
      const code = isRecord(parsed) && typeof parsed['error'] === 'string' ? parsed['error'] : `http_${res.status}`;
      if (code === 'invalid_grant' || (res.status === 400 && code === 'invalid_client')) {
        this.repo.markReauthRequired(accountId, code, this.clock.now());
        this.log(`upstream refresh rejected account=${accountId} code=${code}; marked reauth_required`);
        throw new CcdError('account_reauth_required', 'upstream account requires re-authorization');
      }
      this.backoff(accountId, `refresh_${code}`.slice(0, 64));
      throw new CcdError('temporarily_unavailable', 'upstream credential refresh failed');
    }
    const tok = parseUpstreamTokenResponse(parsed);
    if (!tok) {
      this.backoff(accountId, 'refresh_invalid_response');
      throw new CcdError('temporarily_unavailable', 'upstream credential refresh returned an invalid response');
    }
    const updated: OAuthSecret = {
      ...secret,
      access_token: tok.access_token,
      refresh_token: tok.refresh_token ?? secret.refresh_token,
      expires_at: this.clock.now() + tok.expires_in * 1000,
      scope: tok.scope ?? secret.scope,
    };
    const ok = this.repo.casUpdateSecret(row, updated, this.clock.now(), { refreshed: true });
    this.failures.delete(accountId);
    if (!ok) {
      // CAS lost: never overwrite a rotated refresh token; read the winner.
      const winner = this.loadActive(accountId);
      return this.fromRow(winner).cred;
    }
    return {
      accountId,
      authType: 'oauth',
      accessToken: updated.access_token,
      credentialVersion: row.credential_version + 1,
      expiresAt: updated.expires_at,
    };
  }

  private backoff(accountId: string, code: string): void {
    const n = (this.failures.get(accountId) ?? 0) + 1;
    this.failures.set(accountId, n);
    const base = Math.min(1000 * 2 ** (n - 1), 5 * 60_000);
    const jitter = Math.floor(Math.random() * base * 0.2);
    const now = this.clock.now();
    this.repo.setBackoff(accountId, now + base + jitter, code, now);
  }

  /**
   * Cached `/api/oauth/profile` of the pinned account (TTL `profileCacheTtlMs`),
   * fetched single-flight with the account's own credential.
   */
  async getProfile(accountId: string): Promise<unknown> {
    const row = this.loadActive(accountId);
    const secret = this.repo.decrypt(row);
    if (secret.type !== 'oauth') throw new CcdError('unsupported_capability', 'API key accounts have no native profile');
    const now = this.clock.now();
    if (secret.profile_cache !== null && secret.profile_fetched_at !== null && now - secret.profile_fetched_at < this.config.profileCacheTtlMs) {
      return secret.profile_cache;
    }
    let p = this.profileInflight.get(accountId);
    if (!p) {
      p = this.fetchProfile(accountId).finally(() => this.profileInflight.delete(accountId));
      this.profileInflight.set(accountId, p);
    }
    return p;
  }

  private async fetchProfile(accountId: string): Promise<unknown> {
    const cred = await this.getValidCredential(accountId);
    const origin = resolveOrigin(this.config, 'api.anthropic.com');
    const base = `${origin.protocol}//${origin.hostname}:${origin.port}`;
    const res = await simpleRequest(`${base}/api/oauth/profile`, {
      method: 'GET',
      headers: { authorization: `Bearer ${cred.accessToken ?? ''}`, accept: 'application/json', host: origin.hostHeader },
      timeoutMs: this.config.upstreamConnectTimeoutMs,
      maxBytes: 1024 * 1024,
      allowInsecure: this.config.allowInsecureUpstream,
    }).catch(() => {
      throw new CcdError('upstream_error', 'profile fetch failed');
    });
    if (res.status !== 200) throw new CcdError('upstream_error', `profile fetch failed with status ${res.status}`, { status: res.status >= 500 ? 502 : res.status });
    let profile: unknown;
    try {
      profile = JSON.parse(res.body.toString('utf8'));
    } catch {
      throw new CcdError('upstream_error', 'profile response is not JSON');
    }
    // Persist the cache (CAS; on conflict just return the fresh value).
    for (let i = 0; i < 3; i++) {
      const row = this.loadActive(accountId);
      const secret = this.repo.decrypt(row);
      if (secret.type !== 'oauth') break;
      if (this.repo.casUpdateSecret(row, { ...secret, profile_cache: profile, profile_fetched_at: this.clock.now() }, this.clock.now())) break;
    }
    return profile;
  }
}
