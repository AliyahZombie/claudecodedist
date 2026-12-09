/**
 * Opaque tokens `ccd_<boot|acc|ref>_<43 base64url chars>` (256-bit). Only the
 * SHA-256 hex of the full token is stored. Refresh rotation runs in one
 * `BEGIN IMMEDIATE` transaction; reuse inside a short race window is rejected
 * without revoking, reuse after it revokes the whole session tree.
 */
import { randomBytes } from 'node:crypto';
import { CcdError, TOKEN_PREFIX, type OAuthErrorCode, type TokenKind, type TokenPair } from '@ccdist/shared';
import type { ServerConfig } from '../config.js';
import { getRow, immediate, run, type Db } from '../db/connection.js';
import { sha256Hex, uuid } from '../util.js';
import { getSession, revokeSessionCascade, sessionAccountContext, sessionScopes, type SessionRow } from './sessions.js';
import type { UserRow } from './users.js';

export const TOKEN_RE = /^ccd_(boot|acc|ref)_[A-Za-z0-9_-]{43}$/;

export function generateToken(kind: TokenKind): string {
  return `${TOKEN_PREFIX[kind]}${randomBytes(32).toString('base64url')}`;
}

export function hashToken(token: string): string {
  return sha256Hex(token);
}

export interface TokenRow {
  id: string;
  user_id: string;
  session_id: string | null;
  kind: 'bootstrap' | 'access' | 'refresh';
  token_hash: string;
  scope_json: string;
  created_at: number;
  expires_at: number;
  last_used_at: number | null;
  used_at: number | null;
  rotated_to_id: string | null;
  revoked_at: number | null;
  revoke_reason: string | null;
}

export interface AuthContext {
  user: UserRow;
  session: SessionRow;
  parent: SessionRow | null;
  scopes: string[];
  tokenId: string;
}

export type RotateResult =
  | { ok: true; pair: TokenPair; session: SessionRow }
  | { ok: false; error: OAuthErrorCode; description: string; revokedSessions?: string[] };

export class TokenService {
  constructor(
    private readonly db: Db,
    private readonly config: ServerConfig,
  ) {}

  private insert(kind: TokenRow['kind'], userId: string, sessionId: string | null, scopes: string[], now: number, expiresAt: number): { id: string; token: string } {
    const token = generateToken(kind === 'bootstrap' ? 'bootstrap' : kind);
    const id = uuid();
    run(
      this.db,
      `INSERT INTO client_tokens(id,user_id,session_id,kind,token_hash,scope_json,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?)`,
      id,
      userId,
      sessionId,
      kind,
      hashToken(token),
      JSON.stringify(scopes),
      now,
      expiresAt,
    );
    return { id, token };
  }

  issueBootstrap(userId: string, ttlSec: number, now: number): { id: string; token: string; expiresAt: number } {
    const expiresAt = now + ttlSec * 1000;
    const { id, token } = this.insert('bootstrap', userId, null, [], now, expiresAt);
    return { id, token, expiresAt };
  }

  private refreshLifetimeEnd(session: SessionRow, now: number): number {
    const sliding = session.kind === 'control' ? this.config.controlRefreshSlidingSec : this.config.runSessionMaxSec;
    return Math.min(now + sliding * 1000, session.expires_at);
  }

  /** Issue an access + refresh pair for `session` (call inside a transaction). */
  issuePair(session: SessionRow, now: number): TokenPair & { refreshId: string } {
    const scopes = sessionScopes(session);
    const accessExp = Math.min(now + this.config.accessTokenTtlSec * 1000, session.expires_at);
    const refreshExp = this.refreshLifetimeEnd(session, now);
    const access = this.insert('access', session.user_id, session.id, scopes, now, accessExp);
    const refresh = this.insert('refresh', session.user_id, session.id, scopes, now, refreshExp);
    return {
      access_token: access.token,
      refresh_token: refresh.token,
      expires_in: Math.max(0, Math.floor((accessExp - now) / 1000)),
      refresh_token_expires_in: Math.max(0, Math.floor((refreshExp - now) / 1000)),
      scope: scopes.join(' '),
      refreshId: refresh.id,
    };
  }

  /** Consume a single-use bootstrap token (inside a transaction). */
  consumeBootstrap(token: string, now: number): string {
    if (!TOKEN_RE.test(token) || !token.startsWith(TOKEN_PREFIX.bootstrap)) throw new CcdError('invalid_credentials', 'invalid bootstrap token');
    const row = getRow<TokenRow>(this.db, "SELECT * FROM client_tokens WHERE token_hash=? AND kind='bootstrap'", hashToken(token));
    if (!row || row.revoked_at !== null || row.used_at !== null || row.expires_at <= now) {
      throw new CcdError('invalid_credentials', 'invalid bootstrap token');
    }
    run(this.db, 'UPDATE client_tokens SET used_at=?, last_used_at=? WHERE id=? AND used_at IS NULL', now, now, row.id);
    return row.user_id;
  }

  /** Access token validation: format → hash → kind/expiry/revocation → session/parent/user. */
  authenticate(bearer: string | undefined, now: number): AuthContext {
    if (!bearer || !TOKEN_RE.test(bearer) || !bearer.startsWith(TOKEN_PREFIX.access)) throw new CcdError('invalid_token', 'invalid access token');
    const tok = getRow<TokenRow>(this.db, "SELECT * FROM client_tokens WHERE token_hash=? AND kind='access'", hashToken(bearer));
    if (!tok || tok.revoked_at !== null || tok.session_id === null) throw new CcdError('invalid_token', 'invalid access token');
    if (tok.expires_at <= now) throw new CcdError('token_expired', 'access token expired');
    const session = getSession(this.db, tok.session_id);
    if (!session || session.revoked_at !== null || session.user_id !== tok.user_id) throw new CcdError('invalid_token', 'session revoked');
    if (session.expires_at <= now) throw new CcdError('session_expired', 'session expired; log in again');
    let parent: SessionRow | null = null;
    if (session.parent_session_id) {
      parent = getSession(this.db, session.parent_session_id) ?? null;
      if (!parent || parent.revoked_at !== null || parent.expires_at <= now) throw new CcdError('invalid_token', 'parent session revoked');
    }
    const user = getRow<UserRow>(this.db, 'SELECT * FROM users WHERE id=?', tok.user_id);
    if (!user) throw new CcdError('invalid_token', 'invalid access token');
    if (user.status !== 'active') throw new CcdError('user_disabled', 'user is disabled');
    if (tok.last_used_at === null || now - tok.last_used_at > 60_000) {
      run(this.db, 'UPDATE client_tokens SET last_used_at=? WHERE id=?', now, tok.id);
    }
    return { user, session, parent, scopes: JSON.parse(tok.scope_json) as string[], tokenId: tok.id };
  }

  /**
   * Atomic refresh rotation. `expectKind` keeps control and run refresh tokens
   * apart (`/api/auth/refresh` vs native `/v1/oauth/token`).
   */
  rotate(refreshToken: string, expectKind: 'control' | 'run', now: number, expectProvider?: 'anthropic' | 'antigravity'): RotateResult {
    if (!TOKEN_RE.test(refreshToken) || !refreshToken.startsWith(TOKEN_PREFIX.refresh)) {
      return { ok: false, error: 'invalid_grant', description: 'invalid refresh token' };
    }
    return immediate(this.db, (): RotateResult => {
      const tok = getRow<TokenRow>(this.db, "SELECT * FROM client_tokens WHERE token_hash=? AND kind='refresh'", hashToken(refreshToken));
      if (!tok || tok.session_id === null) return { ok: false, error: 'invalid_grant', description: 'invalid refresh token' };
      const session = getSession(this.db, tok.session_id);
      if (!session || session.kind !== expectKind) return { ok: false, error: 'invalid_grant', description: 'invalid refresh token' };
      if (expectProvider && (sessionAccountContext(session).provider ?? 'anthropic') !== expectProvider) return { ok: false, error: 'invalid_grant', description: 'refresh token belongs to another provider' };
      if (tok.revoked_at !== null || session.revoked_at !== null) return { ok: false, error: 'invalid_grant', description: 'refresh token revoked' };
      if (tok.rotated_to_id !== null || tok.used_at !== null) {
        const usedAt = tok.used_at ?? 0;
        if (now - usedAt <= this.config.refreshReuseWindowMs) {
          // concurrent duplicate: reject, but do not punish the winner's new tokens
          return { ok: false, error: 'invalid_grant', description: 'refresh token already used' };
        }
        const revoked = revokeSessionCascade(this.db, session.id, 'refresh_token_replay', now);
        return { ok: false, error: 'invalid_grant', description: 'refresh token reuse detected; session revoked', revokedSessions: revoked };
      }
      if (tok.expires_at <= now || session.expires_at <= now) return { ok: false, error: 'invalid_grant', description: 'refresh token expired; log in again' };
      if (session.parent_session_id) {
        const parent = getSession(this.db, session.parent_session_id);
        if (!parent || parent.revoked_at !== null || parent.expires_at <= now) return { ok: false, error: 'invalid_grant', description: 'parent session revoked' };
      }
      const user = getRow<UserRow>(this.db, 'SELECT * FROM users WHERE id=?', session.user_id);
      if (!user || user.status !== 'active') return { ok: false, error: 'access_denied', description: 'user is disabled' };
      const account = getRow<{ status: string }>(this.db, 'SELECT status FROM upstream_accounts WHERE id=?', session.upstream_account_id);
      if (!account || account.status === 'disabled') return { ok: false, error: 'access_denied', description: 'upstream account disabled' };
      const pair = this.issuePair(session, now);
      const r = run(this.db, 'UPDATE client_tokens SET used_at=?, last_used_at=?, rotated_to_id=? WHERE id=? AND used_at IS NULL', now, now, pair.refreshId, tok.id);
      if (r.changes !== 1) throw new CcdError('internal_error', 'refresh rotation conflict');
      const { refreshId: _ignored, ...wire } = pair;
      return { ok: true, pair: wire, session };
    });
  }
}
