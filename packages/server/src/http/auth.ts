/** Bearer extraction, authentication and RBAC guards. */
import type { IncomingMessage } from 'node:http';
import { CcdError } from '@ccdist/shared';
import type { AuthContext, TokenService } from '../auth/tokens.js';

export function bearerFrom(req: IncomingMessage): string | undefined {
  const h = req.headers['authorization'];
  if (typeof h !== 'string') return undefined;
  const m = /^Bearer ([A-Za-z0-9._~+/=-]{1,512})$/.exec(h.trim());
  return m ? m[1] : undefined;
}

export function requireAuth(req: IncomingMessage, tokens: TokenService, now: number): AuthContext {
  const b = bearerFrom(req);
  if (!b) throw new CcdError('unauthenticated', 'missing bearer token');
  return tokens.authenticate(b, now);
}

export function requireScope(ctx: AuthContext, scope: string): void {
  if (!ctx.scopes.includes(scope)) throw new CcdError('insufficient_scope', `token lacks scope ${scope}`);
}

/** Control-plane APIs (me/usage/run-sessions) require a control session token. */
export function requireControl(ctx: AuthContext): void {
  if (ctx.session.kind !== 'control') throw new CcdError('insufficient_scope', 'a control session token is required');
  requireScope(ctx, 'ccdist:control');
}

export function requireAdmin(ctx: AuthContext): void {
  requireControl(ctx);
  if (ctx.user.role !== 'admin') throw new CcdError('forbidden', 'admin role required');
}
