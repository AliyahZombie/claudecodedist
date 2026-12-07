/** Service container shared by route handlers and the gateway. */
import type { AuditLog } from './admin/audit.js';
import type { SessionService } from './auth/sessions.js';
import type { TokenService } from './auth/tokens.js';
import type { UserRepository } from './auth/users.js';
import type { ServerConfig } from './config.js';
import type { Db } from './db/connection.js';
import type { ActiveRequestRegistry } from './http/abort.js';
import type { CredentialProvider } from './upstream/oauth-refresh.js';
import type { UpstreamRepository } from './upstream/repository.js';
import type { UsageQueries } from './usage/queries.js';
import type { UsageRepository } from './usage/repository.js';
import type { Clock } from './util.js';

export interface Services {
  db: Db;
  config: ServerConfig;
  clock: Clock;
  users: UserRepository;
  tokens: TokenService;
  sessions: SessionService;
  upstream: UpstreamRepository;
  credentials: CredentialProvider;
  usage: UsageRepository;
  queries: UsageQueries;
  audit: AuditLog;
  registry: ActiveRequestRegistry;
  /** attempt ids currently streaming in this process */
  liveAttempts: Set<string>;
  log: (msg: string) => void;
  /** revoke sessions in the DB and abort their in-flight requests */
  revokeSessions: (sessionIds: string[], reason: string) => void;
}
