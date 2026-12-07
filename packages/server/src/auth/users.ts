/** User repository (role/status/quota). */
import { CcdError, toIso, USERNAME_RE, type Role, type UserStatus, type UserView } from '@ccdist/shared';
import { allRows, getRow, run, type Db } from '../db/connection.js';
import { uuid } from '../util.js';

export interface UserRow {
  id: string;
  username: string;
  password_hash: string | null;
  role: Role;
  status: UserStatus;
  quota_daily_tokens: number | null;
  quota_monthly_tokens: number | null;
  max_concurrent_requests: number;
  created_at: number;
  updated_at: number;
}

export function userView(u: UserRow): UserView {
  return {
    id: u.id,
    username: u.username,
    role: u.role,
    status: u.status,
    quota_daily_tokens: u.quota_daily_tokens,
    quota_monthly_tokens: u.quota_monthly_tokens,
    max_concurrent_requests: u.max_concurrent_requests,
    has_password: u.password_hash !== null,
    created_at: toIso(u.created_at),
    updated_at: toIso(u.updated_at),
  };
}

export class UserRepository {
  constructor(private readonly db: Db) {}

  create(input: {
    username: string;
    role: Role;
    passwordHash?: string | null;
    quotaDaily?: number | null;
    quotaMonthly?: number | null;
    maxConcurrent?: number;
    now: number;
  }): UserRow {
    if (!USERNAME_RE.test(input.username)) throw new CcdError('validation_failed', 'invalid username');
    if (this.byUsername(input.username)) throw new CcdError('conflict', 'username already exists');
    const id = uuid();
    run(
      this.db,
      `INSERT INTO users(id,username,password_hash,role,status,quota_daily_tokens,quota_monthly_tokens,max_concurrent_requests,created_at,updated_at)
       VALUES (?,?,?,?,'active',?,?,?,?,?)`,
      id,
      input.username,
      input.passwordHash ?? null,
      input.role,
      input.quotaDaily ?? null,
      input.quotaMonthly ?? null,
      input.maxConcurrent ?? 4,
      input.now,
      input.now,
    );
    return this.get(id) as UserRow;
  }

  get(id: string): UserRow | undefined {
    return getRow<UserRow>(this.db, 'SELECT * FROM users WHERE id=?', id);
  }

  byUsername(username: string): UserRow | undefined {
    return getRow<UserRow>(this.db, 'SELECT * FROM users WHERE username=?', username);
  }

  list(): UserRow[] {
    return allRows<UserRow>(this.db, 'SELECT * FROM users ORDER BY created_at, id');
  }

  countAdmins(): number {
    return (getRow<{ n: number }>(this.db, "SELECT COUNT(*) AS n FROM users WHERE role='admin'")?.n ?? 0);
  }

  update(
    id: string,
    patch: { role?: Role; status?: UserStatus; quotaDaily?: number | null; quotaMonthly?: number | null; maxConcurrent?: number; passwordHash?: string | null },
    now: number,
  ): UserRow {
    const sets: string[] = [];
    const params: (string | number | null)[] = [];
    const add = (col: string, v: string | number | null) => {
      sets.push(`${col}=?`);
      params.push(v);
    };
    if (patch.role !== undefined) add('role', patch.role);
    if (patch.status !== undefined) add('status', patch.status);
    if (patch.quotaDaily !== undefined) add('quota_daily_tokens', patch.quotaDaily);
    if (patch.quotaMonthly !== undefined) add('quota_monthly_tokens', patch.quotaMonthly);
    if (patch.maxConcurrent !== undefined) add('max_concurrent_requests', patch.maxConcurrent);
    if (patch.passwordHash !== undefined) add('password_hash', patch.passwordHash);
    if (sets.length > 0) {
      add('updated_at', now);
      params.push(id);
      run(this.db, `UPDATE users SET ${sets.join(', ')} WHERE id=?`, ...params);
    }
    const u = this.get(id);
    if (!u) throw new CcdError('not_found', 'user not found');
    return u;
  }
}
