/** Async scrypt password hashing: `scrypt$v1$N$r$p$salt$hash` (base64url salt/hash). */
import { randomBytes, scrypt as scryptCb, type ScryptOptions } from 'node:crypto';
import { Semaphore, safeEqual } from '../util.js';

const KEYLEN = 32;
const limiter = new Semaphore(2);

function scrypt(password: string, salt: Buffer, keylen: number, opts: ScryptOptions): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scryptCb(password, salt, keylen, opts, (err, key) => (err ? reject(err) : resolve(key)));
  });
}

export interface ScryptParams {
  N: number;
  r: number;
  p: number;
  maxmem: number;
}

export async function hashPassword(password: string, params: ScryptParams): Promise<string> {
  if (password.length < 8 || password.length > 1024) throw new Error('password length must be 8..1024');
  const salt = randomBytes(16);
  const key = await limiter.use(() => scrypt(password, salt, KEYLEN, params));
  return `scrypt$v1$${params.N}$${params.r}$${params.p}$${salt.toString('base64url')}$${key.toString('base64url')}`;
}

/** Constant-time verification. A malformed/absent hash still burns comparable work. */
export async function verifyPassword(password: string, stored: string | null, fallback: ScryptParams): Promise<boolean> {
  const parts = stored?.split('$') ?? [];
  let N = fallback.N;
  let r = fallback.r;
  let p = fallback.p;
  let salt = randomBytes(16);
  let expected: Buffer | null = null;
  if (parts.length === 7 && parts[0] === 'scrypt' && parts[1] === 'v1') {
    N = Number(parts[2]);
    r = Number(parts[3]);
    p = Number(parts[4]);
    salt = Buffer.from(parts[5] as string, 'base64url');
    expected = Buffer.from(parts[6] as string, 'base64url');
  }
  if (!Number.isSafeInteger(N) || !Number.isSafeInteger(r) || !Number.isSafeInteger(p) || N > 1 << 20 || r > 32 || p > 16) return false;
  const maxmem = Math.max(fallback.maxmem, 256 * N * r + 1024 * 1024);
  const key = await limiter.use(() => scrypt(password, salt, expected?.length ?? KEYLEN, { N, r, p, maxmem }));
  return expected !== null && safeEqual(key, expected);
}
