import { closeSync, openSync, readSync, realpathSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { networkError } from '../errors.js';
import { resolveNativeExecutable } from '../claude/launch.js';
import { writeJsonAtomic } from '../state/atomic-store.js';
import type { RunSessionResponse } from '@ccdist/shared';
import { writeIsolatedAgyLogin } from './adapter-1.5.27.js';

export const resolveAgyAppExecutable = (env: NodeJS.ProcessEnv): string => resolveNativeExecutable('antigravity', env);

/** Read the Electron application's package metadata without starting a GUI or trusting its arguments. */
export function agyAppVersion(executable: string): string {
  let fd: number | undefined;
  try {
    fd = openSync(join(dirname(realpathSync(executable)), 'resources', 'app.asar'), 'r');
    const header = Buffer.alloc(16);
    if (readSync(fd, header, 0, 16, 0) !== 16 || header.readUInt32LE(0) !== 4) throw new Error('invalid asar');
    const headerSize = header.readUInt32LE(4), jsonSize = header.readUInt32LE(12);
    if (headerSize > 16 * 1024 * 1024 || jsonSize > headerSize - 8) throw new Error('invalid asar header');
    const data = Buffer.alloc(jsonSize);
    if (readSync(fd, data, 0, jsonSize, 16) !== jsonSize) throw new Error('truncated asar');
    const entry = JSON.parse(data.toString('utf8')).files['package.json'];
    const offset = Number(entry.offset), size = entry.size;
    if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(size) || size < 1 || size > 64 * 1024) throw new Error('invalid package metadata');
    const pkg = Buffer.alloc(size);
    if (readSync(fd, pkg, 0, size, 8 + headerSize + offset) !== size) throw new Error('truncated package metadata');
    const metadata = JSON.parse(pkg.toString('utf8'));
    if (metadata.name !== 'antigravity' || metadata.version !== '2.39.0') throw new Error('unsupported application version');
    return metadata.version;
  } catch (e) {
    throw networkError(`cannot verify Antigravity App 2.39.0 at ${executable}: ${(e as Error).message}`);
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

export function writeIsolatedAgyAppLogin(home: string, run: RunSessionResponse) {
  const files = writeIsolatedAgyLogin(home, run);
  writeJsonAtomic(join(home, '.gemini', 'jetski-standalone-oauth-token'), {
    token: { access_token: run.access_token, token_type: 'Bearer', refresh_token: run.refresh_token,
      expiry: new Date(Math.min(Date.now() + run.expires_in * 1000, Date.parse(run.session_expires_at))).toISOString(), expires_in: run.expires_in },
    auth_method: 'consumer', id_token_email: run.account_context.email_address ?? 'user@ccdist.invalid',
  });
  return files;
}
