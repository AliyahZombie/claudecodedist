import { execFile } from 'node:child_process';
import { join } from 'node:path';
import type { RunSessionResponse } from '@ccdist/shared';
import { networkError } from '../errors.js';
import { ensurePrivateDir } from '../state/paths.js';
import { writeJsonAtomic } from '../state/atomic-store.js';
import { sanitizeAgySettings } from '../state/agy-settings.js';
import { resolveNativeExecutable } from '../claude/launch.js';

export const resolveAgyExecutable = (env: NodeJS.ProcessEnv = process.env): string => resolveNativeExecutable('agy', env);

export function agyVersion(path: string, env: NodeJS.ProcessEnv): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(path, ['--version'], { env, shell: false, timeout: 30_000, maxBuffer: 64 * 1024 }, (error, stdout) => {
      if (error) return reject(networkError('`agy --version` failed'));
      const version = /^(\d+\.\d+\.\d+)\s*$/.exec(String(stdout));
      if (!version) return reject(networkError('could not parse `agy --version` output'));
      resolve(version[1]!);
    });
  });
}

export function writeIsolatedAgyLogin(home: string, run: RunSessionResponse, now = Date.now(), settings: Record<string, unknown> = {}) {
  if (run.account_context.provider !== 'antigravity' || run.account_context.auth_type !== 'oauth') throw networkError('agy requires an Antigravity Google OAuth account');
  ensurePrivateDir(home);
  for (const relative of ['.gemini', '.gemini/antigravity-cli', '.gemini/antigravity-cli/cache', '.gemini/config', '.config', '.config/antigravity', '.cache', '.local', '.local/share']) ensurePrivateDir(join(home, relative));
  if (process.platform === 'win32') for (const relative of ['AppData', 'AppData/Roaming', 'AppData/Local', 'AppData/Local/Temp']) ensurePrivateDir(join(home, relative));
  const app = join(home, '.gemini', 'antigravity-cli');
  const tokenPath = join(app, 'antigravity-oauth-token');
  writeJsonAtomic(tokenPath, {
    token: { access_token: run.access_token, token_type: 'Bearer', refresh_token: run.refresh_token,
      expiry: new Date(Math.min(now + run.expires_in * 1000, Date.parse(run.session_expires_at))).toISOString(), expires_in: run.expires_in },
    auth_method: 'consumer', id_token_email: run.account_context.email_address ?? 'user@ccdist.invalid',
  });
  const settingsPath = join(app, 'settings.json');
  writeJsonAtomic(settingsPath, sanitizeAgySettings(settings));
  // This is the CLI's local appearance tour, not Google's server-side eligibility.
  writeJsonAtomic(join(app, 'cache', 'onboarding.json'), { consumerOnboardingComplete: true, onboardingComplete: true, enterpriseOnboardingComplete: false });
  writeJsonAtomic(join(home, '.gemini', 'config', 'config.json'), {});
  return { configDir: home, settingsPath, tokenPath };
}
