/**
 * Child environment for the native CLI. Only the env object handed to spawn is
 * changed; ccdist never edits the user's shell environment or HOME. HOME, PATH,
 * TERM, locale and everything else unrelated stays as inherited.
 */
import { CONFLICTING_ENV, CONFLICTING_ENV_PREFIXES } from './adapter-2.1.337.js';

export const NO_PROXY_VALUE = 'localhost,127.0.0.1,::1';

export interface ChildEnvInput {
  proxyUrl: string;
  caCertPath: string;
  bundlePath: string;
  configDir: string;
}

export function buildChildEnv(parent: NodeJS.ProcessEnv, input: ChildEnvInput): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  const drop = new Set(CONFLICTING_ENV);
  for (const [k, v] of Object.entries(parent)) {
    if (v === undefined) continue;
    if (drop.has(k)) continue;
    if (CONFLICTING_ENV_PREFIXES.some((p) => k.startsWith(p))) continue;
    // ccdist's own settings are not meant for the child
    if (k.startsWith('CCDIST_')) continue;
    env[k] = v;
  }
  for (const k of ['HTTPS_PROXY', 'HTTP_PROXY', 'https_proxy', 'http_proxy']) env[k] = input.proxyUrl;
  env['NO_PROXY'] = NO_PROXY_VALUE;
  env['no_proxy'] = NO_PROXY_VALUE;
  env['NODE_EXTRA_CA_CERTS'] = input.caCertPath;
  env['SSL_CERT_FILE'] = input.bundlePath;
  env['CLAUDE_CONFIG_DIR'] = input.configDir;
  env['CLAUDE_SECURESTORAGE_CONFIG_DIR'] = input.configDir;
  // the run pins a verified CLI build; an in-place self-update from the isolated
  // context would replace the user's binary with an unverified version
  env['DISABLE_AUTOUPDATER'] = '1';
  return env;
}
