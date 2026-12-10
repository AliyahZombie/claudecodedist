import { join } from 'node:path';
import type { ChildEnvInput } from '../claude/environment.js';
import { NO_PROXY_VALUE } from '../claude/environment.js';

/** Only the spawned process gets a private HOME/XDG tree; the caller's environment is untouched. */
export function buildAgyChildEnv(parent: NodeJS.ProcessEnv, input: ChildEnvInput): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  const prefixes = ['CCDIST_', 'AGY_', 'ANTIGRAVITY_', 'GEMINI_', 'GOOGLE_', 'CLOUDSDK_', 'GCLOUD_', 'ANTHROPIC_', 'CLAUDE_', 'OPENAI_'];
  const drop = new Set(['HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS', 'ALL_PROXY', 'all_proxy', 'SSL_CERT_DIR', 'SSL_CERT_FILE', 'NODE_EXTRA_CA_CERTS']);
  for (const [key, value] of Object.entries(parent)) {
    if (value !== undefined && !drop.has(key) && !prefixes.some((prefix) => key.startsWith(prefix))) env[key] = value;
  }
  const childHome = process.platform === 'win32' ? input.configDir.replaceAll('/', '\\') : input.configDir;
  env['HOME'] = childHome;
  if (process.platform === 'win32') {
    env['USERPROFILE'] = childHome;
    env['APPDATA'] = join(childHome, 'AppData', 'Roaming');
    env['LOCALAPPDATA'] = join(childHome, 'AppData', 'Local');
    env['TEMP'] = env['TMP'] = join(childHome, 'AppData', 'Local', 'Temp');
  }
  env['XDG_CONFIG_HOME'] = join(childHome, '.config');
  env['XDG_DATA_HOME'] = join(childHome, '.local', 'share');
  env['XDG_CACHE_HOME'] = join(childHome, '.cache');
  for (const key of ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy']) env[key] = input.proxyUrl;
  env['NO_PROXY'] = env['no_proxy'] = NO_PROXY_VALUE;
  env['SSL_CERT_FILE'] = input.bundlePath;
  env['AGY_CA_CERT'] = input.caCertPath;
  env['NODE_EXTRA_CA_CERTS'] = input.caCertPath;
  env['AGY_CLI_FORCE_FILE_TOKEN_STORAGE'] = 'true';
  env['AGY_CLI_DISABLE_AUTO_UPDATE'] = 'true';
  return env;
}
