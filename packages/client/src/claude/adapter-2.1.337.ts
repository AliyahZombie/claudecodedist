/**
 * Native storage adapter for Claude Code 2.1.337 (Linux native build).
 *
 * The CLI is pointed at `<CCDIST_HOME>/runs/<run-id>/claude/` through
 * CLAUDE_CONFIG_DIR and CLAUDE_SECURESTORAGE_CONFIG_DIR. Inside it this adapter
 * writes three 0600 files, built only from the run session ccdist received from
 * its own server — never from the user's real ~/.claude or ~/.claude.json:
 *
 *   .credentials.json  { claudeAiOauth: { accessToken, refreshToken, expiresAt(ms),
 *                        scopes, subscriptionType, rateLimitTier } }
 *                        — run-session gateway tokens. `refreshTokenExpiresAt` is
 *                        deliberately omitted: with it 2.1.337 prints a "sign-in
 *                        ends …, run claude auth login" warning on every start,
 *                        which is wrong advice for per-run ccdist sessions.
 *   .claude.json       { oauthAccount: <whitelisted camelCase projection>,
 *                        userID, machineID }  — CCDist-owned identity
 *   settings.json      CCDist-owned safe user preferences (no credentials/hooks/plugins/MCP/trust copied)
 *
 * Field names/paths are this build's schema, verified with isolated fixtures
 * (`claude auth status --json` → loggedIn:true, authMethod:"claude.ai",
 * apiProvider:"firstParty"); they are not a cross-version promise.
 */
import type { AccountContext, RunSessionResponse } from '@ccdist/shared';
import { writeJsonAtomic } from '../state/atomic-store.js';
import { join } from 'node:path';
import { sanitizeClaudeSettings } from '../state/claude-settings.js';

export const ADAPTER_VERSION = '2.1.337';
export const SUPPORTED_CLAUDE_VERSIONS: readonly string[] = [ADAPTER_VERSION];
export const CREDENTIALS_FILE = '.credentials.json';
export const GLOBAL_CONFIG_FILE = '.claude.json';
export const SETTINGS_FILE = 'settings.json';

/**
 * Environment variables that would make 2.1.337 take credentials, endpoints or
 * TLS trust from somewhere other than the isolated stored login + loopback proxy.
 */
export const CONFLICTING_ENV: readonly string[] = [
  // proxy selection (ALL_PROXY would bypass the per-scheme proxies we set)
  'ALL_PROXY', 'all_proxy',
  // credential injection
  'CLAUDE_CODE_OAUTH_TOKEN', 'CLAUDE_CODE_OAUTH_REFRESH_TOKEN', 'CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR',
  'CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR', 'CLAUDE_CODE_API_KEY_HELPER_TTL_MS', 'CLAUDE_CODE_OAUTH_SCOPES',
  'ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_CUSTOM_HEADERS',
  // endpoint / provider switching
  'ANTHROPIC_BASE_URL', 'ANTHROPIC_UNIX_SOCKET', 'CLAUDE_CODE_CUSTOM_OAUTH_URL', 'CLAUDE_CODE_OAUTH_CLIENT_ID',
  'CLAUDE_CODE_USE_BEDROCK', 'CLAUDE_CODE_USE_VERTEX', 'CLAUDE_CODE_USE_FOUNDRY',
  'ANTHROPIC_BEDROCK_BASE_URL', 'ANTHROPIC_VERTEX_BASE_URL', 'ANTHROPIC_FOUNDRY_BASE_URL', 'ANTHROPIC_FOUNDRY_API_KEY',
  'CLAUDE_CODE_SKIP_BEDROCK_AUTH', 'CLAUDE_CODE_SKIP_VERTEX_AUTH', 'CLAUDE_CODE_SKIP_FOUNDRY_AUTH', 'AWS_BEARER_TOKEN_BEDROCK',
  // TLS bypass / runtime injection
  'NODE_TLS_REJECT_UNAUTHORIZED', 'NODE_OPTIONS', 'NODE_USE_ENV_PROXY', 'BUN_OPTIONS',
  'CLAUDE_CODE_CLIENT_CERT', 'CLAUDE_CODE_CLIENT_KEY', 'CLAUDE_CODE_CLIENT_KEY_PASSPHRASE',
  // parent Claude Code session linkage (a ccdist run is its own top-level session)
  'CLAUDECODE', 'CLAUDE_PID', 'CLAUDE_CODE_ENTRYPOINT', 'CLAUDE_CODE_SESSION_ID', 'CLAUDE_CODE_CHILD_SESSION',
  'CLAUDE_CODE_SESSION_ATTENDED', 'CLAUDE_CODE_EXECPATH', 'CLAUDE_AGENT_SDK_VERSION', 'CLAUDE_CODE_CHILD_NOTES_DIR',
  'CLAUDE_CODE_STARTER_READS_FOLDER_SETTINGS', 'CLAUDE_CODE_SSE_PORT',
];
/** prefixes removed wholesale (parent-session IPC endpoints and their secrets) */
export const CONFLICTING_ENV_PREFIXES: readonly string[] = ['CLAUDE_CODE_MESSAGING_'];

export interface ClaudeCredentialsFile {
  claudeAiOauth: {
    accessToken: string;
    refreshToken: string;
    expiresAt: number;
    scopes: string[];
    subscriptionType: string | null;
    rateLimitTier: string | null;
  };
}

export function buildCredentials(run: RunSessionResponse, nowMs = Date.now()): ClaudeCredentialsFile {
  const scopes = run.scope.split(' ').filter((s) => s.length > 0);
  return {
    claudeAiOauth: {
      accessToken: run.access_token,
      refreshToken: run.refresh_token,
      // wire expires_in is seconds; this file stores epoch milliseconds
      expiresAt: nowMs + run.expires_in * 1000,
      scopes,
      // only verified account context values; nothing is invented
      subscriptionType: run.account_context.subscription_type,
      rateLimitTier: run.account_context.rate_limit_tier,
    },
  };
}

export interface OAuthAccountProjection {
  accountUuid?: string;
  emailAddress?: string;
  organizationUuid?: string;
  displayName?: string;
  organizationName?: string;
}

/** snake_case account context → this build's camelCase `oauthAccount`, whitelisted, nulls omitted. */
export function projectOAuthAccount(ctx: AccountContext): OAuthAccountProjection | null {
  const out: OAuthAccountProjection = {};
  if (ctx.account_uuid) out.accountUuid = ctx.account_uuid;
  if (ctx.email_address) out.emailAddress = ctx.email_address;
  if (ctx.organization_uuid) out.organizationUuid = ctx.organization_uuid;
  if (ctx.display_name) out.displayName = ctx.display_name;
  if (ctx.organization_name) out.organizationName = ctx.organization_name;
  return out.accountUuid ? out : null;
}

export interface GlobalConfigFile {
  oauthAccount?: OAuthAccountProjection;
  userID: string;
  machineID: string;
  hasCompletedOnboarding: true;
}

export function buildGlobalConfig(run: RunSessionResponse, machineId: string): GlobalConfigFile {
  const acct = projectOAuthAccount(run.account_context);
  return {
    ...(acct ? { oauthAccount: acct } : {}),
    // service-owned 64-hex device id for (user, installation): the CLI derives
    // metadata.device_id from userID, so the gateway sees the id it issued.
    userID: run.device_id,
    machineID: machineId,
    // Native `claude auth login` sets this after a successful stored login.
    // CCDist already provisioned that login; without this the interactive setup
    // asks the user to sign in again and overwrites the gateway credentials.
    // Workspace trust and permission consent remain the CLI's own decisions.
    hasCompletedOnboarding: true,
  };
}

/**
 * Whitelisted CCDist user settings. Nothing from the user's real settings, hooks,
 * plugins, MCP configuration or trust state is copied. Project-level settings
 * in the working directory still load through the CLI's own mechanism.
 */
export function buildSettings(settings: unknown = {}): Record<string, unknown> {
  return sanitizeClaudeSettings(settings);
}

export interface WrittenRunFiles {
  configDir: string;
  credentialsPath: string;
  globalConfigPath: string;
  settingsPath: string;
}

/** Write the three isolated files (atomic, 0600) into an existing 0700 dir. */
export function writeIsolatedLogin(configDir: string, run: RunSessionResponse, machineId: string, nowMs = Date.now(), settings: unknown = {}): WrittenRunFiles {
  const files: WrittenRunFiles = {
    configDir,
    credentialsPath: join(configDir, CREDENTIALS_FILE),
    globalConfigPath: join(configDir, GLOBAL_CONFIG_FILE),
    settingsPath: join(configDir, SETTINGS_FILE),
  };
  writeJsonAtomic(files.credentialsPath, buildCredentials(run, nowMs));
  writeJsonAtomic(files.globalConfigPath, buildGlobalConfig(run, machineId));
  writeJsonAtomic(files.settingsPath, buildSettings(settings));
  return files;
}

/**
 * Paths 2.1.337 was observed (strace, isolated fixture) to read OUTSIDE
 * CLAUDE_CONFIG_DIR that may carry a competing identity/credential source: the
 * Anthropic profile config under `$XDG_CONFIG_HOME/anthropic` (default
 * `~/.config/anthropic`). ccdist does not redirect XDG_CONFIG_HOME (that would
 * change git/tool configuration for every command the CLI runs); it only checks
 * for existence (lstat, contents are never read) and warns.
 *
 * Other observed out-of-dir activity, not credential related and left as is:
 *   - read probes of `~/.claude/state/unattended-serving-consent.json` and
 *     `~/.claude/remote/run` (HOME-hard-coded; ccdist never touches ~/.claude);
 *   - per-cwd MCP logs in `$XDG_CACHE_HOME/claude-cli-nodejs/<cwd>/` and a
 *     version-in-use lock in `$XDG_STATE_HOME/claude/locks/` (removed on exit).
 */
export function outsideConfigDirCredentialSources(env: NodeJS.ProcessEnv, home: string): string[] {
  const xdg = env['XDG_CONFIG_HOME'] && env['XDG_CONFIG_HOME'].startsWith('/') ? env['XDG_CONFIG_HOME'] : join(home, '.config');
  return [join(xdg, 'anthropic', 'active_config'), join(xdg, 'anthropic', 'configs')];
}

/** Parse `claude --version` output ("2.1.337 (Claude Code)"). */
export function parseClaudeVersion(out: string): string | null {
  const m = /^\s*(\d+\.\d+\.\d+)\b/.exec(out);
  return m ? (m[1] as string) : null;
}
