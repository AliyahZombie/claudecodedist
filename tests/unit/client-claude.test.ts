import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  ADAPTER_VERSION,
  buildChildEnv,
  buildCredentials,
  buildGlobalConfig,
  buildSettings,
  claudeVersion,
  CliError,
  CONFLICTING_ENV,
  ensurePrivateDir,
  NO_PROXY_VALUE,
  outsideConfigDirCredentialSources,
  parseClaudeVersion,
  projectOAuthAccount,
  resolveClaudeExecutable,
  writeIsolatedLogin,
} from '@ccdist/client';
import type { RunSessionResponse } from '@ccdist/shared';
import { auditHashes, CCDIST_MAIN, REAL_CLAUDE_BIN, REAL_CLAUDE_FILES } from '../helpers/ccdist.js';

const base = mkdtempSync(join(tmpdir(), 'ccdist-unit-claude-'));
const mode = (p: string) => lstatSync(p).mode & 0o777;
let hashesBefore: Record<string, string | null> = {};
before(async () => {
  hashesBefore = await auditHashes(REAL_CLAUDE_FILES);
});
after(async () => {
  rmSync(base, { recursive: true, force: true });
  assert.deepEqual(await auditHashes(REAL_CLAUDE_FILES), hashesBefore, 'real ~/.claude files unchanged');
});

const CAPS = { messages: true, nativeProfile: true, remoteSettings: true, policyLimits: true, mcpCatalog: true, mcpProxy: true, nativeStoredLogin: true, ccAuxiliary: true };
function runSession(over: Partial<RunSessionResponse['account_context']> = {}): RunSessionResponse {
  return {
    access_token: `ccd_acc_${'a'.repeat(43)}`,
    refresh_token: `ccd_ref_${'r'.repeat(43)}`,
    expires_in: 900,
    refresh_token_expires_in: 604800,
    scope: 'user:inference user:profile  user:mcp_servers',
    session_id: 'sess-1',
    run_id: '11111111-2222-4333-8444-555555555555',
    context_version: 4,
    device_id: 'd'.repeat(64),
    session_expires_at: new Date(Date.now() + 7 * 86400_000).toISOString(),
    account_context: {
      context_version: 4,
      auth_type: 'oauth',
      account_uuid: '0a0a0a0a-1111-4222-8333-444444444444',
      email_address: 'pool-1@example.test',
      display_name: 'Pool One',
      organization_uuid: '0b0b0b0b-1111-4222-8333-444444444444',
      organization_name: 'Example Org',
      organization_type: 'claude_max',
      rate_limit_tier: 'default_claude_max_20x',
      subscription_type: 'max',
      capabilities: CAPS,
      ...over,
    },
    client_config: {
      protocol_version: 1,
      config_version: 1,
      server_url: null,
      managed_hosts: ['api.anthropic.com'],
      routes: [],
      limits: { max_request_body_bytes: 1, max_messages_body_bytes: 1 },
      compatible_claude_code_versions: ['2.1.337'],
      capabilities: CAPS,
      expires_at: new Date().toISOString(),
    },
  };
}

describe('claude 2.1.337 adapter: isolated login files', () => {
  it('credentials: run-session gateway tokens, epoch-ms expiry, scopes, verified context only', () => {
    const now = 1_800_000_000_000;
    const c = buildCredentials(runSession(), now);
    assert.deepEqual(c, {
      claudeAiOauth: {
        accessToken: `ccd_acc_${'a'.repeat(43)}`,
        refreshToken: `ccd_ref_${'r'.repeat(43)}`,
        expiresAt: now + 900_000,
        scopes: ['user:inference', 'user:profile', 'user:mcp_servers'],
        subscriptionType: 'max',
        rateLimitTier: 'default_claude_max_20x',
      },
    });
    assert.ok(!('refreshTokenExpiresAt' in c.claudeAiOauth), 'omitted: triggers a misleading re-login banner in 2.1.337');
    const bare = buildCredentials(runSession({ subscription_type: null, rate_limit_tier: null }), now);
    assert.equal(bare.claudeAiOauth.subscriptionType, null, 'nothing is invented');
  });

  it('global config: whitelisted camelCase oauthAccount + CCDist-owned userID/machineID', () => {
    const g = buildGlobalConfig(runSession(), 'm'.repeat(64));
    assert.deepEqual(g, {
      oauthAccount: { accountUuid: '0a0a0a0a-1111-4222-8333-444444444444', emailAddress: 'pool-1@example.test', organizationUuid: '0b0b0b0b-1111-4222-8333-444444444444', displayName: 'Pool One', organizationName: 'Example Org' },
      userID: 'd'.repeat(64),
      machineID: 'm'.repeat(64),
    });
    assert.equal(projectOAuthAccount(runSession({ account_uuid: null }).account_context), null, 'no account → no oauthAccount');
    assert.ok(!('oauthAccount' in buildGlobalConfig(runSession({ account_uuid: null }), 'm'.repeat(64))));
    assert.deepEqual(buildSettings(), {}, 'no hooks / plugins / MCP / trust state copied');
  });

  it('writes the three files 0600 into the 0700 isolated dir, atomically', () => {
    const dir = join(base, 'iso');
    ensurePrivateDir(dir);
    const f = writeIsolatedLogin(dir, runSession(), 'm'.repeat(64));
    assert.equal(mode(dir), 0o700);
    assert.deepEqual(readdirSync(dir).sort(), ['.claude.json', '.credentials.json', 'settings.json']);
    for (const p of [f.credentialsPath, f.globalConfigPath, f.settingsPath]) assert.equal(mode(p), 0o600, p);
    assert.equal(JSON.parse(readFileSync(f.credentialsPath, 'utf8')).claudeAiOauth.accessToken, runSession().access_token);
    assert.equal(JSON.parse(readFileSync(f.globalConfigPath, 'utf8')).oauthAccount.emailAddress, 'pool-1@example.test');
  });

  it('parses claude --version output', () => {
    assert.equal(parseClaudeVersion('2.1.337 (Claude Code)\n'), '2.1.337');
    assert.equal(parseClaudeVersion('claude 2.1.337'), null);
    assert.equal(ADAPTER_VERSION, '2.1.337');
  });
});

describe('claude 2.1.337 adapter: child environment', () => {
  const parent: NodeJS.ProcessEnv = {
    HOME: '/home/someone',
    PATH: '/usr/local/bin:/usr/bin',
    TERM: 'xterm-256color',
    LANG: 'C.UTF-8',
    XDG_CACHE_HOME: '/x/cache',
    HTTPS_PROXY: 'http://corp-proxy:3128',
    no_proxy: 'corp.internal',
    CLAUDE_CONFIG_DIR: '/home/someone/.claude',
    CLAUDE_SECURESTORAGE_CONFIG_DIR: '/home/someone/.claude',
    CLAUDE_CODE_MESSAGING_SOCKET: '/tmp/parent.sock',
    CLAUDE_CODE_MESSAGING_TOKEN: 'parent-ipc-secret',
    CCDIST_HOME: '/home/someone/.ccdist',
    CCDIST_LOG: 'debug',
    SSL_CERT_FILE: '/etc/ssl/corp.pem',
  };
  for (const k of CONFLICTING_ENV) parent[k] = `inherited-${k}`;
  const snapshot = { ...parent };
  const env = buildChildEnv(parent, { proxyUrl: 'http://ccdist:tok@127.0.0.1:4567', caCertPath: '/c/ca.cert.pem', bundlePath: '/c/bundle.pem', configDir: '/r/claude' });

  it('removes every conflicting credential / endpoint / TLS-bypass / parent-session variable', () => {
    for (const k of CONFLICTING_ENV) assert.equal(env[k], undefined, k);
    for (const k of ['ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'CLAUDE_CODE_OAUTH_TOKEN', 'ANTHROPIC_BASE_URL', 'NODE_TLS_REJECT_UNAUTHORIZED', 'NODE_OPTIONS', 'ALL_PROXY', 'all_proxy', 'CLAUDE_CODE_USE_BEDROCK', 'CLAUDECODE'])
      assert.ok(CONFLICTING_ENV.includes(k), `${k} is on the list`);
    assert.equal(env['CLAUDE_CODE_MESSAGING_SOCKET'], undefined);
    assert.equal(env['CLAUDE_CODE_MESSAGING_TOKEN'], undefined);
    assert.equal(env['CCDIST_HOME'], undefined, "ccdist's own settings are not passed on");
    assert.equal(env['CCDIST_LOG'], undefined);
  });

  it('sets the loopback proxy, trust, isolated config dirs and pins the build', () => {
    for (const k of ['HTTPS_PROXY', 'HTTP_PROXY', 'https_proxy', 'http_proxy']) assert.equal(env[k], 'http://ccdist:tok@127.0.0.1:4567', k);
    assert.equal(env['NO_PROXY'], NO_PROXY_VALUE);
    assert.equal(env['no_proxy'], NO_PROXY_VALUE);
    assert.equal(env['NODE_EXTRA_CA_CERTS'], '/c/ca.cert.pem');
    assert.equal(env['SSL_CERT_FILE'], '/c/bundle.pem');
    assert.equal(env['CLAUDE_CONFIG_DIR'], '/r/claude');
    assert.equal(env['CLAUDE_SECURESTORAGE_CONFIG_DIR'], '/r/claude');
    assert.equal(env['DISABLE_AUTOUPDATER'], '1');
  });

  it('keeps HOME, PATH, TERM, locale, XDG and does not mutate the parent env', () => {
    for (const k of ['HOME', 'PATH', 'TERM', 'LANG', 'XDG_CACHE_HOME']) assert.equal(env[k], parent[k], k);
    assert.deepEqual(parent, snapshot);
  });

  it('lists the out-of-config-dir credential sources 2.1.337 probes (XDG aware)', () => {
    assert.deepEqual(outsideConfigDirCredentialSources({}, '/home/u'), ['/home/u/.config/anthropic/active_config', '/home/u/.config/anthropic/configs']);
    assert.deepEqual(outsideConfigDirCredentialSources({ XDG_CONFIG_HOME: '/x/cfg' }, '/home/u'), ['/x/cfg/anthropic/active_config', '/x/cfg/anthropic/configs']);
  });
});

describe('claude executable resolution', () => {
  it('PATH lookup ignores relative entries and never resolves to ccdist itself', () => {
    const d1 = join(base, 'bin1');
    const d2 = join(base, 'bin2');
    mkdirSync(d1);
    mkdirSync(d2);
    // npm marks bin targets executable when linking; a clean `tsc -b` output may not be yet
    if ((lstatSync(CCDIST_MAIN).mode & 0o100) === 0) chmodSync(CCDIST_MAIN, lstatSync(CCDIST_MAIN).mode | 0o100);
    symlinkSync(CCDIST_MAIN, join(d1, 'claude')); // a `claude` that is really ccdist
    writeFileSync(join(d2, 'claude'), '#!/bin/sh\necho "2.1.337 (Claude Code)"\n');
    chmodSync(join(d2, 'claude'), 0o755);
    assert.equal(resolveClaudeExecutable({ PATH: `relative/bin:${d1}:${d2}` }), join(d2, 'claude'));
    assert.throws(() => resolveClaudeExecutable({ PATH: d1 }), (e: unknown) => e instanceof CliError && e.exitCode === 4);
    assert.throws(() => resolveClaudeExecutable({ CCDIST_CLAUDE_PATH: 'claude' }), /absolute/);
    assert.throws(() => resolveClaudeExecutable({ CCDIST_CLAUDE_PATH: join(d1, 'claude') }), /ccdist itself/);
    assert.equal(resolveClaudeExecutable({ CCDIST_CLAUDE_PATH: join(d2, 'claude'), PATH: '' }), join(d2, 'claude'));
  });
});

// ---------------------------------------------------------------------------
// The real, unmodified 2.1.337 binary reading only the isolated directory
// ---------------------------------------------------------------------------

const haveReal = existsSync(REAL_CLAUDE_BIN);

function authStatus(env: NodeJS.ProcessEnv, cwd: string): Promise<{ code: number; json: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    execFile(REAL_CLAUDE_BIN, ['auth', 'status', '--json'], { env, cwd, timeout: 60_000, maxBuffer: 1 << 20 }, (err, stdout) => {
      const code = err ? Number((err as NodeJS.ErrnoException & { code?: unknown }).code ?? 1) : 0;
      try {
        resolve({ code, json: JSON.parse(String(stdout)) as Record<string, unknown> });
      } catch {
        reject(err ?? new Error(`unparseable auth status output: ${String(stdout).slice(0, 200)}`));
      }
    });
  });
}

describe(`real Claude Code ${ADAPTER_VERSION} with the isolated stored login`, { skip: haveReal ? false : `no claude binary at ${REAL_CLAUDE_BIN}` }, () => {
  let dir = '';
  let work = '';
  let parent: NodeJS.ProcessEnv = {};
  before(() => {
    dir = join(base, 'real', 'claude');
    work = join(base, 'real', 'work');
    mkdirSync(join(base, 'real'), { mode: 0o700 });
    mkdirSync(work);
    ensurePrivateDir(dir);
    writeIsolatedLogin(dir, runSession(), 'e'.repeat(64));
    // the test process itself may run inside a Claude Code session: those variables, plus
    // planted competing credentials, must all be neutralised by buildChildEnv
    parent = {
      ...process.env,
      ANTHROPIC_API_KEY: 'sk-ant-api03-planted-must-not-be-used',
      CLAUDE_CODE_OAUTH_TOKEN: 'sk-ant-oat01-planted-must-not-be-used',
      ANTHROPIC_BASE_URL: 'http://127.0.0.1:9',
      NODE_TLS_REJECT_UNAUTHORIZED: '0',
      XDG_CACHE_HOME: join(base, 'real', 'xdg-cache'),
      XDG_STATE_HOME: join(base, 'real', 'xdg-state'),
      XDG_CONFIG_HOME: join(base, 'real', 'xdg-config'),
    };
  });

  it('`claude --version` reports the adapter version', async () => {
    const env = buildChildEnv(parent, { proxyUrl: 'http://ccdist:x@127.0.0.1:9', caCertPath: join(base, 'none.pem'), bundlePath: join(base, 'none.pem'), configDir: dir });
    assert.equal(await claudeVersion(REAL_CLAUDE_BIN, env), ADAPTER_VERSION);
  });

  it('auth status --json → loggedIn:true, authMethod:"claude.ai", apiProvider:"firstParty" from the isolated dir only', async () => {
    const env = buildChildEnv(parent, { proxyUrl: 'http://ccdist:x@127.0.0.1:9', caCertPath: join(base, 'none.pem'), bundlePath: join(base, 'none.pem'), configDir: dir });
    const { code, json } = await authStatus(env, work);
    assert.equal(code, 0);
    assert.equal(json['loggedIn'], true);
    assert.equal(json['authMethod'], 'claude.ai');
    assert.equal(json['apiProvider'], 'firstParty');
    assert.equal(json['configDirectory'], dir);
    assert.equal(json['email'], 'pool-1@example.test');
    assert.equal(json['orgId'], '0b0b0b0b-1111-4222-8333-444444444444');
    assert.equal(json['storedClaudeAiLogin'], true);
  });

  it('negative control: an inherited CLAUDE_CODE_OAUTH_TOKEN would override the stored login (why it is stripped)', async () => {
    const env = { ...buildChildEnv(parent, { proxyUrl: 'http://ccdist:x@127.0.0.1:9', caCertPath: join(base, 'none.pem'), bundlePath: join(base, 'none.pem'), configDir: dir }), CLAUDE_CODE_OAUTH_TOKEN: 'sk-ant-oat01-planted' };
    const { json } = await authStatus(env, work);
    assert.equal(json['authMethod'], 'oauth_token');
  });
});
