/**
 * ccdist status [--json] — server, user, control-token expiry, claude version,
 * CA validity, capabilities, active runs and an online check. Never prints tokens.
 */
import { SUPPORTED_CLAUDE_VERSIONS } from '../claude/adapter-2.1.337.js';
import { resolveClaudeExecutable } from '../claude/launch.js';
import { isCliError } from '../errors.js';
import { caSummary, opensslVersion } from '../proxy/certificates.js';
import { ControlSession } from '../state/control-session.js';
import type { Paths } from '../state/paths.js';
import { listRuns } from '../state/runs.js';
import { loadConfig, loadCredentials } from '../state/store.js';
import { parse, type Out } from './common.js';
import { realpathSync } from 'node:fs';
import { basename } from 'node:path';
import { join } from 'node:path';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { SUPPORTED_AGY_VERSIONS } from '@ccdist/shared';
import { agyVersion, resolveAgyExecutable } from '../agy/adapter-1.5.27.js';
import { buildAgyChildEnv } from '../agy/environment.js';

async function agyInfo(env: NodeJS.ProcessEnv) {
  let path: string | null = null;
  let dir: string | null = null;
  try {
    path = resolveAgyExecutable(env);
    dir = mkdtempSync(join(tmpdir(), 'ccdist-agy-version-'));
    const version = await agyVersion(path, buildAgyChildEnv(env, { configDir: dir, proxyUrl: 'http://127.0.0.1:9', caCertPath: '/nonexistent', bundlePath: '/nonexistent' }));
    return { path, version, supported: SUPPORTED_AGY_VERSIONS.includes(version) };
  } catch { return { path, version: null, supported: false }; }
  finally { if (dir) rmSync(dir, { recursive: true, force: true }); }
}

function claudeInfo(env: NodeJS.ProcessEnv): { path: string | null; version: string | null; supported: boolean } {
  try {
    const p = resolveClaudeExecutable(env);
    // offline/cheap: native installs are named after their version; no process is started
    let version: string | null = null;
    try {
      const b = basename(realpathSync(p));
      if (/^\d+\.\d+\.\d+$/.test(b)) version = b;
    } catch {
      /* ignore */
    }
    return { path: p, version, supported: version !== null && SUPPORTED_CLAUDE_VERSIONS.includes(version) };
  } catch {
    return { path: null, version: null, supported: false };
  }
}

export async function statusCommand(paths: Paths, args: string[], out: Out, env: NodeJS.ProcessEnv = process.env): Promise<number> {
  const { values } = parse(args, { json: { type: 'boolean' } });
  const cfg = loadConfig(paths);
  const creds = loadCredentials(paths);
  let openssl: string | null = null;
  try {
    openssl = await opensslVersion();
  } catch {
    openssl = null;
  }
  const runs = listRuns(paths).filter((r) => r.live);
  const report: Record<string, unknown> = {
    logged_in: Boolean(cfg && creds),
    home: paths.home,
    server_url: cfg?.server_url ?? null,
    server_ca: cfg?.server_ca ?? false,
    user: cfg?.user ?? null,
    control_session: creds
      ? {
          session_id: creds.session_id,
          access_expires_at: new Date(creds.access_expires_at_ms).toISOString(),
          refresh_expires_at: new Date(creds.refresh_expires_at_ms).toISOString(),
        }
      : null,
    claude_code: claudeInfo(env),
    antigravity: await agyInfo(env),
    openssl,
    ca: caSummary(paths),
    capabilities: cfg?.client_config.capabilities ?? null,
    account_context: cfg
      ? {
          auth_type: cfg.account_context.auth_type,
          provider: cfg.account_context.provider ?? 'anthropic',
          context_version: cfg.account_context.context_version,
          organization_name: cfg.account_context.organization_name,
          organization_type: cfg.account_context.organization_type,
          subscription_type: cfg.account_context.subscription_type,
          rate_limit_tier: cfg.account_context.rate_limit_tier,
        }
      : null,
    managed_hosts: cfg?.client_config.managed_hosts ?? [],
    active_runs: runs.map((r) => ({ run_id: r.runId, pid: r.owner?.pid ?? null, started_at: r.owner?.started_at ?? null, proxy_port: r.owner?.proxy_port ?? null })),
    online: null as unknown,
  };
  let code = 0;
  if (!cfg || !creds) {
    report['online'] = { ok: false, error: 'not logged in' };
    code = 3;
  } else {
    let session: ControlSession | null = null;
    try {
      session = ControlSession.load(paths);
      const me = await session.me();
      report['online'] = { ok: true, user: { id: me.user.id, username: me.user.username, role: me.user.role, status: me.user.status }, session_expires_at: me.session.expires_at };
      const fresh = loadCredentials(paths);
      if (fresh) (report['control_session'] as Record<string, unknown>)['access_expires_at'] = new Date(fresh.access_expires_at_ms).toISOString();
    } catch (e) {
      report['online'] = { ok: false, error: (e as Error).message };
      code = isCliError(e) ? e.exitCode : 4;
    } finally {
      session?.close();
    }
  }
  if (values.json) {
    out.stdout(`${JSON.stringify(report, null, 2)}\n`);
    return code;
  }
  const lines: string[] = [];
  const online = report['online'] as { ok: boolean; error?: string };
  lines.push(`Logged in:      ${report['logged_in'] ? 'yes' : 'no'}`);
  if (cfg) {
    lines.push(`Server:         ${cfg.server_url}${cfg.server_ca ? ' (custom CA)' : ''}`);
    lines.push(`User:           ${cfg.user.username} (${cfg.user.role})`);
  }
  if (creds) lines.push(`Control token:  access expires ${new Date(creds.access_expires_at_ms).toISOString()}, refresh expires ${new Date(creds.refresh_expires_at_ms).toISOString()}`);
  const cc = report['claude_code'] as { path: string | null; version: string | null; supported: boolean };
  lines.push(`Claude Code:    ${cc.path ?? 'not found'}${cc.version ? ` ${cc.version}` : ''}${cc.path ? (cc.supported ? ' (supported)' : ' (unsupported/unknown version)') : ''}`);
  const agy = report['antigravity'] as { path: string | null; version: string | null; supported: boolean };
  lines.push(`Antigravity:    ${agy.path ?? 'not found'}${agy.version ? ` ${agy.version}` : ''}${agy.path ? (agy.supported ? ' (supported)' : ' (unsupported/unknown version)') : ''}`);
  lines.push(`OpenSSL:        ${openssl ?? 'not found'}`);
  const ca = report['ca'] as ReturnType<typeof caSummary>;
  lines.push(`Local CA:       ${ca.present ? `${ca.valid ? 'valid' : 'INVALID'} until ${ca.not_after ?? '?'}` : 'not created yet (created on first run)'}`);
  if (cfg) {
    const caps = Object.entries(cfg.client_config.capabilities)
      .filter(([, v]) => v)
      .map(([k]) => k);
    lines.push(`Capabilities:   ${caps.join(', ') || 'none'}`);
  }
  lines.push(`Active runs:    ${runs.length}`);
  lines.push(`Online check:   ${online.ok ? 'ok' : `failed (${online.error ?? 'unknown'})`}`);
  out.stdout(`${lines.join('\n')}\n`);
  return code;
}
