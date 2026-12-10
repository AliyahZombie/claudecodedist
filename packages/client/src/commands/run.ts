/**
 * ccdist run / run-agy [--] [<native args...>]
 *
 * check native CLI/openssl/login → reclaim dead runs → create a run sub-session
 * (refreshing the control token when needed) → ensure CA → write the isolated
 * versioned login → start the loopback proxy → spawn the real CLI with stdio
 * inherited → on exit: stop the proxy, revoke the run session, delete the run
 * directory, propagate the exit code / re-raise the signal.
 */
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { networkError, storageError, usageError } from '../errors.js';
import { log, registerSecret } from '../log.js';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { ADAPTER_VERSION, outsideConfigDirCredentialSources, SUPPORTED_CLAUDE_VERSIONS, writeIsolatedLogin } from '../claude/adapter-2.1.337.js';
import { buildChildEnv } from '../claude/environment.js';
import { claudeVersion, launchNative, resolveClaudeExecutable, SIGNAL_EXIT_BASE, type ChildExit } from '../claude/launch.js';
import { ensureCa, LeafIssuer, opensslVersion } from '../proxy/certificates.js';
import { newProxyToken, startLoopbackProxy, type LoopbackProxy } from '../proxy/listener.js';
import { RunBearer } from '../proxy/run-bearer.js';
import { removeTree } from '../state/atomic-store.js';
import { ControlSession, createServerAgent, trustFromState } from '../state/control-session.js';
import { ensurePrivateDir, type Paths } from '../state/paths.js';
import { activeRuns, createRunDirs, newOwner, reclaimDeadRuns, setChild, writeOwner } from '../state/runs.js';
import { loadOrCreateInstallation } from '../state/store.js';
import { constants } from 'node:os';
import { loadClaudeSettings, saveClaudeSettings } from '../state/claude-settings.js';
import { SUPPORTED_AGY_VERSIONS } from '@ccdist/shared';
import { agyVersion, resolveAgyExecutable, writeIsolatedAgyLogin } from '../agy/adapter-1.5.27.js';
import { buildAgyChildEnv } from '../agy/environment.js';
import { loadAgySettings, saveAgySettings } from '../state/agy-settings.js';
import { agyAppVersion, resolveAgyAppExecutable, writeIsolatedAgyAppLogin } from '../agy/app-2.39.0.js';

export interface RunOptions {
  client?: 'claude' | 'agy' | 'agy-app';
  env?: NodeJS.ProcessEnv;
  cwd?: string;
}

export interface RunResult {
  /** native exit code, or 128+signo when it was killed by a signal */
  exitCode: number;
  /** the signal that ended the child; the caller re-raises it after all cleanup */
  signal: NodeJS.Signals | null;
}

function parseList(v: string | undefined): string[] {
  return (v ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function tunnelOptionsFromEnv(env: NodeJS.ProcessEnv) {
  const policy = env['CCDIST_TUNNEL_POLICY'] ?? 'public';
  if (policy !== 'public' && policy !== 'deny') throw usageError('CCDIST_TUNNEL_POLICY must be "public" or "deny"');
  const ports = parseList(env['CCDIST_TUNNEL_PORTS']).map(Number);
  if (ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) throw usageError('CCDIST_TUNNEL_PORTS must list ports');
  return { policy: policy as 'public' | 'deny', allowedPorts: [443, ...ports], allowHosts: parseList(env['CCDIST_TUNNEL_ALLOW']) };
}

/** Probe the selected native executable with throw-away, isolated state. */
async function probeVersion(paths: Paths, nativePath: string, env: NodeJS.ProcessEnv, agy = false): Promise<string> {
  const probe = join(paths.runsDir, `.probe-${randomBytes(6).toString('hex')}`);
  ensurePrivateDir(probe);
  try {
    const penv = (agy ? buildAgyChildEnv : buildChildEnv)(env, { proxyUrl: 'http://127.0.0.1:9', caCertPath: '/nonexistent', bundlePath: '/nonexistent', configDir: probe });
    return await (agy ? agyVersion : claudeVersion)(nativePath, penv);
  } finally {
    removeTree(probe);
  }
}

export async function runCommand(paths: Paths, rawArgs: string[], opts: RunOptions = {}): Promise<RunResult> {
  const isApp = opts.client === 'agy-app';
  const isAgy = opts.client === 'agy' || isApp;
  const name = isApp ? 'antigravity' : isAgy ? 'agy' : 'claude';
  const env = opts.env ?? process.env;
  const nativeArgs = rawArgs[0] === '--' ? rawArgs.slice(1) : rawArgs;
  // Desktop services use additional Google APIs. Keep unverified hosts from
  // becoming raw tunnels, including with older gateways that do not list them.
  const tunnel = tunnelOptionsFromEnv(isApp && env['CCDIST_TUNNEL_POLICY'] === undefined ? { ...env, CCDIST_TUNNEL_POLICY: 'deny' } : env);

  paths.ensureBase();
  const session = ControlSession.load(paths);
  let proxy: LoopbackProxy | null = null;
  let runDir: string | null = null;
  let runSessionId: string | null = null;
  let settings: { path: string; initial: Record<string, unknown>; save: typeof saveClaudeSettings } | null = null;
  try {
    const nativePath = (isApp ? resolveAgyAppExecutable : isAgy ? resolveAgyExecutable : resolveClaudeExecutable)(env);
    try {
      await opensslVersion();
    } catch (e) {
      throw storageError('the system `openssl` command is required to issue local certificates', e);
    }
    const version = isApp ? agyAppVersion(nativePath) : await probeVersion(paths, nativePath, env, isAgy);
    const compat = isAgy ? session.config.client_config.compatible_agy_versions : session.config.client_config.compatible_claude_code_versions;
    if (isAgy && !compat) throw networkError('this gateway does not advertise Antigravity support');
    if (!isApp && !(isAgy ? SUPPORTED_AGY_VERSIONS : SUPPORTED_CLAUDE_VERSIONS).includes(version)) throw networkError(`${name} ${version} is not supported by this ccdist build (adapter ${isAgy ? '1.5.27' : ADAPTER_VERSION})`);
    if (!isApp && compat && compat.length > 0 && !compat.includes(version)) throw networkError(`${name} ${version} is not in the server's compatible versions (${compat.join(', ')})`);

    for (const p of isAgy ? [] : outsideConfigDirCredentialSources(env, homedir())) {
      if (existsSync(p)) log.warn(`${p} exists; claude ${version} reads it outside the isolated config dir and it may override the ccdist login`);
    }

    await reclaimDeadRuns(paths, (sid) => session.deleteRun(sid));
    const inst = loadOrCreateInstallation(paths);
    const ca = await ensureCa(paths, { env, hasActiveRuns: () => activeRuns(paths).length > 0 });

    const run = await session.createRun(isAgy ? 'agy' : 'claude');
    runSessionId = run.session_id;
    if ((run.account_context.provider ?? 'anthropic') !== (isAgy ? 'antigravity' : 'anthropic')) throw networkError(`the gateway did not select a ${isAgy ? 'Google Antigravity' : 'Claude'} account`);
    if (!run.account_context.capabilities.nativeProfile) log.warn('the pinned upstream account has no native profile capability; some CLI account features will be unavailable');
    createRunDirs(paths, run.run_id);
    runDir = paths.runDir(run.run_id);
    let owner = newOwner(run.run_id, run.session_id);
    writeOwner(paths, owner);
    const initial = (isAgy ? loadAgySettings : loadClaudeSettings)(paths);
    const files = isApp ? writeIsolatedAgyAppLogin(paths.runAgyHome(run.run_id), run) : isAgy ? writeIsolatedAgyLogin(paths.runAgyHome(run.run_id), run, Date.now(), initial) : writeIsolatedLogin(paths.runClaudeDir(run.run_id), run, inst.machine_id, Date.now(), initial);
    if (!isApp) settings = { path: files.settingsPath, initial, save: isAgy ? saveAgySettings : saveClaudeSettings };

    const token = newProxyToken();
    registerSecret(token);
    const trust = trustFromState(paths, session.config);
    const managedHosts = isApp ? [...new Set([...run.client_config.managed_hosts, 'aicode.googleapis.com', 'generativelanguage.googleapis.com'])] : run.client_config.managed_hosts;
    proxy = await startLoopbackProxy({
      token,
      managedHosts,
      issuer: new LeafIssuer({ ca, workDir: paths.runCertWork(run.run_id), allowedHosts: managedHosts }),
      gateway: { baseUrl: trust.serverUrl, agent: createServerAgent(trust), runId: run.run_id, contextVersion: run.context_version, runBearer: new RunBearer(run.access_token) },
      tunnel,
    });
    owner = { ...owner, proxy_port: proxy.port };
    writeOwner(paths, owner);
    log.debug(`run ${run.run_id}: proxy on 127.0.0.1:${proxy.port}, ${name} ${version} at ${nativePath}`);

    const childEnv = (isAgy ? buildAgyChildEnv : buildChildEnv)(env, { proxyUrl: proxy.url, caCertPath: ca.certPath, bundlePath: ca.bundlePath, configDir: files.configDir });
    // Prevent the desktop language service from discovering the caller's
    // session keyring through D-Bus autolaunch when no bus address is set.
    if (isApp) childEnv['DBUS_SESSION_BUS_ADDRESS'] = 'disabled:';
    const launched = launchNative({
      name,
      path: nativePath,
      args: nativeArgs,
      env: childEnv,
      cwd: opts.cwd ?? process.cwd(),
      onSpawn: (child) => {
        if (child.pid !== undefined) owner = setChild(paths, owner, child.pid);
      },
    });
    let exit: ChildExit;
    try {
      exit = await launched.exit;
    } finally {
      await cleanup();
    }
    launched.dispose();
    if (exit.signal) return { exitCode: SIGNAL_EXIT_BASE + (constants.signals[exit.signal] ?? 1), signal: exit.signal };
    return { exitCode: exit.code ?? 1, signal: null };
  } finally {
    await cleanup();
    session.close();
  }

  async function cleanup(): Promise<void> {
    if (settings) {
      const current = settings;
      settings = null;
      try {
        await current.save(paths, current.path, current.initial);
      } catch (e) {
        log.warn(`could not persist ${name} settings: ${(e as Error).message}`);
      }
    }
    if (proxy) {
      const p = proxy;
      proxy = null;
      await p.close(3000).catch(() => undefined);
      const s = p.stats;
      log.debug(
        `proxy-stats ${JSON.stringify({
          authOk: s.authOk,
          authRejected: s.authRejected,
          managedTunnels: s.managedTunnels,
          managedRequests: s.managedRequests,
          withoutBearer: s.withoutBearer,
          runBearerAttached: s.runBearerAttached,
          rawTunnels: s.rawTunnels,
          denied: s.denied,
          gatewayErrors: s.gatewayErrors,
          hosts: [...s.hosts],
          routes: Object.fromEntries(s.routes),
          statuses: Object.fromEntries(s.statuses),
        })}`,
      );
    }
    if (runSessionId) {
      const sid = runSessionId;
      runSessionId = null;
      try {
        await session.deleteRun(sid);
      } catch (e) {
        log.warn(`could not revoke the run session remotely (it expires on its own): ${(e as Error).message}`);
      }
    }
    if (runDir) {
      const d = runDir;
      runDir = null;
      try {
        removeTree(d);
      } catch (e) {
        log.warn(`could not remove run directory: ${(e as Error).message}`);
      }
    }
  }
}
