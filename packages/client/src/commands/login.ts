/**
 * ccdist login --server <url> (--token <t> | --token-stdin | --username <u>) [--server-ca <pem>]
 *
 * The bootstrap token / password is sent once to POST /api/auth/login and never
 * stored or printed. The control-session tokens, server config and (optional)
 * custom server CA are written atomically (0600) under the ccdist home.
 */
import { readFileSync } from 'node:fs';
import { isRecord } from '@ccdist/shared';
import { authError, storageError, usageError } from '../errors.js';
import { log } from '../log.js';
import { ApiClient, credentialsFromPair, parseLoginResponse, parseServerUrl, toCliError, type ServerTrust } from '../state/control-session.js';
import type { Paths } from '../state/paths.js';
import {
  BOOTSTRAP_TOKEN_RE,
  loadConfig,
  loadCredentials,
  loadOrCreateInstallation,
  parseCertificatePem,
  saveConfig,
  saveCredentials,
  saveServerCa,
  type StoredConfig,
} from '../state/store.js';
import { removeFile } from '../state/atomic-store.js';
import { parse, readHidden, readStdin, type Out } from './common.js';

export async function loginCommand(paths: Paths, args: string[], out: Out): Promise<number> {
  const { values } = parse(args, {
    server: { type: 'string' },
    token: { type: 'string' },
    'token-stdin': { type: 'boolean' },
    username: { type: 'string' },
    'server-ca': { type: 'string' },
  });
  if (!values.server) throw usageError('login requires --server <https-url>');
  const modes = [values.token !== undefined, values['token-stdin'] === true, values.username !== undefined].filter(Boolean).length;
  if (modes !== 1) throw usageError('login requires exactly one of --token, --token-stdin or --username');
  const { url, insecure } = parseServerUrl(values.server);
  if (insecure) log.warn('using plain HTTP to a loopback server (CCDIST_ALLOW_INSECURE_HTTP=1): test use only');

  let caPem: string | null = null;
  if (values['server-ca'] !== undefined) {
    let raw: string;
    try {
      raw = readFileSync(values['server-ca'], 'utf8');
    } catch (e) {
      throw storageError(`cannot read --server-ca file`, e);
    }
    if (raw.length > 256 * 1024) throw usageError('--server-ca file is too large');
    parseCertificatePem(raw); // certificates only, never keys
    caPem = raw;
  }

  let body: Record<string, string>;
  let username: string | undefined;
  if (values.username !== undefined) {
    username = values.username;
    const password = await readHidden(`Password for ${username}: `);
    if (password.length === 0) throw usageError('empty password');
    body = { username, password };
  } else {
    const token = (values.token ?? (await readStdin(4096))).trim();
    if (!BOOTSTRAP_TOKEN_RE.test(token)) throw usageError('the bootstrap token has an invalid format (expected ccd_boot_…)');
    body = { bootstrap_token: token };
  }

  return performLogin(paths, values.server, body, caPem, out);
}

/** Shared bootstrap login and private state persistence used by login and bundle install. */
export async function performLogin(paths: Paths, server: string, body: Record<string,string>, caPem: string | null, out: Out): Promise<number> {
  const { url, insecure } = parseServerUrl(server);
  paths.ensureBase();
  const inst = loadOrCreateInstallation(paths);
  const trust: ServerTrust = { serverUrl: url, caPem, insecureHttp: insecure };
  const api = new ApiClient(trust);
  try {
    const r = await api.request('POST', '/api/auth/login', { body: { ...body, installation_id: inst.installation_id } });
    if (r.status !== 200) {
      const e = toCliError(r, 'login');
      if (r.status === 401 || r.status === 403) throw authError(`login rejected by the server (HTTP ${r.status}${e.apiCode ? ` ${e.apiCode}` : ''})`, { httpStatus: r.status });
      throw e;
    }
    const login = parseLoginResponse(r.body);

    // best-effort revoke of a previous control session on this installation
    const prev = loadCredentials(paths);
    const prevCfg = loadConfig(paths);
    if (prev && prevCfg && prev.server_url === url.toString() && prev.session_id !== login.session_id) {
      const old = await api.request('POST', '/api/auth/logout', { token: prev.access_token }).catch(() => null);
      if (!old || (old.status !== 204 && old.status !== 401)) log.debug('previous control session could not be revoked remotely');
    }

    if (caPem) saveServerCa(paths, caPem);
    else removeFile(paths.serverCa);
    const user = login.user;
    const cfg: StoredConfig = {
      version: 1,
      server_url: url.toString(),
      server_ca: caPem !== null,
      insecure_http: insecure,
      user: { id: user.id, username: user.username, role: user.role },
      client_config: login.client_config,
      account_context: login.account_context,
      updated_at: new Date().toISOString(),
    };
    saveConfig(paths, cfg);
    saveCredentials(paths, credentialsFromPair(url.toString(), login.session_id, user.id, login));
    const ctx = login.account_context;
    out.stdout(`Logged in to ${url.toString()} as ${user.username} (${user.role}).\n`);
    if (isRecord(ctx) && ctx.organization_name) out.stdout(`Upstream account: ${ctx.organization_name}${ctx.subscription_type ? ` (${ctx.subscription_type})` : ''}\n`);
    return 0;
  } finally {
    api.close();
  }
}
