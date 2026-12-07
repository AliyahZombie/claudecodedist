/**
 * Typed state files under <home>. Everything read back from disk is validated:
 * the files are private, but corrupted/foreign content must fail closed.
 */
import { randomBytes } from 'node:crypto';
import { X509Certificate } from 'node:crypto';
import { isRecord, type AccountContext, type ClientConfig, type Role } from '@ccdist/shared';
import { authError, storageError } from '../errors.js';
import { readFileBounded, readJsonBounded, removeFile, writeFileAtomic, writeJsonAtomic } from './atomic-store.js';
import type { Paths } from './paths.js';

export const ACCESS_TOKEN_RE = /^ccd_acc_[A-Za-z0-9_-]{32,128}$/;
export const REFRESH_TOKEN_RE = /^ccd_ref_[A-Za-z0-9_-]{32,128}$/;
export const BOOTSTRAP_TOKEN_RE = /^ccd_boot_[A-Za-z0-9_-]{32,128}$/;

export interface StoredConfig {
  version: 1;
  server_url: string;
  /** a custom CA (server-ca.pem) is trusted for the control API and the gateway */
  server_ca: boolean;
  /** plain-HTTP loopback server, test switch only */
  insecure_http: boolean;
  user: { id: string; username: string; role: Role };
  client_config: ClientConfig;
  account_context: AccountContext;
  updated_at: string;
}

export interface StoredCredentials {
  version: 1;
  server_url: string;
  session_id: string;
  user_id: string;
  access_token: string;
  access_expires_at_ms: number;
  refresh_token: string;
  refresh_expires_at_ms: number;
  scope: string;
}

export interface Installation {
  version: 1;
  installation_id: string;
  /** service-independent random id used as the isolated CLI machineID */
  machine_id: string;
  created_at: string;
}

function str(o: Record<string, unknown>, k: string, re?: RegExp): string {
  const v = o[k];
  if (typeof v !== 'string' || v.length === 0 || v.length > 4096 || (re && !re.test(v))) throw storageError(`state field ${k} is invalid`);
  return v;
}
function num(o: Record<string, unknown>, k: string): number {
  const v = o[k];
  if (typeof v !== 'number' || !Number.isSafeInteger(v)) throw storageError(`state field ${k} is invalid`);
  return v;
}

export function loadConfig(paths: Paths): StoredConfig | null {
  const v = readJsonBounded(paths.config);
  if (v === null) return null;
  if (!isRecord(v) || v['version'] !== 1) throw storageError('config.json has an unsupported format');
  str(v, 'server_url');
  if (!isRecord(v['client_config']) || !isRecord(v['account_context']) || !isRecord(v['user'])) throw storageError('config.json is incomplete');
  const cc = v['client_config'];
  if (!Array.isArray(cc['managed_hosts']) || !cc['managed_hosts'].every((h) => typeof h === 'string')) throw storageError('config.json managed_hosts invalid');
  return v as unknown as StoredConfig;
}

export function saveConfig(paths: Paths, c: StoredConfig): void {
  writeJsonAtomic(paths.config, c);
}

export function loadCredentials(paths: Paths): StoredCredentials | null {
  const v = readJsonBounded(paths.credentials, 64 * 1024);
  if (v === null) return null;
  if (!isRecord(v) || v['version'] !== 1) throw storageError('credentials.json has an unsupported format');
  return {
    version: 1,
    server_url: str(v, 'server_url'),
    session_id: str(v, 'session_id'),
    user_id: str(v, 'user_id'),
    access_token: str(v, 'access_token', ACCESS_TOKEN_RE),
    access_expires_at_ms: num(v, 'access_expires_at_ms'),
    refresh_token: str(v, 'refresh_token', REFRESH_TOKEN_RE),
    refresh_expires_at_ms: num(v, 'refresh_expires_at_ms'),
    scope: typeof v['scope'] === 'string' ? v['scope'] : '',
  };
}

export function requireCredentials(paths: Paths): StoredCredentials {
  const c = loadCredentials(paths);
  if (!c) throw authError('not logged in; run `ccdist login --server <url> --token-stdin`');
  return c;
}

export function saveCredentials(paths: Paths, c: StoredCredentials): void {
  writeJsonAtomic(paths.credentials, c);
}

export function deleteCredentials(paths: Paths): void {
  removeFile(paths.credentials);
}

export function loadOrCreateInstallation(paths: Paths): Installation {
  const v = readJsonBounded(paths.installation, 16 * 1024);
  if (v !== null) {
    if (!isRecord(v) || v['version'] !== 1) throw storageError('installation.json has an unsupported format');
    return {
      version: 1,
      installation_id: str(v, 'installation_id', /^[A-Za-z0-9._:-]{8,128}$/),
      machine_id: str(v, 'machine_id', /^[0-9a-f]{64}$/),
      created_at: str(v, 'created_at'),
    };
  }
  const inst: Installation = {
    version: 1,
    installation_id: `ccd-inst-${randomBytes(16).toString('hex')}`,
    machine_id: randomBytes(32).toString('hex'),
    created_at: new Date().toISOString(),
  };
  writeJsonAtomic(paths.installation, inst);
  return inst;
}

/** Validate a PEM file holding only CERTIFICATE blocks (never keys). */
export function parseCertificatePem(pem: string): X509Certificate[] {
  if (/PRIVATE KEY-----/.test(pem)) throw storageError('the CA file must not contain a private key');
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  if (blocks.length === 0 || blocks.length > 32) throw storageError('the CA file must contain 1..32 PEM certificates');
  return blocks.map((b) => {
    try {
      return new X509Certificate(b);
    } catch (e) {
      throw storageError('the CA file contains an invalid certificate', e);
    }
  });
}

export function saveServerCa(paths: Paths, pem: string): void {
  const certs = parseCertificatePem(pem);
  writeFileAtomic(paths.serverCa, certs.map((c) => c.toString().trim()).join('\n') + '\n');
}

export function loadServerCa(paths: Paths): string | null {
  const b = readFileBounded(paths.serverCa, 256 * 1024);
  return b === null ? null : b.toString('utf8');
}
