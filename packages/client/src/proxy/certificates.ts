/**
 * Local CA + per-host leaf certificates, issued with the system `openssl`
 * (execFile with argument arrays, never a shell).
 *
 * CA:   RSA-2048 / SHA-256, 365 days, basicConstraints=critical,CA:TRUE,pathlen:0,
 *       keyUsage=critical,keyCertSign,cRLSign. Created in a private temp dir,
 *       validated (pair match, validity, constraints), then published atomically
 *       (0600) under the `ca` lock.
 * Leaf: RSA-2048, ≤24h and never beyond the CA, exact SAN DNS name, serverAuth,
 *       CA:FALSE, ≥128-bit random positive serial. Work files live in a 0700
 *       `cert-work/<rand>` dir and are deleted right after loading into memory.
 *       In-memory LRU (≤64), per-host single-flight, expiring entries evicted.
 *       Only hosts on the fixed managed list can be issued.
 */
import { execFile } from 'node:child_process';
import { createHash, createPrivateKey, randomBytes, X509Certificate } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import tls from 'node:tls';
import { isValidTargetHost } from '@ccdist/shared';
import { storageError } from '../errors.js';
import { log } from '../log.js';
import { readFileBounded, removeTree, writeFileAtomic } from '../state/atomic-store.js';
import { withLock } from '../state/lock.js';
import { ensurePrivateDir, FILE_MODE, type Paths } from '../state/paths.js';
import { parseCertificatePem } from '../state/store.js';

const DAY_MS = 24 * 3600 * 1000;
export const CA_VALIDITY_DAYS = 365;
/** rotate when fewer than this many days remain and no run is active */
export const CA_ROTATE_BEFORE_DAYS = 30;
/** refuse new runs when the CA expires sooner than this */
export const CA_HARD_MIN_MS = 2 * DAY_MS;
export const LEAF_MAX_MS = DAY_MS;
export const LEAF_CACHE_MAX = 64;

export const SYSTEM_BUNDLE_CANDIDATES = [
  '/etc/ssl/certs/ca-certificates.crt', // Debian/Ubuntu/Alpine
  '/etc/pki/tls/certs/ca-bundle.crt', // Fedora/RHEL
  '/etc/ssl/ca-bundle.pem', // openSUSE
  '/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem',
  '/etc/ssl/cert.pem', // macOS / BSD
];

export function opensslBin(env: NodeJS.ProcessEnv = process.env): string {
  return env['CCDIST_OPENSSL'] && isAbsolute(env['CCDIST_OPENSSL']) ? env['CCDIST_OPENSSL'] : 'openssl';
}

/** Run openssl without a shell; stdout/stderr are never logged (may name key paths only). */
export function runOpenssl(args: string[], opts: { cwd?: string; timeoutMs?: number } = {}): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(
      opensslBin(),
      args,
      {
        cwd: opts.cwd,
        timeout: opts.timeoutMs ?? 30_000,
        shell: false,
        windowsHide: true,
        maxBuffer: 1024 * 1024,
        // deterministic: never pick up a user OPENSSL_CONF / engine / RANDFILE
        env: { PATH: process.env['PATH'] ?? '/usr/bin:/bin', LANG: 'C', ...(process.platform === 'win32' ? { SystemRoot: process.env['SystemRoot'], ComSpec: process.env['ComSpec'], TEMP: process.env['TEMP'], TMP: process.env['TMP'] } : {}) },
      },
      (err, stdout, stderr) => {
        if (err) {
          const first = String(stderr).split('\n').find((l) => l.trim().length > 0) ?? '';
          reject(storageError(`openssl ${args[0] ?? ''} failed${first ? `: ${first.slice(0, 160)}` : ''}`, err));
        } else resolve(String(stdout));
      },
    );
  });
}

export async function opensslVersion(): Promise<string> {
  return (await runOpenssl(['version'])).trim();
}

const OPENSSL_CA_CONFIG = `[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_ca
[dn]
CN = placeholder
[v3_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
`;

const OPENSSL_LEAF_REQ_CONFIG = `[req]
distinguished_name = dn
prompt = no
[dn]
CN = placeholder
`;

function leafExtConfig(host: string): string {
  return `[v3_leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:${host}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
`;
}

/** ≥128-bit random positive serial: 0x01 prefix + 16 random bytes (136-bit, MSB clear). */
export function randomSerialHex(): string {
  return `01${randomBytes(16).toString('hex')}`;
}

export interface CaMaterial {
  certPem: string;
  keyPem: string;
  cert: X509Certificate;
  certPath: string;
  keyPath: string;
  bundlePath: string;
  notAfter: number;
  fingerprint256: string;
}

function hasCaConstraints(cert: X509Certificate): boolean {
  return cert.ca === true;
}

/** Validate a CA pair; returns null when unusable (missing/mismatched/expired/not CA). */
export function validateCa(certPem: string, keyPem: string, now = Date.now()): X509Certificate | null {
  try {
    const cert = new X509Certificate(certPem);
    const key = createPrivateKey(keyPem);
    if (!cert.checkPrivateKey(key)) return null;
    if (!hasCaConstraints(cert)) return null;
    if (!cert.verify(cert.publicKey)) return null;
    if (Date.parse(cert.validTo) <= now || Date.parse(cert.validFrom) > now + 300_000) return null;
    return cert;
  } catch {
    return null;
  }
}

/** System roots (first existing distro bundle, else Node's bundled Mozilla store). */
export function systemRootsPem(): string {
  for (const p of SYSTEM_BUNDLE_CANDIDATES) {
    try {
      const s = readFileSync(p, 'utf8');
      if (s.includes('-----BEGIN CERTIFICATE-----')) return s;
    } catch {
      /* next */
    }
  }
  return tls.rootCertificates.join('\n');
}

/**
 * Extra public roots the user already trusts through env (corporate CAs), imported
 * as validated certificates only, so overriding SSL_CERT_FILE/NODE_EXTRA_CA_CERTS
 * for the child never silently drops them.
 */
export function inheritedExtraRootsPem(env: NodeJS.ProcessEnv): string[] {
  const out: string[] = [];
  for (const name of ['NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE']) {
    const p = env[name];
    if (!p || !isAbsolute(p)) continue;
    try {
      const s = readFileSync(p, 'utf8');
      if (s.length > 4 * 1024 * 1024) continue;
      const blocks = s.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
      for (const b of blocks) {
        try {
          new X509Certificate(b);
          out.push(b);
        } catch {
          /* skip invalid */
        }
      }
    } catch {
      log.warn(`could not read ${name}; it is not imported into the CA bundle`);
    }
  }
  return out;
}

export function buildBundle(caCertPem: string, env: NodeJS.ProcessEnv): string {
  const parts = [systemRootsPem().trim(), ...inheritedExtraRootsPem(env).map((s) => s.trim()), caCertPem.trim()];
  return `${parts.join('\n')}\n`;
}

async function generateCa(paths: Paths): Promise<void> {
  const work = join(paths.caDir, `.new-${randomBytes(6).toString('hex')}`);
  ensurePrivateDir(work);
  try {
    const cfg = join(work, 'openssl.cnf');
    writeFileSync(cfg, OPENSSL_CA_CONFIG, { mode: FILE_MODE, flag: 'wx' });
    const keyPath = join(work, 'ca.key.pem');
    const certPath = join(work, 'ca.cert.pem');
    await runOpenssl(['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', keyPath], { cwd: work });
    await runOpenssl(
      [
        'req', '-new', '-x509', '-config', cfg, '-key', keyPath, '-sha256', '-days', String(CA_VALIDITY_DAYS),
        '-subj', `/CN=CCDist Local CA ${randomBytes(4).toString('hex')}/O=ccdist local loopback proxy`,
        '-set_serial', `0x${randomSerialHex()}`, '-extensions', 'v3_ca', '-out', certPath,
      ],
      { cwd: work },
    );
    const certPem = readFileSync(certPath, 'utf8');
    const keyPem = readFileSync(keyPath, 'utf8');
    if (!validateCa(certPem, keyPem)) throw storageError('generated CA failed validation');
    // publish: key first, then cert (validators always check the pair)
    writeFileAtomic(paths.caKey, keyPem);
    writeFileAtomic(paths.caCert, certPem);
    log.info('created local CA for the loopback proxy');
  } finally {
    removeTree(work);
  }
}

/**
 * Ensure a valid CA exists (create/rotate under the `ca` lock) and (re)write the
 * bundle. `activeRuns` is consulted for rotation: a CA in use by a live run is
 * never replaced; near hard expiry new runs are refused instead.
 */
export async function ensureCa(paths: Paths, opts: { env?: NodeJS.ProcessEnv; hasActiveRuns?: () => boolean; now?: number } = {}): Promise<CaMaterial> {
  const env = opts.env ?? process.env;
  return withLock(paths.locksDir, 'ca', async () => {
    ensurePrivateDir(paths.caDir);
    const now = opts.now ?? Date.now();
    const load = (): { certPem: string; keyPem: string; cert: X509Certificate } | null => {
      const c = readFileBounded(paths.caCert, 64 * 1024);
      const k = readFileBounded(paths.caKey, 64 * 1024);
      if (!c || !k) return null;
      const certPem = c.toString('utf8');
      const keyPem = k.toString('utf8');
      const cert = validateCa(certPem, keyPem, now);
      return cert ? { certPem, keyPem, cert } : null;
    };
    let cur = load();
    if (cur) {
      const remaining = Date.parse(cur.cert.validTo) - now;
      if (remaining < CA_ROTATE_BEFORE_DAYS * DAY_MS) {
        if (!(opts.hasActiveRuns?.() ?? false)) {
          log.info('local CA is close to expiry; rotating');
          cur = null;
        } else if (remaining < CA_HARD_MIN_MS) {
          throw storageError('the local CA is about to expire and runs are still active; finish them and retry');
        }
      }
    }
    if (!cur) {
      await generateCa(paths);
      cur = load();
      if (!cur) throw storageError('local CA could not be loaded after creation');
    }
    writeFileAtomic(paths.caBundle, buildBundle(cur.certPem, env));
    return {
      certPem: cur.certPem,
      keyPem: cur.keyPem,
      cert: cur.cert,
      certPath: paths.caCert,
      keyPath: paths.caKey,
      bundlePath: paths.caBundle,
      notAfter: Date.parse(cur.cert.validTo),
      fingerprint256: cur.cert.fingerprint256,
    };
  });
}

/** Read-only CA summary for `ccdist status` (no creation). */
export function caSummary(paths: Paths): { present: boolean; valid: boolean; not_after: string | null; fingerprint_sha256: string | null } {
  try {
    const c = readFileBounded(paths.caCert, 64 * 1024);
    const k = readFileBounded(paths.caKey, 64 * 1024);
    if (!c || !k) return { present: false, valid: false, not_after: null, fingerprint_sha256: null };
    const cert = validateCa(c.toString('utf8'), k.toString('utf8'));
    const parsed = cert ?? parseCertificatePem(c.toString('utf8'))[0] ?? null;
    return {
      present: true,
      valid: cert !== null,
      not_after: parsed ? new Date(Date.parse(parsed.validTo)).toISOString() : null,
      fingerprint_sha256: parsed ? parsed.fingerprint256 : null,
    };
  } catch {
    return { present: existsSync(paths.caCert), valid: false, not_after: null, fingerprint_sha256: null };
  }
}

// ---------------------------------------------------------------------------
// Leaf issuer
// ---------------------------------------------------------------------------

export interface IssuedLeaf {
  host: string;
  context: tls.SecureContext;
  certPem: string;
  notAfter: number;
  serialHex: string;
}

export class LeafIssuer {
  private readonly ca: CaMaterial;
  private readonly workRoot: string;
  private readonly allowed: ReadonlySet<string>;
  private readonly cache = new Map<string, IssuedLeaf>();
  private readonly inflight = new Map<string, Promise<IssuedLeaf>>();
  private readonly max: number;
  issuedCount = 0;

  constructor(opts: { ca: CaMaterial; workDir: string; allowedHosts: Iterable<string>; maxEntries?: number }) {
    this.ca = opts.ca;
    this.workRoot = opts.workDir;
    this.allowed = new Set([...opts.allowedHosts].map((h) => h.toLowerCase()));
    this.max = opts.maxEntries ?? LEAF_CACHE_MAX;
  }

  get size(): number {
    return this.cache.size;
  }

  /** SecureContext for an exact managed host (cached, single-flight). */
  async get(host: string): Promise<IssuedLeaf> {
    const h = host.toLowerCase();
    if (!this.allowed.has(h) || !isValidTargetHost(h)) throw storageError('refusing to issue a certificate for an unmanaged host');
    const now = Date.now();
    const hit = this.cache.get(h);
    if (hit) {
      if (hit.notAfter - now > 3600_000) {
        // LRU bump
        this.cache.delete(h);
        this.cache.set(h, hit);
        return hit;
      }
      this.cache.delete(h);
    }
    let p = this.inflight.get(h);
    if (!p) {
      p = this.issue(h).finally(() => this.inflight.delete(h));
      this.inflight.set(h, p);
    }
    const leaf = await p;
    this.cache.delete(h);
    this.cache.set(h, leaf);
    this.evict();
    return leaf;
  }

  private evict(): void {
    const now = Date.now();
    for (const [k, v] of this.cache) if (v.notAfter - now <= 3600_000) this.cache.delete(k);
    while (this.cache.size > this.max) {
      const oldest = this.cache.keys().next().value as string;
      this.cache.delete(oldest);
    }
  }

  private async issue(host: string): Promise<IssuedLeaf> {
    if (this.ca.notAfter - Date.now() < LEAF_MAX_MS) throw storageError('local CA expires within 24h; refusing to issue leaf certificates');
    ensurePrivateDir(this.workRoot);
    const work = join(this.workRoot, randomBytes(8).toString('hex'));
    ensurePrivateDir(work);
    try {
      const reqCfg = join(work, 'req.cnf');
      const extCfg = join(work, 'ext.cnf');
      writeFileSync(reqCfg, OPENSSL_LEAF_REQ_CONFIG, { mode: FILE_MODE, flag: 'wx' });
      writeFileSync(extCfg, leafExtConfig(host), { mode: FILE_MODE, flag: 'wx' });
      const keyPath = join(work, 'leaf.key.pem');
      const csrPath = join(work, 'leaf.csr.pem');
      const certPath = join(work, 'leaf.cert.pem');
      const serial = randomSerialHex();
      await runOpenssl(['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', keyPath], { cwd: work });
      await runOpenssl(['req', '-new', '-config', reqCfg, '-key', keyPath, '-subj', `/CN=${host}`, '-out', csrPath], { cwd: work });
      await runOpenssl(
        [
          'x509', '-req', '-in', csrPath, '-CA', this.ca.certPath, '-CAkey', this.ca.keyPath, '-set_serial', `0x${serial}`,
          '-days', '1', '-sha256', '-extfile', extCfg, '-extensions', 'v3_leaf', '-out', certPath,
        ],
        { cwd: work },
      );
      const certPem = readFileSync(certPath, 'utf8');
      const keyPem = readFileSync(keyPath, 'utf8');
      const cert = new X509Certificate(certPem);
      // defensive validation of what openssl produced
      if (cert.subjectAltName !== `DNS:${host}`) throw storageError('issued leaf has an unexpected SAN');
      if (cert.ca) throw storageError('issued leaf must not be a CA');
      if (!cert.checkIssued(this.ca.cert) || !cert.verify(this.ca.cert.publicKey)) throw storageError('issued leaf is not signed by the local CA');
      if (!cert.checkPrivateKey(createPrivateKey(keyPem))) throw storageError('issued leaf key mismatch');
      const notAfter = Math.min(Date.parse(cert.validTo), this.ca.notAfter);
      if (Date.parse(cert.validTo) - Date.parse(cert.validFrom) > LEAF_MAX_MS + 60_000) throw storageError('issued leaf validity exceeds 24h');
      const context = tls.createSecureContext({ key: keyPem, cert: certPem, minVersion: 'TLSv1.2' });
      this.issuedCount++;
      log.debug(`issued leaf certificate for ${host} (serial ${createHash('sha256').update(serial).digest('hex').slice(0, 8)}…)`);
      return { host, context, certPem, notAfter, serialHex: serial };
    } finally {
      removeTree(work);
    }
  }
}

/** Remove a CA directory (logout --purge-ca); caller verifies no active runs. */
export function purgeCa(paths: Paths): void {
  if (!existsSync(paths.caDir)) return;
  const aside = `${paths.caDir}.purge-${randomBytes(6).toString('hex')}`;
  renameSync(paths.caDir, aside);
  removeTree(aside);
}
