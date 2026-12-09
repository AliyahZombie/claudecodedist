/** Server configuration. No plaintext upstream credentials ever live here. */
import { readFileSync } from 'node:fs';
import { AGY_MANAGED_HOSTS, SUPPORTED_AGY_VERSIONS, DEFAULT_MANAGED_HOSTS, DEFAULT_NATIVE_CLIENT_ID, isRecord } from '@ccdist/shared';

export interface TelemetryRouteConfig {
  host: string;
  /** exact path or prefix ending with `*` */
  path: string;
  methods: string[];
}

export interface ServerConfig {
  listenHost: string;
  listenPort: number;
  publicUrl: string | null;
  serverCaCertPath: string | null;
  dbPath: string;
  tls: { certPath: string; keyPath: string } | null;
  /** 32-byte AES-256-GCM key ring; `masterKeyId` selects the key used for new writes */
  masterKeys: Map<string, Buffer>;
  masterKeyId: string;
  /** 32-byte HMAC key for pagination cursors (never the master key) */
  cursorKey: Buffer;

  accessTokenTtlSec: number;
  controlRefreshSlidingSec: number;
  controlSessionMaxSec: number;
  runSessionMaxSec: number;
  bootstrapTokenTtlSec: number;
  refreshReuseWindowMs: number;
  nativeClientIds: string[];

  managedHosts: string[];
  telemetryRoutes: TelemetryRouteConfig[];
  /** host -> origin override (tests / approved gateways). Production default: https://<host> */
  upstreamOrigins: Record<string, string>;
  /** allow http:// upstream origins (fixture testing only) */
  allowInsecureUpstream: boolean;
  upstreamOAuthTokenUrl: string;
  upstreamOAuthClientId: string;
  agyOAuthTokenUrl: string;
  upstreamConnectTimeoutMs: number;
  upstreamRefreshTimeoutMs: number;
  upstreamRefreshSkewMs: number;
  profileCacheTtlMs: number;

  maxRequestBodyBytes: number;
  maxMessagesBodyBytes: number;
  maxJsonCaptureBytes: number;
  maxInflatedBytes: number;
  sseMaxLineBytes: number;
  sseMaxEventBytes: number;
  sseIdleTimeoutMs: number;
  requestTimeoutMs: number;
  maxStainlessTimeoutSec: number;
  checkpointIntervalMs: number;
  accountingErrorPolicy: 'continue' | 'abort';

  quotaInputBudgetTokens: number;
  maxOutputTokens: number;
  defaultOutputBudgetTokens: number;
  leaseTtlMs: number;
  mcpCatalogWhenDisabled: 'reject' | 'empty';
  compatibleClaudeCodeVersions: string[];
  compatibleAgyVersions: string[];
  loginRateLimitPerMinute: number;
  scryptParams: { N: number; r: number; p: number; maxmem: number };
  logRequests: boolean;
}

export function decodeKey32(b64: string | undefined, name: string): Buffer {
  if (!b64) throw new Error(`${name} is required (base64 of exactly 32 random bytes)`);
  const buf = Buffer.from(b64, 'base64');
  if (buf.length !== 32 || buf.toString('base64').replace(/=+$/, '') !== b64.trim().replace(/=+$/, '')) {
    throw new Error(`${name} must be base64 of exactly 32 bytes`);
  }
  return buf;
}

export function defaultConfig(overrides: Partial<ServerConfig> & Pick<ServerConfig, 'dbPath' | 'masterKeys' | 'masterKeyId' | 'cursorKey'>): ServerConfig {
  return {
    listenHost: '127.0.0.1',
    listenPort: 8443,
    publicUrl: null,
    serverCaCertPath: null,
    tls: null,
    accessTokenTtlSec: 15 * 60,
    controlRefreshSlidingSec: 30 * 24 * 3600,
    controlSessionMaxSec: 90 * 24 * 3600,
    runSessionMaxSec: 7 * 24 * 3600,
    bootstrapTokenTtlSec: 24 * 3600,
    refreshReuseWindowMs: 10_000,
    nativeClientIds: [DEFAULT_NATIVE_CLIENT_ID],
    managedHosts: [...DEFAULT_MANAGED_HOSTS, ...AGY_MANAGED_HOSTS],
    telemetryRoutes: [],
    upstreamOrigins: {},
    allowInsecureUpstream: false,
    upstreamOAuthTokenUrl: 'https://platform.claude.com/v1/oauth/token',
    upstreamOAuthClientId: DEFAULT_NATIVE_CLIENT_ID,
    agyOAuthTokenUrl: 'https://oauth2.googleapis.com/token',
    upstreamConnectTimeoutMs: 15_000,
    upstreamRefreshTimeoutMs: 15_000,
    upstreamRefreshSkewMs: 120_000,
    profileCacheTtlMs: 5 * 60_000,
    maxRequestBodyBytes: 1024 * 1024,
    maxMessagesBodyBytes: 32 * 1024 * 1024,
    maxJsonCaptureBytes: 8 * 1024 * 1024,
    maxInflatedBytes: 64 * 1024 * 1024,
    sseMaxLineBytes: 1024 * 1024,
    sseMaxEventBytes: 2 * 1024 * 1024,
    sseIdleTimeoutMs: 120_000,
    requestTimeoutMs: 30 * 60_000,
    maxStainlessTimeoutSec: 600,
    checkpointIntervalMs: 250,
    accountingErrorPolicy: 'continue',
    quotaInputBudgetTokens: 200_000,
    maxOutputTokens: 128_000,
    defaultOutputBudgetTokens: 32_000,
    leaseTtlMs: 60_000,
    mcpCatalogWhenDisabled: 'reject',
    compatibleClaudeCodeVersions: ['2.1.337'],
    compatibleAgyVersions: [...SUPPORTED_AGY_VERSIONS],
    loginRateLimitPerMinute: 20,
    scryptParams: { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 },
    logRequests: false,
    ...overrides,
  };
}

/** Build config from environment (+ optional JSON file `CCDIST_CONFIG` for non-secret settings). */
export function configFromEnv(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const keyId = env['CCDIST_MASTER_KEY_ID'] ?? 'k1';
  if (!/^[A-Za-z0-9._-]{1,32}$/.test(keyId)) throw new Error('CCDIST_MASTER_KEY_ID invalid');
  const masterKeys = new Map<string, Buffer>([[keyId, decodeKey32(env['CCDIST_MASTER_KEY'], 'CCDIST_MASTER_KEY')]]);
  const cursorKey = decodeKey32(env['CCDIST_CURSOR_KEY'], 'CCDIST_CURSOR_KEY');
  if (cursorKey.equals(masterKeys.get(keyId) as Buffer)) throw new Error('CCDIST_CURSOR_KEY must differ from CCDIST_MASTER_KEY');
  let file: Record<string, unknown> = {};
  if (env['CCDIST_CONFIG']) {
    const parsed: unknown = JSON.parse(readFileSync(env['CCDIST_CONFIG'], 'utf8'));
    if (!isRecord(parsed)) throw new Error('CCDIST_CONFIG must contain a JSON object');
    for (const k of Object.keys(parsed)) {
      if (/key|secret|token|password/i.test(k)) throw new Error(`CCDIST_CONFIG must not contain secrets (${k})`);
    }
    file = parsed;
  }
  const tlsCert = env['CCDIST_TLS_CERT'];
  const tlsKey = env['CCDIST_TLS_KEY'];
  return defaultConfig({
    ...(file as Partial<ServerConfig>),
    listenHost: env['CCDIST_LISTEN_HOST'] ?? (file['listenHost'] as string | undefined) ?? '127.0.0.1',
    listenPort: Number(env['CCDIST_LISTEN_PORT'] ?? file['listenPort'] ?? 8443),
    publicUrl: env['CCDIST_PUBLIC_URL'] ?? (file['publicUrl'] as string | undefined) ?? null,
    serverCaCertPath: env['CCDIST_SERVER_CA_CERT'] ?? null,
    dbPath: env['CCDIST_DB_PATH'] ?? (file['dbPath'] as string | undefined) ?? './ccdist.sqlite',
    logRequests: env['CCDIST_LOG_REQUESTS'] === undefined ? (file['logRequests'] as boolean | undefined) ?? false : /^(1|true)$/i.test(env['CCDIST_LOG_REQUESTS']),
    tls: tlsCert && tlsKey ? { certPath: tlsCert, keyPath: tlsKey } : null,
    masterKeys,
    masterKeyId: keyId,
    cursorKey,
  });
}
