#!/usr/bin/env node
/**
 * Operator CLI (local provisioning; talks to the SQLite database directly).
 * Secrets are read from files/stdin, never from argv, and never echoed except the
 * one-time bootstrap token that the operator must hand to the user.
 */
import { readFileSync } from 'node:fs';
import { closeSync, fchmodSync, fsyncSync, openSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import { dirname, basename, join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { createClientBundleZip, validateBundleCa } from '@ccdist/shared';
import { parseArgs } from 'node:util';
import { DEFAULT_EGRESS_PROFILE, isRecord, parseCapabilities, summarizeError, toIso, type AuthType, type EgressProfile, type Role } from '@ccdist/shared';
import { hashPassword } from './auth/password.js';
import { TokenService } from './auth/tokens.js';
import { UserRepository, userView } from './auth/users.js';
import { AuditLog } from './admin/audit.js';
import { decodeKey32, defaultConfig, type ServerConfig } from './config.js';
import { immediate, openDatabase, run, type Db } from './db/connection.js';
import { migrate } from './db/migrations.js';
import { validateProfile } from './gateway/profiles.js';
import { CredentialCipher } from './upstream/crypto.js';
import { parseSecretInput, UpstreamRepository } from './upstream/repository.js';

const USAGE = `usage: ccdist-server <command> [--db <path>] [options]

Initialisation order (secrets come from files/stdin/env, never argv):
  1. generate-key  (twice: CCDIST_MASTER_KEY and CCDIST_CURSOR_KEY, must differ)
  2. migrate
  3. bootstrap-admin
  4. add-upstream          (needs CCDIST_MASTER_KEY)
  5. create-user
  6. bind-upstream
  7. issue-bootstrap-token (hand the one-time token to the user: ccdist login)

commands:
  generate-key                       print a random 32-byte base64 key
  migrate                            create/upgrade the SQLite schema
  bootstrap-admin --username <name> [--password-stdin] [--ttl-seconds N]
                                     first admin + one-time bootstrap token
  create-user --username <name> [--role member|admin] [--password-stdin]
              [--quota-daily N] [--quota-monthly N] [--max-concurrent N]
              [--account <name>] [--binding-mode exclusive|pool] [--priority N]
              [--bundle-out <path.zip>] [--server-url <https-url>] [--server-ca <cert.pem>]
  export-bundle --username <name> --out <path.zip> [--server-url <https-url>] [--server-ca <cert.pem>] [--ttl-seconds N]
  issue-bootstrap-token --username <name> [--ttl-seconds N]
  add-upstream --name <name> --auth-type oauth|api_key [--provider anthropic|antigravity]
              (--credential-file <path> | --credential-stdin)
              [--mode passthrough|normalize]
              [--profile-file <path> | --profile-json <json>]
              [--capabilities-file <path> | --capabilities-json <json>]
              [--max-concurrency N]                                (needs CCDIST_MASTER_KEY)
  update-upstream --account <name> [--mode passthrough|normalize]
              [--profile-file <path> | --profile-json <json>]
              [--capabilities-file <path> | --capabilities-json <json>]
              [--status active|disabled] [--max-concurrency N]
                                     every profile change bumps its version
  list-upstreams                     secret-free account summaries
  bind-upstream --username <name> --account <name> [--binding-mode exclusive|pool] [--priority N]
  profile-template [--preset passthrough|normalize]
                                     print an egress_profile JSON to edit

egress_profile (JSON, unknown fields rejected; omitted fields take the defaults):
  mode                 passthrough (default) | normalize
  headers.sdkIdentity  preserve | gateway        headers.requestClass  preserve | drop
  headers.correlation  preserve | pseudonymize   headers.anthropicVersion / betaAllowlist / betaRequired
  body.metadataIdentity preserve | service_owned body.malformedUserId   preserve | reject
  body.billingHeader   preserve (default; x-anthropic-billing-header and cch kept byte-exact)
                       | reject_if_rewrite_needed   (rewrite_authorized is refused)
  body.forceBytePassthrough  true: never modify the request body
  telemetry            normalize (default: structured client-feature normalization) | forward | sink_200
  telemetryNormalization  per-account normalized os/arch/platform/runtime/cliVersion/terminal and removeLocalPaths policy
`;

function readStdin(): string {
  return readFileSync(0, 'utf8');
}

function readJsonFile(path: string): unknown {
  return JSON.parse(readFileSync(path, 'utf8')) as unknown;
}

/** `--x-file <path>` or `--x-json <inline>` (mutually exclusive); undefined when neither is given. */
function jsonOption(file: string | undefined, inline: string | undefined, name: string): unknown {
  if (file !== undefined && inline !== undefined) throw new Error(`use either --${name}-file or --${name}-json`);
  if (file !== undefined) return readJsonFile(file);
  if (inline !== undefined) {
    try {
      return JSON.parse(inline) as unknown;
    } catch {
      throw new Error(`--${name}-json is not valid JSON`);
    }
  }
  return undefined;
}

/** Example profiles for `profile-template`. */
export const PROFILE_PRESETS: Record<'passthrough' | 'normalize', EgressProfile> = {
  passthrough: { ...structuredClone(DEFAULT_EGRESS_PROFILE), id: 'passthrough' },
  normalize: {
    id: 'normalize',
    version: 1,
    mode: 'normalize',
    headers: { sdkIdentity: 'gateway', requestClass: 'preserve', correlation: 'pseudonymize' },
    body: { metadataIdentity: 'preserve', billingHeader: 'preserve', malformedUserId: 'preserve' },
    telemetry: 'normalize',
    telemetryNormalization: { ...DEFAULT_EGRESS_PROFILE.telemetryNormalization },
  },
};

/**
 * Repository for commands that never decrypt or write secrets. Without the master
 * key a throw-away random key is used: secret hints are simply omitted.
 */
function readOnlyRepo(db: Db, config: ServerConfig): UpstreamRepository {
  const keys = config.masterKeys.size > 0 ? config.masterKeys : new Map([[config.masterKeyId, randomBytes(32)]]);
  return new UpstreamRepository(db, new CredentialCipher(keys, config.masterKeyId));
}

function cliConfig(dbPath: string, env: NodeJS.ProcessEnv): ServerConfig {
  const keyId = env['CCDIST_MASTER_KEY_ID'] ?? 'k1';
  const masterKeys = new Map<string, Buffer>();
  if (env['CCDIST_MASTER_KEY']) masterKeys.set(keyId, decodeKey32(env['CCDIST_MASTER_KEY'], 'CCDIST_MASTER_KEY'));
  return defaultConfig({ dbPath, masterKeys, masterKeyId: keyId, cursorKey: Buffer.alloc(32) });
}

function int(v: string | undefined, name: string): number | undefined {
  if (v === undefined) return undefined;
  if (!/^\d{1,12}$/.test(v)) throw new Error(`--${name} must be a non-negative integer`);
  return Number(v);
}

function priorityInt(v: string | undefined): number {
  if(v===undefined) return 0;
  if(!/^-?\d{1,4}$/.test(v) || Number(v)<-1000 || Number(v)>1000) throw new Error('--priority must be an integer between -1000 and 1000');
  return Number(v);
}

export interface CliResult {
  code: number;
  stdout: string;
}

export async function runCli(argv: string[], env: NodeJS.ProcessEnv = process.env, stdin: () => string = readStdin): Promise<CliResult> {
  const [command, ...rest] = argv;
  if (!command || command === 'help' || command === '--help') return { code: command ? 0 : 2, stdout: USAGE };
  const { values } = parseArgs({
    args: rest,
    options: {
      db: { type: 'string' },
      username: { type: 'string' },
      role: { type: 'string' },
      'password-stdin': { type: 'boolean' },
      'ttl-seconds': { type: 'string' },
      'quota-daily': { type: 'string' },
      'quota-monthly': { type: 'string' },
      'max-concurrent': { type: 'string' },
      name: { type: 'string' },
      'auth-type': { type: 'string' },
      provider: { type: 'string' },
      'credential-file': { type: 'string' },
      'credential-stdin': { type: 'boolean' },
      mode: { type: 'string' },
      'profile-file': { type: 'string' },
      'profile-json': { type: 'string' },
      'capabilities-file': { type: 'string' },
      'capabilities-json': { type: 'string' },
      status: { type: 'string' },
      preset: { type: 'string' },
      'max-concurrency': { type: 'string' },
      account: { type: 'string' },
      'binding-mode': { type: 'string' },
      priority: { type: 'string' },
      'bundle-out': { type: 'string' },
      'server-url': { type: 'string' },
      'server-ca': { type: 'string' },
      out: { type: 'string' },
    },
    strict: true,
    allowPositionals: false,
  });

  if (command === 'generate-key') return { code: 0, stdout: `${randomBytes(32).toString('base64')}\n` };
  if (command === 'profile-template') {
    const preset = values.preset ?? 'passthrough';
    if (preset !== 'passthrough' && preset !== 'normalize') throw new Error('--preset must be passthrough or normalize');
    return { code: 0, stdout: `${JSON.stringify(PROFILE_PRESETS[preset], null, 2)}\n` };
  }

  const dbPath = values.db ?? env['CCDIST_DB_PATH'];
  if (!dbPath) return { code: 2, stdout: 'error: --db or CCDIST_DB_PATH is required\n' };
  const config = cliConfig(dbPath, env);
  const db: Db = openDatabase(dbPath);
  try {
    migrate(db);
    const now = Date.now();
    const users = new UserRepository(db);
    const tokens = new TokenService(db, config);
    const audit = new AuditLog(db);
    const out = (v: unknown): CliResult => ({ code: 0, stdout: `${JSON.stringify(v, null, 2)}\n` });
    const ttl = int(values['ttl-seconds'], 'ttl-seconds') ?? config.bootstrapTokenTtlSec;
    const resolveBundle = () => {
      const serverUrl=values['server-url'] ?? env['CCDIST_PUBLIC_URL'];
      if(!serverUrl) throw new Error('--server-url is required for bundle export (or set CCDIST_PUBLIC_URL)');
      const u=new URL(serverUrl); if(u.protocol!=='https:'||u.username||u.password||u.search||u.hash) throw new Error('bundle server URL must be an absolute https:// URL without credentials, query, or fragment');
      const caPath=values['server-ca'] ?? env['CCDIST_SERVER_CA_CERT'];
      const ca=caPath ? validateBundleCa(readFileSync(caPath,'utf8')) : null;
      return {serverUrl:u.toString().replace(/\/$/,''),ca};
    };
    const writeBundle = (path:string, data:Buffer) => {
      const tmp=join(dirname(path),`.${basename(path)}.tmp-${process.pid}-${randomBytes(6).toString('hex')}`); let fd:number|undefined;
      try { fd=openSync(tmp,'wx',0o600); let off=0; while(off<data.length) off+=writeSync(fd,data.subarray(off),0,data.length-off); fchmodSync(fd,0o600); fsyncSync(fd); closeSync(fd); fd=undefined; renameSync(tmp,path); try{const dirfd=openSync(dirname(path),'r');try{fsyncSync(dirfd);}finally{closeSync(dirfd);}}catch{/* directory fsync is unavailable on some platforms */} }
      catch(e) { if(fd!==undefined) closeSync(fd); try{unlinkSync(tmp);}catch{} throw e; }
    };

    switch (command) {
      case 'migrate':
        return out({ ok: true });
      case 'bootstrap-admin':
      case 'create-user': {
        if (!values.username) throw new Error('--username is required');
        const role: Role = command === 'bootstrap-admin' ? 'admin' : values.role === 'admin' ? 'admin' : 'member';
        if (values.role && values.role !== 'admin' && values.role !== 'member') throw new Error('--role must be admin or member');
        if (command === 'bootstrap-admin' && users.countAdmins() > 0) throw new Error('an admin already exists; use issue-bootstrap-token');
        const password = values['password-stdin'] ? stdin().replace(/\r?\n$/, '') : null;
        const passwordHash = password ? await hashPassword(password, config.scryptParams) : null;
        const bundleOpts=values['bundle-out'] ? resolveBundle() : null;
        if(bundleOpts && (ttl<60||ttl>30*24*3600)) throw new Error('--ttl-seconds must be between 60 and 2592000 for bundle export');
        const bm=values['binding-mode'] ?? 'pool'; if(bm!=='pool'&&bm!=='exclusive') throw new Error('--binding-mode must be exclusive or pool');
        const result = immediate(db, () => {
          const u = users.create({
            username: values.username as string,
            role,
            passwordHash,
            quotaDaily: int(values['quota-daily'], 'quota-daily') ?? null,
            quotaMonthly: int(values['quota-monthly'], 'quota-monthly') ?? null,
            maxConcurrent: int(values['max-concurrent'], 'max-concurrent') ?? 4,
            now,
          });
          let binding: unknown;
          if(values.account) { const acct=db.prepare('SELECT id FROM upstream_accounts WHERE name=?').get(values.account) as {id:string}|undefined; if(!acct) throw new Error('unknown --account'); const priority=priorityInt(values.priority); run(db,'INSERT INTO user_upstream_bindings(user_id,upstream_account_id,binding_mode,priority,created_at) VALUES (?,?,?,?,?)',u.id,acct.id,bm,priority,now); binding={upstream_account_id:acct.id,binding_mode:bm,priority}; }
          const t=command==='bootstrap-admin'||bundleOpts ? tokens.issueBootstrap(u.id,ttl,now) : null;
          audit.record({ actorUserId: null, action: `cli.${command}`, resourceType: 'user', resourceId: u.id, result: 'success', detail: { role, bundle_created: !!bundleOpts, binding: !!binding } }, now);
          return {u,t,binding};
        });
        if(bundleOpts && result.t) { const expires=toIso(result.t.expiresAt); writeBundle(values['bundle-out']!,createClientBundleZip({schema_version:1,kind:'ccdist-client-bundle',server_url:bundleOpts.serverUrl,username:result.u.username,bootstrap_token:result.t.token,expires_at:expires,created_at:toIso(now),server_ca_file:bundleOpts.ca?'server-ca.cert.pem':null},bundleOpts.ca)); return out({user:userView(result.u),...(result.binding?{binding:result.binding}:{}),bundle_path:values['bundle-out'],server_url:bundleOpts.serverUrl,has_server_ca:!!bundleOpts.ca,expires_at:expires,...(!result.binding?{warning:'bind-upstream before the client can log in'}:{})}); }
        return out({ user: userView(result.u), ...(result.t ? { bootstrap_token: result.t.token, expires_at: toIso(result.t.expiresAt) } : {}) });
      }
      case 'export-bundle': {
        if(!values.username||!values.out) throw new Error('export-bundle requires --username and --out'); if(ttl<60||ttl>30*24*3600) throw new Error('--ttl-seconds must be between 60 and 2592000'); const u=users.byUsername(values.username); if(!u||u.status!=='active') throw new Error('unknown or disabled --username'); const bundle=resolveBundle();
        const t=immediate(db,()=>tokens.issueBootstrap(u.id,ttl,now)); const expires=toIso(t.expiresAt); const zip=createClientBundleZip({schema_version:1,kind:'ccdist-client-bundle',server_url:bundle.serverUrl,username:u.username,bootstrap_token:t.token,expires_at:expires,created_at:toIso(now),server_ca_file:bundle.ca?'server-ca.cert.pem':null},bundle.ca); writeBundle(values.out,zip); audit.record({actorUserId:null,action:'cli.export-bundle',resourceType:'user',resourceId:u.id,result:'success',detail:{token_id:t.id,has_server_ca:!!bundle.ca,ttl_seconds:ttl}},now); return out({user:userView(u),bundle_path:values.out,server_url:bundle.serverUrl,has_server_ca:!!bundle.ca,expires_at:expires});
      }
      case 'issue-bootstrap-token': {
        const u = values.username ? users.byUsername(values.username) : undefined;
        if (!u) throw new Error('unknown --username');
        if (u.status !== 'active') throw new Error('user is disabled');
        const t = tokens.issueBootstrap(u.id, ttl, now);
        audit.record({ actorUserId: null, action: 'cli.issue-bootstrap-token', resourceType: 'user', resourceId: u.id, result: 'success', detail: { token_id: t.id } }, now);
        return out({ user_id: u.id, bootstrap_token: t.token, expires_at: toIso(t.expiresAt) });
      }
      case 'add-upstream': {
        if (config.masterKeys.size === 0) throw new Error('CCDIST_MASTER_KEY is required');
        const authType = values['auth-type'];
        if (authType !== 'oauth' && authType !== 'api_key') throw new Error('--auth-type must be oauth or api_key');
        const provider = values.provider ?? 'anthropic';
        if (provider !== 'anthropic' && provider !== 'antigravity') throw new Error('--provider must be anthropic or antigravity');
        if (!values.name) throw new Error('--name is required');
        const credRaw: unknown = values['credential-stdin'] ? JSON.parse(stdin()) : values['credential-file'] ? readJsonFile(values['credential-file']) : null;
        if (!isRecord(credRaw)) throw new Error('credential JSON object required (--credential-file or --credential-stdin)');
        const repo = new UpstreamRepository(db, new CredentialCipher(config.masterKeys, config.masterKeyId));
        const mode = values.mode;
        if (mode !== undefined && mode !== 'passthrough' && mode !== 'normalize') throw new Error('--mode must be passthrough or normalize');
        const row = repo.create({
          name: values.name,
          provider,
          authType: authType as AuthType,
          secret: parseSecretInput(authType, credRaw, provider),
          profile: validateProfile(jsonOption(values['profile-file'], values['profile-json'], 'profile'), authType),
          ...(mode ? { mode } : {}),
          capabilities: jsonOption(values['capabilities-file'], values['capabilities-json'], 'capabilities'),
          maxConcurrency: int(values['max-concurrency'], 'max-concurrency') ?? 8,
          now,
        });
        audit.record({ actorUserId: null, action: 'cli.add-upstream', resourceType: 'upstream_account', resourceId: row.id, result: 'success', detail: { auth_type: authType, key_id: row.key_id } }, now);
        return out(repo.summary(row));
      }
      case 'update-upstream': {
        const repo = readOnlyRepo(db, config);
        const acct = db.prepare('SELECT id FROM upstream_accounts WHERE name=?').get(values.account ?? '') as { id: string } | undefined;
        const row = acct ? repo.get(acct.id) : undefined;
        if (!row) throw new Error('unknown --account');
        const mode = values.mode;
        if (mode !== undefined && mode !== 'passthrough' && mode !== 'normalize') throw new Error('--mode must be passthrough or normalize');
        const status = values.status;
        if (status !== undefined && status !== 'active' && status !== 'disabled') throw new Error('--status must be active or disabled');
        const rawProfile = jsonOption(values['profile-file'], values['profile-json'], 'profile');
        const rawCaps = jsonOption(values['capabilities-file'], values['capabilities-json'], 'capabilities');
        let profile = rawProfile !== undefined ? validateProfile(rawProfile, row.auth_type) : undefined;
        if (mode && !profile) profile = { ...repo.profileOf(row), mode };
        if (profile) {
          if (mode) profile.mode = mode;
          // profile snapshots are versioned: every change bumps the version (same rule as the admin API)
          profile.version = Math.max(profile.version, repo.profileOf(row).version + 1);
        }
        const maxConcurrency = int(values['max-concurrency'], 'max-concurrency');
        repo.update(
          row.id,
          {
            ...(status ? { status } : {}),
            ...(profile ? { profile } : {}),
            ...(rawCaps !== undefined ? { capabilities: parseCapabilities(rawCaps, row.auth_type, row.provider) } : {}),
            ...(maxConcurrency !== undefined ? { maxConcurrency } : {}),
          },
          now,
        );
        const fields = [status && 'status', profile && 'egress_profile', rawCaps !== undefined && 'capabilities', maxConcurrency !== undefined && 'max_concurrency'].filter(Boolean);
        audit.record({ actorUserId: null, action: 'cli.update-upstream', resourceType: 'upstream_account', resourceId: row.id, result: 'success', detail: { fields } }, now);
        return out(repo.summary(repo.get(row.id) as NonNullable<ReturnType<typeof repo.get>>));
      }
      case 'list-upstreams': {
        const repo = readOnlyRepo(db, config);
        return out({ items: repo.list().map((r) => repo.summary(r)) });
      }
      case 'bind-upstream': {
        const u = values.username ? users.byUsername(values.username) : undefined;
        if (!u) throw new Error('unknown --username');
        const acct = db.prepare('SELECT id FROM upstream_accounts WHERE name=?').get(values.account ?? '') as { id: string } | undefined;
        if (!acct) throw new Error('unknown --account');
        const bm = values['binding-mode'] ?? 'pool';
        if (bm !== 'pool' && bm !== 'exclusive') throw new Error('--binding-mode must be exclusive or pool');
        run(
          db,
          `INSERT INTO user_upstream_bindings(user_id,upstream_account_id,binding_mode,priority,created_at) VALUES (?,?,?,?,?)
           ON CONFLICT(user_id,upstream_account_id) DO UPDATE SET binding_mode=excluded.binding_mode, priority=excluded.priority`,
          u.id,
          acct.id,
          bm,
          Number(values.priority ?? 0),
          now,
        );
        return out({ user_id: u.id, upstream_account_id: acct.id, binding_mode: bm });
      }
      default:
        return { code: 2, stdout: USAGE };
    }
  } finally {
    db.close();
  }
}

const isMain = process.argv[1] !== undefined && import.meta.url === new URL(`file://${process.argv[1]}`).href;
if (isMain) {
  process.umask(0o077);
  runCli(process.argv.slice(2)).then(
    (r) => {
      process.stdout.write(r.stdout);
      process.exitCode = r.code;
    },
    (e: unknown) => {
      process.stderr.write(`error: ${summarizeError(e)}\n`);
      process.exitCode = 1;
    },
  );
}
