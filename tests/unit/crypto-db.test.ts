import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import {
  allRows,
  CredentialCipher,
  CredentialDecryptError,
  currentSchemaVersion,
  defaultConfig,
  getRow,
  hashPassword,
  loadMigrations,
  migrate,
  openDatabase,
  run,
  stripPragmas,
  UpstreamRepository,
  UsageRepository,
  verifyPassword,
} from '@ccdist/server';

const key = () => randomBytes(32);

describe('AES-256-GCM credential envelope', () => {
  const cipher = new CredentialCipher(new Map([['k1', key()]]), 'k1');
  const payload = { type: 'api_key', api_key: 'sk-ant-api03-secret-value' };

  it('round-trips with a fresh 12-byte nonce and 16-byte tag per encryption', () => {
    const a = cipher.seal('acct-1', payload);
    const b = cipher.seal('acct-1', payload);
    assert.equal(a.nonce.length, 12);
    assert.equal(a.tag.length, 16);
    assert.notDeepEqual(a.nonce, b.nonce);
    assert.notDeepEqual(a.ciphertext, b.ciphertext);
    assert.ok(!a.ciphertext.toString('utf8').includes('sk-ant'));
    assert.deepEqual(cipher.open('acct-1', a), payload);
  });

  it('detects tampering of ciphertext, tag, nonce, AAD (row swap) and key id', () => {
    const s = cipher.seal('acct-1', payload);
    const flip = (b: Buffer, i = 0) => {
      const c = Buffer.from(b);
      c[i] = (c[i] as number) ^ 0x01;
      return c;
    };
    assert.throws(() => cipher.open('acct-1', { ...s, ciphertext: flip(s.ciphertext) }), CredentialDecryptError);
    assert.throws(() => cipher.open('acct-1', { ...s, tag: flip(s.tag) }), CredentialDecryptError);
    assert.throws(() => cipher.open('acct-1', { ...s, nonce: flip(s.nonce) }), CredentialDecryptError);
    assert.throws(() => cipher.open('acct-2', s), CredentialDecryptError, 'ciphertext moved to another account row');
    assert.throws(() => cipher.open('acct-1', { ...s, keyId: 'k2' }), CredentialDecryptError);
    const other = new CredentialCipher(new Map([['k1', key()]]), 'k1');
    assert.throws(() => other.open('acct-1', s), CredentialDecryptError, 'wrong master key');
  });

  it('repository never stores plaintext and summaries never expose secrets', () => {
    const db = openDatabase(':memory:');
    migrate(db);
    const repo = new UpstreamRepository(db, cipher);
    const row = repo.create({ name: 'k', authType: 'api_key', secret: { type: 'api_key', api_key: 'sk-ant-api03-supersecretvalue' }, now: Date.now() });
    const raw = getRow<{ c: Uint8Array }>(db, 'SELECT credential_ciphertext AS c FROM upstream_accounts WHERE id=?', row.id);
    assert.ok(raw && !Buffer.from(raw.c).toString('latin1').includes('supersecret'));
    const sum = JSON.stringify(repo.summary(row));
    assert.ok(!sum.includes('supersecret'));
    assert.ok(sum.includes('"secret_hint":"…alue"'));
    // tamper in DB -> decrypt fails
    run(db, 'UPDATE upstream_accounts SET credential_tag=? WHERE id=?', Buffer.alloc(16), row.id);
    assert.throws(() => repo.decrypt(repo.get(row.id)!), CredentialDecryptError);
    db.close();
  });
});

describe('SQLite schema & migrations', () => {
  it('upgrades a version-1 account without changing its encrypted credential or existing session', () => {
    const db = openDatabase(':memory:');
    try {
      db.exec(stripPragmas(loadMigrations()[0]!.sql));
      run(db, 'INSERT INTO schema_migrations(version,applied_at) VALUES (1,1)');
      const cipher = new CredentialCipher(new Map([['k1', key()]]), 'k1');
      const secret = { type: 'api_key', api_key: 'legacy-secret-api-key' };
      const sealed = cipher.seal('legacy', secret);
      run(db, `INSERT INTO upstream_accounts(id,name,auth_type,egress_profile_json,capabilities_json,credential_ciphertext,credential_nonce,credential_tag,key_id,created_at,updated_at)
        VALUES ('legacy','legacy','api_key','{}','{}',?,?,?,'k1',1,1)`, sealed.ciphertext, sealed.nonce, sealed.tag);
      run(db, "INSERT INTO users(id,username,role,created_at,updated_at) VALUES ('legacy-user','legacy-user','member',1,1)");
      run(db, `INSERT INTO client_sessions(id,user_id,upstream_account_id,kind,installation_id,device_id,account_context_json,scope_json,created_at,expires_at)
        VALUES ('legacy-session','legacy-user','legacy','control','legacy-install',?,'{}','[]',1,9999999999999)`, 'd'.repeat(64));
      assert.deepEqual(migrate(db), [2]);
      const repository = new UpstreamRepository(db, cipher); const row = repository.get('legacy')!;
      assert.equal(row.provider, 'anthropic'); assert.deepEqual(repository.decrypt(row), secret);
      assert.deepEqual(Buffer.from(row.credential_ciphertext), Buffer.from(sealed.ciphertext));
      assert.equal(getRow<{ account_context_json: string }>(db, "SELECT account_context_json FROM client_sessions WHERE id='legacy-session'")?.account_context_json, '{}');
    } finally { db.close(); }
  });
  it('creates exactly the 11 STRICT tables and 32 indexes of §12, idempotently', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ccdist-mig-'));
    try {
      const path = join(dir, 'x.sqlite');
      const db = openDatabase(path);
      assert.deepEqual(migrate(db), [1, 2]);
      assert.deepEqual(migrate(db), [], 'second run is a no-op');
      assert.equal(currentSchemaVersion(db), 2);
      const tables = allRows<{ name: string; sql: string }>(db, "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name");
      assert.deepEqual(
        tables.map((t) => t.name),
        ['audit_events', 'client_sessions', 'client_tokens', 'identity_mappings', 'quota_reservations', 'schema_migrations', 'upstream_accounts', 'usage_events', 'usage_records', 'user_upstream_bindings', 'users'],
      );
      for (const t of tables) assert.match(t.sql, /\)\s*STRICT$/, `${t.name} must be STRICT`);
      const indexes = allRows<{ name: string }>(db, "SELECT name FROM sqlite_master WHERE type='index'");
      assert.equal(indexes.length, 32);
      assert.equal(indexes.filter((i) => i.name.startsWith('idx_')).length, 18);
      assert.equal(getRow<{ journal_mode: string }>(db, 'PRAGMA journal_mode')?.journal_mode, 'wal');
      assert.equal(getRow<{ foreign_keys: number }>(db, 'PRAGMA foreign_keys')?.foreign_keys, 1);
      assert.equal(statSync(path).mode & 0o777, 0o600);
      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('restart recovery converges in_progress attempts and active leases', () => {
    const db = openDatabase(':memory:');
    migrate(db);
    const now = Date.now();
    const cipher = new CredentialCipher(new Map([['k1', key()]]), 'k1');
    const acct = new UpstreamRepository(db, cipher).create({ name: 'a', authType: 'api_key', secret: { type: 'api_key', api_key: 'sk-ant-xxxxxxxxxxxx' }, now });
    run(db, "INSERT INTO users(id,username,role,created_at,updated_at) VALUES ('u1','u1','member',?,?)", now, now);
    run(
      db,
      `INSERT INTO client_sessions(id,user_id,upstream_account_id,kind,installation_id,device_id,account_context_json,scope_json,created_at,expires_at)
       VALUES ('s1','u1',?,'control','inst-0001',?,'{}','[]',?,?)`,
      acct.id,
      'd'.repeat(64),
      now,
      now + 1e6,
    );
    for (const id of ['a1', 'a2']) {
      run(
        db,
        `INSERT INTO usage_records(attempt_id,gateway_request_id,attempt_no,user_id,client_session_id,upstream_account_id,target_host,endpoint,profile_version,status,started_at,input_tokens)
         VALUES (?,?,1,'u1','s1',?,'api.anthropic.com','POST /v1/messages',1,'in_progress',?,5)`,
        id,
        `g-${id}`,
        acct.id,
        now,
      );
      run(db, "INSERT INTO quota_reservations VALUES (?, 'u1', 0, 0, 1000, NULL, 'active', ?, ?, ?)", id, now, now + 60_000, now);
    }
    const repo = new UsageRepository(db);
    assert.deepEqual(repo.recoverInterrupted(now + 1, (id) => id === 'a2').sort(), ['a1']);
    const r1 = getRow<{ status: string; reconciliation_state: string; input_tokens: number }>(db, "SELECT * FROM usage_records WHERE attempt_id='a1'");
    assert.equal(r1?.status, 'interrupted');
    assert.equal(r1?.reconciliation_state, 'pending');
    assert.equal(r1?.input_tokens, 5, 'checkpoint numbers are kept, not zeroed');
    assert.equal(getRow<{ state: string }>(db, "SELECT state FROM quota_reservations WHERE attempt_id='a1'")?.state, 'pending');
    assert.equal(getRow<{ state: string }>(db, "SELECT state FROM quota_reservations WHERE attempt_id='a2'")?.state, 'active');
    // expired lease sweep for a non-live attempt
    assert.deepEqual(repo.sweepExpiredLeases(now + 120_000, () => false), ['a2']);
    db.close();
  });
});

describe('passwords', () => {
  it('scrypt$v1 format, constant-time verify, wrong password rejected', async () => {
    const params = defaultConfig({ dbPath: ':memory:', masterKeys: new Map([['k', key()]]), masterKeyId: 'k', cursorKey: key() }).scryptParams;
    const fast = { ...params, N: 1024 };
    const h = await hashPassword('correct horse battery', fast);
    assert.match(h, /^scrypt\$v1\$1024\$8\$1\$[A-Za-z0-9_-]+\$[A-Za-z0-9_-]+$/);
    assert.equal(await verifyPassword('correct horse battery', h, fast), true);
    assert.equal(await verifyPassword('wrong password!!', h, fast), false);
    assert.equal(await verifyPassword('anything at all', null, fast), false);
  });
});
