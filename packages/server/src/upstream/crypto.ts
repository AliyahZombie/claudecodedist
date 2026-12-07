/**
 * AES-256-GCM envelope for upstream credentials.
 * nonce: 12 random bytes per encryption; tag: 16 bytes;
 * AAD: `ccdist:upstream:<account-id>:credentials:v1:<key-id>` (prevents row swapping).
 */
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

export interface SealedCredential {
  ciphertext: Buffer;
  nonce: Buffer;
  tag: Buffer;
  keyId: string;
}

export class CredentialDecryptError extends Error {
  constructor(message = 'credential decryption failed') {
    super(message);
    this.name = 'CredentialDecryptError';
  }
}

export function credentialAad(accountId: string, keyId: string): Buffer {
  return Buffer.from(`ccdist:upstream:${accountId}:credentials:v1:${keyId}`, 'utf8');
}

export class CredentialCipher {
  constructor(
    private readonly keys: ReadonlyMap<string, Buffer>,
    readonly activeKeyId: string,
  ) {
    for (const [id, k] of keys) if (k.length !== 32) throw new Error(`master key ${id} must be 32 bytes`);
    if (!keys.has(activeKeyId)) throw new Error('active master key id is not in the key ring');
  }

  seal(accountId: string, payload: unknown): SealedCredential {
    const key = this.keys.get(this.activeKeyId) as Buffer;
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    cipher.setAAD(credentialAad(accountId, this.activeKeyId));
    const plain = Buffer.from(JSON.stringify(payload), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
    plain.fill(0);
    return { ciphertext, nonce, tag: cipher.getAuthTag(), keyId: this.activeKeyId };
  }

  open(accountId: string, sealed: { ciphertext: Uint8Array; nonce: Uint8Array; tag: Uint8Array; keyId: string }): unknown {
    const key = this.keys.get(sealed.keyId);
    if (!key) throw new CredentialDecryptError('unknown key id');
    if (sealed.nonce.length !== 12 || sealed.tag.length !== 16) throw new CredentialDecryptError('malformed envelope');
    let plain: Buffer | null = null;
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, sealed.nonce, { authTagLength: 16 });
      decipher.setAAD(credentialAad(accountId, sealed.keyId));
      decipher.setAuthTag(sealed.tag);
      plain = Buffer.concat([decipher.update(sealed.ciphertext), decipher.final()]);
      return JSON.parse(plain.toString('utf8')) as unknown;
    } catch {
      throw new CredentialDecryptError();
    } finally {
      plain?.fill(0);
    }
  }
}
