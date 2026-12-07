/** Versioned egress profile helpers and identity mappings (`identity_mappings`). */
import { parseEgressProfile, type AuthType, type EgressProfile } from '@ccdist/shared';
import { getRow, run, type Db } from '../db/connection.js';
import { sha256Hex, uuid } from '../util.js';

/** Validate a profile for an account type. Throws CcdError(validation_failed). */
export function validateProfile(v: unknown, _authType: AuthType): EgressProfile {
  return parseEgressProfile(v);
}

/**
 * Stable pseudonym for an original identifier within one service session.
 * Only the SHA-256 of the original value is stored.
 */
export function mappedIdentity(db: Db, sessionId: string, field: 'session_id' | 'prompt_id', original: string, now: number): string {
  const h = sha256Hex(`${field}:${original}`);
  const existing = getRow<{ mapped_value: string }>(db, 'SELECT mapped_value FROM identity_mappings WHERE session_id=? AND field=? AND source_hash=?', sessionId, field, h);
  if (existing) return existing.mapped_value;
  const v = uuid();
  run(db, 'INSERT OR IGNORE INTO identity_mappings(session_id,field,source_hash,mapped_value,created_at) VALUES (?,?,?,?,?)', sessionId, field, h, v, now);
  return (getRow<{ mapped_value: string }>(db, 'SELECT mapped_value FROM identity_mappings WHERE session_id=? AND field=? AND source_hash=?', sessionId, field, h) as { mapped_value: string })
    .mapped_value;
}
