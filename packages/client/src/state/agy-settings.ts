/** Persist only CCDist-owned, non-credential native preferences. */
import { isDeepStrictEqual } from 'node:util';
import { isRecord, looksLikeSecret, redactString } from '@ccdist/shared';
import { readJsonBounded, writeJsonAtomic } from './atomic-store.js';
import { withLock } from './lock.js';
import type { Paths } from './paths.js';
import { mergePreferenceChanges } from './claude-settings.js';

type Settings = Record<string, unknown>;
const text = (v: unknown): v is string => typeof v === 'string' && v.length <= 8192 && !/[\r\n\0]/.test(v) && !looksLikeSecret(v) && redactString(v) === v;

export function sanitizeAgySettings(value: unknown): Settings {
  if (!isRecord(value)) return {};
  const out: Settings = {};
  for (const key of ['model', 'effort', 'theme']) if (text(value[key]) && value[key].length <= 256) out[key] = value[key];
  const enums: Record<string, string[]> = { agentMode: ['default', 'accept-edits', 'auto', 'plan'], toolPermission: ['request-review', 'proceed-in-sandbox', 'strict', 'always-proceed'], altScreenMode: ['always', 'never'], editorMode: ['default', 'vim'] };
  for (const [key, allowed] of Object.entries(enums)) if (typeof value[key] === 'string' && allowed.includes(value[key])) out[key] = value[key];
  for (const key of ['enableTerminalSandbox', 'allowNonWorkspaceAccess', 'disableSlashCommands', 'vimInsertFirst', 'copyOnSelect']) if (typeof value[key] === 'boolean') out[key] = value[key];
  const permissions = value['permissions'];
  if (isRecord(permissions)) {
    const p: Settings = {};
    for (const key of ['allow', 'ask', 'deny']) {
      const entries = permissions[key];
      if (Array.isArray(entries) && entries.length <= 4096 && entries.every(text)) p[key] = [...entries];
    }
    if (Object.keys(p).length) out['permissions'] = p;
  }
  return out;
}

export const loadAgySettings = (paths: Paths): Settings => sanitizeAgySettings(readJsonBounded(paths.agySettings));

export async function saveAgySettings(paths: Paths, path: string, initial: Settings): Promise<void> {
  const raw = readJsonBounded(path);
  if (raw === null) return;
  const final = sanitizeAgySettings(raw);
  if (isDeepStrictEqual(initial, final)) return;
  await withLock(paths.locksDir, 'agy-settings', () => writeJsonAtomic(paths.agySettings, sanitizeAgySettings(mergePreferenceChanges(initial, final, loadAgySettings(paths)))));
}
