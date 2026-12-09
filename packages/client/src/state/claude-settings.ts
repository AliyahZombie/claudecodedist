/** CCDist-owned user preferences. Never import the real ~/.claude* or persist credentials/executable helpers. */
import { isDeepStrictEqual } from 'node:util';
import { isRecord, looksLikeSecret, redactString } from '@ccdist/shared';
import { readJsonBounded, writeJsonAtomic } from './atomic-store.js';
import { withLock } from './lock.js';
import type { Paths } from './paths.js';

type Settings = Record<string, unknown>;
const MODES = new Set(['default', 'acceptEdits', 'plan', 'bypassPermissions', 'dontAsk', 'auto']);
const safeText = (v: unknown): v is string => typeof v === 'string' && v.length <= 8192 && !/[\r\n\0]/.test(v) && !looksLikeSecret(v) && redactString(v) === v;
const strings = (v: unknown): v is string[] => Array.isArray(v) && v.length <= 4096 && v.every(safeText);

/** Explicit schema: no env, apiKeyHelper, hooks, plugins, MCP, identity or auth material. */
export function sanitizeClaudeSettings(value: unknown): Settings {
  if (!isRecord(value)) return {};
  const result: Settings = {};
  const p = value['permissions'];
  if (isRecord(p)) {
    const permissions: Settings = {};
    for (const k of ['allow', 'deny', 'ask', 'additionalDirectories']) if (strings(p[k])) permissions[k] = [...p[k]];
    if (typeof p['defaultMode'] === 'string' && MODES.has(p['defaultMode'])) permissions['defaultMode'] = p['defaultMode'];
    if (p['disableBypassPermissionsMode'] === 'disable') permissions['disableBypassPermissionsMode'] = 'disable';
    if (p['disableAutoMode'] === 'disable') permissions['disableAutoMode'] = 'disable';
    if (Object.keys(permissions).length) result['permissions'] = permissions;
  }
  for (const k of ['model', 'outputStyle', 'language', 'effortLevel']) {
    const v = value[k];
    if (safeText(v) && v.length <= 256) result[k] = v;
  }
  for (const k of ['alwaysThinkingEnabled', 'respectGitignore', 'showTurnDuration', 'terminalProgressBarEnabled', 'skipDangerousModePermissionPrompt', 'skipAutoPermissionPrompt', 'useAutoModeDuringPlan']) {
    if (typeof value[k] === 'boolean') result[k] = value[k];
  }
  return result;
}

export function loadClaudeSettings(paths: Paths): Settings {
  return sanitizeClaudeSettings(readJsonBounded(paths.claudeSettings));
}

/** Apply only this run's changes to the latest file; concurrent runs retain independent edits. */
export function mergePreferenceChanges(base: Settings, final: Settings, latest: Settings): Settings {
  const result = { ...latest };
  for (const key of new Set([...Object.keys(base), ...Object.keys(final)])) {
    const before = base[key];
    const after = final[key];
    if (isDeepStrictEqual(before, after)) continue;
    if (after === undefined) delete result[key];
    else if (isRecord(after)) result[key] = mergePreferenceChanges(isRecord(before) ? before : {}, after, isRecord(latest[key]) ? latest[key] : {});
    else if (strings(after) && (before === undefined || strings(before))) {
      const old = strings(before) ? before : [];
      const removed = old.filter((v) => !after.includes(v));
      const current = strings(latest[key]) ? latest[key] : [];
      result[key] = [...new Set([...current.filter((v) => !removed.includes(v)), ...after.filter((v) => !old.includes(v))])];
    } else result[key] = after;
  }
  return result;
}

/** Called before deleting run state. Bounded private reads + locked atomic 0600 replacement. */
export async function saveClaudeSettings(paths: Paths, runSettingsPath: string, initial: Settings): Promise<void> {
  const raw = readJsonBounded(runSettingsPath);
  if (raw === null) return; // missing settings is not a request to erase preferences
  const final = sanitizeClaudeSettings(raw);
  if (isDeepStrictEqual(initial, final)) return;
  await withLock(paths.locksDir, 'claude-settings', () => {
    const latest = loadClaudeSettings(paths);
    writeJsonAtomic(paths.claudeSettings, sanitizeClaudeSettings(mergePreferenceChanges(initial, final, latest)));
  });
}
