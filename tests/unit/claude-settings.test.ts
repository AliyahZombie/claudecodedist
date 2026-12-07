import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, symlinkSync, lstatSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { it } from 'node:test';
import { loadClaudeSettings, Paths, sanitizeClaudeSettings, saveClaudeSettings, writeJsonAtomic } from '@ccdist/client';

it('Claude preferences whitelist rejects credential/helper/env/identity fields and validates nested permissions', () => {
  assert.deepEqual(sanitizeClaudeSettings({ permissions: { allow: ['Bash'], deny: [1], defaultMode: 'bogus', apiKeyHelper: 'secret', env: { TOKEN: 'secret' } }, env: { TOKEN: 'secret' }, apiKeyHelper: 'secret', oauthAccount: { accessToken: 'secret' }, hooks: {}, model: 'sonnet', skipAutoPermissionPrompt: true }), { permissions: { allow: ['Bash'] }, model: 'sonnet', skipAutoPermissionPrompt: true });
});

it('locked three-way settings merge preserves concurrent additions, removals and independent fields', async () => {
  const root = mkdtempSync(join(tmpdir(), 'ccdist-settings-'));
  try {
    const paths = new Paths(root);
    paths.ensureBase();
    const initial = { permissions: { allow: ['Read', 'Write'], defaultMode: 'default' } };
    writeJsonAtomic(paths.claudeSettings, initial);
    const a = join(root, 'a.json'), b = join(root, 'b.json');
    writeJsonAtomic(a, { permissions: { allow: ['Read', 'Bash'], defaultMode: 'acceptEdits' }, env: { TOKEN: 'secret' } });
    writeJsonAtomic(b, { permissions: { allow: ['Read', 'Write', 'Edit'], defaultMode: 'default', deny: ['Read(.env)'] } });
    await Promise.all([saveClaudeSettings(paths, a, initial), saveClaudeSettings(paths, b, initial)]);
    const result = loadClaudeSettings(paths) as { permissions: { allow: string[]; defaultMode: string; deny: string[] } };
    assert.deepEqual(new Set(result.permissions.allow), new Set(['Read', 'Bash', 'Edit']));
    assert.equal(result.permissions.defaultMode, 'acceptEdits');
    assert.deepEqual(result.permissions.deny, ['Read(.env)']);
    assert.equal(lstatSync(paths.claudeSettings).mode & 0o777, 0o600);
    writeJsonAtomic(a, {});
    await saveClaudeSettings(paths, a, result);
    assert.deepEqual(loadClaudeSettings(paths), {}, 'explicit removal is persisted');
    rmSync(a);
    symlinkSync(b, a);
    await assert.rejects(saveClaudeSettings(paths, a, {}), /symlink/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
