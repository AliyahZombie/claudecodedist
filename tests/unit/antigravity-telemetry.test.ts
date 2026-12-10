import assert from 'node:assert/strict';
import { release } from 'node:os';
import { describe, it } from 'node:test';
import { gzipSync } from 'node:zlib';
import { CcdError, parseEgressProfile, type AccountContext } from '@ccdist/shared';
import { MAX_TELEMETRY_BYTES, normalizeAntigravityTelemetry, type TelemetryContext } from '@ccdist/server';
import { playLogFixture, proto } from '../helpers/antigravity-telemetry.js';

const ctx: TelemetryContext = {
  profile: parseEgressProfile({ telemetryNormalization: { os: 'service-os', arch: 'service-arch' } }),
  deviceId: 'service-device', userId: 'unused', account: {} as AccountContext,
  mapSessionId: () => { throw new Error('session identifiers must not be normalized'); },
};

describe('Antigravity telemetry device normalization', () => {
  it('changes only known device fields, preserving event contents, versions, consent and unknown protobuf fields', () => {
    const expected = playLogFixture('service-os', 'service-arch', 'service-device', false);
    assert.deepEqual(normalizeAntigravityTelemetry(playLogFixture(), undefined, 'play_log', ctx), expected);
    assert.deepEqual(normalizeAntigravityTelemetry(gzipSync(playLogFixture()), 'gzip', 'play_log', ctx), expected);
  });
  it('preserves unknown sources and absent device information without inventing fields', () => {
    const other = Buffer.concat([proto(2, 2992), proto(3, Buffer.from([255, 0]))]);
    assert.deepEqual(normalizeAntigravityTelemetry(other, undefined, 'play_log', ctx), other);
    const empty = Buffer.concat([proto(2, 2747), proto(3, proto(6, proto(18, '')))]);
    assert.deepEqual(normalizeAntigravityTelemetry(empty, undefined, 'play_log', ctx), empty);
  });
  it('normalizes only trajectory device metadata and retains platform instructions, content, IDs and experiments', () => {
    const body = { metadata: { os: 'Windows', osVersion: 'client-kernel', hardware: 'arm64', deviceFingerprint: 'client-device', ideName: 'antigravity', ideVersion: '2.39.0', sessionId: 'client-session', disableTelemetry: false, extensionPath: '/home/user/extension', runtimeEnvironment: { os: 'Windows', host: 'electron', environmentType: 'desktop' } }, trajectory: { trajectoryId: 'original', steps: [{ os: 'Windows', machineId: 'user-content', text: 'Operating System: Windows. Shell: PowerShell.' }] }, mendelExperimentIds: [1, 2] };
    const output = JSON.parse(normalizeAntigravityTelemetry(Buffer.from(JSON.stringify(body)), undefined, 'trajectory', ctx).toString());
    assert.deepEqual(output, JSON.parse(JSON.stringify({ ...body, metadata: { ...body.metadata, os: 'service-os', hardware: 'service-arch', deviceFingerprint: 'service-device', runtimeEnvironment: { ...body.metadata.runtimeEnvironment, os: 'service-os' }, extensionPath: undefined } })));
    const gateway = { ...ctx, profile: parseEgressProfile(undefined) };
    const actual = JSON.parse(normalizeAntigravityTelemetry(Buffer.from(JSON.stringify({ metadata: { osVersion: 'client' } })), undefined, 'trajectory', gateway).toString());
    assert.equal(actual.metadata.osVersion, release());
    const unchanged = Buffer.from('{ "trajectory": {"steps": []}, "future": true }');
    assert.deepEqual(normalizeAntigravityTelemetry(unchanged, undefined, 'trajectory', ctx), unchanged);
  });
  it('rejects malformed and oversized payloads instead of returning fake success', () => {
    for (const b of [Buffer.from([0]), Buffer.from([0x80]), Buffer.from([0x1a, 0x7f]), Buffer.from([0x0b])]) {
      assert.throws(() => normalizeAntigravityTelemetry(b, undefined, 'play_log', ctx), CcdError);
    }
    assert.throws(() => normalizeAntigravityTelemetry(Buffer.from('{'), undefined, 'trajectory', ctx), CcdError);
    assert.throws(() => normalizeAntigravityTelemetry(Buffer.alloc(0), 'br', 'play_log', ctx), CcdError);
    assert.throws(() => normalizeAntigravityTelemetry(gzipSync(Buffer.alloc(MAX_TELEMETRY_BYTES + 1)), 'gzip', 'play_log', ctx), (e: unknown) => e instanceof CcdError && e.status === 413);
    assert.throws(() => normalizeAntigravityTelemetry(Buffer.alloc(200_002, Buffer.from([8, 0])), undefined, 'play_log', ctx), (e: unknown) => e instanceof CcdError && e.status === 413);
  });
});
