import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { after, describe, it } from 'node:test';
import { DEFAULT_EGRESS_PROFILE, CcdError, parseEgressProfile, type AccountContext } from '@ccdist/shared';
import { MAX_TELEMETRY_BYTES, normalizeTelemetryBody } from '@ccdist/server';

const context = {
  profile: parseEgressProfile(undefined), deviceId: 'service-device', userId: 'service-user',
  account: { account_uuid: 'account-service', organization_uuid: 'org-service' } as AccountContext,
  mapSessionId: (s: string) => `mapped-${s}`,
};
const sample = {
  events: [{ event_type: 'cli_start', event_time: '2026-11-01T12:00:00Z', event_data: { env: { os: 'Darwin', arch: 'arm64', platform: 'darwin', runtime: 'bun', version: '2.1.337', terminal: 'iTerm', hostname: 'laptop', cwd: '/Users/alice/work' }, process: { pid: 4242 }, additional_metadata: { config_directory: '/Users/alice/.claude' }, device_id: 'client-device', user_id: 'client-user', account_uuid: 'client-account', organization_uuid: 'client-org', session_id: 'client-session', value: 3 } }],
};

describe('telemetry normalization', () => {
  it('defaults to normalize and retains explicitly stored legacy strategies', () => {
    assert.equal(DEFAULT_EGRESS_PROFILE.telemetry, 'normalize');
    assert.equal(parseEgressProfile({ telemetry: 'forward' }).telemetry, 'forward');
    assert.equal(parseEgressProfile({ telemetry: 'sink_200' }).telemetry, 'sink_200');
    assert.throws(() => parseEgressProfile({ telemetry: 'oops' }));
  });

  it('normalizes nested feature fields and strips client paths and process identifiers', () => {
    const out = JSON.parse(normalizeTelemetryBody(Buffer.from(JSON.stringify(sample)), undefined, 'events', context).toString()) as any;
    const e = out.events[0];
    assert.equal(e.event_type, sample.events[0]!.event_type);
    assert.equal(e.event_time, sample.events[0]!.event_time);
    assert.deepEqual(e.event_data.event_type, undefined);
    assert.equal(e.event_data.device_id, 'service-device');
    assert.equal(e.event_data.user_id, 'service-user');
    assert.equal(e.event_data.account_uuid, 'account-service');
    assert.equal(e.event_data.organization_uuid, 'org-service');
    assert.equal(e.event_data.session_id, 'mapped-client-session');
    assert.equal(e.event_data.env.os, 'Linux');
    assert.equal(e.event_data.env.arch, process.arch);
    assert.equal(e.event_data.env.platform, 'ccdist');
    assert.equal(e.event_data.env.runtime, 'node');
    assert.equal(e.event_data.env.version, '0.1.0');
    assert.equal(e.event_data.env.terminal, 'unknown');
    assert.equal(e.event_data.env.hostname, undefined);
    assert.equal(e.event_data.env.cwd, undefined);
    assert.equal(e.event_data.process.pid, undefined);
    assert.equal(e.event_data.additional_metadata.config_directory, undefined);
  });

  it('decodes bounded gzip and normalizes eval attributes with the same rules', () => {
    const encoded = gzipSync(Buffer.from(JSON.stringify(sample)));
    const events = normalizeTelemetryBody(encoded, 'gzip', 'events', context);
    assert.equal(JSON.parse(events.toString()).events[0].event_data.session_id, 'mapped-client-session');
    const evalBody = gzipSync(Buffer.from(JSON.stringify({ attributes: { device_id: 'd', session_id: 's', os: 'Windows', cwd: '/home/user/project' } })));
    const out = JSON.parse(normalizeTelemetryBody(evalBody, 'gzip', 'eval', context).toString());
    assert.deepEqual(out.attributes, { device_id: 'service-device', session_id: 'mapped-s', os: 'Linux' });
    assert.throws(() => normalizeTelemetryBody(gzipSync(Buffer.from(`{"events":[],"padding":"${'x'.repeat(MAX_TELEMETRY_BYTES)}"}`)), 'gzip', 'events', context), (e: unknown) => e instanceof CcdError && e.status === 413);
  });

  it('cleans serialized process and additional metadata objects without changing their wire type', () => {
    const body = { events: [{ event_type: 'start', event_data: { process: JSON.stringify({ pid: 42, cwd: '/home/client/project', name: 'claude' }), additional_metadata: JSON.stringify({ hostname: 'client-host', config_directory: '/Users/client/.claude', source: 'cli' }) } }] };
    const out = JSON.parse(normalizeTelemetryBody(Buffer.from(JSON.stringify(body)), undefined, 'events', context).toString());
    const data = out.events[0].event_data;
    assert.deepEqual(JSON.parse(data.process), { name: 'claude' });
    assert.deepEqual(JSON.parse(data.additional_metadata), { source: 'cli' });
  });

  it('rejects malformed JSON, unsupported encodings, invalid event envelopes, and oversized input', () => {
    for (const [buf, enc, kind] of [[Buffer.from('{'), undefined, 'events'], [Buffer.from('{}'), 'br', 'events'], [Buffer.from('{}'), undefined, 'events']] as const) {
      assert.throws(() => normalizeTelemetryBody(buf, enc, kind, context), CcdError);
    }
    assert.throws(() => normalizeTelemetryBody(Buffer.alloc(MAX_TELEMETRY_BYTES + 1), undefined, 'eval', context), (e: unknown) => e instanceof CcdError && e.status === 413);
  });

  it('respects configured feature normalization values', () => {
    const configured = parseEgressProfile({ telemetryNormalization: { os: 'service-os', terminal: 'service-terminal' } });
    const out = JSON.parse(normalizeTelemetryBody(Buffer.from(JSON.stringify(sample)), undefined, 'events', { ...context, profile: configured }).toString());
    assert.equal(out.events[0].event_data.env.os, 'service-os');
    assert.equal(out.events[0].event_data.env.terminal, 'service-terminal');
  });
});
