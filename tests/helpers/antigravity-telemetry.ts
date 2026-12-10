/** Small synthetic native-wire batch with unknown fields and repeated events. */
function varint(value: number): Buffer {
  const out: number[] = [];
  do { const byte = value % 128; value = Math.floor(value / 128); out.push(byte | (value ? 128 : 0)); } while (value);
  return Buffer.from(out);
}
export function proto(number: number, value: string | Buffer | number): Buffer {
  if (typeof value === 'number') return Buffer.concat([varint(number * 8), varint(value)]);
  const bytes = typeof value === 'string' ? Buffer.from(value) : value;
  return Buffer.concat([varint(number * 8 + 2), varint(bytes.length), bytes]);
}
export function playLogFixture(os = 'Windows', arch = 'arm64', device = 'client-machine', paths = true): Buffer {
  const extra = (key: string, value: string) => proto(2, Buffer.concat([proto(1, key), proto(2, value), proto(3, 42)]));
  const analytics = Buffer.concat([
    proto(1, 'CASCADE_CONVERSATION_STARTED'), extra('os', os), extra('machineId', device),
    extra('installation_id', device), extra('browserSessionId', 'original-session'),
    extra('ideVersion', '2.39.0'), extra('telemetry_enabled', 'false'), extra('message', '/home/user/content stays'),
    ...(paths ? [extra('cwd', '/home/user/work')] : []),
    proto(4, Buffer.concat([proto(1, 'electron'), proto(5, os), proto(7, 'unknown-native-enum')])),
    proto(99, Buffer.from([0, 255, 128, 65])),
  ]);
  const extension = Buffer.concat([proto(16, 'antigravity'), proto(17, '2.39.0'), proto(18, os), proto(19, arch), proto(34, device), proto(6, analytics), proto(27, 'hub'), proto(100, 'unknown')]);
  const event = proto(3, Buffer.concat([proto(1, 123456789), proto(6, extension), proto(90, 'opaque')]));
  return Buffer.concat([proto(1, proto(1, 16)), proto(2, 2747), event, event, proto(4, 123456790), Buffer.from([0xab, 6, 8, 1, 0xac, 6])]); // unknown group 101
}
