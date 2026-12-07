/**
 * Destination policy for non-managed tunnels: only public unicast addresses.
 * Loopback, private, CGNAT, link-local (incl. cloud metadata 169.254.169.254),
 * ULA (incl. fd00:ec2::254), multicast, reserved/documentation ranges and IPv6
 * transition encodings of such addresses are refused.
 */
import { isIPv4, isIPv6 } from 'node:net';

export function ipv4Bytes(ip: string): number[] | null {
  if (!/^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(ip)) return null;
  return ip.split('.').map(Number);
}

export function ipv6Bytes(ip: string): number[] | null {
  let s = ip;
  const pct = s.indexOf('%');
  if (pct !== -1) s = s.slice(0, pct);
  if (!isIPv6(s)) return null;
  let tail: number[] = [];
  const lastColon = s.lastIndexOf(':');
  const maybeV4 = s.slice(lastColon + 1);
  if (maybeV4.includes('.')) {
    const v4 = ipv4Bytes(maybeV4);
    if (!v4) return null;
    tail = v4;
    s = `${s.slice(0, lastColon + 1)}0:0`;
  }
  const [head, rest] = s.includes('::') ? (s.split('::') as [string, string]) : [s, null];
  const hs = head === '' ? [] : head.split(':');
  const rs = rest === null || rest === '' ? [] : rest.split(':');
  const fill = 8 - hs.length - rs.length;
  if (rest === null && hs.length !== 8) return null;
  const groups = [...hs, ...Array(rest === null ? 0 : fill).fill('0'), ...rs];
  if (groups.length !== 8) return null;
  const out: number[] = [];
  for (const g of groups) {
    const n = parseInt(g, 16);
    if (!Number.isFinite(n) || n < 0 || n > 0xffff) return null;
    out.push(n >> 8, n & 0xff);
  }
  if (tail.length === 4) out.splice(12, 4, ...tail);
  return out;
}

type Range = [number[], number];
const V4_BLOCKED: Range[] = [
  [[0, 0, 0, 0], 8],
  [[10, 0, 0, 0], 8],
  [[100, 64, 0, 0], 10],
  [[127, 0, 0, 0], 8],
  [[169, 254, 0, 0], 16],
  [[172, 16, 0, 0], 12],
  [[192, 0, 0, 0], 24],
  [[192, 0, 2, 0], 24],
  [[192, 88, 99, 0], 24],
  [[192, 168, 0, 0], 16],
  [[198, 18, 0, 0], 15],
  [[198, 51, 100, 0], 24],
  [[203, 0, 113, 0], 24],
  [[224, 0, 0, 0], 4],
  [[240, 0, 0, 0], 4],
];

function hex(h: string): number[] {
  return ipv6Bytes(h) as number[];
}
const V6_BLOCKED: Range[] = [
  [hex('::'), 128],
  [hex('::1'), 128],
  [hex('::'), 96], // IPv4-compatible (deprecated)
  [hex('100::'), 64], // discard-only
  [hex('2001::'), 32], // Teredo
  [hex('2001:db8::'), 32], // documentation
  [hex('2002::'), 16], // 6to4
  [hex('fc00::'), 7], // ULA (incl. fd00:ec2::254 metadata)
  [hex('fe80::'), 10], // link-local
  [hex('fec0::'), 10], // site-local (deprecated)
  [hex('ff00::'), 8], // multicast
];

function inRange(bytes: number[], [prefix, bits]: Range): boolean {
  for (let i = 0; i < bits; i++) {
    const byte = i >> 3;
    const mask = 0x80 >> (i & 7);
    if (((bytes[byte] ?? 0) & mask) !== ((prefix[byte] ?? 0) & mask)) return false;
  }
  return true;
}

export function isPublicIPv4(ip: string): boolean {
  const b = ipv4Bytes(ip);
  if (!b) return false;
  return !V4_BLOCKED.some((r) => inRange(b, r));
}

export function isPublicAddress(ip: string): boolean {
  if (isIPv4(ip)) return isPublicIPv4(ip);
  const b = ipv6Bytes(ip);
  if (!b) return false;
  // IPv4-mapped ::ffff:a.b.c.d and NAT64 64:ff9b::/96 carry an IPv4 destination
  if (inRange(b, [hex('::ffff:0:0'), 96]) || inRange(b, [hex('64:ff9b::'), 96])) return isPublicIPv4(b.slice(12).join('.'));
  return !V6_BLOCKED.some((r) => inRange(b, r));
}
