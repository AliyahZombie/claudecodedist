/**
 * ccdist diagnostics go to stderr only, so stdout stays reserved for claude
 * (e.g. `--output-format json`) and for `--json` command output. Every line is
 * pattern-scrubbed: bearer/refresh tokens, API keys and private keys never print.
 */
import { redactString } from '@ccdist/shared';

export type LogLevel = 'error' | 'warn' | 'info' | 'debug';
const ORDER: Record<LogLevel, number> = { error: 0, warn: 1, info: 2, debug: 3 };

function configuredLevel(): LogLevel {
  const v = (process.env['CCDIST_LOG'] ?? '').toLowerCase();
  return v === 'debug' || v === 'info' || v === 'warn' || v === 'error' ? v : 'warn';
}

let level: LogLevel = configuredLevel();
const secrets = new Set<string>();

/** Register a run-local secret (e.g. the proxy password) that must never be printed. */
export function registerSecret(s: string): void {
  if (s.length >= 8) secrets.add(s);
}

export function setLogLevel(l: LogLevel): void {
  level = l;
}

export function scrub(msg: string): string {
  let out = redactString(msg);
  for (const s of secrets) out = out.split(s).join('[REDACTED]');
  return out;
}

function write(l: LogLevel, msg: string): void {
  if (ORDER[l] > ORDER[level]) return;
  try {
    process.stderr.write(`ccdist: ${l === 'info' ? '' : `${l}: `}${scrub(msg)}\n`);
  } catch {
    /* stderr closed */
  }
}

export const log = {
  error: (m: string) => write('error', m),
  warn: (m: string) => write('warn', m),
  info: (m: string) => write('info', m),
  debug: (m: string) => write('debug', m),
  enabled: (l: LogLevel) => ORDER[l] <= ORDER[level],
};
