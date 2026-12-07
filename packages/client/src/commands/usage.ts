/**
 * ccdist usage [--from <ISO>] [--to <ISO>] [--by-model] [--json]
 * Default range: start of the current UTC month (inclusive) → now (exclusive).
 */
import { parseRfc3339, type UsageSummaryGroup, type UsageTotals } from '@ccdist/shared';
import { usageError } from '../errors.js';
import { ControlSession } from '../state/control-session.js';
import type { Paths } from '../state/paths.js';
import { fmtInt, parse, type Out } from './common.js';

export function startOfUtcMonth(now: number): string {
  const d = new Date(now);
  return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1)).toISOString();
}

function totalsLine(t: UsageTotals): string {
  return `input ${fmtInt(t.input_tokens)} · output ${fmtInt(t.output_tokens)} · cache write ${fmtInt(t.cache_creation_input_tokens)} (5m ${fmtInt(t.cache_creation_5m_input_tokens)}, 1h ${fmtInt(t.cache_creation_1h_input_tokens)}) · cache read ${fmtInt(t.cache_read_input_tokens)} · thinking ${fmtInt(t.thinking_tokens)}`;
}

function groupLines(g: UsageSummaryGroup, indent: string): string[] {
  const out = [
    `${indent}complete:  ${fmtInt(g.final_usage.total_tokens)} tokens in ${g.final_usage.records} record(s)`,
    `${indent}           ${totalsLine(g.final_usage)}`,
  ];
  const missing = Object.entries(g.final_usage.missing ?? {}).filter(([, n]) => n > 0);
  if (missing.length > 0) out.push(`${indent}           missing fields: ${missing.map(([k, n]) => `${k}×${n}`).join(', ')}`);
  out.push(`${indent}partial:   ${fmtInt(g.partial_usage.total_tokens)} known tokens in ${g.partial_usage.records} record(s)`);
  out.push(`${indent}unknown:   ${g.unknown_records} record(s) · accounting errors: ${g.accounting_error_records} · attempts: ${g.attempts}`);
  return out;
}

export async function usageCommand(paths: Paths, args: string[], out: Out): Promise<number> {
  const { values } = parse(args, { from: { type: 'string' }, to: { type: 'string' }, 'by-model': { type: 'boolean' }, json: { type: 'boolean' } });
  const now = Date.now();
  const to = values.to ?? new Date(now).toISOString();
  const from = values.from ?? startOfUtcMonth(now);
  for (const [k, v] of [['--from', from], ['--to', to]] as const) {
    if (parseRfc3339(v) === null) throw usageError(`${k} must be an RFC 3339 timestamp with a timezone (e.g. 2026-12-01T00:00:00Z)`);
  }
  if ((parseRfc3339(from) as number) >= (parseRfc3339(to) as number)) throw usageError('--from must be before --to');
  const session = ControlSession.load(paths);
  try {
    const s = await session.usageSummary({ from, to, byModel: values['by-model'] === true });
    if (values.json) {
      out.stdout(`${JSON.stringify(s, null, 2)}\n`);
      return 0;
    }
    const lines = [`Usage ${s.from} → ${s.to} (UTC; from inclusive, to exclusive)`, ...groupLines(s, '  ')];
    if (s.has_unresolved) lines.push('  note: some records are partial/unknown and await reconciliation; they are not counted as zero');
    if (s.groups.length > 0) {
      lines.push('By model:');
      for (const g of s.groups) {
        lines.push(`  ${Object.values(g.key).join(' / ') || 'unknown'}${g.requested_models.length > 0 ? ` (requested: ${g.requested_models.join(', ')})` : ''}`);
        lines.push(...groupLines(g, '    '));
      }
    }
    out.stdout(`${lines.join('\n')}\n`);
    return 0;
  } finally {
    session.close();
  }
}
