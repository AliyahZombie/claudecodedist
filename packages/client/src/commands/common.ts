import { parseArgs, type ParseArgsConfig } from 'node:util';
import { usageError } from '../errors.js';

export type Out = { stdout: (s: string) => void; stderr: (s: string) => void };

export const stdio: Out = {
  stdout: (s) => {
    process.stdout.write(s);
  },
  stderr: (s) => {
    process.stderr.write(s);
  },
};

export function parse<T extends NonNullable<ParseArgsConfig['options']>>(args: string[], options: T) {
  try {
    return parseArgs({ args, options, strict: true, allowPositionals: false });
  } catch (e) {
    throw usageError((e as Error).message);
  }
}

/** Read stdin fully (bounded). Used for --token-stdin / non-interactive passwords. */
export async function readStdin(maxBytes = 16 * 1024): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of process.stdin) {
    const b = typeof c === 'string' ? Buffer.from(c) : (c as Buffer);
    size += b.length;
    if (size > maxBytes) throw usageError('stdin input is too large');
    chunks.push(b);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** Prompt on stderr and read a line from the TTY without echo. */
export async function readHidden(prompt: string): Promise<string> {
  const stdin = process.stdin;
  if (!stdin.isTTY) {
    const all = await readStdin();
    return (all.split(/\r?\n/)[0] ?? '').trimEnd();
  }
  process.stderr.write(prompt);
  return new Promise((resolve, reject) => {
    let buf = '';
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    const done = (err: Error | null) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.removeListener('data', onData);
      process.stderr.write('\n');
      if (err) reject(err);
      else resolve(buf);
    };
    const onData = (d: string) => {
      for (const ch of d) {
        if (ch === '\r' || ch === '\n') return done(null);
        if (ch === '\u0003') return done(usageError('aborted'));
        if (ch === '\u007f' || ch === '\b') buf = buf.slice(0, -1);
        else if (ch >= ' ') buf += ch;
      }
    };
    stdin.on('data', onData);
  });
}

export function fmtInt(n: number | null | undefined): string {
  return n === null || n === undefined ? 'unknown' : n.toLocaleString('en-US');
}
