/**
 * Atomic, private file storage:
 *   same-directory temp file (O_CREAT|O_EXCL|O_NOFOLLOW, 0600) → write → fchmod 0600
 *   → fsync → rename over the target → fsync the directory.
 * Reads are bounded, refuse symlinks/non-regular files, files owned by another
 * UID and files readable by group/other.
 */
import { randomBytes } from 'node:crypto';
import { closeSync, constants, fchmodSync, fstatSync, fsyncSync, lstatSync, openSync, readSync, renameSync, rmSync, unlinkSync, writeSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { storageError } from '../errors.js';
import { currentUid, FILE_MODE } from './paths.js';

export const DEFAULT_MAX_READ = 1024 * 1024;

function fsyncDir(dir: string): void {
  if (process.platform === 'win32') return;
  let fd: number | undefined;
  try {
    fd = openSync(dir, constants.O_RDONLY | constants.O_DIRECTORY);
    fsyncSync(fd);
  } catch {
    /* some filesystems do not support directory fsync; rename already happened */
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

export function writeFileAtomic(path: string, data: string | Buffer): void {
  const dir = dirname(path);
  const tmp = join(dir, `.${basename(path)}.tmp-${process.pid}-${randomBytes(6).toString('hex')}`);
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  let fd: number | undefined;
  try {
    fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (process.platform === 'win32' ? 0 : constants.O_NOFOLLOW), FILE_MODE);
    let off = 0;
    while (off < buf.length) off += writeSync(fd, buf, off, buf.length - off);
    if (process.platform !== 'win32') fchmodSync(fd, FILE_MODE);
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    renameSync(tmp, path);
    fsyncDir(dir);
  } catch (e) {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        /* ignore */
      }
    }
    try {
      unlinkSync(tmp);
    } catch {
      /* ignore */
    }
    throw storageError(`cannot write ${path}`, e);
  }
}

export function writeJsonAtomic(path: string, value: unknown): void {
  writeFileAtomic(path, `${JSON.stringify(value, null, 2)}\n`);
}

/** Bounded private read. Returns null when the file does not exist. */
export function readFileBounded(path: string, maxBytes = DEFAULT_MAX_READ): Buffer | null {
  let fd: number;
  try {
    if (process.platform === 'win32' && lstatSync(path).isSymbolicLink()) throw storageError(`refusing to follow symlink: ${path}`);
    fd = openSync(path, constants.O_RDONLY | (process.platform === 'win32' ? 0 : constants.O_NOFOLLOW));
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') return null;
    if (code === 'ELOOP') throw storageError(`refusing to follow symlink: ${path}`);
    throw storageError(`cannot open ${path}`, e);
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw storageError(`not a regular file: ${path}`);
    const uid = currentUid();
    if (uid !== -1 && st.uid !== uid) throw storageError(`file is not owned by the current user: ${path}`);
    if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) throw storageError(`file permissions are too open (expected 0600): ${path}`);
    if (st.size > maxBytes) throw storageError(`file exceeds ${maxBytes} bytes: ${path}`);
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) {
      const n = readSync(fd, buf, off, st.size - off, off);
      if (n === 0) break;
      off += n;
    }
    return buf.subarray(0, off);
  } finally {
    closeSync(fd);
  }
}

export function readJsonBounded(path: string, maxBytes = DEFAULT_MAX_READ): unknown {
  const b = readFileBounded(path, maxBytes);
  if (b === null) return null;
  try {
    return JSON.parse(b.toString('utf8')) as unknown;
  } catch (e) {
    throw storageError(`corrupt JSON state file: ${path}`, e);
  }
}

export function removeFile(path: string): void {
  try {
    unlinkSync(path);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw storageError(`cannot remove ${path}`, e);
  }
}

export function removeTree(path: string): void {
  try {
    rmSync(path, { recursive: true, force: true, maxRetries: 2 });
  } catch (e) {
    throw storageError(`cannot remove ${path}`, e);
  }
}
