/**
 * CLI exit-code contract (architecture §4.2):
 *   0 success (run propagates the claude exit code), 2 usage error,
 *   3 not logged in / revoked, 4 network or compatibility error,
 *   5 local storage / certificate error.
 */
export const EXIT = {
  ok: 0,
  usage: 2,
  auth: 3,
  network: 4,
  storage: 5,
} as const;
export type ExitCode = (typeof EXIT)[keyof typeof EXIT];

export class CliError extends Error {
  readonly exitCode: ExitCode;
  /** server error code, when the failure came from an API envelope */
  readonly apiCode: string | undefined;
  readonly httpStatus: number | undefined;

  constructor(exitCode: ExitCode, message: string, opts: { apiCode?: string; httpStatus?: number; cause?: unknown } = {}) {
    super(message, opts.cause === undefined ? undefined : { cause: opts.cause });
    this.name = 'CliError';
    this.exitCode = exitCode;
    this.apiCode = opts.apiCode;
    this.httpStatus = opts.httpStatus;
  }
}

export const usageError = (m: string): CliError => new CliError(EXIT.usage, m);
export const authError = (m: string, o: { apiCode?: string; httpStatus?: number } = {}): CliError => new CliError(EXIT.auth, m, o);
export const networkError = (m: string, o: { apiCode?: string; httpStatus?: number; cause?: unknown } = {}): CliError => new CliError(EXIT.network, m, o);
export const storageError = (m: string, cause?: unknown): CliError => new CliError(EXIT.storage, m, cause === undefined ? {} : { cause });

export function isCliError(e: unknown): e is CliError {
  return e instanceof CliError;
}
