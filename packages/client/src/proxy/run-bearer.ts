/**
 * The run's current gateway access token, as seen by the local proxy.
 *
 * Starts with the access token issued with the run session and follows the
 * native CLI afterwards:
 *   - a gateway bearer the CLI sent becomes current once the gateway accepted it
 *     as this run's token (any response other than 401/403), so a token the CLI
 *     refreshed is adopted;
 *   - a successful `POST platform.claude.com/v1/oauth/token` answered by the
 *     gateway's local token service is tapped (bounded copy, the response itself
 *     is streamed untouched) and its new `access_token` becomes current.
 *
 * The token is only ever attached to the OUTER request to the configured ccdist
 * gateway, for managed requests the CLI sent without any gateway bearer (CC
 * 2.1.337 auxiliary/telemetry calls). It never enters a raw tunnel, a non-managed
 * host or a direct upstream connection, and it is registered with the log
 * scrubber.
 */
import { registerSecret } from '../log.js';

export const GATEWAY_ACCESS_TOKEN_RE = /^ccd_acc_[A-Za-z0-9_-]{32,128}$/;
/** refresh responses are tiny JSON documents; anything larger is not tapped */
export const MAX_REFRESH_TAP_BYTES = 64 * 1024;

export class RunBearer {
  #current: string;
  /** number of times the current token changed (diagnostics only) */
  updates = 0;

  constructor(initial: string) {
    if (!GATEWAY_ACCESS_TOKEN_RE.test(initial)) throw new Error('the run access token is not a gateway access token');
    registerSecret(initial);
    this.#current = initial;
  }

  get current(): string {
    return this.#current;
  }

  /** A gateway bearer the native CLI sent was accepted by the gateway. */
  confirm(token: string): void {
    if (token === this.#current || !GATEWAY_ACCESS_TOKEN_RE.test(token)) return;
    registerSecret(token);
    this.#current = token;
    this.updates++;
  }

  /** Adopt the access token of a successful local refresh response body. Returns true when adopted. */
  fromRefreshResponse(body: Buffer): boolean {
    if (body.length === 0 || body.length > MAX_REFRESH_TAP_BYTES) return false;
    let parsed: unknown;
    try {
      parsed = JSON.parse(body.toString('utf8'));
    } catch {
      return false;
    }
    const t = parsed !== null && typeof parsed === 'object' ? (parsed as { access_token?: unknown }).access_token : undefined;
    if (typeof t !== 'string' || !GATEWAY_ACCESS_TOKEN_RE.test(t)) return false;
    this.confirm(t);
    return true;
  }
}
