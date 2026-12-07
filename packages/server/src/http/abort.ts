/**
 * Active request registry: revoking a session, disabling a user or account
 * immediately aborts in-flight gateway requests bound to it.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';

export interface ActiveRequest {
  id: string;
  userId: string;
  sessionId: string;
  accountId: string;
  controller: AbortController;
}

export class ActiveRequestRegistry {
  private readonly byId = new Map<string, ActiveRequest>();

  add(r: ActiveRequest): () => void {
    this.byId.set(r.id, r);
    return () => {
      this.byId.delete(r.id);
    };
  }

  get size(): number {
    return this.byId.size;
  }

  abortWhere(pred: (r: ActiveRequest) => boolean, reason: string): number {
    let n = 0;
    for (const r of this.byId.values()) {
      if (pred(r)) {
        r.controller.abort(new Error(reason));
        n++;
      }
    }
    return n;
  }

  abortSessions(sessionIds: string[], reason: string): number {
    const set = new Set(sessionIds);
    return this.abortWhere((r) => set.has(r.sessionId), reason);
  }

  abortAll(reason: string): number {
    return this.abortWhere(() => true, reason);
  }
}

/**
 * True when the downstream client went away before the response finished.
 * A normal `req.close` after the body was fully read is NOT a disconnect.
 */
export function clientDisconnected(req: IncomingMessage, res: ServerResponse): boolean {
  if (res.writableFinished) return false;
  return req.destroyed || res.destroyed || (res.socket?.destroyed ?? false);
}
