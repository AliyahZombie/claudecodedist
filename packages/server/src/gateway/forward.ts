/**
 * `/gateway/forward/*` handler. Fixed pipeline order (architecture §9):
 * envelope/user/session/size → endpoint & capability → pinned account credential
 * → transport/security header stripping (always) → auth replacement (always)
 * → header policy → messages body policy → quota admission + attempt row →
 * upstream request → raw-byte response pump with side-channel usage tap.
 *
 * Response bytes are written downstream as soon as each upstream chunk arrives
 * (no event/response buffering); backpressure pauses the upstream; a client
 * disconnect aborts the upstream; one idempotent finalizer settles usage.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Socket } from 'node:net';
import {
  AUTH_SOURCES,
  AGY_MANAGED_HOSTS,
  AntigravityUsageAccumulator,
  CcdError,
  FORWARD_HEADERS,
  isValidTargetHost,
  MANAGED_HOSTS,
  OAUTH_BETA,
  parseForwardTarget,
  redactString,
  RESPONSE_HEADERS,
  UsageAccumulator,
} from '@ccdist/shared';
import { sessionAccountContext } from '../auth/sessions.js';
import type { AuthContext } from '../auth/tokens.js';
import type { Services } from '../context.js';
import { requireAuth, requireScope } from '../http/auth.js';
import { readBody, sendError, sendJson } from '../http/errors.js';
import { needsUpstreamCredential, requestModule, resolveOrigin, upstreamAuthHeaders, type UpstreamOrigin } from '../upstream/adapters.js';
import type { AccountRow } from '../upstream/repository.js';
import { admit } from '../usage/quota.js';
import { AttemptRecorder } from '../usage/repository.js';
import { ResponseTap } from '../usage/sse-tap.js';
import { sha256Hex, uuid } from '../util.js';
import { bodyRewriteAllowed, inspectMessagesBody, transformMessagesBody, type MessagesInspection } from './body.js';
import { buildUpstreamHeaders, checkRequestFraming, filterResponseHeaders, hasSignatureHeaders } from './headers.js';
import { handleOAuthToken } from './oauth-token.js';
import { mappedIdentity } from './profiles.js';
import { matchRoute, type RouteMatch } from './routes.js';
import { MAX_TELEMETRY_BYTES, normalizeTelemetryBody } from './telemetry.js';
import { normalizeAntigravityTelemetry } from './antigravity-telemetry.js';
import { constrainAntigravityModels, inspectAntigravityBody } from './antigravity.js';

function singleHeader(req: IncomingMessage, name: string): string | undefined {
  const v = req.headers[name];
  if (Array.isArray(v)) throw new CcdError('bad_request', `duplicate ${name} header`);
  return v;
}

/**
 * Redacted one-line forward diagnostic (`CCDIST_LOG_REQUESTS=1`): target host,
 * method, origin-form PATH (query string never included), HTTP status and the
 * stable error code. No headers, tokens, query values or bodies are ever logged.
 */
export function forwardDiagnostic(req: IncomingMessage, status: number, errorCode: string, requestId: string): string {
  const raw = req.headers[FORWARD_HEADERS.targetHost];
  const hostIn = typeof raw === 'string' ? raw.toLowerCase() : '';
  const host = isValidTargetHost(hostIn) ? hostIn : '-';
  const t = parseForwardTarget(req.url ?? '');
  // parseForwardTarget already restricts the path to visible ASCII; cap its length
  const path = t.ok ? redactString(t.value.path).slice(0, 160) : '-';
  const method = /^[A-Z]{1,16}$/.test(req.method ?? '') ? (req.method as string) : '-';
  return `forward request=${requestId} host=${host} method=${method} path=${path} status=${status} error_code=${errorCode}`;
}

export async function handleForward(s: Services, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const requestId = uuid();
  let errorCode = 'none';
  if (s.config.logRequests) res.once('close', () => s.log(forwardDiagnostic(req, res.statusCode, errorCode === 'none' && res.statusCode >= 400 ? `upstream_http_${res.statusCode}` : errorCode, requestId)));
  try {
    await forward(s, req, res, requestId);
  } catch (e) {
    const code = e instanceof CcdError ? e.code : 'internal_error';
    errorCode = code;
    if ((req.url ?? '').includes('/api/event_logging/v2/batch') || (req.url ?? '').includes('/api/eval/sdk-')) {
      s.log(`telemetry request rejected request=${requestId} code=${code}`);
    }
    if (!res.headersSent) {
      req.resume();
      sendError(res, e, requestId, AGY_MANAGED_HOSTS.includes(String(req.headers[FORWARD_HEADERS.targetHost] ?? '').toLowerCase()) ? 'google' : 'anthropic');
    } else res.destroy();
  }
}

async function forward(s: Services, req: IncomingMessage, res: ServerResponse, requestId: string): Promise<void> {
  const t = parseForwardTarget(req.url ?? '');
  if (!t.ok) throw new CcdError('invalid_target', `invalid forward target: ${t.reason}`);
  if (singleHeader(req, FORWARD_HEADERS.protocol) !== '1') throw new CcdError('unsupported_protocol', 'X-CCDist-Protocol: 1 is required');
  const host = (singleHeader(req, FORWARD_HEADERS.targetHost) ?? '').toLowerCase();
  if (!isValidTargetHost(host)) throw new CcdError('invalid_target', 'invalid X-CCDist-Target-Host');
  const method = req.method ?? 'GET';
  const route = matchRoute(s.config, host, method, t.value.path);
  if (route === 'method') throw new CcdError('method_not_allowed', 'method not allowed for this endpoint');
  if (route === null) throw new CcdError('unsupported_endpoint', `unsupported endpoint ${method} ${host}${t.value.path}`);

  if (route.kind === 'oauth_token') {
    await handleOAuthToken(s, req, res, route.provider ?? 'anthropic');
    return;
  }

  checkRequestFraming(req.rawHeaders);
  const now = s.clock.now();
  const auth = requireAuth(req, s.tokens, now);
  if (auth.session.kind !== 'run') throw new CcdError('insufficient_scope', 'a run session token is required for forwarding');
  if (singleHeader(req, FORWARD_HEADERS.runId) !== auth.session.run_id) throw new CcdError('forbidden', 'X-CCDist-Run-Id does not match the session');
  const cv = singleHeader(req, FORWARD_HEADERS.contextVersion);
  if (cv !== undefined && cv !== String(auth.session.context_version)) throw new CcdError('context_mismatch', 'context version changed; start a new run');
  if (route.scope) requireScope(auth, route.scope);
  // `run`: the native CLI sent no bearer and the local proxy attached the run bearer
  const authSource = singleHeader(req, FORWARD_HEADERS.authSource) ?? 'client';
  if (!(AUTH_SOURCES as readonly string[]).includes(authSource)) throw new CcdError('bad_request', 'invalid X-CCDist-Auth-Source');
  const clientAuthenticated = authSource === 'client';

  const account = s.upstream.get(auth.session.upstream_account_id);
  if (!account || account.status === 'disabled') throw new CcdError('account_unavailable', 'pinned upstream account is unavailable');
  if (account.status === 'reauth_required') throw new CcdError('account_reauth_required', 'pinned upstream account requires re-authorization');
  if (route.provider && account.provider !== route.provider) throw new CcdError('unsupported_capability', 'pinned account belongs to another upstream provider');
  const caps = s.upstream.capabilitiesOf(account);
  if (route.capability && !caps[route.capability]) {
    if (route.kind === 'mcp_catalog' && s.config.mcpCatalogWhenDisabled === 'empty') {
      req.resume();
      sendJson(res, 200, { data: [], has_more: false }, { [RESPONSE_HEADERS.requestId]: requestId });
      return;
    }
    throw new CcdError('unsupported_capability', `pinned account does not support ${route.capability}`);
  }
  // subscription/account endpoints (`/api/oauth/*`, …) exist only for OAuth accounts:
  // an API key account is refused before any credential is loaded
  if (route.oauthOnly && account.auth_type !== 'oauth') {
    throw new CcdError('unsupported_capability', `${route.id} requires an OAuth (subscription) upstream account`);
  }
  const profile = s.upstream.profileOf(account);

  // Google telemetry always reaches upstream. Legacy sink policies must not
  // fabricate successful Google responses; only device fields are normalized.
  if (route.kind === 'telemetry' && route.provider !== 'antigravity' && profile.telemetry === 'sink_200') {
    await readBody(req, MAX_TELEMETRY_BYTES);
    sendJson(res, 200, {}, { [RESPONSE_HEADERS.requestId]: requestId });
    return;
  }
  if (route.kind === 'profile') {
    req.resume();
    const p = await s.credentials.getProfile(account.id);
    sendJson(res, 200, p, { [RESPONSE_HEADERS.requestId]: requestId });
    return;
  }

  const isMessages = route.kind === 'messages';
  const isAgy = route.kind === 'agy_inference';
  if ((isMessages || isAgy) && !(req.headers['content-type'] ?? '').toLowerCase().startsWith('application/json')) {
    throw new CcdError('unsupported_media_type', 'messages requests must be application/json');
  }
  const isEvalPost = route.kind === 'auxiliary' && method === 'POST' && /^\/api\/eval\/sdk-[A-Za-z0-9_-]+$/.test(t.value.path);
  const normalizeTelemetry = route.kind === 'telemetry' && t.value.path === '/api/event_logging/v2/batch' && profile.telemetry === 'normalize';
  const googleTelemetry = route.provider === 'antigravity' && route.kind === 'telemetry';
  // count_tokens carries the whole conversation, like a messages request
  const bodyLimit = isMessages || isAgy || route.id === 'count_tokens' || route.id === 'agy_countTokens' ? s.config.maxMessagesBodyBytes : normalizeTelemetry || googleTelemetry || isEvalPost ? MAX_TELEMETRY_BYTES : s.config.maxRequestBodyBytes;
  let body = await readBody(req, bodyLimit);

  // anonymous auxiliary/telemetry calls (`mirror` policy) never load or refresh the account credential
  const cred: { accessToken?: string; apiKey?: string } = needsUpstreamCredential(route.upstreamAuth, clientAuthenticated) ? await s.credentials.getValidCredential(account.id) : {};
  let target = t.value.target;
  if (route.id === 'agy_tokeninfo') {
    const query = new URLSearchParams(t.value.query ?? '');
    const token = query.getAll('access_token');
    // This endpoint authenticates in its query rather than in the native header.
    // Only inspect this run's token, never an arbitrary supplied credential.
    if (token.length !== 1 || singleHeader(req, 'authorization') !== `Bearer ${token[0]}` || [...query.keys()].some((k) => k !== 'access_token')) {
      throw new CcdError('bad_request', 'tokeninfo requires this run access token');
    }
    if (!cred.accessToken) throw new CcdError('account_unavailable', 'upstream OAuth credential is unavailable');
    target = `${t.value.path}?${new URLSearchParams({ access_token: cred.accessToken })}`;
  }
  const attemptId = uuid();
  const mapSession = (orig: string) => mappedIdentity(s.db, auth.session.id, 'session_id', orig, now);
  let insp: MessagesInspection | null = null;
  const agyInspection = isAgy ? inspectAntigravityBody(body, singleHeader(req, 'content-encoding'), bodyLimit) : null;
  if (agyInspection?.maxTokens != null && agyInspection.maxTokens > s.config.maxOutputTokens) throw new CcdError('validation_failed', 'maxOutputTokens exceeds the gateway limit');
  let modified = false;
  if (isMessages) {
    insp = inspectMessagesBody(body);
    if (insp.maxTokens !== null && insp.maxTokens > s.config.maxOutputTokens) {
      throw new CcdError('validation_failed', `max_tokens exceeds the gateway limit of ${s.config.maxOutputTokens}`);
    }
    const r = transformMessagesBody(body, insp, {
      profile,
      deviceId: auth.session.device_id,
      accountContext: sessionAccountContext(auth.session),
      mapSessionId: mapSession,
      hasSignatureHeaders: hasSignatureHeaders(req.rawHeaders),
    });
    body = r.body;
    modified = r.modified;
  }
  if (normalizeTelemetry) {
    // Feature evaluations can decide account/model capabilities and rollouts.
    // Preserve native SDK attributes on /api/eval/* so upstream evaluates the
    // same client identity and version it would see without this gateway.
    body = normalizeTelemetryBody(body, singleHeader(req, 'content-encoding'), 'events', {
      profile,
      deviceId: auth.session.device_id,
      userId: auth.user.id,
      account: sessionAccountContext(auth.session),
      mapSessionId: mapSession,
    });
    modified = true;
  }
  if (googleTelemetry && profile.telemetry !== 'forward') {
    const normalized = normalizeAntigravityTelemetry(body, singleHeader(req, 'content-encoding'), route.host === 'play.googleapis.com' ? 'play_log' : 'trajectory', {
      profile, deviceId: auth.session.device_id, userId: auth.user.id,
      account: sessionAccountContext(auth.session), mapSessionId: mapSession,
    });
    modified = !normalized.equals(body);
    body = normalized;
  }

  const origin = resolveOrigin(s.config, route.host);
  const canMapHeaderSession = isMessages ? bodyRewriteAllowed(profile) : profile.mode === 'normalize' || normalizeTelemetry;
  const authHeaders = upstreamAuthHeaders(account.auth_type, route.host, cred, s.config, route.upstreamAuth, clientAuthenticated, t.value.path, account.provider);
  // api.anthropic.com only accepts an OAuth bearer together with the OAuth beta token
  const oauthBearer = route.host === MANAGED_HOSTS.api && authHeaders.some(([k]) => k === 'authorization');
  const hp = buildUpstreamHeaders({
    rawHeaders: req.rawHeaders,
    profile,
    authHeaders,
    requiredBetas: oauthBearer ? [OAUTH_BETA] : [],
    hostHeader: origin.hostHeader,
    bodyModified: modified,
    maxStainlessTimeoutSec: s.config.maxStainlessTimeoutSec,
    attemptId,
    mapClaudeSessionId: canMapHeaderSession ? mapSession : null,
  });
  if (body.length > 0 || ['POST', 'PUT', 'PATCH'].includes(method)) hp.headers.push(['content-length', String(body.length)]);

  let recorder: AttemptRecorder | null = null;
  if (route.metered) {
    admit(s.db, {
      attemptId,
      gatewayRequestId: requestId,
      attemptNo: 1,
      user: auth.user,
      sessionId: auth.session.id,
      accountId: account.id,
      accountMaxConcurrency: account.max_concurrency,
      clientRequestIdHash: hp.clientRequestId ? sha256Hex(hp.clientRequestId) : null,
      requestedModel: agyInspection?.model ?? insp?.model ?? null,
      targetHost: route.host,
      endpoint: `${method} ${t.value.path}`,
      profileVersion: profile.version,
      reservedTokens: s.config.quotaInputBudgetTokens + (agyInspection?.maxTokens ?? insp?.maxTokens ?? s.config.defaultOutputBudgetTokens),
      leaseTtlMs: s.config.leaseTtlMs,
      now,
    });
    recorder = new AttemptRecorder(s.db, s.usage, attemptId, isAgy ? new AntigravityUsageAccumulator() : new UsageAccumulator(), s.clock, s.config.checkpointIntervalMs, s.config.leaseTtlMs);
    s.liveAttempts.add(attemptId);
  }

  await pump(s, {
    req,
    res,
    requestId,
    attemptId,
    auth,
    account,
    route,
    origin,
    method,
    target,
    headers: hp.headers.flat(),
    body,
    recorder,
  });
}

interface PumpInput {
  req: IncomingMessage;
  res: ServerResponse;
  requestId: string;
  attemptId: string;
  auth: AuthContext;
  account: AccountRow;
  route: RouteMatch;
  origin: UpstreamOrigin;
  method: string;
  target: string;
  headers: string[];
  body: Buffer;
  recorder: AttemptRecorder | null;
}

type Cause = 'end' | 'client_abort' | 'upstream_error' | 'timeout' | 'interrupted' | 'gateway_error';

function pump(s: Services, p: PumpInput): Promise<void> {
  const { res, recorder } = p;
  const cfg = s.config;
  return new Promise<void>((resolve) => {
    const controller = new AbortController();
    const unregister = s.registry.add({ id: p.requestId, userId: p.auth.user.id, sessionId: p.auth.session.id, accountId: p.account.id, controller });
    let upRes: IncomingMessage | null = null;
    let tap: ResponseTap | null = null;
    let isSse = false;
    let connected = false;
    let upstreamEnded = false;
    let done = false;
    let idleTimer: NodeJS.Timeout | null = null;
    let connectTimer: NodeJS.Timeout | null = null;
    const totalTimer = setTimeout(() => fail('timeout', 'request_timeout', 504), cfg.requestTimeoutMs);

    const mod = requestModule(p.origin);
    const upReq = mod.request({
      hostname: p.origin.hostname,
      port: p.origin.port,
      method: p.method,
      path: p.target,
      headers: p.headers,
      setHost: false,
      ...(p.origin.protocol === 'https:' ? { servername: p.origin.hostHeader } : {}),
    });

    const settle = async (cause: Cause, detail: string | null): Promise<void> => {
      if (done) return;
      done = true; // synchronously, before any await
      clearTimeout(totalTimer);
      if (idleTimer) clearTimeout(idleTimer);
      if (connectTimer) clearTimeout(connectTimer);
      unregister();
      try {
        if (recorder) {
          if (tap) await tap.end(cause !== 'end');
          const snap = recorder.acc.snapshot();
          const http = upRes?.statusCode ?? null;
          let status: 'completed' | 'client_aborted' | 'partial' | 'upstream_error' | 'timeout' | 'interrupted' | 'gateway_error';
          let errorCode: string | null = detail;
          switch (cause) {
            case 'end':
              if (http !== null && http >= 400) {
                status = 'upstream_error';
                errorCode = snap.error_type ?? `http_${http}`;
              } else if (snap.error_type) {
                status = 'upstream_error';
                errorCode = snap.error_type;
              } else if (isSse && !snap.saw_message_stop) {
                status = 'partial';
                errorCode = 'eof_without_message_stop';
              } else status = 'completed';
              break;
            case 'client_abort':
              status = 'client_aborted';
              break;
            default:
              status = cause;
          }
          const upstreamRequestId = typeof upRes?.headers['request-id'] === 'string' ? upRes.headers['request-id'].slice(0, 256) : snap.error_request_id;
          recorder.finalize({
            status,
            httpStatus: http,
            errorCode,
            upstreamRequestId,
            protocolComplete: isSse ? snap.saw_message_stop : cause === 'end' && upstreamEnded,
            deliveryComplete: res.writableFinished,
            notSent: !connected && upRes === null,
          });
        }
      } catch (e) {
        s.log(`finalize failed attempt=${p.attemptId}: ${(e as Error).name}`);
      } finally {
        s.liveAttempts.delete(p.attemptId);
        resolve();
      }
    };

    const fail = (cause: Cause, detail: string, status: number) => {
      if (done) return;
      void settle(cause, detail);
      upReq.destroy();
      upRes?.destroy();
      if (!res.headersSent) {
        const code = status === 504 ? 'upstream_timeout' : status === 503 ? 'temporarily_unavailable' : 'upstream_error';
        sendError(res, new CcdError(code, cause === 'interrupted' ? 'request cancelled by the gateway' : 'upstream request failed'), p.requestId, p.account.provider === 'antigravity' ? 'google' : 'anthropic');
      } else res.destroy();
    };

    const resetIdle = () => {
      if (idleTimer) clearTimeout(idleTimer);
      idleTimer = setTimeout(() => fail('timeout', 'idle_timeout', 504), cfg.sseIdleTimeoutMs);
      idleTimer.unref();
    };

    controller.signal.addEventListener('abort', () => fail('interrupted', 'session_revoked', 503), { once: true });

    res.on('close', () => {
      if (done || res.writableFinished) return;
      // downstream went away before the response finished: cascade the abort
      void settle('client_abort', 'client_disconnected');
      upReq.destroy();
      upRes?.destroy();
    });

    upReq.on('socket', (sock: Socket) => {
      if (!sock.connecting) {
        connected = true;
        return;
      }
      connectTimer = setTimeout(() => fail('upstream_error', 'upstream_connect_timeout', 502), cfg.upstreamConnectTimeoutMs);
      connectTimer.unref();
      sock.once(p.origin.protocol === 'https:' ? 'secureConnect' : 'connect', () => {
        connected = true;
        if (connectTimer) clearTimeout(connectTimer);
      });
    });

    upReq.on('error', () => {
      if (done) return;
      fail('upstream_error', upRes ? 'upstream_stream_error' : connected ? 'upstream_connection_error' : 'upstream_connect_failed', 502);
    });

    upReq.on('response', (r: IncomingMessage) => {
      if (done) {
        r.destroy();
        return;
      }
      upRes = r;
      if (connectTimer) clearTimeout(connectTimer);
      connected = true;
      const status = r.statusCode ?? 502;
      isSse = String(r.headers['content-type'] ?? '').toLowerCase().startsWith('text/event-stream');
      if (p.route.id === 'agy_fetchAvailableModels' && status >= 200 && status < 300) {
        // This bounded auxiliary JSON response advertises gateway limits. Inference
        // responses below continue to stream unchanged, without whole-body buffering.
        const chunks: Buffer[] = []; let size = 0;
        resetIdle();
        r.on('data', (chunk: Buffer) => {
          if (done) return;
          size += chunk.length;
          if (size > cfg.maxJsonCaptureBytes) { fail('upstream_error', 'model_catalog_too_large', 502); return; }
          chunks.push(chunk); resetIdle();
        });
        r.on('end', () => {
          if (done) return;
          upstreamEnded = true;
          if (idleTimer) clearTimeout(idleTimer);
          try {
            const body = constrainAntigravityModels(Buffer.concat(chunks), typeof r.headers['content-encoding'] === 'string' ? r.headers['content-encoding'] : undefined, cfg.maxOutputTokens, cfg.maxJsonCaptureBytes);
            const raw = filterResponseHeaders(r.rawHeaders, false); const headers: string[] = [];
            const stale = new Set(['content-length', 'content-encoding', 'etag', 'last-modified', 'content-md5', 'digest', 'content-digest', 'signature', 'signature-input', 'cache-control']);
            for (let i = 0; i + 1 < raw.length; i += 2) if (!stale.has(raw[i]!.toLowerCase())) headers.push(raw[i]!, raw[i+1]!);
            headers.push('content-length', String(body.length), 'cache-control', 'no-store', RESPONSE_HEADERS.requestId, p.requestId);
            res.writeHead(status, headers); res.end(body);
          } catch { fail('upstream_error', 'invalid_model_catalog', 502); }
        });
        r.on('error', () => {});
        r.on('close', () => { if (!upstreamEnded && !done) fail('upstream_error', 'upstream_stream_aborted', 502); });
        return;
      }
      if (recorder) {
        const enc = r.headers['content-encoding'];
        tap = new ResponseTap({
          kind: isSse ? 'sse' : 'json',
          contentEncoding: typeof enc === 'string' ? enc : undefined,
          maxInflatedBytes: cfg.maxInflatedBytes,
          maxJsonBytes: cfg.maxJsonCaptureBytes,
          sse: { maxLineBytes: cfg.sseMaxLineBytes, maxEventBytes: cfg.sseMaxEventBytes },
          onProgress: () => recorder.onProgress(),
          acc: recorder.acc,
        });
      }
      const headers = filterResponseHeaders(r.rawHeaders, isSse);
      headers.push(RESPONSE_HEADERS.requestId, p.requestId);
      if (recorder) headers.push(RESPONSE_HEADERS.attemptId, p.attemptId);
      res.writeHead(status, headers);
      res.flushHeaders();
      res.socket?.setNoDelay(true);
      resetIdle();

      r.on('data', (chunk: Buffer) => {
        if (done) return;
        recorder?.markFirstByte();
        const ok = res.write(chunk); // downstream first, then the side channel
        tap?.write(chunk);
        resetIdle();
        if (recorder && cfg.accountingErrorPolicy === 'abort' && recorder.acc.hasAccountingError) {
          fail('gateway_error', 'accounting_error', 502);
          return;
        }
        if (!ok) {
          r.pause();
          res.once('drain', () => r.resume());
        }
      });
      r.on('end', () => {
        upstreamEnded = true;
        if (idleTimer) clearTimeout(idleTimer);
        if (!done) res.end();
      });
      r.on('error', () => {
        /* handled by close */
      });
      r.on('close', () => {
        if (!upstreamEnded && !done) fail('upstream_error', 'upstream_stream_aborted', 502);
      });
    });

    res.on('finish', () => {
      if (upstreamEnded) void settle('end', null);
    });

    upReq.end(p.body);
  });
}
