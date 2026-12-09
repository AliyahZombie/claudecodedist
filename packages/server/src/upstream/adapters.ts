/** Upstream origin resolution, auth injection and a small bounded HTTP client (no redirects). */
import http from 'node:http';
import https from 'node:https';
import { CcdError } from '@ccdist/shared';
import type { ServerConfig } from '../config.js';
import { isAgyCredentialHost, type AuthType, type UpstreamAuthPolicy, type UpstreamProvider } from '@ccdist/shared';

export interface UpstreamOrigin {
  protocol: 'https:' | 'http:';
  hostname: string;
  port: number;
  /** Host header value: always the managed upstream host (overrides behave like `curl --resolve`) */
  hostHeader: string;
}

/** Fixed origin per managed host; never derived from request input. */
export function resolveOrigin(config: ServerConfig, host: string): UpstreamOrigin {
  const override = config.upstreamOrigins[host];
  const url = new URL(override ?? `https://${host}`);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && config.allowInsecureUpstream)) {
    throw new CcdError('internal_error', 'insecure upstream origin is not allowed');
  }
  return {
    protocol: url.protocol as 'https:' | 'http:',
    hostname: url.hostname,
    port: url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80,
    hostHeader: host,
  };
}

export function requestModule(o: UpstreamOrigin): typeof https | typeof http {
  return o.protocol === 'https:' ? https : http;
}

/**
 * Whether a route needs the account credential at all for this request:
 * `account` always, `mirror` only when the native CLI authenticated the request
 * itself (it sent its own gateway bearer), `none` never.
 */
export function needsUpstreamCredential(policy: UpstreamAuthPolicy, clientAuthenticated: boolean): boolean {
  return policy === 'account' || (policy === 'mirror' && clientAuthenticated);
}

/**
 * Auth injection by account type, target host and route policy. API keys are only
 * ever sent to the inference API host on `account` routes (never to auxiliary,
 * telemetry, platform or MCP endpoints); the OAuth bearer only to the Anthropic
 * API/MCP hosts. Administrator-configured telemetry hosts never receive
 * upstream credentials.
 */
export function upstreamAuthHeaders(
  authType: AuthType,
  host: string,
  cred: { accessToken?: string; apiKey?: string },
  config: ServerConfig,
  policy: UpstreamAuthPolicy = 'account',
  clientAuthenticated = true,
  path = '/v1/messages',
  provider: UpstreamProvider = 'anthropic',
): [string, string][] {
  if (!needsUpstreamCredential(policy, clientAuthenticated)) return [];
  const isApi = host === 'api.anthropic.com';
  const isMcp = host === 'mcp-proxy.anthropic.com';
  if (!config.managedHosts.includes(host)) return [];
  if (provider === 'antigravity') return authType === 'oauth' && isAgyCredentialHost(host) && cred.accessToken ? [['authorization', `Bearer ${cred.accessToken}`]] : [];
  if (authType === 'api_key') {
    const inference = path === '/v1/messages' || path === '/v1/messages/count_tokens' || path === '/v1/models' || /^\/v1\/models\/[A-Za-z0-9._-]{1,128}$/.test(path);
    return policy === 'account' && isApi && inference && cred.apiKey ? [['x-api-key', cred.apiKey]] : [];
  }
  return (isApi || isMcp) && cred.accessToken ? [['authorization', `Bearer ${cred.accessToken}`]] : [];
}

export interface SimpleResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}

/** Bounded request helper for control-plane calls (OAuth refresh, profile). Never follows redirects. */
export function simpleRequest(
  urlStr: string,
  opts: { method: string; headers: Record<string, string>; body?: Buffer; timeoutMs: number; maxBytes: number; allowInsecure: boolean },
): Promise<SimpleResponse> {
  const url = new URL(urlStr);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && opts.allowInsecure)) {
    return Promise.reject(new CcdError('internal_error', 'insecure URL not allowed'));
  }
  const mod = url.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request(
      {
        method: opts.method,
        hostname: url.hostname,
        port: url.port || undefined,
        path: url.pathname + url.search,
        headers: { ...opts.headers, 'accept-encoding': 'identity', ...(opts.body ? { 'content-length': String(opts.body.length) } : {}) },
        timeout: opts.timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (c: Buffer) => {
          size += c.length;
          if (size > opts.maxBytes) {
            req.destroy(new Error('response too large'));
            return;
          }
          chunks.push(c);
        });
        res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks) }));
        res.on('error', reject);
      },
    );
    req.on('timeout', () => req.destroy(new Error('upstream timeout')));
    req.on('error', reject);
    req.end(opts.body);
  });
}
