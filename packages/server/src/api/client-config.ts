import { PROTOCOL_VERSION, toIso, type AccountContext, type ClientConfig } from '@ccdist/shared';
import type { ServerConfig } from '../config.js';
import { allManagedHosts, clientRoutes } from '../gateway/routes.js';

export const CLIENT_CONFIG_VERSION = 1;

/** Whitelisted client configuration: no secrets, no upstream tokens, no server internals. */
export function buildClientConfig(config: ServerConfig, ctx: AccountContext, expiresAt: number): ClientConfig {
  return {
    protocol_version: PROTOCOL_VERSION,
    config_version: CLIENT_CONFIG_VERSION,
    server_url: config.publicUrl,
    managed_hosts: allManagedHosts(config, ctx.provider ?? 'anthropic'),
    routes: clientRoutes(config, ctx.provider ?? 'anthropic'),
    limits: { max_request_body_bytes: config.maxRequestBodyBytes, max_messages_body_bytes: config.maxMessagesBodyBytes },
    compatible_claude_code_versions: [...config.compatibleClaudeCodeVersions],
    compatible_agy_versions: [...config.compatibleAgyVersions],
    capabilities: ctx.capabilities,
    expires_at: toIso(expiresAt),
  };
}
