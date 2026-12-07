/** Library surface of @ccdist/client (used by tests and embedding tools). */
export * from './errors.js';
export { main, CLIENT_VERSION, CLIENT_PROTOCOL_VERSION } from './cli.js';
export * from './state/paths.js';
export * from './state/atomic-store.js';
export * from './state/lock.js';
export * from './state/store.js';
export * from './state/runs.js';
export * from './state/control-session.js';
export * from './proxy/address-policy.js';
export * from './proxy/certificates.js';
export * from './proxy/connect.js';
export * from './proxy/forward.js';
export * from './proxy/tunnel.js';
export * from './proxy/listener.js';
export * from './proxy/run-bearer.js';
export * from './claude/adapter-2.1.337.js';
export * from './claude/environment.js';
export * from './claude/launch.js';
