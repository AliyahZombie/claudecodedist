#!/usr/bin/env node
/** Production entry point: configuration from the environment, graceful shutdown. */
import { summarizeError } from '@ccdist/shared';
import { createApp } from './app.js';
import { configFromEnv } from './config.js';

async function main(): Promise<void> {
  process.umask(0o077);
  const config = configFromEnv();
  const app = createApp(config);
  const addr = await app.listen();
  process.stderr.write(`[ccdist-server] listening on ${config.tls ? 'https' : 'http'}://${addr.address}:${addr.port}\n`);
  let stopping = false;
  const stop = (sig: string) => {
    if (stopping) return;
    stopping = true;
    process.stderr.write(`[ccdist-server] ${sig}: shutting down\n`);
    app.close().then(
      () => process.exit(0),
      () => process.exit(1),
    );
  };
  process.on('SIGTERM', () => stop('SIGTERM'));
  process.on('SIGINT', () => stop('SIGINT'));
}

main().catch((e: unknown) => {
  process.stderr.write(`[ccdist-server] fatal: ${summarizeError(e)}\n`);
  process.exit(1);
});
