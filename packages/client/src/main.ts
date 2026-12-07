#!/usr/bin/env node
/**
 * ccdist — launcher for the unmodified Claude Code CLI through a ccdist gateway.
 *
 *   ccdist login --server <url> (--token <t> | --token-stdin | --username <u>) [--server-ca <pem>]
 *   ccdist run [--] [<claude args...>]
 *   ccdist status [--json]
 *   ccdist usage [--from <ISO>] [--to <ISO>] [--by-model] [--json]
 *   ccdist logout [--purge-ca]
 *
 * Exit codes: 0 ok (run: claude's code), 2 usage, 3 not logged in/revoked,
 * 4 network/compatibility, 5 local storage/certificates.
 */
import { CLIENT_VERSION, main } from './cli.js';

export { CLIENT_VERSION };

const code = await main(process.argv.slice(2));
if (code !== null) process.exitCode = code;
