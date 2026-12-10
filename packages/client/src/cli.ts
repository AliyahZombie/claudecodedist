import { PROTOCOL_VERSION } from '@ccdist/shared';
import { reraise } from './claude/launch.js';
import { loginCommand } from './commands/login.js';
import { logoutCommand } from './commands/logout.js';
import { runCommand } from './commands/run.js';
import { statusCommand } from './commands/status.js';
import { stdio, type Out } from './commands/common.js';
import { usageCommand } from './commands/usage.js';
import { installCommand } from './commands/install.js';
import { EXIT, isCliError } from './errors.js';
import { log, scrub } from './log.js';
import { applyUmask, Paths } from './state/paths.js';

export const CLIENT_VERSION = '0.1.0';
export const CLIENT_PROTOCOL_VERSION = PROTOCOL_VERSION;

const HELP = `ccdist ${CLIENT_VERSION} — run unmodified Claude Code or Antigravity through a ccdist gateway

Usage:
  ccdist login --server <https-url> (--token <t> | --token-stdin | --username <name>) [--server-ca <pem>]
  ccdist install <bundle.zip> [--delete-bundle]
  ccdist run [--] [<claude args...>]
  ccdist run-agy [--] [<agy args...>]
  ccdist run-agy-app [--] [<app args...>]
  ccdist status [--json]
  ccdist usage [--from <ISO8601>] [--to <ISO8601>] [--by-model] [--json]
  ccdist logout [--purge-ca]

Environment:
  CCDIST_HOME              state directory (default ~/.ccdist)
  CCDIST_CLAUDE_PATH       absolute path of the claude executable (default: PATH lookup)
  CCDIST_AGY_PATH          absolute path of the agy executable (default: PATH lookup)
  CCDIST_AGY_APP_PATH      absolute path of the Antigravity App executable (default: PATH lookup)
  CCDIST_LOG               error | warn | info | debug (stderr only)
  CCDIST_TUNNEL_POLICY     public (default) | deny  — raw tunnels to non-managed hosts
  CCDIST_TUNNEL_ALLOW      comma list of hosts/IPs allowed even if private (admin opt-in)
  CCDIST_TUNNEL_PORTS      extra tunnel ports besides 443

Exit codes: 0 ok (run: claude's exit code), 2 usage, 3 not logged in/revoked,
            4 network/compatibility, 5 local storage/certificates.
`;

/**
 * Returns the exit code, or null when the process is about to be terminated by a
 * re-raised signal (run: claude died from a signal; cleanup already finished).
 */
export async function main(argv: string[], out: Out = stdio, env: NodeJS.ProcessEnv = process.env): Promise<number | null> {
  applyUmask();
  const [cmd, ...rest] = argv;
  try {
    if (cmd === undefined || cmd === '--help' || cmd === '-h' || cmd === 'help') {
      out.stdout(HELP);
      return cmd === undefined ? EXIT.usage : EXIT.ok;
    }
    if (cmd === '--version' || cmd === '-v') {
      out.stdout(`${CLIENT_VERSION}\n`);
      return EXIT.ok;
    }
    const paths = Paths.fromEnv(env);
    switch (cmd) {
      case 'login':
        return await loginCommand(paths, rest, out);
      case 'install':
        return await installCommand(paths, rest, out);
      case 'run':
      case 'run-agy':
      case 'run-agy-app': {
        if (rest.length === 1 && (rest[0] === '--help' || rest[0] === '-h')) {
          out.stdout(cmd === 'run-agy-app' ? 'Usage: ccdist run-agy-app [--] [<app args...>]\n\nLaunch Antigravity App 2.39.0 in an isolated session.\n' : cmd === 'run-agy' ? 'Usage: ccdist run-agy [--] [<agy args...>]\n\nAll arguments are passed unchanged to Antigravity. Use ccdist run-agy -- --help for native help.\nPermissions and supported preferences persist in CCDIST_HOME/agy-settings.json.\n' : 'Usage: ccdist run [--] [<claude args...>]\n\nAll arguments are passed unchanged to Claude Code. Use ccdist run -- --help for Claude help.\nPermissions and other supported user preferences persist in CCDIST_HOME/claude-settings.json.\n');
          return EXIT.ok;
        }
        const r = await runCommand(paths, rest, { env, client: cmd === 'run-agy-app' ? 'agy-app' : cmd === 'run-agy' ? 'agy' : 'claude' });
        if (r.signal) {
          reraise(r.signal);
          return null;
        }
        return r.exitCode;
      }
      case 'status':
        return await statusCommand(paths, rest, out, env);
      case 'usage':
        return await usageCommand(paths, rest, out);
      case 'logout':
        return await logoutCommand(paths, rest, out);
      default:
        out.stderr(`ccdist: unknown command ${JSON.stringify(cmd)}\n\n${HELP}`);
        return EXIT.usage;
    }
  } catch (e) {
    if (isCliError(e)) {
      out.stderr(`ccdist: ${scrub(e.message)}\n`);
      return e.exitCode;
    }
    log.error(`unexpected failure: ${scrub((e as Error)?.message ?? String(e))}`);
    return EXIT.network;
  }
}
