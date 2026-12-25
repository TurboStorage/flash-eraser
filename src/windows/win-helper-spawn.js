// How the Windows erase helpers are started. A PowerShell started directly by Node sits in Node's kill-on-close job
// and is ended with it, in the middle of whatever command it is running. Started through cmd.exe it is outside that
// job: it lives until the command has returned and its input has closed. The loader text travels in the environment,
// because a cmd line cannot hold its line breaks. The environment is the cleaned one of the server, and Add-Type
// compiles in the admin-only folder of the script instead of the user's temporary folder.
import path from 'node:path';
import { secretFreeEnv } from '../tcg/tcg-erase.js';
import { cleanServerEnv, WINDOWS_ROOT } from '../server/elevated-paths.js';
import { windowsPowershellPath } from '../drives/devices.js';

export function helperEnv(written, env = secretFreeEnv()) {
  const out = cleanServerEnv({ env: { ...env } });
  out.TEMP = out.TMP = path.dirname(written.file);
  return out;
}

// launchArgs(written) gives PowerShell's arguments; a -Command text in them is handed over in the environment.
export function spawnHelper(spawnFn, written, launchArgs) {
  const args = [...launchArgs(written)];
  const env = helperEnv(written);
  const at = args.indexOf('-Command');
  if (at >= 0) {
    env.FLASH_ERASER_LOADER = args.slice(at + 1).join(' ');
    args.splice(at + 1, args.length, 'iex $env:FLASH_ERASER_LOADER');
  }
  return spawnFn(`${WINDOWS_ROOT}\\System32\\cmd.exe`, ['/d', '/c', windowsPowershellPath(), ...args], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env });
}
