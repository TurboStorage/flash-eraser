// How to start a command-line tool from the app's folder: with the included Node.js where there is one (the packages),
// else with the installed one.
import { existsSync } from 'node:fs';
import path from 'node:path';
import { APP_ROOT } from './app-data.js';

const BUNDLED = { win32: ['node', 'node.exe'], linux: ['node', 'bin', 'node'] };
export function toolCommand(tool, { root = false, platform = process.platform, appRoot = APP_ROOT, exists = existsSync } = {}) {
  const parts = BUNDLED[platform], bundled = parts && exists(path.join(appRoot, ...parts));
  const node = !bundled ? 'node' : platform === 'win32' ? parts.join('\\') : `./${parts.join('/')}`;
  return `${root ? 'sudo ' : ''}${node} tools/${tool}`;
}
