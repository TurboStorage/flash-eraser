// Restart as administrator (Windows): starts a second Flash Eraser through UAC and waits until its page
// has opened. Start-Process returns as soon as the process exists, so the second copy leaves an empty
// file data\tmp\opened-<id> when its page is first asked for; only then may the first window close.
import path from 'node:path';
import { execFile } from 'node:child_process';
import { existsSync, rmSync, writeFileSync } from 'node:fs';
import { promisify } from 'node:util';
import { windowsPowershellPath } from '../drives/devices.js';
import { psQuote, elevatedCmdLine, WINDOWS_ROOT } from './elevated-paths.js';
import { dataDir } from './app-data.js';

const ID_RE = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
export const openedFile = (id, dir) => {
  if (!ID_RE.test(String(id))) throw new Error('bad restart id');
  return path.join(dir, `opened-${id}`);
};

// The launcher passes its arguments on to server.js. Without it, node opens the page in the
// browser, started through cmd.exe so that no Node setting from the user's environment is loaded (elevated-paths.js).
export function restartScript({ root, id, exists = existsSync, node = process.execPath }) {
  const exe = [path.join(root, 'dist', 'flash-eraser.exe'), path.join(root, 'flash-eraser.exe')].find((p) => exists(p));
  const args = ['--allow-erase', '--opened-id', id];
  const line = exe ? args.join(' ') : elevatedCmdLine(node, [path.join(root, 'src', 'server', 'server.js'), ...args, '--open']);
  return `Start-Process -FilePath ${psQuote(exe ?? `${WINDOWS_ROOT}\\System32\\cmd.exe`)} -ArgumentList ${psQuote(line)} -WorkingDirectory ${psQuote(root)} -Verb RunAs`;
}

const runPowershell = (script) => promisify(execFile)(windowsPowershellPath(process.env.SystemRoot), ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true });

export async function restartAsAdmin({ root, id, dir = null, run = runPowershell, waitMs = 45_000, pollMs = 250, exists = existsSync }) {
  const file = openedFile(id, dir ?? dataDir('tmp'));
  try { await run(restartScript({ root, id })); }
  catch (e) {
    const text = String(e?.stderr || e?.message);
    return { error: /cancel/i.test(text) ? 'The administrator prompt was declined.' : `Windows did not start Flash Eraser as administrator: ${text.split('\n')[0].trim()}` };
  }
  for (const end = Date.now() + waitMs; ;) {
    if (exists(file)) { try { rmSync(file, { force: true }); } catch { /* swept at a later start */ } return { ok: true }; }
    if (Date.now() >= end) return { error: 'Flash Eraser started as administrator but its window did not open.' };
    await new Promise((r) => setTimeout(r, pollMs));
  }
}

// In the second copy: report the first request for the page, once. A file or link already there is refused.
export function reportOpened(server, id, { dir = null } = {}) {
  const file = openedFile(id, dir ?? dataDir('tmp'));
  const onRequest = (req) => {
    if (req.method !== 'GET' || req.url !== '/') return;
    server.off('request', onRequest);
    try { writeFileSync(file, '', { flag: 'wx' }); } catch (e) { console.log(`Could not report that the page opened: ${e.message}`); }
  };
  server.on('request', onRequest);
}
