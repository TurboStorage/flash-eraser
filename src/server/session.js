// The session key of an elevated server (administrator, root, or --allow-erase). Any program on the PC can
// reach the local server, so starting or stopping anything needs this key, and only the app's own window has it.
// It is never printed, logged, stored or sent to a page that did not prove where it came from.
//
// Windows app: the launcher makes the key, hands it to this process over stdin (--window-key) and adds it to its
// window's requests itself, so not even the page sees it.
// Browser (Linux, or Windows without the launcher): the page is opened through a file only its user can read.
// The file holds a one-time ticket in the address after "#", which browsers do not send; the page trades it for
// the key and keeps the key in memory. A page that reloads leaves a one-time ticket of its own for the next load.
// A program running as the same user could read the file first, so this path is weaker than the launcher's. A
// ticket used twice ends the session: every page loses its key. Where that program would gain rights over the
// drives that its user does not have (an administrator on Windows, root under sudo on Linux), a page also gets its
// key only after a yes in the console the server runs in, for the number that page shows. The question names the
// address too: such a program could show a copy of the page, with that number, from an address of its own. When
// root runs the server with no terminal to ask in, or with no user to give a page file to, the page shows a command
// instead: root makes a file named after the page's code (rootApproval). The code is a hash of a secret only that
// page has, so a program that reads the command, the clipboard or the process list gains nothing.
// Not covered: a program that types into the user's terminal or browser, or changes an app folder the user owns.
import path from 'node:path';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { closeSync, fchownSync, lstatSync, mkdirSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { holdDir } from './app-data.js';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { psQuote, WINDOWS_ROOT } from './elevated-paths.js';

export const SESSION_HEADER = 'x-flash-eraser-session';
export const KEY_RE = /^[0-9a-f]{64}$/;
export const TICKET_MS = 2 * 60 * 1000, RESUME_MS = 15 * 1000;
const MAX_TICKETS = 1000;
const random = () => randomBytes(32).toString('hex');

// run: a value of this server run, so a yes for a page of an earlier run lets nobody in later.
export const pageCode = (run, secret) => createHash('sha256').update(run + secret).digest('hex').slice(0, 32);

export function createSession({ key = random(), now = Date.now, onReuse = () => {}, approve = async () => true, rootSaidYes = null } = {}) {
  if (!KEY_RE.test(String(key))) throw new Error('bad session key');
  let current = Buffer.from(key);
  const run = random();
  const tickets = new Map(); // ticket -> { until, used }; a used one stays, so that a second use is always seen
  const add = (ticket, ms) => tickets.set(ticket, { until: now() + ms, used: false });
  return {
    run: rootSaidYes ? run : null,
    // A page root let in: it sends its secret, root named the hash of it.
    claim(secret) { return rootSaidYes && KEY_RE.test(String(secret)) && rootSaidYes(pageCode(run, secret)) ? current.toString() : null; },
    ok(value) { const b = Buffer.from(typeof value === 'string' ? value : ''); return b.length === current.length && timingSafeEqual(b, current); },
    ticket() { const t = random(); add(t, TICKET_MS); return t; },
    // The ticket a page chose for its own next load. One the server already knows is refused.
    resume(ticket) { if (!KEY_RE.test(String(ticket)) || tickets.has(ticket) || tickets.size >= MAX_TICKETS) return false; add(ticket, RESUME_MS); return true; },
    async redeem(ticket, check) {
      const t = tickets.get(ticket);
      if (!t) return null;
      if (t.used) { current = Buffer.from(random()); tickets.clear(); onReuse(); return null; }
      t.used = true;
      if (now() > t.until) return null;
      const held = current;
      // The second use can come while the first one waits for its approval.
      return (await approve(check)) && held === current ? current.toString() : null;
    },
  };
}

// A page in a browser, on Windows and under sudo: the console the server runs in asks for a yes, which on Windows
// programs without administrator rights cannot type. The page picks a number and shows it, the console shows the number it was sent, so a yes is
// for that page and not for another program that asked first. An empty line opens a new page, and never says yes.
export function consoleGate({ say, open, address = () => '', waitMs = TICKET_MS }) {
  let waiting = null;
  return {
    approve(check) {
      if (waiting || !/^\d{4}$/.test(String(check))) return Promise.resolve(false);
      return new Promise((resolve) => {
        const timer = setTimeout(() => waiting?.(false), waitMs);
        waiting = (ok) => { waiting = null; clearTimeout(timer); say(ok ? 'That page can now erase and change drives.' : 'That page was not let in. Press Enter to open a new page.'); resolve(ok); };
        say(`A page asks to erase and change drives. It shows the number ${check}. If your Flash Eraser page shows the same number and its address starts with ${address()}, type y and press Enter. If not, press Enter.`);
      });
    },
    line(text) { const t = String(text).trim().toLowerCase(); if (waiting) waiting(t === 'y'); else if (t === '') open(); },
  };
}

// The launcher writes the key as one line. Anything else, or nothing within the time, stops the start.
export function readWindowKey(stdin = process.stdin, { waitMs = 10_000 } = {}) {
  return new Promise((resolve, reject) => {
    let text = '';
    const end = (error, key) => { clearTimeout(timer); stdin.off('data', onData); stdin.off('end', onEnd); stdin.pause(); if (error) reject(new Error(error)); else resolve(key); };
    const onData = (d) => { text += d; const line = text.split('\n')[0].trim(); if (text.includes('\n') || text.length > 200) end(KEY_RE.test(line) ? null : 'The window gave no valid session key.', line); };
    const onEnd = () => end('The window gave no session key.');
    const timer = setTimeout(onEnd, waitMs);
    stdin.on('data', onData); stdin.on('end', onEnd);
  });
}

const sudoUser = (env) => { const uid = Number(env.SUDO_UID), gid = Number(env.SUDO_GID); return process.getuid?.() === 0 && Number.isSafeInteger(uid) && uid > 0 && Number.isSafeInteger(gid) ? { uid, gid } : null; };

// How a page is let in. ask: the page file belongs to a user with fewer rights than this server (on Windows, any
// program of the user could read it), so the console asks first. byRoot: root with no terminal to ask in, or with no
// such user, gives no page file; the page shows a command for root. A server that is not root has nothing to
// protect from its own user.
export function pageAccess({ platform = process.platform, env = process.env, terminal = Boolean(process.stdin.isTTY) } = {}) {
  if (platform === 'win32') return { ask: true, byRoot: false };
  const isRoot = process.getuid?.() === 0, ask = isRoot && terminal && sudoUser(env) !== null;
  return { ask, byRoot: isRoot && !ask };
}

// Root's yes: a file only root can make, in a folder only root can write or list. It counts once.
export const APPROVAL_DIR = '/run/flash-eraser';
export function rootApproval({ dir = APPROVAL_DIR } = {}) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = lstatSync(dir); if (!st.isDirectory() || st.uid !== 0 || (st.mode & 0o022)) throw new Error(`${dir} is not a folder that root alone can write`);
  return (code) => { const file = path.join(dir, `yes-${code}`); try { lstatSync(file); rmSync(file); return true; } catch { return false; } };
}

// The page file: readable by its user alone, a new file every time, removed after use or when its ticket ends.
export function writePageFile({ dir, url, ticket, env = process.env, chown = fchownSync }) {
  const file = path.join(dir, `open-${randomBytes(8).toString('hex')}.html`), to = `${url}/#ticket=${ticket}`;
  // Made through the held folder: a folder swapped meanwhile gets no file and no new owner.
  const folder = holdDir(dir);
  const owner = sudoUser(env);
  let fd;
  try { fd = openSync(folder.at(path.basename(file)), 'wx', 0o600); } catch (e) { folder.close(); throw e; }
  // Through the open file only: its name could be made to point elsewhere by the folder's owner.
  try {
    if (owner) chown(fd, owner.uid, owner.gid);
    writeFileSync(fd, `<!doctype html><meta charset="utf-8"><title>Flash Eraser</title><meta http-equiv="refresh" content="0;url=${to}"><p><a href="${to}">Open Flash Eraser</a></p>\n`);
  } catch (e) { rmSync(folder.at(path.basename(file)), { force: true }); throw e; } finally { closeSync(fd); folder.close(); }
  return file;
}

// Asks the desktop that is already running to open a file, so the browser gets the user's rights and not this
// process's administrator rights. The user decides which program opens a page, so it must not run elevated.
export function desktopOpenScript(target, args = '', show = 1) {
  return `$ErrorActionPreference='Stop'; $h=0; $d=(New-Object -ComObject Shell.Application).Windows().FindWindowSW(0,$null,8,[ref]$h,1); if(-not $d){throw 'no desktop'}; $d.Document.Application.ShellExecute(${psQuote(target)},${psQuote(args)},'','open',${show})`;
}

// Opens a file or address in the user's browser. Under sudo the browser runs as the user who called sudo, never
// as root. False when there is no desktop to open it on.
export async function openInBrowser(target, { elevated = false, platform = process.platform, env = process.env, start = spawn, run = promisify(execFile) } = {}) {
  if (platform === 'win32' && elevated) return run(`${WINDOWS_ROOT}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`, ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(desktopOpenScript(target), 'utf16le').toString('base64')], { windowsHide: true, timeout: 20_000 }).then(() => true, () => false);
  if (platform === 'win32') { start('cmd.exe', ['/d', '/c', 'start', '', target], { windowsHide: true, stdio: 'ignore' }).on('error', () => {}); return true; }
  if (!env.DISPLAY && !env.WAYLAND_DISPLAY) return false;
  let as = {}, childEnv = env;
  if (process.getuid?.() === 0) {
    const owner = sudoUser(env); if (!owner) return false;
    let home; try { home = String((await run('getent', ['passwd', String(owner.uid)])).stdout).trim().split(':'); } catch { return false; }
    const runtime = `/run/user/${owner.uid}`;
    childEnv = { PATH: '/usr/local/bin:/usr/bin:/bin', HOME: home[5], USER: home[0], LOGNAME: home[0], XDG_RUNTIME_DIR: runtime, DBUS_SESSION_BUS_ADDRESS: `unix:path=${runtime}/bus`,
      ...Object.fromEntries(['DISPLAY', 'WAYLAND_DISPLAY', 'XAUTHORITY', 'XDG_CURRENT_DESKTOP', 'LANG'].filter((k) => env[k]).map((k) => [k, env[k]])) };
    as = { ...owner, cwd: '/' };
  }
  return new Promise((resolve) => {
    const child = start('xdg-open', [target], { ...as, env: childEnv, detached: true, stdio: 'ignore' });
    child.on('error', () => resolve(false)); child.on('spawn', () => { child.unref?.(); resolve(true); });
  });
}
