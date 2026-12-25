// Everything Flash Eraser writes while it runs stays in its own folder, under data\:
//   data\jobs\   erase job records and certificates (kept: the erase history of this copy of the app)
//   data\runs\   one folder per administrator (UAC) run, made by the elevated helper; deleted once
//                the server has read its result
//   data\scans\  media scan progress, result and stop files; deleted when the scan ends
//   data\tmp\    short-lived files (Linux job progress, and the compile files of the PowerShell the server
//                starts); deleted after use
// The folder is git-ignored and not in the release zip. Leftovers from a crash are swept at the next
// server start (sweepData).
//
// Security boundary: the app folder's own permissions. Whoever can write it can also change the code
// the elevated helpers run, so nothing here protects against that account; the checks below stop
// mistakes and links planted in data\ from redirecting an administrator or root write elsewhere.
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import * as nodeFs from 'node:fs';
import { existsSync, mkdirSync, lstatSync, realpathSync, readdirSync, rmSync, openSync, fstatSync, readFileSync, statSync, closeSync, constants } from 'node:fs';

// This file is in src/server, two folders below the app folder.
export const APP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const DATA_ROOT = path.join(APP_ROOT, 'data');
export const DATA_DIRS = Object.freeze(['jobs', 'runs', 'scans', 'scripts', 'manifests', 'tmp']);

export function dataPath(name, root = DATA_ROOT) {
  if (!DATA_DIRS.includes(name)) throw new RangeError(`unknown data folder ${name}`);
  return path.join(root, name);
}

// Under sudo (Linux), folders root creates are handed to the invoking user, so a later run without
// sudo can still write them.
const sudoOwner = (env = process.env) => {
  if (process.getuid?.() !== 0) return null;
  const uid = Number(env.SUDO_UID), gid = Number(env.SUDO_GID);
  return Number.isSafeInteger(uid) && uid > 0 && Number.isSafeInteger(gid) && gid >= 0 ? { uid, gid } : null;
};

// Linux: a folder is reached one level at a time, each through the open descriptor of the one above, with no link
// followed below top. What is then done through /proc/self/fd/<fd>/ stays in that folder whatever is renamed or linked
// meanwhile. each(fd, name) runs before a level is opened; what it returns is given to opened(fd of the level, it).
const dirFlags = (fs) => fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW;
const below = (fd, name) => `/proc/self/fd/${fd}/${name}`;
function openWalk(fs, top, parts, { each = null, opened = null } = {}) {
  let fd = fs.openSync(top, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY);
  try {
    for (const name of parts) {
      const mark = each?.(fd, name);
      const next = fs.openSync(below(fd, name), dirFlags(fs));
      fs.closeSync(fd);
      fd = next;
      opened?.(fd, mark);
    }
    return fd;
  } catch (e) { fs.closeSync(fd); throw e; }
}

// Whether the folder behind fd takes another mode than it has; it is put back.
function keepsMode(fs, fd, mode) {
  try {
    fs.fchmodSync(fd, mode ^ 0o010);
    if ((fs.fstatSync(fd).mode & 0o777) === mode) return false;
    fs.fchmodSync(fd, mode);
    return true;
  } catch (e) {
    if (['EPERM', 'ENOSYS', 'ENOTSUP', 'EOPNOTSUPP', 'EINVAL'].includes(e.code)) return false;
    throw e;
  }
}

// The folder a file is about to be written in, held open: at(name) is the path to write to. top: the last level that no
// other account can rename, by default the folder above the one that holds dir (the app folder for data\<name>).
export function holdDir(dir, { top = path.dirname(path.dirname(dir)), fs = nodeFs, platform = process.platform } = {}) {
  const plain = { at: (name) => path.join(dir, name), close() {} };
  if (platform !== 'linux') return plain;
  const fd = openWalk(fs, top, path.relative(top, dir).split(path.sep).filter(Boolean));
  if (!fs.existsSync(`/proc/self/fd/${fd}`)) { fs.closeSync(fd); return plain; }
  return { at: (name) => below(fd, name), close: () => fs.closeSync(fd) };
}

// Creates dir one level at a time below top, refusing a link, junction or file at any level, and
// checks afterwards that the folder really is where its path says (no redirect by a swap). On Linux each level is made
// through the descriptor of the one above, and only a folder this call made is handed to the sudo user, through its
// own descriptor.
export function ensureDir(dir, top, { fs = nodeFs, mkdir = fs.mkdirSync, lstat = lstatSync, realpath = realpathSync.native, owner = sudoOwner(), platform = process.platform } = {}) {
  const rel = path.relative(top, dir);
  if (rel.startsWith('..') || path.isAbsolute(rel)) throw new Error(`refusing: ${dir} is outside ${top}`);
  const parts = rel.split(path.sep).filter(Boolean);
  const refusal = (cur) => new Error(`refusing: ${cur} is a link, junction or file, not a plain folder`);
  const plain = (cur) => { const st = lstat(cur); if (st.isSymbolicLink() || !st.isDirectory()) throw refusal(cur); };
  const make = (cur, at) => {
    try { mkdir(at); return true; } catch (m) { if (m.code !== 'EEXIST') throw dataError(m, cur); return false; }
  };
  if (platform === 'linux' && fs.existsSync('/proc/self/fd')) {
    let cur = top;
    try {
      fs.closeSync(openWalk(fs, top, parts, {
        each: (fd, name) => {
          cur = path.join(cur, name);
          try { fs.lstatSync(below(fd, name)); return false; } catch (e) { if (e.code !== 'ENOENT') throw e; }
          return make(cur, below(fd, name));
        },
        opened: (fd, made) => {
          if (!made || !owner) return;
          // The folder just made: this process's own, still empty, and where its path says.
          const st = fs.fstatSync(fd), at = `/proc/self/fd/${fd}`;
          if (fs.readdirSync(at).length || fs.readlinkSync(at) !== path.join(fs.realpathSync(top), path.relative(top, cur))) throw refusal(cur);
          if (st.uid !== process.geteuid()) {
            // Another account's folder where root just made one: either the mount gives every file to one user (FAT,
            // exFAT, NTFS with uid=), where there is nothing to hand over, or it was swapped in, where a change of
            // mode takes effect.
            if (keepsMode(fs, fd, st.mode & 0o777)) throw refusal(cur);
            return;
          }
          try { fs.fchownSync(fd, owner.uid, owner.gid); } catch { /* left to root */ }
        },
      }));
    } catch (e) {
      if (e.code === 'ENOTDIR' || e.code === 'ELOOP') throw refusal(cur);
      throw e;
    }
  } else {
    let cur = top;
    for (const part of parts) {
      cur = path.join(cur, part);
      try { plain(cur); } catch (e) {
        if (e.code !== 'ENOENT') throw e;
        make(cur, cur);
        plain(cur);
      }
    }
  }
  const real = realpath(dir), want = realpath(top) + (rel ? path.sep + rel : '');
  const same = process.platform === 'win32' ? real.toLowerCase() === want.toLowerCase() : real === want;
  if (!same) throw new Error(`refusing: ${dir} resolves to ${real}`);
  return dir;
}
// Every component of dir below top must already be a plain folder.
export function assertNoLinks(dir, top, { lstat = lstatSync } = {}) {
  return ensureDir(dir, top, { lstat, platform: 'any', mkdir: () => { throw Object.assign(new Error(`${dir} is missing`), { code: 'ENOENT' }); } });
}
const dataError = (e, where) => (e.code === 'EACCES' || e.code === 'EPERM'
  ? Object.assign(new Error(`Flash Eraser cannot write its data folder (${where}): ${e.code}. The app folder must be writable by the account running it; if it was first run with sudo, give the folder back to your user.`), { code: 'EDATAFOLDER', cause: e })
  : e);

export function dataDir(name, { root = DATA_ROOT, top = path.dirname(root), ...deps } = {}) {
  return ensureDir(dataPath(name, root), top, deps);
}

// The text of a file in a folder another account can write, read by an administrator or root: never through a link
// (a second name of another file counts as one, unless manyNames) and never waiting on a pipe. trust(stats) judges
// the opened file.
export function readPlain(file, trust = null, { manyNames = false } = {}) {
  if (lstatSync(file).isSymbolicLink()) throw new Error(`refusing: ${file} is a link`);
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || (!manyNames && st.nlink > 1)) throw new Error(`refusing: ${file} is not a plain file`);
    trust?.(st);
    return readFileSync(fd, 'utf8');
  } finally { closeSync(fd); }
}
// File systems that keep no owners: there every file looks alike, and the app's own code can be changed by the same
// accounts as its data.
const OWNERLESS = new Set(['vfat', 'msdos', 'exfat', 'ntfs', 'ntfs3', 'fuseblk']);
export const OWNERLESS_WARNING = 'The app is on a file system that keeps no file owners, so whether only root can change the saved blocks cannot be checked. Anyone who can write the app folder can change them.';
// Whether dir lies on a file system of a kind that keeps no owners, by the mount table. Only looks.
export function ownerlessFs(dir, { mounts = () => readFileSync('/proc/self/mountinfo', 'utf8') } = {}) {
  try {
    let best = '', type = null;
    for (const line of mounts().split('\n')) {
      const [left, right] = line.split(' - ');
      if (!right) continue;
      const point = left.split(' ')[4].replace(/\\([0-7]{3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)));
      // A later mount on the same point covers an earlier one.
      if ((point === '/' || dir === point || dir.startsWith(`${point}/`)) && point.length >= best.length) { best = point; [type] = right.split(' '); }
    }
    return OWNERLESS.has(type);
  } catch { return false; }
}
// Whether st lies on the file system that holds the app, that one is of a kind that keeps no owners
// (/proc/self/mountinfo), and st looks like the app's own code: some such mounts can keep owners, and there a file
// another account made differs from the code.
export function onOwnerlessAppFs(st, { appRoot = APP_ROOT, mounts = () => readFileSync('/proc/self/mountinfo', 'utf8'), stat = statSync } = {}) {
  try {
    const code = stat(path.join(appRoot, 'src', 'server', 'app-data.js'));
    if (st.dev !== code.dev || st.uid !== code.uid || (st.mode & 0o777) !== (code.mode & 0o777)) return false;
    return ownerlessFs(appRoot, { mounts });
  } catch { return false; }
}
// For a file whose content root writes to a drive: root made it and only root can change it. Where the app's file
// system keeps no owners, that cannot be asked: the file is accepted and warn() is told.
export function rootOnlyFile(st, { warn = null, ...deps } = {}) {
  if (st.uid === 0 && !(st.mode & 0o077)) return;
  if (onOwnerlessAppFs(st, deps)) return warn?.(OWNERLESS_WARNING);
  throw Object.assign(new Error('the file is not one that only root can write'), { code: 'ENOTROOTONLY' });
}

// nvme-cli takes a TCG payload (linux-tcg.js) or a large block (erase-exec.js) from a file in /dev/shm. What a killed run left there goes: only
// root's own folders, and none young enough to belong to a command still running.
export function sweepPayloads({ dir = '/dev/shm', fs = nodeFs, now = Date.now(), uid = 0, maxAgeMs = 10 * 60 * 1000 } = {}) {
  let names; try { names = fs.readdirSync(dir); } catch { return []; }
  const removed = [];
  for (const name of names.filter((n) => n.startsWith('fe-tcg-') || n.startsWith('fe-blk-'))) {
    const folder = path.join(dir, name);
    try {
      const st = fs.lstatSync(folder);
      if (!st.isDirectory() || st.uid !== uid || now - st.mtimeMs < maxAgeMs) continue;
      try { fs.unlinkSync(path.join(folder, name.startsWith('fe-blk-') ? 'data' : 'send.bin')); } catch (e) { if (e.code !== 'ENOENT') throw e; }
      fs.rmdirSync(folder);
      removed.push(folder);
    } catch { /* left there */ }
  }
  return removed;
}

// Koffi is loaded from the app's own node_modules only: a lookup by name would go on into the folders above the app.
export function appKoffi(root, whatFails = 'folders cannot be held') {
  const modules = path.join(root, 'node_modules');
  const binary = path.join(modules, '@koromix', `koffi-win32-${process.arch}`, `win32_${process.arch}`, 'koffi.node');
  for (const file of [path.join(modules, 'koffi', 'package.json'), binary]) {
    if (!existsSync(file)) throw new Error(`${whatFails}: ${file} is missing`);
  }
  return createRequire(path.join(root, 'package.json'))(path.join(modules, 'koffi'));
}
const kernels = new Map();
function windowsKernel(root) {
  if (kernels.has(root)) return kernels.get(root);
  const koffi = appKoffi(root);
  const lib = koffi.load(path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'kernel32.dll'));
  const kernel32 = {
    open: lib.func('intptr_t __stdcall CreateFileW(str16 name, uint32_t access, uint32_t share, void *sa, uint32_t disposition, uint32_t flags, void *template)'),
    info: lib.func('int __stdcall GetFileInformationByHandle(intptr_t handle, _Out_ uint8_t *info)'),
    where: lib.func('uint32_t __stdcall GetFinalPathNameByHandleW(intptr_t handle, _Out_ uint8_t *path, uint32_t length, uint32_t flags)'),
    close: lib.func('int __stdcall CloseHandle(intptr_t handle)'),
    error: lib.func('uint32_t __stdcall GetLastError()'),
    admin: koffi.load(path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'shell32.dll')).func('int __stdcall IsUserAnAdmin()'),
  };
  kernels.set(root, kernel32);
  return kernel32;
}

// Opens a folder so that it cannot be renamed or removed, and keeps a file in it so that it cannot be turned into a
// junction (only an empty folder can), until the returned function is called; its sentinel is that file's name. A link
// or a junction is refused: it is opened as itself and checked through the same handle. A process that is not elevated
// and may not add a file there (a run folder of an elevated helper) gets the folder without the kept file: a swap
// below it can only make that process remove what its account may remove anyway.
export function holdWindowsFolder(dir, { root = APP_ROOT, elevated = null } = {}) {
  const kernel32 = windowsKernel(root);
  const open = (target, access, share, disposition, flags) => {
    const handle = kernel32.open(path.toNamespacedPath(target), access, share, null, disposition, flags, null);
    if (Number(handle) !== -1) return handle;
    const code = kernel32.error();
    throw Object.assign(new Error(`cannot hold ${dir} (Windows error ${code})`), { code: code === 5 ? 'EACCES' : code === 2 || code === 3 ? 'ENOENT' : 'EBUSY' });
  };
  const plain = (handle) => {
    const info = Buffer.alloc(52);
    const attributes = kernel32.info(handle, info) ? info.readUInt32LE(0) : 0;
    return Boolean(attributes & 0x10) && !(attributes & 0x400);
  };
  const where = (handle) => {
    const text = Buffer.alloc(65536);
    return text.toString('utf16le', 0, 2 * kernel32.where(handle, text, 32767, 0));
  };
  const refused = () => new Error(`refusing: ${dir} is a link, junction or file, not a plain folder`);
  // List access, shared for reading and writing but not for deleting; backup semantics open a folder.
  const folder = open(dir, 0x1, 0x3, 3, 0x02000000 | 0x00200000);
  let kept = null;
  try {
    if (!plain(folder)) throw refused();
    const sentinel = `.hold-${randomBytes(8).toString('hex')}`;
    // A new file, shared for reading only, removed when its handle is closed.
    try { kept = open(path.join(dir, sentinel), 0x40000000 | 0x00010000, 0x1, 1, 0x04000000 | 0x80); } catch (e) {
      if (e.code !== 'EACCES' || (elevated ?? Boolean(kernel32.admin()))) throw e;
      return () => { kernel32.close(folder); };
    }
    // It has to be in the held folder itself, and that folder still a plain one.
    if (where(kept) !== `${where(folder)}\\${sentinel}` || !plain(folder)) throw refused();
    const release = () => { kernel32.close(kept); kernel32.close(folder); };
    release.sentinel = sentinel;
    return release;
  } catch (e) {
    if (kept !== null) kernel32.close(kept);
    kernel32.close(folder);
    throw e;
  }
}

export const WINDOW_FOLDERS = Object.freeze(['webview2', 'webview2-admin']);

// Server start: remove what a crash or a killed helper left in runs, scans and tmp. Only entries older
// than maxAgeMs (default 8 days, longer than the 7-day scan limit, so a helper still running from an
// earlier server is never touched). Job records are kept, and so are the windows' browser folders: a
// folder's own date does not change with the files deep inside it, so one in use can look old.
export function sweepData({ root = DATA_ROOT, now = Date.now(), maxAgeMs = 8 * 24 * 3600 * 1000, rm = rmSync, fs = nodeFs, platform = process.platform, hold = process.platform === 'win32' ? holdWindowsFolder : () => () => {} } = {}) {
  const removed = [], failed = [];
  // Linux: listed and removed through held folders, so that a folder swapped meanwhile loses nothing.
  const held = platform === 'linux' && fs.existsSync('/proc/self/fd');
  const removeBelow = (fd, name) => {
    const p = below(fd, name);
    if (!fs.lstatSync(p).isDirectory()) return fs.unlinkSync(p);
    const inside = fs.openSync(p, dirFlags(fs));
    try { for (const n of fs.readdirSync(`/proc/self/fd/${inside}`)) removeBelow(inside, n); } finally { fs.closeSync(inside); }
    return fs.rmdirSync(p);
  };
  // Windows: each folder from the data folder down is held open while it is emptied, so none of them can be renamed or
  // replaced, and names below it can only lead inside it.
  const locked = platform === 'win32';
  const removeHere = (p) => {
    const st = fs.lstatSync(p);
    // A link goes itself, never what it leads to.
    if (st.isSymbolicLink()) { try { return fs.unlinkSync(p); } catch { return fs.rmdirSync(p); } }
    if (!st.isDirectory()) { try { return fs.unlinkSync(p); } catch (e) { if (e.code !== 'EPERM') throw e; fs.chmodSync(p, 0o666); return fs.unlinkSync(p); } }
    const release = hold(p);
    try { for (const n of fs.readdirSync(p)) if (n !== release.sentinel) removeHere(path.join(p, n)); } finally { release(); }
    return fs.rmdirSync(p);
  };
  for (const name of ['runs', 'scans', 'scripts', 'tmp']) {
    const dir = dataPath(name, root), top = path.dirname(root);
    let entries, fd = null;
    // A folder that is a link leads to files that are not this app's: nothing there is removed. A folder this account
    // may not list (Windows: data\scripts is for administrators) is left without a report.
    try {
      assertNoLinks(dir, top);
      if (held) fd = openWalk(fs, top, path.relative(top, dir).split(path.sep));
      entries = fs.readdirSync(held ? `/proc/self/fd/${fd}` : dir);
    } catch (err) {
      if (!['ENOENT', 'EPERM', 'EACCES'].includes(err.code)) failed.push(`${dir}: ${err.message}`);
      if (fd !== null) fs.closeSync(fd);
      continue;
    }
    const releases = [];
    try {
      if (locked) for (const d of [root, dir]) releases.push(hold(d));
      for (const e of entries) {
        if (name === 'tmp' && WINDOW_FOLDERS.includes(e)) continue;
        const p = path.join(dir, e);
        try {
          const st = fs.lstatSync(held ? below(fd, e) : p);
          if (now - st.mtimeMs < maxAgeMs) continue;
          if (held) removeBelow(fd, e); else if (locked) removeHere(p); else rm(p, { recursive: !st.isSymbolicLink(), force: true });
          removed.push(p);
        } catch (err) { failed.push(`${p}: ${err.message}`); }
      }
    } catch (err) { failed.push(`${dir}: ${err.message}`); } finally {
      for (const release of releases.reverse()) release();
      if (fd !== null) fs.closeSync(fd);
    }
  }
  return { removed, failed };
}

// On Windows the server points TEMP and TMP at data\tmp, so the PowerShell it starts compiles there, not in the
// user's Temp folder. Not on Linux: under sudo data/tmp belongs to the invoking user, so the temporary files of
// root's child tools must not go there.
export function useAppTemp({ env = process.env, platform = process.platform } = {}) {
  const t = dataDir('tmp');
  if (platform === 'win32') { env.TEMP = t; env.TMP = t; env.TMPDIR = t; }
  return t;
}

// The command-line tools do the same on Windows, at start-up (never on import: the server and the
// tests import them), so the PowerShell they start (inventory, Identify, erase scripts) compiles in
// data\tmp too. Not on Linux: there the tools spawn no PowerShell, and under sudo data/tmp belongs to
// the invoking user, so root's own temporary files must not go there.
// Windows PowerShell fails to load its own modules when it inherits PowerShell 7's module path, so the tools always pass this one.
export const WINDOWS_PS_MODULES = ['C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules', 'C:\\Program Files\\WindowsPowerShell\\Modules'].join(';');
export function cliTemp({ platform = process.platform, env = process.env, useTemp = useAppTemp } = {}) {
  if (platform !== 'win32') return null;
  env.PSModulePath = WINDOWS_PS_MODULES;
  return useTemp({ env, platform });
}
