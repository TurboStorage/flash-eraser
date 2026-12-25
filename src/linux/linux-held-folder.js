// A folder that is checked once and then used through its open descriptor, so that another folder put in its place
// later gets nothing written and nothing read. Node has no openat: a name in a held folder is reached as
// /proc/self/fd/<fd>/<name>, which the kernel resolves from the open folder itself. These paths are built with "/".
import * as nodeFs from 'node:fs';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { APP_ROOT } from '../server/app-data.js';

const NAME = /^(?!\.{1,2}$)[^/\0]+$/;

// A record or a saved block can make blocks be written back to a drive, so only a file that root alone made and can
// change is believed, judged on the opened file.
// For a file on a file system that keeps no owners, where no more can be asked.
export function plainFile(s) {
  if (!s.isFile() || s.nlink !== 1) throw new Error('not a plain file');
}

export function rootOnlyFile(s, { uid = 0 } = {}) {
  const why = 'the file is not one that only root can write';
  if (!s.isFile() || s.nlink !== 1) throw new Error(why);
  if (s.uid !== uid || (s.mode & 0o077)) throw Object.assign(new Error(why), { code: 'ENOTROOTONLY' });
}

// A FUSE file system that an account other than root mounted reports whatever owners it likes.
export const userFuse = (type, options = '') => type.startsWith('fuse') && /(^|,)user_id=(?!0(,|$))\d/.test(options);

// The mount an open descriptor is on; null where the kernel does not say.
export function mountOf(fs, fd) {
  try { return /^mnt_id:\s*(\d+)/m.exec(fs.readFileSync(`/proc/self/fdinfo/${fd}`, 'utf8'))?.[1] ?? null; } catch { return null; }
}

// Judged on what was opened, so that a mount made after a look at the path is seen too. own: the mount of the folder
// the walk started at, which is believed as it is. Any other mount must be identified, or it is not believed. Where the
// kernel names no mount for either, nothing can be told.
export function foreignFd(fs, fd, own) {
  const id = mountOf(fs, fd);
  if (id === own) return false;
  if (id === null) return true;
  try {
    const line = fs.readFileSync('/proc/self/mountinfo', 'utf8').split('\n').find((l) => l.split(' ')[0] === id);
    const [type, , options] = line.split(' - ')[1].split(' ');
    return userFuse(type, options);
  } catch { return true; }
}
const mounted = (dir) => Object.assign(new Error(`refusing: ${dir} is on a file system that another account mounted, so who wrote it cannot be known`), { code: 'EFOLDER' });

// The folder can hold the only copy of a password and of the original blocks, so the way out keeps it.
const refusal = (dir, why) => Object.assign(new Error(`refusing: ${dir} ${why}. Rename it and keep it (do not remove it: it can hold the only saved password and original blocks), then run again. A SATA password you wrote down can be typed in the Recovery panel. The app folder must be on a file system with Linux permissions`), { code: 'EFOLDER' });

// A write cut off by a crash leaves replaceFile's temporary file, which can hold blocks from before the erase. A job owns
// one only while it writes it, so one older than a day belongs to no running job.
export const LEFTOVER_MS = 24 * 60 * 60 * 1000;
const LEFTOVER = /\.[0-9a-f]{12}\.tmp$/;
function dropLeftovers(folder) {
  let dropped = false;
  // A leftover that cannot be removed stays; it never stops a job.
  try {
    for (const name of folder.list()) {
      if (!LEFTOVER.test(name)) continue;
      try {
        const s = folder.lstat(name);
        if (s.isFile() && Date.now() - s.mtimeMs > LEFTOVER_MS) { folder.unlink(name); dropped = true; }
      } catch { /* left there */ }
    }
    if (dropped) folder.sync();
  } catch { /* left there */ }
}

const flagsFor = (fs) => {
  const c = fs.constants;
  return { directory: (c.O_RDONLY ?? 0) | (c.O_DIRECTORY ?? 0) | (c.O_NOFOLLOW ?? 0), read: (c.O_RDONLY ?? 0) | (c.O_NOFOLLOW ?? 0) | (c.O_NONBLOCK ?? 0) };
};

// Writes a new file beside the old one, flushes it, renames it over the old one and flushes the folder.
// folder: a held folder, or anything with the same open, rename, unlink, sync and fs.
export function replaceFile(folder, name, text) {
  const { fs } = folder;
  const temp = `${name}.${randomBytes(6).toString('hex')}.tmp`;
  const fd = folder.open(temp, 'wx', 0o600);
  let moved = false;
  try {
    try {
      const bytes = Buffer.from(text, 'utf8');
      for (let at = 0; at < bytes.length;) at += fs.writeSync(fd, bytes, at, bytes.length - at);
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    folder.rename(temp, name);
    moved = true;
  } finally { if (!moved) folder.unlink(temp); }
  folder.sync();
}

// The text of a file, after trust(stats) has judged the opened file.
export function readFrom(folder, name, trust = null) {
  const { fs } = folder;
  const fd = folder.open(name, flagsFor(fs).read);
  try {
    trust?.(fs.fstatSync(fd));
    return fs.readFileSync(fd, 'utf8');
  } finally { fs.closeSync(fd); }
}

// The held folder over an open descriptor. real is the path shown to the user.
function held(fd, real, fs, uid, own) {
  let open = true;
  const inside = `/proc/self/fd/${fd}`;
  const at = (name) => {
    if (!open) throw new Error(`the folder ${real} is already closed`);
    if (typeof name !== 'string' || !NAME.test(name)) throw new RangeError('not a file name');
    return `${inside}/${name}`;
  };
  // What an error says names the real folder, not the descriptor.
  const named = (call) => {
    try { return call(); } catch (e) {
      if (typeof e?.message === 'string') e.message = e.message.replaceAll(inside, real);
      if (typeof e?.path === 'string') e.path = e.path.replaceAll(inside, real);
      throw e;
    }
  };
  const folder = {
    fs,
    real,
    stat: (options) => fs.fstatSync(fd, options),
    lstat: (name) => named(() => fs.lstatSync(at(name))),
    // Nothing is made in a folder that has been opened to others since it was taken.
    open: (name, flags, mode) => named(() => {
      if (uid !== null && (flags === 'wx' || (typeof flags === 'number' && (flags & (fs.constants.O_CREAT ?? 0))))) {
        const s = fs.fstatSync(fd);
        if (s.uid !== uid || (s.mode & 0o077)) throw refusal(real, 'is not a folder that only root can open');
      }
      const file = fs.openSync(at(name), flags, mode);
      if (foreignFd(fs, file, own)) { fs.closeSync(file); throw mounted(`${real}/${name}`); }
      return file;
    }),
    rename: (from, to) => named(() => fs.renameSync(at(from), at(to))),
    // A name that is not there is already removed.
    unlink: (name) => named(() => { try { fs.unlinkSync(at(name)); } catch (e) { if (e.code !== 'ENOENT') throw e; } }),
    list: () => named(() => { if (!open) throw new Error(`the folder ${real} is already closed`); return fs.readdirSync(inside); }),
    sync: () => named(() => fs.fsyncSync(fd)),
    // A folder below this one, held the same way and closed by its own close().
    sub(name, { create = false } = {}) {
      const child = openBelow(fs, fd, real, name, at(name), create, 0o700, own);
      return onlyRoot(fs, child, `${real}/${name}`, uid, own);
    },
    // Whether the real path still leads to the folder that is held.
    atRealPath() {
      try {
        const a = fs.statSync(real, { bigint: true }), b = fs.fstatSync(fd, { bigint: true });
        return a.dev === b.dev && a.ino === b.ino;
      } catch { return false; }
    },
    close() {
      if (!open) return;
      open = false;
      fs.closeSync(fd);
    },
  };
  return folder;
}

function openBelow(fs, parent, parentReal, name, via, create, mode, own) {
  const got = openPlain(fs, parent, parentReal, name, via, create, mode);
  if (foreignFd(fs, got, own)) { fs.closeSync(got); throw mounted(`${parentReal}/${name}`); }
  return got;
}

function openPlain(fs, parent, parentReal, name, via, create, mode) {
  if (create) {
    try { fs.mkdirSync(via, { mode }); } catch (e) { if (e.code !== 'EEXIST') throw e; }
    // The folder's name is flushed too, so that a first job's files survive a power loss. Also when it was there
    // already: it may have just been made without a flush.
    fs.fsyncSync(parent);
  }
  try { return fs.openSync(via, flagsFor(fs).directory); } catch (e) {
    if (e.code === 'ENOTDIR' || e.code === 'ELOOP') throw refusal(`${parentReal}/${name}`, 'is a link or not a folder');
    throw e;
  }
}

// Judges a folder that must be root's alone, on its descriptor, and holds it. Closes it when it is refused.
function onlyRoot(fs, fd, real, uid, own) {
  let ok = false;
  try {
    const s = fs.fstatSync(fd);
    if (!s.isDirectory() || s.uid !== uid || (s.mode & 0o077)) throw refusal(real, 'is not a folder that only root can open');
    ok = true;
    const folder = held(fd, real, fs, uid, own);
    dropLeftovers(folder);
    return folder;
  } finally { if (!ok) fs.closeSync(fd); }
}

// Opens dir one level at a time below top, each level through its held parent, so that no link is followed at any of
// them. The levels above the last may belong to the user who runs the app; the last must be root's alone, unless
// rootOnly is false (a folder that is only read from and deleted in). With
// create, missing levels are made. Returns the held folder; the caller closes it.
export function holdFolder(dir, { top = APP_ROOT, create = false, uid = 0, fs = nodeFs, rootOnly = true } = {}) {
  const base = top.replaceAll(path.sep, '/').replace(/\/$/, '');
  const full = dir.replaceAll(path.sep, '/');
  const parts = full.startsWith(`${base}/`) ? full.slice(base.length + 1).split('/').filter(Boolean) : [];
  if (!parts.length || parts.includes('..') || parts.includes('.')) throw new Error(`refusing: ${dir} is outside ${top}`);
  let fd = fs.openSync(top, (fs.constants.O_RDONLY ?? 0) | (fs.constants.O_DIRECTORY ?? 0));
  let handed = false;
  try {
    let same = false;
    try {
      const a = fs.statSync(`/proc/self/fd/${fd}/.`, { bigint: true }), b = fs.fstatSync(fd, { bigint: true });
      same = a.dev === b.dev && a.ino === b.ino;
    } catch { /* not mounted */ }
    if (!same) throw new Error('refusing: /proc is not mounted, so a job folder cannot be held open. Mount it (mount -t proc proc /proc), then run again');
    let real = base;
    const own = mountOf(fs, fd);
    for (let i = 0; i < parts.length; i++) {
      const last = i === parts.length - 1;
      const next = openBelow(fs, fd, real, parts[i], `/proc/self/fd/${fd}/${parts[i]}`, create, last ? 0o700 : 0o755, own);
      fs.closeSync(fd);
      fd = next;
      real = `${real}/${parts[i]}`;
    }
    handed = true;
    return rootOnly ? onlyRoot(fs, fd, real, uid, own) : held(fd, real, fs, null, own);
  } finally { if (!handed) fs.closeSync(fd); }
}
