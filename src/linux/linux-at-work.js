// The Linux mark of a job at work on a disk (on Windows: the mutex of win-erase-mutex.js). While it is held, reads of
// that disk by another process send it nothing. It never stops an erase.
//
// The mark is a small file in a folder that only root can write, holding the process id, the process's start time and
// the names of the disk. It counts only while that very process lives, so a killed job leaves nothing that holds. This
// works without a native library and on every architecture, which a lock on the file would not: Node has no call for
// one. An abstract socket name could be taken by any account.
import * as nodeFs from 'node:fs';
import { randomBytes } from 'node:crypto';
import path from 'node:path';

export const AT_WORK_DIR = '/run/flash-eraser-at-work';
export const AT_WORK_TEXT = 'Another Flash Eraser job is at work on this disk; nothing was sent to it. Try again when it ends.';
const unset = (why) => `The mark that keeps other windows and the command line away from this disk could not be set (${why}). Do not read this disk from them until this job ends.`;
const unread = (what, why) => `The mark of a job at work could not be read (${what}: ${why}).`;

const plain = (v) => String(v ?? '').replace(/[\s._-]/g, '').toUpperCase();
const reported = (disk) => {
  const keys = [];
  if (plain(disk?.serial)) keys.push(`serial:${plain(disk.serial)}`);
  for (const id of [disk?.reportedUniqueId, disk?.designator]) if (plain(id)) keys.push(`id:${plain(id).replace(/^0X/, '')}`);
  return keys;
};
// Every name a disk is known by: its serial number, its unique ID or designator, and its path while the job runs. An
// NVMe namespace also goes by its controller. A serial number or ID that another listed disk carries too (some USB
// enclosures) names neither: the path decides.
export function diskKeys(disk, listed = []) {
  const at = disk?.path;
  const shared = new Set(at ? listed.filter((d) => d.path !== at).flatMap(reported) : []);
  const keys = reported(disk).filter((key) => !shared.has(key));
  if (at) {
    keys.push(`path:${at}`);
    const controller = /^(\/dev\/nvme\d+)(n\d+)?$/.exec(at)?.[1];
    if (controller) keys.push(`controller:${controller}`);
  }
  return keys;
}

// The fields of a stat file after the name: the state first, the start time twentieth.
const statFields = (text) => text.slice(text.lastIndexOf(')') + 2).split(' ');
const ended = (state) => state === 'Z' || state === 'X';

// Whether a thread of the process is still there. A killed process shows as ended while a thread of it waits on a drive.
// What cannot be looked at is taken to live.
function threadLives(pid, read, readdir) {
  let tids;
  try { tids = readdir(`/proc/${pid}/task`); } catch (e) { return e.code !== 'ENOENT'; }
  return tids.some((tid) => {
    try { return !ended(statFields(String(read(`/proc/${pid}/task/${tid}/stat`, 'utf8')))[0]); }
    catch (e) { return e.code !== 'ENOENT'; }
  });
}

// The start time of a running process (/proc/<pid>/stat), or null when there is none or it has ended.
export function startTime(pid, read = nodeFs.readFileSync, readdir = nodeFs.readdirSync) {
  let text;
  try { text = String(read(`/proc/${pid}/stat`, 'utf8')); } catch { return null; }
  const fields = statFields(text);
  return ended(fields[0]) && !threadLives(pid, read, readdir) ? null : fields[19] ?? null;
}

// Throws unless dir is a folder that only its expected owner can write.
function checkFolder(fs, dir, uid) {
  const s = fs.lstatSync(dir);
  if (!s.isDirectory() || s.uid !== uid || (s.mode & 0o022)) throw new Error(`${dir} is not a folder that root alone can write`);
}

// The marks in dir: { file, mark } for each one that counts as written, and the reasons some could not be read.
function marks(fs, dir, uid) {
  const found = [], problems = [];
  for (const name of fs.readdirSync(dir).filter((n) => n.endsWith('.json'))) {
    const file = path.join(dir, name);
    try {
      const s = fs.lstatSync(file);
      if (!s.isFile() || s.uid !== uid || (s.mode & 0o022)) { problems.push(unread(file, 'it is not a file that root alone can write')); continue; }
      const mark = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (!Number.isSafeInteger(mark?.pid) || typeof mark.start !== 'string' || !Array.isArray(mark.keys)) throw new Error('it is not a mark');
      found.push({ file, mark });
    } catch (e) {
      if (e.code !== 'ENOENT') problems.push(unread(file, e.code ?? e.message));
    }
  }
  return { found, problems };
}

// Marks the disks as at work for this process. Returns { warning, add(disks), release() }; never throws. warning says
// that other processes will not see the mark.
export function holdAtWork(disks, { dir = AT_WORK_DIR, fs = nodeFs, uid = 0, pid = process.pid, started = startTime } = {}) {
  const keys = new Set();
  const file = path.join(dir, `${pid}-${randomBytes(6).toString('hex')}.json`);
  const held = { warning: null, add, release };
  function add(more) {
    for (const disk of [more].flat()) for (const key of diskKeys(disk)) keys.add(key);
    try {
      try { fs.mkdirSync(dir, { mode: 0o755 }); fs.chmodSync(dir, 0o755); } catch (e) { if (e.code !== 'EEXIST') throw e; }
      checkFolder(fs, dir, uid);
      const start = started(pid);
      if (start == null) throw new Error('the start time of this process cannot be read');
      // What ended processes left.
      for (const old of marks(fs, dir, uid).found) if (started(old.mark.pid) !== old.mark.start) fs.rmSync(old.file, { force: true });
      // Written whole beside its place, then renamed: a reader never sees half a mark.
      const next = `${file}.new`;
      fs.writeFileSync(next, JSON.stringify({ pid, start, keys: [...keys] }), { flag: 'wx', mode: 0o644 });
      fs.chmodSync(next, 0o644);
      fs.renameSync(next, file);
    } catch (e) { held.warning = unset(e.code ?? e.message); }
  }
  function release() { try { fs.rmSync(file, { force: true }); } catch { /* it ends with this process */ } }
  add(disks);
  return held;
}

// The mark held where there is nothing to mark (simulated drives).
export const noMark = () => ({ warning: null, add() {}, release() {} });

// The stand-ins that make a route's drives simulated ones. What the app itself passes to a route is none of them.
const SIMULATED = Object.freeze({ sata: ['send', 'store'], sas: ['exec'], nvme: ['nvme', 'discover'], tcg: ['inspect', 'discover', 'openFile'], overwrite: ['discover', 'open'] });
const simulated = (route, deps) => SIMULATED[route].some((key) => deps[key]);
// How a job of this route marks its disks, and how a read of it looks for another job's mark.
export const chooseMark = (route, deps = {}) => deps.mark ?? (simulated(route, deps) ? noMark : holdAtWork);
export const chooseCheck = (route, deps = {}) => deps.atWork ?? (simulated(route, deps) ? () => null : atWorkRefusal);

// Whether another process has a job at work on the disk. Returns { atWork, warning }; never throws. Looking asks no
// drive. A mark that cannot be read, or that another account wrote, does not count.
export function otherAtWork(disk, { dir = AT_WORK_DIR, fs = nodeFs, uid = 0, pid = process.pid, started = startTime, listed = [] } = {}) {
  const keys = new Set(diskKeys(disk, listed));
  try {
    checkFolder(fs, dir, uid);
    const { found, problems } = marks(fs, dir, uid);
    const atWork = found.some(({ mark }) => mark.pid !== pid && mark.keys.some((k) => keys.has(k)) && started(mark.pid) === mark.start);
    return { atWork, warning: atWork ? null : problems[0] ?? null };
  } catch (e) {
    return { atWork: false, warning: e.code === 'ENOENT' ? null : unread(dir, e.code ?? e.message) };
  }
}

const said = new Set();
// The check of a read: the text to answer with when another job is at work on the disk, else null. What could not be
// read is said once.
export function atWorkRefusal(disk, { warn = console.warn, ...options } = {}) {
  const { atWork, warning } = otherAtWork(disk, options);
  if (warning && !said.has(warning)) { said.add(warning); warn(warning); }
  return atWork ? AT_WORK_TEXT : null;
}

// For a read made of several commands: wrap() makes a sender that looks for the mark before each one and sends
// nothing from the first time it is found, so that an erase that starts meanwhile is met by one command at most. why
// is then the text to answer the whole read with.
export function lookEach(check) {
  let why = null;
  const look = () => { why ??= check(); if (why) throw new Error(why); };
  return { look, wrap: (send) => async (...args) => { look(); return send(...args); }, get why() { return why; } };
}

// For a scan that runs for long: looks about once a second, and keeps the answer once a job is at work.
export function watchAtWork(disk, check = atWorkRefusal, { everyMs = 900, now = Date.now, listed = [] } = {}) {
  let why = null, next = 0;
  return { shouldStop: () => { if (!why && now() >= next) { next = now() + everyMs; why = check(disk, { listed }); } return Boolean(why); }, get why() { return why; } };
}

// The path a link leads to; what was typed, when it cannot be followed.
export function linkedPath(typed, { realpath = nodeFs.realpathSync } = {}) {
  try { return String(realpath(typed)); } catch { return typed; }
}
// The whole disk of a partition path.
export const wholeDisk = (p) => p.replace(/^(\/dev\/(?:s|v|xv)d[a-z]+)\d+$/, '$1').replace(/^(\/dev\/(?:nvme\d+n\d+|mmcblk\d+))p\d+$/, '$1');
// What a command line that reads a disk means by the path it was given.
export const typedDisk = (typed, { platform = process.platform, realpath } = {}) => (platform === 'linux' && typed ? wholeDisk(linkedPath(typed, { realpath })) : typed);

// Before an erase reads its target: a disk that another job's mark names is tried with an exclusive open, which the
// erase would need anyway. Returns the text of the refusal when the disk is held, else null; no other failure refuses.
export function busyForErase(disk, { check = atWorkRefusal, open = nodeFs.openSync, close = nodeFs.closeSync } = {}) {
  const why = check(disk);
  if (!why || !disk?.path) return null;
  const { O_RDONLY, O_EXCL = 0, O_NONBLOCK = 0 } = nodeFs.constants;
  try { close(open(disk.path, O_RDONLY | O_EXCL | O_NONBLOCK)); return null; }
  catch (e) {
    if (e.code !== 'EBUSY') return null;
    // A mounted disk is busy whatever another job does, so the mount is what gets named.
    const at = [disk, ...(disk.volumes ?? [])].flatMap((v) => v.mountpoints ?? []).filter(Boolean);
    return at.length ? `${disk.path} is in use: mounted at ${at.join(', ')}. Unmount it first. Nothing was sent to it.` : why;
  }
}

// For a command-line tool that was given a path or a serial number: the disk as the system lists it gives its other
// names, so that a mark is found whichever one was typed.
export async function refuseAtWork(disk, { find = null, listed = [], check = atWorkRefusal, realpath } = {}) {
  if (disk.path) disk = { ...disk, path: wholeDisk(linkedPath(disk.path, { realpath })) };
  let all = listed, found = null;
  if (find) { try { all = await find(); found = all.find((d) => (disk.path ? d.path === disk.path : plain(d.serial) === plain(disk.serial))) ?? null; } catch { found = null; } }
  const why = check(disk, { listed: all }) ?? (found ? check(found, { listed: all }) : null);
  if (why) throw new Error(why);
}
