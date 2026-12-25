// Where the root-only job folders (ata-protected, sas-secure, tcg-secure) are on Linux. They are in the app's data
// folder. When the file system there cannot keep owners and modes (exFAT or FAT on a USB stick, some NTFS mounts), no
// folder on it can be root's alone, and they go to /var/lib/flash-eraser, or to /run when /var/lib cannot be written.
// The files of an earlier run are looked for in every one of these places, so that they are still found after the app
// was copied to another kind of disk.
import * as nodeFs from 'node:fs';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { APP_ROOT, DATA_ROOT, ensureDir, ownerlessFs } from '../server/app-data.js';
import { userFuse, mountOf, foreignFd } from './linux-held-folder.js';

export const SYSTEM_DIR = '/var/lib/flash-eraser';
export const MEMORY_DIR = '/run/flash-eraser';
// linux/magic.h: file systems whose content is gone after a restart. A live system has its root on one of them
// (tmpfs, or an overlay with its changes in memory).
const IN_MEMORY = new Set([0x01021994, 0x858458f6, 0x794c7630]);
const OTHER_ID = 65534;
// statfs types of file systems that keep owners: ext2 to ext4, XFS, Btrfs, F2FS, tmpfs, overlay, ZFS.
const OWNING = new Set([0xef53, 0x58465342, 0x9123683e, 0xf2f52010, 0x01021994, 0x794c7630, 0x2fc12fc1]);

// Whether the file system of dir keeps the owner and mode it is given, tried on a new folder of our own: the mode and
// owner are changed and read back through its descriptor. A folder another account puts in its place on such a file
// system takes the changes too, so nobody else can make the answer "no". null: the file system is read-only, which
// says nothing about owners. 'unknown': the test did not reach the file system of dir, or a call failed on one that
// keeps owners; neither is a reason to read files without an owner check.
export function keepsOwners(dir, { fs = nodeFs } = {}) {
  const { O_RDONLY, O_DIRECTORY, O_NOFOLLOW } = fs.constants;
  const held = fs.openSync(dir, O_RDONLY | O_DIRECTORY);
  const via = `/proc/self/fd/${held}/.owner-test-${randomBytes(6).toString('hex')}`;
  let fd = null, made = false;
  try {
    try { fs.mkdirSync(via, { mode: 0o700 }); made = true; } catch (e) { if (e.code === 'EROFS') return null; throw e; }
    fd = fs.openSync(via, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fs.fstatSync(fd).dev !== fs.fstatSync(held).dev) return 'unknown';
    const is = (uid, mode) => { const s = fs.fstatSync(fd); return s.uid === uid && (s.mode & 0o777) === mode; };
    try {
      fs.fchownSync(fd, OTHER_ID, OTHER_ID);
      fs.fchmodSync(fd, 0o750);
      if (!is(OTHER_ID, 0o750)) return false;
      fs.fchownSync(fd, 0, 0);
      fs.fchmodSync(fd, 0o700);
      return is(0, 0o700);
    } catch (e) {
      if (e.code === 'EROFS') return null;
      if (['EPERM', 'ENOSYS', 'ENOTSUP', 'EOPNOTSUPP', 'EINVAL'].includes(e.code)) return owning(`/proc/self/fd/${held}`, fs) ? 'unknown' : false;
      throw e;
    }
  } finally {
    if (fd !== null) fs.closeSync(fd);
    if (made) { try { fs.rmdirSync(via); } catch { /* an empty test folder */ } }
    fs.closeSync(held);
  }
}

// Whether saved blocks of this kind ('ata-protected', 'sas-secure') lie in the app's folder where a job would read
// them without an owner check, or on a file system known to keep no owners. A job does so on the app's own file system
// when that does not take an owner: beside the kinds in the mount table, that can be any kind outside those known to
// keep owners (CIFS, 9p, SSHFS). The places in /var/lib and /run are root's own. Only looks: it reads the mount table,
// the file system's type and the job folders, makes nothing and asks no drive.
export function savedUnchecked(kind, { appData = DATA_ROOT, appRoot = APP_ROOT, fs = nodeFs, ownerless = ownerlessFs } = {}) {
  const holds = (dir, deep) => { try { return fs.readdirSync(dir, { withFileTypes: true }).some((e) => (e.isDirectory() ? deep > 0 && holds(path.posix.join(dir, e.name), deep - 1) : true)); } catch { return false; } };
  const mayNotTakeOwners = () => {
    try {
      const type = Number(fs.statfsSync(appData).type) >>> 0;
      return type !== 0 && !OWNING.has(type) && fs.statSync(appData).dev === fs.statSync(appRoot).dev;
    } catch { return false; }
  };
  return (ownerless(appData) || mayNotTakeOwners()) && (kind === 'ata-protected' ? holds(path.posix.join(appData, kind, 'originals'), 0) : holds(path.posix.join(appData, kind), 1));
}
export const notCheckedText = (root) => `A job file was read from ${root}, on a file system that keeps no owners, so who wrote it cannot be checked.`;

const owning = (dir, fs) => { try { return OWNING.has(Number(fs.statfsSync(dir).type) >>> 0); } catch { return false; } };

// The mount point of a FUSE file system that an account other than root mounted on the data folder, between it and
// the app folder, or on, above or below a job folder; null when there is none. Such a file system reports whatever
// owners it likes. One elsewhere in the data folder holds no job file.
function foreignMount(appData, appRoot, fs) {
  let text;
  try { text = fs.readFileSync('/proc/self/mountinfo', 'utf8'); } catch { return null; }
  const onJobs = (point) => {
    if (!point.startsWith(`${appData}/`)) return false;
    const below = point.slice(appData.length + 1);
    return [...JOB_FOLDERS, 'jobs'].some((f) => below === f || below.startsWith(`${f}/`) || f.startsWith(`${below}/`));
  };
  for (const line of text.split('\n')) {
    const [left, right] = line.split(' - ');
    if (!right) continue;
    const point = left.split(' ')[4].replace(/\\([0-7]{3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)));
    const [type, , options = ''] = right.split(' ');
    const above = point.startsWith(`${appRoot}/`) && appData.startsWith(`${point}/`);
    if ((point === appData || above || onJobs(point)) && userFuse(type, options)) return point;
  }
  return null;
}

const inMemory = (dir, fs) => { try { return IN_MEMORY.has(Number(fs.statfsSync(dir).type)); } catch { return false; } };

// Whether a folder can be made and written below parent.
function writable(dir, fs) {
  const probe = `${dir}/.write-test-${randomBytes(6).toString('hex')}`;
  try {
    fs.mkdirSync(dir, { mode: 0o700 });
  } catch (e) { if (e.code !== 'EEXIST') return false; }
  try { fs.mkdirSync(probe, { mode: 0o700 }); fs.rmdirSync(probe); return true; } catch { return false; }
}

const at = (base, top, keeps = true) => ({ base, top, keeps });
// appKeeps false: the app's data folder cannot show who wrote its files.

// The app's data folder, opened once from the app folder without following a link: the owner test and the device
// check are both made on what is held, so a name pointed elsewhere for a moment answers neither.
function lookAtAppData(appData, appRoot, fs) {
  // Looked at first: root may not even be let into a FUSE mount of another account.
  const point = foreignMount(appData, appRoot, fs);
  if (point) return { keeps: false, sameFs: false, foreign: point };
  const { O_RDONLY, O_DIRECTORY, O_NOFOLLOW } = fs.constants;
  const held = [fs.openSync(appRoot, O_RDONLY | O_DIRECTORY)];
  try {
    for (const part of path.relative(appRoot, appData).split(path.sep).filter(Boolean)) {
      try { held.push(fs.openSync(`/proc/self/fd/${held.at(-1)}/${part}`, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)); }
      catch (e) {
        if (e.code === 'ELOOP' || e.code === 'ENOTDIR') throw new Error(`refusing: ${appData} is a link or a file, not a plain folder`);
        throw e;
      }
    }
    const data = held.at(-1);
    // Again on what was opened: a mount may have been made since the paths were looked at.
    const own = mountOf(fs, held[0]);
    if (held.slice(1).some((fd) => foreignFd(fs, fd, own))) return { keeps: false, sameFs: false, foreign: appData };
    return { keeps: keepsOwners(`/proc/self/fd/${data}`, { fs }), sameFs: fs.fstatSync(data).dev === fs.fstatSync(held[0]).dev };
  } finally { for (const fd of held) fs.closeSync(fd); }
}

const JOB_FOLDERS = ['ata-protected/passwords', 'ata-protected/records', 'ata-protected/originals', 'sas-secure', 'tcg-secure'];
// What a read-only app folder holds of earlier jobs, by name, and what the user can do when those files are refused.
function readOnlyText(appData, fs) {
  const found = JOB_FOLDERS.flatMap((folder) => { try { return fs.readdirSync(`${appData}/${folder}`).map((n) => `${folder}/${n}`); } catch { return []; } });
  if (!found.length) return '';
  const more = found.length > 8 ? ` and ${found.length - 8} more` : '';
  return ` Files of earlier jobs are in ${appData}: ${found.slice(0, 8).join(', ')}${more}. Where they belong to another user they are not read while the folder is read-only: mount it writable and start again, or type the password you wrote down.`;
}

// lost: the folder of this run is gone after a restart.
// Returns { base, top, others, lost, notice }: the folder the job folders are made in (top is the level below which no link
// is followed), the other places to look in, and what to tell the user before the first command (null when the files
// stay in the app's data folder). A place with keeps false cannot show who wrote its files.
export function jobPlace({ appData = DATA_ROOT, appRoot = APP_ROOT, system = SYSTEM_DIR, memory = MEMORY_DIR, fs = nodeFs, uid = process.getuid?.(), makeAppData = () => ensureDir(appData, appRoot) } = {}) {
  const app = at(appData, appRoot);
  const fallback = at(system, path.posix.dirname(system)), volatile = at(memory, path.posix.dirname(memory));
  const present = (p) => { try { fs.statSync(p.base); return true; } catch (e) { return e.code !== 'ENOENT'; } };
  // Only root can try owners; any other account leaves the files where they are.
  if (uid !== 0) return { ...app, appKeeps: true, others: [fallback, volatile].filter(present), notice: null };
  // The mounts are looked at first: root may not be let into another account's, and nothing is made there.
  if (!foreignMount(appData, appRoot, fs)) makeAppData();
  // The app's own files are read without an owner check only on the file system that holds the app itself.
  const { keeps, sameFs, foreign = null } = lookAtAppData(appData, appRoot, fs);
  if (keeps === true) return { ...app, appKeeps: true, lost: inMemory(appData, fs), others: [fallback, volatile].filter(present), notice: null };
  const lasting = writable(system, fs);
  const primary = lasting ? fallback : volatile;
  // A read-only folder is not known to keep no owners: its files are read with the owner check.
  const unchecked = keeps === false && sameFs;
  const others = [...(foreign ? [] : [at(appData, appRoot, !unchecked)]), lasting ? volatile : fallback].filter(present);
  const lost = !lasting || inMemory(system, fs);
  // What the mount covers cannot be seen, so the way back to it is said.
  const hidden = foreign ? `Files of earlier jobs, a saved password included, may lie under ${foreign}: unmount it and start again.` : null;
  const why = foreign ? 'The app\'s data folder is mounted by another account, so who wrote its files cannot be known and none are read from it'
    : keeps === null ? 'The app\'s folder is read-only'
      : keeps === 'unknown' ? 'The app\'s folder could not be shown to keep file owners and modes'
        : 'The app\'s folder cannot keep file owners and modes (for example exFAT or FAT on a USB stick)';
  const notice = `${why}, so the job files (saved password, records, original blocks) are kept on this computer, in ${primary.base}, which only root can open.${lost ? ` ${lasting ? `${system} is kept in memory on this system (a live system)` : `${system} cannot be written`}, so the saved password and blocks are LOST WITH A RESTART. Write the password down.` : ''}${hidden ? ` ${hidden}` : ''}`;
  return { ...primary, appKeeps: !unchecked, appForeign: foreign !== null, hidden, lost, others, notice: keeps === null ? notice + readOnlyText(appData, fs) : notice };
}
