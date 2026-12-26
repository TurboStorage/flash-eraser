// Who has a disk open without having claimed it.
//
// The kernel refuses an O_EXCL open only while somebody else holds a claim: a mount, swap, md, device-mapper, or another O_EXCL.
// A virtual PC that was given the raw disk, or any program that opened it plainly, holds no claim, and the O_EXCL open succeeds
// under it. This looks for those: every open file of every process, loop devices, and disks offered over NVMe-oF.
// It reads /proc, /sys and configfs and changes nothing. Call it while the disk is held.
// A disk also has character devices, through which commands reach it past the block device: /dev/sgN and /dev/bsg/... of a SCSI
// or SATA disk, the controller /dev/nvmeN and /dev/ngNnM of an NVMe one. Who has one of those open is a user too.
// Disks are compared by device number, so another name of the same disk (/dev/disk/by-id/...) is found too.
import * as nodeFs from 'node:fs';

// multipathd keeps every disk open to watch its paths; udev opens a disk for a moment after every change to it. Neither writes.
const WATCHERS = new Set(['multipathd', 'systemd-udevd', '(udev-worker)']);

const text = (fs, path) => { try { return fs.readFileSync(path, 'utf8').trim(); } catch { return ''; } };
// Empty only when it does not exist (ENODEV, ENXIO: it has just gone); anything else that keeps it from being read is thrown.
const orNone = (none, read) => { try { return read(); } catch (e) { if (['ENOENT', 'ENOTDIR', 'ENODEV', 'ENXIO'].includes(e.code)) return none; throw e; } };
// An open file that is closed, or whose process ends, while it is looked at.
const GONE = ['ENOENT', 'ESRCH', 'ENODEV', 'ENXIO'];
const mustText = (fs, path) => orNone('', () => fs.readFileSync(path, 'utf8').trim());
const mustNames = (fs, path) => orNone([], () => fs.readdirSync(path));

// The number stat() gives (12 bits major, 20 bits minor, as the kernel packs them) as "259:3".
const majorMinor = (rdev) => `${Math.floor(rdev / 256) % 4096}:${(rdev % 256) + Math.floor(rdev / 1048576) * 256}`;

// Parent of a process: the second field behind the name, which may hold spaces and brackets itself.
const parentOf = (fs, pid) => Number(text(fs, `/proc/${pid}/stat`).replace(/^.*\)\s+\S+\s+/s, '').split(' ')[0]) || 0;

// This process and those above it (the app that started the job) up to the first one of the system.
function lineOf(fs, pid) {
  const line = [];
  for (let p = Number(pid); p > 1 && line.length < 64; p = parentOf(fs, p)) line.push(p);
  return line;
}

// The disk or partition behind the path and the partitions on it. Fails when the system does not tell: then nobody can say who uses it.
function numbersOf(fs, path) {
  const at = fs.statSync(path);
  if (!at.isBlockDevice()) return null;
  const own = majorMinor(at.rdev), dir = `/sys/dev/block/${own}`;
  return new Set([own, ...fs.readdirSync(dir).filter((n) => text(fs, `${dir}/${n}/partition`)).map((n) => fs.readFileSync(`${dir}/${n}/dev`, 'utf8').trim())]);
}

// The numbers of the character devices of the disk at this sysfs folder. name: the kernel name, nvme0n1 or sdb.
function characterNumbers(fs, dir, name) {
  const at = `${dir}/device`, found = [mustText(fs, `${at}/dev`)]; // the NVMe controller
  for (const kind of ['scsi_generic', 'bsg']) for (const n of mustNames(fs, `${at}/${kind}`)) found.push(mustText(fs, `${at}/${kind}/${n}/dev`));
  if (/^nvme\d+n\d+$/.test(name)) {
    found.push(mustText(fs, `${at}/${name.replace('nvme', 'ng')}/dev`));
    // With native multipath the disk belongs to the subsystem, which lists its controllers.
    for (const n of mustNames(fs, at).filter((x) => /^nvme\d+$/.test(x))) found.push(mustText(fs, `${at}/${n}/dev`));
  }
  return new Set(found.filter(Boolean));
}

/**
 * The other users of a disk or partition and everything on it, as texts such as "qemu-system-x86 (process 4711)".
 * A process whose files cannot be read is an answer too: then nobody can say that the disk is free. A plain file has no users.
 */
export function otherUsers(path, { fs = nodeFs, self = process.pid } = {}) {
  const numbers = numbersOf(fs, path);
  if (!numbers) return [];
  const [own] = numbers, name = /^DEVNAME=(.+)$/m.exec(mustText(fs, `/sys/dev/block/${own}/uevent`))?.[1] ?? '';
  const characters = characterNumbers(fs, `/sys/dev/block/${own}`, name);
  const isIt = (p) => { const s = fs.statSync(p); return (s.isBlockDevice() ? numbers : s.isCharacterDevice() ? characters : null)?.has(majorMinor(s.rdev)) === true; };
  // A device path that leads nowhere from here may still be this disk, under its name in a container.
  const named = (p) => { try { return isIt(p); } catch { return p.startsWith('/dev/'); } };
  const out = [], ours = lineOf(fs, self);
  let unread = 0;
  // true, false, or null when nobody can say. A file on a mount of another user cannot be looked at either, but its path can be read.
  const holds = (file) => {
    try { return isIt(file); } catch (e) { if (GONE.includes(e.code)) return false; }
    try { return fs.readlinkSync(file).startsWith('/dev/') ? null : false; } catch (e) { return GONE.includes(e.code) ? false : null; }
  };
  for (const pid of fs.readdirSync('/proc').filter((p) => /^\d+$/.test(p))) {
    let files;
    try { files = fs.readdirSync(`/proc/${pid}/fd`); }
    catch (e) { if (e.code === 'EACCES' || e.code === 'EPERM') unread += 1; continue; } // any other error: the process has ended
    const seen = files.map((n) => holds(`/proc/${pid}/fd/${n}`)), has = seen.includes(true);
    if (!(has || seen.includes(null)) || ours.includes(Number(pid)) || lineOf(fs, pid).includes(self)) continue;
    if (!has) { unread += 1; continue; }
    const program = text(fs, `/proc/${pid}/comm`) || 'a program';
    if (!WATCHERS.has(program)) out.push(`${program} (process ${pid})`);
  }
  for (const loop of mustNames(fs, '/sys/block').filter((n) => n.startsWith('loop'))) {
    const file = mustText(fs, `/sys/block/${loop}/loop/backing_file`);
    if (file && named(file)) out.push(`the loop device /dev/${loop}`);
  }
  const shares = '/sys/kernel/config/nvmet/subsystems';
  for (const share of mustNames(fs, shares)) for (const ns of mustNames(fs, `${shares}/${share}/namespaces`)) {
    const at = `${shares}/${share}/namespaces/${ns}`, file = mustText(fs, `${at}/device_path`);
    if (file && mustText(fs, `${at}/enable`) !== '0' && named(file)) out.push(`the network share ${share} (NVMe-oF)`);
  }
  if (unread) out.push(`${unread} process${unread === 1 ? '' : 'es'} whose open files could not be read`);
  return out;
}

/**
 * Opens the disk with `open`, which claims it, and gives the handle back only when nobody else has the disk open.
 * Otherwise it closes the handle and fails like the kernel does for a claimed disk (EBUSY), with the users in `by`.
 * Programs that only look at a changed disk are gone within a moment, so a user has to stay for two seconds to count.
 */
export async function openAlone(path, open, others = otherUsers, { tries = 5, ms = 500 } = {}) {
  const handle = await open();
  let by;
  for (let i = 1; ; i += 1) {
    try { by = others(path); } catch (e) { by = [`somebody (the check failed: ${e.message})`]; }
    if (!by.length) return handle;
    if (i >= tries) break;
    await new Promise((resolve) => setTimeout(resolve, ms));
  }
  if (typeof handle === 'number') nodeFs.closeSync(handle); else await handle?.close?.();
  throw Object.assign(new Error(`${path} is open in ${by.join(', ')}`), { code: 'EBUSY', by: by.join(', ') });
}
