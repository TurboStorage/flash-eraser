// Linux drive tools: what is using a drive (read only), unmount, power off (USB), and prepare for use
// (wipefs, partition table with sfdisk, mkfs.*). Commands run through execFile (no shell); when node
// is not root they go through `sudo -n`. Prepare destroys what is on the target. A target is a whole
// disk (/dev/sdX, /dev/nvmeXnY, /dev/mmcblkN, /dev/vdX) or, for tests and images, a regular file.

import { spawn } from 'node:child_process';
import { statSync, readdirSync } from 'node:fs';
import { LINUX_FS, validateFormat } from '../drives/format-options.js';
import { open as openDefault, constants } from 'node:fs/promises';
import { normalizeLinux } from '../drives/devices.js';
import { LSBLK_COLUMNS, SYSTEM_MOUNT_POINTS, markSystemUse, readSystemFacts } from './linux-system-use.js';
import { pinDevices } from './linux-pin.js';
import { openAlone, otherUsers } from './linux-other-users.js';
import { linuxInUse } from '../erase/target-prep.js';
import { openedAgain } from '../erase/erase-exec.js';
// execFile-style runner (argument array, no shell) that can also feed stdin (sfdisk reads its script there).
export function run(cmd, args, { input = null, timeout = 600000 } = {}) {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'] }); let stdout = '', stderr = '';
    const timer = setTimeout(() => p.kill('SIGKILL'), timeout);
    p.stdout.on('data', (d) => { stdout += d; }); p.stderr.on('data', (d) => { stderr += d; });
    p.on('error', (e) => { clearTimeout(timer); reject(e); });
    p.on('close', (code) => { clearTimeout(timer); if (code === 0) resolve({ stdout, stderr }); else { const e = new Error(`${cmd} exited ${code}: ${stderr.trim().split('\n').slice(-2).join(' ')}`); e.stdout = stdout; e.stderr = stderr; e.code = code; reject(e); } });
    if (input != null) p.stdin.end(input); else p.stdin.end();
  });
}

export const DISK_RE = /^\/dev\/(sd[a-z]+|nvme\d+n\d+|mmcblk\d+|vd[a-z]+|xvd[a-z]+)$/;
const SYSTEM_MOUNTS = new Set(SYSTEM_MOUNT_POINTS);
const isRoot = () => typeof process.getuid === 'function' && process.getuid() === 0;
export function runner({ exec = run, root = isRoot() } = {}) {
  return (cmd, args, opts = {}) => (root ? exec(cmd, args, opts) : exec('sudo', ['-n', cmd, ...args], opts));
}
// Partition node for a disk: nvme0n1 -> nvme0n1p1, mmcblk0 -> mmcblk0p1, sdb -> sdb1.
export const partitionPath = (disk, n = 1) => (/\d$/.test(disk) ? `${disk}p${n}` : `${disk}${n}`);

export async function lsblkTree(dev, { exec = run } = {}) {
  const { stdout } = await exec('lsblk', ['-J', '-b', '-o', 'NAME,PATH,TYPE,SIZE,FSTYPE,LABEL,MOUNTPOINTS,TRAN,RM', dev]);
  const top = JSON.parse(stdout).blockdevices?.[0]; if (!top) throw new Error(`${dev} not found`);
  const flat = []; const walk = (n) => { flat.push(n); for (const c of n.children ?? []) walk(c); }; walk(top);
  return { top, nodes: flat, mounts: flat.flatMap((n) => (n.mountpoints ?? []).filter(Boolean).map((m) => ({ path: n.path, mount: m }))) };
}

// What the kernel has stacked on the disk or its partitions: active lsblk children and sysfs holders. Null when a
// holder list cannot be read.
function stackedOn(t, readdir) {
  const out = t.nodes.slice(1).filter((n) => ACTIVE_STACK.test(n.type || '')).map((n) => ({ path: n.path, by: n.type }));
  for (const n of t.nodes.filter((x) => x.type === 'disk' || x.type === 'part')) {
    const name = n.name ?? String(n.path ?? '').replace(/^\/dev\//, '');
    if (!/^[A-Za-z0-9]+$/.test(name)) return null;
    let held; try { held = readdir(`/sys/class/block/${name}/holders`); } catch { return null; }
    out.push(...held.map((by) => ({ path: n.path, by })));
  }
  return out;
}

// Read only. lsof sees every process as root, only your own otherwise (reported as limited).
export async function holdersLinux(dev, { exec = run, readdir = readdirSync } = {}) {
  if (!DISK_RE.test(dev)) throw new RangeError('whole-disk device path');
  const t = await lsblkTree(dev, { exec }), holders = [];
  for (const m of t.mounts.filter((x) => x.mount !== '[SWAP]')) {
    let out = '';
    try { out = (await exec('lsof', ['-F', 'pcn', '+f', '--', m.mount])).stdout; } catch (e) { out = e.stdout ?? ''; } // lsof exits 1 when nothing is open
    let pid = null, name = null;
    for (const line of String(out).split('\n')) {
      if (line.startsWith('p')) pid = Number(line.slice(1)); else if (line.startsWith('c')) name = line.slice(1);
      else if (line.startsWith('n') && pid && !holders.some((h) => h.pid === pid && h.mount === m.mount)) holders.push({ pid, name, mount: m.mount, reason: `has ${line.slice(1)} open` });
    }
  }
  // The disk itself counts when a file system sits on it without a partition.
  const volumes = t.nodes.filter((n, i) => i > 0 || n.fstype || (n.mountpoints ?? []).some(Boolean));
  return { ok: true, disk: dev, stacked: stackedOn(t, readdir), volumes: volumes.map((n) => ({ path: n.path, fs: n.fstype, label: n.label, mounts: (n.mountpoints ?? []).filter(Boolean) })), holders, swap: t.mounts.some((x) => x.mount === '[SWAP]'), limited: !isRoot() };
}

function refuseSystem(t) {
  const sys = t.mounts.filter((m) => SYSTEM_MOUNTS.has(m.mount));
  if (sys.length) throw new Error(`refusing: system mount ${sys.map((m) => `${m.path} on ${m.mount}`).join(', ')}`);
  if (t.mounts.some((m) => m.mount === '[SWAP]')) throw new Error('refusing: swap is active on this disk (swapoff first)');
}

// Model and serial of a whole disk as the OS reports them (lsblk, sysfs), plus every other disk that
// reports the same serial (normalized). Read only.
const normSerial = (s) => String(s ?? '').replace(/[\s._-]/g, '').toUpperCase();
export async function diskIdentityLinux(dev, { exec = run } = {}) {
  if (!DISK_RE.test(dev)) throw new RangeError('whole-disk device path');
  const list = JSON.parse((await exec('lsblk', ['-J', '-d', '-o', 'PATH,MODEL,SERIAL,WWN,TYPE'])).stdout).blockdevices ?? [];
  const me = list.find((d) => d.path === dev);
  if (!me) throw new Error(`${dev} not found`);
  const serial = String(me.serial ?? '').trim(), key = normSerial(serial);
  return { path: dev, model: String(me.model ?? '').trim(), serial, uniqueId: String(me.wwn ?? '').trim(), duplicates: key ? list.filter((d) => d.path !== dev && normSerial(d.serial) === key).map((d) => d.path) : [] };
}

// Stacked devices on the disk or its partitions (lsblk children such as lvm, crypt, raid) and sysfs
// holders. An unreadable holder list refuses: use by device-mapper or md cannot be ruled out.
const ACTIVE_STACK = /^(lvm|crypt|dm|mpath|raid\d*|md|linear|multipath)$/i;
function refuseHolders(t, readdir) {
  const stacked = t.nodes.slice(1).filter((n) => ACTIVE_STACK.test(n.type || ''));
  if (stacked.length) throw new Error(`refusing: ${stacked.map((n) => `${n.path} (${n.type})`).join(', ')} is active on top of this disk; deactivate it first (vgchange -an, cryptsetup close, mdadm --stop)`);
  for (const n of t.nodes.filter((x) => x.type === 'disk' || x.type === 'part')) {
    const name = n.name ?? String(n.path ?? '').replace(/^\/dev\//, '');
    if (!/^[A-Za-z0-9]+$/.test(name)) throw new Error(`refusing: unexpected device name ${name}`);
    let h; try { h = readdir(`/sys/class/block/${name}/holders`); } catch { throw new Error(`refusing: holder list of ${n.path} not readable; use by LVM, LUKS or md cannot be ruled out`); }
    if (h.length) throw new Error(`refusing: ${n.path} is held by ${h.join(', ')} (device-mapper or md); stop it first`);
  }
}

// The disk under this name must still report what was listed: its serial, or its unique ID when it has no serial.
// Names can be given to another disk between the list and the action.
async function refuseOtherDisk(dev, expect, exec) {
  if (expect == null) return;
  const id = await diskIdentityLinux(dev, { exec });
  const [kind, listed, now] = expect.serial ? ['serial', expect.serial, id.serial] : ['unique ID', expect.uniqueId, id.uniqueId];
  if (!listed || normSerial(now) !== normSerial(listed)) throw new Error(`refusing: ${dev} now reports ${kind} ${now || 'none'}, not ${listed ?? 'none'} (device names may have changed)`);
}

export async function unmountLinux(dev, { exec = run, sh = runner({ exec }), expect = null } = {}) {
  if (!DISK_RE.test(dev)) throw new RangeError('whole-disk device path');
  const t = await lsblkTree(dev, { exec }); refuseSystem(t);
  await refuseOtherDisk(dev, expect, exec);
  const steps = [];
  for (const m of t.mounts) {
    try { await exec('udisksctl', ['unmount', '-b', m.path, '--no-user-interaction']); steps.push(`unmounted ${m.path} from ${m.mount} (udisks)`); }
    catch { await sh('umount', [m.mount]); steps.push(`unmounted ${m.path} from ${m.mount}`); }
  }
  return { ok: true, steps: steps.length ? steps : ['nothing was mounted'] };
}

export async function powerOffLinux(dev, { exec = run, expect = null } = {}) {
  if (!DISK_RE.test(dev)) throw new RangeError('whole-disk device path');
  const t = await lsblkTree(dev, { exec });
  if (t.top.tran !== 'usb') throw new Error(`refusing: power off is for USB drives (this one is ${t.top.tran ?? 'unknown'})`);
  if (t.mounts.length) throw new Error('unmount it first');
  await refuseOtherDisk(dev, expect, exec);
  await exec('udisksctl', ['power-off', '-b', dev, '--no-user-interaction']);
  return { ok: true, steps: ['powered off: safe to unplug'] };
}

// GPT type GUIDs and MBR ids: Linux filesystem, or Microsoft basic data for Windows-readable systems.
const GPT_TYPE = { linux: '0FC63DAF-8483-4772-8E79-3D69D8477DE4', basic: 'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7' };
const MBR_TYPE = { linux: '83', exfat: '07', ntfs: '07', vfat: '0c' };
const windowsReadable = (fs) => ['exfat', 'ntfs', 'vfat'].includes(fs);

// sizeBytes: limit the file system to the partition (image files, where mkfs writes at an offset and
// would otherwise run over the backup GPT at the end of the file).
export function mkfsArgs(o, target, { offsetBytes = 0, sizeBytes = 0 } = {}) {
  const kib = sizeBytes ? [String(Math.floor(sizeBytes / 1024))] : [];
  const L = o.label;
  switch (o.fs) {
    case 'ext4': return ['-F', ...(L ? ['-L', L] : []), ...(o.unit ? ['-b', String(o.unit)] : []), '-E', [o.discard ? 'discard' : 'nodiscard', ...(o.full ? ['lazy_itable_init=0', 'lazy_journal_init=0'] : []), ...(offsetBytes ? [`offset=${offsetBytes}`] : [])].join(','), target, ...(sizeBytes ? [`${Math.floor(sizeBytes / 1024)}k`] : [])];
    case 'xfs': return ['-f', ...(L ? ['-L', L] : []), ...(o.discard ? [] : ['-K']), ...(o.unit ? ['-b', `size=${o.unit}`] : []), target];
    case 'btrfs': return ['-f', ...(L ? ['-L', L] : []), ...(o.discard ? [] : ['--nodiscard']), target];
    case 'f2fs': return ['-f', ...(L ? ['-l', L] : []), ...(o.discard ? [] : ['-t', '0']), target];
    case 'exfat': return [...(L ? ['-L', L] : []), ...(o.unit ? ['-c', String(o.unit)] : []), target];
    case 'ntfs': return [...(o.full ? [] : ['-Q']), '-F', ...(L ? ['-L', L] : []), ...(o.unit ? ['-c', String(o.unit)] : []), target];
    case 'vfat': return ['-F', '32', ...(L ? ['-n', L] : []), ...(o.unit ? ['-s', String(o.unit / 512)] : []), ...(offsetBytes ? ['--offset', String(offsetBytes / 512)] : []), target, ...kib];
    default: throw new RangeError('file system');
  }
}
export function sfdiskScript(o) {
  const type = o.table === 'GPT' ? GPT_TYPE[windowsReadable(o.fs) ? 'basic' : 'linux'] : (MBR_TYPE[o.fs] ?? '83');
  return `label: ${o.table === 'GPT' ? 'gpt' : 'dos'}\nstart=2048, type=${type}\n`; // one partition from 1 MiB to the end
}

// An exclusive open of the disk, or a refusal: busy, or this account may not open it.
async function claimDisk(target, openFile, others) {
  try { return await openedAgain(() => openAlone(target, () => openFile(target, constants.O_RDONLY | constants.O_EXCL), others)); }
  catch (e) {
    if (e.code === 'EACCES' || e.code === 'EPERM') throw new Error(`refusing: ${target} cannot be opened for the exclusive check: run as root (start with sudo)`);
    throw new Error(`refusing: ${target} ${e.by ? `is open in ${e.by}` : e.code === 'EBUSY' ? 'is busy (mounted, held by dm/md/ZFS, or opened exclusively elsewhere)' : `could not be opened (${e.code ?? e.message})`}`);
  }
}

// Every check of a whole disk, from fresh reads: its own tree (mounts, swap, stacked devices, holders), its serial,
// and the listing of all disks for use by the system. startedBlank: this run found no partition and no signature, so what
// the system's own settings could not rule out does not apply to the partition the run has made itself since.
async function lookAtDisk(target, { exec, readdir, readFacts, expectSerial, startedBlank }) {
  const t = await lsblkTree(target, { exec }); refuseSystem(t); if (t.mounts.length) throw new Error(`unmount first: ${t.mounts.map((m) => m.mount).join(', ')}`);
  refuseHolders(t, readdir);
  const id = await diskIdentityLinux(target, { exec });
  if (!id.serial) throw new Error('refusing: the disk reports no serial, so it cannot be tied to the confirmation');
  if (id.duplicates.length) throw new Error(`refusing: ${id.duplicates.join(', ')} report the same serial as ${target}; the target cannot be told apart`);
  if (expectSerial != null && normSerial(expectSerial) !== normSerial(id.serial)) throw new Error(`refusing: ${target}: serial ${id.serial} does not match ${expectSerial} (device names may have changed)`);
  const listed = JSON.parse((await exec('lsblk', ['-J', '-b', '--paths', '--tree', '-o', LSBLK_COLUMNS])).stdout);
  const hits = (await markSystemUse(normalizeLinux(listed), listed, await readFacts())).filter((d) => d.path === target);
  const d = hits[0];
  if (hits.length !== 1 || !d.kernelDeviceNumber || !(d.size > 0)) throw new Error(`refusing: the size and device number of ${target} could not be read`);
  if (normSerial(d.serial) !== normSerial(id.serial)) throw new Error(`refusing: ${target} reports two different serials; device names may have changed`);
  const ownDoubts = startedBlank && d.systemUse ? d.systemUse.doubts.filter((x) => !d.systemUse.sources.includes(x)) : null;
  const use = linuxInUse(ownDoubts ? { ...d, systemUse: { ...d.systemUse, doubts: ownDoubts } } : d);
  if (d.system === true || d.boot === true) throw new Error(`refusing: ${target} is the system or boot disk. ${(d.systemUse?.system ?? []).join(' ')}`.trim());
  if (use.blockers.length) throw new Error(`refusing: ${use.blockers.join(' ')}`);
  return { blank: d.volumes.length === 0, serial: id.serial, size: d.size, number: d.kernelDeviceNumber, partitions: t.nodes.filter((n) => n.type === 'part').map((n) => n.path), warnings: use.warnings.filter((w) => /signature/.test(w)) };
}

// Destroys the target's contents. target: whole-disk device or a regular image file (tests). A device is opened
// exclusively and checked (lookAtDisk, the serial and size the operator confirmed) before wipefs; the same checks, with
// an unchanged serial, size and device number, run again before sfdisk and before mkfs, and mkfs only gets a partition
// listed on that disk. The exclusive open is closed again for each command, which needs the disk free; a plain read
// handle stays open from before the first check to the end, and its device number and the exclusive handle's must be
// the listed one. A refusal after a command has changed the disk says what was done. Image files with
// a partition table work for ext4 and vfat (their mkfs can write at an offset); other file systems on images need
// table "none".
export async function prepareLinux(target, opts, { exec = run, sh = runner({ exec }), stat = statSync, readdir = readdirSync, expectSerial = null, expectSize = null, openFile = openDefault, others = openFile === openDefault ? otherUsers : () => [], readFacts = readSystemFacts } = {}) {
  const isFile = stat(target, { throwIfNoEntry: false })?.isFile() === true;
  if (!isFile && !DISK_RE.test(target)) throw new RangeError('target: a whole-disk device or an image file');
  const size = isFile ? stat(target).size : null;
  const o = validateFormat('linux', opts, size);
  const tool = LINUX_FS[o.fs].tool, steps = [];
  try { await exec('which', [tool]); } catch { throw new Error(`${tool} is not installed (apt install ${{ ext4: 'e2fsprogs', xfs: 'xfsprogs', btrfs: 'btrfs-progs', f2fs: 'f2fs-tools', exfat: 'exfatprogs', ntfs: 'ntfs-3g', vfat: 'dosfstools' }[o.fs]})`); }
  const x = isFile ? exec : sh;
  let was = null, pin = null;
  const done = []; // what has already changed the disk
  // Right before a command that writes. Returns what was read; throws when the disk may not be written.
  const check = async (partition = null) => {
    if (isFile) return null;
    const handle = await claimDisk(target, openFile, others);
    try {
      const now = await lookAtDisk(target, { exec, readdir, readFacts, expectSerial, startedBlank: was?.blank === true });
      if (was === null && expectSize != null && now.size !== expectSize) throw new Error(`refusing: ${target} has size ${now.size}, not ${expectSize} (device names may have changed)`);
      if (was && (now.serial !== was.serial || now.size !== was.size || now.number !== was.number)) throw new Error(`refusing: ${target} is now serial ${now.serial}, size ${now.size}, device ${now.number}; it was ${was.serial}, ${was.size}, ${was.number}`);
      if (partition && !now.partitions.includes(partition)) throw new Error(`refusing: ${partition} is not listed as a partition of ${target}`);
      const other = await pin.differs(target, now.number, handle) ?? await pin.differs(target, now.number);
      if (other) throw new Error(`refusing: ${other}`);
      return now;
    } finally { await handle.close(); }
  };
  try {
    if (!isFile) {
      pin = await pinDevices([target], { openFile });
      was = await check();
      steps.push('checked: not mounted, no system mount, no swap');
      steps.push(`checked: serial ${was.serial}, no other disk with it, no holders`);
      steps.push(...was.warnings.map((w) => `warning: ${w}`));
    }
    const warnings = was?.warnings ?? [];
    await x('wipefs', ['-a', target]); steps.push('old signatures wiped (wipefs -a)'); done.push(steps.at(-1));
    let fsTarget = target, offsetBytes = 0, sizeBytes = 0;
    if (o.table !== 'none') {
      if (isFile && !['ext4', 'vfat'].includes(o.fs)) throw new Error('image files with a partition table: use ext4 or vfat, or table "none"');
      await check();
      await x('sfdisk', ['--quiet', '--wipe', 'always', '--wipe-partitions', 'always', target], { input: sfdiskScript(o) });
      steps.push(`${o.table} partition table, one partition from 1 MiB to the end`); done.push(steps.at(-1));
      if (isFile) {
        const pt = JSON.parse((await exec('sfdisk', ['-J', target])).stdout).partitiontable, p1 = pt.partitions[0];
        offsetBytes = p1.start * (pt.sectorsize ?? 512); sizeBytes = p1.size * (pt.sectorsize ?? 512);
      }
      else { try { await sh('partprobe', [target]); } catch { /* udev picks it up */ } try { await exec('udevadm', ['settle']); } catch { /* best effort */ } fsTarget = partitionPath(target); }
    }
    await check(fsTarget === target ? null : fsTarget);
    await x(tool, mkfsArgs(o, fsTarget, { offsetBytes, sizeBytes }));
    steps.push(`formatted ${o.fs}${o.label ? ` "${o.label}"` : ''}${o.unit ? `, ${o.unit} B units` : ''}${['ext4', 'xfs', 'btrfs', 'f2fs'].includes(o.fs) ? (o.discard ? ', device TRIMmed by mkfs' : ', no TRIM') : ''}`);
    return { ok: true, target, fsTarget, options: o, steps, ...(warnings.length ? { warnings } : {}) };
  } catch (e) {
    if (!done.length) throw e;
    throw new Error(`${String(e.message).replace(/\.$/, '')}. ${target} has already been changed: ${done.join('; ')}.`);
  } finally { await pin?.release(); }
}
