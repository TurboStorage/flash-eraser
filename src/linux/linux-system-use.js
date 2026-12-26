// Which listed disks the running Linux system uses beyond what is mounted now, and which cannot be cleared of it.
// Read only: /etc/fstab, /proc/cmdline, the EFI variables of the boot entry, the imported ZFS pools and the mounted
// btrfs file systems. All references are resolved against lsblk's own data. On a computer started through BIOS also the
// first sector of each disk (linux-bios-start.js).
//
// Per disk: system (the disk holds a partition the system boots or runs from) and doubts (a pool or array member, or a
// source that could not be read, so use by the system cannot be ruled out). Both refuse a change to the disk.
// A source that does not exist by design (no fstab, no EFI on a BIOS system, no resume=, ZFS or btrfs not loaded)
// is not unreadable.

import { readFile, readdir, realpath as realpathDefault } from 'node:fs/promises';
import { systemNotice, BOOT_ENTRIES_UNREAD } from '../drives/system-partitions.js';
import { biosStartDoubts, readSector } from './linux-bios-start.js';

export const LSBLK_COLUMNS = 'PATH,KNAME,TYPE,MODEL,SERIAL,WWN,REV,MAJ:MIN,SIZE,TRAN,ROTA,LOG-SEC,PHY-SEC,RO,FSTYPE,MOUNTPOINTS,UUID,LABEL,PARTUUID,PARTLABEL,PARTTYPE,PARTFLAGS,PTTYPE';
// Where the system's own file systems are mounted: the /etc/fstab entries that mark a disk, and the mounts that refuse
// one. BOOT_MOUNTS are the ones that hold what the system starts from.
export const BOOT_MOUNTS = Object.freeze(['/boot', '/boot/efi', '/boot/firmware', '/efi']);
export const SYSTEM_MOUNT_POINTS = Object.freeze(['/', ...BOOT_MOUNTS, '/home', '/usr', '/var']);
const BIOS_BOOT = '21686148-6449-6e6f-744e-656564454649'; // GPT partition type: BIOS boot (where GRUB keeps its core)
const EFI_GLOBAL = '8be4df61-93ca-11d2-aa0d-00e098032b8c'; // EFI global variable GUID (UEFI 2.10, 3.3)
const EFI_VARS = '/sys/firmware/efi/efivars';
const ESP = ['c12a7328-f81f-11d2-ba4b-00a0c93ec93b', '0xef']; // EFI System Partition type: GPT GUID, MBR id
// Messaging device path subtypes (UEFI 2.10, 10.3.4) that say what a disk is attached by, as lsblk TRAN names it.
const TRANSPORT = { 0x01: ['sata', 'ata'], 0x02: ['sas', 'spi', 'scsi', 'fc', 'iscsi'], 0x05: ['usb'], 0x0f: ['usb'], 0x10: ['usb'], 0x12: ['sata', 'ata'], 0x17: ['nvme'], 0x1a: ['mmc'], 0x1d: ['mmc'] };
const NETWORK = new Set([0x0b, 0x0c, 0x0d, 0x18]); // MAC, IPv4, IPv6, URI

// The device path's hard drive node (UEFI 2.10, 10.3.5.1: type 4, subtype 1, 42 bytes: partition number at 4, start at
// 8, size at 16, signature at 24, format at 40, signature type at 41). The variable starts with 4 attribute bytes, then
// EFI_LOAD_OPTION: attributes (4), device path length (2), description (UTF-16, NUL ended), device path.
// Returns { partUuid } for a partition; { partUuid: null } for a network or firmware volume entry; with unnamed (the
// TRAN values it can be, empty when the path does not say) for storage named without a partition; null when the
// variable cannot be understood.
export function bootEntryPartition(variable) {
  if (!Buffer.isBuffer(variable) || variable.length < 12) return null;
  const length = variable.readUInt16LE(8);
  let at = 10;
  while (at + 1 < variable.length && variable.readUInt16LE(at) !== 0) at += 2;
  at += 2;
  const end = at + length;
  if (end > variable.length) return null;
  let elsewhere = false, transports = [];
  while (at + 4 <= end) {
    const type = variable[at], sub = variable[at + 1], size = variable.readUInt16LE(at + 2);
    if (size < 4 || at + size > end) return null;
    if (type === 0x7f && sub === 0xff) break;
    if (type === 4 && sub === 1) {
      if (size < 42) return null;
      const sig = variable.subarray(at + 24, at + 40), kind = variable[at + 41];
      const hex = (b) => b.toString('hex');
      const le = (from, n) => hex(Buffer.from(sig.subarray(from, from + n)).reverse());
      if (kind === 2) return { partUuid: `${le(0, 4)}-${le(4, 2)}-${le(6, 2)}-${hex(sig.subarray(8, 10))}-${hex(sig.subarray(10, 16))}` };
      if (kind === 1) return { partUuid: `${le(0, 4)}-${variable.readUInt32LE(at + 4).toString(16).padStart(2, '0')}` }; // MBR, as lsblk writes it
      return null;
    }
    if ((type === 3 && NETWORK.has(sub)) || (type === 4 && (sub === 6 || sub === 7))) elsewhere = true;
    else if (type === 3 && TRANSPORT[sub]) transports = TRANSPORT[sub];
    at += size;
  }
  return elsewhere ? { partUuid: null } : { partUuid: null, unnamed: transports };
}

// The names of the active entries in the firmware's boot order that point to a partition: { partUuid, description }.
// Returns { entries, unread }; unread when the order or an entry it names could not be read or understood. A variable that
// does not exist is not unread. Nothing is written.
async function orderedEntries(read) {
  const entries = [];
  let order, unread = false;
  try { order = await read(`${EFI_VARS}/BootOrder-${EFI_GLOBAL}`); } catch (e) { return { entries, unread: !absent(e) }; }
  for (let at = 4; at + 1 < order.length; at += 2) {
    try {
      const variable = await read(`${EFI_VARS}/Boot${order.readUInt16LE(at).toString(16).toUpperCase().padStart(4, '0')}-${EFI_GLOBAL}`);
      const named = bootEntryPartition(variable);
      if (!named) { unread = true; continue; }
      const { partUuid } = named;
      if (!partUuid || !(variable.readUInt32LE(4) & 1)) continue; // LOAD_OPTION_ACTIVE
      let end = 10;
      while (end + 1 < variable.length && variable.readUInt16LE(end) !== 0) end += 2;
      const description = variable.toString('utf16le', 10, end).replace(/[\p{Cc}\p{Cf}]/gu, '').trim().slice(0, 120);
      entries.push({ partUuid, description: description || 'no description' });
    } catch (e) { if (!absent(e)) unread = true; }
  }
  return { entries, unread };
}

const absent = (e) => e?.code === 'ENOENT';
async function source(read) {
  try { return { state: 'read', value: await read() }; }
  catch (e) { return { state: absent(e) ? 'absent' : 'unreadable' }; }
}

export async function readSystemFacts({ read = readFile, list = readdir, realpath = realpathDefault, sector = readSector } = {}) {
  const fstab = await source(() => read('/etc/fstab', 'utf8'));
  let cmdline = await source(() => read('/proc/cmdline', 'utf8'));
  if (cmdline.state === 'absent') cmdline = { state: 'unreadable' }; // every Linux system has it
  let efi = await source(() => list('/sys/firmware/efi'));
  if (efi.state === 'absent') efi = { state: 'bios' };
  else if (efi.state === 'read') {
    try {
      const current = await read(`${EFI_VARS}/BootCurrent-${EFI_GLOBAL}`);
      const number = current.readUInt16LE(4).toString(16).toUpperCase().padStart(4, '0');
      const entry = bootEntryPartition(await read(`${EFI_VARS}/Boot${number}-${EFI_GLOBAL}`));
      efi = entry ? { state: 'read', ...entry } : { state: 'unreadable' };
    } catch { efi = { state: 'unreadable' }; }
  }
  // Null: the list could not be read. Empty: the module is not loaded, so nothing is imported or mounted.
  const names = async (dir) => { const r = await source(() => list(dir)); return r.state === 'read' ? r.value : r.state === 'absent' ? [] : null; };
  const boot = efi.state === 'bios' ? { entries: [], unread: false } : await orderedEntries(read);
  return { fstab, cmdline, efi, sector, bootEntries: boot.entries, bootEntriesUnread: boot.unread || efi.state === 'unreadable', zfsPools: await names('/proc/spl/kstat/zfs'), btrfs: await names('/sys/fs/btrfs'), realpath };
}

const lower = (s) => String(s ?? '').toLowerCase();
const unescapeFstab = (s) => s.replace(/\\([0-7]{3})/g, (_, n) => String.fromCharCode(parseInt(n, 8)));
const unescapeUdev = (s) => s.replace(/\\x([0-9a-f]{2})/gi, (_, n) => String.fromCharCode(parseInt(n, 16)));
const BY = { uuid: 'UUID', partuuid: 'PARTUUID', label: 'LABEL', partlabel: 'PARTLABEL' };

// The lsblk nodes a device reference names, or null when the reference is not to a block device (a network share, a
// pseudo file system, a bind mount source, a ZFS dataset).
async function named(spec, nodes, realpath) {
  let text = spec.replace(/["']/g, '');
  const by = /^\/dev\/disk\/by-(uuid|partuuid|label|partlabel)\/(.+)$/.exec(text);
  if (by) text = `${BY[by[1]]}=${unescapeUdev(by[2])}`;
  const tag = /^(UUID|PARTUUID|LABEL|PARTLABEL)=(.*)$/i.exec(text);
  if (tag) {
    const key = tag[1].toLowerCase(), exact = key.endsWith('label');
    return nodes.filter((n) => n[key] != null && (exact ? n[key] === tag[2] : lower(n[key]) === lower(tag[2])));
  }
  if (/^\d+:\d+$/.test(text)) return nodes.filter((n) => n['maj:min'] === text);
  if (!text.startsWith('/dev/')) return null;
  let real = text;
  try { real = await realpath(text); } catch { /* the name as written */ }
  // lsblk gives the kernel name with or without /dev/, depending on --paths.
  const kernel = (n) => (n.kname && !n.kname.startsWith('/') ? `/dev/${n.kname}` : n.kname);
  return nodes.filter((n) => [n.path, kernel(n)].some((p) => p && (p === text || p === real)));
}

// The blkid types that mean a disk or partition is part of something larger.
const POOLS = {
  zfs_member: 'ZFS pool member', linux_raid_member: 'md RAID member', LVM2_member: 'LVM physical volume', LVM1_member: 'LVM physical volume',
  bcache: 'bcache device', bcachefs: 'bcachefs member', ceph_bluestore: 'Ceph OSD', VMFS_volume_member: 'VMware VMFS member', btrfs: 'btrfs file system',
  mpath_member: 'multipath member', drbd: 'DRBD device', drbdmanage_control_volume: 'DRBD control volume', stratis: 'Stratis pool member',
};
// Firmware and controller RAID sets (isw, ddf, nvidia, promise and others) end in _raid_member.
const poolKind = (type) => POOLS[type] ?? (/_raid_member$/.test(type ?? '') ? 'RAID set member' : null);

// lsblk: the parsed output for every disk (LSBLK_COLUMNS, --tree). Returns Map(disk path -> { system, doubts,
// sources }); sources are the doubts that come from what the system's own settings say, not from a signature on the disk.
export async function systemUse(lsblk, facts) {
  const disks = (lsblk?.blockdevices ?? []).filter((d) => d.type === 'disk');
  const flat = (node) => [node, ...(node.children ?? []).flatMap(flat)];
  const trees = disks.map((disk) => ({ disk, nodes: flat(disk) }));
  const nodes = trees.flatMap((t) => t.nodes);
  const out = new Map(disks.map((d) => [d.path, { system: [], doubts: [], sources: [] }]));
  const realpath = facts.realpath ?? realpathDefault;
  const mounted = new Set(nodes.flatMap((n) => (n.mountpoints ?? []).filter(Boolean)));
  const referenced = new Set();
  let unresolved = null;

  // A btrfs file system over several partitions shares one UUID: naming one names all.
  const members = (found) => [...new Set(found.flatMap((n) => (n.fstype === 'btrfs' && n.uuid ? nodes.filter((o) => o.uuid === n.uuid) : [n])))];
  function mark(found, reason) {
    for (const node of members(found)) {
      referenced.add(node);
      for (const t of trees) if (t.nodes.includes(node)) out.get(t.disk.path).system.push(reason(node.path));
    }
  }

  if (facts.fstab.state === 'read') {
    for (const line of String(facts.fstab.value).split('\n')) {
      const [spec, rawTarget] = line.trim().split(/\s+/);
      if (!spec || spec.startsWith('#') || !rawTarget) continue;
      const target = unescapeFstab(rawTarget).replace(/(.)\/+$/, '$1');
      const found = await named(unescapeFstab(spec), nodes, realpath);
      if (!found) continue;
      if (!SYSTEM_MOUNT_POINTS.includes(target)) { for (const n of members(found)) referenced.add(n); continue; }
      mark(found, (p) => `${p} is named in /etc/fstab for ${target}. If that entry is no longer used, remove its line from /etc/fstab and refresh the drive list.`);
      if (!found.length && !mounted.has(target)) unresolved ??= `The /etc/fstab entry for ${target} matches no listed partition, so it cannot be ruled out that it is on this disk. If that entry is no longer used, remove its line from /etc/fstab and refresh the drive list.`;
    }
  }
  if (facts.cmdline.state === 'read') {
    const resume = /(?:^|\s)resume=(\S+)/.exec(String(facts.cmdline.value))?.[1];
    const found = resume ? await named(resume, nodes, realpath) : null;
    if (found) {
      mark(found, (p) => `${p} is the resume (hibernation) device on the kernel command line. If it is no longer used, remove resume= from the boot settings and restart.`);
      if (!found.length) unresolved ??= 'The resume= device on the kernel command line matches no listed partition, so it cannot be ruled out that it is on this disk. If it is no longer used, remove resume= from the boot settings and restart.';
    }
  }
  let bootUnmatched = false;
  if (facts.efi.state === 'read' && facts.efi.partUuid) {
    const found = nodes.filter((n) => lower(n.partuuid) === facts.efi.partUuid);
    mark(found, (p) => `${p} holds the boot entry the firmware started this system from.`);
    bootUnmatched = !found.length;
  }

  const unreadable = [
    facts.fstab.state === 'unreadable' ? '/etc/fstab' : null,
    facts.cmdline.state === 'unreadable' ? '/proc/cmdline' : null,
    facts.efi.state === 'unreadable' ? "the firmware's boot entry (/sys/firmware/efi/efivars)" : null,
  ].filter(Boolean);
  const lvmActive = nodes.some((n) => n.type === 'lvm');

  const biosStart = facts.efi.state !== 'read' ? await biosStartDoubts(disks, { read: facts.sector }) : new Map();

  for (const t of trees) {
    const mine = out.get(t.disk.path);
    if (biosStart.has(t.disk.path)) mine.doubts.push(biosStart.get(t.disk.path));
    // A disk with no partition and no signature cannot hold a boot or system partition.
    if (t.nodes.length === 1 && !t.disk.fstype) continue;
    const fromSource = (why) => { mine.doubts.push(why); mine.sources.push(why); };
    if (unreadable.length) fromSource(`${unreadable.join(' and ')} could not be read, so it cannot be ruled out that the system boots or runs from this disk. Start Flash Eraser with sudo.`);
    if (unresolved) fromSource(unresolved);
    // The firmware started from storage it does not name by partition: any disk that could hold the boot partition.
    const unnamed = facts.efi.state === 'read' ? facts.efi.unnamed : null;
    if (unnamed && (!unnamed.length || !t.disk.tran || unnamed.includes(t.disk.tran))
      && (t.disk.fstype === 'vfat' || t.nodes.some((n) => n.type === 'part' && (!n.parttype || ESP.includes(lower(n.parttype)))))) {
      fromSource("The firmware's boot entry names no partition, so it cannot be ruled out that the system started from this disk. To erase this disk, start the computer from a Linux live USB stick.");
    }
    if (bootUnmatched && t.nodes.some((n) => n.type === 'part' && !n.partuuid)) fromSource("The partition of the firmware's boot entry matches no listed partition, and this disk has partitions without a readable identifier. To erase this disk, start the computer from a Linux live USB stick.");
    // Started through BIOS, the firmware may run this disk's boot code, which lsblk does not show.
    if (facts.efi.state === 'bios') {
      for (const n of t.nodes.filter((x) => lower(x.parttype) === BIOS_BOOT)) {
        mine.doubts.push(`${n.path} is a BIOS boot partition and this system was not started through UEFI, so it cannot be ruled out that it starts from it. If it belongs to another system and is not needed, delete that partition first.`);
      }
    }
    for (const node of t.nodes) {
      const kind = poolKind(node.fstype);
      if (!kind) continue;
      const doubt = (why, clear) => mine.doubts.push(`${node.path} carries a ${kind} signature and ${why}. ${clear}`);
      const wipe = `If nothing uses it, remove the signature (wipefs -a ${node.path}).`;
      const same = node.uuid ? nodes.filter((n) => n.uuid === node.uuid) : [node];
      const atStartup = referenced.has(node) || same.some((n) => referenced.has(n));
      const isMounted = (n) => (n.mountpoints ?? []).some(Boolean);
      if (node.fstype === 'zfs_member') {
        const exportIt = `Export the pool (zpool export ${node.label ?? '<pool>'}).`;
        if (!node.label) doubt('its pool name could not be read', wipe);
        else if (facts.zfsPools === null) doubt('the list of imported pools could not be read', wipe);
        else if (facts.zfsPools.includes(node.label)) doubt(`the pool ${node.label} is imported on this system`, exportIt);
        else if (atStartup) doubt('this system names it at startup', wipe);
      } else if (node.fstype === 'btrfs') {
        if (!node.uuid) doubt('its file system could not be identified', wipe);
        else if (isMounted(node)) continue; // refused as mounted
        else if (same.some(isMounted) || facts.btrfs?.includes(node.uuid)) doubt('belongs to a file system that is mounted on this system', 'Unmount that file system.');
        else if (facts.btrfs === null) doubt('the list of mounted btrfs file systems could not be read', wipe);
      } else if (node.fstype === 'linux_raid_member') {
        if (!node.uuid) doubt('its array could not be identified', wipe);
        else if (same.some((n) => (n.children ?? []).some((c) => /^(raid\d*|md|linear|multipath)$/i.test(c.type)))) doubt('its array is running on this system', 'Stop the array (mdadm --stop).');
        else if (atStartup) doubt('this system names it at startup', wipe);
      } else if (node.fstype === 'LVM2_member') {
        // lsblk does not tell which volume group a physical volume belongs to.
        if (lvmActive) doubt('this system has active LVM volumes, one of whose groups it may belong to', `If it is not in the running system\'s volume group (pvs names the group) and its data is not needed: deactivate its own group by name if it is active (vgchange -an <group>), then remove the signature (wipefs -a ${node.path}).`);
      } else doubt('whether this system uses it cannot be told', wipe);
    }
  }
  for (const v of out.values()) { v.system = [...new Set(v.system)]; v.doubts = [...new Set(v.doubts)]; }
  return out;
}

// A partition type as lsblk reports it: a GPT type GUID, an MBR number, or null when it was not read.
function partitionType(node) {
  if (!node.parttype) return null;
  return /^0x[0-9a-f]+$/i.test(node.parttype) ? Number(node.parttype) : lower(node.parttype);
}

// What the disk's partitions and the boot order say about a system installed on it, for the notice shown before an
// erase (system-partitions.js). It refuses nothing.
export function diskNotice(disk, facts) {
  const unread = facts.bootEntriesUnread ? [BOOT_ENTRIES_UNREAD] : [];
  if (!disk) return systemNotice(null, [], unread);
  const partitions = (disk.children ?? []).filter((n) => n.type === 'part');
  const described = partitions.map((n) => ({ name: n.path, type: partitionType(n), active: n.pttype === 'dos' && Number(n.partflags) === 0x80, labels: [n.label, n.partlabel] }));
  const entries = (facts.bootEntries ?? []).filter((e) => partitions.some((n) => lower(n.partuuid) === e.partUuid)).map((e) => e.description);
  return systemNotice(described, entries, unread);
}

// Adds what systemUse found to the inventory entries of normalizeLinux, and each disk's systemNotice.
export async function markSystemUse(devices, lsblk, facts) {
  const found = await systemUse(lsblk, facts);
  return devices.map((d) => {
    const use = found.get(d.path), listed = { ...d, systemNotice: diskNotice((lsblk?.blockdevices ?? []).find((x) => x.path === d.path), facts) };
    if (!use || (!use.system.length && !use.doubts.length)) return listed;
    return { ...listed, ...(use.system.length ? { system: true } : {}), systemUse: use };
  });
}
