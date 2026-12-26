// Linux target preparation checks (read only). Before an erase, the namespace must not be
// in use by anything: mounts, swap, device-mapper (LVM, LUKS), md RAID, or a ZFS pool.
//
// Two layers:
//   1. linuxInUse(device): from the inventory (lsblk descendants, sysfs holders/slaves,
//      per-partition swap; whole-disk swap is already a planner blocker). Positive findings block; unreadable holder lists are unknown, never "free".
//   2. linuxExclusiveOpen(path): opens the block device with O_EXCL (no O_CREAT). On Linux
//      this claims the device exclusively and fails with EBUSY while anything else holds it
//      (a mounted partition, md, dm, an imported ZFS pool, or another exclusive opener).
//      A program that opened the disk plainly, such as a virtual PC with the raw disk, holds no claim and is not
//      refused by the kernel; linux-other-users.js looks for those while the claim is held.
//      It reads and writes nothing. Needs root; without root the answer is unknown. The
//      executor must repeat it and keep the handle open while the command runs.
//      Kernel: block/bdev.c bd_may_claim(); claiming a partition marks the whole disk, so an
//      exclusive open of the whole namespace fails while any partition is mounted (checked
//      against torvalds/linux master, 2026-11-21).

import { open, constants } from 'node:fs/promises';
import { openAlone, otherUsers } from '../linux/linux-other-users.js';

// Filesystem signatures that mean "member of something bigger"; the something may or may
// not be assembled right now, so these warn rather than block.
export const MEMBER_SIGNATURES = Object.freeze({
  linux_raid_member: 'md RAID member', LVM2_member: 'LVM physical volume', crypto_LUKS: 'LUKS encrypted volume',
  zfs_member: 'ZFS pool member', bcache: 'bcache device', ceph_bluestore: 'Ceph OSD', VMFS_volume_member: 'VMware VMFS member',
});
// lsblk types that only exist while a stacked device is active on top of this disk.
const ACTIVE_STACK = /^(lvm|crypt|dm|mpath|raid\d*|md|linear|multipath)$/i;

export function linuxInUse(device) {
  const blockers = [], warnings = [];
  const volumes = Array.isArray(device?.volumes) ? device.volumes : [];
  blockers.push(...(device?.systemUse?.system ?? []), ...(device?.systemUse?.doubts ?? []));
  const nodes = [{ path: device?.path, topology: device?.topology ?? null }, ...volumes];
  for (const v of volumes) {
    const mounts = (v.mountpoints || []).filter(m => m !== '[SWAP]');
    if (mounts.length) blockers.push(`Unmount first: ${v.path} on ${mounts.join(', ')}.`);
    if ((v.mountpoints || []).includes('[SWAP]')) blockers.push(`Swap is active on ${v.path}; run swapoff first.`);
    if (ACTIVE_STACK.test(v.type || '')) blockers.push(`${v.path} (${v.type}) is active on top of this disk; deactivate it first (vgchange -an, cryptsetup close, mdadm --stop).`);
    const sig = MEMBER_SIGNATURES[v.filesystem];
    if (sig) warnings.push(`${v.path} carries a ${sig} signature. If it belongs to an array or pool assembled now or on another machine, the erase destroys that member.`);
  }
  const held = nodes.filter(n => n.topology?.holders?.length);
  for (const n of held) blockers.push(`${n.path} is held by ${n.topology.holders.join(', ')} (device-mapper or md); stop it first.`);
  const unknown = nodes.filter(n => n.path && (!n.topology || !Array.isArray(n.topology.holders)));
  if (unknown.length) warnings.push(`Holder list not readable for ${unknown.map(n => n.path).join(', ')}; use by LVM, LUKS or md cannot be ruled out from the inventory.`);
  return { blockers, warnings };
}

// Returns { exclusive: true | false | null, reason }. Nothing is read or written.
export async function linuxExclusiveOpen(path, { openFile = open, others = openFile === open ? otherUsers : () => [] } = {}) {
  if (typeof path !== 'string' || !/^\/dev\/nvme\d+n\d+$/.test(path)) return { exclusive: null, reason: 'not an NVMe namespace path' };
  let h;
  try {
    h = await openAlone(path, () => openFile(path, constants.O_RDONLY | constants.O_EXCL), others);
    return { exclusive: true, reason: 'no other user holds the device right now' };
  } catch (e) {
    if (e.by) return { exclusive: false, reason: `it is open in ${e.by}` };
    if (e.code === 'EBUSY') return { exclusive: false, reason: 'the kernel reports the device busy (mounted, held by dm/md/ZFS, or opened exclusively elsewhere)' };
    if (e.code === 'EACCES' || e.code === 'EPERM') return { exclusive: null, reason: 'needs root' };
    return { exclusive: null, reason: `${e.code || 'error'}: ${String(e.message).split('\n')[0]}` };
  } finally { await h?.close?.(); }
}
