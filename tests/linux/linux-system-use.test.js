// Which disks count as used by the running system: recorded lsblk trees, fstab, cmdline and EFI variables. No device is opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import { discover } from '../../src/drives/devices.js';
import { checkTarget } from '../../src/linux/linux-overwrite.js';
import { bootEntryPartition, readSystemFacts, systemUse } from '../../src/linux/linux-system-use.js';

const node = (path, over = {}) => ({ path, kname: path, type: 'part', fstype: null, mountpoints: [null], uuid: null, label: null, partuuid: null, partlabel: null, 'maj:min': null, ...over });
const disk = (path, children = [], over = {}) => node(path, { type: 'disk', serial: path.slice(5).toUpperCase(), size: 1e12, ...(children.length ? { children } : {}), ...over });
const GUID = '01020304-0506-0708-090a-0b0c0d0e0f10';

// EFI_LOAD_OPTION behind the 4 attribute bytes of efivarfs, with one hard drive device path node.
// first: type, subtype and length of the node used instead of a hard drive node (default: a USB port).
function bootVariable({ kind = 2, hd = true, first = [3, 5, 6] } = {}) {
  const sig = Buffer.from('04030201060508070' + '90a0b0c0d0e0f10', 'hex');
  const hdNode = Buffer.alloc(42); hdNode[0] = 4; hdNode[1] = 1; hdNode.writeUInt16LE(42, 2); hdNode.writeUInt32LE(1, 4); sig.copy(hdNode, 24); hdNode[40] = 2; hdNode[41] = kind;
  const other = Buffer.alloc(first[2]); other[0] = first[0]; other[1] = first[1]; other.writeUInt16LE(first[2], 2);
  const end = Buffer.from([0x7f, 0xff, 4, 0]);
  const list = Buffer.concat([hd ? hdNode : other, end]), head = Buffer.alloc(10);
  head.writeUInt32LE(7, 0); head.writeUInt32LE(1, 4); head.writeUInt16LE(list.length, 8);
  return Buffer.concat([head, Buffer.from('Linux\0', 'utf16le'), list]);
}

const enoent = () => Object.assign(new Error('no'), { code: 'ENOENT' });
const denied = () => Object.assign(new Error('denied'), { code: 'EACCES' });
function facts({ fstab = '', cmdline = 'root=/dev/x ro', uefi = false, boot = bootVariable(), zfs = null, btrfs = null, fail = [] } = {}) {
  return () => readSystemFacts({
    sector: async () => Buffer.alloc(512),
    realpath: async (p) => (p === '/dev/disk/by-id/nvme-X-part1' ? '/dev/nvme1n1p1' : p),
    read: async (p) => {
      if (fail.includes(p.replace(/-8be4.*/, ''))) throw denied();
      if (p === '/etc/fstab') { if (fstab === null) throw enoent(); return fstab; }
      if (p === '/proc/cmdline') return cmdline;
      if (p.includes('/BootCurrent-')) return Buffer.from([6, 0, 0, 0, 3, 0]);
      if (p.includes('/Boot0003-')) return boot;
      throw enoent();
    },
    list: async (p) => {
      if (p === '/sys/firmware/efi') { if (!uefi) throw enoent(); return ['efivars']; }
      if (p === '/proc/spl/kstat/zfs') { if (!zfs) throw enoent(); return zfs; }
      if (p === '/sys/fs/btrfs') { if (!btrfs) throw enoent(); return btrfs; }
      throw enoent();
    },
  });
}

// Runs discover() over a fake lsblk and returns, per disk, the blockers an erase would get.
async function blockers(disks, options = {}) {
  const exec = async () => ({ stdout: JSON.stringify({ blockdevices: disks }) });
  const listed = await discover({ platform: 'linux', exec, readFacts: facts(options) });
  return Object.fromEntries(listed.map((d) => [d.path, { device: d, text: checkTarget(listed, d.serial).blockers.join(' ') }]));
}

const two = () => [
  disk('/dev/nvme0n1', [node('/dev/nvme0n1p1', { fstype: 'ext4', uuid: 'aaaa', mountpoints: ['/srv'] })]),
  disk('/dev/nvme1n1', [node('/dev/nvme1n1p1', { fstype: 'vfat', uuid: 'AB12-CD34', partuuid: GUID, label: 'ESP', partlabel: 'EFI system' })]),
];

test('a partition named in /etc/fstab for a system mount point marks its disk, mounted or not', async () => {
  for (const spec of ['UUID=ab12-cd34', `PARTUUID=${GUID.toUpperCase()}`, 'LABEL=ESP', 'PARTLABEL="EFI system"', '/dev/nvme1n1p1', '/dev/disk/by-uuid/AB12-CD34', '/dev/disk/by-partlabel/EFI\\x20system', '/dev/disk/by-id/nvme-X-part1']) {
    const got = await blockers(two(), { fstab: `# comment\n${spec.replace(' ', '\\040')} /boot/efi vfat defaults 0 1\n` });
    assert.match(got['/dev/nvme1n1'].text, /nvme1n1p1 is named in \/etc\/fstab for \/boot\/efi/, spec);
    assert.equal(got['/dev/nvme1n1'].device.system, true, spec);
  }
  for (const target of ['/', '/boot', '/efi', '/usr', '/var']) assert.match((await blockers(two(), { fstab: `UUID=AB12-CD34 ${target} ext4 defaults 0 1` }))['/dev/nvme1n1'].text, /named in \/etc\/fstab/, target);
  const data = await blockers(two(), { fstab: 'UUID=AB12-CD34 /data ext4 defaults 0 2\ntmpfs /tmp tmpfs rw 0 0\n//nas/s /var cifs x 0 0' });
  assert.equal(data['/dev/nvme1n1'].text, '', 'another mount point, a pseudo file system and a share mark nothing');
});

test('the resume device and the partition of the firmware boot entry mark their disk', async () => {
  const resume = await blockers(two(), { cmdline: 'ro resume=UUID=AB12-CD34 quiet' });
  assert.match(resume['/dev/nvme1n1'].text, /resume \(hibernation\) device/);
  const boot = await blockers(two(), { uefi: true });
  assert.match(boot['/dev/nvme1n1'].text, /nvme1n1p1 holds the boot entry/);
  assert.equal(boot['/dev/nvme1n1'].device.system, true);
});

test('the boot entry device path: GPT GUID byte order, MBR signature, and damaged data is not understood', () => {
  assert.deepEqual(bootEntryPartition(bootVariable()), { partUuid: GUID });
  assert.deepEqual(bootEntryPartition(bootVariable({ kind: 1 })), { partUuid: '01020304-01' });
  const whole = bootVariable();
  for (const bad of [whole.subarray(0, 20), Buffer.alloc(3), whole.subarray(0, whole.length - 10)]) assert.equal(bootEntryPartition(bad), null);
});

test('a source that cannot be read refuses disks that could hold a boot partition; an absent one does not', async () => {
  const blank = disk('/dev/nvme2n1');
  for (const [options, name] of [[{ fail: ['/etc/fstab'] }, /\/etc\/fstab could not be read/], [{ fail: ['/proc/cmdline'] }, /\/proc\/cmdline could not be read/], [{ uefi: true, fail: ['/sys/firmware/efi/efivars/BootCurrent'] }, /boot entry .* could not be read/]]) {
    const got = await blockers([...two(), blank], options);
    assert.match(got['/dev/nvme1n1'].text, name);
    assert.notEqual(got['/dev/nvme1n1'].device.system, true, 'not shown as the system disk');
    assert.equal(got['/dev/nvme2n1'].text, '', 'no partition and no signature');
  }
  assert.equal((await blockers(two(), { fstab: null }))['/dev/nvme1n1'].text, '', 'no fstab, no EFI, no resume=');
  const stale = await blockers([...two(), blank], { fstab: 'UUID=gone /boot ext4 defaults 0 1' });
  assert.match(stale['/dev/nvme1n1'].text, /fstab entry for \/boot matches no listed partition/);
  assert.equal(stale['/dev/nvme2n1'].text, '');
});

const member = (fstype, over = {}) => disk('/dev/nvme1n1', [node('/dev/nvme1n1p1', { fstype, ...over })]);

test('a ZFS member is refused while its pool is imported, and allowed once it is exported', async () => {
  const pool = member('zfs_member', { label: 'tank', uuid: '123' });
  assert.match((await blockers([pool], { zfs: ['tank', 'arcstats'] }))['/dev/nvme1n1'].text, /ZFS pool member signature and the pool tank is imported.*zpool export tank/);
  assert.equal((await blockers([pool], { zfs: ['rpool'] }))['/dev/nvme1n1'].text, '');
  assert.equal((await blockers([pool]))['/dev/nvme1n1'].text, '', 'ZFS is not loaded');
  assert.match((await blockers([member('zfs_member')], { zfs: [] }))['/dev/nvme1n1'].text, /pool name could not be read/);
});

test('a member of a btrfs file system that is mounted through another disk is refused', async () => {
  const root = disk('/dev/nvme0n1', [node('/dev/nvme0n1p2', { fstype: 'btrfs', uuid: 'f0f0', mountpoints: ['/'] })]);
  const second = member('btrfs', { uuid: 'f0f0' });
  assert.match((await blockers([root, second]))['/dev/nvme1n1'].text, /belongs to a file system that is mounted/);
  assert.match((await blockers([second], { btrfs: ['f0f0'] }))['/dev/nvme1n1'].text, /belongs to a file system that is mounted/);
  assert.equal((await blockers([second], { btrfs: ['features'] }))['/dev/nvme1n1'].text, '', 'an unmounted file system of its own');
  assert.match((await blockers([second, disk('/dev/nvme2n1', [node('/dev/nvme2n1p1', { fstype: 'btrfs', uuid: 'f0f0' })])], { fstab: '/dev/nvme2n1p1 /var btrfs x 0 0' }))['/dev/nvme1n1'].text, /named in \/etc\/fstab for \/var/, 'fstab names another member');
});

test('RAID, LVM, bcache and Ceph members are refused unless the system is shown not to use them', async () => {
  const running = disk('/dev/nvme0n1', [node('/dev/nvme0n1p1', { fstype: 'linux_raid_member', uuid: 'arr', children: [node('/dev/md0', { type: 'raid1', fstype: 'ext4', mountpoints: ['/'] })] })]);
  const dropped = member('linux_raid_member', { uuid: 'arr' });
  assert.match((await blockers([running, dropped]))['/dev/nvme1n1'].text, /its array is running.*mdadm --stop/);
  assert.equal((await blockers([dropped]))['/dev/nvme1n1'].text, '', 'the array is stopped');
  assert.match((await blockers([dropped], { fstab: 'UUID=gone /boot ext4 x 0 0' }))['/dev/nvme1n1'].text, /matches no listed partition/);
  assert.match((await blockers([member('linux_raid_member')]))['/dev/nvme1n1'].text, /array could not be identified/);
  const lvmRoot = disk('/dev/nvme0n1', [node('/dev/nvme0n1p3', { fstype: 'LVM2_member', uuid: 'pv0', children: [node('/dev/mapper/vg-root', { type: 'lvm', fstype: 'ext4', mountpoints: ['/'] })] })]);
  assert.match((await blockers([lvmRoot, member('LVM2_member', { uuid: 'pv1' })]))['/dev/nvme1n1'].text, /LVM physical volume signature.*wipefs|LVM physical volume signature.*vgchange/);
  assert.equal((await blockers([member('LVM2_member', { uuid: 'pv1' })]))['/dev/nvme1n1'].text, '', 'no LVM volume is active');
  for (const fs of ['bcache', 'ceph_bluestore', 'VMFS_volume_member']) assert.match((await blockers([member(fs)]))['/dev/nvme1n1'].text, /cannot be told\. If nothing uses it.*wipefs -a \/dev\/nvme1n1p1/, fs);
});

test('a logical volume named in fstab marks the disk under it', async () => {
  const lv = disk('/dev/nvme1n1', [node('/dev/nvme1n1p1', { fstype: 'LVM2_member', children: [node('/dev/mapper/vg-var', { type: 'lvm', kname: '/dev/dm-1', fstype: 'ext4', uuid: 'v1' })] })]);
  const got = await systemUse({ blockdevices: [lv] }, await facts({ fstab: '/dev/mapper/vg-var /var ext4 x 0 0' })());
  assert.match(got.get('/dev/nvme1n1').system.join(), /vg-var is named in \/etc\/fstab for \/var/);
});

test('a member of a firmware RAID set or another multi-disk format is refused: its use cannot be told', async () => {
  for (const fs of ['isw_raid_member', 'ddf_raid_member', 'nvidia_raid_member', 'LVM1_member', 'mpath_member', 'drbd', 'stratis', 'bcachefs']) {
    assert.match((await blockers([member(fs)]))['/dev/nvme1n1'].text, /cannot be told/, fs);
  }
});

test('a boot entry that names storage without a partition refuses disks that could hold the boot partition', async () => {
  const esp = 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b', linux = '0fc63daf-8483-4772-8e79-3d69d8477de4';
  const disks = () => [
    disk('/dev/nvme0n1', [node('/dev/nvme0n1p1', { fstype: 'vfat', parttype: esp })], { tran: 'nvme' }),
    disk('/dev/nvme1n1', [node('/dev/nvme1n1p1', { fstype: 'ext4', parttype: linux })], { tran: 'nvme' }),
    disk('/dev/sda', [node('/dev/sda1', { fstype: 'vfat', parttype: esp })], { tran: 'usb' }),
    disk('/dev/sdb', [], { tran: 'usb' }),
  ];
  const usb = await blockers(disks(), { uefi: true, boot: bootVariable({ hd: false }) });
  assert.match(usb['/dev/sda'].text, /boot entry names no partition/);
  assert.equal(usb['/dev/nvme0n1'].text, '', 'the entry says USB');
  assert.equal(usb['/dev/sdb'].text, '', 'nothing on it');
  const anywhere = await blockers(disks(), { uefi: true, boot: bootVariable({ hd: false, first: [1, 1, 6] }) });
  assert.match(anywhere['/dev/nvme0n1'].text, /boot entry names no partition/);
  assert.equal(anywhere['/dev/nvme1n1'].text, '', 'no EFI System Partition');
  const network = await blockers(disks(), { uefi: true, boot: bootVariable({ hd: false, first: [3, 0x0b, 37] }) });
  assert.equal(network['/dev/sda'].text + network['/dev/nvme0n1'].text, '');
});

test('/home and /boot/firmware are system mount points, mounted now or only named in fstab', async () => {
  for (const target of ['/home', '/boot/firmware']) {
    const got = await blockers(two(), { fstab: `UUID=AB12-CD34 ${target} vfat defaults 0 1` });
    assert.match(got['/dev/nvme1n1'].text, new RegExp(`named in /etc/fstab for ${target}\\. .*remove its line`), target);
    assert.equal(got['/dev/nvme1n1'].device.system, true, target);
  }
  const mounted = await blockers([disk('/dev/nvme1n1', [node('/dev/nvme1n1p1', { fstype: 'vfat', mountpoints: ['/boot/firmware'] })])]);
  assert.equal(mounted['/dev/nvme1n1'].device.boot, true);
});

test('a BIOS boot partition refuses its disk when the system was not started through UEFI', async () => {
  const bios = '21686148-6449-6e6f-744e-656564454649';
  const disks = () => [disk('/dev/nvme1n1', [node('/dev/nvme1n1p1', { parttype: bios.toUpperCase(), partuuid: 'ffff' })])];
  assert.match((await blockers(disks()))['/dev/nvme1n1'].text, /nvme1n1p1 is a BIOS boot partition and this system was not started through UEFI/);
  assert.equal((await blockers(disks(), { uefi: true }))['/dev/nvme1n1'].text, '');
});

test('the LVM refusal names a remedy for a disk outside the running volume group', async () => {
  const lvmRoot = disk('/dev/nvme0n1', [node('/dev/nvme0n1p3', { fstype: 'LVM2_member', children: [node('/dev/mapper/vg-root', { type: 'lvm', fstype: 'ext4', mountpoints: ['/'] })] })]);
  const text = (await blockers([lvmRoot, member('LVM2_member')]))['/dev/nvme1n1'].text;
  assert.match(text, /vgchange -an <group>/); assert.match(text, /wipefs -a \/dev\/nvme1n1p1/);
  assert.doesNotMatch(text, /vgreduce|vgchange -an\)/);
});

test('every refusal that rests on a setting says how to clear it', async () => {
  const text = async (options) => Object.values(await blockers(two(), options)).map((d) => d.text).join(' ');
  assert.match(await text({ fstab: 'UUID=AB12-CD34 /home ext4 defaults 0 1' }), /for \/home\. If that entry is no longer used, remove its line from \/etc\/fstab/);
  assert.match(await text({ fstab: 'UUID=gone /home ext4 defaults 0 1' }), /matches no listed partition.*remove its line from \/etc\/fstab/);
  assert.match(await text({ cmdline: 'ro resume=UUID=AB12-CD34 quiet' }), /resume \(hibernation\) device.*remove resume=/);
  assert.match(await text({ cmdline: 'ro resume=UUID=gone quiet' }), /resume= device.*remove resume=/);
  assert.match(await text({ fail: ['/etc/fstab'] }), /could not be read.*with sudo/);
});
