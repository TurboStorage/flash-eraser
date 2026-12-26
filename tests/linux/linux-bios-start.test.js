// Which disks the BIOS could have started the computer from: made-up sectors, recorded texts of real start codes. No device is opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import { biosStartDoubts, startCode } from '../../src/linux/linux-bios-start.js';
import { discover } from '../../src/drives/devices.js';
import { checkTarget } from '../../src/linux/linux-overwrite.js';
import { readSystemFacts } from '../../src/linux/linux-system-use.js';

// A first sector: code text, active partition's start, with the 55 AA mark unless mark is false.
function sector({ code = '', active = null, mark = true } = {}) {
  const b = Buffer.alloc(512);
  if (code) { b[0] = 0xeb; b[1] = 0x63; (Buffer.isBuffer(code) ? code : Buffer.from(code, 'latin1')).copy(b, Buffer.isBuffer(code) ? 0 : 0x180 - 200); }
  if (active !== null) { b[446] = 0x80; b[450] = 0x83; b.writeUInt32LE(active, 454); }
  if (mark) b.writeUInt16LE(0xaa55, 510);
  return b;
}
const GRUB = 'GRUB \0Geom\0Hard Disk\0Read\0 Error\r\n';
const WINDOWS_MBR = 'Invalid partition table\0Error loading operating system\0Missing operating system';
const disk = (path, over = {}) => ({ path, kname: path, type: 'disk', size: 1e12, serial: path.slice(5).toUpperCase(), 'log-sec': 512, mountpoints: [null], fstype: null, ...over });
const eacces = () => Object.assign(new Error('denied'), { code: 'EACCES' });
const doubts = (sectors) => biosStartDoubts(Object.keys(sectors).map((p) => disk(p)), {
  read: async (p, at = 0) => { const s = sectors[p]; const one = Array.isArray(s) ? (at === 0 ? s[0] : at === 2048 * 512 ? s[1] : null) : s; if (!Buffer.isBuffer(one)) throw one ?? new Error('wrong place'); return one; },
});

test('start code is told apart by its marks', () => {
  assert.equal(startCode(sector()), 'none');
  assert.equal(startCode(sector({ code: GRUB, mark: false })), 'none');
  assert.equal(startCode(sector({ code: GRUB })), 'GRUB');
  assert.equal(startCode(sector({ code: 'LILO' })), 'LILO');
  assert.equal(startCode(sector({ code: 'EXTLINUX' })), 'Syslinux');
  assert.equal(startCode(sector({ code: WINDOWS_MBR })), 'passes-on');
  assert.equal(startCode(sector({ code: Buffer.from('fab800108ed0bc00b0b80000', 'hex') })), 'passes-on');
  assert.equal(startCode(sector({ code: 'BOOTMGR is missing' })), 'Windows');
  assert.equal(startCode(sector({ code: 'something else' })), 'unknown');
});

test('a disk with a loader, with code of an unknown kind, or whose first sector is not read is not cleared', async () => {
  const got = await doubts({ '/dev/sda': sector({ code: GRUB }), '/dev/sdb': sector(), '/dev/sdc': sector({ code: 'own code' }), '/dev/sdd': eacces(), '/dev/sde': new Error('EIO'), '/dev/sdf': sector({ code: WINDOWS_MBR }) });
  assert.deepEqual([...got.keys()], ['/dev/sda', '/dev/sdc', '/dev/sdd', '/dev/sde']);
  assert.match(got.get('/dev/sda'), /start code of GRUB.*UEFI.*first 440 bytes/); assert.match(got.get('/dev/sdc'), /unknown kind/);
  assert.match(got.get('/dev/sdd'), /could not be read.*sudo/); assert.match(got.get('/dev/sde'), /could not be read.*through UEFI/);
});

test('code that goes on to the active partition counts by what that partition starts', async () => {
  const mbr = sector({ code: WINDOWS_MBR, active: 2048 });
  const got = await doubts({ '/dev/sda': [mbr, sector({ code: GRUB })], '/dev/sdb': [mbr, sector({ code: 'BOOTMGR is missing' })], '/dev/sdc': [mbr, sector()], '/dev/sdd': [mbr, new Error('EIO')], '/dev/sde': [mbr, sector({ code: 'own code' })] });
  assert.deepEqual([...got.keys()], ['/dev/sda', '/dev/sdb', '/dev/sdd', '/dev/sde']);
  assert.match(got.get('/dev/sda'), /active partition with the start code of GRUB/);
});

test('floppy and memory disks and empty card readers are not asked', async () => {
  let asked = 0;
  const got = await biosStartDoubts([disk('/dev/fd0'), disk('/dev/zram0'), disk('/dev/sdx', { size: 0 })], { read: async () => { asked++; throw new Error('no'); } });
  assert.equal(got.size, 0); assert.equal(asked, 0);
});

test('an erase of the disk that holds GRUB is refused on a BIOS system, and not on one started through UEFI', async () => {
  const enoent = () => Object.assign(new Error('no'), { code: 'ENOENT' });
  // EFI_LOAD_OPTION behind 4 attribute bytes: active, 8 bytes of device path, no name, a MAC address node and the end node.
  const NETWORK_ENTRY = Buffer.from([7, 0, 0, 0, 1, 0, 0, 0, 8, 0, 0, 0, 3, 11, 4, 0, 0x7f, 0xff, 4, 0]);
  const data = disk('/dev/sdb', { tran: 'sata', pttype: 'dos', children: [disk('/dev/sdb1', { type: 'part', fstype: 'ext4', uuid: 'bbbb', serial: null })] });
  const blockers = async (uefi, noEntry = false) => {
    const facts = () => readSystemFacts({
      read: async (p) => { if (uefi && !noEntry && p.includes('/BootCurrent-')) return Buffer.from([6, 0, 0, 0, 1, 0]); if (uefi && p.includes('/Boot0001-')) return NETWORK_ENTRY; if (p === '/etc/fstab') return ''; if (p === '/proc/cmdline') return 'ro'; throw enoent(); },
      list: async (p) => { if (p === '/sys/firmware/efi' && uefi) return ['efivars']; throw enoent(); },
      sector: async () => sector({ code: GRUB }),
    });
    const listed = await discover({ platform: 'linux', exec: async () => ({ stdout: JSON.stringify({ blockdevices: [data] }) }), readFacts: facts });
    return checkTarget(listed, 'SDB').blockers.join(' ');
  };
  assert.match(await blockers(false), /start code of GRUB/);
  assert.doesNotMatch(await blockers(true), /GRUB/);
  assert.match(await blockers(true, true), /start code of GRUB/, 'how the computer was started could not be read');
});
