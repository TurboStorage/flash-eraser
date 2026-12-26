// Who else has a disk open: /proc, /sys and configfs are made up here, nothing is opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import { openAlone, otherUsers } from '../../src/linux/linux-other-users.js';

const DISK = (8 << 8) + 16, PART = DISK + 1, OTHER = 8 << 8; // sdb, sdb1, sda
const CHAR = { sg: (21 << 8) + 1, otherSg: 21 << 8 }; // /dev/sg1 of sdb, /dev/sg0 of sda
const NODES = { '/dev/sdb': DISK, '/dev/sdb1': PART, '/dev/sda': OTHER, '/dev/disk/by-id/the-disk': DISK, '/srv/x.img': null };

// processes: { pid: { comm, parent, files: [device number | null for a plain file | 'gone'] } | 'secret' }
function system({ processes = {}, loops = {}, shares = {}, without = [], denied = [] } = {}) {
  const texts = { '/sys/dev/block/8:16/sdb1/dev': '8:17\n', '/sys/dev/block/8:16/sdb1/partition': '1\n', '/sys/dev/block/8:16/device/dev': '8:0\n',
    '/sys/dev/block/8:16/uevent': 'MAJOR=8\nMINOR=16\nDEVNAME=sdb\nDEVTYPE=disk\n', '/sys/dev/block/8:16/device/scsi_generic/sg1/dev': '21:1\n' };
  const folders = { '/sys/dev/block/8:16/device/scsi_generic': ['sg1'], '/sys/dev/block/8:16': ['sdb1', 'dev', 'device', 'queue'], '/sys/block': ['sda', 'sdb', ...Object.keys(loops)], '/proc': ['self', 'meminfo', ...Object.keys(processes)] };
  for (const [name, file] of Object.entries(loops)) texts[`/sys/block/${name}/loop/backing_file`] = `${file}\n`;
  const top = '/sys/kernel/config/nvmet/subsystems';
  if (Object.keys(shares).length) folders[top] = Object.keys(shares);
  for (const [name, { path, on }] of Object.entries(shares)) {
    folders[`${top}/${name}/namespaces`] = ['1'];
    texts[`${top}/${name}/namespaces/1/device_path`] = path; texts[`${top}/${name}/namespaces/1/enable`] = on ? '1' : '0';
  }
  for (const p of without) { delete texts[p]; delete folders[p]; }
  const fail = (code) => { throw Object.assign(new Error(code), { code }); };
  for (const [pid, p] of Object.entries(processes)) {
    if (p === 'secret') continue;
    texts[`/proc/${pid}/comm`] = `${p.comm}\n`; texts[`/proc/${pid}/stat`] = `${pid} (${p.comm}) S ${p.parent ?? 1} 1 1 0\n`;
    folders[`/proc/${pid}/fd`] = (p.files ?? []).map((_, i) => String(i));
  }
  return {
    readFileSync: (p) => (denied.includes(p) ? fail('EACCES') : null) ?? texts[p] ?? fail('ENOENT'),
    readdirSync: (p) => (denied.includes(p) ? fail('EACCES') : null) ?? (processes[/^\/proc\/(\d+)\/fd$/.exec(p)?.[1]] === 'secret' ? fail('EACCES') : folders[p] ?? fail('ENOENT')),
    statSync: (p) => {
      const open = /^\/proc\/(\d+)\/fd\/(\d+)$/.exec(p);
      const file = open ? processes[open[1]].files[Number(open[2])] : p in NODES ? NODES[p] : 'gone';
      return file === 'gone' ? fail('ENOENT') : { isBlockDevice: () => file !== null && !file.character, isCharacterDevice: () => Boolean(file?.character), rdev: file?.character ?? file ?? DISK };
    },
  };
}
const users = (s) => otherUsers('/dev/sdb', { fs: system(s), self: 500 });

test('a program that has the disk or one of its partitions open is named', () => {
  assert.deepEqual(users({ processes: { 71: { comm: 'qemu-system-x86', files: [null, 'gone', DISK] }, 72: { comm: 'dd', files: [PART] } } }),
    ['qemu-system-x86 (process 71)', 'dd (process 72)']);
});

test('a program that has a character device of the disk open is named, one of another disk not', () => {
  assert.deepEqual(users({ processes: { 71: { comm: 'qemu-system-x86', files: [{ character: CHAR.sg }] }, 72: { comm: 'cdrecord', files: [{ character: CHAR.otherSg }, { character: DISK }] } } }), ['qemu-system-x86 (process 71)']);
});

test('NVMe: the controller and the generic device of the namespace count, those of another namespace do not', () => {
  const NS = (259 << 8) + 3, at = '/sys/dev/block/259:3', CONTROLLER = 239 << 8, NG = (240 << 8) + 1, NG2 = (240 << 8) + 2;
  const texts = { [`${at}/uevent`]: 'DEVNAME=nvme0n1\n', [`${at}/device/dev`]: '239:0\n', [`${at}/device/ng0n1/dev`]: '240:1\n', '/proc/71/comm': 'a\n', '/proc/72/comm': 'b\n', '/proc/73/comm': 'c\n' };
  const folders = { [at]: ['device'], [`${at}/device`]: ['ng0n1', 'ng0n2'], '/sys/block': ['nvme0n1'], '/proc': ['71', '72', '73'], '/proc/71/fd': ['0'], '/proc/72/fd': ['0'], '/proc/73/fd': ['0'] };
  const held = { '/proc/71/fd/0': CONTROLLER, '/proc/72/fd/0': NG, '/proc/73/fd/0': NG2 };
  const get = (o) => (p) => { if (p in o) return o[p]; throw Object.assign(new Error('no'), { code: 'ENOENT' }); };
  const fs = { readFileSync: get(texts), readdirSync: get(folders), statSync: (p) => (p === '/dev/nvme0n1' ? { isBlockDevice: () => true, isCharacterDevice: () => false, rdev: NS } : { isBlockDevice: () => false, isCharacterDevice: () => true, rdev: get(held)(p) }) };
  assert.deepEqual(otherUsers('/dev/nvme0n1', { fs, self: 500 }), ['a (process 71)', 'b (process 72)']);
});

test('a loop device, a share or a character device that cannot be read is no answer', () => {
  for (const [denied, over] of [['/sys/block/loop0/loop/backing_file', { loops: { loop0: '/srv/x.img' } }], ['/sys/kernel/config/nvmet/subsystems', {}], ['/sys/block', {}], ['/sys/dev/block/8:16/device/scsi_generic', {}]]) {
    assert.throws(() => users({ ...over, denied: [denied] }), /EACCES/, denied);
  }
});

test('other disks, plain files and an idle PC name nobody', () => {
  assert.deepEqual(users({ processes: { 71: { comm: 'qemu-system-x86', files: [OTHER, null] }, 72: { comm: 'bash', files: [] } } }), []);
  assert.deepEqual(users({}), []);
});

test('this job, what it started and the app that started it are not other users; a program beside them is', () => {
  const processes = {
    400: { comm: 'node', files: [DISK] }, 500: { comm: 'node', parent: 400, files: [DISK] }, 510: { comm: 'nvme (x) y', parent: 500, files: [DISK] },
    511: { comm: 'sh', parent: 510, files: [DISK] }, 420: { comm: 'node', parent: 400, files: [DISK] },
  };
  assert.deepEqual(users({ processes }), ['node (process 420)']);
});

test('multipathd and udev only watch the disks and do not count', () => {
  assert.deepEqual(users({ processes: { 9: { comm: 'multipathd', files: [DISK] }, 10: { comm: '(udev-worker)', files: [PART] }, 11: { comm: 'systemd-udevd', files: [DISK] } } }), []);
});

test('open files that can be listed but not looked at are no free disk; one that closed meanwhile or lies on a mount of another user is', () => {
  const as = (code, link) => {
    const fs = system({ processes: { 71: { comm: 'a', files: [null] } } }), stat = fs.statSync, fail = (c) => { throw Object.assign(new Error(c), { code: c }); };
    fs.statSync = (p) => (p === '/proc/71/fd/0' ? fail(code) : stat(p));
    fs.readlinkSync = () => link ?? fail(code);
    return otherUsers('/dev/sdb', { fs, self: 500 });
  };
  const unread = ['1 process whose open files could not be read'];
  for (const code of ['EACCES', 'EPERM', 'EIO']) { assert.deepEqual(as(code), unread, code); assert.deepEqual(as(code, '/dev/sdb'), unread, code); assert.deepEqual(as(code, '/run/user/1000/doc/x'), [], code); }
  for (const code of ['ENOENT', 'ESRCH']) assert.deepEqual(as(code), [], code);
});

test('a process whose files cannot be read is no free disk', () => {
  assert.deepEqual(users({ processes: { 9: 'secret', 10: 'secret' } }), ['2 processes whose open files could not be read']);
});

test('a loop device on the disk and a disk offered over the network are named, whatever name they use for it', () => {
  assert.deepEqual(users({ loops: { loop3: '/dev/sdb1', loop4: '/srv/x.img', loop5: '/dev/sda', loop6: '/gone.img (deleted)' } }), ['the loop device /dev/loop3']);
  assert.deepEqual(users({ shares: {
    'nqn.a': { path: '/dev/disk/by-id/the-disk', on: true }, 'nqn.b': { path: '/dev/sdb', on: false }, 'nqn.c': { path: '/dev/sda', on: true }, 'nqn.d': { path: '/dev/in-a-container', on: true },
  } }), ['the network share nqn.a (NVMe-oF)', 'the network share nqn.d (NVMe-oF)']);
});

test('the disk is found under every name; a plain file has no users', () => {
  const fs = system({ processes: { 72: { comm: 'dd', files: [PART] } } });
  assert.deepEqual(otherUsers('/dev/disk/by-id/the-disk', { fs, self: 500 }), ['dd (process 72)']);
  assert.deepEqual(otherUsers('/srv/x.img', { fs, self: 500 }), []);
});

test('a disk the system tells nothing about is not free', async () => {
  for (const without of [['/sys/dev/block/8:16'], ['/sys/dev/block/8:16/sdb1/dev'], ['/proc']]) assert.throws(() => users({ without }), { code: 'ENOENT' });
  assert.throws(() => otherUsers('/dev/sdz', { fs: system() }), { code: 'ENOENT' });
});

test('large device numbers are read as the kernel packs them', () => {
  const fs = system({ processes: { 72: { comm: 'dd', files: [2 * 1048576 + 259 * 256 + 7] } } });
  fs.statSync = ((stat) => (p) => (p === '/dev/nvme9n1' ? { isBlockDevice: () => true, rdev: 2 * 1048576 + 259 * 256 + 7 } : stat(p)))(fs.statSync);
  fs.readdirSync = ((read) => (p) => (p === '/sys/dev/block/259:519' ? [] : read(p)))(fs.readdirSync);
  assert.deepEqual(otherUsers('/dev/nvme9n1', { fs, self: 500 }), ['dd (process 72)']);
});

test('openAlone gives the handle back only when nobody else has the disk open, and closes it otherwise', async () => {
  let closed = 0;
  const handle = { close: async () => { closed += 1; } }, open = async () => handle;
  assert.equal(await openAlone('/dev/sdb', open, () => []), handle);
  assert.equal(closed, 0);
  await assert.rejects(openAlone('/dev/sdb', open, () => ['dd (process 72)'], { ms: 1 }), { code: 'EBUSY', by: 'dd (process 72)' });
  assert.equal(closed, 1);
  await assert.rejects(openAlone('/dev/sdb', open, () => { throw new Error('no /proc'); }, { ms: 1 }), { code: 'EBUSY', by: /the check failed: no \/proc/ });
  assert.equal(closed, 2);
  await assert.rejects(openAlone('/dev/sdb', async () => { throw Object.assign(new Error('x'), { code: 'EACCES' }); }, () => assert.fail('asked')), { code: 'EACCES' });
});

test('a program that only looks at the disk for a moment does not stop the job', async () => {
  let closed = 0, asked = 0;
  const handle = { close: async () => { closed += 1; } };
  assert.equal(await openAlone('/dev/sdb', async () => handle, () => (++asked < 4 ? ['blkid (process 72)'] : []), { ms: 1 }), handle);
  assert.deepEqual([asked, closed], [4, 0]);
});
