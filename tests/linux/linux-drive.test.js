import { createSession } from '../../src/server/session.js';
import { listenSafe } from '../../src/server/listen-safe.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { constants } from 'node:fs';
import { mkfsArgs, sfdiskScript, partitionPath, holdersLinux, unmountLinux, powerOffLinux, prepareLinux, DISK_RE } from '../../src/linux/linux-drive.js';
import { validateFormat, LINUX_FS, WINDOWS_FS } from '../../src/drives/format-options.js';
import { runLinuxScan } from '../../src/linux/linux-scan.js';
import { parseArgs as prepArgs, main as prepMain } from '../../tools/prepare-linux.mjs';

const lsblk = (mounts, tran = 'nvme') => async (cmd, args) => {
  if (cmd === 'lsblk') return { stdout: JSON.stringify({ blockdevices: [{ name: 'sdb', path: '/dev/sdb', type: 'disk', tran, mountpoints: [null], children: [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', fstype: 'ext4', mountpoints: mounts }] }] }) };
  if (cmd === 'lsof') return { stdout: 'p4242\ncvim\nn/mnt/x/file.txt\n' };
  throw new Error(`unexpected ${cmd} ${args.join(' ')}`);
};

test('format options: per-OS file systems, tables, units, labels and limits', () => {
  assert.deepEqual(Object.keys(LINUX_FS), ['ext4', 'xfs', 'btrfs', 'f2fs', 'exfat', 'ntfs', 'vfat']); assert.ok(WINDOWS_FS.ReFS && WINDOWS_FS.NTFS.compression);
  assert.equal(validateFormat('linux', { fs: 'f2fs', table: 'none' }).table, 'none');
  assert.throws(() => validateFormat('win32', { fs: 'NTFS', table: 'none' }), /GPT or MBR/);
  assert.throws(() => validateFormat('linux', { fs: 'vfat', label: 'TWELVECHARSX' }), /11/);
  assert.throws(() => validateFormat('linux', { fs: 'ext4', unit: 65536 }), /allocation unit/);
});

test('mkfs arguments: label, unit, discard and full per file system; sfdisk script; partition names', () => {
  const o = (x) => validateFormat('linux', x);
  assert.deepEqual(mkfsArgs(o({ fs: 'ext4', label: 'Data', unit: 4096 }), '/dev/sdb1'), ['-F', '-L', 'Data', '-b', '4096', '-E', 'discard', '/dev/sdb1']);
  assert.deepEqual(mkfsArgs(o({ fs: 'ext4', discard: false, full: true }), 'x.img', { offsetBytes: 1048576, sizeBytes: 1048576 * 10 }), ['-F', '-E', 'nodiscard,lazy_itable_init=0,lazy_journal_init=0,offset=1048576', 'x.img', '10240k']);
  assert.deepEqual(mkfsArgs(o({ fs: 'xfs', discard: false }), '/dev/sdb1'), ['-f', '-K', '/dev/sdb1']);
  assert.deepEqual(mkfsArgs(o({ fs: 'ntfs', label: 'W' }), '/dev/sdb1'), ['-Q', '-F', '-L', 'W', '/dev/sdb1']);
  assert.deepEqual(mkfsArgs(o({ fs: 'vfat', label: 'CAM', unit: 32768 }), 'c.img', { offsetBytes: 1048576, sizeBytes: 2097152 }), ['-F', '32', '-n', 'CAM', '-s', '64', '--offset', '2048', 'c.img', '2048']);
  assert.match(sfdiskScript(o({ fs: 'exfat', table: 'GPT' })), /label: gpt\nstart=2048, type=EBD0A0A2/);
  assert.match(sfdiskScript(o({ fs: 'ext4', table: 'MBR' })), /label: dos\nstart=2048, type=83/);
  assert.equal(partitionPath('/dev/nvme0n1'), '/dev/nvme0n1p1'); assert.equal(partitionPath('/dev/sdb'), '/dev/sdb1'); assert.equal(partitionPath('/dev/mmcblk0'), '/dev/mmcblk0p1');
  assert.ok(DISK_RE.test('/dev/sdb') && !DISK_RE.test('/dev/sdb1') && !DISK_RE.test('/etc/passwd'));
});

test('Linux drive actions: holders read only; system mounts, swap and non-USB refused before any command', async () => {
  const h = await holdersLinux('/dev/sdb', { exec: lsblk(['/mnt/x']) });
  assert.deepEqual(h.holders[0], { pid: 4242, name: 'vim', mount: '/mnt/x', reason: 'has /mnt/x/file.txt open' });
  await assert.rejects(unmountLinux('/dev/sdb', { exec: lsblk(['/']) }), /refusing: system mount/);
  await assert.rejects(unmountLinux('/dev/sdb', { exec: lsblk(['[SWAP]']) }), /swap is active/);
  await assert.rejects(powerOffLinux('/dev/sdb', { exec: lsblk([null], 'nvme') }), /USB drives/);
  await assert.rejects(prepareLinux('/dev/sdb', { fs: 'ext4' }, { exec: async (c, a) => (c === 'which' ? { stdout: '' } : lsblk(['/data'])(c, a)), stat: () => undefined, openFile: async () => ({ close: async () => {} }) }), /unmount first: \/data/);
  await assert.rejects(holdersLinux('/dev/sdb1'), /whole-disk/);
  assert.equal(prepArgs(['--prepare', '/dev/sdb', '--fs', 'exfat']).action, 'prepare');
  const identity = async () => ({ path: '/dev/sdb', model: 'Fast Disk', serial: 'SN123', uniqueId: '', duplicates: [] });
  const prev = await prepMain(['--prepare', '/dev/sdb', '--fs', 'exfat', '--table', 'GPT'], { platform: 'linux', out: () => {}, deps: { identity } });
  assert.equal(prev.preview, true, 'preview unless --execute'); assert.equal(prev.confirmWith, 'ERASE');
});

// Confirm with "<model> <serial>", refuse duplicate serials and held disks, re-read identity before writing.
const disks = (list) => JSON.stringify({ blockdevices: list.map(([path, model, serial]) => ({ path, model, serial, type: 'disk' })) });
// `after` changes what the system reports once that command has run.
const prepBed = ({ list = [['/dev/sdb', 'Fast Disk', 'SN123'], ['/dev/sda', 'System', 'SYS1']], children = [], holders = {}, fstab = '', busy = false, after = {}, handles = {}, cmdline = 'read' } = {}) => {
  const calls = [], disk = { serial: 'SN123', size: 1e9, 'maj:min': '8:16', children, partition: true };
  const tree = () => ({ name: 'sdb', path: '/dev/sdb', type: 'disk', serial: disk.serial, size: disk.size, 'maj:min': disk['maj:min'], mountpoints: [null], children: disk.children });
  const exec = async (cmd, args) => {
    calls.push([cmd, ...args]);
    if (cmd === 'which') return { stdout: '' };
    if (cmd === 'lsblk' && args.includes('-d')) return { stdout: disks(list.map(([p, m, s]) => [p, m, p === '/dev/sdb' && disk.serial !== 'SN123' ? disk.serial : s])) };
    if (cmd === 'lsblk') return { stdout: JSON.stringify({ blockdevices: [tree()] }) };
    if (cmd === 'sfdisk' && disk.partition) disk.children = [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', mountpoints: [null] }];
    Object.assign(disk, after[cmd]);
    return { stdout: '' };
  };
  const readdir = (p) => { const h = holders[p]; if (h === 'throw') throw new Error('EACCES'); return h ?? []; };
  // handles.pin / handles.claim: the MAJ:MIN behind the plain read handle and the exclusive one.
  const openFile = async (p, flags) => {
    assert.equal(p, '/dev/sdb');
    const exclusive = (flags & constants.O_EXCL) !== 0;
    if (exclusive && busy) throw Object.assign(new Error('busy'), { code: 'EBUSY' });
    const stat = async () => { const [major, minor] = (handles[exclusive ? 'claim' : 'pin'] ?? '8:16').split(':').map(Number); return { rdev: BigInt((major << 8) | minor) }; };
    if (!exclusive) { calls.push(['pin', p]); return { stat, close: async () => { calls.push(['unpin', p]); } }; }
    calls.push(['open', p]); return { stat, close: async () => { calls.push(['close', p]); } };
  };
  const readFacts = async () => ({ fstab: { state: 'read', value: fstab }, cmdline: { state: cmdline, value: '' }, efi: { state: 'bios' }, sector: async () => Buffer.alloc(512), zfsPools: [], btrfs: [] });
  return { calls, deps: { exec, sh: exec, stat: () => undefined, readdir, openFile, readFacts }, wrote: () => calls.filter((c) => ['wipefs', 'sfdisk', 'mkfs.ext4'].includes(c[0])).length };
};

test('Linux prepare: the word and the serial, duplicate serial, holders and identity re-read refuse before wipefs', async () => {
  const { diskIdentityLinux } = await import('../../src/linux/linux-drive.js');
  const id = await diskIdentityLinux('/dev/sdb', { exec: prepBed().deps.exec });
  assert.deepEqual(id, { path: '/dev/sdb', model: 'Fast Disk', serial: 'SN123', uniqueId: '', duplicates: [] });
  const dup = await diskIdentityLinux('/dev/sdb', { exec: prepBed({ list: [['/dev/sdb', 'Fast Disk', 'SN123'], ['/dev/sdc', 'Fast Disk', 'sn-123']] }).deps.exec });
  assert.deepEqual(dup.duplicates, ['/dev/sdc']);

  const ran = [];
  const deps = { identity: async () => ({ path: '/dev/sdb', model: 'Fast Disk', serial: 'SN123', uniqueId: '', duplicates: [] }), prepare: async (t, o, x) => { ran.push(x); return { ok: true }; } };
  await assert.rejects(prepMain(['--prepare', '/dev/sdb', '--serial', 'SN999', '--execute', '--confirm', 'ERASE'], { platform: 'linux', out: () => {}, deps }), /not this drive/);
  await assert.rejects(prepMain(['--prepare', '/dev/sdb', '--execute', '--confirm', 'ERASE'], { platform: 'linux', out: () => {}, deps }), /--serial/);
  await assert.rejects(prepMain(['--prepare', '/dev/sdb', '--serial', 'SN123', '--execute', '--confirm', '/dev/sdb'], { platform: 'linux', out: () => {}, deps }), /--confirm ERASE/); assert.equal(ran.length, 0);
  await prepMain(['--prepare', '/dev/sdb', '--serial', 'SN123', '--execute', '--confirm', 'ERASE'], { platform: 'linux', out: () => {}, deps });
  assert.deepEqual(ran, [{ expectSerial: 'SN123' }], 'serial passed on for the re-read just before writing');
  await assert.rejects(prepMain(['--prepare', '/dev/sdb'], { platform: 'linux', out: () => {}, deps: { identity: async () => ({ path: '/dev/sdb', model: 'X', serial: '', duplicates: [] }) } }), /no serial/);
  await assert.rejects(prepMain(['--prepare', '/dev/sdb'], { platform: 'linux', out: () => {}, deps: { identity: async () => ({ path: '/dev/sdb', model: 'X', serial: 'S', duplicates: ['/dev/sdc'] }) } }), /same serial/);

  // Library: each refusal happens before any writing command.
  const cases = [
    [{ list: [['/dev/sdb', 'Fast Disk', 'SN123'], ['/dev/sdc', 'Fast Disk', 'SN123']] }, {}, /\/dev\/sdc report the same serial as \/dev\/sdb/],
    [{}, { expectSerial: 'OTHER' }, /serial SN123 does not match OTHER/],
    [{ children: [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', mountpoints: [null], children: [{ name: 'dm-0', path: '/dev/dm-0', type: 'lvm', mountpoints: [null] }] }] }, {}, /\/dev\/dm-0 \(lvm\) is active on top/],
    [{ holders: { '/sys/class/block/sdb/holders': ['md0'] } }, {}, /\/dev\/sdb is held by md0/],
    [{ holders: { '/sys/class/block/sdb/holders': 'throw' } }, {}, /holder list of \/dev\/sdb not readable/],
  ];
  for (const [bedOpts, extra, re] of cases) {
    const b = prepBed(bedOpts);
    await assert.rejects(prepareLinux('/dev/sdb', { fs: 'ext4' }, { ...b.deps, ...extra }), re);
    assert.equal(b.wrote(), 0, String(re));
  }
  const ok = prepBed();
  const r = await prepareLinux('/dev/sdb', { fs: 'ext4' }, { ...ok.deps, expectSerial: 'sn123' });
  assert.equal(r.ok, true); assert.ok(r.steps.some((s) => /serial SN123, no other disk with it, no holders/.test(s)));
});

test('Linux scan engine on an image file (any OS): content, fingerprint, sampling, expected content, stop flag', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'fe-lscan-')), f = join(dir, 'img.bin'), M = 1 << 20;
  try {
    const img = Buffer.concat([Buffer.alloc(8 * M, 0), Buffer.alloc(4 * M, 0xff), randomBytes(4 * M)]); await writeFile(f, img);
    const g = 4 / 1024, r = await runLinuxScan(f, { threads: 4, hash: true, regionGiB: g, cells: 64 });
    const sha = (b) => createHash('sha256').update(b).digest(), regions = [0, 1, 2, 3].map((i) => sha(sha(img.subarray(i * 4 * M, (i + 1) * 4 * M))));
    assert.deepEqual(r.RegionHashes, regions.map((x) => x.toString('hex'))); assert.equal(r.Sha256, sha(Buffer.concat(regions)).toString('hex'));
    assert.equal(r.ZeroBlocks, 2048); assert.equal(r.FfBlocks, 1024); assert.equal(r.DataBlocks, 1024); assert.ok(r.CellLatency.every((v) => v >= 0));
    const q = await runLinuxScan(f, { samples: 2, hash: true }); assert.equal(q.Sampled, true); assert.equal(q.ChunksRead, 2); assert.equal(q.Sha256, null);
    const z = await runLinuxScan(f, { expect: 'zeros', hash: false }); assert.equal(z.MismatchBlocks, 2048); assert.equal(z.FirstMismatches[0], 8 * M);
    await assert.rejects(runLinuxScan(f, { expect: 'seed' }), /seed/);
    // The overwrite stream (same as Windows) written at 4-8 MiB verifies by position; a wrong seed fails every block.
    const { patternBlock } = await import('../../src/windows/win-overwrite.js'), { writeFile: wf2 } = await import('node:fs/promises');
    const ow = Buffer.concat(Array.from({ length: 1024 }, (_, i) => patternBlock(77n, 1024 + i))), img2 = Buffer.from(img); ow.copy(img2, 4 * M); await wf2(f, img2);
    assert.equal((await runLinuxScan(f, { offset: 4 * M, length: 4 * M, expect: 'seed', seed: 77n, hash: false })).MismatchBlocks, 0);
    assert.equal((await runLinuxScan(f, { offset: 4 * M, length: 4 * M, expect: 'seed', seed: 78n, hash: false })).MismatchBlocks, 1024);
    await wf2(f, img);
    const stop = join(dir, 'stop'); await writeFile(stop, 'x');
    const s = await runLinuxScan(f, { stopPath: stop, hash: true }); assert.equal(s.Stopped, true); assert.equal(s.Sha256, null);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('Linux server routes: Linux options, holders by device path, unmount / power off / prepare mapped, Windows-only actions refused', async () => {
  const { createServer } = await import('../../src/server/server.js');
  const dev = { id: 'nvme0n1', path: '/dev/nvme0n1', serial: 'S9', model: 'Test SSD', size: 2e12, bus: 'nvme', reportedUniqueId: 'U9' };
  const calls = [];
  const linuxTools = { holders: async (p) => ({ ok: true, disk: p, volumes: [], holders: [] }), unmount: async (p) => { calls.push(['unmount', p]); return { ok: true, steps: ['unmounted'] }; },
    powerOff: async (p) => { calls.push(['powerOff', p]); return { ok: true }; }, prepare: async (t, o) => { calls.push(['prepare', t, o]); return { ok: true, steps: ['formatted'] }; } };
  const server = createServer({ discoverDevices: async () => [dev], platform: 'linux', linuxTools, allowErase: true, session: createSession({ key: 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12' }), jobs: { busy: () => false, start: async () => ({}), status: async () => null, certificate: () => null } });
  await listenSafe(server);
  const b = `http://127.0.0.1:${server.address().port}`, H = { 'X-Flash-Eraser-Request': 'drive' }, C = { ...H, 'Content-Type': 'application/json', 'X-Flash-Eraser-Session': 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12' };
  try {
    const opts = await (await fetch(`${b}/api/drive/options`, { headers: H })).json();
    assert.equal(opts.platform, 'linux'); assert.ok(opts.filesystems.ext4 && opts.filesystems.f2fs && !opts.filesystems.ReFS); assert.ok(opts.styles.none);
    const inv = await (await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    assert.equal((await (await fetch(`${b}/api/drive/holders?device=nvme0n1&snapshot=${inv.snapshotId}`, { headers: H })).json()).disk, '/dev/nvme0n1');
    const act = (body) => fetch(`${b}/api/drive/action`, { method: 'POST', headers: C, body: JSON.stringify({ snapshot: inv.snapshotId, device: 'nvme0n1', ...body }) });
    assert.equal((await act({ action: 'online' })).status, 400, 'Windows-only action');
    assert.equal((await act({ action: 'offline' })).status, 200); assert.deepEqual(calls.at(-1), ['unmount', '/dev/nvme0n1']);
    assert.equal((await act({ action: 'eject' })).status, 200); assert.deepEqual(calls.at(-1), ['powerOff', '/dev/nvme0n1']);
    assert.equal((await act({ action: 'prepare', confirm: 'ERASE', expected: driveIdentity(dev), opts: { fs: 'f2fs', table: 'none', label: 'Flash', retrim: false } })).status, 200);
    assert.deepEqual(calls.at(-1), ['prepare', '/dev/nvme0n1', { os: 'linux', table: 'none', fs: 'f2fs', label: 'Flash', unit: 0, full: false, retrim: false, compression: false, discard: false }]);
    assert.equal((await act({ action: 'prepare', confirm: 'ERASE', expected: driveIdentity(dev), opts: { fs: 'ReFS' } })).status, 400, 'Windows file system refused on Linux');
  } finally { server.close(); }
});

test('unmount and power off act only while the name still reports the listed serial', async () => {
  const ran = [];
  const exec = async (cmd, args) => {
    if (cmd !== 'lsblk') { ran.push(cmd); return { stdout: '' }; }
    const disk = { path: '/dev/sdb', name: '/dev/sdb', type: 'disk', tran: 'usb', serial: 'NOW-THERE', model: 'M', mountpoints: [null], children: [] };
    return { stdout: JSON.stringify({ blockdevices: [disk] }) };
  };
  await assert.rejects(unmountLinux('/dev/sdb', { exec, expect: { serial: 'LISTED' } }), /now reports serial NOW-THERE, not LISTED/);
  await assert.rejects(powerOffLinux('/dev/sdb', { exec, expect: { serial: 'LISTED' } }), /now reports serial NOW-THERE/);
  assert.deepEqual(ran, []);
  assert.equal((await powerOffLinux('/dev/sdb', { exec, expect: { serial: 'now-there' } })).ok, true);
});

test('a drive listed by unique ID only is compared by it', async () => {
  const exec = async (cmd) => (cmd !== 'lsblk' ? { stdout: '' } : { stdout: JSON.stringify({ blockdevices: [{ path: '/dev/sdb', name: '/dev/sdb', type: 'disk', tran: 'usb', serial: null, wwn: '0x5000AAAA', model: 'M', mountpoints: [null], children: [] }] }) });
  assert.equal((await powerOffLinux('/dev/sdb', { exec, expect: { serial: null, uniqueId: '0x5000aaaa' } })).ok, true);
  assert.equal((await unmountLinux('/dev/sdb', { exec, expect: { uniqueId: '0x5000AAAA' } })).ok, true);
  await assert.rejects(powerOffLinux('/dev/sdb', { exec, expect: { serial: null, uniqueId: '0x5000BBBB' } }), /now reports unique ID 0x5000AAAA, not 0x5000BBBB/);
});

test('Linux prepare holds the disk exclusively for its checks and refuses a busy or system disk before wipefs', async () => {
  const refused = async (bedOptions, extra, re) => {
    const b = prepBed(bedOptions);
    await assert.rejects(prepareLinux('/dev/sdb', { fs: 'ext4' }, { ...b.deps, ...extra }), re);
    assert.equal(b.wrote(), 0, String(re));
  };
  await refused({ busy: true }, {}, /\/dev\/sdb is busy/);
  await refused({ children: [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', uuid: 'AB', mountpoints: [null] }], fstab: 'UUID=AB /boot ext4 x 0 0' }, {}, /system or boot disk.*named in \/etc\/fstab for \/boot/);
  await refused({ children: [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', fstype: 'LVM2_member', mountpoints: [null] }, { name: 'sdb2', path: '/dev/sdb2', type: 'part', mountpoints: [null], fstype: 'bcache' }] }, {}, /bcache device signature/);
  await refused({}, { expectSize: 5 }, /size 1000000000, not 5/);
  const stopped = prepBed({ children: [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', fstype: 'linux_raid_member', uuid: 'arr', mountpoints: [null] }] });
  const r = await prepareLinux('/dev/sdb', { fs: 'ext4' }, stopped.deps);
  assert.match(r.warnings.join(' '), /md RAID member signature/);
  assert.ok(r.steps.some((s) => /^warning: .*md RAID member/.test(s)));
  const order = stopped.calls.map((c) => c[0]).filter((c) => ['open', 'close', 'wipefs', 'sfdisk', 'mkfs.ext4'].includes(c));
  assert.deepEqual(order, ['open', 'close', 'wipefs', 'open', 'close', 'sfdisk', 'open', 'close', 'mkfs.ext4']);
});

test('Linux prepare: another disk under the name before sfdisk or mkfs, or a missing partition, stops it', async () => {
  for (const [after, partition, ran, why] of [
    [{ wipefs: { serial: 'OTHER' } }, true, ['wipefs'], /OTHER/],
    [{ wipefs: { 'maj:min': '8:32' } }, true, ['wipefs'], /device 8:32/],
    [{ sfdisk: { serial: 'OTHER' } }, true, ['wipefs', 'sfdisk'], /OTHER/],
    [{ sfdisk: { 'maj:min': '8:32' } }, true, ['wipefs', 'sfdisk'], /device 8:32/],
    [{ sfdisk: { size: 5 } }, true, ['wipefs', 'sfdisk'], /size 5/],
    [{}, false, ['wipefs', 'sfdisk'], /\/dev\/sdb1 is not listed as a partition of \/dev\/sdb/],
  ]) {
    const b = prepBed({ after: partition ? after : { wipefs: { partition: false } } });
    await assert.rejects(prepareLinux('/dev/sdb', { fs: 'ext4' }, b.deps), why);
    assert.deepEqual(b.calls.map((c) => c[0]).filter((c) => ['wipefs', 'sfdisk', 'mkfs.ext4'].includes(c)), ran, String(why));
  }
});

test('Linux prepare without the right to open the disk exclusively refuses before wipefs', async () => {
  for (const code of ['EACCES', 'EPERM']) {
    const b = prepBed();
    await assert.rejects(prepareLinux('/dev/sdb', { fs: 'ext4' }, { ...b.deps, openFile: async () => { throw Object.assign(new Error('denied'), { code }); } }), /run as root/);
    assert.equal(b.wrote(), 0, code);
  }
});

test('Linux unmount refuses a disk mounted on /boot/firmware', async () => {
  await assert.rejects(unmountLinux('/dev/sdb', { exec: lsblk(['/boot/firmware']) }), /refusing: system mount/);
});

test('Linux prepare: a handle on another device number than the listed one stops it before wipefs', async () => {
  for (const handles of [{ pin: '8:32' }, { claim: '8:32' }]) {
    const b = prepBed({ handles });
    await assert.rejects(prepareLinux('/dev/sdb', { fs: 'ext4' }, b.deps), /open \/dev\/sdb is device 8:32, the listed one is 8:16/);
    assert.equal(b.wrote(), 0);
  }
  const ok = prepBed();
  await prepareLinux('/dev/sdb', { fs: 'ext4' }, ok.deps);
  const order = ok.calls.map((c) => c[0]).filter((c) => ['pin', 'wipefs', 'mkfs.ext4', 'unpin'].includes(c));
  assert.deepEqual(order, ['pin', 'wipefs', 'mkfs.ext4', 'unpin'], 'the read handle stays open until mkfs has ended');
});

test('Linux prepare: a refusal after a command has changed the disk says what was done', async () => {
  const wiped = prepBed({ after: { wipefs: { serial: 'OTHER' } } });
  await assert.rejects(prepareLinux('/dev/sdb', { fs: 'ext4' }, wiped.deps), /OTHER.*has already been changed: old signatures wiped \(wipefs -a\)\./);
  const table = prepBed({ after: { sfdisk: { size: 5 } } });
  await assert.rejects(prepareLinux('/dev/sdb', { fs: 'ext4' }, table.deps), /has already been changed: old signatures wiped \(wipefs -a\); GPT partition table/);
  const early = prepBed({ busy: true });
  await assert.rejects(prepareLinux('/dev/sdb', { fs: 'ext4' }, early.deps), (e) => !/already been changed/.test(e.message));
});

test('Linux prepare completes on a blank disk whatever the system settings cannot rule out', async () => {
  for (const options of [{ cmdline: 'unreadable' }, { fstab: 'UUID=gone /home ext4 x 0 0' }]) {
    const b = prepBed(options);
    assert.equal((await prepareLinux('/dev/sdb', { fs: 'ext4' }, b.deps)).ok, true, JSON.stringify(options));
  }
});

test('Linux prepare: on a disk that was not blank the later checks keep every doubt', async () => {
  const children = [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', mountpoints: [null] }];
  // /proc/cmdline becomes unreadable once wipefs has run.
  const later = prepBed({ children });
  const facts = later.deps.readFacts, wiped = () => later.calls.some((c) => c[0] === 'wipefs');
  const readFacts = async () => ({ ...await facts(), ...(wiped() ? { cmdline: { state: 'unreadable' } } : {}) });
  await assert.rejects(prepareLinux('/dev/sdb', { fs: 'ext4' }, { ...later.deps, readFacts }), /\/proc\/cmdline could not be read.*already been changed/);
  assert.equal(later.wrote(), 1, 'stopped before sfdisk');
  // A member signature that shows up after wipefs refuses, on a disk that started blank too.
  const member = prepBed({ after: { wipefs: { children: [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', fstype: 'bcache', mountpoints: [null] }] } } });
  await assert.rejects(prepareLinux('/dev/sdb', { fs: 'ext4' }, member.deps), /bcache device signature/);
  assert.equal(member.wrote(), 1);
});

test('Linux prepare: sfdisk clears old signatures inside the new partition, so none of them comes back before mkfs', async () => {
  const src = await (await import('node:fs/promises')).readFile(new URL('../../src/linux/linux-drive.js', import.meta.url), 'utf8');
  assert.match(src, /x\('sfdisk', \['--quiet', '--wipe', 'always', '--wipe-partitions', 'always', target\]/);
});
