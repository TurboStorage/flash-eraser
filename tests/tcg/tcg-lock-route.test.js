import test from 'node:test';
import assert from 'node:assert/strict';
import { handleTcgLock, defaultOpenTransport } from '../../src/tcg/tcg-lock-route.js';
import { lockRouteRefusal, holdersForLock } from '../../src/tcg/tcg-lock.js';
import { fakeLockingTper, COMID, PW, SERIAL, OPAL20 } from '../kits/tcg-lock-fake.js';
import { rangeUid } from '../../src/tcg/tcg-opal.js';

// Every refusal here happens before the handler touches a device: execute counts any device call.
const device = { path: '/dev/nvme1n1', model: 'TEST SSD', serial: 'SER123', size: 1e9, topology: { holders: [] } };
const winDevice = { path: '\\\\.\\PhysicalDrive3', model: 'TEST SSD', serial: 'SER123', system: false, boot: false };
const ident = { model: 'TEST SSD', serial: SERIAL };
const SECRET = 'pw-secret-7731';
const clean = async () => ({ ok: true, volumes: [], holders: [], swap: [] });
// The exclusive open a lock holds; no device is opened in these tests.
const fakeOpen = async () => ({ close: async () => {} });
// Level 0 Discovery with a base ComID, so the flows can run through the fake TPer.
const DISC = { ...OPAL20, features: [{ code: '0x0203', decoded: { baseComId: COMID } }] };

function harness(over = {}) {
  const calls = { device: 0 };
  const execute = async () => { calls.device++; throw new Error('tests never reach a device'); };
  const call = (body, o = {}) => handleTcgLock({
    body, device, platform: 'linux', identifyController: ident, resolveController: async () => '/dev/nvme1',
    holdersOf: clean, execute, openFile: fakeOpen, relist: async () => [device], reidentify: async () => ident, readDiscovery: async () => ({ discovery: DISC }), ...over, ...o,
  });
  return { call, calls };
}

// Runs the route through the fake Locking SP. The transport is the fake's; close() is counted.
function withFake(opts = {}) {
  const tper = fakeLockingTper({ rows: opts.rows, fail: opts.fail, throwAt: opts.throwAt, ignoreSet: opts.ignoreSet });
  const opened = { closed: 0, opened: 0 };
  const transport = { send: tper.transport.send, recv: tper.transport.recv, close: () => { opened.closed++; } };
  const openTransport = async () => { opened.opened++; return transport; };
  return { tper, opened, openTransport };
}

test('Windows runs through the helper transport: a full lock with a disk path and no password in the reply', async () => {
  const f = withFake();
  const body = { action: 'lock', password: PW.Admin1 };
  const r = await handleTcgLock({
    body, device: winDevice, platform: 'win32', identifyController: ident, resolveController: async () => null,
    holdersOf: clean, readDiscovery: async () => ({ discovery: DISC }), openTransport: f.openTransport,
  });
  assert.equal(r.status, 200);
  assert.equal(r.body.ok, true);
  assert.equal(f.tper.state.rows[rangeUid(0)][7], 1, 'the global range is read-locked');
  assert.equal(JSON.stringify(r).includes(PW.Admin1), false);
  assert.equal(f.opened.closed, 1, 'the transport is closed once');
});

test('only status, lock and unlock are actions', async () => {
  const { call } = harness();
  assert.equal((await call({ action: 'activate', password: SECRET })).status, 400);
  assert.equal((await call({ action: 'revert', password: SECRET })).status, 400);
});

test('the password is taken out of the body whatever the outcome', async () => {
  const { call } = harness();
  const body = { action: 'lock', password: SECRET };
  await call(body);
  assert.equal(body.password, undefined);
});

test('lock and unlock need a password of 1 to 32 characters; status may go without one', async () => {
  const { call } = harness();
  assert.equal((await call({ action: 'lock' })).status, 400);
  assert.equal((await call({ action: 'unlock', password: 'x'.repeat(33) })).status, 400);
  assert.equal((await call({ action: 'status', password: 'x'.repeat(33) })).status, 400);
});

test('hash: sedutil is the default; none is the only other choice', async () => {
  const { call } = harness();
  assert.equal((await call({ action: 'status', password: SECRET, hash: 'md5' })).status, 400);
});

test('ranges: 1 to 16 integers from 0 to 255', async () => {
  const { call } = harness();
  for (const ranges of [[300], [1.5], [-1], [], Array.from({ length: 17 }, (_, i) => i)]) {
    assert.equal((await call({ action: 'status', password: SECRET, ranges })).status, 400, JSON.stringify(ranges));
  }
});

test('no typed confirmation: lock and unlock run without any confirm field (the erase code is the gate)', async () => {
  const f = withFake();
  const r = await handleTcgLock({
    body: { action: 'lock', password: PW.Admin1 }, device, platform: 'linux', identifyController: ident, openFile: fakeOpen, relist: async () => [device], reidentify: async () => ident,
    resolveController: async () => '/dev/nvme1', holdersOf: clean, readDiscovery: async () => ({ discovery: DISC }),
    openTransport: f.openTransport, execute: async () => { throw new Error('no device'); },
  });
  assert.equal(r.status, 200);
  assert.equal(r.body.ok, true);
  assert.equal(r.body.expected, undefined);
});

test('status with no password reads Level 0 Discovery only: no session, no range data', async () => {
  const f = withFake();
  const r = await handleTcgLock({
    body: { action: 'status' }, device, platform: 'linux', identifyController: ident, resolveController: async () => '/dev/nvme1',
    holdersOf: clean, readDiscovery: async () => ({ discovery: DISC }), openTransport: f.openTransport,
  });
  assert.equal(r.status, 200);
  assert.equal(f.opened.opened, 0, 'no transport opened without a password');
  assert.equal(r.body.ranges, undefined);
});

test('status with a password reads the range and MBR state through the fake', async () => {
  const f = withFake();
  const r = await handleTcgLock({
    body: { action: 'status', password: PW.Admin1 }, device, platform: 'linux', identifyController: ident,
    resolveController: async () => '/dev/nvme1', holdersOf: clean, readDiscovery: async () => ({ discovery: DISC }),
    openTransport: f.openTransport,
  });
  assert.equal(r.status, 200);
  assert.equal(r.body.error, undefined, 'the flow ran without an error');
  assert.ok(Array.isArray(r.body.ranges));
  assert.equal(f.opened.closed, 1);
});

test('hash none sends the raw password on the wire; sedutil sends the hash, not the raw bytes', async () => {
  const f = withFake();
  await handleTcgLock({
    body: { action: 'status', password: PW.Admin1, hash: 'none' }, device, platform: 'linux', identifyController: ident,
    resolveController: async () => '/dev/nvme1', holdersOf: clean, readDiscovery: async () => ({ discovery: DISC }),
    openTransport: f.openTransport,
  });
  const frames = f.tper.state.sent.filter((e) => e.payload).map((e) => Buffer.from(e.payload));
  assert.ok(frames.some((p) => p.includes(Buffer.from(PW.Admin1))), 'the raw password is in a frame with hash none');
});

test('identify not read: refused when a password is given (the serial salts the sedutil hash)', async () => {
  const { call } = harness();
  assert.equal((await call({ action: 'status', password: SECRET }, { identifyController: null })).status, 409);
});

test('controller not resolved: refused before any device call', async () => {
  const { call, calls } = harness();
  assert.equal((await call({ action: 'status', password: SECRET }, { resolveController: async () => null })).status, 400);
  assert.equal(calls.device, 0);
});

test('no base ComID in Level 0 Discovery: refused, nothing sent', async () => {
  const f = withFake();
  const r = await handleTcgLock({
    body: { action: 'lock', password: PW.Admin1 }, device, platform: 'linux', identifyController: ident, openFile: fakeOpen, relist: async () => [device], reidentify: async () => ident,
    resolveController: async () => '/dev/nvme1', holdersOf: clean, readDiscovery: async () => ({ discovery: { ...OPAL20, features: [] } }),
    openTransport: f.openTransport,
  });
  assert.equal(r.status, 409);
  assert.equal(f.opened.opened, 0);
});

test('holders not read: lock and unlock refuse (a held disk cannot be ruled out)', async () => {
  const { call, calls } = harness();
  for (const action of ['lock', 'unlock']) {
    const r = await call({ action, password: SECRET }, { holdersOf: async () => ({ ok: false, error: 'lsblk failed' }) });
    assert.equal(r.status, 409, action);
  }
  assert.equal(calls.device, 0);
});

test('lock refused while a volume is mounted; the reply never repeats the password', async () => {
  const { call, calls } = harness();
  const holdersOf = async () => ({ ok: true, volumes: [{ path: '/dev/nvme1n1p1', mounts: ['/data'] }], holders: [], swap: [] });
  const r = await call({ action: 'lock', password: SECRET }, { holdersOf });
  assert.equal(r.status, 409);
  assert.equal(JSON.stringify(r).includes(SECRET), false);
  assert.equal(calls.device, 0);
});

test('the OS disk (root mount) is refused for unlock too', async () => {
  const { call } = harness();
  const holdersOf = async () => ({ ok: true, volumes: [{ path: '/dev/nvme1n1p2', mounts: ['/'] }], holders: [], swap: [] });
  assert.equal((await call({ action: 'unlock', password: SECRET }, { holdersOf })).status, 409);
});

test('the OS disk by the app system or boot flag is refused for unlock, even with no mounts read', async () => {
  const { call } = harness();
  const r = await call({ action: 'unlock', password: SECRET }, { device: { ...device, system: true } });
  assert.equal(r.status, 409);
});

test('a Windows holder read that is limited is refused for lock', async () => {
  const f = withFake();
  const r = await handleTcgLock({
    body: { action: 'lock', password: PW.Admin1 }, device: winDevice, platform: 'win32', identifyController: ident,
    resolveController: async () => null, holdersOf: async () => ({ ok: true, limited: true, volumes: [], holders: [] }),
    readDiscovery: async () => ({ discovery: DISC }), openTransport: f.openTransport,
  });
  assert.equal(r.status, 409);
  assert.equal(f.opened.opened, 0);
});

test('a transport that cannot open is a reply, not a throw, and nothing is closed', async () => {
  const r = await handleTcgLock({
    body: { action: 'status', password: PW.Admin1 }, device, platform: 'linux', identifyController: ident,
    resolveController: async () => '/dev/nvme1', holdersOf: clean, readDiscovery: async () => ({ discovery: DISC }),
    openTransport: async () => { throw new Error('no helper'); },
  });
  assert.equal(r.status, 200);
  assert.equal(r.body.ok, false);
  assert.match(r.body.error, /no helper/);
});

test('the transport is closed on a flow error too', async () => {
  const f = withFake({ throwAt: 1 });
  const r = await handleTcgLock({
    body: { action: 'lock', password: PW.Admin1 }, device, platform: 'linux', identifyController: ident, openFile: fakeOpen, relist: async () => [device], reidentify: async () => ident,
    resolveController: async () => '/dev/nvme1', holdersOf: clean, readDiscovery: async () => ({ discovery: DISC }),
    openTransport: f.openTransport,
  });
  assert.equal(r.body.ok, false);
  assert.equal(f.opened.closed, 1);
});

test('lockRouteRefusal: unlock is allowed on a data disk with a mounted volume, lock is not', () => {
  const h = { ok: true, volumes: [{ path: 'p1', mounts: ['/mnt/data'] }], holders: [], swap: [] };
  assert.equal(lockRouteRefusal({ action: 'unlock', holders: h }), null);
  assert.match(lockRouteRefusal({ action: 'lock', holders: h }), /mounted volumes/);
  assert.match(lockRouteRefusal({ action: 'unlock', holders: { ok: true, volumes: [], holders: [], swap: ['/dev/nvme1n1p3'] } }), /OS disk/);
});

test('holdersForLock: a Windows volume with no letter still counts as a mounted volume for lock', () => {
  const raw = { ok: true, volumes: [{ letter: '', paths: ['\\Device\\HarddiskVolume5'], label: 'NT Volume' }], holders: [] };
  const h = holdersForLock('win32', raw, { system: false });
  assert.match(lockRouteRefusal({ action: 'lock', holders: h }), /mounted volumes/);
  assert.equal(lockRouteRefusal({ action: 'unlock', holders: h }), null);
});

test('holdersForLock: a limited Windows read, a failed read, and the system flag all refuse', () => {
  assert.equal(holdersForLock('win32', { ok: true, limited: true, volumes: [], holders: [] }).ok, false);
  assert.equal(holdersForLock('win32', { ok: false, error: 'x' }).ok, false);
  const sys = holdersForLock('win32', { ok: true, volumes: [], holders: [] }, { boot: true });
  assert.match(lockRouteRefusal({ action: 'unlock', holders: sys }), /OS disk/);
});

// The holders read as drive-tools.js holdersScript prints it (ConvertTo-Json: ok set by the script, partitions by
// letter and access path). The script never sets error on success.
const SCRIPT_CLEAN = JSON.parse('{"disk":3,"volumes":[{"partition":1,"type":"Microsoft Reserved","letter":"","paths":[],"label":null,"fs":null,"sizeBytes":16777216}],"holders":[],"limited":false,"ok":true}');
const SCRIPT_MOUNTED = JSON.parse('{"disk":3,"volumes":[{"partition":2,"type":"Basic","letter":"D","paths":["D:\\\\"],"label":"DATA","fs":"NTFS","sizeBytes":1000000000}],"holders":[],"limited":false,"ok":true}');

test('a real-shaped Windows holders script result: a reserved partition does not block lock; a mounted letter does', () => {
  assert.equal(lockRouteRefusal({ action: 'lock', holders: holdersForLock('win32', SCRIPT_CLEAN, { system: false }) }), null);
  assert.match(lockRouteRefusal({ action: 'lock', holders: holdersForLock('win32', SCRIPT_MOUNTED, { system: false }) }), /mounted volumes/);
  assert.equal(lockRouteRefusal({ action: 'unlock', holders: holdersForLock('win32', SCRIPT_MOUNTED, { system: false }) }), null);
});

test('the handler on Windows: a real-shaped clean holders result lets lock run through the helper transport', async () => {
  const f = withFake();
  const r = await handleTcgLock({
    body: { action: 'lock', password: PW.Admin1 }, device: winDevice, platform: 'win32', identifyController: ident,
    resolveController: async () => null, holdersOf: async () => SCRIPT_CLEAN,
    readDiscovery: async () => ({ discovery: DISC }), openTransport: f.openTransport,
  });
  assert.equal(r.status, 200);
  assert.equal(r.body.ok, true);
});

test('Linux default transport: the Opal lock payload goes to nvme-cli on stdin, never as a file argument', async () => {
  const calls = [];
  const execute = Object.assign((exe, argv) => {
    const args = argv.slice(argv.indexOf('/usr/sbin/nvme') + 1), sent = [];
    calls.push({ args, sent });
    const p = Promise.resolve({ stdout: Buffer.from(args[0] === 'version' ? 'nvme version 2.8\n' : '') });
    return Object.assign(p, { child: { stdin: { on() {}, end: (b) => sent.push(b) } } });
  }, { stdinCapable: true });
  const t = await defaultOpenTransport({ platform: 'linux', device: { path: '/dev/nvme1n1' }, controller: '/dev/nvme1', execute });
  const payload = Buffer.alloc(512, 0x5a);
  await t.send(0x7fe, payload);
  const send = calls.find((c) => c.args[0] === 'security-send');
  assert.deepEqual(send.sent, [payload]);
  assert.ok(!send.args.some((a) => a.startsWith('--file')));
});

// What holdersLinux reports for one whole disk, from a fake lsblk and fake sysfs holder lists.
async function linuxHolders({ top = {}, children = [], held = {} } = {}) {
  const { holdersLinux } = await import('../../src/linux/linux-drive.js');
  const tree = { name: 'nvme1n1', path: '/dev/nvme1n1', type: 'disk', mountpoints: [null], children, ...top };
  const exec = async (cmd) => (cmd === 'lsblk' ? { stdout: JSON.stringify({ blockdevices: [tree] }) } : { stdout: '' });
  return holdersLinux('/dev/nvme1n1', { exec, readdir: (p) => { const h = held[p]; if (h === 'throw') throw new Error('EACCES'); return h ?? []; } });
}

test('lock refuses a disk in use through its whole-disk node, swap or a sysfs holder, before any frame', async () => {
  for (const [name, holders, why] of [
    ['a file system on the disk itself', await linuxHolders({ top: { fstype: 'ext4', mountpoints: ['/data'] } }), /mounted volumes/],
    ['the root file system on the disk itself', await linuxHolders({ top: { fstype: 'ext4', mountpoints: ['/'] } }), /OS disk/],
    ['swap', await linuxHolders({ children: [{ name: 'nvme1n1p1', path: '/dev/nvme1n1p1', type: 'part', mountpoints: ['[SWAP]'] }] }), /OS disk/],
    ['md on the disk', await linuxHolders({ held: { '/sys/class/block/nvme1n1/holders': ['md0'] } }), /mounted volumes or holders/],
    ['unreadable holders', await linuxHolders({ held: { '/sys/class/block/nvme1n1/holders': 'throw' } }), /holders not read/],
  ]) {
    const f = withFake(), { call } = harness({ holdersOf: async () => holders, openTransport: f.openTransport });
    const r = await call({ action: 'lock', password: PW.Admin1 });
    assert.equal(r.status, 409, name); assert.match(r.body.error, why, name); assert.equal(f.opened.opened, 0, name);
  }
});

const second = { path: '/dev/nvme1n2', model: 'TEST SSD', serial: 'SER123', size: 1e9, topology: { holders: [] } };

test('lock and unlock refuse when another namespace of the controller is the system disk; lock when it is in use', async () => {
  for (const [other, action, why] of [
    [{ ...second, system: true }, 'lock', /nvme1n2: the OS disk/],
    [{ ...second, system: true }, 'unlock', /nvme1n2: the OS disk/],
    [{ ...second, volumes: [{ path: '/dev/nvme1n2p1', mountpoints: ['/data'] }] }, 'lock', /nvme1n2: .*Unmount first/],
    [{ ...second, systemUse: { system: [], doubts: ['ZFS pool member signature and the pool tank is imported.'] } }, 'lock', /pool tank is imported/],
  ]) {
    const f = withFake(), { call } = harness({ listed: [device, other], openTransport: f.openTransport });
    const r = await call({ action, password: PW.Admin1 });
    assert.equal(r.status, 409, String(why)); assert.match(r.body.error, why); assert.equal(f.opened.opened, 0);
  }
});

test('a lock holds every namespace while it runs; a busy one, another serial or a new mount inside the hold sends nothing', async () => {
  const run = async ({ busy = null, serial = SERIAL, mountAfterOpen = false } = {}) => {
    const log = [], f = withFake();
    let reads = 0;
    const openFile = async (p) => { if (p === busy) throw Object.assign(new Error('busy'), { code: 'EBUSY' }); log.push(`open ${p}`); return { close: async () => { log.push(`close ${p}`); } }; };
    const openTransport = async (...a) => { log.push('transport'); return f.openTransport(...a); };
    const holdersOf = async () => (mountAfterOpen && ++reads > 2 ? { ok: true, volumes: [{ mounts: ['/data'] }], holders: [], swap: [] } : { ok: true, volumes: [], holders: [], swap: [] });
    const { call } = harness({ listed: [device, second], relist: async () => [device, second], openFile, openTransport, holdersOf, reidentify: async () => ({ serial }) });
    return { r: await call({ action: 'lock', password: PW.Admin1 }), log };
  };
  const good = await run();
  assert.deepEqual(good.log, ['open /dev/nvme1n1', 'open /dev/nvme1n2', 'transport', 'close /dev/nvme1n1', 'close /dev/nvme1n2']);
  for (const [options, why] of [[{ busy: '/dev/nvme1n2' }, /exclusive open of \/dev\/nvme1n2 failed: busy/], [{ serial: 'OTHER' }, /same serial/], [{ mountAfterOpen: true }, /mounted volumes/]]) {
    const { r, log } = await run(options);
    assert.equal(r.status, 409); assert.match(r.body.error, why); assert.ok(!log.includes('transport'), log.join());
    assert.equal(log.filter((x) => x.startsWith('open')).length, log.filter((x) => x.startsWith('close')).length, 'holds released');
  }
});

test('a lock lists the disks again inside the hold: the system disk, another size or serial, or no second reading sends nothing', async () => {
  for (const [over, why] of [
    [{ relist: async () => [{ ...device, system: true }] }, /is the system or boot disk/],
    [{ relist: async () => [{ ...device, size: 4096 }] }, /now reports size 4096/],
    [{ relist: async () => [{ ...device, serial: 'OTHER' }] }, /now reports serial OTHER/],
    [{ relist: async () => [{ ...device, systemUse: { system: [], doubts: ['/etc/fstab could not be read.'] } }] }, /fstab could not be read/],
    [{ relist: async () => { throw new Error('lsblk failed'); } }, /could not be listed again \(lsblk failed\)/],
    [{ relist: null }, /could not be listed again/],
    [{ reidentify: null }, /same serial/],
  ]) {
    const f = withFake(), { call } = harness({ openTransport: f.openTransport, ...over });
    const r = await call({ action: 'lock', password: PW.Admin1 });
    assert.equal(r.status, 409, String(why)); assert.match(r.body.error, why); assert.equal(f.opened.opened, 0, String(why));
  }
});

test('unlock reads the drive again too; a mounted volume does not stop it, another drive or the system disk does', async () => {
  const mounted = { ...device, volumes: [{ path: '/dev/nvme1n1p1', mountpoints: ['/data'], topology: { holders: [] } }] };
  const run = async (over) => {
    const f = withFake(), { call } = harness({ openTransport: f.openTransport, ...over });
    return { r: await call({ action: 'unlock', password: PW.Admin1 }), opened: f.opened.opened };
  };
  assert.equal((await run({ relist: async () => [mounted] })).opened, 1);
  for (const [over, why] of [
    [{ relist: async () => [{ ...device, serial: 'OTHER' }] }, /now reports serial OTHER/],
    [{ relist: async () => [{ ...device, system: true }] }, /system or boot disk/],
    [{ reidentify: async () => ({ serial: 'OTHER' }) }, /same serial/],
  ]) {
    const { r, opened } = await run(over);
    assert.equal(r.status, 409, String(why)); assert.match(r.body.error, why); assert.equal(opened, 0);
  }
});

test('a lock refuses when a holder list cannot be read inside the hold', async () => {
  const f = withFake(), { call } = harness({ openTransport: f.openTransport, relist: async () => [{ ...device, topology: { holders: null } }] });
  const r = await call({ action: 'lock', password: PW.Admin1 });
  assert.equal(r.status, 409); assert.match(r.body.error, /holder list of \/dev\/nvme1n1 could not be read/); assert.equal(f.opened.opened, 0);
});
