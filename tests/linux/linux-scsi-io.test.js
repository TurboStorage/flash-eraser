// The SAS flow through the real Linux layer, with only the ioctl, the file system calls and lsblk stood in for and
// the drive simulated. No device is opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import { rootOnlyFile, runScsi, linuxSystem } from '../../src/linux/linux-scsi-io.js';
import { normalizeLinux } from '../../src/drives/devices.js';
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import { fileRecords } from '../../src/scsi/scsi-records.js';
import { memFs } from '../kits/linux-memfs-test-kit.js';
import { METHODS } from '../../src/scsi/scsi-sanitize-flow.js';
import { MODEL, SERIAL, linuxBench } from '../kits/scsi-layer-test-kit.js';

const BLOCK = 'scsi-sanitize-block';
const erase = (b, extra = {}) => runScsi({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps, ...extra });
const settle = (b, extra = {}) => runScsi({ action: 'settle', expected: b.expected, deps: b.deps, ...extra });
const inspect = (b) => runScsi({ action: 'inspect', expected: b.expected, deps: b.deps });
const changing = (cdb) => ['48', '8a'].includes(cdb.slice(0, 2));
const untouched = (b) => assert.equal(b.log.filter((c) => changing(c.cdb)).length, 0, 'nothing that changes the drive was sent');

for (const method of Object.keys(METHODS)) {
  for (const blockLength of [512, 520, 4096]) {
    test(`${method}, ${blockLength}-byte blocks: erased and verified through SG_IO`, async (t) => {
      const b = linuxBench(t, { options: { blockLength } });
      const stages = [];
      const r = await erase(b, { method, onLive: (e) => stages.push(e.stage) });
      assert.equal(r.ok, true, r.error);
      assert.equal(r.verify.passed, true);
      assert.equal(r.identifySerial, SERIAL);
      assert.equal(r.model, MODEL);
      assert.match(r.label, /Experimental/);
      assert.equal(b.sim.sanitizeCommands, 1);
      assert.equal(b.sim.completed, 1);
      assert.deepEqual([...new Set(stages)], ['check', 'lock', 'mark', 'erase', 'verify', 'finish']);
      assert.equal(b.state.open.size, 0);
      assert.equal(b.state.awake, 0);
    });
  }
}

test('the bytes of every command, its direction and time limit', async (t) => {
  const b = linuxBench(t);
  await erase(b, { method: 'scsi-sanitize-overwrite' });
  const first = (op) => b.log.find((c) => c.cdb.startsWith(op));
  assert.equal(first('48').cdb, '48810000000000000800');
  assert.deepEqual([first('48').direction, first('48').length, first('48').timeout], [-2, 8, 60000]);
  assert.equal(first('8a').cdb.slice(0, 4), '8a08');
  assert.equal(first('8a').length, 512);
  assert.equal(first('88').cdb.slice(0, 4), '8800');
  assert.equal(first('91').cdb.slice(0, 4), '9100');
  assert.ok(b.log.every((c) => c.fd === b.log[0].fd), 'one handle for the whole job');
});

test('an erase holds the disk with O_EXCL; inspect takes nothing and writes nothing', async (t) => {
  const b = linuxBench(t);
  const seen = [];
  const open = b.deps.open;
  b.deps.open = (p, flags) => { seen.push(flags); return open(p, flags); };
  const r = await inspect(b);
  assert.match(r.result, /No sanitize/);
  untouched(b);
  assert.equal(seen[0] & constants.O_RDWR, 0);
  await erase(b);
  assert.ok(seen[1] & constants.O_RDWR);
  assert.equal(seen[1] & (constants.O_EXCL ?? 0), constants.O_EXCL ?? 0);
  assert.equal(b.state.awake, 0);
});

test('a disk that is busy for a moment is opened on the second try; one that stays busy is refused after it', async (t) => {
  const b = linuxBench(t), open = b.deps.open;
  let tries = 0;
  b.deps.open = (p, flags) => { if (tries++ === 0) throw Object.assign(new Error('busy'), { code: 'EBUSY' }); return open(p, flags); };
  const r = await erase(b);
  assert.equal(r.ok, true, r.error);
  assert.equal(b.sim.sanitizeCommands, 1);
  assert.equal(b.state.open.size, 0);
  const two = linuxBench(t, { options: { mlu: 2 }, others: [{ name: 'sdc', unit: '0:0:0:1' }] }), openTwo = two.deps.open;
  const opened = [];
  two.deps.open = (p, flags) => { opened.push(p); if (p === '/dev/sdc' && opened.filter((x) => x === p).length === 1) throw Object.assign(new Error('busy'), { code: 'EBUSY' }); return openTwo(p, flags); };
  const session = await linuxSystem(two.deps).open('/dev/sdb', { change: true });
  await session.takeOffline({ units: true });
  assert.equal(opened.filter((x) => x === '/dev/sdc').length, 2, 'the other logical unit was tried twice');
  await session.close();
  assert.equal(two.state.open.size, 0);
  const c = linuxBench(t);
  let refused = 0;
  c.deps.open = () => { refused++; throw Object.assign(new Error('busy'), { code: 'EBUSY' }); };
  assert.match((await erase(c)).error, /is in use/);
  assert.equal(refused, 2);
  untouched(c);
});

const DIFFERENT = [
  ['model', 'X', /model/],
  ['serial', 'NOPE', /different drive: serial/],
  ['identifySerial', 'NOPE', /different drive: serial/],
  ['uniqueId', 'NOPE', /unique ID/],
  ['size', 512, /size changed/],
  ['path', '/dev/sdz', /moved|no longer listed|reports no|different drive/],
];
for (const [field, value, why] of DIFFERENT) {
  test(`wrong disk, another ${field}: nothing is sent that changes it`, async (t) => {
    const b = linuxBench(t);
    for (const run of [erase, settle]) {
      const r = await run(b, { expected: { ...b.expected, [field]: value } });
      assert.match(r.error, why);
      assert.equal(r.commandState, 'not-sent');
    }
    untouched(b);
  });
}

test('a field the system or the drive no longer reports refuses; so does a list that cannot be read', async (t) => {
  for (const [me, why] of [[{ model: '' }, /model not reported/], [{ serial: '' }, /reports no serial/], [{ wwn: null }, /reports no unique ID/], [{ size: 0 }, /size changed: 0 bytes/]]) {
    const b = linuxBench(t, { me });
    assert.match((await erase(b)).error, why);
    untouched(b);
  }
  const list = linuxBench(t);
  list.deps.exec = async () => { throw new Error('lsblk failed'); };
  assert.match((await erase(list)).error, /could not be read: lsblk failed/);
  untouched(list);
  const id = linuxBench(t, { fault: (cdb) => (cdb[0] === 0x12 && cdb[2] === 0x80 ? { errno: 5 } : null) });
  assert.match((await erase(id)).error, /readable serial number/);
  untouched(id);
});

test('the drive as devices.js lists it is the drive the layer reads, also with no size and padded text', async (t) => {
  for (const me of [{}, { size: 0, model: ' SIM  SAS DISK ' }, { size: null }]) {
    const b = linuxBench(t, { me });
    const [row] = normalizeLinux(JSON.parse((await b.deps.exec()).stdout));
    for (const run of [inspect, settle]) {
      const r = await runScsi({ action: run === inspect ? 'inspect' : 'settle', expected: driveIdentity(row, SERIAL), deps: b.deps });
      assert.doesNotMatch(r.error ?? '', /different drive|size changed|moved|reports no|to compare/);
    }
  }
});

test('a drive whose listed serial differs from the one it answers with is erased', async (t) => {
  const b = linuxBench(t, { me: { serial: 'LISTED_FORM' } });
  const r = await erase(b, { expected: { ...b.expected, serial: 'LISTED_FORM' } });
  assert.equal(r.ok, true, r.error);
  assert.equal(r.identifySerial, SERIAL);
});

test('wrong disk, another path: the disk there is read and refused', async (t) => {
  const b = linuxBench(t, { others: [{ name: 'sdc' }] });
  const r = await erase(b, { expected: { ...b.expected, path: '/dev/sdc' } });
  assert.match(r.error, /different drive/);
  untouched(b);
  assert.match((await erase(b, { expected: { ...b.expected, path: '/dev/nvme0n1' } })).error, /not a SCSI disk path/);
});

test('a disk swapped between the check and the first write gets no write', async (t) => {
  for (const swap of [(b) => { b.sim.serial = 'SWAPPED'; }, (b) => { b.state.me.size = 4096; }, (b) => { b.sim.designator = '5000c500ffffffff'; }]) {
    const b = linuxBench(t);
    let done = false;
    const r = await erase(b, { onLive: (e) => { if (e.stage === 'lock' && !done) { done = true; swap(b); } } });
    assert.match(r.error, /Nothing was sent/);
    assert.equal(r.commandState, 'not-sent');
    untouched(b);
  }
});

const REFUSED = [
  ['system disk', { me: { children: [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', mountpoints: ['/'] }] } }, /system or boot disk/],
  ['mounted', { me: { children: [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', mountpoints: ['/mnt/x'] }] } }, /Unmount first/],
  ['multipath map', { me: { children: [{ name: 'mpatha', path: '/dev/mapper/mpatha', type: 'mpath' }] } }, /multipath -f mpatha/],
  ['same serial, another drive', { others: [{ name: 'sdc', serial: SERIAL, designator: '5000000000000009' }] }, /same serial number/],
  ['other path mounted', { others: [{ name: 'sdc', serial: SERIAL, designator: '5000c500a1b2c3d4', children: [{ name: 'sdc1', path: '/dev/sdc1', type: 'part', mountpoints: ['/mnt/y'] }] }] }, /another path to this drive/],
  ['other logical unit in use', { options: { mlu: 2 }, others: [{ name: 'sdc', unit: '0:0:0:1', children: [{ name: 'sdc1', path: '/dev/sdc1', type: 'part', mountpoints: ['/mnt/z'] }] }] }, /other logical units/],
];
for (const [name, setup, why] of REFUSED) {
  test(`refused, ${name}: nothing is sent that changes the drive`, async (t) => {
    const b = linuxBench(t, setup);
    const r = await erase(b);
    assert.match(r.error, why);
    untouched(b);
    assert.equal(b.state.open.size, 0);
  });
}

test('an unreadable holder list, and a busy device, refuse', async (t) => {
  const b = linuxBench(t);
  b.state.holders.sdb = null;
  assert.match((await erase(b)).error, /holder list/);
  b.state.holders.sdb = [];
  b.state.busy.add('/dev/sdb');
  assert.match((await erase(b)).error, /is in use/);
  untouched(b);
});

test('two paths: both are held for the job', async (t) => {
  const b = linuxBench(t, { others: [{ name: 'sdc', serial: SERIAL, designator: '5000c500a1b2c3d4' }] });
  let held = 0;
  const r = await erase(b, { onLive: (e) => { if (e.stage === 'erase') held = Math.max(held, b.state.open.size); } });
  assert.equal(r.ok, true, r.error);
  assert.equal(held, 2);
  assert.equal(b.state.open.size, 0);
});

// Every way the ioctl can end for the SANITIZE itself.
const SEND = [
  ['EPERM', { errno: 1, notDelivered: true }, 'not-sent'],
  ['EINVAL', { errno: 22 }, 'not-sent'],
  ['EIO', { errno: 5 }, 'unknown'],
  ['ENODEV', { errno: 19 }, 'unknown'],
  ['host status', { notDelivered: true, hostStatus: 3 }, 'unknown'],
  ['driver status', { notDelivered: true, driverStatus: 0x06 }, 'unknown'],
];
for (const [name, plan, state] of SEND) {
  test(`SANITIZE ends with ${name}: ${state}, ${state === 'unknown' ? 'the codes alone' : 'the real error and the route shown'}`, async (t) => {
    const b = linuxBench(t, { fault: (cdb) => (cdb[0] === 0x48 ? plan : null) });
    const r = await erase(b);
    assert.equal(r.ok, false);
    assert.equal(r.commandState, state);
    if (state === 'unknown') assert.doesNotMatch(`${r.error} ${r.result}`, /plain HBA|did not pass|refused/);
    else assert.match(r.error, /plain HBA/);
    assert.ok(r.transport);
    assert.equal(b.sim.sanitizeStarts, 0);
  });
}

test('SANITIZE delivered but the answer lost: the drive shows it running and it is followed', async (t) => {
  const b = linuxBench(t, { fault: (cdb) => (cdb[0] === 0x48 ? { hostStatus: 3 } : null) });
  const r = await erase(b);
  assert.equal(r.ok, true, r.error);
  assert.equal(r.transport, undefined);
});

test('a short read, and a lost flush, are not taken as done', async (t) => {
  const short = linuxBench(t, { fault: (cdb) => (cdb[0] === 0x88 ? { short: 4 } : null) });
  const a = await erase(short);
  assert.equal(a.markersWritten, false);
  assert.ok(a.warnings.some((w) => /No test blocks/.test(w)));
  const flush = linuxBench(t, { fault: (cdb) => (cdb[0] === 0x91 ? { errno: 5 } : null) });
  const c = await erase(flush);
  assert.equal(c.commandState, 'not-sent');
  assert.equal(flush.sim.sanitizeCommands, 0);
});

test('the drive goes away while polling: unknown at once, and settle finishes it', async (t) => {
  let gone = false;
  let sent = false;
  let readings = 0;
  const b = linuxBench(t, { options: { steps: 9 }, fault: (cdb) => { if (cdb[0] === 0x48) sent = true; else if (sent && cdb[0] === 0x03 && ++readings === 2) gone = true; return gone ? { errno: 19 } : null; } });
  const r = await erase(b);
  assert.equal(r.commandState, 'unknown');
  assert.match(r.error, /can no longer be reached/);
  gone = false;
  sent = false;
  const later = await settle(b);
  assert.equal(later.ok, true, later.error);
  assert.equal(b.sim.sanitizeCommands, 1);
});

test('stop: the sanitize is left running and settle follows it without a second send', async (t) => {
  const b = linuxBench(t, { options: { steps: 9 } });
  let asked = 0;
  const r = await erase(b, { shouldStop: () => ++asked > 2 });
  assert.equal(r.stillRunning, true);
  const later = await settle(b);
  assert.equal(later.ok, true, later.error);
  assert.equal(b.sim.sanitizeCommands, 1);
});

test('a failed sanitize, then a new one from the failed state with no size reported', async (t) => {
  const b = linuxBench(t, { options: { failNext: true } });
  const r = await erase(b);
  assert.equal(r.error, 'The sanitize failed.');
  assert.deepEqual((({ ok, error, readBackGap }) => [ok, error, readBackGap])(await erase(b)), [false, null, 'none']);
});

test('a record folder with a damaged record of this drive stops the run', async (t) => {
  const b = linuxBench(t);
  await erase(b);
  const { readdirSync, writeFileSync } = await import('node:fs');
  const [name] = readdirSync(b.state.records);
  writeFileSync(`${b.state.records}/${name}`, '{');
  const r = await settle(b);
  assert.match(r.error, /cannot be read/);
});

test('a record file that another user could have written is not believed', async (t) => {
  const b = linuxBench(t);
  await erase(b);
  const stats = (over) => ({ isFile: () => true, uid: 0, mode: 0o100600, nlink: 1, ...over });
  rootOnlyFile(stats({}));
  for (const over of [{ uid: 1000 }, { mode: 0o100666 }, { nlink: 2 }, { isFile: () => false }]) assert.throws(() => rootOnlyFile(stats(over)), /only root can write/);
  b.deps.records = fileRecords({ dir: b.state.records, trust: () => rootOnlyFile(stats({ uid: 1000 })) });
  assert.match((await settle(b)).error, /only root can write/);
});

const WHOLE = { fstype: 'ext4', mountpoints: ['/mnt/z'] };
test('a file system directly on a disk counts: on another logical unit, and on another path', async (t) => {
  for (const setup of [
    { options: { mlu: 2 }, others: [{ name: 'sdc', unit: '0:0:0:1' }] },
    { others: [{ name: 'sdc', serial: SERIAL, designator: '5000c500a1b2c3d4' }] },
  ]) {
    const b = linuxBench(t, setup);
    const exec = b.deps.exec;
    b.deps.exec = async (...args) => {
      const out = JSON.parse((await exec(...args)).stdout);
      Object.assign(out.blockdevices.find((d) => d.name === 'sdc'), WHOLE);
      return { stdout: JSON.stringify(out) };
    };
    assert.match((await erase(b)).error, /Unmount first|is in use/);
    untouched(b);
  }
});

test('requests that are not valid', async (t) => {
  const b = linuxBench(t);
  await assert.rejects(runScsi({ action: 'erase', method: BLOCK, deps: b.deps }), /expected/);
  await assert.rejects(erase(b, { method: 'x' }), /method/);
  await assert.rejects(runScsi({ action: 'forget', expected: b.expected, deps: b.deps }), /action/);
});

test('the job records of linuxSystem are kept in a held folder and only root-controlled files are believed', async (t) => {
  const b = linuxBench(t), fs = memFs();
  fs.mkdirs('/app/data', 0o755, 1000);
  const dir = '/app/data/sas-secure', jobId = '11111111-1111-4111-8111-111111111111';
  const session = await linuxSystem({ ...b.deps, records: null, recordDir: dir, folderOptions: { top: '/app', fs } }).open('/dev/sdb', { change: false });
  try {
    await session.record({ op: 'save', record: { jobId, serial: 'S' } });
    const [name] = fs.raw.readdirSync(dir);
    assert.equal((await session.record({ op: 'list', serial: 'S' })).length, 1);
    fs.nodes(`${dir}/${name}`)[0].mode = 0o644;
    await assert.rejects(session.record({ op: 'list', serial: 'S' }), /only root can write/);
  } finally { await session.close(); }
  assert.equal(fs.openCount(), 0);
});

test('the mark is released when the job folder or its records cannot be opened or closed', async (t) => {
  const b = linuxBench(t);
  let held = 0;
  let awake = 0;
  const mark = () => { held++; return { warning: null, add() {}, release() { held--; } }; };
  const deps = { ...b.deps, mark, awake: () => { awake++; return () => { awake--; }; } };
  const failing = { ...deps, records: null, place: () => { throw new Error('no job folder'); } };
  await assert.rejects(linuxSystem(failing).open('/dev/sdb', { change: true }), /no job folder/);
  assert.deepEqual([held, awake, b.state.open.size], [0, 0, 0]);
  const session = await linuxSystem({ ...deps, records: { ...b.deps.records, close() { throw new Error('the folder did not close'); } } }).open('/dev/sdb', { change: true });
  await assert.rejects(session.close(), /did not close/);
  assert.deepEqual([held, awake, b.state.open.size], [0, 0, 0]);
});

test('a disk the system uses without mounting it now is refused: fstab, an unreadable source, an imported pool', async (t) => {
  const facts = (over) => async () => ({ fstab: { state: 'read', value: '' }, cmdline: { state: 'read', value: '' }, efi: { state: 'bios' }, sector: async () => Buffer.alloc(512), zfsPools: [], btrfs: [], ...over });
  const part = (over) => ({ me: { children: [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', mountpoints: [null], ...over }] } });
  for (const [options, over, why] of [
    [part({ uuid: 'AB' }), { fstab: { state: 'read', value: 'UUID=AB /boot ext4 x 0 0' } }, /system or boot disk.*named in \/etc\/fstab for \/boot/],
    [part({ uuid: 'AB' }), { cmdline: { state: 'unreadable' } }, /\/proc\/cmdline could not be read/],
    [part({ fstype: 'zfs_member', label: 'rpool' }), { zfsPools: ['rpool'] }, /pool rpool is imported/],
  ]) {
    const b = linuxBench(t, options);
    b.deps.systemFacts = facts(over);
    const r = await erase(b);
    assert.match(r.error, why); assert.equal(r.commandState, 'not-sent');
    untouched(b);
  }
});

test('a disk that may no longer be written after the test blocks: no SANITIZE, and the blocks are not written back', async (t) => {
  const b = linuxBench(t, { me: { children: [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', mountpoints: [null] }] } });
  const facts = b.deps.systemFacts, written = () => b.log.filter((c) => c.cdb.startsWith('8a')).length;
  // From the first written block on, /proc/cmdline cannot be read.
  b.deps.systemFacts = async () => ({ ...await facts(), ...(written() ? { cmdline: { state: 'unreadable' } } : {}) });
  const r = await erase(b);
  assert.equal(b.sim.sanitizeCommands, 0);
  assert.equal(r.commandState, 'not-sent');
  assert.equal(r.markersWritten, true); assert.equal(r.markersRestored, false);
  assert.match(r.restoreError, /not written back: .*cmdline could not be read/);
  assert.equal(written(), 3, 'only the test blocks');
  const settled = await settle(b);
  assert.equal(written(), 3, 'a later recovery writes none either');
  assert.equal(settled.markersRestored, false);
});
