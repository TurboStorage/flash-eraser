// Where the job files are on a file system that keeps no owners (linux-job-place.js), on a file system in memory.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { keepsOwners, jobPlace, savedUnchecked } from '../../src/linux/linux-job-place.js';
import { createLinuxAtaStore } from '../../src/linux/linux-ata-store.js';
import { holdFolder, readFrom } from '../../src/linux/linux-held-folder.js';
import { linuxSystem } from '../../src/linux/linux-scsi-io.js';
import { memFs } from '../kits/linux-memfs-test-kit.js';
import { Secret } from '../../src/ata/ata-secret.js';
import { linuxBench } from '../kits/scsi-layer-test-kit.js';

const SYSTEM = '/var/lib/flash-eraser', MEMORY = '/run/flash-eraser';
const posix = (p) => String(p).replaceAll('\\', '/');
function make(ownerless = false) {
  const fs = memFs();
  fs.mkdirs('/app/data', 0o755, 1000);
  fs.mkdirs('/var/lib'); fs.mkdirs('/run');
  if (ownerless) fs.ownerless('/app');
  const place = () => jobPlace({ appData: '/app/data', appRoot: '/app', system: SYSTEM, memory: MEMORY, fs, uid: 0, makeAppData: () => {} });
  return { fs, place, store: () => createLinuxAtaStore({ top: '/app', fs, place, makeParent: () => {} }) };
}
// What copying the app to a disk that keeps owners does.
const toOwnerDisk = (fs) => { for (const n of fs.nodes('/app')) { delete n.mount; Object.assign(n, { uid: 0, mode: n.type === 'dir' ? 0o700 : 0o600 }); } };

test('keepsOwners goes by what a folder of its own does, and leaves nothing behind', () => {
  assert.equal(keepsOwners('/app/data', { fs: make().fs }), true);
  const stick = make(true).fs;
  assert.equal(keepsOwners('/app/data', { fs: stick }), false);
  assert.deepEqual(stick.raw.readdirSync('/app/data'), []);
  assert.equal(stick.openCount(), 0);
  // A mount that takes both calls and does nothing with them.
  const { fs } = make();
  assert.equal(keepsOwners('/app/data', { fs: { ...fs, fchownSync: () => {}, fchmodSync: () => {} } }), false);
});

test('the app data folder is used where it keeps owners, /var/lib where it does not, and /run with a warning where /var/lib cannot be used', () => {
  const normal = make().place();
  assert.deepEqual([normal.base, normal.notice], ['/app/data', null]);
  const stick = make(true).place();
  assert.equal(stick.base, SYSTEM);
  assert.match(stick.notice, /on this computer, in \/var\/lib\/flash-eraser/);
  assert.doesNotMatch(stick.notice, /LOST/);

  const readOnly = make(true);
  const mkdirSync = readOnly.fs.mkdirSync;
  readOnly.fs.mkdirSync = (p, o) => { if (String(p).startsWith('/var/lib')) throw Object.assign(new Error('EROFS'), { code: 'EROFS' }); return mkdirSync(p, o); };
  const volatile = readOnly.place();
  assert.equal(volatile.base, MEMORY);
  assert.match(volatile.notice, /cannot be written.*LOST WITH A RESTART. Write the password down/);

  const live = make(true);
  live.fs.mkdirs(SYSTEM, 0o700);
  live.fs.nodes(SYSTEM)[0].fsType = 0x794c7630;
  assert.match(live.place().notice, /kept in memory.*LOST WITH A RESTART/);
});

test('the data folder is looked at through one descriptor from the app folder: a link is refused, a read-only mount is not a stick, another device keeps its owner check', () => {
  const linked = make();
  linked.fs.mkdirs('/media/stick');
  linked.fs.ownerless('/media/stick');
  linked.fs.raw.rmdirSync('/app/data');
  linked.fs.raw.symlinkSync('/media/stick', '/app/data');
  assert.throws(() => linked.place(), /is a link or a file/);
  assert.equal(linked.fs.openCount(), 0);

  const readOnly = make();
  const mkdirSync = readOnly.fs.mkdirSync;
  readOnly.fs.mkdirSync = (p, o) => { if (String(p).includes('.owner-test-')) throw Object.assign(new Error('EROFS'), { code: 'EROFS' }); return mkdirSync(p, o); };
  const where = readOnly.place();
  assert.equal(where.base, SYSTEM);
  assert.equal(where.appKeeps, true);
  assert.match(where.notice, /is read-only/);
  assert.equal(where.others.find((o) => o.base === '/app/data').keeps, true);

  // data on a device of its own, without owners: its files are not believed without the check.
  const mounted = make(true);
  const fstatSync = mounted.fs.fstatSync, data = mounted.fs.nodes('/app/data')[0].ino;
  mounted.fs.fstatSync = (fd, o) => { const s = fstatSync(fd, o); return Number(s.ino) === data ? { ...s, dev: 2, isDirectory: () => true } : s; };
  const other = mounted.place();
  assert.match(other.notice, /on this computer/);
  assert.equal(other.appKeeps, true);
  assert.equal(other.others.find((o) => o.base === '/app/data').keeps, true);
});

test('a read-only app folder: earlier job files are named, with what the user can do', () => {
  const b = make();
  b.fs.mkdirs('/app/data/ata-protected/passwords', 0o700, 1000);
  b.fs.raw.writeFileSync('/app/data/ata-protected/passwords/j1.ata-password', '{}');
  const mkdirSync = b.fs.mkdirSync;
  b.fs.mkdirSync = (p, o) => { if (String(p).includes('.owner-test-')) throw Object.assign(new Error('EROFS'), { code: 'EROFS' }); return mkdirSync(p, o); };
  assert.match(b.place().notice, /ata-protected\/passwords\/j1\.ata-password.*mount it writable and start again, or type the password/);
});

test('SAS: where this run\'s place is gone after a restart, the older copy stays', async (t) => {
  const bench = linuxBench(t), b = make();
  const open = () => linuxSystem({ ...bench.deps, records: null, place: b.place, folderOptions: { fs: b.fs } }).open('/dev/sdb', { change: false });
  const jobId = '11111111-1111-4111-8111-111111111111', record = { jobId, serial: 'S', createdAt: 'x' };
  const save = async () => { const s = await open(); try { await s.record({ op: 'save', record }); } finally { await s.close(); } };
  await save();
  b.fs.ownerless('/app');
  b.fs.mkdirs(SYSTEM, 0o700);
  b.fs.nodes(SYSTEM)[0].fsType = 0x794c7630;
  assert.equal(b.place().lost, true);
  await save();
  assert.equal(b.fs.raw.readdirSync('/app/data/sas-secure').length, 1);
  // The blocks were put back: the older copy is replaced, so it holds them no longer.
  const [name] = b.fs.raw.readdirSync('/app/data/sas-secure');
  const old = () => b.fs.raw.readFileSync(`/app/data/sas-secure/${name}`, 'utf8');
  record.originals = [{ lba: 1, data: 'b2xk' }];
  await save();
  assert.doesNotMatch(old(), /b2xk/, 'an older copy is not rewritten while the blocks are still needed');
  b.fs.raw.writeFileSync(`/app/data/sas-secure/${name}`, JSON.stringify(record));
  record.originals = null;
  await save();
  assert.match(old(), /"originals":null/);
  assert.doesNotMatch(old(), /b2xk/);
});

test('SATA: on an app folder without owners the password file is root alone\'s in /var/lib, said before the first command', async () => {
  const b = make(true), store = b.store();
  store.prepare();
  assert.match(store.notice, /\/var\/lib\/flash-eraser/);
  assert.ok(store.warnings.includes(store.notice));
  await store.savePassword({ jobId: 'j1', serial: 'S', createdAt: 'x' }, new Secret('pw'));
  const file = `${SYSTEM}/ata-protected/passwords/j1.ata-password`;
  assert.equal(posix(store.passwordFile('j1')), file);
  const stats = b.fs.raw.lstatSync(file);
  assert.deepEqual([stats.uid, stats.mode & 0o777], [0, 0o600]);
  assert.deepEqual(b.fs.nodes('/app').filter((n) => n.type === 'file'), []);
  store.close();
  // The app was copied to a disk that keeps owners: the password is still found.
  toOwnerDisk(b.fs);
  const later = b.store();
  assert.deepEqual((await later.findPasswords('S')).map((p) => p.jobId), ['j1']);
  assert.equal(posix(later.passwordFile('j1')), file);
  later.close();
  assert.equal(b.fs.openCount(), 0);
});

test('SATA: files written beside the app are found after the app was copied to a disk without owners', async () => {
  const b = make(), store = b.store();
  await store.savePassword({ jobId: 'j1', serial: 'S', createdAt: 'x' }, new Secret('pw'));
  await store.writeRecord({ jobId: 'j1', serial: 'S', createdAt: 'x' });
  await store.saveOriginals('j1', { a: 1 });
  store.close();
  b.fs.ownerless('/app');
  const later = b.store();
  assert.deepEqual((await later.findPasswords('S')).map((p) => p.jobId), ['j1']);
  assert.deepEqual((await later.listRecords('S')).map((r) => r.jobId), ['j1']);
  assert.deepEqual(await later.readOriginals('j1'), { a: 1 });
  assert.match(later.warnings.join(), /keeps no owners/);
  await later.deletePassword('j1');
  assert.deepEqual(await later.findPasswords('S'), []);
  later.close();
  assert.equal(b.fs.openCount(), 0);
});

test('SAS: the job records go to /var/lib, said when the drive is opened, and earlier ones beside the app are listed', async (t) => {
  const bench = linuxBench(t), b = make(), said = [];
  const open = () => linuxSystem({ ...bench.deps, records: null, place: b.place, folderOptions: { fs: b.fs }, onNotice: (text) => said.push(text) }).open('/dev/sdb', { change: false });
  const ids = ['11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222'];
  const save = async (jobId) => { const s = await open(); try { await s.record({ op: 'save', record: { jobId, serial: 'S', createdAt: jobId[0] } }); return await s.record({ op: 'list', serial: 'S' }); } finally { await s.close(); } };
  await save(ids[0]);
  assert.equal(said.length, 0);
  b.fs.ownerless('/app');
  const listed = await save(ids[1]);
  assert.deepEqual(listed.map((r) => r.jobId), ids);
  assert.equal(said.length, 2 - 1);
  assert.equal(b.fs.raw.readdirSync(`${SYSTEM}/sas-secure`).length, 1);
  // Saving the earlier job again moves it: no older copy stays beside the app.
  assert.equal(b.fs.raw.readdirSync('/app/data/sas-secure').length, 1);
  await save(ids[0]);
  assert.equal(b.fs.raw.readdirSync('/app/data/sas-secure').length, 0);
  assert.equal(b.fs.raw.readdirSync(`${SYSTEM}/sas-secure`).length, 2);
  assert.equal(b.fs.openCount(), 0);
});

test('SATA: the password file keeps the model and size the flow gives', async () => {
  const b = make(), store = b.store();
  await store.savePassword({ jobId: 'j9', serial: 'S', createdAt: 'x', driveModel: 'Model A', driveSize: 512 }, new Secret('pw'));
  const [found] = await store.findPasswords('S');
  assert.deepEqual([found.driveModel, found.driveSize], ['Model A', 512]);
  found.secret.wipe();
  store.close();
});

test('of two copies of a SATA job record the one written later is read, whichever folder comes first', async () => {
  const fs = memFs();
  for (const dir of ['/app/data', '/var/lib/fe']) fs.mkdirs(dir);
  const app = { base: '/app/data', top: '/app' }, system = { base: '/var/lib/fe', top: '/var/lib' };
  const at = (own, other) => createLinuxAtaStore({ top: '/app', fs, makeParent: () => {}, place: () => ({ ...own, notice: null, others: [{ ...other, keeps: true }] }) });
  const record = (note) => ({ jobId: 'job-1', serial: 'S', createdAt: 'x', note });
  const read = async (store) => (await store.listRecords('S')).map((r) => r.note);
  // The app folder is written, then turns read-only and updates go to the system folder, then it is writable again.
  const first = at(app, system);
  first.prepare();
  await first.writeRecord(record('first'));
  first.close();
  const second = at(system, app);
  second.prepare();
  await second.writeRecord(record('second'));
  second.close();
  const third = at(app, system);
  third.prepare();
  assert.deepEqual(await read(third), ['second']);
  await third.writeRecord(record('third'));
  third.close();
  const fourth = at(system, app);
  fourth.prepare();
  assert.deepEqual(await read(fourth), ['third']);
  fourth.close();
});

test('a SATA job record without a revision number is read', async () => {
  const fs = memFs();
  fs.mkdirs('/app/data');
  const store = createLinuxAtaStore({ root: '/app/data/ata-protected', top: '/app', fs, makeParent: () => {} });
  store.prepare();
  fs.raw.writeFileSync('/app/data/ata-protected/records/old-1.json', JSON.stringify({ order: 1, record: { jobId: 'old-1', serial: 'S', createdAt: 'x' } }), { mode: 0o600 });
  assert.deepEqual((await store.listRecords('S')).map((r) => r.jobId), ['old-1']);
  store.close();
});

test('a record copy that cannot be checked never outranks a checked one, and only whole numbers count as revisions', async () => {
  const fs = memFs();
  for (const dir of ['/app/data/ata-protected/records', '/var/lib/fe']) fs.mkdirs(dir, 0o700);
  const system = { base: '/var/lib/fe', top: '/var/lib' }, app = { base: '/app/data', top: '/app' };
  const open = () => {
    const s = createLinuxAtaStore({ top: '/app', fs, makeParent: () => {}, place: () => ({ ...system, notice: null, others: [{ ...app, keeps: false }] }) });
    s.prepare();
    return s;
  };
  const file = (name, revision) => fs.raw.writeFileSync(`/app/data/ata-protected/records/${name}.json`, JSON.stringify({ order: 1, revision, record: { jobId: name, serial: 'S', createdAt: 'x', note: `planted ${revision}` } }));
  const notes = async (s) => Object.fromEntries((await s.listRecords('S')).map((r) => [r.jobId, r.note]));
  let store = open();
  await store.writeRecord({ jobId: 'job-1', serial: 'S', createdAt: 'x', note: 'checked' });
  file('job-1', 1000);
  assert.equal((await notes(store))['job-1'], 'checked');
  // Only unchecked copies: a number that is not a whole number of 0 or more counts as 0, and the next write counts on from there.
  for (const [name, revision] of [['text', '99'], ['huge', 1e300], ['negative', -3], ['part', 1.5]]) {
    file(name, revision);
    await store.writeRecord({ jobId: name, serial: 'S', createdAt: 'x', note: 'written' });
    assert.equal(JSON.parse(fs.raw.readFileSync(`/var/lib/fe/ata-protected/records/${name}.json`, 'utf8')).revision, 1, name);
    assert.equal((await notes(store))[name], 'written', name);
  }
  assert.ok(store.warnings.some((w) => /cannot be checked/.test(w)));
  store.close();
});

test('a test folder on another device, or an error on a file system that keeps owners, never leads to unchecked reads', () => {
  const refuses = (change) => {
    const b = make();
    change(b.fs);
    const where = b.place();
    assert.equal(where.base, SYSTEM);
    assert.equal(where.appKeeps, true);
    assert.equal(where.others.find((o) => o.base === '/app/data').keeps, true);
    assert.equal(b.fs.openCount(), 0);
  };
  // Something is mounted over the test folder.
  refuses((fs) => {
    const fstatSync = fs.fstatSync, mkdirSync = fs.mkdirSync;
    let test = null;
    fs.mkdirSync = (p, o) => { mkdirSync(p, o); if (String(p).includes('.owner-test-')) test = Number(fs.raw.lstatSync(p).ino); };
    fs.fstatSync = (fd, o) => { const s = fstatSync(fd, o); return Number(s.ino) === test ? { ...s, dev: 7, isDirectory: () => true } : s; };
  });
  for (const type of [0xef53, 0x58465342, 0x9123683e, 0xf2f52010, 0x01021994, 0x794c7630, 0x2fc12fc1]) {
    refuses((fs) => {
      fs.nodes('/app/data')[0].fsType = type;
      fs.fchownSync = () => { throw Object.assign(new Error('EPERM'), { code: 'EPERM' }); };
    });
  }
});

test('a FUSE mount another account made over the data folder, or inside it, is not believed about owners', () => {
  const line = (point, type, user) => `36 35 0:40 / ${point} rw - ${type} src rw,user_id=${user},group_id=${user}`;
  const at = (mount) => {
    const b = make();
    b.fs.mkdirs('/proc/self');
    b.fs.raw.writeFileSync('/proc/self/mountinfo', `1 0 8:1 / / rw - ext4 /dev/sda1 rw\n${mount}\n`);
    return b.place();
  };
  for (const point of ['/app/data', '/app/data/ata-protected']) {
    const where = at(line(point, 'fuse.hello', 1000));
    assert.equal(where.base, SYSTEM, point);
    assert.equal(where.others.some((o) => o.base === '/app/data'), false, point);
    assert.equal(where.appForeign, true, point);
    assert.match(where.notice, /mounted by another account/);
  }
  // Mounted by root, as ntfs-3g and exFAT sticks are: as before.
  assert.equal(at(line('/app/data', 'fuseblk', 0)).base, '/app/data');
  assert.equal(at(line('/app/other', 'fuse.hello', 1000)).base, '/app/data');
});

test('a FUSE mount of another account that appears after the path check is refused on the opened folder or file', () => {
  const b = make(), fs = b.fs;
  fs.mkdirs('/app/data/ata-protected', 0o700);
  fs.raw.writeFileSync('/app/data/ata-protected/a.json', '{}');
  fs.mkdirs('/proc/self');
  // The table already lists the mount; the paths looked like the app's own when they were checked.
  fs.raw.writeFileSync('/proc/self/mountinfo', '1 0 8:1 / / rw - ext4 /dev/sda1 rw\n99 1 0:40 / /elsewhere rw - fuse.hello src rw,user_id=1000\n');
  const read = fs.readFileSync;
  let planted = null;
  fs.readFileSync = (p, e) => {
    const fd = /^\/proc\/self\/fdinfo\/(\d+)$/.exec(p)?.[1];
    return fd === undefined ? read(p, e) : `pos:\t0\nmnt_id:\t${Number(fs.raw.fstatSync(Number(fd)).ino) === planted ? 99 : 1}\n`;
  };
  const ino = (p) => Number(fs.raw.lstatSync(p).ino);
  planted = ino('/app/data/ata-protected');
  assert.throws(() => holdFolder('/app/data/ata-protected', { top: '/app', fs }), /another account mounted/);
  planted = ino('/app/data/ata-protected/a.json');
  const held = holdFolder('/app/data/ata-protected', { top: '/app', fs });
  assert.throws(() => readFrom(held, 'a.json'), /another account mounted/);
  held.close();
  planted = ino('/app/data');
  assert.equal(b.place().appForeign, true);
  assert.equal(fs.openCount(), 0);
});

test('a folder on another mount that cannot be identified is refused', () => {
  const b = make(), fs = b.fs;
  fs.mkdirs('/app/data/ata-protected', 0o700);
  const read = fs.readFileSync;
  const planted = Number(fs.raw.lstatSync('/app/data/ata-protected').ino);
  let answer = 'mnt_id:\t77\n';
  fs.readFileSync = (p, e) => {
    const fd = /^\/proc\/self\/fdinfo\/(\d+)$/.exec(p)?.[1];
    if (fd === undefined) return read(p, e);
    return Number(fs.raw.fstatSync(Number(fd)).ino) === planted ? answer : 'mnt_id:\t1\n';
  };
  const open = () => holdFolder('/app/data/ata-protected', { top: '/app', fs }).close();
  // No table at all, then a table that does not list the mount, then a descriptor that names none.
  assert.throws(open, /another account mounted/);
  fs.mkdirs('/proc/self');
  fs.raw.writeFileSync('/proc/self/mountinfo', '1 0 8:1 / / rw - ext4 /dev/sda1 rw\n');
  assert.throws(open, /another account mounted/);
  answer = 'pos:\t0\n';
  assert.throws(open, /another account mounted/);
  // A listed mount of another kind is used.
  answer = 'mnt_id:\t77\n';
  fs.raw.writeFileSync('/proc/self/mountinfo', '77 1 8:2 / /app/data rw - ext4 /dev/sdb1 rw\n');
  open();
  assert.equal(fs.openCount(), 0);
});

test('SAS: of two copies of a job record the later one is used, whichever folder this run writes to', async (t) => {
  const bench = linuxBench(t), b = make();
  const open = () => linuxSystem({ ...bench.deps, records: null, place: b.place, folderOptions: { fs: b.fs } }).open('/dev/sdb', { change: false });
  const run = async (request) => { const s = await open(); try { return await s.record(request); } finally { await s.close(); } };
  const jobId = '11111111-1111-4111-8111-111111111111', designator = 'naa.5000c500a1b2c3d4';
  const first = { jobId, serial: 'S', designator, createdAt: 'x', step: 'saved', originals: [{ lba: 1, data: 'b2xk' }] };
  await run({ op: 'save', record: first });
  const file = () => `/app/data/sas-secure/${b.fs.raw.readdirSync('/app/data/sas-secure')[0]}`;
  const app = file();
  // As a release without the number wrote it.
  const old = JSON.stringify(first);
  const mkdirSync = b.fs.mkdirSync;
  b.fs.mkdirSync = (p, o) => { if (String(p).includes('.owner-test-')) throw Object.assign(new Error('EROFS'), { code: 'EROFS' }); return mkdirSync(p, o); };
  const [read] = await run({ op: 'list', serial: 'S' });
  await run({ op: 'save', record: { ...read, step: 'sent' } });
  await run({ op: 'save', record: { ...read, step: 'ran' } });
  // The read-only folder could not give up its copy.
  b.fs.raw.writeFileSync(app, old);
  b.fs.mkdirSync = mkdirSync;
  const elsewhere = () => b.fs.raw.readdirSync(`${SYSTEM}/sas-secure`);
  for (const request of [{ op: 'list', serial: 'S' }, { op: 'list', designators: [designator] }]) {
    assert.deepEqual((await run(request)).map((r) => r.step), ['ran'], JSON.stringify(request));
    assert.equal(elsewhere().length, 1, 'reading removes nothing');
  }
  const [newest] = await run({ op: 'list', serial: 'S' });
  await run({ op: 'save', record: { ...newest, step: 'read back' } });
  const kept = JSON.parse(b.fs.raw.readFileSync(app, 'utf8'));
  assert.equal(kept.step, 'read back');
  assert.ok(kept.revision > newest.revision, `${kept.revision} after ${newest.revision}`);
  assert.deepEqual(kept.originals, first.originals);
  assert.deepEqual(elsewhere(), []);
});

test('SAS: a copy from a folder that keeps no owners never outranks one that only root can write', async (t) => {
  const bench = linuxBench(t), b = make(true);
  const open = () => linuxSystem({ ...bench.deps, records: null, place: b.place, folderOptions: { fs: b.fs } }).open('/dev/sdb', { change: false });
  const run = async (request) => { const s = await open(); try { return { out: await s.record(request), notes: s.notes }; } finally { await s.close(); } };
  const jobId = '11111111-1111-4111-8111-111111111111', record = { jobId, serial: 'S', createdAt: 'x', step: 'real' };
  await run({ op: 'save', record });
  const name = b.fs.raw.readdirSync(`${SYSTEM}/sas-secure`)[0];
  b.fs.mkdirs('/app/data/sas-secure', 0o700, 1000);
  const plant = (revision) => b.fs.raw.writeFileSync(`/app/data/sas-secure/${name}`, JSON.stringify({ ...record, step: 'planted', revision }));
  plant(Number.MAX_SAFE_INTEGER);
  assert.deepEqual((await run({ op: 'list', serial: 'S' })).out.map((r) => r.step), ['real']);
  // The only copy, from the folder without owners: used, and said.
  b.fs.raw.unlinkSync(`${SYSTEM}/sas-secure/${name}`);
  const only = await run({ op: 'list', serial: 'S' });
  assert.deepEqual(only.out.map((r) => r.step), ['planted']);
  assert.ok(only.notes.some((n) => /who wrote it cannot be checked/.test(n)), only.notes.join(' '));
  await run({ op: 'save', record: only.out[0] });
  assert.equal(JSON.parse(b.fs.raw.readFileSync(`${SYSTEM}/sas-secure/${name}`, 'utf8')).revision, Number.MAX_SAFE_INTEGER);
});

test('SAS: a record revision that is not a safe whole number of 0 or more counts as 0', async (t) => {
  const bench = linuxBench(t), b = make();
  const open = () => linuxSystem({ ...bench.deps, records: null, place: b.place, folderOptions: { fs: b.fs } }).open('/dev/sdb', { change: false });
  const run = async (request) => { const s = await open(); try { return await s.record(request); } finally { await s.close(); } };
  const jobId = '11111111-1111-4111-8111-111111111111', record = { jobId, serial: 'S', createdAt: 'x' };
  for (const revision of ['9', -1, 1.5, 1e300, null]) {
    await run({ op: 'save', record });
    const file = `/app/data/sas-secure/${b.fs.raw.readdirSync('/app/data/sas-secure')[0]}`;
    b.fs.raw.writeFileSync(file, JSON.stringify({ ...record, revision }));
    await run({ op: 'save', record });
    assert.equal(JSON.parse(b.fs.raw.readFileSync(file, 'utf8')).revision, 1, String(revision));
  }
});

const mounts = (b, ...lines) => {
  b.fs.mkdirs('/proc/self');
  b.fs.raw.writeFileSync('/proc/self/mountinfo', ['1 0 8:1 / / rw - ext4 /dev/sda1 rw', ...lines].join('\n'));
};
const byAnother = (point) => `36 35 0:40 / ${point} rw - fuse.sshfs src rw,user_id=1000,group_id=1000`;

test('a mount of another account on data is looked for before anything is made there', () => {
  const b = make();
  mounts(b, byAnother('/app/data'));
  const where = jobPlace({ appData: '/app/data', appRoot: '/app', system: SYSTEM, memory: MEMORY, fs: b.fs, uid: 0, makeAppData: () => { throw Object.assign(new Error('EACCES'), { code: 'EACCES' }); } });
  assert.equal(where.base, SYSTEM);
  assert.equal(where.appForeign, true);
});

test('only a mount of another account on data, above it or on a job folder counts', () => {
  const place = (point) => { const b = make(); mounts(b, byAnother(point)); return b.place(); };
  for (const point of ['/app/data', '/app/data/ata-protected', '/app/data/ata-protected/passwords', '/app/data/sas-secure/x', '/app/data/jobs']) {
    assert.equal(place(point).appForeign, true, point);
  }
  for (const point of ['/app/data/cloud', '/app/data/scans/nas', '/app/data/jobs-old']) assert.equal(place(point).base, '/app/data', point);
});

test('the notice about another account\'s mount gives the path and says to unmount it', () => {
  const b = make();
  mounts(b, byAnother('/app/data/ata-protected'));
  const where = b.place();
  assert.match(where.notice, /a saved password included, may lie under \/app\/data\/ata-protected: unmount it and start again/);
  assert.match(where.hidden, /unmount it and start again/);
});

test('the page warning covers every file system whose files the job would read unchecked, and only looks', () => {
  for (const type of [0xff534d42, 0x01021997, 0x65735546, 0x6969]) {
    const b = make();
    b.fs.mkdirs('/app/data/ata-protected/originals', 0o700);
    b.fs.raw.writeFileSync('/app/data/ata-protected/originals/a.json', '{}');
    b.fs.nodes('/app/data')[0].fsType = type;
    const before = b.fs.tree('/app');
    assert.equal(savedUnchecked('ata-protected', { appData: '/app/data', appRoot: '/app', fs: b.fs, ownerless: () => false }), true, type.toString(16));
    assert.deepEqual(b.fs.tree('/app'), before);
  }
  for (const type of [0xef53, 0x58465342]) {
    const b = make();
    b.fs.mkdirs('/app/data/ata-protected/originals', 0o700);
    b.fs.raw.writeFileSync('/app/data/ata-protected/originals/a.json', '{}');
    b.fs.nodes('/app/data')[0].fsType = type;
    assert.equal(savedUnchecked('ata-protected', { appData: '/app/data', appRoot: '/app', fs: b.fs, ownerless: () => false }), false, type.toString(16));
  }
});

test('SAS: a planted record of a new job does not go after one that only root can write', async (t) => {
  const bench = linuxBench(t), b = make(true);
  const open = () => linuxSystem({ ...bench.deps, records: null, place: b.place, folderOptions: { fs: b.fs } }).open('/dev/sdb', { change: false });
  const run = async (request) => { const s = await open(); try { return await s.record(request); } finally { await s.close(); } };
  const real = { jobId: '11111111-1111-4111-8111-111111111111', serial: 'S', createdAt: '2026-01-01' };
  const planted = { jobId: '22222222-2222-4222-8222-222222222222', serial: 'S', createdAt: '2099-01-01' };
  await run({ op: 'save', record: real });
  const name = b.fs.raw.readdirSync(`${SYSTEM}/sas-secure`)[0];
  b.fs.mkdirs('/app/data/sas-secure', 0o700, 1000);
  b.fs.raw.writeFileSync(`/app/data/sas-secure/${name.replace(real.jobId, planted.jobId)}`, JSON.stringify(planted));
  assert.deepEqual((await run({ op: 'list', serial: 'S' })).map((r) => r.jobId), [planted.jobId, real.jobId]);
  // With no checked record the order is that of the dates, as before.
  b.fs.raw.unlinkSync(`${SYSTEM}/sas-secure/${name}`);
  b.fs.raw.writeFileSync(`/app/data/sas-secure/${name}`, JSON.stringify(real));
  assert.deepEqual((await run({ op: 'list', serial: 'S' })).map((r) => r.jobId), [real.jobId, planted.jobId]);
});

test('SATA: a planted record or password of a new job does not go after one that only root can write', async () => {
  const b = make(true), store = b.store();
  store.prepare();
  await store.writeRecord({ jobId: 'j1', serial: 'S', createdAt: '2026-01-01' });
  await store.savePassword({ jobId: 'j1', serial: 'S', createdAt: '2026-01-01' }, new Secret('pw'));
  for (const kind of ['records', 'passwords']) b.fs.mkdirs(`/app/data/ata-protected/${kind}`, 0o700, 1000);
  b.fs.raw.writeFileSync('/app/data/ata-protected/records/j2.json', JSON.stringify({ order: 1000, record: { jobId: 'j2', serial: 'S', createdAt: '2099-01-01' } }));
  const password = b.fs.raw.readFileSync(`${SYSTEM}/ata-protected/passwords/j1.ata-password`, 'utf8');
  b.fs.raw.writeFileSync('/app/data/ata-protected/passwords/j2.ata-password', password.replaceAll('j1', 'j2').replace(/"order": ?1\b/, '"order":1000'));
  store.close();
  // A later job reads what is there by then.
  const later = b.store();
  assert.deepEqual((await later.listRecords('S')).map((r) => r.jobId), ['j2', 'j1']);
  const found = await later.findPasswords('S');
  assert.deepEqual(found.map((p) => p.jobId), ['j2', 'j1']);
  for (const p of found) p.secret.wipe();
  later.close();
});
