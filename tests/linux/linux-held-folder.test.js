// The held job folders: a folder put in place of another at any point gets nothing written and nothing read. The
// swaps run on a file system in memory; the last tests use real folders, as root on Linux. No device is opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as realFs from 'node:fs';
import path from 'node:path';
import { holdFolder } from '../../src/linux/linux-held-folder.js';
import { createLinuxAtaStore, movedText } from '../../src/linux/linux-ata-store.js';
import { createPasswordFile } from '../../src/linux/linux-ata-password.js';
import { fileRecords } from '../../src/scsi/scsi-records.js';
import { Secret } from '../../src/ata/ata-secret.js';
import { memFs } from '../kits/linux-memfs-test-kit.js';
import { linuxBench, SERIAL } from '../kits/linux-ata-test-kit.js';

const TOP = '/app', ATA = '/app/data/ata-protected', SAS = '/app/data/sas-secure';
const PASSWORD = 'Abcd2345Evil';
const JOB = '11111111-1111-4111-8111-111111111111';
const PLANTED = '22222222-2222-4222-8222-222222222222';

const tree = () => {
  const fs = memFs();
  fs.mkdirs(TOP);
  fs.mkdirs(`${TOP}/data`, 0o755, 1000);
  return fs;
};
const ataStore = (fs) => createLinuxAtaStore({ root: ATA, top: TOP, fs, makeParent: () => {} });

// What a user who owns data could put in the folder's place: the same names, with a believable record and files.
function decoy(fs, at) {
  for (const sub of ['', '/records', '/originals', '/passwords']) fs.mkdirs(`${at}${sub}`, 0o700, 1000);
  const put = (p, value) => fs.raw.writeFileSync(p, JSON.stringify(value));
  put(`${at}/records/${PLANTED}.json`, { jobId: PLANTED, serial: 'S', createdAt: 'x', planted: true });
  put(`${at}/originals/${JOB}.json`, ['planted']);
  put(`${at}/passwords/${PLANTED}.ata-password`, { jobId: PLANTED, serial: 'S', createdAt: 'x', password: 'planted' });
}

// Runs scenario once to count its calls, then again with the folder swapped before each one of them.
async function atEveryPoint(dir, scenario) {
  const clean = tree();
  await scenario(clean, false);
  const total = clean.calls;
  assert.ok(total > 10);
  for (let point = 1; point <= total; point++) {
    const fs = tree();
    let before = null, theirs = null;
    fs.hook = (n) => {
      if (n !== point) return;
      fs.hook = null;
      try { fs.raw.renameSync(dir, `${dir}.moved`); } catch (e) { if (e.code !== 'ENOENT') throw e; }
      decoy(fs, dir);
      before = fs.tree(dir);
      theirs = new Set(fs.nodes(dir).filter((n2) => n2.type === 'file'));
      fs.opened.length = 0;
    };
    await scenario(fs, true);
    assert.ok(before, `point ${point} was reached`);
    assert.deepEqual(fs.tree(dir), before, `point ${point}: the other folder is unchanged`);
    assert.equal(fs.opened.some((n) => theirs.has(n)), false, `point ${point}: no file of the other folder was opened`);
    assert.equal(fs.openCount(), 0, `point ${point}: every descriptor is closed`);
  }
}

// A step refused because the folder changed is fine; what it returns must never be the planted content.
const tolerate = async (swapped, body) => { try { await body(); } catch (e) { if (!swapped || e instanceof assert.AssertionError) throw e; } };
const notPlanted = (value) => assert.equal(JSON.stringify(value).includes('planted'), false);

test('SATA records: save and list', () => atEveryPoint(ATA, async (fs, swapped) => {
  const store = ataStore(fs);
  try {
    await tolerate(swapped, async () => {
      await store.writeRecord({ jobId: JOB, serial: 'S', createdAt: 'x' });
      await store.writeRecord({ jobId: JOB, serial: 'S', createdAt: 'x', n: 2 });
      notPlanted(await store.listRecords('S'));
    });
  } finally { store.close(); }
}));

test('SATA saved blocks: save, read and delete', () => atEveryPoint(ATA, async (fs, swapped) => {
  const store = ataStore(fs);
  try {
    await tolerate(swapped, async () => {
      await store.saveOriginals(JOB, ['mine']);
      notPlanted(await store.readOriginals(JOB));
      await store.deleteOriginals(JOB);
    });
  } finally { store.close(); }
}));

test('password files: create, list and delete', () => atEveryPoint(ATA, async (fs, swapped) => {
  const store = ataStore(fs);
  try {
    await tolerate(swapped, async () => {
      await store.savePassword({ jobId: JOB, serial: 'S', method: 'm', createdAt: 'x' }, new Secret(PASSWORD));
      const all = await store.findPasswords('S');
      assert.deepEqual(all.map((p) => p.secret.reveal()), [PASSWORD]);
      await store.deletePassword(JOB);
    });
  } finally { store.close(); }
}));

test('SAS records: save and list', () => atEveryPoint(SAS, async (fs, swapped) => {
  const record = fileRecords({ dir: SAS, hold: ({ create }) => holdFolder(SAS, { top: TOP, fs, create }) });
  try {
    await tolerate(swapped, async () => {
      await record({ op: 'save', record: { jobId: JOB, serial: 'S', createdAt: 'x' } });
      notPlanted(await record({ op: 'list', serial: 'S' }));
    });
  } finally { record.close(); }
}));

test('a folder replaced during the job: the files stay in the held one, and the text says where they are not', async () => {
  const fs = tree();
  const store = ataStore(fs);
  store.prepare();
  fs.raw.renameSync(ATA, `${ATA}.moved`);
  decoy(fs, ATA);
  await store.writeRecord({ jobId: JOB, serial: 'S', createdAt: 'x' });
  assert.ok(fs.raw.readFileSync(`${ATA}.moved/records/${JOB}.json`, 'utf8').includes(JOB));
  assert.deepEqual(store.warnings, [movedText(ATA)]);
  assert.equal(store.passwordFile(JOB), path.join(ATA, 'passwords', `${JOB}.ata-password`));
  await assert.rejects(store.savePassword({ jobId: JOB, serial: 'S' }, new Secret(PASSWORD)), { code: 'EFOLDERMOVED' });
  store.close();
  assert.equal(fs.openCount(), 0);
});

test('the SAS records say once that the folder was replaced', async () => {
  const fs = tree(), notes = [];
  const record = fileRecords({ dir: SAS, notes, hold: ({ create }) => holdFolder(SAS, { top: TOP, fs, create }) });
  await record({ op: 'save', record: { jobId: JOB, serial: 'S' } });
  assert.deepEqual(notes, []);
  fs.raw.renameSync(SAS, `${SAS}.moved`);
  await record({ op: 'save', record: { jobId: JOB, serial: 'S' } });
  await record({ op: 'save', record: { jobId: JOB, serial: 'S' } });
  assert.equal(notes.length, 1);
  assert.match(notes[0], /are not in \/app\/data\/sas-secure/);
  record.close();
});

test('a SAS list of a drive with no records makes no folder', async () => {
  const fs = tree();
  const record = fileRecords({ dir: SAS, hold: ({ create }) => holdFolder(SAS, { top: TOP, fs, create }) });
  assert.deepEqual(await record({ op: 'list', serial: 'S' }), []);
  assert.throws(() => fs.raw.lstatSync(SAS), { code: 'ENOENT' });
  assert.equal(fs.openCount(), 0);
});

test('no link is followed, /proc must be there, and a refusal leaves no descriptor open', () => {
  const linked = memFs();
  linked.mkdirs(TOP);
  linked.mkdirs('/elsewhere/ata-protected', 0o700);
  linked.raw.symlinkSync('/elsewhere', `${TOP}/data`);
  assert.throws(() => holdFolder(ATA, { top: TOP, fs: linked, create: true }), /data is a link or not a folder/);
  assert.equal(linked.openCount(), 0);

  const noProc = memFs({ proc: false });
  noProc.mkdirs(`${TOP}/data`);
  assert.throws(() => holdFolder(ATA, { top: TOP, fs: noProc, create: true }), /\/proc is not mounted/);
  assert.throws(() => noProc.raw.lstatSync(ATA), { code: 'ENOENT' }, 'nothing was made');
  assert.equal(noProc.openCount(), 0);

  for (const [mode, owner] of [[0o700, 1000], [0o750, 0]]) {
    const fs = tree();
    fs.mkdirs(ATA, mode, owner);
    assert.throws(() => holdFolder(ATA, { top: TOP, fs }), /only root can open/);
    assert.throws(() => ataStore(fs).prepare(), /only root can open/);
    assert.equal(fs.openCount(), 0);
  }
  const sub = tree();
  sub.mkdirs(ATA, 0o700);
  sub.mkdirs('/elsewhere');
  sub.raw.symlinkSync('/elsewhere', `${ATA}/passwords`);
  assert.throws(() => ataStore(sub).prepare(), /passwords is a link/);
  assert.equal(sub.openCount(), 0);
  assert.throws(() => holdFolder('/other', { top: TOP, fs: tree() }), /outside/);
});

test('nothing is made in a held folder that was opened to others afterwards', async () => {
  const fs = tree();
  const store = ataStore(fs);
  store.prepare();
  fs.nodes(`${ATA}/records`)[0].mode = 0o755;
  await assert.rejects(store.writeRecord({ jobId: JOB, serial: 'S' }), /only root can open/);
  assert.deepEqual(fs.raw.readdirSync(`${ATA}/records`), []);
  store.close();
});

test('what an error says names the real folder, not the descriptor', () => {
  const fs = tree();
  const folder = holdFolder(ATA, { top: TOP, fs, create: true });
  assert.throws(() => folder.open('missing', 0), (e) => e.path === `${ATA}/missing` && !e.message.includes('/proc'));
  assert.throws(() => folder.open('../x', 0), RangeError);
  folder.close();
  assert.throws(() => folder.list(), /closed/);
});

// Folder replaced between the saving of the password file and SET PASSWORD: nothing is sent for it.
test('a folder replaced before SET PASSWORD: it is not sent, and the result says why', async () => {
  const b = linuxBench();
  try {
    const got = await b.run('erase', { onSecret: () => { b.swapFolder(); return true; } });
    assert.equal(got.ok, false);
    assert.equal(b.changes().length, 0);
    assert.equal(got.sent, false);
    assert.match(got.error, /are not in /);
    assert.ok(got.warnings.some((w) => /are not in /.test(w)));
  } finally { b.done(); }
});

test('a folder replaced after SET PASSWORD: the erase goes on and the result says where the files are not', async () => {
  const b = linuxBench();
  try {
    const send = b.deps.send;
    b.deps.send = async (req) => {
      const out = await send(req);
      if (req.calls[0].name === 'security-set-password') b.swapFolder();
      return out;
    };
    const got = await b.run();
    assert.equal(got.ok, true);
    assert.equal(b.sim.state().security, 'SEC1');
    assert.ok(got.warnings.some((w) => /are not in /.test(w)));
  } finally { b.done(); }
});

test('a job closes what it held', async () => {
  const b = linuxBench();
  try {
    assert.equal((await b.run()).ok, true);
    assert.equal((await b.store.listRecords(SERIAL)).length, 1);
    b.store.close();
    assert.equal(b.fs.openCount(), 0);
  } finally { b.done(); }
});

const needsRoot = process.platform !== 'linux' || process.getuid?.() !== 0 ? 'needs Linux and root: real folder descriptors, /proc, owners and modes' : false;

test('real folders: a folder put in place of a held one gets nothing, and none of its files is read', { skip: needsRoot }, async () => {
  const top = realFs.mkdtempSync('/root/fe-held-');
  try {
    const root = `${top}/data/p`;
    realFs.mkdirSync(`${top}/data`);
    const store = createLinuxAtaStore({ root, top, makeParent: () => {} });
    store.prepare();
    realFs.renameSync(root, `${root}.moved`);
    for (const sub of ['', '/records', '/originals', '/passwords']) realFs.mkdirSync(`${root}${sub}`, { mode: 0o700 });
    realFs.writeFileSync(`${root}/records/${PLANTED}.json`, JSON.stringify({ jobId: PLANTED, serial: 'S' }), { mode: 0o600 });
    await store.writeRecord({ jobId: JOB, serial: 'S', createdAt: 'x' });
    await store.saveOriginals(JOB, [1]);
    assert.deepEqual((await store.listRecords('S')).map((r) => r.jobId), [JOB]);
    assert.deepEqual(await store.readOriginals(JOB), [1]);
    assert.deepEqual(realFs.readdirSync(`${root}/records`), [`${PLANTED}.json`]);
    assert.deepEqual(realFs.readdirSync(`${root}/originals`), []);
    assert.equal(realFs.readdirSync(`${root}.moved/records`).length, 1);
    assert.equal(store.movedAway(), true);
    await assert.rejects(store.savePassword({ jobId: JOB, serial: 'S' }, new Secret(PASSWORD)), { code: 'EFOLDERMOVED' });
    assert.deepEqual(realFs.readdirSync(`${root}/passwords`), []);
    store.close();
  } finally { realFs.rmSync(top, { recursive: true, force: true }); }
});

test('real folders: a password file is made through the held folder, and a link at data is refused', { skip: needsRoot }, () => {
  const top = realFs.mkdtempSync('/root/fe-held-');
  try {
    const folder = holdFolder(`${top}/data/p`, { top, create: true });
    realFs.renameSync(`${top}/data`, `${top}/moved`);
    realFs.mkdirSync(`${top}/data/p`, { recursive: true, mode: 0o700 });
    createPasswordFile(folder, 'j.ata-password', { jobId: 'j', serial: 'S' }, new Secret(PASSWORD));
    assert.deepEqual(realFs.readdirSync(`${top}/data/p`), []);
    assert.deepEqual(realFs.readdirSync(`${top}/moved/p`), ['j.ata-password']);
    assert.equal(folder.atRealPath(), false);
    folder.close();
    realFs.rmSync(`${top}/data`, { recursive: true });
    realFs.symlinkSync(`${top}/moved`, `${top}/data`);
    assert.throws(() => holdFolder(`${top}/data/p`, { top }), /link or not a folder/);
  } finally { realFs.rmSync(top, { recursive: true, force: true }); }
});

test('a drive that states no erase time, or only "more than 508 minutes", gets the longest SG_IO limit for the erase', async () => {
  for (const eraseWord89 of [0, 255]) {
    const b = linuxBench({ eraseWord89 });
    try {
      const r = await b.run();
      assert.equal(r.ok, true, r.error);
      const erase = b.changes().find((c) => c.regs.command === 0xf4);
      assert.equal(erase.timeout, 4_294_967_000, `word 89 = ${eraseWord89}`);
    } finally { b.done(); }
  }
});

test('records are listed in the order they were first written, whatever the clock said', async () => {
  const fs = tree(), store = ataStore(fs);
  const rec = (jobId, createdAt, n) => ({ jobId, serial: 'S', createdAt, n });
  store.prepare();
  // A file that holds the record alone counts as older than any numbered one.
  fs.raw.writeFileSync(`${ATA}/records/old.json`, JSON.stringify(rec('old', '2031')));
  await store.writeRecord(rec('z', '2030', 1));
  await store.writeRecord(rec('a', '2020', 1));
  await store.writeRecord(rec('z', '2030', 2));
  assert.deepEqual((await store.listRecords('S')).map((r) => [r.jobId, r.n]), [['old', undefined], ['z', 2], ['a', 1]]);
  store.close();
});

test('the password file keeps the model and size it was given', async () => {
  const fs = tree(), store = ataStore(fs);
  store.prepare();
  await store.savePassword({ jobId: JOB, serial: 'S', method: 'ata-security-erase', createdAt: 'x', driveModel: 'Sim', driveSize: 512 }, new Secret(PASSWORD));
  const [p] = await store.findPasswords('S');
  assert.deepEqual([p.driveModel, p.driveSize], ['Sim', 512]);
  p.secret.wipe();
  store.close();
});

test('every SAS record save checks the held folder again', async () => {
  const fs = tree();
  const record = fileRecords({ dir: SAS, hold: ({ create }) => holdFolder(SAS, { top: TOP, fs, create }) });
  await record({ op: 'save', record: { jobId: JOB, serial: 'S' } });
  fs.nodes(SAS)[0].mode = 0o755;
  await assert.rejects(record({ op: 'save', record: { jobId: PLANTED, serial: 'S' } }), /only root can open/);
  assert.equal(fs.raw.readdirSync(SAS).length, 1);
  record.close();
});

test('the refusal of a folder says to rename and keep it, never to remove it', () => {
  const fs = tree();
  fs.mkdirs(ATA, 0o755, 1000);
  assert.throws(() => ataStore(fs).prepare(), (e) => /Rename it and keep it \(do not remove it/.test(e.message) && /Recovery panel/.test(e.message));
});

test('a new folder is flushed into its parent', () => {
  const fs = tree(), synced = [];
  const sync = fs.fsyncSync;
  fs.fsyncSync = (fd) => { synced.push(fs.raw.fstatSync(fd).ino); sync(fd); };
  const folder = holdFolder(ATA, { top: TOP, fs, create: true });
  const sub = folder.sub('records', { create: true });
  // data was there before and never flushed.
  for (const parent of [TOP, `${TOP}/data`, ATA]) assert.ok(synced.includes(fs.raw.lstatSync(parent).ino), parent);
  sub.close();
  folder.close();
});

test('a temporary file a killed write left is removed when the folder is opened, a new one is not', () => {
  const fs = tree();
  fs.mkdirs(`${ATA}/originals`, 0o700);
  const put = (name, age) => {
    const p = `${ATA}/originals/${name}`;
    fs.raw.writeFileSync(p, 'blocks');
    fs.nodes(p)[0].mtimeMs = Date.now() - age;
  };
  const day = 24 * 60 * 60 * 1000;
  put('a.json.0123456789ab.tmp', 2 * day);
  put('b.json.0123456789ab.tmp', 1000);
  put('c.json', 2 * day);
  const store = ataStore(fs);
  store.prepare();
  assert.deepEqual(fs.raw.readdirSync(`${ATA}/originals`), ['b.json.0123456789ab.tmp', 'c.json']);
  store.close();
});

test('saved passwords are listed in the order they were saved, whatever the clock said', async () => {
  const fs = tree(), store = ataStore(fs);
  store.prepare();
  for (const [jobId, createdAt] of [['z', '2030'], ['a', '2020']]) await store.savePassword({ jobId, serial: 'S', createdAt }, new Secret(PASSWORD));
  assert.deepEqual((await store.findPasswords('S')).map((p) => p.jobId), ['z', 'a']);
  store.close();
});

test('the warning about a replaced folder is also on forget and on an error return', async () => {
  for (const action of ['forget', 'inspect']) {
    const b = linuxBench();
    try {
      b.store.prepare();
      b.swapFolder();
      // inspect: the job ends by a thrown error after the folder was replaced.
      const over = action === 'forget' ? { jobId: JOB } : { onLive: () => {} };
      if (action === 'inspect') b.deps.isLibata = async () => { throw new Error('boom'); };
      const r = await b.run(action, over);
      assert.ok((r.warnings ?? []).includes(movedText(b.root)), `${action}: ${JSON.stringify(r)}`);
    } finally { b.done(); }
  }
});
