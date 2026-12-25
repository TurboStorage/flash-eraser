// What another account can do to the app's data folder while root works in it: a folder swapped mid-way, a pipe where
// a file is expected, files that are not root's. Real files in a temporary folder.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { ensureDir, sweepData, sweepPayloads, rootOnlyFile, onOwnerlessAppFs, OWNERLESS_WARNING } from '../../src/server/app-data.js';

const root = process.platform === 'linux' && process.getuid?.() === 0;
const needsRoot = root ? false : 'needs Linux and root';
const make = () => fs.realpathSync(fs.mkdtempSync(path.join(tmpdir(), 'fe-swap-')));

test('a folder swapped for a link while it is made: nothing outside data changes its owner', { skip: needsRoot }, () => {
  const top = make();
  try {
    const victim = path.join(top, 'victim'), data = path.join(top, 'data');
    fs.mkdirSync(victim);
    const swap = (p) => { fs.mkdirSync(p); fs.rmdirSync(p); fs.symlinkSync(victim, p); };
    assert.throws(() => ensureDir(data, top, { mkdir: swap, owner: { uid: 1000, gid: 1000 }, chown: fs.chownSync }), /link/);
    assert.equal(fs.statSync(victim).uid, 0);
  } finally { fs.rmSync(top, { recursive: true, force: true }); }
});

test('only the folder this call made is handed to the sudo user', { skip: needsRoot }, () => {
  const top = make();
  try {
    const data = path.join(top, 'data');
    // Someone else makes it between the look and the mkdir: it is left as it is.
    const beaten = (p) => { fs.mkdirSync(p); throw Object.assign(new Error('there'), { code: 'EEXIST' }); };
    ensureDir(data, top, { mkdir: beaten, owner: { uid: 1000, gid: 1000 }, chown: fs.chownSync });
    assert.equal(fs.statSync(data).uid, 0);
    ensureDir(path.join(data, 'jobs'), top, { owner: { uid: 1000, gid: 1000 } });
    assert.equal(fs.statSync(path.join(data, 'jobs')).uid, 1000);
  } finally { fs.rmSync(top, { recursive: true, force: true }); }
});

test('a swept folder swapped during the sweep: nothing in what takes its place is removed', { skip: needsRoot }, () => {
  const top = make();
  try {
    const data = path.join(top, 'data'), scans = path.join(data, 'scans'), outside = path.join(top, 'outside');
    const old = new Date(Date.now() - 9 * 24 * 3600 * 1000);
    fs.mkdirSync(scans, { recursive: true }); fs.mkdirSync(outside);
    for (const dir of [scans, outside]) { fs.writeFileSync(path.join(dir, 'old.stop'), 'x'); fs.utimesSync(path.join(dir, 'old.stop'), old, old); }
    let swapped = false;
    const swap = () => { if (swapped) return; swapped = true; fs.renameSync(scans, `${scans}.moved`); fs.symlinkSync(outside, scans); };
    sweepData({ root: data, rm: (p, o) => { swap(); fs.rmSync(p, o); }, fs: { ...fs, unlinkSync: (p) => { swap(); fs.unlinkSync(p); } } });
    assert.equal(swapped, true);
    assert.equal(fs.existsSync(path.join(outside, 'old.stop')), true);
  } finally { fs.rmSync(top, { recursive: true, force: true }); }
});

test('old folders in data are removed with what is in them; a link in them is removed, not followed', { skip: needsRoot }, () => {
  const top = make();
  try {
    const data = path.join(top, 'data'), run = path.join(data, 'runs', 'old'), outside = path.join(top, 'outside');
    fs.mkdirSync(path.join(run, 'in'), { recursive: true }); fs.mkdirSync(outside); fs.writeFileSync(path.join(outside, 'keep'), 'x');
    fs.writeFileSync(path.join(run, 'in', 'f'), 'x'); fs.symlinkSync(outside, path.join(run, 'in', 'out'));
    const old = new Date(Date.now() - 9 * 24 * 3600 * 1000);
    fs.utimesSync(run, old, old);
    assert.deepEqual(sweepData({ root: data }), { removed: [run], failed: [] });
    assert.equal(fs.existsSync(run), false); assert.equal(fs.existsSync(path.join(outside, 'keep')), true);
  } finally { fs.rmSync(top, { recursive: true, force: true }); }
});

test('a pipe in place of a job record does not stop the restore check', { skip: process.platform !== 'linux' ? 'needs a named pipe' : false }, () => {
  const top = make();
  try {
    assert.equal(spawnSync('mkfifo', [path.join(top, 'j.json')]).status, 0);
    const mod = pathToFileURL(fileURLToPath(new URL('../../src/windows/win-restore.js', import.meta.url))).href;
    const code = `const { jobRecordBlocker } = await import(${JSON.stringify(mod)}); console.log(jobRecordBlocker({ dir: ${JSON.stringify(top)}, jobId: 'j' }));`;
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], { timeout: 10000, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr || 'blocked on the pipe');
    assert.match(r.stdout, /could not be read/);
  } finally { fs.rmSync(top, { recursive: true, force: true }); }
});

test('a file of mode 0600 with another owner is not root\'s', () => {
  const st = { isFile: () => true, uid: 1000, mode: 0o100600, dev: 1 };
  assert.throws(() => rootOnlyFile(st, { stat: () => ({ dev: 2 }) }), { code: 'ENOTROOTONLY' });
  assert.doesNotThrow(() => rootOnlyFile({ ...st, uid: 0 }));
});

test('where the file system of the app keeps no owners, a file is accepted with a warning; not one from elsewhere', () => {
  const mounts = (type) => () => `20 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 20 8:2 / /media/stick rw shared:1 - ${type} /dev/sdb1 rw\n`;
  const deps = (type, code = { uid: 1000, mode: 0o100777, dev: 7 }) => ({ appRoot: '/media/stick/app', mounts: mounts(type), stat: () => code });
  const st = { uid: 1000, mode: 0o100777, dev: 7 };
  for (const type of ['vfat', 'exfat', 'ntfs3', 'fuseblk']) {
    const told = [];
    rootOnlyFile(st, { ...deps(type), warn: (w) => told.push(w) });
    assert.deepEqual(told, [OWNERLESS_WARNING], type);
  }
  assert.equal(onOwnerlessAppFs(st, deps('ext4')), false);
  // A mount of these kinds that does keep owners: the code is root's, the file another account's.
  assert.throws(() => rootOnlyFile(st, deps('fuseblk', { uid: 0, mode: 0o100755, dev: 7 })), { code: 'ENOTROOTONLY' });
  assert.throws(() => rootOnlyFile(st, deps('ext4')), { code: 'ENOTROOTONLY' });
  assert.throws(() => rootOnlyFile({ ...st, dev: 8 }, deps('vfat')), { code: 'ENOTROOTONLY' }, 'another file system than the app\'s');
});

test('what a killed nvme-cli 1.x run left in /dev/shm goes: only root\'s old folders', () => {
  const dir = make();
  try {
    const left = (name, age) => {
      const d = path.join(dir, name);
      fs.mkdirSync(d); fs.writeFileSync(path.join(d, 'send.bin'), 'payload');
      const at = new Date(Date.now() - age); fs.utimesSync(d, at, at);
      return d;
    };
    const old = left('fe-tcg-old', 3600e3), young = left('fe-tcg-new', 1000), other = left('something', 3600e3);
    const uid = fs.statSync(dir).uid;
    const block = left('fe-blk-old', 3600e3);
    fs.renameSync(path.join(block, 'send.bin'), path.join(block, 'data'));
    fs.utimesSync(block, new Date(Date.now() - 3600e3), new Date(Date.now() - 3600e3));
    assert.deepEqual(sweepPayloads({ dir, uid: uid + 1 }), [], 'another account\'s folder stays');
    assert.deepEqual(sweepPayloads({ dir, uid }).sort(), [block, old].sort());
    assert.equal(fs.existsSync(young) && fs.existsSync(other), true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a folder this account may not list is left without a report', () => {
  const top = make();
  try {
    const data = path.join(top, 'data');
    fs.mkdirSync(path.join(data, 'scripts'), { recursive: true });
    const denied = (p) => { if (String(p).includes('scripts') || String(p).startsWith('/proc/self/fd/')) throw Object.assign(new Error('EPERM'), { code: 'EPERM' }); return fs.readdirSync(p); };
    assert.deepEqual(sweepData({ root: data, fs: { ...fs, readdirSync: denied }, platform: 'win32' }).failed, []);
  } finally { fs.rmSync(top, { recursive: true, force: true }); }
});

test('a mount that gives every file to one user: the new folder is left as it is; a swapped-in folder is refused', { skip: needsRoot }, () => {
  const top = make();
  try {
    // As such a mount behaves: another owner for what root just made, and a change of mode that has no effect.
    const mount = { ...fs, fstatSync: (fd) => { const s = fs.fstatSync(fd); s.uid = 1000; s.mode = 0o40755; return s; }, fchmodSync: () => {}, fchownSync: () => assert.fail('nothing to hand over') };
    assert.doesNotThrow(() => ensureDir(path.join(top, 'data'), top, { fs: mount, owner: { uid: 1000, gid: 1000 } }));
    const victim = path.join(top, 'victim');
    fs.mkdirSync(victim); fs.chownSync(victim, 1000, 1000);
    const swapped = (p) => { fs.mkdirSync(p); fs.rmdirSync(p); fs.renameSync(victim, p); };
    assert.throws(() => ensureDir(path.join(top, 'other'), top, { mkdir: swapped, owner: { uid: 1000, gid: 1000 } }), /not a plain folder/);
  } finally { fs.rmSync(top, { recursive: true, force: true }); }
});

test('Windows: the folder being swept cannot be replaced, so nothing outside is removed', { skip: process.platform !== 'win32' ? 'the current-directory lock is Windows' : false }, () => {
  const top = make();
  try {
    const data = path.join(top, 'data'), scans = path.join(data, 'scans'), outside = path.join(top, 'outside');
    const old = new Date(Date.now() - 9 * 24 * 3600 * 1000);
    fs.mkdirSync(path.join(scans, 'deep'), { recursive: true }); fs.mkdirSync(path.join(outside, 'deep'), { recursive: true });
    for (const dir of [scans, outside]) for (const name of ['old.stop', path.join('deep', 'x')]) fs.writeFileSync(path.join(dir, name), 'x');
    for (const name of ['old.stop', 'deep']) fs.utimesSync(path.join(scans, name), old, old);
    let tried = 0;
    const swap = () => {
      tried++;
      try { fs.renameSync(scans, `${scans}.moved`); fs.symlinkSync(outside, scans, 'junction'); } catch { /* held */ }
    };
    const r = sweepData({ root: data, rm: (p, o) => { swap(); fs.rmSync(p, o); }, fs: { ...fs, unlinkSync: (p) => { swap(); fs.unlinkSync(p); } } });
    assert.ok(tried > 0);
    assert.equal(fs.existsSync(path.join(outside, 'old.stop')) && fs.existsSync(path.join(outside, 'deep', 'x')), true);
    assert.equal(r.removed.length, 2, r.failed.join());
  } finally { fs.rmSync(top, { recursive: true, force: true }); }
});

test('Windows: a held folder cannot be moved, and a junction is not held', { skip: process.platform !== 'win32' ? 'Windows folder handles' : false }, async () => {
  const { holdWindowsFolder } = await import('../../src/server/app-data.js');
  const top = make();
  try {
    const real = path.join(top, 'real'), junction = path.join(top, 'junction');
    fs.mkdirSync(path.join(real, 'sub'), { recursive: true });
    fs.symlinkSync(real, junction, 'junction');
    assert.throws(() => holdWindowsFolder(junction), /not a plain folder/);
    const release = holdWindowsFolder(path.join(real, 'sub'));
    assert.throws(() => fs.renameSync(path.join(real, 'sub'), path.join(real, 'moved')));
    assert.throws(() => fs.renameSync(real, `${real}.moved`));
    // The held folder stays non-empty, so it cannot be made a junction.
    const kept = path.join(real, 'sub', release.sentinel);
    assert.deepEqual(fs.readdirSync(path.join(real, 'sub')), [release.sentinel]);
    assert.throws(() => fs.unlinkSync(kept));
    assert.throws(() => fs.renameSync(kept, `${kept}.x`));
    release();
    assert.deepEqual(fs.readdirSync(path.join(real, 'sub')), []);
    fs.renameSync(real, `${real}.moved`);
    // Koffi is taken from the app's own folder only.
    assert.throws(() => holdWindowsFolder(top, { root: path.join(top, 'elsewhere') }), /is missing/);
  } finally { fs.rmSync(top, { recursive: true, force: true }); }
});

test('Windows: a subfolder turned into a junction as the sweep reaches it loses nothing outside', { skip: process.platform !== 'win32' ? 'junctions are Windows' : false }, () => {
  const top = make();
  try {
    const data = path.join(top, 'data'), deep = path.join(data, 'scans', 'deep'), outside = path.join(top, 'outside');
    fs.mkdirSync(deep, { recursive: true }); fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'x'), 'x');
    const old = new Date(Date.now() - 9 * 24 * 3600 * 1000);
    fs.utimesSync(deep, old, old);
    let looked = 0;
    // The sweep looks twice: for the age, then before it opens the folder.
    const lstatSync = (p) => { const st = fs.lstatSync(p); if (p === deep && ++looked === 2) { fs.rmdirSync(deep); fs.symlinkSync(outside, deep, 'junction'); } return st; };
    const r = sweepData({ root: data, fs: { ...fs, lstatSync } });
    assert.equal(looked >= 2, true);
    assert.equal(fs.existsSync(path.join(outside, 'x')), true);
    assert.match(r.failed.join(), /not a plain folder/);
  } finally { fs.rmSync(top, { recursive: true, force: true }); }
});

test('Windows: a server that is not elevated removes a run folder it may delete from but not add to', { skip: process.platform !== 'win32' ? 'Windows ACLs' : false }, async (t) => {
  const { holdWindowsFolder } = await import('../../src/server/app-data.js');
  const { execFileSync } = await import('node:child_process');
  const top = make();
  const icacls = (...a) => execFileSync(path.join(process.env.SystemRoot, 'System32', 'icacls.exe'), a, { stdio: 'pipe' });
  const data = path.join(top, 'data'), run = path.join(data, 'runs', 'FlashEraser-run-x');
  try {
    fs.mkdirSync(run, { recursive: true });
    fs.writeFileSync(path.join(run, 'result.json'), '{}');
    const old = new Date(Date.now() - 9 * 24 * 3600 * 1000);
    fs.utimesSync(run, old, old);
    // As elevated-paths.js leaves it: Users may read and delete, and add nothing.
    icacls(run, '/inheritance:r', '/grant:r', '*S-1-5-32-545:(OI)(CI)(RX,D)');
    try { fs.writeFileSync(path.join(run, 'probe'), ''); return t.skip('this process is elevated or may add files anyway'); } catch (e) { if (e.code !== 'EPERM') throw e; }
    assert.throws(() => holdWindowsFolder(run, { elevated: true }), /Windows error 5/);
    const r = sweepData({ root: data });
    assert.deepEqual(r.failed, []);
    assert.equal(fs.existsSync(run), false);
  } finally {
    if (fs.existsSync(run)) icacls(run, '/reset', '/T');
    fs.rmSync(top, { recursive: true, force: true });
  }
});

test('a progress file that cannot be written ends neither the scan nor the process, and is said once', async () => {
  const { runLinuxScan } = await import('../../src/linux/linux-scan.js');
  const top = make();
  try {
    const image = path.join(top, 'disk.img');
    fs.writeFileSync(image, Buffer.alloc(4 * 1048576));
    fs.writeFileSync(path.join(top, 'blocker'), 'a file where the folder should be');
    let shown = 0;
    const r = await runLinuxScan(image, { chunkMiB: 1, threads: 1, progressPath: path.join(top, 'blocker', 'p.json'), onProgress: () => { shown++; throw new Error('view'); }, nativeSpawn: () => null });
    assert.equal(r.ok, true, r.error);
    assert.ok(shown >= 1);
    assert.match(r.ProgressError, /could not be written/);
  } finally { fs.rmSync(top, { recursive: true, force: true }); }
});
