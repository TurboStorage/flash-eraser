// A job whose intent record cannot be written must not start (a crash would leave no
// "interrupted" record), and a failed save of the final record is reported, not swallowed.
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile, readFile, readdir, mkdir, link, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createJobRunner, fileJobStore, recoverInterruptedJobs } from '../../src/erase/erase-jobs.js';

const device = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', model: 'Test SSD', serial: '0000_0000_0000_0001.', size: 2000398934016, bus: 'NVMe' };
const info = { identifyController: { model: 'Test SSD', serial: 'TEST0000000000000001', firmware: 'FW1' } };
const shown = (d) => ({ confirm: 'ERASE', expected: driveIdentity(d, info.identifyController.serial) });
const plan = () => ({ methods: [{ method: 'overwrite', label: 'Overwrite', assurance: 'clear', available: true, blockers: [] }] });
const tick = () => new Promise((r) => setTimeout(r, 10));

function runner(over = {}) {
  const calls = [], removed = [];
  const r = createJobRunner({ platform: 'win32', query: async () => info, plan, isAdmin: async () => true, runDir: (id) => `C:\\ProgramData\\FlashEraser-run-${id}`, removeRun: (id) => removed.push(id), readText: async () => '{}',
    executors: { overwrite: async (...a) => { calls.push(a); return { sent: true, ok: true, verified: 'sample', mismatches: 0, steps: ['wrote'], result: 'ok' }; } },
    operator: 'tester', host: 'pc', ...over });
  return { r, calls, removed };
}

test('the intent record cannot be written (jobs folder unwritable) -> refused, nothing runs, run folder removed, slot free', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'fe-m5-'));
  try {
    await writeFile(join(dir, 'blocker'), 'a file where the jobs folder should be');
    const { r, calls, removed } = runner({ store: fileJobStore(join(dir, 'blocker', 'jobs')) });
    const res = await r.start({ device, methodId: 'overwrite', ...shown(device) });
    assert.equal(res.status, 500); assert.match(res.error, /job record could not be written/i); assert.equal(res.jobId, undefined);
    await tick();
    assert.equal(calls.length, 0, 'no executor ran');
    assert.equal(removed.length, 1, 'the admin-only run folder made for this job is removed');
    assert.equal(r.busy(), false); assert.deepEqual(await r.list(), []);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('the final record cannot be saved -> the job still finishes, the slot frees, and status reports the save error', async () => {
  let saves = 0;
  const store = { save: async () => { if (++saves > 1) throw new Error('EACCES: permission denied'); }, list: async () => [] };
  const { r, calls, removed } = runner({ store });
  const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device) });
  await tick(); await tick();
  assert.equal(calls.length, 1); assert.equal(saves, 2);
  const st = await r.status(jobId);
  assert.equal(st.state, 'passed'); assert.equal(st.certificateReady, true);
  assert.match(st.recordSaveError, /final job record was not saved: EACCES/);
  assert.equal(r.busy(), false); assert.deepEqual(removed, [jobId], 'progress cleanup still ran');
  assert.match((await r.list()).find((x) => x.id === jobId).recordSaveError, /EACCES/);
});

test('with a writable store no save error is reported', async () => {
  const { r } = runner({ store: { save: async () => {}, list: async () => [] } });
  const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device) });
  await tick(); await tick();
  assert.equal((await r.status(jobId)).recordSaveError, null);
});

// Stale "running" records: a server that died mid-job leaves data\jobs\<id>.json at "running", which
// made the CLI restore (win-restore.js jobRecordBlocker) refuse forever. The next server start marks
// such a record "interrupted" unless its owner process may still be running.
const OTHER = { pid: 4242, instance: '11111111-1111-4111-8111-111111111111', startedAt: '2026-11-22T00:00:00.000Z' };
const id = (n) => `00000000-0000-4000-8000-00000000000${n}`;

test('the intent record and the final record carry the owner stamp of this process', async () => {
  const { PROCESS_OWNER } = await import('../../src/erase/erase-jobs.js');
  const saved = [];
  const { r } = runner({ store: { save: async (rec) => { saved.push(structuredClone(rec)); }, list: async () => [] } });
  await r.start({ device, methodId: 'overwrite', ...shown(device) });
  await tick(); await tick();
  assert.equal(saved.length, 2);
  assert.equal(saved[0].state, 'running');
  for (const rec of saved) assert.deepEqual(rec.owner, { pid: process.pid, instance: PROCESS_OWNER.instance, startedAt: PROCESS_OWNER.startedAt });
  assert.equal(PROCESS_OWNER.pid, process.pid);
});

test('ownerAlive: legacy (no owner) is dead; this process is alive; ESRCH is dead; EPERM, other errors and malformed owners are alive (fail closed)', async () => {
  const { ownerAlive, PROCESS_OWNER } = await import('../../src/erase/erase-jobs.js');
  const kill = (code) => () => { if (code) throw Object.assign(new Error(code), { code }); return true; };
  assert.equal(ownerAlive(undefined), false, 'no owner: a record from an older version');
  assert.equal(ownerAlive(null), false);
  assert.equal(ownerAlive(PROCESS_OWNER, { kill: kill('ESRCH') }), true, 'this process instance: alive whatever kill says');
  assert.equal(ownerAlive(OTHER, { kill: kill(null) }), true, 'pid answers signal 0');
  assert.equal(ownerAlive(OTHER, { kill: kill('ESRCH') }), false, 'no such process');
  assert.equal(ownerAlive(OTHER, { kill: kill('EPERM') }), true, 'exists but not ours to signal');
  assert.equal(ownerAlive(OTHER, { kill: kill('EINVAL') }), true, 'unknown error: alive');
  for (const bad of ['x', 5, { pid: 'abc' }, { pid: -1 }, { pid: 0 }, { pid: 1.5 }]) assert.equal(ownerAlive(bad, { kill: kill('ESRCH') }), true, JSON.stringify(bad));
  assert.equal(ownerAlive({ ...OTHER, pid: process.pid }, { kill: kill(null) }), false, 'our pid but another instance: the old owner is gone (pid reused by us)');
  assert.equal(ownerAlive({ pid: process.pid }, { kill: kill(null) }), true, 'our pid, no instance: cannot tell, alive');
  assert.equal(ownerAlive({ pid: process.pid, instance: PROCESS_OWNER.instance }), true);
});

test('ownerAlive with the real process.kill: a live child process is alive; after it exits it is dead', async () => {
  const { ownerAlive } = await import('../../src/erase/erase-jobs.js');
  const { spawn } = await import('node:child_process');
  const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { stdio: 'ignore', windowsHide: true });
  const exited = new Promise((r) => child.once('exit', r));
  try {
    assert.equal(ownerAlive({ ...OTHER, pid: child.pid }), true, 'running');
  } finally { child.kill(); }
  await exited;
  let dead = false; for (let i = 0; i < 50 && !dead; i++) { dead = !ownerAlive({ ...OTHER, pid: child.pid }); if (!dead) await tick(); }
  assert.equal(dead, true, 'exited: signal 0 reports ESRCH');
});

test('recoverInterruptedJobs: running records whose owner is gone become interrupted (ids, savedBlocks kept); live owners, this process and finished jobs are left alone', async () => {
  const { recoverInterruptedJobs, PROCESS_OWNER } = await import('../../src/erase/erase-jobs.js');
  const dir = await mkdtemp(join(tmpdir(), 'fe-recover-'));
  try {
    const store = fileJobStore(dir);
    const base = { method: 'sanitize-block', label: 'Sanitize', device: { model: 'M', serial: 'S', path: '\\\\.\\PhysicalDrive1' }, startedAt: '2026-11-22T01:00:00Z', finishedAt: null, result: null };
    await store.save({ ...base, id: id(1), state: 'running', savedBlocks: `C:\\x\\${id(1)}.markers.json` });
    await store.save({ ...base, id: id(2), state: 'running', owner: { ...OTHER, pid: 1001 }, savedBlocks: `C:\\x\\${id(2)}.markers.json` });
    await store.save({ ...base, id: id(3), state: 'running', owner: { ...OTHER, pid: 1002 } });
    await store.save({ ...base, id: id(4), state: 'running', owner: PROCESS_OWNER });
    await store.save({ ...base, id: id(5), state: 'passed', owner: { ...OTHER, pid: 1001 } });
    const alive = (o) => (o?.pid === 1002 || o?.instance === PROCESS_OWNER.instance);
    const r = await recoverInterruptedJobs({ store, isAlive: alive, now: () => new Date('2026-11-22T05:00:00Z') });
    assert.deepEqual(r.interrupted.sort(), [id(1), id(2)]); assert.deepEqual(r.kept.sort(), [id(3), id(4)]); assert.deepEqual(r.failed, []);
    const recs = Object.fromEntries((await store.list()).map((x) => [x.id, x]));
    for (const n of [1, 2]) {
      const x = recs[id(n)];
      assert.equal(x.state, 'interrupted'); assert.equal(x.savedBlocks, `C:\\x\\${id(n)}.markers.json`, 'saved-blocks path kept');
      assert.equal(x.method, 'sanitize-block'); assert.deepEqual(x.device, base.device); assert.equal(x.startedAt, base.startedAt);
      assert.equal(x.interrupted.at, '2026-11-22T05:00:00.000Z'); assert.equal(x.interrupted.commandState, 'unknown');
      assert.match(x.interrupted.reason, /not known whether the command reached the drive/i); assert.match(x.note, /server stopped/);
      assert.equal(x.interrupted.detectedByPid, process.pid);
    }
    assert.match(recs[id(1)].interrupted.reason, /no owner stamp/); assert.match(recs[id(2)].interrupted.reason, /pid 1001/);
    assert.deepEqual(recs[id(2)].owner, { ...OTHER, pid: 1001 }, 'owner stamp kept');
    assert.equal(recs[id(3)].state, 'running', 'another live server keeps its job'); assert.equal(recs[id(4)].state, 'running', 'this process keeps its job');
    assert.equal(recs[id(5)].state, 'passed'); assert.equal(recs[id(5)].interrupted, undefined);
    // Second start: nothing left to do.
    assert.deepEqual((await recoverInterruptedJobs({ store, isAlive: alive })).interrupted, []);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('recoverInterruptedJobs: a failed save is reported per record and never throws', async () => {
  const { recoverInterruptedJobs } = await import('../../src/erase/erase-jobs.js');
  const store = { list: async () => [{ id: id(1), state: 'running' }, { id: id(2), state: 'running' }], save: async (rec) => { if (rec.id === id(1)) throw new Error('EACCES'); } };
  const r = await recoverInterruptedJobs({ store, isAlive: () => false });
  assert.deepEqual(r.interrupted, [id(2)]); assert.equal(r.failed.length, 1); assert.equal(r.failed[0].id, id(1)); assert.match(r.failed[0].error, /EACCES/);
  assert.deepEqual(await recoverInterruptedJobs({ store: { list: async () => { throw new Error('gone'); } }, isAlive: () => false }), { interrupted: [], kept: [], failed: [{ id: null, error: 'gone' }] });
});

test('after recovery the CLI restore check passes; a record owned by a live server still refuses it', async () => {
  const { recoverInterruptedJobs } = await import('../../src/erase/erase-jobs.js');
  const { jobRecordBlocker } = await import('../../src/windows/win-restore.js');
  const dir = await mkdtemp(join(tmpdir(), 'fe-recover-cli-'));
  try {
    const store = fileJobStore(dir);
    await store.save({ id: id(1), state: 'running', owner: { ...OTHER, pid: 1001 } });
    await store.save({ id: id(2), state: 'running', owner: { ...OTHER, pid: 1002 } });
    assert.match(jobRecordBlocker({ dir, jobId: id(1) }), /says this job is still running/, 'before recovery');
    await recoverInterruptedJobs({ store, isAlive: (o) => o?.pid === 1002 });
    assert.equal(jobRecordBlocker({ dir, jobId: id(1) }), null, 'interrupted: the restore may run its own evidence checks');
    assert.match(jobRecordBlocker({ dir, jobId: id(2) }), /says this job is still running/, 'live server job: still refused');
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('list(): a record from another live process reads as running; one whose owner is gone reads as interrupted', async () => {
  const store = { save: async () => {}, list: async () => [{ id: id(1), state: 'running', owner: { ...OTHER, pid: 1002 }, startedAt: '2026-11-22T02:00:00Z' }, { id: id(2), state: 'running', owner: { ...OTHER, pid: 1001 }, startedAt: '2026-11-22T01:00:00Z' }] };
  const { r } = runner({ store, isOwnerAlive: (o) => o?.pid === 1002 });
  const [a, b] = await r.list();
  assert.equal(a.id, id(1)); assert.equal(a.state, 'running'); assert.match(a.note, /another Flash Eraser process/);
  assert.equal(b.id, id(2)); assert.equal(b.state, 'interrupted'); assert.match(b.note, /server stopped/);
});

// A failed certificate build is kept in memory on the job; status(), the saved record and list() carry it,
// and the erase panel shows it where the certificate buttons are (index.html #erase-cert-error, erase-ui.js).
test('a certificate builder failure is carried by status(), the saved record and list(), and the panel shows it', async () => {
  const saved = [];
  const store = { save: async (rec) => { saved.push(JSON.parse(JSON.stringify(rec))); }, list: async () => (saved.length ? [saved[saved.length - 1]] : []) };
  const { r } = runner({ store, certify: () => { throw new Error('certificate builder failed'); } });
  const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device) });
  await tick(); await tick();
  const st = await r.status(jobId);
  assert.equal(st.state, 'passed'); assert.equal(st.certificateReady, false);
  assert.match(st.certificateError, /^The certificate could not be built: certificate builder failed\./);
  assert.match(saved[saved.length - 1].certificateError, /certificate builder failed/, 'the saved record carries it');
  assert.match((await r.list()).find((x) => x.id === jobId).certificateError, /certificate builder failed/);
  const html = await readFile(new URL('../../ui/index.html', import.meta.url), 'utf8');
  const ui = await readFile(new URL('../../ui/erase-ui.js', import.meta.url), 'utf8');
  assert.match(html, /<p id="erase-cert-error"[^>]*role="alert"/, 'the panel has a line for it beside the certificate buttons');
  assert.match(ui, /st\.certificateError/, 'the panel reads the status field');
});

test('no certificate failure: status() reports certificateError null', async () => {
  const { r } = runner({ store: { save: async () => {}, list: async () => [] } });
  const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device) });
  await tick(); await tick();
  assert.equal((await r.status(jobId)).certificateError, null);
});

// A refusal because a self-test is running carries selfTestRunning, so the erase panel can offer the abort.
test('a refused start names a running self-test in selfTestRunning (the panel offers Abort self-test)', async () => {
  const blocked = () => ({ selfTestRunning: { current: 'short', currentPercent: 40 }, methods: [{ method: 'overwrite', label: 'Overwrite', assurance: 'clear', available: false, blockers: ['A short self-test is running (40%).'] }] });
  const { r, calls } = runner({ plan: blocked, store: { save: async () => {}, list: async () => [] } });
  const res = await r.start({ device, methodId: 'overwrite', ...shown(device) });
  assert.equal(res.status, 409); assert.match(res.error, /short self-test is running \(40%\)/);
  assert.deepEqual(res.selfTestRunning, { current: 'short', currentPercent: 40 });
  assert.equal(calls.length, 0, 'nothing ran');
});
test('the erase panel offers Abort self-test on a self-test refusal (it opens the existing Tools abort, not a second path)', async () => {
  const html = await readFile(new URL('../../ui/index.html', import.meta.url), 'utf8');
  const ui = await readFile(new URL('../../ui/erase-ui.js', import.meta.url), 'utf8');
  assert.match(html, /<button id="erase-abort-selftest" type="button" hidden>/);
  assert.match(ui, /err\.selfTest = d\.selfTestRunning/); assert.match(ui, /q\('#st-abort'\)/);
  assert.doesNotMatch(ui, /\/api\/selftest/, 'the erase panel does not send the abort itself');
});

test('a record that names another file is not used: recovery writes nothing outside the jobs folder', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'fe-recid-'));
  try {
    const jobs = join(dir, 'jobs'), outside = join(dir, 'outside');
    await mkdir(jobs); await mkdir(outside);
    await writeFile(join(jobs, `${id(1)}.json`), JSON.stringify({ id: '../outside/planted', state: 'running' }));
    await writeFile(join(jobs, `${id(2)}.json`), 'null');
    await writeFile(join(jobs, `${id(3)}.json`), JSON.stringify({ id: id(3), state: 'running' }));
    const store = fileJobStore(jobs);
    const out = await recoverInterruptedJobs({ store });
    assert.deepEqual(await readdir(outside), []);
    assert.deepEqual(out.interrupted, [id(3)], 'an honest record is still recovered');
    assert.deepEqual((await store.list()).map((r) => r.id), [id(3)]);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('a progress file that is a second name of another file is not read', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'fe-reclink-'));
  try {
    const jobs = join(dir, 'jobs'), secret = join(dir, 'secret.json');
    await mkdir(jobs);
    await writeFile(secret, JSON.stringify({ id: id(4), state: 'passed', hidden: 'text' }));
    const { r } = runner({ platform: 'linux', tmp: dir, readText: undefined, store: null,
      executors: { overwriteLinux: () => new Promise(() => {}) } });
    const started = await r.start({ device, methodId: 'overwrite', ...shown(device) });
    assert.ok(started.jobId, started.error);
    const progress = join(dir, `flash-eraser-job-${started.jobId}.json`);
    await writeFile(progress, JSON.stringify({ phase: 'mine' }));
    assert.equal((await r.status(started.jobId)).progress?.phase, 'mine', 'an honest progress file is shown');
    await rm(progress);
    await link(secret, progress);
    assert.equal((await r.status(started.jobId)).progress, null);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('a record that is a link is not read; one with a second hard link still is', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'fe-recsym-'));
  try {
    const jobs = join(dir, 'jobs'), other = join(dir, 'other.json');
    await mkdir(jobs);
    await writeFile(join(jobs, `${id(5)}.json`), JSON.stringify({ id: id(5), state: 'passed' }));
    await link(join(jobs, `${id(5)}.json`), join(dir, 'backup.json'));
    assert.deepEqual((await fileJobStore(jobs).list()).map((r) => r.id), [id(5)]);
    await writeFile(other, JSON.stringify({ id: id(6), state: 'passed' }));
    try { await symlink(other, join(jobs, `${id(6)}.json`), 'file'); }
    catch (e) { if (e.code !== 'EPERM') throw e; return t.skip('this account cannot make a file link'); }
    assert.deepEqual((await fileJobStore(jobs).list()).map((r) => r.id), [id(5)]);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('a SATA job cut off by a server stop keeps what recovery needs', async () => {
  const { recoverInterruptedJobs } = await import('../../src/erase/erase-jobs.js');
  const rec = { id: 'a', state: 'running', method: 'ata-security-erase', owner: { pid: 999999, instance: 'gone' }, family: 'ata', action: 'erase', flowJobId: 'f1', methodId: 'ata-security-erase', resolvedBy: null, driveKey: 'k', planted: 'x', device: { path: '/dev/sdb', serial: 'S' } };
  const saved = [];
  await recoverInterruptedJobs({ store: { list: async () => [rec], save: async (r) => saved.push(r) }, isAlive: () => false });
  assert.equal(saved[0].state, 'interrupted');
  assert.deepEqual(['family', 'action', 'flowJobId', 'methodId', 'driveKey'].map((k) => saved[0][k]), ['ata', 'erase', 'f1', 'ata-security-erase', 'k']);
  assert.match(saved[0].note, /Recovery panel/);
  assert.equal('planted' in saved[0], false);
});
