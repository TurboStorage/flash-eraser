// Jobs hold the mark while they run and every reader leaves a marked disk alone. Simulated drives only.
import { ROOT, where } from '../kits/source.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AT_WORK_TEXT, chooseCheck, chooseMark, atWorkRefusal, holdAtWork, noMark, otherAtWork, watchAtWork } from '../../src/linux/linux-at-work.js';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { linuxBench as ataBench } from '../kits/linux-ata-test-kit.js';
import { linuxBench as sasBench } from '../kits/scsi-layer-test-kit.js';
import { linuxSystem, runScsi } from '../../src/linux/linux-scsi-io.js';
import { scsiCommand } from '../../src/scsi/scsi-commands.js';
import { openWindow, wiringBench } from '../kits/drive-wiring-test-kit.js';

// Records what was marked and whether it is still held.
function spy() {
  const s = { held: 0, disks: [], warning: null };
  s.mark = (disks) => {
    s.held++; s.disks.push(...[disks].flat());
    return { warning: s.warning, add: (more) => s.disks.push(...[more].flat()), release: () => { s.held--; } };
  };
  return s;
}

test('SATA: the erase holds the mark from before its first command to its end, and another mark does not stop it', async () => {
  const b = ataBench(), m = spy();
  const heldAt = [];
  b.deps.mark = m.mark;
  b.deps.atWork = () => AT_WORK_TEXT;
  m.warning = 'the mark could not be set';
  const send = b.deps.send;
  b.deps.send = (x) => { heldAt.push(m.held); return send(x); };
  const r = await b.run('erase');
  assert.equal(r.ok, true, r.error ?? r.result);
  assert.ok(heldAt.length > 0 && heldAt.every((h) => h === 1));
  assert.equal(m.held, 0);
  assert.ok(m.disks.some((d) => d.path === '/dev/sdb'));
  assert.ok(r.warnings.includes('the mark could not be set'));
  b.done();
});

test('SATA: a read of a disk another job is at work on sends nothing', async () => {
  const b = ataBench();
  b.deps.atWork = () => AT_WORK_TEXT;
  const r = await b.run('inspect');
  assert.match(r.error, /at work on this disk/);
  assert.equal(b.kernel.calls.length, 0);
  b.done();
});

test('SAS: an erase session marks the disk, its other paths and units; a read is left out while another job is at work', async (t) => {
  // sdc is a second path to the drive (same designator), sdd another logical unit of the same target.
  const b = sasBench(t, { options: { mlu: 2 }, others: [{ name: 'sdc', serial: 'SECOND-PATH', designator: '5000c500a1b2c3d4' }, { name: 'sdd', serial: 'UNIT-TWO', designator: '5000000000000002', unit: '0:0:0:1' }] }), m = spy();
  const expected = { path: '/dev/sdb', serial: 'x' };
  const busy = await runScsi({ action: 'inspect', expected, deps: { ...b.deps, atWork: () => AT_WORK_TEXT } });
  assert.match(busy.error, /at work on this disk/);
  assert.equal(b.log.length, 0);
  const { linuxSystem } = await import('../../src/linux/linux-scsi-io.js');
  const session = await linuxSystem({ ...b.deps, mark: m.mark }).open('/dev/sdb', { change: true });
  assert.equal(m.held, 1);
  assert.deepEqual(m.disks.map((d) => d.path).sort(), ['/dev/sdb', '/dev/sdc', '/dev/sdd'], JSON.stringify(m.disks));
  assert.ok(m.disks.every((d) => d.serial && d.designator));
  await session.close();
  assert.equal(m.held, 0);
  const reading = await linuxSystem({ ...b.deps, mark: m.mark }).open('/dev/sdb', { change: false });
  assert.equal(m.held, 0);
  await reading.close();
});

test('the server: a disk another job is at work on is listed as in use, and no read reaches it', async (t) => {
  let busy = false;
  const b = wiringBench(t, 'ata', {}, { server: () => ({ atWork: () => (busy ? AT_WORK_TEXT : null) }) });
  const w = await openWindow(t, b.make());
  const shown = await w.look();
  busy = true;
  const list = await w.list(), d = list.devices[0];
  assert.equal(d.leased, 'erase');
  const q = `device=${encodeURIComponent(d.id)}&snapshot=${list.snapshotId}`;
  for (const [url, header] of [[`/api/ata?${q}`, 'ata'], [`/api/health?${q}`, 'health'], [`/api/nvme?${q}`, 'nvme'], [`/api/capabilities?${q}`, 'capabilities'], [`/api/monitor?${q}`, 'monitor'], [`/api/selftest?${q}`, 'selftest'], [`/api/selftest?${q}&poll=1`, 'selftest'], [`/api/drive/holders?${q}`, 'drive']]) {
    const r = await w.send(url, header);
    assert.equal(r.status, 409, `${url}: ${r.status} ${r.text}`);
    assert.match(r.json.error, /at work on this disk/, url);
  }
  const scan = await w.send('/api/scan', 'scan', { body: { snapshot: list.snapshotId, device: d.id, mode: 'fingerprint' } });
  assert.equal(scan.status, 409, scan.text);
  assert.match(scan.json.error, /at work on this disk/);
  assert.equal(b.calls.reads, 1, 'only the read made before the job was at work');
  // An erase is not refused for the mark.
  const { plan, ...seen } = shown;
  const erase = await w.send('/api/erase', 'erase', { body: { ...seen, snapshot: list.snapshotId, method: 'ata-security-erase', confirm: 'ERASE' } });
  assert.ok(erase.json?.jobId, erase.text);
  const done = await w.finish(erase.json.jobId);
  assert.equal(done.st.state, 'passed', done.st.result?.result);
});

test('command-line reads: each refuses a marked disk before anything is sent', async () => {
  const atWork = () => AT_WORK_TEXT, never = () => assert.fail('the drive was asked');
  const device = { path: '/dev/nvme0n1', serial: 'S', model: 'M', size: 1e9 };
  const deps = { atWork, discover: async () => [device], queryNvme: never, send: never, open: never, inspect: never };
  const tool = async (name) => import(`../../tools/${name}.mjs`);
  const opts = { platform: 'linux', out: () => {}, deps };
  const at = /at work on this disk/;
  await assert.rejects((await tool('bridge')).main(['--device', '/dev/nvme0n1'], { ...opts, deps: { ...deps, findBridge: never } }), at);
  await assert.rejects((await tool('telemetry')).main(['--device', '/dev/nvme0n1'], opts), at);
  await assert.rejects((await tool('selftest')).main(['--device', '/dev/nvme0n1'], opts), at);
  await assert.rejects((await tool('surface-scan')).main(['--device', '/dev/nvme0n1'], opts), at);
  await assert.rejects((await tool('drive-report')).collect({ device: '/dev/nvme0n1' }, { platform: 'linux', deps }), at);
  await assert.rejects((await tool('scan-linux')).main(['--dev', '/dev/nvme0n1'], { platform: 'linux', atWork, find: deps.discover, scan: never, out: () => {} }), at);
  await assert.rejects((await tool('erase')).main(['--serial', 'S', '--action', 'preview'], opts), at);
  await assert.rejects((await tool('tcg-erase')).main(['--serial', 'S', '--status'], { ...opts, env: {} }), at);
  await assert.rejects((await tool('tcg-manage')).main(['--serial', 'S', '--action', 'lock'], { ...opts, env: {} }), at);
  await assert.rejects((await tool('overwrite-linux')).main(['--serial', 'S'], opts), at);
});

test('the app\'s own jobs and reads use the real mark: what each route is really passed is no simulation', () => {
  const none = () => {};
  const passed = {
    sata: { discover: none }, sas: {}, nvme: {}, overwrite: { onLive: none, shouldStop: none, onProgress: none, onVerifyProgress: none },
    tcg: { notice: none, root: true, nvme: none, jobId: 'j' },
  };
  for (const [route, deps] of Object.entries(passed)) {
    assert.equal(chooseMark(route, deps), holdAtWork, route);
    assert.equal(chooseCheck(route, deps), atWorkRefusal, route);
  }
  for (const [route, key] of [['sata', 'send'], ['sas', 'exec'], ['nvme', 'nvme'], ['tcg', 'inspect'], ['overwrite', 'open']]) assert.equal(chooseMark(route, { [key]: none }), noMark, route);
});

test('a scan stops when a job takes its disk while it runs', async () => {
  const { runLinuxScan } = await import('../../src/linux/linux-scan.js');
  const top = mkdtempSync(path.join(tmpdir(), 'fe-atwork-scan-'));
  try {
    const image = path.join(top, 'disk.img');
    writeFileSync(image, Buffer.alloc(4 * 1048576));
    let looks = 0;
    const watch = watchAtWork({ path: image }, () => (++looks > 1 ? AT_WORK_TEXT : null), { everyMs: 0 });
    // A scanner that goes on until it is ended.
    const child = Object.assign(new EventEmitter(), { stdout: new PassThrough(), kill: () => child.emit('close', 0) });
    const r = await runLinuxScan(image, { chunkMiB: 1, shouldStop: watch.shouldStop, nativeSpawn: () => child });
    assert.equal(r.Stopped, true);
    assert.equal(watch.why, AT_WORK_TEXT);
  } finally { rmSync(top, { recursive: true, force: true }); }
});

const linuxRoot = process.platform === 'linux' && process.getuid?.() === 0;
test('as root: another process sees the mark of a SATA erase while it runs and not after it', { skip: linuxRoot ? false : 'needs Linux and root' }, async (t) => {
  const top = mkdtempSync(path.join(tmpdir(), 'fe-atwork-job-')), dir = path.join(top, 'at-work');
  t.after(() => rmSync(top, { recursive: true, force: true }));
  // The child runs the erase on a simulated drive with the real mark, and waits at its first command.
  const code = `const { linuxBench } = await import(${JSON.stringify(path.join(ROOT, 'tests', 'kits', 'linux-ata-test-kit.js'))});
    const { holdAtWork } = await import(${JSON.stringify(path.join(ROOT, where('linux-at-work.js')))});
    const b = linuxBench(); const send = b.deps.send; let first = true;
    const go = new Promise((r) => process.stdin.once('data', r));
    b.deps.mark = (d) => holdAtWork(d, { dir: ${JSON.stringify(dir)} });
    b.deps.send = async (x) => { if (first) { first = false; console.log('erasing'); await go; } return send(x); };
    const r = await b.run('erase'); b.done(); console.log(r.ok ? 'done' : r.result); process.exit(0);`;
  const child = spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: ['pipe', 'pipe', 'inherit'] });
  t.after(() => child.kill('SIGKILL'));
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  assert.equal((await lines.next()).value, 'erasing');
  assert.equal(otherAtWork({ path: '/dev/sdb' }, { dir }).atWork, true);
  child.stdin.write('go\n');
  assert.equal((await lines.next()).value, 'done');
  assert.equal(otherAtWork({ path: '/dev/sdb' }, { dir }).atWork, false);
});

test('a new erase job or recovery on a disk another job holds is refused before the drive is read', async (t) => {
  let opened = [], taken = true, busy = false;
  const openExclusive = (p) => { opened.push(p); if (taken) throw Object.assign(new Error('busy'), { code: 'EBUSY' }); return 99; };
  const b = wiringBench(t, 'ata', {}, { server: () => ({ atWork: () => (busy ? AT_WORK_TEXT : null), openExclusive, closeExclusive: () => {} }) });
  const w = await openWindow(t, b.make());
  const { plan, ...seen } = await w.look();
  const list = await w.list();
  const body = { ...seen, snapshot: list.snapshotId, method: 'ata-security-erase', confirm: 'ERASE' };
  let sends = 0;
  const { send } = b.bench.deps;
  b.bench.deps.send = (...args) => { sends++; return send(...args); };
  busy = true;
  const erase = await w.send('/api/erase', 'erase', { body });
  assert.equal(erase.status, 409, erase.text);
  assert.equal(erase.json.error, AT_WORK_TEXT);
  const recover = await w.send('/api/erase/recover', 'erase', { body: { ...body, action: 'settle' } });
  assert.equal(recover.json.error, AT_WORK_TEXT, recover.text);
  assert.equal(sends, 0, 'nothing was sent to the drive');
  assert.equal(opened.length, 2);
  taken = false;
  const free = await w.send('/api/erase', 'erase', { body });
  assert.ok(free.json?.jobId, free.text);
  assert.equal((await w.finish(free.json.jobId)).st.state, 'passed');
  assert.ok(sends > 0);
});

test('a read of several commands stops at the first one after another job takes the disk: SATA and SAS', async (t) => {
  const b = ataBench();
  t.after(() => b.done());
  let sends = 0, from = Infinity;
  const { send } = b.deps;
  b.deps.send = (...args) => { sends++; return send(...args); };
  b.deps.atWork = () => (sends >= from ? AT_WORK_TEXT : null);
  assert.equal((await b.run('inspect')).error ?? null, null);
  assert.ok(sends > 2, String(sends));
  sends = 0; from = 1;
  const stopped = await b.run('inspect');
  assert.equal(stopped.result, AT_WORK_TEXT);
  assert.equal(sends, 1);

  const sas = sasBench(t);
  const session = await linuxSystem({ ...sas.deps, look: () => { throw new Error(AT_WORK_TEXT); } }).open('/dev/sdb', { change: false });
  const sent = sas.log.length;
  await assert.rejects(session.send(scsiCommand('inquiry')), /at work on this disk/);
  assert.equal(sas.log.length, sent);
  await session.close();
});

test('the server: a page read hands on the look made before each command, and answers with the refusal', async (t) => {
  let busy = false, commands = 0;
  const ataRead = async (device, each) => {
    try { for (let i = 0; i < 3; i++) await each.wrap(async () => { commands++; busy = true; })(); } catch { /* a reader keeps its errors */ }
    return { status: 'reported', sections: {}, errors: {} };
  };
  const b = wiringBench(t, 'ata', {}, { server: () => ({ ataRead, atWork: () => (busy ? AT_WORK_TEXT : null) }) });
  const w = await openWindow(t, b.make());
  const list = await w.list();
  const r = await w.send(`/api/ata?device=${encodeURIComponent(list.devices[0].id)}&snapshot=${list.snapshotId}`, 'ata');
  assert.equal(r.status, 409, r.text);
  assert.equal(r.json.error, AT_WORK_TEXT);
  assert.equal(commands, 1);
});
