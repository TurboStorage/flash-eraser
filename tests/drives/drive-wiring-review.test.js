// Recovery with an earlier job on the drive, what resolves an interrupted job, what still reaches a disk when its job
// starts, and the typed password in results. The server and job runner are real; drives are simulated.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { makeRunDir, createPlainDir } from '../../src/server/elevated-paths.js';
import { main as elevatedRead } from '../../tools/elevated-read.mjs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { windowsInventoryScript, windowsPowershellPath } from '../../src/drives/devices.js';
import { recoverInterruptedJobs, withoutTyped, HELD_TEXT, fileJobStore } from '../../src/erase/erase-jobs.js';
import { openWindow, wiringBench, KEY } from '../kits/drive-wiring-test-kit.js';
import { createServer } from '../../src/server/server.js';
import { createSession } from '../../src/server/session.js';
import { skip } from '../kits/win-ata-test-kit.js';

const until = async (what, text = 'it did not happen') => {
  for (let i = 0; i < 2000; i++) { if (await what()) return; await new Promise((x) => { setTimeout(x, 5); }); }
  assert.fail(text);
};
const OPAL = { state: 'enabled-unlocked', discovery: { ssc: ['Opal SSC 2.0'], locking: { lockingSupported: true, lockingEnabled: true, locked: false }, blockSid: { sidValueEqualsMsid: true, sidAuthenticationBlocked: false }, features: [{ code: '0x0203', decoded: { baseComId: 0x07fe } }] } };
const gate = () => { let open; const done = new Promise((r) => { open = r; }); return { done, open }; };
const interrupted = { id: '22222222-2222-2222-2222-222222222222', state: 'interrupted', family: 'ata', action: 'erase', driveKey: 'ident:SIMSATA0001', flowJobId: null, startedAt: '2026-01-01T00:00:00.000Z' };

test('a Security Erase cut off after an earlier one: unlock uses the newest saved password', async (t) => {
  const b = wiringBench(t, 'ata');
  const w = await openWindow(t, b.make());
  const first = await w.erase('ata-security-erase');
  assert.equal((await w.finish(first.json.jobId)).st.state, 'passed');
  const send = b.bench.deps.send;
  let cut = false;
  b.bench.deps.send = (args) => { if (args.calls.some((c) => c.afterClean)) cut = true; return cut ? new Promise(() => {}) : send(args); };
  const second = await w.erase('ata-security-erase');
  const id = second.json.jobId;
  await until(async () => {
    if ((await w.job(id)).passwordWaiting) { const s = await w.password(id); await w.send('/api/erase/secret', 'erase', { body: { id, shown: true, showing: s.showing } }); }
    return cut;
  });
  const onRecord = (await b.store.list()).find((r) => r.id === id);
  assert.ok(onRecord.flowJobId, 'the layer job id is on record before the job ends');
  b.cut();
  b.bench.sim.powerCycle();
  b.bench.deps.send = send;
  b.bench.disk.exclusive = false;
  await recoverInterruptedJobs({ store: b.store, isAlive: () => false });
  const later = await openWindow(t, b.make());
  const unlock = await later.recover('unlock-disable');
  assert.equal(unlock.status, 202, unlock.text);
  const done = await later.finish(unlock.json.jobId);
  assert.equal(b.bench.sim.state().security, 'SEC1', JSON.stringify(done.st.result));
});

for (const [name, answer] of [
  ['refused', async () => ({ ok: false, sent: false, commandState: 'not-sent', error: 'the disk is mounted', result: 'the disk is mounted', nextActions: [] })],
  ['thrown', async () => { throw new Error('the helper did not start'); }],
]) {
  test(`a ${name} "Check the drive" leaves the interrupted job open`, async (t) => {
    const b = wiringBench(t, 'ata', {}, { server: () => ({ eraseExecutors: { ata: answer } }) });
    await b.store.save(interrupted);
    const w = await openWindow(t, b.make());
    const r = await w.recover('settle');
    assert.equal(r.status, 202, r.text);
    await w.finish(r.json.jobId);
    assert.equal((await b.store.list()).find((x) => x.id === interrupted.id).resolvedBy ?? null, null);
  });
}

test('a "Check the drive" that read the drive resolves the interrupted job', async (t) => {
  const b = wiringBench(t, 'ata', {}, { server: () => ({ eraseExecutors: { ata: async () => ({ ok: true, sent: false, commandState: 'not-sent', result: 'No password is set.', nextActions: [] }) } }) });
  await b.store.save(interrupted);
  const w = await openWindow(t, b.make());
  const r = await w.recover('settle');
  await w.finish(r.json.jobId);
  await until(async () => (await b.store.list()).find((x) => x.id === interrupted.id).resolvedBy === r.json.jobId);
});

test('a read of the drive in flight ends before the job starts', async (t) => {
  const held = gate();
  let hold = false, waiting = false, started = 0;
  const b = wiringBench(t, 'ata', {}, { server: ({ executors, extra }) => ({
    ataRead: async (d) => { if (hold) { hold = false; waiting = true; await held.done; } return extra.ataRead(d); },
    eraseExecutors: { ata: (r) => { started++; return executors.ata(r); } },
  }) });
  const w = await openWindow(t, b.make());
  const { plan, ...shown } = await w.look();
  hold = true;
  const read = w.send(`/api/ata?device=${shown.device}&snapshot=${shown.snapshot}`, 'ata');
  await until(() => waiting);
  const erase = w.send('/api/erase', 'erase', { body: { ...shown, method: 'ata-sanitize-block', confirm: 'ERASE' } });
  await new Promise((x) => { setTimeout(x, 150); });
  assert.equal(started, 0, 'the job waits for the read');
  held.open();
  await read;
  const r = await erase;
  assert.equal(r.status, 202, r.text);
  await w.finish(r.json.jobId);
  assert.equal(started, 1);
});

test('an elevated read in flight ends before the job starts, and reads nothing more', { skip }, async (t) => {
  const held = gate();
  let asked = false, started = 0;
  const b = wiringBench(t, 'ata-win', {}, { server: ({ executors }) => ({
    elevatedRead: async () => { asked = true; await held.done; return { disk: 4000, serial: 'SIMSATA0001' }; },
    eraseExecutors: { ata: (r) => { started++; return executors.ata(r); } },
  }) });
  const w = await openWindow(t, b.make());
  const { plan, ...shown } = await w.look();
  const read = w.send(`/api/elevated?device=${shown.device}&snapshot=${shown.snapshot}`, 'elevated');
  await until(() => asked, 'the elevated read was not started');
  const erase = w.send('/api/erase', 'erase', { body: { ...shown, method: 'ata-sanitize-block', confirm: 'ERASE' } });
  await new Promise((x) => { setTimeout(x, 150); });
  assert.equal(started, 0);
  const reads = b.calls.reads;
  held.open();
  assert.equal((await read).status, 409);
  const r = await erase;
  assert.equal(r.status, 202, r.text);
  await w.finish(r.json.jobId);
  assert.equal(b.calls.reads, reads + 1, 'only the job read the drive after the prompt');
});

test('while a job runs the drive list stays fresh, leaving the disk at work out of the listing', { skip }, async (t) => {
  const b = wiringBench(t, 'ata-win');
  const w = await openWindow(t, b.make());
  const r = await w.erase('ata-security-erase');
  const id = r.json.jobId;
  await until(async () => (await w.job(id)).passwordWaiting);
  b.state.others = [{ ...b.bench.device, id: 'disk-7', path: '\\\\.\\PhysicalDrive7', serial: 'PLUGGED-IN', reportedUniqueId: 'PLUGGED-IN' }];
  const list = await w.list();
  assert.deepEqual(b.calls.listings.at(-1), { skip: [4000] });
  assert.deepEqual(list.devices.map((d) => d.serial).sort(), ['PLUGGED-IN', 'SIMSATA0001']);
  b.state.others = [];
  assert.deepEqual((await w.list()).devices.map((d) => d.serial), ['SIMSATA0001'], 'a removed drive leaves the list');
  await w.finish(id);
  await w.list();
  assert.equal(b.calls.listings.at(-1), null, 'every disk is listed again');
});

// The inventory script under Windows PowerShell with every disk cmdlet replaced by a function that records its
// arguments, so nothing of this PC is asked.
const FAKES = ['Get-CimInstance', 'Get-PhysicalDisk', 'Get-Disk', 'Get-Partition', 'Get-Volume'];
const fakes = `$ErrorActionPreference='Stop'
function Say($t) { [Console]::Error.WriteLine("CALL $t") }
function Get-CimInstance { param([Parameter(Position=0)]$ClassName, $Filter) Say "Get-CimInstance $ClassName $Filter"; if ($ClassName -eq 'Win32_DiskDrive') { [pscustomobject]@{ Index = 7; FirmwareRevision = 'F7' } } }
function Get-PhysicalDisk { param($DeviceNumber) Say "Get-PhysicalDisk $DeviceNumber"; [pscustomobject]@{ DeviceId = '7'; MediaType = 'SSD' } }
function Get-Disk { param($Number) Say "Get-Disk $Number"; [pscustomobject]@{ Number = 7; FriendlyName = 'Other'; SerialNumber = 'S7'; Size = 1000; PartitionStyle = 'RAW' } }
function Get-Partition { param($DiskNumber) Say "Get-Partition $DiskNumber" }
function Get-Volume { Say 'Get-Volume' }
`;

test('the Windows listing with a disk left out names every other disk in each call', { skip }, async () => {
  const script = windowsInventoryScript([4000]);
  for (const name of new Set(script.match(/\bGet-(Disk|Physical\w+|Partition|Volume|CimInstance)\b/g))) assert.ok(FAKES.includes(name), `no stand-in for ${name}`);
  const { stdout, stderr } = await promisify(execFile)(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', fakes + script], { windowsHide: true });
  const calls = stderr.split(/\r?\n/).filter((l) => l.startsWith('CALL ')).map((l) => l.slice(5).trim());
  assert.deepEqual(calls.sort(), ['Get-CimInstance Win32_DiskDrive Index<>4000', 'Get-CimInstance Win32_PageFileUsage', 'Get-Disk 7', 'Get-Partition 7', 'Get-PhysicalDisk 7']);
  assert.equal(JSON.parse(stdout)[0].Number, 7);
});

test('the Windows listing of one disk asks for that disk and no other', { skip }, async () => {
  const { stderr } = await promisify(execFile)(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', fakes + windowsInventoryScript([], [7])], { windowsHide: true });
  const calls = stderr.split(/\r?\n/).filter((l) => l.startsWith('CALL ')).map((l) => l.slice(5).trim());
  assert.deepEqual(calls.sort(), ['Get-CimInstance Win32_PageFileUsage', 'Get-Disk 7', 'Get-Partition 7', 'Get-PhysicalDisk 7']);
});

test('a wait added while an erase is already waiting holds it too', { skip }, async (t) => {
  const read = gate(), late = gate();
  let started = 0;
  const b = wiringBench(t, 'ata-win', {}, { server: ({ executors }) => ({
    elevatedRead: () => read.done,
    eraseExecutors: { ata: (r) => { started++; return executors.ata(r); } },
  }) });
  const w = await openWindow(t, b.make());
  const { plan, ...shown } = await w.look();
  const admin = w.send(`/api/elevated?device=${shown.device}&snapshot=${shown.snapshot}`, 'elevated');
  await new Promise((x) => { setTimeout(x, 100); });
  const erase = w.send('/api/erase', 'erase', { body: { ...shown, method: 'ata-sanitize-block', confirm: 'ERASE' } });
  await new Promise((x) => { setTimeout(x, 150); });
  read.open(Object.defineProperty({ error: 'timed out' }, 'late', { value: late.done, enumerable: false }));
  await admin;
  await new Promise((x) => { setTimeout(x, 300); });
  assert.equal(started, 0, 'the helper that is still running is waited for');
  late.open();
  const r = await erase;
  assert.equal(r.status, 202, r.text);
  await w.finish(r.json.jobId);
});

for (const [kind, other] of [['ata-win', /^ata-/], ['sas-win', /^scsi-/]]) {
  test(`TCG discovery read as administrator offers no Revert on a ${kind} drive`, { skip }, async (t) => {
    const b = wiringBench(t, kind, {}, { server: () => ({ elevatedRead: async () => ({ disk: 3, serial: null, tcg: OPAL }) }) });
    const w = await openWindow(t, b.make());
    const { plan, ...shown } = await w.look();
    const { json } = await w.send(`/api/elevated?device=${shown.device}&snapshot=${shown.snapshot}`, 'elevated');
    const rows = json.erasePlan.methods.filter((m) => m.method.startsWith('tcg-'));
    assert.ok(rows.length && rows.every((m) => !m.available), JSON.stringify(rows));
    assert.match(json.erasePlan.recommended, other);
  });
}

test('a TCG Revert offered from the administrator read is accepted at the start', async (t) => {
  const root = mkdtempSync(path.join(tmpdir(), 'fe-tcg-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const device = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', serial: 'NVME0001', model: 'Sim NVMe', reportedUniqueId: 'U1', size: 1e12, bus: 'NVMe', volumes: [], system: false, boot: false };
  const info = { status: 'reported', osBuild: 26100, identity: { result: 'match', field: 'serial' }, identifyController: { namespaces: 1, model: 'Sim NVMe', serial: 'NVME0001', oacs: { securitySendReceive: true, formatNvm: false }, sanicap: {}, fna: {} }, logs: {} };
  const ran = [];
  let seen = OPAL;
  const server = createServer({ platform: 'win32', allowErase: true, session: createSession({ key: KEY }), adminCheck: async () => true, jobStore: fileJobStore(path.join(root, 'jobs')),
    discoverDevices: async () => [{ ...device }], nvmeQuery: async () => structuredClone(info), nvmeStack: async () => null, monitor: () => ({ stop() {} }),
    elevatedRead: async () => ({ disk: 1, serial: 'NVME0001', tcg: seen }),
    eraseExecutors: { tcg: async (...a) => { ran.push(a); return { sent: true, ok: true, steps: [], verify: { passed: true } }; } } });
  const w = await openWindow(t, server);
  const list = await w.list();
  const expected = { model: device.model, serial: device.serial, uniqueId: device.reportedUniqueId, identifySerial: 'NVME0001', size: device.size, path: device.path };
  const press = () => w.send('/api/erase', 'erase', { body: { snapshot: list.snapshotId, device: 'disk-1', expected, method: 'tcg-revert-msid', confirm: 'ERASE' } });
  const before = await press();
  assert.equal(before.status, 409, before.text);
  const read = await w.send(`/api/elevated?device=disk-1&snapshot=${list.snapshotId}`, 'elevated');
  assert.ok(read.json.erasePlan.methods.find((m) => m.method === 'tcg-revert-msid').available, read.text);
  // A lock the administrator read saw stays out of the start of another route (refused here: the drive has no Sanitize).
  seen = { ...OPAL, state: 'locked', discovery: { ...OPAL.discovery, locking: { ...OPAL.discovery.locking, locked: true } } };
  const locked = await w.send(`/api/elevated?device=disk-1&snapshot=${list.snapshotId}`, 'elevated');
  const blockers = (p, id) => p.methods.find((m) => m.method === id).blockers.join(' ');
  assert.match(blockers(locked.json.erasePlan, 'sanitize-block'), /locking|locked/i);
  const sanitize = await w.send('/api/erase', 'erase', { body: { snapshot: list.snapshotId, device: 'disk-1', expected, method: 'sanitize-block', confirm: 'ERASE' } });
  assert.equal(sanitize.status, 409, sanitize.text); assert.doesNotMatch(sanitize.json.error, /locking|locked/i);
  // A read that brings no discovery back ends the offer of the unlocked one before it.
  seen = OPAL;
  await w.send(`/api/elevated?device=disk-1&snapshot=${list.snapshotId}`, 'elevated');
  seen = null;
  await w.send(`/api/elevated?device=disk-1&snapshot=${list.snapshotId}`, 'elevated');
  assert.equal((await press()).status, 409);
  seen = OPAL;
  await w.send(`/api/elevated?device=disk-1&snapshot=${list.snapshotId}`, 'elevated');
  const r = await press();
  assert.equal(r.status, 202, r.text);
  await w.finish(r.json.jobId);
  assert.equal(ran.length, 1);
});

test('the normal Windows listing still asks for all disks at once', { skip }, async () => {
  const { stdout, stderr } = await promisify(execFile)(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', fakes + windowsInventoryScript()], { windowsHide: true });
  for (const call of ['Get-Disk', 'Get-PhysicalDisk', 'Get-Partition', 'Get-Volume']) assert.match(stderr, new RegExp(`CALL ${call} *\\r?\\n`), call);
  assert.equal(JSON.parse(stdout)[0].SerialNumber, 'S7');
});

test('an administrator prompt that timed out is made useless: a later approval reads nothing and no job waits', { skip }, async (t) => {
  const runs = mkdtempSync(path.join(tmpdir(), 'fe-runs-'));
  t.after(() => rmSync(runs, { recursive: true, force: true }));
  let args = null;
  const b = wiringBench(t, 'ata-win', {}, { server: () => ({ elevatedRead: null, runsDir: runs, elevatedLaunch: async (nodeArgs) => { args = nodeArgs; throw Object.assign(new Error('timed out'), { killed: true }); } }) });
  const w = await openWindow(t, b.make());
  const { plan, ...shown } = await w.look();
  const read = await w.send(`/api/elevated?device=${shown.device}&snapshot=${shown.snapshot}`, 'elevated');
  assert.match(read.json.error, /Approving it now reads nothing/);
  // The prompt is approved now: the real helper starts and stops before it lists a drive.
  let listed = 0;
  const make = (id) => makeRunDir(id, { create: createPlainDir, base: runs, top: runs });
  await assert.rejects(elevatedRead(args.slice(1), { deps: { makeRunDir: make, lockEnv: () => {}, discover: async () => { listed++; return []; } } }), /EEXIST/);
  assert.equal(listed, 0);
  const r = await w.send('/api/erase', 'erase', { body: { ...shown, method: 'ata-sanitize-block', confirm: 'ERASE' } });
  assert.equal(r.status, 202, r.text);
  await w.finish(r.json.jobId);
});

test('a read that does not end: the erase is answered with the reason, never started later', { skip }, async (t) => {
  const late = gate();
  let started = 0;
  const b = wiringBench(t, 'ata-win', {}, { server: ({ executors }) => ({
    silenceMs: 100,
    elevatedRead: async () => Object.defineProperty({ error: 'timed out' }, 'late', { value: late.done, enumerable: false }),
    eraseExecutors: { ata: (r) => { started++; return executors.ata(r); } },
  }) });
  const w = await openWindow(t, b.make());
  const { plan, ...shown } = await w.look();
  await w.send(`/api/elevated?device=${shown.device}&snapshot=${shown.snapshot}`, 'elevated');
  const press = () => w.send('/api/erase', 'erase', { body: { ...shown, method: 'ata-sanitize-block', confirm: 'ERASE' } });
  for (const answer of [await press(), await w.send('/api/erase/recover', 'erase', { body: { ...shown, action: 'settle' } })]) {
    assert.equal(answer.status, 409, answer.text);
    assert.match(answer.json.error, /administrator read of this disk has not ended, so nothing was sent/);
  }
  late.open();
  await new Promise((x) => { setTimeout(x, 100); });
  assert.equal(started, 0, 'nothing starts by itself');
  const r = await press();
  assert.equal(r.status, 202, r.text);
  await w.finish(r.json.jobId);
});

test('a drive listing in flight ends before the job starts', { skip }, async (t) => {
  const held = gate();
  let hold = false, waiting = false, started = 0, state = null;
  const b = wiringBench(t, 'ata-win', {}, { server: ({ executors }) => ({
    discoverDevices: async () => { if (hold) { hold = false; waiting = true; await held.done; } return [{ ...state.device }]; },
    eraseExecutors: { ata: (r) => { started++; return executors.ata(r); } },
  }) });
  state = b.state;
  const w = await openWindow(t, b.make());
  const { plan, ...shown } = await w.look();
  hold = true;
  const list = w.list();
  await until(() => waiting);
  const erase = w.send('/api/erase', 'erase', { body: { ...shown, method: 'ata-sanitize-block', confirm: 'ERASE' } });
  await new Promise((x) => { setTimeout(x, 150); });
  assert.equal(started, 0, 'the job waits for the listing');
  held.open();
  await list;
  const r = await erase;
  assert.equal(r.status, 202, r.text);
  await w.finish(r.json.jobId);
});

test('unmount and power off are given what was listed for the drive', async (t) => {
  const got = [];
  const act = (name) => async (target, options) => { got.push([name, target, options.expect]); return { ok: true, steps: [] }; };
  const b = wiringBench(t, 'ata', {}, { server: () => ({ isRoot: () => true, linuxTools: { holders: async () => ({}), unmount: act('unmount'), powerOff: act('powerOff'), prepare: act('prepare') } }) });
  b.state.device = { ...b.state.device, serial: null, reportedUniqueId: '0x5000000000000001' };
  const w = await openWindow(t, b.make());
  const list = await w.list();
  for (const action of ['offline', 'eject']) {
    const r = await w.send('/api/drive/action', 'drive', { body: { snapshot: list.snapshotId, device: list.devices[0].id, action } });
    assert.equal(r.status, 200, r.text);
  }
  const listed = { serial: null, uniqueId: '0x5000000000000001' };
  assert.deepEqual(got, [['unmount', '/dev/sdb', listed], ['powerOff', '/dev/sdb', listed]]);
});

test('the list a SATA layer reads leaves out another disk at work and keeps its own', async (t) => {
  const own = [];
  const b = wiringBench(t, 'ata', {}, { ownExecutors: true, server: ({ extra }) => ({
    ataRead: async (d) => { const o = structuredClone(await extra.ataRead(d)); o.sections.identify.identify.strings.serial.text = d.serial; return o; },
    ataRun: async ({ deps }) => { own.push((await deps.discover()).map((d) => d.serial).sort()); return own.length === 1 ? new Promise(() => {}) : { ok: false, sent: false, commandState: 'not-sent', error: 'no', nextActions: [] }; },
  }) });
  const first = { ...b.state.device, id: 'disk-1', path: '\\\\.\\PhysicalDrive1' }, second = { ...first, id: 'disk-2', path: '\\\\.\\PhysicalDrive2', serial: 'SECOND', reportedUniqueId: 'SECOND' };
  b.state.device = first;
  b.state.others = [second];
  const w = await openWindow(t, b.make());
  const start = async (d) => {
    const list = await w.list();
    await w.read(d.id, list.snapshotId);
    const expected = { model: d.model, serial: d.serial, uniqueId: d.reportedUniqueId, identifySerial: d.serial, size: d.size, path: d.path };
    return w.send('/api/erase', 'erase', { body: { snapshot: list.snapshotId, device: d.id, expected, method: 'ata-sanitize-block', confirm: 'ERASE' } });
  };
  assert.equal((await start(first)).status, 202);
  await until(() => own.length === 1);
  assert.deepEqual(b.calls.listings.filter(Boolean).at(-1) ?? null, null);
  const r = await start(second);
  assert.equal(r.status, 202, r.text);
  await until(() => own.length === 2);
  assert.deepEqual(b.calls.listings.at(-1), { skip: [1] });
  assert.deepEqual(own[1], ['SECOND', first.serial].sort());
});

for (const [name, records, failed] of [
  ['a later refused job leaves it standing', [{ nextActions: ['sanitize-again'] }, { nextActions: [], ok: false, error: 'the disk is mounted' }], true],
  ['a later job that read a healthy drive clears it', [{ nextActions: ['sanitize-again'] }, { nextActions: [], ok: true }], false],
]) {
  test(`a failed sanitize on record: ${name}`, async (t) => {
    const b = wiringBench(t, 'ata', { security: { enabled: true } });
    const w = await openWindow(t, b.make());
    for (const [i, result] of records.entries()) await b.store.save({ id: `${i}${'1'.repeat(7)}-1111-1111-1111-111111111111`, state: 'failed', startedAt: `2026-01-0${i + 1}T00:00:00.000Z`, driveKey: 'ident:SIMSATA0001', result });
    const { plan } = await w.look();
    assert.equal(plan.methods.find((m) => m.method === 'ata-sanitize-block').available, failed);
  });
}

const TYPED = 'Typed-Pass-77';
for (const [name, secret, error] of [
  ['a typed password a layer put in a message', TYPED, `the drive refused ${TYPED}`],
  ['a short typed password a layer hid letter by letter', 'e', 'th[hidden] driv[hidden] r[hidden]fus[hidden]d'],
]) {
  test(`${name} does not reach the job or its record`, async (t) => {
    const b = wiringBench(t, 'ata', { security: { enabled: true } }, { server: () => ({ eraseExecutors: { ata: async () => ({ ok: false, sent: false, commandState: 'not-sent', error, result: error, warnings: [error], nextActions: [] }) } }) });
    const w = await openWindow(t, b.make());
    const r = await w.recover('unlock-disable', { password: secret, identifier: 'user' });
    assert.equal(r.status, 202, r.text);
    const { st } = await w.finish(r.json.jobId);
    assert.equal(st.result.error, HELD_TEXT);
    const text = JSON.stringify([st, await b.store.list()]);
    assert.equal(text.includes(TYPED) || text.includes('[hidden]'), false, text);
  });
}

test('a password the app made and a layer put in a message is hidden before the job keeps it', async (t) => {
  const made = 'Made-By-The-App-0123456789';
  const b = wiringBench(t, 'ata', {}, { server: () => ({ eraseExecutors: { ata: async ({ onSecret, jobId }) => {
    await onSecret(jobId, made);
    return { ok: false, sent: false, commandState: 'not-sent', error: `failed with ${made}`, result: `failed with ${made}`, nextActions: [] };
  } } }) });
  const w = await openWindow(t, b.make());
  const r = await w.erase('ata-security-erase');
  const { st } = await w.finish(r.json.jobId);
  const text = JSON.stringify([st, await b.store.list(), (await w.send('/api/erase/jobs', 'erase')).json]);
  assert.equal(text.includes(made), false, text);
});

test('a short word is not searched for in texts no layer marked', () => {
  assert.equal(withoutTyped({ error: 'the drive refused' }, 'e').error, 'the drive refused');
});

test('a password saved outside the app after its last job: unlock still takes the newest one', async (t) => {
  const b = wiringBench(t, 'ata');
  const w = await openWindow(t, b.make());
  const first = await w.erase('ata-security-erase');
  assert.equal((await w.finish(first.json.jobId)).st.state, 'passed');
  // The command-line route: the same layer and job folder, no app record.
  const send = b.bench.deps.send;
  let cut = false;
  b.bench.deps.send = (args) => { if (args.calls.some((c) => c.afterClean)) cut = true; return cut ? new Promise(() => {}) : send(args); };
  b.bench.run('erase');
  await until(() => cut);
  b.bench.sim.powerCycle();
  b.bench.deps.send = send;
  b.bench.disk.exclusive = false;
  const unlock = await w.recover('unlock-disable');
  assert.equal(unlock.status, 202, unlock.text);
  const done = await w.finish(unlock.json.jobId);
  assert.equal(b.bench.sim.state().security, 'SEC1', JSON.stringify(done.st.result));
});

// With the real SATA flow: a "Check the drive" that finds nothing to do has still read the drive.
for (const [name, before] of [
  ['no job on record in the job folder', async () => {}],
  ['a job that had already ended well', async (w) => { const r = await w.erase('ata-security-erase'); assert.equal((await w.finish(r.json.jobId)).st.state, 'passed'); }],
]) {
  test(`${name}: "Check the drive" resolves the interrupted job`, async (t) => {
    const b = wiringBench(t, 'ata');
    const w = await openWindow(t, b.make());
    await before(w);
    await b.store.save({ ...interrupted, startedAt: '2099-01-01T00:00:00.000Z' });
    const r = await w.recover('settle');
    assert.equal(r.status, 202, r.text);
    const { st } = await w.finish(r.json.jobId);
    await until(async () => (await b.store.list()).find((x) => x.id === interrupted.id).resolvedBy === r.json.jobId, JSON.stringify(st.result));
  });
}

test('a record that cannot be saved stops a first password, not the showing of one the drive holds', async (t) => {
  for (const [action, shown] of [['erase', false], ['unlock-disable', true]]) {
    let fail = false, said = null;
    const b = wiringBench(t, 'ata', action === 'erase' ? {} : { security: { enabled: true } }, { server: () => ({ eraseExecutors: { ata: async ({ onSecret }) => {
      fail = true;
      said = await onSecret('job-1', 'Saved-Password-000001');
      fail = false;
      return { ok: false, sent: false, commandState: 'not-sent', error: 'stopped here', nextActions: [] };
    } } }), desk: { timeoutMs: 60 } });
    const save = b.store.save;
    b.store.save = async (rec) => { if (fail) throw new Error('disk full'); return save(rec); };
    const w = await openWindow(t, b.make());
    const r = action === 'erase' ? await w.erase('ata-security-erase') : await w.recover(action);
    assert.equal(r.status, 202, r.text);
    await w.finish(r.json.jobId);
    assert.equal(said, shown, action);
  }
});

test('a record that fails after the password was shown says the drive may hold it, and shows it again', async (t) => {
  let fail = false, again = null;
  const b = wiringBench(t, 'ata', {}, { server: () => ({ eraseExecutors: { ata: async ({ onSecret }) => {
    assert.equal(await onSecret('job-1', 'Saved-Password-000001'), true);
    fail = true;
    again = await onSecret('job-1', 'Saved-Password-000001');
    return { ok: false, sent: true, commandState: 'sent', error: 'stopped here', nextActions: [] };
  } } }) });
  const save = b.store.save;
  b.store.save = async (rec) => { if (fail) { fail = false; throw new Error('disk full'); } return save(rec); };
  const w = await openWindow(t, b.make());
  const r = await w.erase('ata-security-erase');
  assert.equal(r.status, 202, r.text);
  await w.finish(r.json.jobId);
  assert.equal(again, true);
  const { recordSaveError } = await w.job(r.json.jobId);
  assert.match(recordSaveError, /drive may hold the password/); assert.doesNotMatch(recordSaveError, /No password was set/);
});

test('the page reads nothing more of a disk the administrator read found at work', { skip }, async (t) => {
  const error = 'another Flash Eraser job is at work on disk 3; nothing was sent to it';
  const b = wiringBench(t, 'sas-win', {}, { server: () => ({ elevatedRead: async () => ({ disk: 3, atWork: true, error }) }) });
  const w = await openWindow(t, b.make());
  const { plan, ...shown } = await w.look();
  const reads = b.calls.reads;
  const r = await w.send(`/api/elevated?device=${shown.device}&snapshot=${shown.snapshot}`, 'elevated');
  assert.deepEqual([r.status, r.json.error, r.json.erasePlan], [409, error, undefined]);
  assert.equal(b.calls.reads, reads);
});
