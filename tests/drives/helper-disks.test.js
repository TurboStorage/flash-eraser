// The drive listing of the scan and self-test helpers beside a running erase. Mocks, made-up serials and a mutex
// held by a test process; no disk is listed or opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { encodeKnown, decodeKnown, listForHelper, marksHeld, KNOWN_RE } from '../../src/drives/helper-disks.js';
import { eraseMutexPs } from '../../src/windows/win-erase-mutex.js';
import { windowsPowershellPath } from '../../src/drives/devices.js';
import { main as scanMain, helperArgs as scanHelperArgs } from '../../tools/scan-elevated.mjs';
import { main as selfTestMain, helperArgs as selfTestHelperArgs } from '../../tools/selftest-elevated.mjs';
import { wiringBench, openWindow } from '../kits/drive-wiring-test-kit.js';
import { skip } from '../kits/win-ata-test-kit.js';

const drive = (n, serial) => ({ id: `disk-${n}`, path: `\\\\.\\PhysicalDrive${n}`, serial, reportedUniqueId: `U${n}`, bus: 'NVMe', model: 'M', size: 1e12 });
const all = [drive(1, 'SER1'), drive(2, 'SER2'), drive(3, 'SER3')];
const windows = (asked) => async (o) => { const skip = o?.skip ?? []; asked.push(skip); return all.filter((d) => !skip.includes(Number(d.path.at(-1)))); };
const none = async () => [];

test('a drive the server marks, or marked as at work by now, is not listed and still counts by its serial', async () => {
  const known = encodeKnown(all, (d) => d.serial === 'SER2');
  assert.match(known, KNOWN_RE);
  assert.deepEqual(decodeKnown(known)[1], { number: 2, serial: 'SER2', uniqueId: null, atWork: true });
  const asked = [];
  const listed = await listForHelper({ disk: 1, known }, { find: windows(asked), held: async (numbers) => numbers.filter((n) => n === 3) });
  assert.deepEqual(asked, [[2, 3]]);
  assert.deepEqual(listed.map((d) => d.serial).sort(), ['SER1', 'SER2', 'SER3']);
  const blind = [];
  await listForHelper({ disk: 1, known }, { find: windows(blind), held: async () => { throw new Error('no answer'); } });
  assert.deepEqual(blind, [[2, 3]], 'marks that cannot be looked at leave every other drive alone');
  await assert.rejects(listForHelper({ disk: 2, known }, { find: windows([]), held: none }), /disk 2 is being erased/);
});

test('both helpers leave a drive at work alone, run for another drive, and refuse a serial it shares', async () => {
  const token = '0123456789abcdef0123456789abcdef', id = '12345678-1234-1234-1234-123456789abc';
  const base = { disk: 1, id, token, server: '1:1700000000000', until: '4000000000000' };
  for (const [other, refused] of [['SER2', false], ['SER1', true]]) {
    const known = encodeKnown([drive(1, 'SER1'), drive(2, other)], (d) => d.id === 'disk-2');
    const asked = [], sent = [];
    const deps = { stale: () => null, held: none, checkClean: () => {}, makeRunDir: () => 'C:\\run', lockEnv: () => {}, write: () => {}, discover: windows(asked),
      scan: async () => { sent.push('scan'); return { raw: { ok: true } }; }, send: async () => { sent.push('selftest'); return { ok: true }; },
      query: async () => ({ status: 'reported', identity: { result: 'match' }, identifyController: { oacs: { deviceSelfTest: true } }, logs: { selfTest: { current: 'none', results: [] } } }) };
    const scan = await scanMain(scanHelperArgs({ script: 's', ...base, stopDir: 'C:\\s', opts: {}, serial: 'SER1', known }).slice(1), { deps });
    const self = await selfTestMain(selfTestHelperArgs({ script: 's', ...base, kind: 'short', serial: 'SER1', known }).slice(1), { deps });
    assert.deepEqual(asked, [[2], [2]]);
    assert.deepEqual(sent, refused ? [] : ['scan', 'selftest'], `${scan.error} ${self.error}`);
    if (refused) for (const r of [scan, self]) assert.match(r.error, /more than one/);
  }
});

test('the server hands a scan and a self-test of another drive the disk being erased', { skip }, async (t) => {
  const runs = await mkdtemp(path.join(tmpdir(), 'fe-runs-'));
  t.after(() => rm(runs, { recursive: true, force: true }));
  const launched = [];
  let release;
  const held = new Promise((r) => { release = r; });
  const b = wiringBench(t, 'ata-win', {}, { server: () => ({ eraseExecutors: { ata: async () => { await held; return { ok: false, sent: false, commandState: 'not-sent', error: 'stopped here', nextActions: [] }; } },
    selfTestRunner: null, nvmeQuery: async () => ({ status: 'reported', identity: { result: 'match' }, identifyController: { oacs: { deviceSelfTest: true } }, logs: { selfTest: { current: 'none', results: [] } } }), runsDir: runs, helperStopDir: 'C:\\app\\data\\scans', scanDir: runs, elevatedLaunch: async (args) => { launched.push(args); } }) });
  b.state.others.push({ id: 'disk-7', path: '\\\\.\\PhysicalDrive7', model: 'Other', serial: 'OTHER7', reportedUniqueId: 'U7', size: 1e12, bus: 'NVMe', volumes: [], system: false, boot: false });
  const w = await openWindow(t, b.make());
  const job = await w.erase('ata-sanitize-block');
  assert.equal(job.status, 202, job.text);
  const list = await w.list();
  const scan = await w.send('/api/scan', 'scan', { body: { snapshot: list.snapshotId, device: 'disk-7', mode: 'fingerprint' } });
  assert.equal(scan.status, 202, scan.text);
  // The scan keeps its disk until its helper has ended: on a busy computer that takes a moment.
  let self;
  for (let i = 0; i < 600; i++) {
    self = await w.send('/api/selftest', 'selftest', { body: { snapshot: list.snapshotId, device: 'disk-7', kind: 'short' } });
    if (!/already running on this disk/.test(self.text)) break;
    await new Promise((x) => { setTimeout(x, 50); });
  }
  for (let i = 0; i < 400 && launched.length < 2; i++) await new Promise((x) => { setTimeout(x, 10); });
  assert.equal(launched.length, 2, self.text);
  for (const args of launched) {
    const rows = decodeKnown(args[args.indexOf('--known') + 1]);
    assert.deepEqual(rows.map((r) => [r.number, r.atWork]).sort(), [[b.state.device.path.match(/\d+$/)[0] * 1, true], [7, false]].sort());
  }
  release();
  await w.finish(job.json.jobId);
});

test('the mark a job sets for its disk number is the one the helper looks for', { skip: process.platform !== 'win32' }, async (t) => {
  const disk = 3900 + (process.pid % 90);
  const script = `$ErrorActionPreference='Stop'
function Get-Disk { param($Number) [pscustomobject]@{ SerialNumber = 'MARK-${process.pid}'; UniqueId = '' } }
${eraseMutexPs(disk)}
[Console]::Out.WriteLine('held')
[void][Console]::In.ReadLine()`;
  const child = spawn(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, stdio: ['pipe', 'pipe', 'inherit'] });
  t.after(() => child.kill());
  await new Promise((done, fail) => { child.stdout.once('data', done); child.once('exit', () => fail(new Error('no mutex taken'))); });
  assert.deepEqual(await marksHeld([disk, disk + 100]), [disk]);
});

test('a stat without a note takes no row for it', () => {
  assert.match(readFileSync(new URL('../../ui/style.css', import.meta.url), 'utf8'), /\.elive-stats dd:empty\{display:none\}/);
});
