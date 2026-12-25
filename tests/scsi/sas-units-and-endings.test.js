// SAS erase: what else a sanitize reaches, what is told about its end, and the drives that share a serial number.
// Simulated drives only.
import { source } from '../kits/source.js';
import { PARTITIONS_UNREAD } from '../../src/erase/erase-notes.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFile } from 'node:fs/promises';
import { runScsi as runLinux } from '../../src/linux/linux-scsi-io.js';
import { openWindowsScsiHelper, runScsi as runWindows } from '../../src/windows/win-scsi-io.js';
import { inspectSasDrive, recoverSasDrive, runSasSanitize } from '../../src/scsi/scsi-sanitize-flow.js';
import { LOST, ScsiSim, createSimIo, simStorage } from '../../simulator/scsi-sim.js';
import { eraseCommand, main } from '../../tools/erase-sas.mjs';
import { planErase } from '../../src/erase/erase-plan.js';
import { shownDrive } from '../../src/erase/erase-confirm.js';
import { claimFromResult } from '../../src/erase/assurance.js';
import { summarizeFormat } from '../../src/windows/win-format.js';
import { relativeImports } from '../../packaging/release.mjs';
import { readSasDrive } from '../../src/drives/drive-read.js';
import { SERIAL, linuxBench, recordFolder, winBench } from '../kits/scsi-layer-test-kit.js';
import { openWindow, wiringBench } from '../kits/drive-wiring-test-kit.js';

const BLOCK = 'scsi-sanitize-block';
const MARKED = [2048, 16384, 32768 - 2048];
const changing = (log) => log.filter((c) => ['48', '8a'].includes(c.cdb.slice(0, 2)));

// The two layers, each with a way to add a second logical unit and a second path.
const LAYERS = [
  {
    name: 'linux', bench: linuxBench, run: runLinux, platform: 'linux', cli: [],
    unit: { name: 'sdc', serial: 'UNIT2', designator: '5000c500a1b2c3d5', unit: '0:0:0:1' },
    twinUnit: { name: 'sdc', serial: SERIAL, designator: '5000c500a1b2c3d5', unit: '0:0:0:1' },
    held: (b) => [...b.state.open.values()].map((o) => o.path),
    heldUnit: '/dev/sdc',
  },
  {
    name: 'win32', bench: winBench, run: runWindows, platform: 'win32', cli: ['--disk', '3'],
    unit: { number: 4, unit: { target: '0:0:1', lun: 1 } },
    twinUnit: { number: 4, serial: SERIAL, uniqueId: '5000C500A1B2C3D5', unit: { target: '0:0:1', lun: 1 } },
    held: (b) => [...b.state.offline],
    heldUnit: 4,
  },
];

for (const layer of LAYERS) {
  const erase = (b, extra = {}) => layer.run({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps, ...extra });

  test(`${layer.name}: other logical units are named by the preview, needed in the confirmation, and held`, async (t) => {
    const b = layer.bench(t, { options: { mlu: 2 }, others: [layer.unit] });
    const look = await layer.run({ action: 'inspect', expected: b.expected, deps: b.deps });
    const units = look.units[BLOCK];
    assert.equal(units.names.length, 1);
    assert.equal(units.unread, false);

    const unnamed = await erase(b);
    assert.match(unnamed.error, /^The erase was not started and nothing was sent\. Seen now, but not confirmed: .*This erase would destroy all data on them\./);
    assert.deepEqual(changing(b.log), []);

    let held = [];
    const r = await erase(b, { expected: { ...b.expected, otherUnits: units }, onLive: (e) => { if (e.stage === 'erase') held = layer.held(b); } });
    assert.equal(r.ok, true, r.error);
    assert.ok(held.includes(layer.heldUnit), `held: ${held}`);
  });

  test(`${layer.name}: the plan row and the command line tool say what the erase reaches`, async (t) => {
    const b = layer.bench(t, { options: { mlu: 2 }, others: [layer.unit] });
    const read = await readSasDrive({ path: b.expected.path, serial: SERIAL }, { platform: layer.platform, deps: b.deps });
    const device = { id: 'd', path: b.expected.path, model: 'M', serial: SERIAL, size: 1, bus: 'SAS', volumes: [] };
    const row = planErase({ platform: layer.platform, device, scsiErase: read.scsiErase }).methods.find((m) => m.method === BLOCK);
    assert.match(row.unitsText, /also destroys all data on the other logical units/);
    assert.deepEqual(shownDrive({ ...b.expected, otherUnits: row.otherUnits }).otherUnits, row.otherUnits);

    const notes = [];
    const call = (args) => main(['--serial', SERIAL, ...layer.cli, '--action', 'erase', '--method', BLOCK, ...args],
      { platform: layer.platform, find: async () => [{ ...b.expected, reportedUniqueId: b.expected.uniqueId }], deps: b.deps, out: () => {}, note: (n) => notes.push(n) });
    await call([]);
    assert.ok(notes.some((n) => /other logical units/.test(n)));
    const command = notes.find((n) => n.startsWith('node tools/erase-sas.mjs'));
    assert.match(command, /--also-erase \S+.* --execute --confirm ERASE$/);
    const ids = /--also-erase (?:"([^"]*)"|'([^']*)'|(\S+))/.exec(command).slice(1).find(Boolean);

    for (const wrong of [[], ['--also-erase', `${ids},other`], ['--also-erase', 'other']]) {
      await assert.rejects(call([...wrong, '--execute', '--confirm', 'ERASE']), /does not name exactly what this reaches/);
    }
    assert.deepEqual(changing(b.log), []);
    const r = await call(['--also-erase', ids, '--execute', '--confirm', 'ERASE']);
    assert.equal(r.ok, true, r.error);
  });

  test(`${layer.name}: a dual-actuator drive is not told to disconnect itself`, async (t) => {
    const b = layer.bench(t, { options: { mlu: 2 }, others: [layer.twinUnit] });
    const look = await layer.run({ action: 'inspect', expected: b.expected, deps: b.deps });
    assert.equal(look.units[BLOCK].names.length, 1);
    const r = await erase(b, { expected: { ...b.expected, otherUnits: look.units[BLOCK] } });
    assert.equal(r.ok, true, r.error);
  });
}

test('linux: unknown topology is reported as unknown and named in the confirmation', async (t) => {
  const b = linuxBench(t, { options: { mlu: 2 } });
  b.deps.realpath = () => { throw new Error('unreadable'); };
  const look = await runLinux({ action: 'inspect', expected: b.expected, deps: b.deps });
  assert.equal(look.units[BLOCK].unread, true);
  const no = await runLinux({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps });
  assert.match(no.error, /cannot be read now/);
  const r = await runLinux({ action: 'erase', method: BLOCK, expected: { ...b.expected, otherUnits: look.units[BLOCK] }, deps: b.deps });
  assert.equal(r.ok, true, r.error);
});

test('win32: unknown topology is reported as unknown and named in the confirmation', async (t) => {
  const b = winBench(t, { options: { mlu: 2 }, me: { unit: null } });
  const look = await runWindows({ action: 'inspect', expected: b.expected, deps: b.deps });
  assert.equal(look.units[BLOCK].unread, true);
  const r = await runWindows({ action: 'erase', method: BLOCK, expected: { ...b.expected, otherUnits: look.units[BLOCK] }, deps: b.deps });
  assert.equal(r.ok, true, r.error);
});

test('win32: a second path with partitions is not another user; both paths are offline during the erase', async (t) => {
  const b = winBench(t, { others: [{ number: 4, serial: SERIAL, uniqueId: '5000C500A1B2C3D4', mounted: ['F:\\', '\\\\?\\Volume{1}\\'] }] });
  let held = [];
  const r = await runWindows({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps, onLive: (e) => { if (e.stage === 'erase') held = [...b.state.offline]; } });
  assert.equal(r.ok, true, r.error);
  assert.deepEqual(held, [3, 4]);
});

test('win32: a drive with a failed sanitize takes a new one although its partitions cannot be read', async (t) => {
  const unread = PARTITIONS_UNREAD;
  const healthy = winBench(t, { refusal: unread });
  assert.match((await runWindows({ action: 'erase', method: BLOCK, expected: healthy.expected, deps: healthy.deps })).error, /partitions of the disk could not be read/);
  assert.deepEqual(changing(healthy.log), []);

  const b = winBench(t, { refusal: unread });
  b.sim.state = 'failed';
  const r = await runWindows({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps });
  assert.deepEqual([r.ok, r.error, r.readBackGap], [false, null, 'none']);
  assert.equal(b.sim.completed, 1);
});

test('win32: a disk that stays offline is reported offline', async (t) => {
  const b = winBench(t);
  b.state.offline.add(3);
  const r = await runWindows({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps });
  assert.equal(r.ok, true, r.error);
  assert.equal(r.diskOffline, true);
  assert.ok(r.warnings.some((w) => /disks offline: disk 3\./.test(w)));
});

test('win32: only the job\'s own disk is asked for its state, and the pool check names one disk', async (t) => {
  const b = winBench(t);
  let script = '';
  const write = b.deps.writeScript;
  b.deps.writeScript = (s) => { script = s; return write(s); };
  await runWindows({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps });
  assert.ok(b.state.lines.includes('me') && b.state.lines.includes('state'));
  assert.match(script, /Get-PhysicalDisk -DeviceNumber \$n/);
  assert.doesNotMatch(script, /Get-PhysicalDisk \|/);
});

test('both layers: a warning of the system layer stays on a result that stops early', async (t) => {
  const { runScsiJob } = await import('../../src/scsi/scsi-job.js');
  const session = { notes: ['the record folder was replaced'], send: async () => LOST, readNow: async () => ({}), close: async () => {} };
  const system = { platform: 'linux', open: async () => session };
  const r = await runScsiJob(system, { action: 'inspect', expected: { path: '/dev/sdb' } });
  assert.deepEqual(r.warnings, ['the record folder was replaced']);
});

// ---- the flow ----

function flow(options = {}, host = { offline: false }) {
  const sim = new ScsiSim(options);
  const storage = simStorage();
  const clock = { ms: 0 };
  return { sim, storage, clock, host, io: createSimIo({ sim, storage, host, clock }) };
}
const run = (b, extra = {}) => runSasSanitize(b.io, { method: BLOCK, serial: SERIAL, ...extra }).then((r) => r.report);
const settle = (b) => recoverSasDrive(b.io, { serial: SERIAL }).then((r) => r.report);

test('a sanitize another program started is followed and not credited to the job', async () => {
  const b = flow();
  // The app goes away after the intent is on record and before SANITIZE goes out.
  const real = b.io.record.bind(b.io);
  let died = false;
  b.io.record = async (request) => {
    const out = await real(request);
    if (!died && request.op === 'save' && request.record.send?.state === 'unknown') { died = true; throw new Error('gone'); }
    return out;
  };
  b.io.sanitize = async () => LOST;
  await run(b);
  b.io.record = real;
  const record = [...b.storage.records.values()][0];
  Object.assign(record, { concluded: null, send: { state: 'unknown' } });
  b.sim.execute(Buffer.from([0x48, 0x02, 0, 0, 0, 0, 0, 0, 0, 0]));
  assert.equal(b.sim.state, 'running');

  for (const attempt of [1, 2]) {
    const r = await settle(b);
    assert.equal(r.ok, false, `settle ${attempt}`);
    assert.equal(r.commandState, 'unknown');
    assert.match(r.error, /nothing shows that it is the one of this job/);
  }
});

test('an end that was not observed is not a completion and gets no class', async () => {
  const b = flow();
  const wait = b.io.wait.bind(b.io);
  let cycled = false;
  b.io.wait = async (ms) => {
    if (!cycled) {
      cycled = true;
      // Power lost part way: the drive drops the sanitize, and the places the read-back looks at happen to be clear.
      b.sim.powerCycle();
      b.sim.state = 'idle';
      b.sim.running = null;
      b.sim.erased = 'blockErase';
      b.sim.written.clear();
    }
    return wait(ms);
  };
  const r = await run(b);
  assert.equal(r.verify.passed, true);
  assert.equal(r.ok, false);
  assert.deepEqual(r.sanitize.final, { completedOk: null, failed: false, endObserved: false });
  assert.match(r.result, /end of the sanitize was not observed/);
  const claim = claimFromResult({ method: BLOCK, result: r, planEvidence: { assurance: 'purge' } });
  assert.equal(claim.outcome, 'unknown');
  assert.equal(claim.methodClass, null);
  const again = await settle(b);
  assert.equal(again.ok, false);
  assert.equal(again.sanitize.final.endObserved, false);
});

test('a passing erase deletes the saved blocks of earlier jobs and writes its test blocks elsewhere', async () => {
  const b = flow();
  const send = b.io.sanitize.bind(b.io);
  b.io.sanitize = async () => LOST;
  await run(b);
  const [first] = [...b.storage.records.values()];
  assert.equal(first.originals.length, 3);
  b.io.sanitize = send;
  // The second job is refused after its test blocks: the first job's test blocks and originals must both survive.
  b.sim.writeProtected = true;
  const second = await run(b);
  assert.equal(second.commandState, 'refused');
  const later = [...b.storage.records.values()].at(-1);
  assert.deepEqual(later.markers.filter((lba) => MARKED.includes(lba)), []);
  assert.equal(b.sim.markersLeft(), 3);

  b.sim.writeProtected = false;
  b.clock.ms += 1000;
  const third = await run(b);
  assert.equal(third.ok, true, third.error);
  assert.deepEqual([...b.storage.records.values()].filter((r) => r.originals), []);
});

test('records of another logical unit with the same serial are left alone', async () => {
  const b = flow();
  b.storage.records.set('x', { jobId: '00000000-0000-0000-0000-000000000000', serial: SERIAL, designator: 'naa.5000c500ffffffff', createdAt: '2100', originals: [{ lba: 2048, data: '' }], markers: [2048], markersWritten: true, markersRestored: false, send: null, concluded: null });
  const r = await run(b);
  assert.equal(r.ok, true, r.error);
  assert.ok(b.storage.records.get('x').originals);
  assert.equal((await inspectSasDrive(b.io, { serial: SERIAL })).report.jobId, r.jobId);
});

test('an end that was not observed with old data still readable is a failure', () => {
  const claim = claimFromResult({ method: BLOCK, planEvidence: { assurance: 'purge' }, result: { ok: false, sent: true, commandState: 'sent', markersWritten: true,
    sanitize: { final: { completedOk: null, failed: false, endObserved: false } }, verify: { passed: false, expect: 'any', markersLeft: 3, signatures: [], samples: 3, samplesOff: 0, dataSamples: 0, dataSurvived: 0, error: null } } });
  assert.equal(claim.outcome, 'failed');
});

// ---- the plan, the Format route and the release check ----

test('a SAS row has a class only when the drive reported the action', () => {
  const device = { id: 'd', path: '/dev/sdb', model: 'M', serial: 'S', size: 1, bus: 'SAS', volumes: [] };
  const cls = (support) => planErase({ platform: 'linux', device, scsiErase: { support: { [BLOCK]: support }, media: 'ssd' } }).methods.find((m) => m.method === BLOCK).assurance;
  assert.equal(cls('yes'), 'purge');
  assert.equal(cls('unknown'), null);
});

test('a Windows driver that was not analysed is not cited as analysed, and a changed LBA format is reported', () => {
  const r = summarizeFormat({ method: 'win-format-user-data', commandState: 'sent', sent: true, ok: true, seconds: 3, experimental: ['stornvme.sys was not analysed'], currentLbaFormat: 0, lbaFormatAfter: 1,
    verify: { expect: 'any', markersLeft: 0, signatures: [], samples: 3, samplesOff: 0, dataSamples: 1, dataSurvived: 0, passed: true } });
  assert.equal(r.ok, true, r.error);
  assert.match(r.result, /this Windows driver was not analysed/i);
  assert.doesNotMatch(r.result, /driver analysis/);
  assert.match(r.result, /changed from 0 to 1/);
});

test('release: both names of an import chosen by a condition are found', () => {
  assert.deepEqual(relativeImports("const m = await import(win ? './a.js' : './b.js');").sort(), ['./a.js', './b.js']);
});

// ---- through the server ----

for (const kind of ['sas', 'sas-win']) {
  test(`${kind}: the server erases only with the other logical unit named as the plan row lists it`, { skip: kind === 'sas-win' && process.platform !== 'win32' }, async (t) => {
    const b = wiringBench(t, kind, { mlu: 2 });
    b.bench.state.others = [kind === 'sas' ? LAYERS[0].unit : LAYERS[1].unit];
    const w = await openWindow(t, b.make());
    const unnamed = await w.erase(BLOCK);
    assert.equal(unnamed.status, 202, unnamed.text);
    const no = await w.finish(unnamed.json.jobId);
    assert.match(no.st.result.error, /Seen now, but not confirmed: /);
    // The page goes by the field, on the job and on its record.
    assert.equal(no.st.result.unitsChanged, true);
    const listed = (await w.send('/api/erase/jobs', 'erase')).json.jobs.find((j) => j.id === unnamed.json.jobId);
    assert.equal(listed.result.unitsChanged, true);
    assert.deepEqual(b.bench.changes(), []);

    const { plan, ...shown } = await w.look();
    const units = plan.methods.find((m) => m.method === BLOCK).otherUnits;
    const named = await w.send('/api/erase', 'erase', { body: { ...shown, method: BLOCK, confirm: 'ERASE', expected: { ...shown.expected, otherUnits: units } } });
    assert.equal(named.status, 202, named.text);
    assert.equal((await w.finish(named.json.jobId)).st.state, 'passed');
  });
}

test('sas: an overwrite of a disk listed twice is still refused by the server', async (t) => {
  const b = wiringBench(t, 'sas');
  const own = b.state.device;
  b.state.others = [{ ...own, id: `${own.id}-2`, path: '/dev/sdc' }];
  const w = await openWindow(t, b.make());
  const list = await w.list();
  const body = { snapshot: list.snapshotId, device: own.id, method: 'overwrite', confirm: 'ERASE', expected: { serial: own.serial } };
  assert.equal((await w.send('/api/erase', 'erase', { body })).status, 409);
});


for (const kind of ['sas', 'sas-win']) {
  test(`${kind}: a drive listed twice, by its two paths, is erased`, { skip: kind === 'sas-win' && process.platform !== 'win32' }, async (t) => {
    const b = wiringBench(t, kind);
    const own = b.state.device;
    const designator = b.bench.sim.designator;
    if (kind === 'sas') b.bench.state.others = [{ name: 'sdc', serial: own.serial, designator, unit: '1:0:0:0' }];
    else b.bench.state.others = [{ number: 4001, serial: own.serial, uniqueId: designator.toUpperCase(), unit: { target: '1:0:1', lun: 0 } }];
    b.state.others = [{ ...own, id: `${own.id}-2`, path: kind === 'sas' ? '/dev/sdc' : '\\\\.\\PhysicalDrive4001' }];
    const w = await openWindow(t, b.make());
    const answer = await w.erase(BLOCK);
    assert.equal(answer.status, 202, answer.text);
    const done = await w.finish(answer.json.jobId);
    assert.equal(done.st.state, 'passed', JSON.stringify(done.st.result));
  });
}

// ---- what the command line names when topology cannot be read ----

test('the command line needs --unread-units where the other units cannot be read', async (t) => {
  const b = linuxBench(t, { options: { mlu: 2 } });
  b.deps.realpath = () => { throw new Error('unreadable'); };
  const notes = [];
  const call = (args) => main(['--serial', SERIAL, '--action', 'erase', '--method', BLOCK, ...args, '--execute', '--confirm', 'ERASE'],
    { platform: 'linux', find: async () => [{ ...b.expected, reportedUniqueId: b.expected.uniqueId }], deps: b.deps, out: () => {}, note: (n) => notes.push(n) });
  await assert.rejects(call([]), /--unread-units --execute/);
  assert.equal((await call(['--unread-units'])).ok, true);
});

test('the printed command holds no drive text that a shell would run', () => {
  const units = { ids: ['t10.X $(calc) %PATH% "&', 'naa.5000c500a1b2c3d5'], unread: false };
  for (const platform of ['win32', 'linux']) {
    const command = eraseCommand({ serial: 'S$(x)', disk: platform === 'win32' ? '3' : null, path: null }, BLOCK, units, platform);
    // Linux: single quotes keep text as it is. Windows: only double quotes around text that both shells take as it is.
    assert.doesNotMatch(platform === 'linux' ? command.replace(/'[^']*'/g, '') : command, /[$%&`']/, command);
    assert.match(command, /hex-7431302e58/);
  }
});

// ---- credit for an end ----

// A job cut after SANITIZE was accepted, with the record as the run left it: percent is the last progress it saw.
async function cut(percent, { options = {} } = {}) {
  const b = flow({ steps: 10, ...options });
  const wait = b.io.wait.bind(b.io);
  b.io.wait = async () => { throw new Error('gone'); };
  await run(b);
  b.io.wait = wait;
  const record = [...b.storage.records.values()][0];
  Object.assign(record, { concluded: null, send: { state: 'sent' }, percent, seenInProgress: percent !== null });
  return b;
}
// The job's own sanitize has ended and another program has started one.
function startForeign(b) {
  b.sim.state = 'idle';
  b.sim.running = null;
  b.sim.execute(Buffer.from([0x48, 0x02, 0, 0, 0, 0, 0, 0, 0, 0]));
}

for (const [name, percent, ticks] of [['progress below the recorded one', 60, 0], ['no progress on record', null, 0]]) {
  test(`a running sanitize with ${name} is not credited to the job`, async () => {
    const b = await cut(percent);
    startForeign(b);
    for (let i = 0; i < ticks; i++) b.sim.tick();
    const r = await settle(b);
    assert.equal(r.ok, false);
    assert.equal(r.commandState, 'unknown');
    assert.match(r.error, /not credited to this job: wait until/);
  });
}

test('a running sanitize that fits the recorded progress is still the job\'s', async () => {
  const b = await cut(10);
  b.sim.running = { kind: 'blockErase', done: 3 };
  b.sim.state = 'running';
  assert.equal((await settle(b)).commandState, 'sent');
});

test('progress that goes back in a run watched all the time is uneven progress, and the job keeps its result', async () => {
  const b = flow({ steps: 10 });
  const wait = b.io.wait.bind(b.io);
  let waits = 0;
  b.io.wait = async (ms) => {
    await wait(ms);
    if (++waits === 4) b.sim.running.done = 1;
  };
  const r = await run(b);
  assert.equal(r.ok, true, r.error);
});

test('progress that goes back after a unit attention, while the job follows it, ends the credit', async () => {
  const b = await cut(10);
  b.sim.running = { kind: 'blockErase', done: 5 };
  b.sim.state = 'running';
  const wait = b.io.wait.bind(b.io);
  let waits = 0;
  b.io.wait = async (ms) => { if (++waits === 3) { startForeign(b); b.sim.attention = true; } return wait(ms); };
  const r = await settle(b);
  assert.equal(r.ok, false);
  assert.match(r.error, /nothing shows that it is the one of this job/);
});

test('a failed sanitize is not credited to a job with no progress on record', async () => {
  const b = await cut(null);
  b.sim.state = 'failed';
  b.sim.running = null;
  const r = await settle(b);
  assert.equal(r.commandState, 'unknown');
});

// ---- disks taken offline ----

test('win32: every disk a job left offline is on record, named, and brought back by a later run', async (t) => {
  const twin = { number: 4, serial: SERIAL, uniqueId: '5000C500A1B2C3D4' };
  let lose = true;
  const b = winBench(t, { others: [twin], fault: (cdb) => (cdb[0] === 0x48 && lose ? { win32: 1, notDelivered: true } : null) });
  const erase = () => runWindows({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps });
  const first = await erase();
  assert.equal(first.commandState, 'unknown');
  assert.deepEqual(first.offlineDisks, ['disk 3', 'disk 4']);
  assert.ok(first.warnings.some((w) => /disks are offline: disk 3, disk 4\./.test(w)));
  const again = await erase();
  assert.equal(again.commandState, 'unknown');
  assert.ok(again.warnings.some((w) => /disks are offline: disk 3, disk 4\..*brings them back when that is safe/.test(w)), again.warnings.join(' '));
  lose = false;
  const second = await erase();
  assert.equal(second.ok, true, second.error);
  assert.deepEqual([...b.state.offline], []);
  assert.deepEqual(second.offlineDisks, []);
});

test('win32: a disk the user brought online leaves the record and is not brought back later', async (t) => {
  const twin = { number: 4, serial: SERIAL, uniqueId: '5000C500A1B2C3D4' };
  let lose = true;
  const b = winBench(t, { others: [twin], fault: (cdb) => (cdb[0] === 0x48 && lose ? { win32: 1, notDelivered: true } : null) });
  const erase = () => runWindows({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps });
  await erase();
  // Brought online by hand, seen by a later job (refused before it takes anything), then taken offline on purpose.
  b.state.offline.delete(4);
  await runWindows({ action: 'settle', expected: b.expected, deps: b.deps });
  b.state.offline.add(4);
  lose = false;
  const r = await erase();
  assert.equal(r.ok, true, r.error);
  assert.deepEqual([...b.state.offline], [4]);
});

test('win32: a recorded disk that is missing is unknown, and stays on record', async (t) => {
  const b = winBench(t);
  const { fileRecords } = await import('../../src/scsi/scsi-records.js');
  const records = fileRecords({ dir: b.state.records });
  const jobId = '00000000-0000-0000-0000-000000000000';
  await records({ op: 'save', record: { jobId, serial: SERIAL, designator: `naa.${b.sim.designator}`, createdAt: '2000', offline: [{ name: 'disk 9', id: 'X' }], concluded: { ok: false }, send: { state: 'sent' } } });
  const r = await runWindows({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps });
  assert.equal(r.ok, true, r.error);
  assert.equal((await records({ op: 'list', serial: SERIAL })).find((x) => x.jobId === jobId).offline.length, 1);
});

test('the restore command a shell would not run extra text from', async () => {
  const { savedBlocksAdvice } = await import('../../src/windows/win-restore.js');
  const text = savedBlocksAdvice({ jobId: 'j', method: 'tcg-revert' }, null, 3, 'S&calc');
  assert.doesNotMatch(text, /&/);
  assert.match(text, /--serial TYPE-THE-SERIAL-HERE/);
});

test('win32: every script of a job that writes takes the mark of a disk at work', async () => {
  const sources = ['win-erase.js', 'win-format.js', 'win-overwrite.js', 'win-tcg.js', 'win-restore.js'].map(source);
  for (const source of sources) assert.match(source, /\$\{workMarkPs\(diskNumber\)\}/);
  const { eraseMutexPs, workMarkPs } = await import('../../src/windows/win-erase-mutex.js');
  assert.ok(eraseMutexPs(3).includes(workMarkPs(3)));
  assert.match(workMarkPs(3), /WaitOne/);
});

test('win32: a recorded disk whose number now names another disk is left offline', async (t) => {
  const b = winBench(t, { others: [{ number: 4, serial: 'ELSE', uniqueId: '5000C500FFFFFFFF', unit: { target: '0:0:9', lun: 0 } }] });
  const { fileRecords } = await import('../../src/scsi/scsi-records.js');
  await fileRecords({ dir: b.state.records })({ op: 'save', record: { jobId: '00000000-0000-0000-0000-000000000000', serial: SERIAL, designator: `naa.${b.sim.designator}`, createdAt: '2000', offline: [{ name: 'disk 4', id: '5000C500A1B2C3D4' }], concluded: { ok: false }, send: { state: 'sent' } } });
  b.state.offline.add(4);
  const r = await runWindows({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps });
  assert.equal(r.ok, true, r.error);
  assert.deepEqual([...b.state.offline], [4]);
});

test('an earlier job\'s disks stay offline when the drive does not read idle', async () => {
  const b = flow();
  const old = '00000000-0000-0000-0000-000000000000';
  b.storage.records.set(old, { jobId: old, serial: SERIAL, designator: `naa.${b.sim.designator}`, createdAt: '2000', offline: [{ name: 'disk 9', id: 'X' }], concluded: { ok: false }, send: { state: 'sent' } });
  const brought = [];
  b.io.bringOnline = async (taken) => { brought.push(...taken); };
  // Another program's sanitize starts between the test blocks and the command.
  b.sim.state = 'failed';
  const progress = b.io.progress.bind(b.io);
  let readings = 0;
  b.io.progress = async () => {
    if (++readings === 2) { b.sim.state = 'running'; b.sim.running = { kind: 'blockErase', done: 0 }; }
    return progress();
  };
  const r = await run(b);
  assert.equal(r.commandState, 'not-sent');
  assert.deepEqual(brought, []);
});

// ---- saved blocks of other units ----

for (const [name, mlu, kept] of [['destroys, as every unit,', 3, false], ['reaches some units but not which, so maybe not', 2, true], ['does not say it reaches', 0, true]]) {
  test(`a passing erase that ${name} the other unit ${kept ? 'keeps' : 'deletes'} its saved blocks`, async () => {
    const unit = { name: '/dev/sdc', id: 'naa.5000c500a1b2c3d5', inUse: [] };
    const b = flow({ mlu }, { offline: false, otherUnits: [unit] });
    const old = '00000000-0000-0000-0000-000000000000';
    b.storage.records.set(old, { jobId: old, serial: 'UNIT2', designator: unit.id, createdAt: '2000', originals: [{ lba: 2048, data: '' }], samples: [], markers: [2048], markersWritten: true, markersRestored: false, send: { state: 'unknown' }, concluded: null });
    const r = await run(b, { confirmedUnits: { names: ['/dev/sdc (naa.5000c500a1b2c3d5)'], unread: false } });
    assert.equal(r.ok, true, r.error);
    assert.equal(Boolean(b.storage.records.get(old).originals), kept);
    assert.equal(r.warnings.some((w) => /Which of them were erased is not known/.test(w)), mlu === 2);
    if (mlu === 2) assert.equal(b.storage.records.get(old).concluded, null);
    if (kept) return;
    // The erased unit's own job is over: settling it says so and brings back what it took offline.
    const other = { sim: new ScsiSim({ serial: 'UNIT2', designator: '5000c500a1b2c3d5' }), host: { offline: true } };
    const later = (await recoverSasDrive(createSimIo({ ...other, storage: b.storage, clock: { ms: 0 } }), { serial: 'UNIT2' })).report;
    assert.match(later.result, /another logical unit of this drive has since erased this unit/);
    assert.equal(other.host.offline, false);
  });
}

test('the job records of another unit are found by designator whatever its serial', async (t) => {
  const { fileRecords } = await import('../../src/scsi/scsi-records.js');
  const records = fileRecords({ dir: recordFolder(t) });
  const record = { jobId: '00000000-0000-0000-0000-000000000000', serial: 'UNIT2', designator: 'naa.5000c500a1b2c3d5' };
  await records({ op: 'save', record });
  assert.deepEqual(await records({ op: 'list', designators: ['5000C500A1B2C3D5'] }), [{ ...record, revision: 1 }]);
});

// ---- unreadable partitions of another unit ----

for (const [name, sanitize, runs] of [['a healthy unit', 'idle', false], ['a unit whose own sanitize failed', 'failed', true]]) {
  test(`win32: unreadable partitions of ${name} ${runs ? 'do not stop' : 'stop'} the new sanitize`, async (t) => {
    const unit = { number: 4, unit: { target: '0:0:1', lun: 1 }, refusal: PARTITIONS_UNREAD, sanitize };
    const b = winBench(t, { options: { mlu: 2 }, others: [unit] });
    b.sim.state = 'failed';
    const look = await runWindows({ action: 'inspect', expected: b.expected, deps: b.deps });
    const r = await runWindows({ action: 'erase', method: BLOCK, expected: { ...b.expected, otherUnits: look.units[BLOCK] }, deps: b.deps });
    if (runs) assert.deepEqual([r.ok, r.error, r.readBackGap], [false, null, 'none']);
    else {
      assert.match(r.error, /another logical unit of this drive \(disk 4\): refusing: the partitions/);
      assert.deepEqual(changing(b.log), []);
    }
  });
}

test('win32: settling a new sanitize holds the other units that are sanitizing or failed with unreadable partitions', async (t) => {
  const unit = { number: 4, unit: { target: '0:0:1', lun: 1 }, refusal: PARTITIONS_UNREAD, sanitize: 'failed' };
  const b = winBench(t, { options: { mlu: 2, steps: 9 }, others: [unit] });
  b.sim.state = 'failed';
  const look = await runWindows({ action: 'inspect', expected: b.expected, deps: b.deps });
  let asked = 0;
  const first = await runWindows({ action: 'erase', method: BLOCK, expected: { ...b.expected, otherUnits: look.units[BLOCK] }, deps: b.deps, shouldStop: () => ++asked > 2 });
  assert.equal(first.stillRunning, true, first.error);
  b.state.others[0].sanitize = 'running';
  const later = await runWindows({ action: 'settle', expected: b.expected, deps: b.deps });
  assert.deepEqual([later.ok, later.error, later.readBackGap], [false, null, 'none']);
});

// ---- the page ----

test('the page shows what the erase reaches and sends it with the request', async () => {
  const elements = new Map(), events = {};
  const element = () => {
    const handlers = {}, own = { handlers, value: '', textContent: '', disabled: false, hidden: false, dataset: {}, classList: { add() {} },
      addEventListener: (name, fn) => { handlers[name] = fn; }, querySelector: () => element() };
    for (const name of ['append', 'prepend', 'replaceChildren', 'remove', 'click', 'focus', 'scrollIntoView']) own[name] = () => {};
    return own;
  };
  const q = (s) => { if (!elements.has(s)) elements.set(s, element()); return elements.get(s); };
  const bodies = [];
  const otherUnits = { names: ['/dev/sdc (naa.1)'], unread: false };
  const window = {
    flashEraserConfirm: {
      create: () => ({ show: () => ({ name: '/dev/sdb', model: 'M', serial: 'S' }), enable() {}, done: () => true, clear() {}, word: () => 'ERASE' }),
      drive: () => ({ expected: { serial: 'S' } }),
    },
    flashEraserSession: { headers: async () => ({}) },
  };
  const context = vm.createContext({
    window, document: { querySelector: q, createElement: element, addEventListener: (name, fn) => { events[name] = fn; } },
    selected: { id: 'd', model: 'M' }, snapshotId: 'n', display: (x) => x, setTimeout: (fn) => fn(), clearTimeout() {}, setInterval: () => 1, clearInterval() {},
    selectedCapabilities: { erasePlan: { methods: [{ method: BLOCK, label: 'Sanitize', available: true, blockers: [], unitsText: 'ALSO /dev/sdc.', otherUnits }] } },
    fetch: async (url, options) => {
      if (options?.body) { bodies.push(JSON.parse(options.body)); return { ok: false, status: 409, json: async () => ({ error: 'stop here' }) }; }
      return { ok: true, json: async () => (url === '/api/erase/mode' ? { enabled: true, guided: [BLOCK] } : { jobs: [] }) };
    },
  });
  vm.runInContext(await readFile(new URL('../../ui/erase-ui.js', import.meta.url), 'utf8'), context);
  await new Promise((resolve) => { setImmediate(resolve); });
  events['fe:choose']({ detail: BLOCK });
  assert.match(q('#erase-destroys').textContent, /ALSO \/dev\/sdc\./);
  await q('#erase-go').handlers.click();
  await new Promise((resolve) => { setImmediate(resolve); });
  assert.deepEqual(bodies[0].expected, { serial: 'S', otherUnits });
});

test('win32: offline states that cannot be read are unknown, on the page and on the certificate', async (t) => {
  const b = wiringBench(t, 'sas-win');
  b.bench.state.unreadState = new Set([3]);
  const w = await openWindow(t, b.make());
  const r = await w.erase('scsi-sanitize-block');
  const { st } = await w.finish(r.json.jobId);
  assert.equal(st.state, 'passed', st.result?.error);
  assert.equal(st.result.diskOffline, null);
  const cert = (await w.send(`/api/erase/certificate?id=${r.json.jobId}&format=json`, 'erase')).json;
  assert.ok(cert.warnings.some((s) => /offline could not be read: disk 3\./.test(s)), cert.warnings.join(' '));
  assert.match(await readFile(new URL('../../ui/erase-ui.js', import.meta.url), 'utf8'), /diskOffline === null \? ' · Whether the disks are offline is unknown\.'/);
});

test('win32: the SAS helper is started outside the job that ends with Node', async () => {
  const started = [];
  await assert.rejects(openWindowsScsiHelper('', { spawnFn: (file, args) => { started.push([file, ...args]); throw new Error('stop here'); }, writeScript: () => ({ file: 'script' }), removeScript: () => {}, launchArgs: () => ['-NoProfile'] }), /stop here/);
  assert.match(started[0][0], /cmd\.exe$/i);
  assert.deepEqual(started[0].slice(1, 3), ['/d', '/c']);
  assert.match(started[0][3], /powershell\.exe$/i);
});

// Two SAS drives, one job each. Disk 7 is the other job's disk, listed without a serial number and on another target,
// so it is asked only when its at-work mark can be taken.
function sideBySide(t) {
  const atWork = new Set();
  let open;
  const gate = new Promise((resolve) => { open = resolve; });
  const first = winBench(t), wait = first.deps.wait;
  first.deps.wait = async (ms) => { atWork.add(7); await gate; await wait(ms); };
  const second = winBench(t, { options: { mlu: 2 }, others: [{ number: 7, serial: '', uniqueId: '5000C500000000F7' }] });
  second.state.atWork = atWork;
  const look = async () => (await runWindows({ action: 'inspect', expected: second.expected, deps: second.deps })).units[BLOCK];
  const erase = (otherUnits) => runWindows({ action: 'erase', method: BLOCK, expected: { ...second.expected, otherUnits }, deps: second.deps });
  const start = async () => {
    const running = runWindows({ action: 'erase', method: BLOCK, expected: first.expected, deps: first.deps });
    while (!atWork.has(7)) await new Promise((resolve) => setImmediate(resolve));
    return async () => { open(); const r = await running; atWork.delete(7); assert.equal(r.ok, true, r.error); };
  };
  const notes = [];
  const cli = (args) => main(['--serial', SERIAL, '--disk', '3', '--action', 'erase', '--method', BLOCK, ...args],
    { platform: 'win32', find: async () => [{ ...second.expected, reportedUniqueId: second.expected.uniqueId }], deps: second.deps, out: () => {}, note: (n) => notes.push(n) });
  // The command the preview prints, without the words before its own arguments.
  const printed = async () => {
    notes.length = 0;
    await cli([]);
    return notes.find((n) => n.startsWith('node tools/erase-sas.mjs')).includes('--unread-units') ? ['--unread-units', '--execute', '--confirm', 'ERASE'] : ['--execute', '--confirm', 'ERASE'];
  };
  return { look, erase, start, cli, printed, second };
}

test('win32: a disk another erase holds is named as unread, and the erase confirmed then starts after it ended', async (t) => {
  const b = sideBySide(t);
  const end = await b.start();
  const units = await b.look();
  assert.equal(units.unread, true);
  await end();
  const r = await b.erase(units);
  assert.equal(r.ok, true, r.error);
});

test('win32: an erase confirmed before another one began starts while it runs', async (t) => {
  const b = sideBySide(t);
  const units = await b.look();
  assert.equal(units.unread, false);
  const end = await b.start();
  assert.equal((await b.look()).unread, true);
  const r = await b.erase(units);
  assert.equal(r.ok, true, r.error);
  assert.ok(r.warnings.some((w) => /another job holds was not asked/.test(w)), r.warnings.join(' '));
  await end();
});

test('win32: a disk that turns out to be a logical unit of this drive after the confirmation still refuses', async (t) => {
  const b = sideBySide(t);
  const end = await b.start();
  const units = await b.look();
  await end();
  b.second.state.others[0].unit = { target: '0:0:1', lun: 1 };
  const before = changing(b.second.log).length;
  const r = await b.erase(units);
  assert.match(r.error, /Seen now, but not confirmed: /);
  assert.equal(changing(b.second.log).length, before);
});

test('win32: the printed command still runs when the job that held a disk has ended', async (t) => {
  const b = sideBySide(t);
  const end = await b.start();
  const args = await b.printed();
  assert.ok(args.includes('--unread-units'));
  await end();
  const r = await b.cli(args);
  assert.equal(r.ok, true, r.error);
});

test('win32: the printed command still runs when another job holds a disk by then', async (t) => {
  const b = sideBySide(t);
  const args = await b.printed();
  assert.ok(!args.includes('--unread-units'));
  const end = await b.start();
  const r = await b.cli(args);
  assert.equal(r.ok, true, r.error);
  await end();
});

test('win32: a list that is unread for another reason by the start is not covered by a held disk at the preview', async (t) => {
  const b = sideBySide(t);
  const args = await b.printed();
  const end = await b.start();
  // The command reads the drive while the disk is held; by the erase itself the job has ended and a disk cannot be read.
  const spawnFn = b.second.deps.spawnFn;
  let reads = 0;
  b.second.deps.spawnFn = (...all) => {
    if (++reads === 2) { b.second.state.atWork = new Set(); b.second.state.partial = true; }
    return spawnFn(...all);
  };
  const before = changing(b.second.log).length;
  const r = await b.cli(args);
  assert.match(r.error, /cannot be read now, and the confirmation did not say so/);
  assert.equal(changing(b.second.log).length, before);
  await end();
});

test('win32: a named second path that another job holds by the start is refused with the job named', async (t) => {
  const b = sideBySide(t);
  const unit = { number: 4, serial: 'UNITB', uniqueId: '5000C500000000B2', unit: { target: '0:0:1', lun: 1 } };
  b.second.state.others = [unit, { number: 7, serial: '', uniqueId: unit.uniqueId }];
  const units = await b.look();
  assert.match(units.names.join(), /disk 7/);
  const end = await b.start();
  const before = changing(b.second.log).length;
  const r = await b.erase(units);
  assert.match(r.error, /Confirmed, but not seen now: disk 7 /);
  assert.equal(changing(b.second.log).length, before);
  await end();
  assert.equal((await b.erase(units)).ok, true);
});

test('win32: a check names only the disks it saw offline and then online', async (t) => {
  const twin = { number: 4, serial: SERIAL, uniqueId: '5000C500A1B2C3D4' };
  let sent = false, lose = true;
  // The sanitize is sent and then the status cannot be read, so the job ends with the disks left offline.
  const b = winBench(t, { others: [twin], fault: (cdb) => { if (cdb[0] === 0x48) sent = true; return sent && lose && cdb[0] === 0x03 ? { win32: 1117 } : null; } });
  await runWindows({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps });
  assert.deepEqual([...b.state.offline], [3, 4]);
  // The second path was unplugged since.
  b.state.others = [];
  lose = false;
  const r = await runWindows({ action: 'settle', expected: b.expected, deps: b.deps });
  assert.ok(r.warnings.includes('Online again: disk 3.'), r.warnings.join(' | '));
});

test('win32: after a failed sanitize the check says what helps, and brings the disk online once the drive reads idle', async (t) => {
  const b = winBench(t, { options: { failNext: true } });
  const run = (action, extra = {}) => runWindows({ action, expected: b.expected, deps: b.deps, ...extra });
  const offline = (r) => r.warnings.find((w) => w.startsWith('These disks are offline'));
  const first = await run('erase', { method: BLOCK });
  assert.equal(first.error, 'The sanitize failed.');
  const still = await run('settle');
  for (const r of [first, still]) {
    assert.match(offline(r), /reports a failed sanitize.*a new erase that succeeds brings it back; Disk Management does too\./);
    assert.doesNotMatch(offline(r), /Check the drive. or a new erase/);
  }
  assert.deepEqual([...b.state.offline], [3]);
  b.sim.state = 'idle';
  const after = await run('settle');
  assert.deepEqual([...b.state.offline], []);
  assert.ok(after.warnings.includes('Online again: disk 3.'), after.warnings.join(' | '));
  assert.equal(after.ok, false);
  assert.match(after.result, /The sanitize failed\. The drive no longer reports a failed sanitize\./);
  assert.doesNotMatch(after.instructions, /takes no reads or writes/);
  assert.deepEqual(after.nextActions, ['run-again']);
});

test('win32: a new erase whose status cannot be read is not said to have failed because of the reading before it', async (t) => {
  let sent = false;
  const b = winBench(t, { fault: (cdb) => { if (cdb[0] === 0x48) sent = true; return sent && cdb[0] === 0x03 ? { win32: 1117 } : null; } });
  b.sim.state = 'failed';
  const r = await runWindows({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps });
  assert.match(r.error, /UNKNOWN/);
  const warning = r.warnings.find((w) => w.startsWith('These disks are offline'));
  assert.doesNotMatch(warning, /reports a failed sanitize/);
});

test('win32: the refusal for a held disk gives the way that starts the erase now', async (t) => {
  const b = sideBySide(t);
  const unit = { number: 4, serial: 'UNITB', uniqueId: '5000C500000000B2', unit: { target: '0:0:1', lun: 1 } };
  b.second.state.others = [unit, { number: 7, serial: '', uniqueId: unit.uniqueId }];
  const units = await b.look();
  const end = await b.start();
  const r = await b.erase(units);
  assert.match(r.error, /or read the drive data again and confirm the list it shows then\./);
  const again = await b.erase(await b.look());
  assert.equal(again.ok, true, again.error);
  await end();
});

// ---- the words of the refusal when the list differs from the confirmation ----

const START = 'The erase was not started and nothing was sent.';
const AGAIN = 'Read the drive data again and confirm the list it shows then.';
const U4 = { number: 4, serial: 'UNITB', uniqueId: '5000C500000000B2', unit: { target: '0:0:1', lun: 1 } };
const U5 = { number: 5, serial: 'UNITC', uniqueId: '5000C500000000C3', unit: { target: '0:0:1', lun: 2 } };

async function refusal(t, before, after, change = () => {}) {
  const b = winBench(t, { options: { mlu: 2 }, others: before });
  const units = (await runWindows({ action: 'inspect', expected: b.expected, deps: b.deps })).units[BLOCK];
  b.state.others = after;
  change(b);
  const r = await runWindows({ action: 'erase', method: BLOCK, expected: { ...b.expected, otherUnits: units }, deps: b.deps });
  assert.deepEqual(changing(b.log), []);
  return r.error;
}

test('win32: the refusal of a unit more, a unit less and both names what differs', async (t) => {
  const more = 'Seen now, but not confirmed: disk 5 (5000C500000000C3). This erase would destroy all data on them.';
  const less = 'Confirmed, but not seen now: disk 4 (5000C500000000B2).';
  assert.equal(await refusal(t, [U4], [U4, U5]), `${START} ${more} ${AGAIN}`);
  assert.equal(await refusal(t, [U4, U5], [U5]), `${START} ${less} ${AGAIN}`);
  assert.equal(await refusal(t, [U4], [U5]), `${START} ${less} ${more} ${AGAIN}`);
});

test('win32: the refusal when the units cannot be read now but could at the confirmation', async (t) => {
  const error = await refusal(t, [U4], [U4], (b) => { b.state.partial = true; });
  assert.equal(error, `${START} Whether this drive has more logical units cannot be read now, and the confirmation did not say so. This erase may destroy data on them. ${AGAIN}`);
});

test('win32: the refusal for a confirmed disk that another job holds says why and what helps', async (t) => {
  const b = sideBySide(t);
  b.second.state.others = [U4, { number: 7, serial: '', uniqueId: U4.uniqueId }];
  const units = await b.look();
  const end = await b.start();
  const r = await b.erase(units);
  assert.equal(r.error, `${START} Confirmed, but not seen now: disk 7 (5000C500000000B2). Another Flash Eraser job is at work on a disk of this drive. Start the erase again when that job has ended, or read the drive data again and confirm the list it shows then.`);
  await end();
});

test('linux: the refusal names what differs', async (t) => {
  const b = linuxBench(t, { options: { mlu: 2 }, others: [LAYERS[0].unit] });
  const r = await runLinux({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps });
  assert.match(r.error, /^The erase was not started and nothing was sent\. Seen now, but not confirmed: \/dev\/sd[a-z]+ .*destroy all data on them\. Read the drive data again and confirm the list it shows then\.$/);
});

test('win32: a list that changes after the test blocks refuses before the command, with the field set', async (t) => {
  const b = winBench(t, { options: { mlu: 2 }, others: [U4] });
  const units = (await runWindows({ action: 'inspect', expected: b.expected, deps: b.deps })).units[BLOCK];
  const r = await runWindows({ action: 'erase', method: BLOCK, expected: { ...b.expected, otherUnits: units }, deps: b.deps, onLive: (e) => { if (e.stage === 'mark') b.state.others = [U4, U5]; } });
  assert.equal(r.error, 'The erase was not started: the erase command was not sent. Seen now, but not confirmed: disk 5 (5000C500000000C3). This erase would destroy all data on them. Read the drive data again and confirm the list it shows then.');
  assert.equal(r.unitsChanged, true);
  assert.equal(b.sim.sanitizeCommands, 0);
  const unchanged = await runWindows({ action: 'erase', method: BLOCK, expected: { ...b.expected, otherUnits: (await runWindows({ action: 'inspect', expected: b.expected, deps: b.deps })).units[BLOCK] }, deps: b.deps });
  assert.equal(unchanged.ok, true, unchanged.error);
  assert.equal(unchanged.unitsChanged, undefined);
});
