// The SAS erase flow on the simulated drive: each route, each refusal, each transport and sense failure.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EXPERIMENTAL, METHODS, inspectSasDrive, markerBlock, recoverSasDrive, runSasSanitize } from '../../src/scsi/scsi-sanitize-flow.js';
import { SCSI_METHODS } from '../../src/ata/ata.js';
import { claimFromResult } from '../../src/erase/assurance.js';
import { jobStateOf } from '../../src/erase/erase-jobs.js';
import { LOST, NOT_SENT, ScsiSim, createSimIo, senseBytes, simStorage } from '../../simulator/scsi-sim.js';

const SERIAL = 'SIMSAS0001';
const BLOCK = 'scsi-sanitize-block';
const MARKED = [2048, 16384, 32768 - 2048];

function bench(options = {}, host = { offline: false }) {
  const sim = new ScsiSim(options);
  const storage = simStorage();
  const clock = { ms: 0 };
  return { sim, storage, host, clock, io: createSimIo({ sim, storage, host, clock }) };
}
const run = (b, extra = {}) => runSasSanitize(b.io, { method: BLOCK, serial: SERIAL, ...extra }).then((r) => r.report);
const settle = (b, extra = {}) => recoverSasDrive(b.io, { serial: SERIAL, ...extra }).then((r) => r.report);
const wrap = (b, overrides) => {
  const real = b.io;
  b.io = { ...real };
  for (const [name, fn] of Object.entries(overrides)) b.io[name] = (...args) => fn(real[name].bind(real), ...args);
  return b;
};
const originalsIntact = (b) => MARKED.every((lba) => b.sim.content(lba).equals(b.sim.original(lba)));
const check = (key, asc, ascq, extra) => ({ issued: true, ok: true, status: 2, sense: senseBytes('fixed', key, asc, ascq, extra), data: null });

test('the three methods are the SCSI rows of the method table', () => {
  assert.deepEqual(Object.keys(METHODS).sort(), SCSI_METHODS.map((m) => m.id).sort());
});

for (const method of Object.keys(METHODS)) {
  for (const sense of ['fixed', 'descriptor']) {
    for (const blockLength of [512, 520, 528, 4096, 4160, 4224]) {
      test(`${method}, ${sense} sense, ${blockLength}-byte blocks: erased, verified, labelled`, async () => {
        const b = bench({ sense, blockLength });
        const r = await run(b, { method });
        assert.equal(r.ok, true, r.error);
        assert.equal(r.label, EXPERIMENTAL);
        assert.equal(r.commandState, 'sent');
        assert.equal(r.verify.markersLeft, 0);
        assert.equal(r.verify.passed, true);
        assert.ok(r.keepPowered);
        assert.equal(b.sim.sanitizeCommands, 1);
        assert.equal(b.sim.completed, 1);
        assert.equal(b.sim.markersLeft(), 0);
        assert.equal(b.host.offline, false);
        assert.equal(r.warnings.some((w) => w.includes(`${blockLength}-byte`)), blockLength !== 512 && blockLength !== 4096);
      });
    }
  }
}

const NO_DATA = [3, 0x11, 0x15];
const claimOf = (r) => claimFromResult({ method: BLOCK, result: r, planEvidence: { assurance: 'purge' } });
test('a drive that returns no data for any sample after a block erase: not checked, neither passed nor failed', async () => {
  const b = bench({ readsAfter: 'no-data' });
  const r = await run(b);
  assert.equal(r.ok, false); assert.equal(r.error, null); assert.equal(r.verify.passed, false); assert.equal(r.commandState, 'sent');
  assert.equal(r.verify.samples, 0); assert.equal(r.verify.samplesNoData, r.verify.samplesPlanned);
  assert.match(r.result, /The sanitize completed\. Not checked: none of the 19 samples returned data\./); assert.match(r.result, /SBC-4, fields WABEREQ and WACEREQ/);
  const c = claimOf(r); assert.deepEqual([c.outcome, c.tone, c.methodClass, jobStateOf(c)], ['not-checked', 'warn', null, 'not-checked']);
  assert.equal(b.host.offline, false); assert.ok(r.keepPowered); assert.equal([...b.storage.records.values()].at(-1).originals, null, 'the drive reported the erase done: no copy of the old blocks stays');
  const again = await settle(b); assert.match(again.result, /Not checked/); assert.equal(again.ok, false);
});

test('a drive that returns no data for some samples: partly checked, with the numbers; what was read still counts', async () => {
  const b = bench(); let sampled = 0;
  wrap(b, { readBlocks: (real, lba, n) => (b.sim.completed && lba !== 0 && lba !== 1 && ++sampled % 2 ? check(...NO_DATA) : real(lba, n)) });
  const r = await run(b), v = r.verify;
  assert.equal(r.ok, false); assert.equal(r.error, null); assert.ok(v.samples > 0 && v.samplesNoData > 0); assert.equal(v.samples + v.samplesNoData, 19);
  assert.ok(r.result.includes(`Partly checked: ${v.samples} of 19 samples read as erased, ${v.samplesNoData} returned no data.`), r.result);
  const c = claimOf(r); assert.deepEqual([c.outcome, c.tone, jobStateOf(c)], ['partly-checked', 'warn', 'partly-checked']); assert.doesNotMatch(c.banner, /verified/);
  // Old data found beside refused reads is a failure.
  const old = bench({ keepData: true }); let n = 0;
  wrap(old, { readBlocks: (real, lba, k) => (old.sim.completed && lba !== 2048 && ++n % 2 ? check(...NO_DATA) : old.sim.completed && lba === 2048 ? { issued: true, ok: true, status: 0, sense: null, data: markerBlock([...old.storage.records.keys()].at(-1), 2048, 512) } : real(lba, k)) });
  const f = await run(old); assert.equal(f.ok, false); assert.match(f.error, /read-back check failed/); assert.equal(claimOf(f).outcome, 'failed');
});

for (const [name, options, method, sense] of [
  ['an unrecovered read error after a block erase', {}, BLOCK, [3, 0x11, 0]],
  ['"write required" after an overwrite', {}, 'scsi-sanitize-overwrite', [3, 0x11, 0x15]],
  ['a protection check on a drive without protection information', {}, BLOCK, [0x0b, 0x10, 1]],
]) {
  test(`${name} is not a passed read-back`, async () => {
    const b = bench(options);
    wrap(b, { readBlocks: (real, ...a) => (b.sim.completed ? check(...sense) : real(...a)) });
    const r = await run(b, { method });
    assert.equal(r.ok, false);
    assert.match(r.error, /read-back could not be run/);
  });
}

test('the saved blocks leave the record once the erase passed or they are back on the drive', async () => {
  for (const b of [bench(), wrap(bench(), { sanitize: () => NOT_SENT })]) {
    await run(b);
    const [record] = [...b.storage.records.values()];
    assert.equal(record.originals, null);
    assert.deepEqual(record.samples, []);
  }
  const u = wrap(bench(), { sanitize: () => LOST });
  await run(u);
  assert.equal([...u.storage.records.values()][0].originals.length, 3, 'kept while the outcome is unknown');
});

test('an unanswered send on a drive without test blocks stays unknown at recovery', async () => {
  const b = wrap(bench({ blocks: 4096 }), { sanitize: () => LOST });
  await run(b);
  const r = await settle(b);
  assert.equal(r.ok, false);
  assert.equal(r.commandState, 'unknown');
});

// A drive that forgets its sanitize at power loss and reports itself idle: never a success.
for (const [name, blocks] of [['with test blocks', 32768], ['without test blocks', 4096]]) {
  test(`a sanitize dropped at power loss, ${name}: found at recovery`, async () => {
    const b = wrap(bench({ blocks, dropsOnPowerLoss: true, steps: 9 }), {});
    await run(b, { limitSeconds: 1 });
    b.sim.powerCycle();
    const r = await settle(b);
    assert.equal(r.ok, false, r.result);
    assert.equal(b.sim.completed, 0);
    if (blocks === 32768) assert.equal(r.verify.markersLeft, 3);
    else assert.equal(r.commandState, 'unknown');
  });

  test(`a sanitize dropped at a power blip while polling, ${name}`, async () => {
    let n = 0;
    const b = bench({ blocks, dropsOnPowerLoss: true, steps: 9 });
    wrap(b, { wait: (real, ms) => { if (++n === 2) b.sim.powerCycle(); return real(ms); } });
    const r = await run(b);
    assert.equal(r.ok, false, r.result);
    assert.equal(b.sim.completed, 0);
    if (blocks === 4096) assert.equal(r.commandState, 'unknown');
  });
}

test('without test blocks, a power blip is a completed, unchecked erase only when the sanitize is seen running again', async () => {
  let n = 0;
  const b = bench({ blocks: 4096, steps: 5 });
  wrap(b, { wait: (real, ms) => { if (++n === 2) b.sim.powerCycle(); return real(ms); } });
  const r = await run(b); assert.deepEqual([r.ok, r.error, r.readBackGap], [false, null, 'none']);
});

test('without test blocks, a new sanitize from the failed state has completed, unchecked, when found finished later', async () => {
  const b = bench({ steps: 9 });
  b.sim.state = 'failed';
  await run(b, { limitSeconds: 1 });
  for (let i = 0; i < 9; i++) b.sim.tick();
  const r = await settle(b); assert.deepEqual([r.ok, r.error, r.readBackGap], [false, null, 'none']); assert.equal(claimOf(r).outcome, 'not-checked');
});

test('a failed sanitize that REQUEST SENSE does not show is still read as failed', async () => {
  const b = bench({ failNext: true, quietAfterFailure: true });
  const r = await run(b);
  assert.equal(r.error, 'The sanitize failed.');
  assert.deepEqual((({ ok, error, readBackGap }) => [ok, error, readBackGap])(await run(b)), [false, null, 'none']);
});

test('a write-protected drive refuses the command and nothing changes', async () => {
  const b = bench({ writeProtected: true });
  const r = await run(b);
  assert.equal(r.commandState, 'refused');
  assert.ok(originalsIntact(b));
});

test('polling: after 1 s, then every 10 s, with the percentage', async () => {
  const b = bench({ steps: 4 });
  const waits = [];
  const progress = [];
  wrap(b, { wait: (real, ms) => { waits.push(ms); return real(ms); } });
  await run(b, { onProgress: (p) => progress.push(p.text) });
  assert.deepEqual(waits, [1000, 10000, 10000, 10000]);
  assert.deepEqual(progress, ['Sanitize in progress, 25%', 'Sanitize in progress, 50%', 'Sanitize in progress, 75%']);
});

test('the time limit ends as still running, and recovery follows it to the end without a second send', async () => {
  const b = bench({ steps: 50 });
  const r = await run(b, { limitSeconds: 60 });
  assert.equal(r.ok, false);
  assert.equal(r.stillRunning, true);
  assert.match(r.result, /still running/);
  assert.doesNotMatch(r.result, /fail/i);
  assert.equal(b.host.offline, true);
  const later = await settle(b);
  assert.equal(later.ok, true, later.error);
  assert.equal(b.sim.sanitizeCommands, 1);
});

test('a percentage that stands still is said', async () => {
  const b = bench({ steps: 4 });
  b.sim.tick = () => {};
  const r = await run(b, { limitSeconds: 1200 });
  assert.equal(r.stillRunning, true);
  assert.match(r.stall.text, /stayed at 0%/);
});

test('a failed sanitize: what the drive takes, and a new one can be started', async () => {
  const b = bench({ failNext: true });
  const r = await run(b);
  assert.equal(r.ok, false);
  assert.equal(r.error, 'The sanitize failed.');
  assert.match(r.instructions, /new SANITIZE/);
  assert.deepEqual(r.nextActions, ['run-again']);
  assert.equal(b.host.offline, true);
  const seen = (await inspectSasDrive(b.io, { serial: SERIAL })).report;
  assert.match(seen.result, /failed/);
  const again = await settle(b);
  assert.equal(again.ok, false);
  const second = await run(b);
  assert.deepEqual([second.ok, second.error, second.readBackGap], [false, null, 'none']);
  assert.equal(second.verify, undefined);
  assert.ok(second.warnings.some((w) => /no read-back/.test(w)));
  assert.equal(b.sim.sanitizeCommands, 2);
  assert.equal(b.sim.oldWritesAfterSanitize, 0);
});

test('a read-back that finds the data is not a success', async () => {
  const b = bench();
  b.sim.tick = function () { if (this.state === 'running') { this.state = 'idle'; this.running = null; } };
  const r = await run(b);
  assert.equal(r.ok, false);
  assert.equal(r.verify.markersLeft, 3);
  assert.match(r.error, /read-back check failed/);
});

test('a transport error in the read-back leaves it to be repeated', async () => {
  const b = bench();
  let lose = false;
  wrap(b, { wait: (real, ms) => { lose = true; return real(ms); }, readBlocks: (real, ...a) => (lose ? LOST : real(...a)) });
  const r = await run(b);
  assert.equal(r.ok, false);
  assert.match(r.error, /read-back could not be run/);
  lose = false;
  const later = await settle(b);
  assert.equal(later.ok, true, later.error);
});

test('support: not supported refuses that action only; not known is offered with a warning', async () => {
  const b = bench({ actions: [3] });
  const no = await run(b);
  assert.match(no.error, /does not support/);
  assert.equal(b.sim.sanitizeCommands, 0);
  assert.equal((await run(b, { method: 'scsi-sanitize-crypto' })).ok, true);
  const u = bench({ rsoc: 'rejects' });
  const r = await run(u);
  assert.equal(r.ok, true);
  assert.ok(r.warnings.some((w) => /Not known whether the drive supports/.test(w)));
});

test('not known and in fact unsupported: the drive refuses, nothing changed, blocks restored', async () => {
  const b = bench({ rsoc: 'rejects', actions: [3] });
  const r = await run(b);
  assert.equal(r.commandState, 'refused');
  assert.equal(r.sent, true);
  assert.equal(r.markersRestored, true);
  assert.ok(originalsIntact(b));
  assert.equal(b.host.offline, false);
});

const BEFORE_SEND = [
  ['wrong serial', {}, {}, { serial: 'OTHER' }, /different serial number/],
  ['wrong designator', {}, {}, { designator: 'naa.0000000000000000' }, /different designator/],
  ['system disk', {}, { system: true }, {}, /system or boot disk/],
  ['system disk unknown', {}, { system: null }, {}, /could not be determined/],
  ['in use', {}, { inUse: ['a volume is mounted on it'] }, {}, /mounted/],
  ['another path in use', {}, { paths: [{ name: 'path B', designator: 'naa.5000c500a1b2c3d4', inUse: ['mounted'] }] }, {}, /another path to this drive \(path B\)/],
  ['cannot be taken offline', {}, { cannotOffline: 'another process holds the disk' }, {}, /holds the disk/],
  ['NVMe behind SCSI', { vendor: 'NVMe' }, {}, {}, /NVMe/],
  ['not a disk', { deviceType: 1 }, {}, {}, /not a disk/],
];
for (const [name, options, host, extra, why] of BEFORE_SEND) {
  test(`refused before anything is written: ${name}`, async () => {
    const b = bench(options, { offline: false, ...host });
    const r = await run(b, extra);
    assert.match(r.error, why);
    assert.equal(r.commandState, 'not-sent');
    assert.equal(b.sim.sanitizeCommands, 0);
    assert.equal(b.sim.written.size, 0);
  });
}

test('other paths that are idle, or another drive in use, do not block', async () => {
  const b = bench({}, { offline: false, paths: [{ name: 'path B', designator: 'naa.5000c500a1b2c3d4', inUse: [] }, { name: 'other disk', designator: 'naa.5000000000000001', inUse: ['mounted'] }] });
  assert.equal((await run(b)).ok, true);
});

test('other logical units: in use refuses, idle warns', async () => {
  const busy = bench({ mlu: 2 }, { offline: false, otherUnits: [{ name: 'LUN 1', inUse: ['mounted'] }] });
  assert.match((await run(busy)).error, /LUN 1 is in use/);
  assert.equal(busy.sim.sanitizeCommands, 0);
  const r = await run(bench({ mlu: 2 }));
  assert.ok(r.warnings.some((w) => /other logical units/.test(w)));
  const host = () => ({ offline: false, otherUnits: [{ name: 'LUN 1', inUse: ['mounted'] }] });
  for (const options of [{ mlu: 0 }, { rsoc: 'rejects' }]) assert.match((await run(bench(options, host()))).error, /LUN 1 is in use/);
  assert.equal((await run(bench({ mlu: 1 }, host()))).ok, true);
  const late = bench({ mlu: 0 }, { offline: false, otherUnits: [{ name: 'LUN 1', inUse: [] }] });
  let n = 0;
  wrap(late, { identify: (real) => { if (++n === 2) late.host.otherUnits[0].inUse = ['mounted']; return real(); } });
  assert.equal((await run(late)).commandState, 'not-sent');
  assert.equal(late.sim.sanitizeCommands, 0);
});

test('a drive without a designator, or SATA behind SAS, runs with a warning', async () => {
  const r = await run(bench({ designator: null, vendor: 'ATA' }));
  assert.equal(r.ok, true);
  assert.ok(r.warnings.some((w) => /no designator/.test(w)) && r.warnings.some((w) => /SATA drive/.test(w)));
});

test('a system that cannot read the test blocks does not stop the erase', async () => {
  const b = wrap(bench({ blockLength: 520 }), { readBlocks: () => check(5, 0x24, 0) });
  const r = await run(b);
  assert.equal(r.commandState, 'sent');
  assert.deepEqual([r.ok, r.error, r.readBackGap], [false, null, 'none']); assert.match(r.result, /Not checked: no test blocks/); assert.ok(r.instructions);
  assert.equal(r.markersWritten, false);
  assert.ok(r.warnings.some((w) => /520 bytes/.test(w)));
});

test('a small drive or one without a capacity gets no test blocks', async () => {
  for (const b of [bench({ blocks: 4096 }), wrap(bench(), { identify: async (real) => ({ ...(await real()), capacity: LOST }) })]) {
    const r = await run(b);
    assert.deepEqual([r.ok, r.error, r.readBackGap], [false, null, 'none']);
    assert.equal(r.markersWritten, false);
  }
});

test('a test block that cannot be written stops before the send and restores', async () => {
  let n = 0;
  const b = wrap(bench(), { writeBlocks: (real, ...a) => (++n === 2 ? LOST : real(...a)) });
  const r = await run(b);
  assert.equal(r.commandState, 'not-sent');
  assert.equal(r.markersRestored, true);
  assert.ok(originalsIntact(b));
  assert.equal(b.sim.sanitizeCommands, 0);
});

test('the identity changes between the check and the send: nothing is sent and nothing is written to that drive', async () => {
  const b = bench();
  let n = 0;
  wrap(b, { identify: (real) => { if (++n === 2) b.sim.serial = 'SWAPPED'; return real(); } });
  const r = await run(b);
  assert.equal(r.commandState, 'not-sent');
  assert.match(r.error, /different serial number/);
  assert.equal(b.sim.sanitizeCommands, 0);
  assert.equal(b.sim.markersLeft(), 3);
  assert.equal(b.host.offline, true);
  b.sim.serial = SERIAL;
  const later = await settle(b);
  assert.equal(later.markersRestored, true);
  assert.ok(originalsIntact(b));
});

test('a disk that comes into use between the check and the send is not erased', async () => {
  const b = bench();
  let n = 0;
  wrap(b, { identify: (real) => { if (++n === 2) b.host.inUse = ['mounted']; return real(); } });
  const r = await run(b);
  assert.equal(r.commandState, 'not-sent');
  assert.equal(b.sim.sanitizeCommands, 0);
});

// Every answer the send can get. `arrives`: the drive performed it before the answer was lost or spoiled.
const SEND = [
  ['not issued', NOT_SENT, 'not-sent'],
  ['timeout, never arrived', LOST, 'unknown'],
  ['illegal request', check(5, 0x24, 0), 'refused'],
  ['unit attention', check(6, 0x29, 0), 'refused'],
  ['write protected', check(7, 0x27, 0), 'refused'],
  ['busy', { issued: true, ok: true, status: 8 }, 'refused'],
  ['reservation conflict', { issued: true, ok: true, status: 0x18 }, 'refused'],
  ['task aborted', { issued: true, ok: true, status: 0x40 }, 'unknown'],
  ['hardware error', check(4, 0x44, 0), 'unknown'],
  ['deferred error', check(3, 0x0c, 0, { deferred: true }), 'unknown'],
  ['no sense data', { issued: true, ok: true, status: 2, sense: null }, 'unknown'],
  ['already running', check(2, 4, 0x1b), 'unknown'],
  ['thrown', null, 'unknown'],
];
for (const [name, answer, state] of SEND) {
  test(`the send answers ${name}`, async () => {
    let sends = 0;
    const b = wrap(bench(), { sanitize: () => { sends++; if (!answer) throw new Error('helper gone'); return answer; } });
    const r = await run(b);
    assert.equal(r.commandState, state);
    assert.equal(r.ok, false);
    assert.equal(sends, 1);
    assert.ok(r.result && r.nextActions.length);
    if (state === 'unknown') {
      assert.equal(b.sim.markersLeft(), 3, 'nothing is written back');
      assert.equal(b.host.offline, true);
      const later = await settle(b);
      assert.equal(later.ok, false);
      assert.equal(later.commandState, 'unknown');
      assert.equal(b.sim.markersLeft(), 3);
    } else {
      assert.equal(r.markersRestored, true);
      assert.ok(originalsIntact(b));
      assert.equal(b.host.offline, false);
    }
  });
}

for (const [name, answer] of [['timeout', LOST], ['deferred error', check(3, 0x0c, 0, { deferred: true })], ['hardware error', check(4, 0x44, 0)]]) {
  test(`the send arrived but answered ${name}: the drive shows it running and it is followed`, async () => {
    const b = wrap(bench(), { sanitize: async (real, c) => { await real(c); return answer; } });
    // The first wait must leave the sanitize running.
    const r = await run(b);
    assert.equal(r.ok, true, r.error);
    assert.match(r.protocolNote, /no clean result/);
    assert.equal(b.sim.sanitizeCommands, 1);
  });
}

test('the send arrived, the answer was lost and the sanitize already ended: unknown, nothing written back', async () => {
  const b = wrap(bench({ steps: 1 }), { sanitize: async (real, c) => { await real(c); return LOST; } });
  const r = await run(b);
  assert.equal(r.ok, false);
  assert.equal(r.commandState, 'unknown');
  assert.equal(b.sim.oldWritesAfterSanitize, 0);
});

// Every failure of every other call, at every time it is made.
const FAILURES = {
  timeout: () => LOST,
  'not issued': () => NOT_SENT,
  busy: () => ({ issued: true, ok: true, status: 8, sense: null, data: null }),
  'illegal request': () => check(5, 0x24, 0),
  'unit attention': () => check(6, 0x29, 0),
  'medium error': () => check(3, 0x11, 0),
  'not ready': () => check(2, 4, 0),
  'short data': () => ({ issued: true, ok: true, status: 0, sense: null, data: Buffer.alloc(3) }),
  thrown: () => { throw new Error('call failed'); },
};
const shaped = {
  identify: (bad) => ({ inquiry: bad(), serial: bad(), deviceId: bad(), capacity: bad(), host: { system: false } }),
  support: (bad) => bad(),
  progress: (bad) => ({ requestSense: bad(), testUnitReady: bad() }),
  readBlocks: (bad) => bad(),
  writeBlocks: (bad) => bad(),
  takeOffline: () => { throw new Error('offline failed'); },
  bringOnline: () => { throw new Error('online failed'); },
  record: () => { throw new Error('record failed'); },
  wait: () => { throw new Error('wait failed'); },
};

test('every failure of every call at every step: no false success, one send at most, always told what to do', async () => {
  const calls = [];
  const probe = bench();
  probe.io = Object.fromEntries(Object.entries(probe.io).map(([n, f]) => [n, n === 'now' ? f : (...a) => { calls.push(n); return f(...a); }]));
  await run(probe);
  let cases = 0;
  for (let at = 0; at < calls.length; at++) {
    const name = calls[at];
    if (name === 'sanitize') continue;
    const kinds = ['takeOffline', 'bringOnline', 'record', 'wait'].includes(name) ? ['thrown'] : Object.keys(FAILURES);
    for (const kind of kinds) {
      for (const persistent of [false, true]) {
        const b = bench();
        let n = 0;
        let broken = false;
        b.io = Object.fromEntries(Object.entries(b.io).map(([key, f]) => [key, key === 'now' ? f : async (...a) => {
          const i = n++;
          if (i === at) broken = true;
          if (i === at || (persistent && broken && key === name)) return shaped[name](FAILURES[kind]);
          return f(...a);
        }]));
        const where = `${name} (call ${at}) ${kind}${persistent ? ', from then on' : ''}`;
        let r;
        try { r = await run(b, { limitSeconds: 120 }); } catch (e) { assert.fail(`${where}: ${e.stack}`); }
        cases++;
        assert.ok(b.sim.sanitizeCommands <= 1, where);
        assert.equal(b.sim.oldWritesAfterSanitize, 0, where);
        if (r.ok) assert.ok(b.sim.completed === 1 && b.sim.markersLeft() === 0, `${where}: false success`);
        else assert.ok(r.result && (r.nextActions.length || r.instructions || r.error), where);
      }
    }
  }
  assert.ok(cases > 200, String(cases));
  console.log(`failure cases: ${cases}`);
});

test('recovery: another drive, no job, someone else\'s sanitize', async () => {
  const b = bench();
  assert.match((await settle(b)).result, /no job/);
  b.sim.execute(Buffer.from([0x48, 0x82, 0, 0, 0, 0, 0, 0, 0, 0]));
  assert.match((await settle(b)).result, /no job here started/);
  assert.match((await run(b)).error, /already running/);
  assert.equal(b.sim.sanitizeCommands, 1);
  assert.match((await recoverSasDrive(b.io, { serial: 'OTHER' })).report.error, /different serial/);
});

test('recovery repeats a concluded job and touches no data', async () => {
  const b = bench();
  await run(b);
  b.sim.written.set(0, b.sim.original(0));
  const r = await settle(b);
  assert.equal(r.ok, true);
  assert.equal(b.sim.written.size, 1);
});

test('an erased drive is not given the saved blocks of an interrupted job', async () => {
  const b = bench();
  wrap(b, { sanitize: () => NOT_SENT, takeOffline: (real) => real() });
  let failWrites = false;
  wrap(b, { sanitize: (real) => { failWrites = true; return real(); }, writeBlocks: (real, ...a) => (failWrites ? LOST : real(...a)) });
  const r = await run(b);
  assert.equal(r.markersRestored, false);
  failWrites = false;
  // Another tool erases the drive before recovery.
  b.sim.erased = 'blockErase';
  b.sim.written.clear();
  const later = await settle(b);
  assert.equal(later.markersRestored, false);
  assert.match(later.restoreError, /other data/);
  assert.equal(b.sim.written.size, 0);
});

test('inspect changes nothing', async () => {
  const b = bench();
  const r = (await inspectSasDrive(b.io, { serial: SERIAL })).report;
  assert.match(r.result, /No sanitize/);
  assert.equal(b.sim.written.size + b.sim.sanitizeCommands + b.storage.records.size, 0);
  assert.equal(b.host.offline, false);
});

test('the marker is one logical block of any size', () => {
  for (const n of [512, 520, 4224]) assert.equal(markerBlock('j', 7, n).length, n);
});

test('arguments', async () => {
  const b = bench();
  await assert.rejects(runSasSanitize(b.io, { method: 'x', serial: SERIAL }), RangeError);
  await assert.rejects(runSasSanitize(b.io, { method: BLOCK, serial: ' ' }), RangeError);
  await assert.rejects(runSasSanitize(b.io, { method: BLOCK, serial: SERIAL, limitSeconds: 0 }), RangeError);
});
