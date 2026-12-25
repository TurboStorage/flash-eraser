// A power cut and, separately, a crash of the app before, during and after every call of the drive interface, on
// every route and on every recovery, followed by recovery as an operator would do it from what the reports say.
import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectSasDrive, recoverSasDrive, runSasSanitize } from '../../src/scsi/scsi-sanitize-flow.js';
import { LOST, ScsiSim, createSimIo, simStorage } from '../../simulator/scsi-sim.js';

const SERIAL = 'SIMSAS0001';
const hang = () => new Promise(() => {});

function bench(options = {}) {
  const sim = new ScsiSim(options);
  const storage = simStorage();
  const host = { offline: false };
  const clock = { ms: 0 };
  const b = { sim, storage, host, clock, restoredAfterSend: 0 };
  // By the job record alone: a block that is not a marker, written while the newest job's command may have run.
  b.adapter = () => {
    const io = createSimIo({ sim, storage, host, clock });
    return override(io, 'writeBlocks', (real, lba, data) => {
      const state = [...storage.records.values()].at(-1)?.send?.state;
      if ((state === 'unknown' || state === 'sent') && !data.subarray(0, 19).equals(Buffer.from('FLASH-ERASER-MARKER'))) b.restoredAfterSend++;
      return real(lba, data);
    });
  };
  return b;
}

const erase = (method = 'scsi-sanitize-block', extra = {}) => (io) => runSasSanitize(io, { method, serial: SERIAL, ...extra });
const settle = (io) => recoverSasDrive(io, { serial: SERIAL });
const override = (io, name, fn) => ({ ...io, [name]: (...args) => fn(io[name], ...args) });
const spoiled = (go, name, fn) => (io) => go(override(io, name, fn));

// Runs `go` until it first makes the call `name`, then leaves it there for good: an app that stopped.
async function stopAt(b, go, name, after = false) {
  let reached;
  const stopped = new Promise((resolve) => { reached = resolve; });
  go(override(b.adapter(), name, async (real, ...args) => { if (after) await real(...args); reached(); return hang(); }));
  await stopped;
}

const lost = async () => LOST;
const delivered = async (real, c) => { await real(c); return LOST; };

// name, drive options, what happened before, what the operator does.
const ROUTES = [
  { name: 'block erase', go: erase() },
  { name: 'cryptographic erase', go: erase('scsi-sanitize-crypto') },
  { name: 'overwrite', go: erase('scsi-sanitize-overwrite') },
  { name: 'reads without data after the erase', options: { readsAfter: 'no-data' }, go: erase() },
  { name: '520-byte blocks, descriptor sense', options: { blockLength: 520, sense: 'descriptor' }, go: erase() },
  { name: 'support not reported', options: { rsoc: 'rejects' }, go: erase() },
  { name: 'the drive refuses the command', options: { rsoc: 'rejects', actions: [3] }, go: erase() },
  { name: 'the sanitize fails', options: { failNext: true }, go: erase() },
  { name: 'the command never arrives', go: spoiled(erase(), 'sanitize', lost) },
  { name: 'the command arrives, the answer is lost', go: spoiled(erase(), 'sanitize', delivered) },
  { name: 'time limit with the sanitize running', options: { steps: 9 }, go: erase('scsi-sanitize-block', { limitSeconds: 15 }) },
  { name: 'new sanitize after a failed one', start: (b) => { b.sim.state = 'failed'; }, go: erase() },
  { name: 'new erase after a job that stopped before its command', start: (b) => stopAt(b, erase(), 'sanitize'), go: erase() },
  { name: 'settle: stopped before the command', start: (b) => stopAt(b, erase(), 'sanitize'), go: settle },
  { name: 'settle: refused, stopped before the restore', options: { rsoc: 'rejects', actions: [3] }, start: (b) => stopAt(b, erase(), 'writeBlocks').then(() => stopAt(b, settle, 'writeBlocks', true)), go: settle },
  { name: 'settle: sanitize running', options: { steps: 6 }, start: (b) => stopAt(b, erase(), 'wait'), go: settle },
  { name: 'settle: sanitize finished', start: async (b) => { await stopAt(b, erase(), 'wait'); for (let i = 0; i < 9; i++) b.sim.tick(); }, go: settle },
  { name: 'settle: command accepted, its answer never recorded', options: { steps: 6 }, start: (b) => stopAt(b, erase(), 'sanitize', true), go: settle },
  { name: 'settle: failed sanitize', options: { failNext: true, steps: 1 }, start: async (b) => { await stopAt(b, erase(), 'wait'); b.sim.tick(); }, go: settle },
  { name: 'settle: concluded job', start: (b) => erase()(b.adapter()), go: settle },
  { name: 'a drive that drops the sanitize at power loss', options: { dropsOnPowerLoss: true, steps: 5 }, go: erase() },
  { name: 'drops at power loss, no test blocks', options: { dropsOnPowerLoss: true, steps: 5, blocks: 4096 }, go: erase() },
  { name: 'inspect', options: { steps: 6 }, start: (b) => stopAt(b, erase(), 'wait'), go: (io) => inspectSasDrive(io, { serial: SERIAL }) },
];

// The app stops at call number `at` of the run. A call of a stopped app never returns.
function cutting(io, { at, when, sim }) {
  let n = 0;
  let dead = false;
  const calls = [];
  let fire;
  const cut = new Promise((resolve) => { fire = resolve; });
  const die = () => { dead = true; fire(true); return hang(); };
  const out = {};
  for (const [name, real] of Object.entries(io)) {
    if (name === 'now') {
      // A clock read: the app stops here, and no later call returns.
      out.now = () => { const value = real(); if (!dead) { calls.push(name); if (n++ === at) { dead = true; fire(true); } } return value; };
      continue;
    }
    out[name] = async (...args) => {
      if (dead) return die();
      calls.push(name);
      if (n++ !== at) return real(...args);
      if (when === 'before' || when === 'during, not done') return die();
      if (when === 'during, partly done') {
        // Half of the block is new, half is what it held.
        const [lba, data] = args;
        const half = data.length / 2;
        await real(lba, Buffer.concat([data.subarray(0, half), (sim.content(lba) ?? Buffer.alloc(data.length)).subarray(half)]));
        return die();
      }
      const result = await real(...args);
      if (when === 'during, done') return die();
      dead = true;
      fire(true);
      return result;
    };
  }
  return { io: out, cut, calls };
}

// What the operator does next: read the drive, run the recovery, wait while it says to wait.
async function recover(b) {
  await inspectSasDrive(b.adapter(), { serial: SERIAL });
  let report;
  for (let i = 0; i < 10; i++) {
    report = (await settle(b.adapter())).report;
    if (!report.stillRunning && !report.nextActions.includes('wait')) return report;
    if (report.commandState === 'unknown' && b.sim.state !== 'running') return report;
    b.sim.tick();
  }
  return report;
}

function checkEnd(b, report, where) {
  assert.ok(report.result, `${where}: no result`);
  assert.equal(b.sim.oldWritesAfterSanitize, 0, `${where}: an old block was written after a sanitize`);
  assert.equal(b.restoredAfterSend, 0, `${where}: a saved block was written back after a command that may have run`);
  if (!b.sim.sanitizeStarts) assert.notEqual(report.commandState, 'sent', `${where}: reported as sent, and no sanitize ran`);
  if (report.commandState === 'unknown') assert.notEqual(report.markersRestored, true, `${where}: blocks written back after an unknown outcome`);
  if (report.ok) {
    assert.ok(b.sim.completed >= 1 && b.sim.state === 'idle' && b.sim.markersLeft() === 0, `${where}: false success`);
  } else {
    assert.ok((report.nextActions.length || report.readBackGap) && (report.instructions || report.error), `${where}: the operator is not told what to do (${report.result})`);
  }
}

test('every power cut and app crash, before, during and after every call of every route', async () => {
  const ends = new Map();
  let cases = 0;
  let restarted = 0;
  for (const route of ROUTES) {
    const make = async () => { const b = bench(route.options); await route.start?.(b); return b; };
    const probe = await make();
    const seen = cutting(probe.adapter(), { at: -1 });
    await route.go(seen.io);
    for (let at = 0; at < seen.calls.length; at++) {
      const name = seen.calls[at];
      const whens = ['before', 'during, not done', 'during, done', 'after'];
      if (name === 'writeBlocks') whens.push('during, partly done');
      for (const when of whens) {
        for (const kind of ['power cut', 'app crash']) {
          for (const away of [0, 20]) {
            const b = await make();
            const c = cutting(b.adapter(), { at, when, sim: b.sim });
            const hit = await Promise.race([c.cut, route.go(c.io).then(() => false)]);
            const where = `${route.name}: ${kind} ${when} ${name} (call ${at}), away ${away}`;
            // Samples are random, so the number of reads varies a little from run to run.
            if (!hit) continue;
            cases++;
            const sends = b.sim.sanitizeCommands;
            if (kind === 'power cut') { b.sim.powerCycle(); b.host.offline = false; }
            for (let i = 0; i < away; i++) b.sim.tick();
            const report = await recover(b);
            assert.equal(b.sim.sanitizeCommands, sends, `${where}: recovery sent a sanitize`);
            assert.ok(sends <= (route.start ? 2 : 1), where);
            checkEnd(b, report, where);
            const end = `${report.ok ? 'ok' : 'not ok'} | ${report.commandState} | ${report.result}`;
            ends.set(end, (ends.get(end) ?? 0) + 1);
            // Where the operator is told a new erase can be started, it can, and it succeeds.
            if (!report.ok && report.nextActions.includes('run-again') && b.sim.state !== 'running' && b.sim.actions.includes(2)) {
              b.sim.failNext = false;
              const next = (await erase()(b.adapter())).report;
              assert.equal(next.ok || next.readBackGap != null, true, `${where}: the new erase did not succeed: ${next.error}`);
              restarted++;
            }
          }
        }
      }
    }
  }
  console.log(`power cut and crash cases: ${cases}; new erases started after recovery: ${restarted}`);
  for (const [end, n] of [...ends].sort((a, b) => b[1] - a[1])) console.log(`  ${n}  ${end}`);
  assert.ok(cases > 3000, String(cases));
});
