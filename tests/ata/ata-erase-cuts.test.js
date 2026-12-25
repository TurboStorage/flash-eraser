// Power cuts and app crashes before, during and after every call the flow makes, on every route and every recovery
// action, followed by recovery as an operator would do it from what the reports say. No device is opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import { runAtaErase, recoverAtaDrive, inspectAtaDrive } from '../../src/ata/ata-erase-flow.js';
import { buildCertificate } from '../../src/erase/certificate.js';
import { ATA_RESULT_ROWS } from '../../src/ata/ata-status.js';
import { Secret } from '../../src/ata/ata-secret.js';
import { searcher } from '../kits/ata-erase-search-kit.js';
import { bench, record, setForeignPassword, allPasswords, SERIAL, METHOD_IDS, wrap } from '../kits/ata-erase-test-kit.js';

const TYPED = 'their pass';
const THEIRS = Object.freeze({ identifier: 'user', secret: new Secret(TYPED) });
const UNCOUNTED = new Set(['limits', 'now', 'passwordFile']);
const search = searcher();
const MARKER = Buffer.from('FLASH-ERASER-MARKER');
const hang = () => new Promise(() => {});

// Watches every call for what must never happen.
function watched(b, violations) {
  const out = { ...b.io };
  out.writeBlocks = async (offset, buffer) => {
    if (!buffer.subarray(0, MARKER.length).equals(MARKER) && b.sim.erasesStarted() > 0) violations.push('a saved block was written after an erase had touched the drive');
    return b.io.writeBlocks(offset, buffer);
  };
  return out;
}

// The interface dies at call number `at`. A dead call never returns, so nothing of the run after it happens.
function cutting(b, io, { at, when }) {
  let n = 0;
  let dead = false;
  let fire;
  const cut = new Promise((resolve) => { fire = resolve; });
  const die = () => { dead = true; fire(true); return hang(); };
  const out = {};
  for (const [name, real] of Object.entries(io)) {
    out[name] = UNCOUNTED.has(name) ? real : async (...args) => {
      if (dead) return die();
      const i = n++;
      if (i !== at) return real(...args);
      if (when === 'before' || when === 'during-nothing-done') return die();
      if (when === 'during-partly-done') {
        if (name === 'prepareThenErase') b.sim.partialErase();
        else if (name === 'writeBlocks') await real(args[0], args[1].subarray(0, args[1].length / 2));
        else if (name === 'savePassword') b.storage.passwords.set(args[0].jobId, { jobId: args[0].jobId, torn: true });
        return die();
      }
      const result = await real(...args);
      if (when === 'during-done') return die();
      dead = true;
      return result;
    };
  }
  return { io: out, cut };
}

const lock = (b) => { setForeignPassword(b.sim, TYPED); b.sim.powerCycle(); };

// An erase of this app cut off after the password was set: the drive comes back locked.
async function leftLocked(b) {
  const { io, cut } = cutting(b, b.io, { at: -1, when: 'before' });
  let stop;
  const stopped = new Promise((resolve) => { stop = resolve; });
  runAtaErase({ ...io, prepareThenErase: () => { stop(); return hang(); } }, { method: 'ata-security-erase', serial: SERIAL });
  await Promise.race([stopped, cut]);
  b.sim.powerCycle();
  b.host.offline = false;
}

const act = (action, extra = {}) => (io) => recoverAtaDrive(io, { serial: SERIAL, action, ...extra });

// Every route: how the drive starts, what the operator does, and which recovery choice follows a cut.
const ROUTES = [
  ...METHOD_IDS.map((method) => ({ name: method, start: async () => {}, go: (io) => runAtaErase(io, { method, serial: SERIAL }) })),
  { name: 'sanitize block, completed bit already set', options: { sanitize: { completedOk: true } }, start: async () => {}, go: (io) => runAtaErase(io, { method: 'ata-sanitize-block', serial: SERIAL }) },
  ...['ata-sanitize-block', 'ata-sanitize-crypto', 'ata-sanitize-overwrite'].map((method) => ({
    name: `${method} on a drive whose last sanitize failed`, start: async (b) => b.sim.failSanitize(), go: (io) => runAtaErase(io, { method, serial: SERIAL }) })),
  { name: 'unlock and disable with the saved password', start: leftLocked, go: act('unlock-disable') },
  { name: 'erase again with the saved password', start: leftLocked, go: act('erase-again', { method: 'ata-security-erase' }) },
  { name: 'settle after a cut before the erase', start: leftLocked, go: act('settle') },
  { name: 'another password: unlock and disable', start: async (b) => lock(b), go: act('unlock-disable', { operatorPassword: THEIRS }) },
  { name: 'another password: erase a locked drive', start: async (b) => lock(b), go: act('erase-again', { operatorPassword: THEIRS, method: 'ata-security-erase' }) },
  { name: 'another password: erase an unlocked drive', start: async (b) => setForeignPassword(b.sim, TYPED), go: act('erase-again', { operatorPassword: THEIRS, method: 'ata-security-erase-enhanced' }) },
];
// The same on a drive that has only the Security feature set, and the sanitize methods on one that has only Sanitize.
for (const route of [...ROUTES]) {
  if (route.options) continue;
  if (!route.name.includes('sanitize')) ROUTES.push({ ...route, name: `${route.name}, drive without Sanitize`, options: { supported: { sanitize: false } } });
  else if (!route.name.includes('failed')) ROUTES.push({ ...route, name: `${route.name}, drive without Security`, options: { supported: { security: false } } });
}

// A drive that reports Sanitize behind an adapter that drops the status command.
for (const route of ROUTES.filter((r) => ['ata-security-erase', 'unlock and disable with the saved password', 'erase again with the saved password', 'settle after a cut before the erase'].includes(r.name))) {
  ROUTES.push({ ...route, name: `${route.name}, adapter drops the sanitize status`, dropStatus: true });
}

const inspections = new WeakSet();

// Does what the reports say until there is nothing left to do. Returns the last report.
async function operate(b, violations, prefer, seen) {
  let last = null;
  for (let turn = 0; turn < 12; turn++) {
    const { io, log } = record(watched(b, violations));
    const shownBefore = b.storage.shown.length;
    const found = await inspectAtaDrive(io, { serial: SERIAL });
    inspections.add(found);
    seen.push(found);
    const next = found.nextActions;
    const state = b.sim.state();
    if (state.security !== 'SEC1' && state.security !== 'SEC2' && next.includes('unlock-disable')) {
      assert.ok(b.storage.shown.length > shownBefore, 'a drive with our password gets the password shown in the window');
    }
    if (next.length === 0 && !(await unsettled(b))) return last ?? found;
    if (next.includes('unfreeze') || next.includes('power-cycle')) { b.sim.powerCycle(); b.host.offline = false; continue; }
    let action = null;
    if (next.includes('sanitize-again')) action = (x) => runAtaErase(x, { method: 'ata-sanitize-block', serial: SERIAL });
    else if (next.includes('settle') && !next.includes(prefer)) action = act('settle');
    else if (next.includes('unlock-disable')) action = act(next.includes(prefer) ? prefer : 'unlock-disable', { method: 'ata-security-erase', ...(next.includes('enter-password') ? { jobId: found.jobId } : {}) });
    else if (next.includes('enter-password')) action = act('unlock-disable', { operatorPassword: THEIRS });
    else if (next.includes('run-again')) action = (x) => runAtaErase(x, { method: 'ata-security-erase', serial: SERIAL });
    else if (next.length === 0) action = act('settle');
    assert.ok(action, `the operator is told what to do: ${found.result} ${next}`);
    log.length = 0;
    const done = await action(io);
    seen.push(done);
    last = done;
    onceOnly(log, violations);
    if (done.nextActions.includes('run-again') && ['SEC1', 'unsupported'].includes(b.sim.state().security) && !b.host.offline) return done;
    if (done.nextActions.length === 0 && !b.host.offline) return done;
  }
  assert.fail(`recovery did not end: ${JSON.stringify(b.sim.state())}`);
}

const unsettled = async (b) => (await b.io.listRecords(SERIAL)).at(-1)?.finished === false;

function onceOnly(log, violations) {
  for (const name of ['send:security-unlock', 'send:security-disable-password', 'send:security-set-password', 'prepareThenErase']) {
    if (log.filter((c) => c === name).length > 1) violations.push(`${name} more than once in one action`);
  }
  if (log.filter((c) => c.startsWith('send:sanitize')).length > 1) violations.push('sanitize sent more than once');
}

// What holds at the end of every case. Returns the name of the ending.
function judge(b, violations, reports, label) {
  assert.deepEqual(violations, [], label);
  const state = b.sim.state();
  assert.ok((b.noSecurity ? ['unsupported'] : ['SEC1', 'SEC2']).includes(state.security), `${label}: the drive ends without a password (${state.security})`);
  assert.ok(state.sanitize === 'SD0' || state.sanitize === 'SD4', `${label}: no sanitize is left running (${state.sanitize})`);
  // A disk stays offline only while what a sanitize did is not known, and the report says so.
  if (b.host.offline) assert.equal(reports.filter((r) => !inspections.has(r)).at(-1)?.commandState, 'unknown', `${label}: the disk is online (${JSON.stringify(reports.map((r) => [r.commandState, r.result]))})`);
  const erased = b.sim.erasesStarted() > 0;
  search.results(b, reports, [...allPasswords(b.storage), TYPED], label);
  const completed = reports.some((r) => r.ok === true || r.readBackGap != null);
  if (completed) assert.ok(erased, `${label}: a completed erase is reported only when an erase ran`);
  if (erased) return completed ? 'erased, reported as success' : 'erase touched the drive, not reported as success';
  if (b.sim.dataSnapshot().equals(b.data)) return 'not erased, data intact';
  assert.ok(reports.some((r) => r.warnings?.some((w) => w.includes('original content stays in the job folder'))), `${label}: the operator is told where the original blocks are`);
  assert.ok(b.storage.originals.size > 0, `${label}: the original blocks are saved`);
  return 'not erased, test blocks left and their originals saved';
}

async function prepare(route) {
  const b = bench(route.options);
  b.noSecurity = route.options?.supported?.security === false;
  if (route.dropStatus) b.io = wrap(b.io, { sanitizeStatus: () => Promise.reject(new Error('the adapter dropped the command')) });
  await route.start(b);
  b.data = b.sim.state().security === 'SEC4' ? b.data : b.sim.dataSnapshot();
  return b;
}

const WHEN = ['before', 'during-nothing-done', 'during-partly-done', 'during-done', 'after'];
const tally = { cases: 0, endings: new Map() };

for (const route of ROUTES) {
  test(`a power cut or an app crash at every call: ${route.name}`, async () => {
    const dry = await prepare(route);
    const { io, log } = record(dry.io);
    await route.go(io);
    for (let at = 0; at < log.length; at++) {
      for (const when of WHEN) {
        if (when === 'during-partly-done' && !['prepareThenErase', 'writeBlocks', 'savePassword'].includes(log[at])) continue;
        for (const event of ['app crash', 'power cut', 'power cut, frozen at start-up']) {
          for (const prefer of ['unlock-disable', 'erase-again']) {
            const b = await prepare(route);
            const violations = [];
            const actionLog = record(watched(b, violations));
            const { io: dying, cut } = cutting(b, actionLog.io, { at, when });
            const run = route.go(search.watch(dying, b));
            const first = await Promise.race([run, cut]);
            const reports = first === true ? [] : [first];
            onceOnly(actionLog.log, violations);
            if (event !== 'app crash') {
              b.sim.powerCycle();
              b.host.offline = false;
              if (event.endsWith('start-up') && b.sim.state().security !== 'SEC4') b.sim.securityFreezeLock();
            }
            await operate(b, violations, prefer, reports);
            // One settle ends it: whatever is left is not offered again.
            if ((await inspectAtaDrive(b.io, { serial: SERIAL })).nextActions.includes('settle')) {
              reports.push(await act('settle')(b.io));
              const again = (await inspectAtaDrive(b.io, { serial: SERIAL })).nextActions;
              assert.ok(!again.includes('settle'), `${route.name}: ${event}, ${when} call ${at} (${log[at]}): settle is offered again (${again})`);
            }
            const ending = judge(b, violations, reports, `${route.name}: ${event}, ${when} call ${at} (${log[at]}), then ${prefer}`);
            tally.cases++;
            tally.endings.set(ending, (tally.endings.get(ending) ?? 0) + 1);
            // The second choice differs only where a password is left on the drive.
            if (!reports.some((r) => r.nextActions.includes('erase-again'))) break;
          }
        }
      }
    }
  });
}

test('the number of cases and how each ends', (t) => {
  t.diagnostic(search.summary());
  t.diagnostic(`cases: ${tally.cases}`);
  for (const [ending, n] of [...tally.endings].sort()) t.diagnostic(`${ending}: ${n}`);
  assert.ok(tally.cases > 1000);
});

// ---- every transport failure form at every command -------------------------------------------------

const DRIVE_CALLS = new Set(['identify', 'smartData', 'sanitizeStatus', 'send', 'prepareThenErase']);

test('every transport failure form of ata-status at every drive command, on every method', async (t) => {
  let cases = 0;
  for (const method of METHOD_IDS) {
    const dry = bench();
    const { io, log } = record(dry.io);
    await runAtaErase(io, { method, serial: SERIAL });
    const nth = new Map();
    const points = [];
    for (const name of log) {
      nth.set(name, (nth.get(name) ?? 0) + 1);
      if (DRIVE_CALLS.has(name.split(':')[0])) points.push({ name, occurrence: nth.get(name) });
    }
    for (const { name, occurrence } of points) {
      for (const row of ATA_RESULT_ROWS) {
        for (const reached of row.obs.issued === false ? [false] : [true, false]) {
          const b = bench();
          const violations = [];
          const base = watched(b, violations);
          let n = 0;
          let hit = false;
          const faulty = {};
          for (const [key, real] of Object.entries(base)) {
            faulty[key] = UNCOUNTED.has(key) ? real : async (...args) => {
              if ((key === 'send' ? `send:${args[0]}` : key) !== name || ++n !== occurrence) return real(...args);
              hit = true;
              if (key === 'prepareThenErase') {
                const unit = reached ? (await real(...args)).unit : null;
                return { prepare: unit ? { issued: true, ioctlOk: true, returnComplete: true, status: 0x50, error: 0 } : { ...row.obs }, unit: unit ? { ...row.obs } : null };
              }
              const good = reached ? await real(...args) : {};
              return { ...good, data: good.data ?? null, cur: good.cur, prev: good.prev, issued: undefined, ioctlOk: undefined, returnComplete: undefined, status: undefined, error: undefined, ...row.obs };
            };
          }
          const counted = record(faulty);
          const first = await runAtaErase(search.watch(counted.io, b), { method, serial: SERIAL });
          assert.ok(hit, `${method}: ${name} number ${occurrence} was reached`);
          onceOnly(counted.log, violations);
          const reports = [first];
          if (b.sim.state().security !== 'SEC1') {
            assert.equal(first.passwordMayBeSet, true, `${method} ${name} ${JSON.stringify(row.obs)}: the report says a password may be set`);
            assert.ok(b.storage.shown.length >= 2, 'and the window has it again');
          }
          b.sim.sanitizeTick(100);
          await operate(b, violations, 'unlock-disable', reports);
          judge(b, violations, reports, `${method}: ${name} number ${occurrence}, ${row.want} ${JSON.stringify(row.obs)}, reached ${reached}`);
          cases++;
        }
      }
    }
  }
  t.diagnostic(`transport cases: ${cases}`);
  assert.ok(cases > 1000);
});

test('the password was in none of the places searched, and the search finds a password that is there', async () => {
  assert.ok(search.places() > 10000);
  search.close();
});

test('blocks no erase has touched stay open while the sanitize status is unreadable, and Check the drive writes them back', async () => {
  const b = await prepare({ start: async () => {} });
  const original = Buffer.from(b.data);
  let stop;
  const stopped = new Promise((resolve) => { stop = resolve; });
  runAtaErase({ ...b.io, savePassword: () => { stop(); return hang(); } }, { method: 'ata-security-erase', serial: SERIAL });
  await stopped;
  b.sim.powerCycle();
  b.host.offline = false;
  assert.ok(!b.sim.dataSnapshot().equals(original), 'test blocks are on the drive');
  const unreadable = () => Promise.reject(new Error('the adapter dropped the command'));
  const failing = wrap(b.io, { sanitizeStatus: unreadable, writeBlocks: () => Promise.reject(new Error('the write failed')) });
  let report;
  for (let i = 0; i < 3; i++) report = await act('settle')(failing);
  assert.ok(report.nextActions.includes('settle'), String(report.nextActions));
  assert.match(report.warnings.join(' '), /"Check the drive" tries to write them back/);
  assert.doesNotMatch(report.warnings.join(' '), /run an erase there/);
  assert.equal((await b.io.listRecords(SERIAL))[0].blocksEnd, undefined);
  await act('settle')(wrap(b.io, { sanitizeStatus: unreadable }));
  assert.ok(b.sim.dataSnapshot().equals(original), 'the original blocks are back');
});

test('blocks an erase may have reached are closed when the sanitize status stays unreadable', async () => {
  const b = await prepare({ start: async () => {} });
  const { io, cut } = cutting(b, b.io, { at: -1, when: 'before' });
  let stop;
  const stopped = new Promise((resolve) => { stop = resolve; });
  runAtaErase({ ...io, prepareThenErase: () => { stop(); return hang(); } }, { method: 'ata-security-erase', serial: SERIAL });
  await Promise.race([stopped, cut]);
  b.sim.powerCycle();
  b.host.offline = false;
  const dropped = wrap(b.io, { sanitizeStatus: () => Promise.reject(new Error('the adapter dropped the command')) });
  let report;
  for (let i = 0; i < 3; i++) report = await act(i ? 'settle' : 'unlock-disable')(dropped);
  assert.ok(!report.nextActions.includes('settle'), String(report.nextActions));
  const [{ blocksEnd }] = await b.io.listRecords(SERIAL);
  assert.equal(blocksEnd?.unread, true);
  const again = await act('settle')(dropped);
  assert.ok(!again.nextActions.includes('settle'), String(again.nextActions));
});

for (const [name, spoil] of [['the saved copy is gone', (b) => ({ readOriginals: async () => null })], ['a test block holds other data', (b) => ({ readBlocks: async (_real, offset, length) => Buffer.alloc(length, 0x5a) })]]) {
  test(`with the sanitize status unreadable, blocks that can never go back are closed: ${name}`, async () => {
    const b = await prepare({ start: async () => {} });
    let stop;
    const stopped = new Promise((resolve) => { stop = resolve; });
    runAtaErase({ ...b.io, savePassword: () => { stop(); return hang(); } }, { method: 'ata-security-erase', serial: SERIAL });
    await stopped;
    b.sim.powerCycle();
    b.host.offline = false;
    const io = wrap(b.io, { sanitizeStatus: () => Promise.reject(new Error('the adapter dropped the command')), ...spoil(b) });
    let report;
    for (let i = 0; i < 3; i++) report = await act('settle')(io);
    assert.ok(!report.nextActions.includes('settle'), String(report.nextActions));
    assert.doesNotMatch(report.warnings.join(' '), /"Check the drive" tries to write them back/);
    assert.ok((await b.io.listRecords(SERIAL))[0].blocksEnd, 'closed');
  });
}
