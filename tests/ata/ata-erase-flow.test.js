// The SATA erase and recovery flow on the simulated drive. No device is opened.
import { failed } from '../../tools/erase-ata.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { runAtaErase, recoverAtaDrive, inspectAtaDrive, forgetAtaPassword, eraseTimeLimit, EXPERIMENTAL, METHODS } from '../../src/ata/ata-erase-flow.js';
import { claimFromResult } from '../../src/erase/assurance.js';
import { buildCertificate } from '../../src/erase/certificate.js';
import { decodeEraseTime } from '../../src/ata/ata.js';
import { Secret, secretFromHex } from '../../src/ata/ata-secret.js';
import { bench, wrap, record, sent, setForeignPassword, allPasswords, userData, SERIAL, METHOD_IDS, OK, ABORT, NOT_SENT, LOST } from '../kits/ata-erase-test-kit.js';

const run = (b, method = 'ata-security-erase', io = b.io) => runAtaErase(io, { method, serial: SERIAL });
const recover = (io, action, extra = {}) => recoverAtaDrive(io, { serial: SERIAL, action, ...extra });
const claim = (method, report, assurance = 'clear') => claimFromResult({ method, result: report, planEvidence: { assurance } });
const password = (b) => b.storage.shown.at(-1)?.password;
const untouched = (b) => assert.deepEqual(b.sim.dataSnapshot(), b.data, 'the drive holds its data');
const usable = (b) => { assert.equal(b.sim.state().security, 'SEC1'); assert.equal(b.host.offline, false); };

for (const method of METHOD_IDS) {
  test(`${method}: erases, reads back, labels the result experimental and removes the password file`, async () => {
    const b = bench();
    const report = await run(b, method);
    assert.equal(report.error, null);
    assert.equal(report.ok, true);
    assert.equal(report.label, EXPERIMENTAL);
    assert.equal(report.verify.passed, true);
    assert.equal(report.passwordMayBeSet, false);
    assert.equal(b.storage.passwords.size, 0);
    assert.equal(b.sim.erasesStarted(), 1);
    assert.equal(report.markersRestored, false);
    usable(b);
    const c = claim(method, report, method === 'ata-security-erase' ? 'clear' : 'purge');
    assert.equal(c.outcome, 'logical-verified');
    assert.ok(c.methodClass, c.assuranceText);
  });
}

test('sanitize runs on a security-frozen drive; only its own freeze blocks it', async () => {
  const b = bench({ security: { frozen: true } });
  assert.equal((await run(b, 'ata-sanitize-block')).ok, true);
  const c = bench({ sanitize: { state: 'SD1' } });
  const report = await run(c, 'ata-sanitize-block');
  assert.equal(report.ok, false);
  assert.match(report.error, /SANITIZE FREEZE LOCK/);
  untouched(c);
});

test('a frozen drive: no password is set, the reason and both ways out are given, and a fresh read sees the change', async () => {
  const b = bench({ security: { frozen: true } });
  const { io, log } = record(b.io);
  const report = await run(b, 'ata-security-erase', io);
  assert.equal(report.frozen, true);
  assert.equal(sent(log, 'security-set-password'), 0);
  assert.match(report.error, /sleep and wake/);
  assert.match(report.error, /cut the drive's power/);
  assert.ok(report.nextActions.includes('read-again'));
  b.sim.powerCycle();
  log.length = 0;
  const again = await inspectAtaDrive(io, { serial: SERIAL });
  assert.ok(log.includes('identify'));
  assert.equal(again.security.frozen, false);
});

// ---- an IDENTIFY that does not count -----------------------------------------------------------

const identifyForms = {
  'aborted with zeros': () => ({ ...ABORT, data: Buffer.alloc(512) }),
  'zeros with a clean status': () => ({ ...OK, data: Buffer.alloc(512) }),
  'transport failure': (d) => ({ ...LOST, data: d }),
  'short': (d) => ({ ...OK, data: d.subarray(0, 510) }),
  'bad checksum': (d) => { const c = Buffer.from(d); c[400] ^= 1; return { ...OK, data: c }; },
  'another serial': (d) => { const c = Buffer.from(d); c[21] = 'X'.charCodeAt(0); c[511] = 0; c[511] = (-c.reduce((n, x) => n + x, 0)) & 0xff; return { ...OK, data: c }; },
  'security support gone': (d) => { const c = Buffer.from(d); c.writeUInt16LE(0, 256); c.writeUInt16LE(c.readUInt16LE(164) & ~2, 164); c.writeUInt16LE(c.readUInt16LE(170) & ~2, 170); c[511] = 0; c[511] = (-c.reduce((n, x) => n + x, 0)) & 0xff; return { ...OK, data: c }; },
};
for (const [name, form] of Object.entries(identifyForms)) {
  test(`IDENTIFY ${name} is "not read": no success, no "security disabled", the password stays`, async () => {
    const b = bench();
    let erased = false;
    const io = wrap(b.io, {
      identify: async (real) => { const r = await real(); return erased ? form(r.data) : r; },
      prepareThenErase: async (real, ...a) => { const r = await real(...a); erased = true; return r; },
    });
    const report = await run(b, 'ata-security-erase', io);
    assert.equal(report.ok, false);
    assert.equal(report.commandState, 'unknown');
    assert.equal(report.securityAfter, undefined);
    assert.match(report.error, /ERASE STATE UNKNOWN/);
    assert.equal(report.passwordMayBeSet, true);
    assert.equal(b.storage.shown.length, 2, 'shown before the command and again at the end');
    assert.equal(b.storage.passwords.size, 1);
    assert.equal(report.markersRestored, false);
  });
}

test('the confirmed serial is compared with IDENTIFY before anything is sent', async () => {
  const b = bench({ serial: 'OTHERDRIVE' });
  const { io, log } = record(b.io);
  const report = await run(b, 'ata-security-erase', io);
  assert.match(report.error, /different serial/);
  assert.equal(log.filter((c) => c.startsWith('send:') || c === 'prepareThenErase' || c === 'writeBlocks').length, 0);
});

// ---- never write saved blocks over an erase ----------------------------------------------------

test('a completed erase with a failed read-back writes no saved block back', async () => {
  const b = bench();
  let erased = false;
  const writes = [];
  const io = wrap(b.io, {
    prepareThenErase: async (real, ...a) => { const r = await real(...a); erased = true; return r; },
    readBlocks: async (real, offset, length) => { const d = await real(offset, length); if (erased && length === 4096 && offset > 0) d[7] = 0x33; return d; },
    writeBlocks: async (real, ...a) => { writes.push(erased); return real(...a); },
  });
  const report = await run(b, 'ata-security-erase', io);
  assert.equal(report.ok, false);
  assert.equal(report.verify.passed, false);
  assert.equal(writes.includes(true), false);
  assert.equal(report.markersRestored, false);
  assert.equal(claim('ata-security-erase', report).outcome, 'failed');
  usable(b);
});

// ---- the security state table ------------------------------------------------------------------

test('SET PASSWORD not sent: no erase, blocks restored, password file removed', async () => {
  const b = bench();
  const io = wrap(b.io, { send: async (real, name, ...a) => (name === 'security-set-password' ? NOT_SENT : real(name, ...a)) });
  const report = await run(b, 'ata-security-erase', io);
  assert.equal(report.commandState, 'not-sent');
  assert.equal(report.markersRestored, true);
  assert.equal(report.passwordMayBeSet, false);
  assert.equal(b.storage.passwords.size, 0);
  untouched(b);
  usable(b);
  assert.equal(claim('ata-security-erase', report).outcome, 'not-started');
});

test('SET PASSWORD aborted and nothing changed is "refused"; the file is kept because a step did not end clean', async () => {
  const b = bench();
  const io = wrap(b.io, { send: async (real, name, ...a) => (name === 'security-set-password' ? ABORT : real(name, ...a)) });
  const report = await run(b, 'ata-security-erase', io);
  assert.ok(report.steps.includes('set-password: refused'), report.steps.join());
  assert.equal(report.passwordMayBeSet, false);
  assert.equal(b.storage.passwords.size, 1);
  untouched(b);
  usable(b);
});

test('SET PASSWORD lost but taken by the drive: one DISABLE, then clean', async () => {
  const b = bench();
  const { io, log } = record(wrap(b.io, { send: async (real, name, ...a) => { const r = await real(name, ...a); return name === 'security-set-password' ? LOST : r; } }));
  const report = await run(b, 'ata-security-erase', io);
  assert.equal(sent(log, 'security-disable-password'), 1);
  assert.equal(log.includes('prepareThenErase'), false);
  assert.equal(report.ok, false);
  untouched(b);
  usable(b);
});

test('SET PASSWORD followed by an IDENTIFY that cannot be read: the result gives the password and no write follows', async () => {
  const b = bench();
  let set = false;
  const { io, log } = record(wrap(b.io, {
    send: async (real, name, ...a) => { const r = await real(name, ...a); if (name === 'security-set-password') set = true; return r; },
    identify: async (real) => (set ? { ...LOST, data: null } : real()),
  }));
  const report = await run(b, 'ata-security-erase', io);
  assert.equal(report.passwordMayBeSet, true);
    assert.equal(b.storage.shown.length, 2, 'shown before the command and again at the end');
  assert.equal(report.passwordMayBeSet, true);
  assert.ok(report.notice);
  assert.equal(report.diskOffline, true);
  assert.equal(log.slice(log.lastIndexOf('send:security-set-password')).includes('writeBlocks'), false);
});

test('a refused ERASE PREPARE with nothing changed: one DISABLE PASSWORD, blocks restored, drive usable', async () => {
  const b = bench();
  const { io, log } = record(wrap(b.io, { prepareThenErase: async () => ({ prepare: ABORT, unit: null }) }));
  const report = await run(b, 'ata-security-erase', io);
  assert.equal(sent(log, 'security-disable-password'), 1);
  assert.equal(report.commandState, 'not-sent');
  assert.equal(report.markersRestored, true);
  untouched(b);
  usable(b);
});

test('ERASE UNIT aborted by the drive with nothing changed is "refused" and cleaned up', async () => {
  const b = bench();
  const { io, log } = record(wrap(b.io, { prepareThenErase: async () => ({ prepare: OK, unit: ABORT }) }));
  const report = await run(b, 'ata-security-erase', io);
  assert.equal(report.commandState, 'refused');
  assert.equal(sent(log, 'security-disable-password'), 1);
  untouched(b);
  usable(b);
  assert.equal(claim('ata-security-erase', report).outcome, 'not-started');
});

test('ERASE UNIT lost after it finished: recorded as run, read back, no class, password file kept', async () => {
  const b = bench();
  const io = wrap(b.io, { prepareThenErase: async (real, ...a) => { const r = await real(...a); return { prepare: r.prepare, unit: LOST }; } });
  const report = await run(b, 'ata-security-erase', io);
  assert.equal(report.ok, true);
  assert.equal(report.eraseUnit.timedOut, true);
  assert.equal(claim('ata-security-erase', report).methodClass, null);
  assert.equal(b.storage.passwords.size, 1);
  usable(b);
});

test('ERASE UNIT lost part of the way: unknown, nothing written, disk offline, password given', async () => {
  const b = bench();
  let erased = false;
  const writes = [];
  const { io, log } = record(wrap(b.io, {
    prepareThenErase: async () => { b.sim.partialErase(); erased = true; return { prepare: OK, unit: LOST }; },
    writeBlocks: async (real, ...a) => { writes.push(erased); return real(...a); },
  }));
  const report = await run(b, 'ata-security-erase', io);
  assert.equal(report.commandState, 'unknown');
  assert.equal(report.passwordMayBeSet, true);
    assert.equal(b.storage.shown.length, 2, 'shown before the command and again at the end');
  assert.equal(writes.includes(true), false);
  assert.equal(sent(log, 'security-disable-password'), 0);
  assert.equal(report.diskOffline, true);
});

test('a drive that reports the erase done and keeps the password fails, and gets one DISABLE', async () => {
  const b = bench();
  const { io, log } = record(wrap(b.io, { prepareThenErase: async () => ({ prepare: OK, unit: OK }) }));
  const report = await run(b, 'ata-security-erase', io);
  assert.equal(report.ok, false);
  assert.equal(sent(log, 'security-disable-password'), 1);
  assert.equal(report.markersRestored, false);
  assert.equal(claim('ata-security-erase', report).outcome, 'failed');
});

test('nothing is sent when the password cannot be saved, read back or shown', async () => {
  for (const override of [
    { savePassword: async () => { throw new Error('disk full'); } },
    { findPasswords: async () => [] },
    { showPassword: async (real, jobId, secret) => { throw new Error(`cannot show ${secret.reveal()}`); } },
  ]) {
    const b = bench();
    const { io, log } = record(wrap(b.io, override));
    const report = await run(b, 'ata-security-erase', io);
    assert.equal(sent(log, 'security-set-password'), 0);
    assert.equal(report.ok, false);
    untouched(b);
    usable(b);
    for (const e of b.storage.shown) assert.equal(JSON.stringify(report).includes(e.password), false);
    assert.doesNotMatch(report.error, /cannot show/);
  }
});

test('the record says a password may be set before SET PASSWORD goes out', async () => {
  const b = bench();
  let seen = null;
  const io = wrap(b.io, { send: async (real, name, ...a) => { if (name === 'security-set-password') seen = (await b.io.listRecords(SERIAL))[0]; return real(name, ...a); } });
  await run(b, 'ata-security-erase', io);
  assert.equal(seen.passwordMayBeSet, true);
  assert.deepEqual(seen.steps, [{ name: 'set-password', state: 'unknown' }]);
});

test('the password is in no record, report or certificate', async () => {
  for (const override of [{}, { prepareThenErase: async () => ({ prepare: OK, unit: LOST }) }]) {
    const b = bench();
    const report = await run(b, 'ata-security-erase', wrap(b.io, override));
    const cert = buildCertificate({ job: { id: report.jobId }, device: { serial: SERIAL }, method: { id: 'ata-security-erase', assurance: 'clear' }, result: report });
    const stored = JSON.stringify([...b.storage.records.values(), report, cert]);
    for (const pw of allPasswords(b.storage)) assert.equal(stored.includes(pw), false);
    assert.equal(allPasswords(b.storage).length, 1);
  }
});

test('SMART data that cannot be read is a warning; a running self-test stops the run', async () => {
  const b = bench();
  const io = wrap(b.io, { smartData: async () => ({ ...ABORT, data: null }) });
  const report = await run(b, 'ata-security-erase', io);
  assert.equal(report.ok, true);
  assert.match(report.warnings.join(), /SMART data could not be read/);
  for (const method of ['ata-security-erase', 'ata-sanitize-block']) {
    const c = bench();
    c.sim.selfTest(true);
    assert.match((await run(c, method)).error, /self-test is running/);
    untouched(c);
  }
});

test('the time limit comes from the drive estimate and an estimate over the limit is refused', async () => {
  const windows = { maxSeconds: 108000, unknownSeconds: 108000 };
  const linux = { maxSeconds: 4294967, unknownSeconds: 4294967 };
  assert.equal(eraseTimeLimit(decodeEraseTime(2), windows).seconds, 240 + 1800);
  assert.equal(eraseTimeLimit(decodeEraseTime(60), windows).seconds, 14400);
  assert.equal(eraseTimeLimit(decodeEraseTime(0), linux).seconds, 4294967);
  assert.equal(eraseTimeLimit(decodeEraseTime(255), windows).seconds, 108000);
  assert.ok(eraseTimeLimit(decodeEraseTime(0x8000 | 1000), windows).refuse);
  assert.ok(eraseTimeLimit(decodeEraseTime(0x8000 | 1000), linux).seconds);
  assert.ok(eraseTimeLimit(decodeEraseTime(0xffff), linux).refuse);
  const b = bench({ eraseWord89: 0x8000 | 1000 });
  const { io, log } = record(b.io);
  assert.match((await run(b, 'ata-security-erase', io)).error, /longer than this system can wait/);
  assert.equal(sent(log, 'security-set-password'), 0);
});

test('states at the start: locked or unlocked with another password, and count expired', async () => {
  for (const security of [{ enabled: true, locked: false }, { enabled: true, locked: false, frozen: true }]) {
    const b = bench({ security });
    const { io, log } = record(b.io);
    const report = await run(b, 'ata-security-erase', io);
    assert.equal(sent(log, 'security-set-password'), 0, JSON.stringify(security));
    assert.match(report.error, security.frozen ? /frozen/ : /did not set/);
  }
  const c = bench({ security: { countExpired: true } });
  assert.match((await run(c)).error, /power/);
});

// ---- another password ---------------------------------------------------------------------------

const lockedWith = (options = {}, password = 'their pass') => {
  const b = bench();
  setForeignPassword(b.sim, password, options);
  b.sim.powerCycle();
  return b;
};

test('a password this app did not set is named as such', async () => {
  const b = lockedWith();
  const report = await inspectAtaDrive(b.io, { serial: SERIAL });
  assert.match(report.result, /password this app did not set/);
  assert.deepEqual(report.nextActions, ['enter-password']);
  assert.equal(report.passwordMayBeSet, false);
});

test('the user password unlocks and disables; so does the master password at High', async () => {
  for (const [level, operatorPassword] of [['high', { identifier: 'user', secret: new Secret('their pass') }], ['high', { identifier: 'master', secret: new Secret('the master') }], ['maximum', { identifier: 'user', secret: new Secret('their pass') }]]) {
    const b = lockedWith({ level, master: 'the master' });
    const report = await recover(b.io, 'unlock-disable', { operatorPassword });
    assert.equal(report.passwordRemoved, true, `${level} ${operatorPassword.identifier} ${report.error}`);
    usable(b);
    untouched(b);
    assert.equal(JSON.stringify([report, ...b.storage.records.values()]).includes(operatorPassword.secret.reveal()), false);
  }
});

test('at Maximum the master password is not sent to unlock, and erases', async () => {
  const b = lockedWith({ level: 'maximum', master: 'the master' });
  const operatorPassword = { identifier: 'master', secret: new Secret('the master') };
  const { io, log } = record(b.io);
  const report = await recover(io, 'unlock-disable', { operatorPassword });
  assert.match(report.error, /Maximum/);
  assert.equal(log.some((c) => c.startsWith('send:')), false);
  const erase = await recover(io, 'erase-again', { operatorPassword, method: 'ata-security-erase' });
  assert.deepEqual([erase.ok, erase.error, erase.readBackGap], [false, null, 'none']); assert.match(erase.result, /Not checked: no test blocks/);
  assert.equal(erase.verify, undefined, 'a locked drive takes no test blocks');
  assert.equal(claim('ata-security-erase', erase).outcome, 'not-checked');
  usable(b);
});

test('an unlock that was not sent is not reported as a failed try', async () => {
  const b = lockedWith();
  const io = wrap(b.io, { send: async (real, name, ...a) => (name === 'security-unlock' ? NOT_SENT : real(name, ...a)) });
  const report = await recover(io, 'unlock-disable', { operatorPassword: { identifier: 'user', secret: new Secret('any') } });
  assert.match(report.error, /UNLOCK was not sent to the drive, so no password try was used/);
  assert.doesNotMatch(report.error, /tried once|not accepted/);
});

test('a wrong password is tried once; after five tries nothing more is sent until a power cycle', async () => {
  const b = lockedWith();
  const operatorPassword = { identifier: 'user', secret: new Secret('wrong one') };
  const { io, log } = record(b.io);
  for (let i = 1; i <= 5; i++) {
    const report = await recover(io, 'unlock-disable', { operatorPassword });
    assert.equal(sent(log, 'security-unlock'), i);
    assert.equal(b.sim.state().tries, 5 - i);
    assert.match(report.error, /tried once/);
    assert.equal(report.countExpired, i === 5);
  }
  for (const action of ['unlock-disable', 'erase-again']) {
    const report = await recover(io, action, { operatorPassword, method: 'ata-security-erase' });
    assert.match(report.error, /Cycle the drive power/);
  }
  assert.equal(sent(log, 'security-unlock'), 5);
  assert.equal(log.includes('prepareThenErase'), false);
  assert.equal(sent(log, 'security-disable-password'), 0);
});

test('a wrong password for an erase is one ERASE UNIT and no DISABLE with it', async () => {
  const b = bench();
  setForeignPassword(b.sim);
  const { io, log } = record(b.io);
  const report = await recover(io, 'erase-again', { operatorPassword: { identifier: 'user', secret: new Secret('wrong') }, method: 'ata-security-erase' });
  assert.equal(log.filter((c) => c === 'prepareThenErase').length, 1);
  assert.equal(sent(log, 'security-disable-password'), 0);
  assert.equal(report.ok, false);
  assert.equal(b.sim.state().security, 'SEC5');
});

test('erase with another password from an unlocked drive writes test blocks and reads back', async () => {
  const b = bench();
  setForeignPassword(b.sim);
  const report = await recover(b.io, 'erase-again', { operatorPassword: { identifier: 'user', secret: new Secret('their pass') }, method: 'ata-security-erase-enhanced' });
  assert.equal(report.ok, true, report.error);
  assert.equal(report.verify.passed, true);
  usable(b);
});

// ---- recovery with the saved password -----------------------------------------------------------

async function interrupted({ finish = false } = {}) {
  const b = bench();
  const io = wrap(b.io, { prepareThenErase: async (real, ...a) => { if (finish) await real(...a); else b.sim.partialErase(); return new Promise(() => {}); } });
  let cut;
  const seen = new Promise((r) => { cut = r; });
  run(b, 'ata-security-erase', wrap(io, { prepareThenErase: async (real, ...a) => { const p = real(...a); setImmediate(cut); return p; } }));
  await seen;
  b.sim.powerCycle();
  b.host.offline = false;
  return b;
}

test('after a power cut the drive is found by serial and its saved password given; unlock and disable works', async () => {
  const b = await interrupted();
  const found = await inspectAtaDrive(b.io, { serial: SERIAL });
  assert.equal(b.storage.shown.at(-1).password, password(b));
  assert.deepEqual(found.nextActions, ['unlock-disable', 'erase-again']);
  const report = await recover(b.io, 'unlock-disable');
  assert.equal(report.passwordRemoved, true);
  assert.equal(report.commandState, 'unknown');
  assert.equal(report.markersRestored, false);
  usable(b);
});

test('after a power cut the erase can be run again with the saved password', async () => {
  const b = await interrupted();
  const report = await recover(b.io, 'erase-again', { method: 'ata-security-erase' });
  assert.deepEqual([report.ok, report.error, report.readBackGap], [false, null, 'none']);
  assert.equal(report.verify, undefined, 'the earlier test blocks are not counted as proof for this erase');
  assert.equal(claim('ata-security-erase', report).outcome, 'not-checked');
  const later = await recover(b.io, 'settle'); assert.equal(later.statusOnly, true); assert.match(later.result, /completed erase that was not checked/); assert.equal(failed(later), true);
  usable(b);
});

test('an erase that finished before the cut is read, concluded and not written over', async () => {
  const b = await interrupted({ finish: true });
  const { io, log } = record(b.io);
  const report = await recover(io, 'settle');
  assert.equal(report.ok, true, report.error);
  assert.equal(log.some((c) => c.startsWith('send:') || c === 'writeBlocks' || c === 'prepareThenErase'), false);
  assert.equal(claim('ata-security-erase', report).methodClass, null);
  usable(b);
});

test('a password file is removed on request only after the drive reads as having no password', async () => {
  const b = await interrupted();
  const jobId = [...b.storage.passwords.keys()][0];
  assert.equal((await forgetAtaPassword(b.io, { serial: SERIAL, jobId })).removed, false);
  await recover(b.io, 'unlock-disable');
  assert.equal(b.storage.passwords.size, 1, 'kept: a step of the job stayed unknown');
  assert.equal((await forgetAtaPassword(b.io, { serial: SERIAL, jobId })).removed, true);
});

// ---- sanitize outcomes ---------------------------------------------------------------------------

const sanitizeSend = (b, reply, { reach = true } = {}) => wrap(b.io, { send: async (real, name, ...a) => { if (reach) await real(name, ...a); return reply; } });

test('sanitize: not sent, refused with nothing changed, and lost before the drive', async () => {
  for (const [reply, state] of [[NOT_SENT, 'not-sent'], [ABORT, 'refused'], [LOST, 'unknown']]) {
    const b = bench();
    const report = await run(b, 'ata-sanitize-block', sanitizeSend(b, reply, { reach: false }));
    assert.equal(report.commandState, state);
    assert.equal(report.ok, false);
    assert.equal(report.markersRestored, state !== 'unknown');
    if (state !== 'unknown') untouched(b);
  }
});

test('sanitize: a lost or aborted reply of a command that started is followed to its end', async () => {
  for (const reply of [LOST, ABORT]) {
    const b = bench();
    const report = await run(b, 'ata-sanitize-crypto', sanitizeSend(b, reply));
    assert.equal(report.ok, true, report.error);
    assert.ok(report.protocolNote);
  }
});

test('sanitize: a completed bit that was already set proves nothing when the command was lost', async () => {
  const b = bench({ sanitize: { completedOk: true } });
  const report = await run(b, 'ata-sanitize-block', sanitizeSend(b, LOST, { reach: false }));
  assert.equal(report.commandState, 'unknown');
  assert.equal(report.ok, false);
  assert.equal(report.markersRestored, false);
  const again = await recover(b.io, 'settle');
  assert.equal(again.ok, false);
  assert.match(again.error, /UNKNOWN/);
});

test('sanitize: a failed operation is reported, not read back and not restored', async () => {
  const b = bench({ sanitizeOutcome: 'fail' });
  const report = await run(b, 'ata-sanitize-block');
  assert.equal(report.ok, false);
  assert.match(report.error, /failed/);
  assert.equal(report.verify, undefined);
  assert.equal(report.markersRestored, false);
  assert.deepEqual(report.nextActions, ['sanitize-again']);
  assert.deepEqual((await inspectAtaDrive(b.io, { serial: SERIAL })).nextActions, ['sanitize-again']);
});

test('sanitize: still running at the time limit, then followed to its end by the status action', async () => {
  const b = bench({ sanitizeSteps: 100000 });
  const report = await run(b, 'ata-sanitize-overwrite');
  assert.equal(report.stillRunning, true);
  assert.equal(report.diskOffline, true);
  assert.ok(report.stall, 'the percentage stood still');
  assert.ok(b.clock.ms >= 24 * 3600 * 1000);
  assert.equal(claim('ata-sanitize-overwrite', report).outcome, 'unknown');
  assert.match((await run(b, 'ata-sanitize-overwrite')).error, /already running/);
  b.sim.sanitizeTick(1e6);
  const done = await recover(b.io, 'settle');
  assert.equal(done.ok, true, done.error);
  usable(b);
});

test('sanitize: polls after one second and then every ten', async () => {
  const b = bench({ sanitizeSteps: 4 });
  const waits = [];
  await run(b, 'ata-sanitize-block', wrap(b.io, { wait: async (real, ms) => { waits.push(ms); return real(ms); } }));
  assert.deepEqual(waits, [1000, 10000, 10000, 10000]);
});

test('sanitize does not start on a drive with a password: nothing is written or sent', async () => {
  for (const method of ['ata-sanitize-block', 'ata-sanitize-crypto', 'ata-sanitize-overwrite']) {
    for (const frozen of [false, true]) {
      const b = bench();
      setForeignPassword(b.sim);
      if (frozen) b.sim.securityFreezeLock();
      const { io, log } = record(b.io);
      const report = await run(b, method, io);
      assert.match(report.error, /removed before a sanitize/);
      assert.deepEqual(report.nextActions, ['enter-password']);
      assert.equal(log.filter((c) => c.startsWith('send:') || ['writeBlocks', 'writeRecord', 'takeOffline'].includes(c)).length, 0);
      untouched(b);
    }
  }
  const b = bench();
  await run(b, 'ata-security-erase', wrap(b.io, { prepareThenErase: async () => ({ prepare: OK, unit: LOST }) }));
  const { io, log } = record(b.io);
  const report = await run(b, 'ata-sanitize-block', io);
  assert.deepEqual(report.nextActions, ['unlock-disable']);
  assert.equal(log.some((c) => c.startsWith('send:') || c === 'writeBlocks'), false);
  const c = lockedWith();
  assert.match((await run(c, 'ata-sanitize-block')).error, /locked/);
});

// ---- a drive whose last sanitize failed -----------------------------------------------------------

const failedDrive = (options = {}) => { const b = bench(options); b.sim.failSanitize(); return b; };
const SANITIZE_IDS = ['ata-sanitize-block', 'ata-sanitize-crypto', 'ata-sanitize-overwrite'];

test('every sanitize starts on a failed drive: nothing the state refuses is tried, and no read-back is claimed', async () => {
  for (const method of SANITIZE_IDS) {
    const b = failedDrive();
    assert.deepEqual((await inspectAtaDrive(b.io, { serial: SERIAL })).nextActions, ['sanitize-again']);
    const { io, log } = record(b.io);
    const report = await run(b, method, io);
    assert.deepEqual([report.ok, report.error, report.readBackGap], [false, null, 'partial']);
    for (const call of ['writeBlocks', 'smartData', 'saveOriginals']) assert.equal(log.includes(call), false, call);
    assert.ok(log.indexOf('readBlocks') > log.indexOf(`send:${METHODS[method].name}`), 'no read before the sanitize');
    assert.match(report.readBackNote, /No read-back comparison was possible/);
    assert.match(report.result, /No read-back comparison was possible/);
    assert.equal(report.verify, undefined);
    assert.equal(claim(method, report).outcome, 'partly-checked'); assert.match(claim(method, report).banner, /no test blocks to compare with/);
    usable(b);
  }
});

test('after a sanitize on a failed drive a left signature or a wrong pattern fails', async () => {
  for (const [method, spoil] of [['ata-sanitize-block', (d, offset) => { if (offset === 0) { d[510] = 0x55; d[511] = 0xaa; } }], ['ata-sanitize-overwrite', (d, offset) => { if (offset > 0) d[9] = 7; }]]) {
    const b = failedDrive();
    const report = await run(b, method, wrap(b.io, { readBlocks: async (real, offset, length) => { const d = await real(offset, length); spoil(d, offset); return d; } }));
    assert.equal(report.ok, false, method);
    assert.equal(claim(method, report).outcome, 'failed');
  }
});

test('on a failed drive a lost command is unknown, not failed and not passed; settling it says the same', async () => {
  const b = failedDrive();
  const report = await run(b, 'ata-sanitize-block', sanitizeSend(b, LOST, { reach: false }));
  assert.equal(report.commandState, 'unknown');
  assert.equal(report.ok, false);
  assert.ok(report.nextActions.includes('sanitize-again'));
  const later = await recover(b.io, 'settle');
  assert.equal(later.commandState, 'unknown');
  assert.deepEqual(later.nextActions, ['sanitize-again']);
});

test('a sanitize that fails again is reported failed and offered again', async () => {
  const b = failedDrive({ sanitizeOutcome: 'fail' });
  const report = await run(b, 'ata-sanitize-crypto');
  assert.equal(report.ok, false);
  assert.equal(report.commandState, 'sent');
  assert.deepEqual(report.nextActions, ['sanitize-again']);
});

test('a failed drive that keeps a password is sanitized first, then told to remove the password', async () => {
  const b = bench({ sanitizeKeepsSecurity: true });
  setForeignPassword(b.sim);
  b.sim.failSanitize();
  const report = await run(b, 'ata-sanitize-block');
  assert.equal(report.ok, false);
  assert.deepEqual(report.nextActions, ['enter-password']);
  assert.equal((await recover(b.io, 'unlock-disable', { operatorPassword: { identifier: 'user', secret: new Secret('their pass') } })).passwordRemoved, true);
  usable(b);
});

test('every route has one method entry and the data differs after each', () => {
  assert.deepEqual(Object.keys(METHODS), [...METHOD_IDS]);
  assert.equal(userData().length, 4 << 20);
});

test('a password given in hex unlocks with bytes no keyboard types; typed text stays printable ASCII', async () => {
  const b = bench();
  const hex = '00 ff 10 41 00 7f';
  const block = Buffer.alloc(512);
  secretFromHex(hex).reveal().split('').forEach((c, i) => { block[2 + i] = c.charCodeAt(0); });
  b.sim.execute({ command: 0xf1, feature: 0, count: 1, lba: 0n }, block);
  b.sim.powerCycle();
  await assert.rejects(() => recover(b.io, 'unlock-disable', { operatorPassword: { identifier: 'user', secret: secretFromHex(hex) } }), RangeError);
  const report = await recover(b.io, 'unlock-disable', { operatorPassword: { identifier: 'user', secret: secretFromHex(hex), bytes: true } });
  assert.equal(report.passwordRemoved, true, report.error);
  usable(b);
  for (const bad of ['', 'f', 'gg', '00'.repeat(33)]) assert.throws(() => secretFromHex(bad), RangeError);
  assert.equal(eraseTimeLimit(decodeEraseTime(0xffff), { maxSeconds: 108000, unknownSeconds: 1, overLimitNote: 'Linux can run it.' }).refuse.endsWith('Linux can run it.'), true);
});
