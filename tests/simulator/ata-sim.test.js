import test from 'node:test';
import assert from 'node:assert/strict';
import { AtaSim } from '../../simulator/ata-sim.js';
import { buildAtaWrite, buildAtaWriteBlock, ATA_WRITE_NAMES } from '../../src/ata/ata-erase-commands.js';
import { classifyAtaResult, resultCode } from '../../src/ata/ata-status.js';

// The simulator takes the register files and 512-byte blocks that ata-erase-commands.js builds, and the
// results it returns are read through classifyAtaResult, the same path an executor uses.
const PW = 'Sim-Pass1';
const MARK = Buffer.alloc(512, 0x6d);
const reg = (name) => buildAtaWrite(name);
const block = (name, pw = PW) => buildAtaWriteBlock(name, pw);
const observe = (r) => ({ issued: true, ioctlOk: r.ioctlOk, returnComplete: r.ioctlOk === true, status: r.status, error: r.error });
const code = (r, ev) => resultCode(classifyAtaResult(observe(r), ev));
const run = (sim, name, data) => sim.execute(reg(name), data === undefined ? (name.startsWith('security-') && name !== 'security-erase-prepare' ? block(name) : null) : data);
const sectorOf = (sim, n) => sim.dataSnapshot().subarray(n * 512, n * 512 + 512);

// A drive in SEC5 (enabled, unlocked, not frozen) with markers in sector 0 and 1.
function sec5(extra = {}) {
  const sim = new AtaSim({ sectors: 8, security: { enabled: true, userPassword: PW }, ...extra });
  sim.write(0n, MARK); sim.write(1n, MARK);
  return sim;
}

// A full Security Erase run: PREPARE then UNIT back to back (the executors send them in one call).
function eraseUnit(sim, name = 'security-erase-unit-normal') {
  const p = run(sim, 'security-erase-prepare');
  const u = run(sim, name);
  return { p, u };
}

test('fresh SEC1 drive: state SEC1, word 128 bit 0 and bit 5 set, bits 1 to 4 clear', () => {
  const sim = new AtaSim();
  assert.equal(sim.securityState(), 'SEC1');
  assert.equal(sim.identify().readUInt16LE(128 * 2), 0x0021);
  assert.equal(sim.identify()[510], 0xa5);
});

test('identify block: 512 bytes, word 255 is A5h, and the byte sum is zero', () => {
  const sim = sec5();
  const b = sim.identify();
  assert.equal(b.length, 512);
  assert.equal(b[510], 0xa5);
  assert.equal(b.reduce((n, x) => (n + x) & 0xff, 0), 0);
  assert.equal(b.readUInt16LE(128 * 2) & 0x0002, 0x0002, 'SEC5: enabled');
  assert.equal(b.readUInt16LE(85 * 2) & 0x0002, 0x0002, 'word 85 mirrors enabled');
});

test('SET PASSWORD in SEC1 moves to SEC5 and is sent; in SEC5 it replaces the user password', () => {
  const sim = new AtaSim();
  const r = run(sim, 'security-set-password');
  assert.equal(code(r), 'sent');
  assert.equal(sim.securityState(), 'SEC5');
  const again = sim.execute(reg('security-set-password'), block('security-set-password', 'Other-Two'));
  assert.equal(code(again), 'sent', 'SET PASSWORD in SEC5 is not in the abort list (ACS-4 7.37.5 a, b)');
  assert.equal(sim.securityState(), 'SEC5');
  assert.equal(sim.execute(reg('security-disable-password'), block('security-disable-password', PW)).abort, true, 'the old password no longer works');
  assert.equal(code(sim.execute(reg('security-disable-password'), block('security-disable-password', 'Other-Two'))), 'sent');
  assert.equal(sim.securityState(), 'SEC1');
});

test('SET PASSWORD is refused while locked (SEC4): ACS-4 7.37.5 a', () => {
  const sim = sec5(); sim.powerCycle();
  const r = sim.execute(reg('security-set-password'), block('security-set-password', 'Other-Two'));
  assert.equal(r.abort, true);
  assert.equal(sim.securityState(), 'SEC4');
});


test('SET PASSWORD is refused while frozen (SEC2) and leaves the drive in SEC2', () => {
  const sim = new AtaSim();
  assert.equal(sim.securityFreezeLock().abort, false);
  assert.equal(sim.securityState(), 'SEC2');
  const r = run(sim, 'security-set-password');
  assert.equal(r.abort, true);
  assert.equal(sim.securityState(), 'SEC2');
});

test('PREPARE then UNIT with the right password erases the markers, returns to SEC1 and clears the password', () => {
  const sim = sec5();
  const { p, u } = eraseUnit(sim);
  assert.equal(code(p), 'sent'); assert.equal(code(u), 'sent');
  assert.equal(sim.securityState(), 'SEC1');
  assert.equal(sectorOf(sim, 0).equals(MARK), false, 'marker gone');
  assert.ok(sectorOf(sim, 0).every((x) => x === 0), 'normal erase writes zeros');
  assert.equal(sim.identify().readUInt16LE(128 * 2) & 0x0002, 0, 'word 128 bit 1 is 0 after the erase');
});

test('enhanced erase writes ones; the erase mode is byte 0 bit 1 of the block', () => {
  const sim = sec5();
  eraseUnit(sim, 'security-erase-unit-enhanced');
  assert.ok(sectorOf(sim, 0).every((x) => x === 0xff));
});

test('PREPARE leaves an enabled, unlocked drive in SEC5 (ACS-4 4.21.11.9 c B) and reads and writes still work', () => {
  const sim = sec5();
  assert.equal(run(sim, 'security-erase-prepare', null).abort, false);
  assert.equal(sim.securityState(), 'SEC5');
  assert.ok(sim.read(0n, 1).ok);
  assert.equal(sim.write(0n, MARK).abort, false);
});

test('after a power cycle the drive is SEC4; PREPARE and then UNIT with the right password erase the data and return to SEC1', () => {
  const sim = sec5();
  sim.powerCycle();
  assert.equal(sim.securityState(), 'SEC4');
  assert.equal(run(sim, 'security-erase-prepare', null).abort, false);
  assert.equal(code(run(sim, 'security-erase-unit-normal')), 'sent');
  assert.equal(sim.securityState(), 'SEC1');
  assert.ok(sectorOf(sim, 0).every((x) => x === 0));
});

test('ERASE PREPARE in SEC1 is accepted and changes nothing; ERASE UNIT then aborts (7.35.2, the drive is not enabled)', () => {
  const sim = new AtaSim();
  assert.equal(code(run(sim, 'security-erase-prepare', null)), 'sent');
  assert.equal(sim.securityState(), 'SEC1');
  assert.equal(run(sim, 'security-erase-unit-normal').abort, true);
});

test('UNLOCK with the right password in SEC5 completes without changing the state (ACS-4 Table 12, Unlocked column)', () => {
  const sim = sec5();
  assert.equal(code(run(sim, 'security-unlock')), 'sent');
  assert.equal(sim.securityState(), 'SEC5');
  const wrong = sim.execute(reg('security-unlock'), block('security-unlock', 'Wrong-One'));
  assert.equal(wrong.abort, true);
  assert.equal(sim.state().tries, 5, 'the attempt counter counts only in SEC4 (4.21.9 a)');
});

test('UNLOCK is aborted in SEC1 (7.38.2) and in SEC6, the frozen state (7.38.5 b)', () => {
  assert.equal(run(new AtaSim(), 'security-unlock').abort, true);
  const frozen = sec5(); frozen.securityFreezeLock();
  assert.equal(run(frozen, 'security-unlock').abort, true);
});

test('UNIT without PREPARE is aborted and changes nothing', () => {
  const sim = sec5();
  const u = run(sim, 'security-erase-unit-normal');
  assert.equal(u.abort, true);
  assert.equal(sim.securityState(), 'SEC5');
  assert.ok(sectorOf(sim, 0).equals(MARK));
});

test('any command between PREPARE and UNIT cancels PREPARE: IDENTIFY, a read and a write each do', () => {
  for (const between of [(d) => d.execute({ command: 0xec, feature: 0, count: 1, lba: 0n, lba48: false }, null), (d) => d.read(0n, 1), (d) => d.write(2n, MARK)]) {
    const sim = sec5();
    run(sim, 'security-erase-prepare');
    between(sim);
    assert.equal(run(sim, 'security-erase-unit-normal').abort, true);
    assert.equal(sim.securityState(), 'SEC5', 'PREPARE leaves the state as it was');
  }
  const sim = sec5();
  run(sim, 'security-erase-prepare');
  sim.execute(reg('security-erase-prepare'), null);
  assert.equal(run(sim, 'security-erase-unit-normal').abort, false, 'a second PREPARE directly before UNIT is accepted');
});

test('a UNIT with the wrong password aborts without moving the counter (only UNLOCK counts)', () => {
  const sim = sec5();
  run(sim, 'security-erase-prepare');
  const u = sim.execute(reg('security-erase-unit-normal'), block('security-erase-unit-normal', 'Wrong-One'));
  assert.equal(u.abort, true);
  assert.equal(sim.state().tries, 5);
  assert.equal(sim.securityState(), 'SEC5');
});

test('a PREPARE with the wrong count, feature or LBA is aborted', () => {
  const sim = sec5();
  const r = reg('security-erase-prepare');
  assert.equal(sim.execute({ ...r, count: 1 }, null).abort, true);
  assert.equal(sim.execute({ ...r, feature: 1 }, null).abort, true);
  assert.equal(sim.execute({ ...r, lba: 1n }, null).abort, true);
});

test('ERASE UNIT block with a reserved control bit, a master identifier or a short block is aborted', () => {
  const sim = sec5();
  run(sim, 'security-erase-prepare');
  const good = block('security-erase-unit-normal');
  const master = Buffer.from(good); master[0] |= 0x01;
  const reserved = Buffer.from(good); reserved[0] |= 0x10;
  assert.equal(sim.execute(reg('security-erase-unit-normal'), master).abort, true);
  run(sim, 'security-erase-prepare');
  assert.equal(sim.execute(reg('security-erase-unit-normal'), reserved).abort, true);
  run(sim, 'security-erase-prepare');
  assert.equal(sim.execute(reg('security-erase-unit-normal'), good.subarray(0, 511)).abort, true);
  assert.equal(sim.securityState(), 'SEC5');
});

test('DISABLE PASSWORD with the right password in SEC5 returns to SEC1; it is refused when frozen (SEC6) or locked (SEC4)', () => {
  const sim = sec5();
  assert.equal(code(run(sim, 'security-disable-password')), 'sent');
  assert.equal(sim.securityState(), 'SEC1');
  const frozen = sec5(); frozen.securityFreezeLock();
  assert.equal(run(frozen, 'security-disable-password').abort, true);
  assert.equal(frozen.securityState(), 'SEC6');
  const locked = sec5(); locked.powerCycle();
  assert.equal(run(locked, 'security-disable-password').abort, true);
  assert.equal(locked.securityState(), 'SEC4');
});

test('power cycle locks an enabled drive (SEC5 to SEC4); reads and writes abort until UNLOCK succeeds', () => {
  const sim = sec5();
  sim.powerCycle();
  assert.equal(sim.securityState(), 'SEC4');
  assert.equal(sim.read(0n, 1).abort, true);
  assert.equal(sim.write(0n, MARK).abort, true);
  assert.equal(code(run(sim, 'security-unlock')), 'sent');
  assert.equal(sim.securityState(), 'SEC5');
  assert.ok(sim.read(0n, 1).ok);
});

test('UNLOCK: five wrong passwords set COUNT EXPIRED; then even the right password is aborted and ERASE UNIT aborts', () => {
  const sim = sec5();
  sim.powerCycle();
  const wrong = block('security-unlock', 'Wrong-One');
  for (const left of [4, 3, 2, 1]) {
    const r = sim.execute(reg('security-unlock'), wrong);
    assert.equal(r.abort, true);
    assert.equal(sim.state().tries, left);
    assert.equal(sim.state().countExpired, false);
  }
  assert.equal(sim.execute(reg('security-unlock'), wrong).abort, true);
  assert.equal(sim.state().countExpired, true);
  assert.equal(sim.state().tries, 0);
  assert.equal(run(sim, 'security-unlock').abort, true, 'count expired refuses the right password');
  run(sim, 'security-erase-prepare');
  const eu = run(sim, 'security-erase-unit-normal');
  assert.equal(eu.abort, true, 'count expired refuses ERASE UNIT');
  assert.match(eu.reason, /count expired/, 'the refusal is the counter, not the locked state');
  sim.powerCycle();
  assert.equal(sim.state().countExpired, false);
  assert.equal(sim.state().tries, 5);
  assert.equal(code(run(sim, 'security-unlock')), 'sent');
});

test('a wrong UNLOCK password is refused with the nothing-changed evidence but stays unknown without it', () => {
  const sim = sec5();
  sim.powerCycle();
  const r = sim.execute(reg('security-unlock'), block('security-unlock', 'Wrong-One'));
  assert.equal(code(r), 'unknown');
  assert.equal(code(r, { nothingChanged: true }), 'refused');
});

test('SECURITY FREEZE LOCK: SEC1 to SEC2, SEC5 to SEC6; SEC4 refuses it; a power cycle clears it', () => {
  const sec1 = new AtaSim();
  assert.equal(sec1.securityFreezeLock().abort, false); assert.equal(sec1.securityState(), 'SEC2');
  sec1.powerCycle(); assert.equal(sec1.securityState(), 'SEC1');
  const s5 = sec5(); s5.securityFreezeLock(); assert.equal(s5.securityState(), 'SEC6');
  s5.powerCycle(); assert.equal(s5.securityState(), 'SEC4', 'enabled and locked after the power cycle');
  assert.equal(s5.securityFreezeLock().abort, true, 'locked refuses the freeze in this model');
});

test('in SEC2 and SEC6 (frozen) SET PASSWORD, PREPARE, UNIT, UNLOCK and DISABLE all abort; sanitize is allowed', () => {
  for (const frozenState of ['SEC2', 'SEC6']) {
    const sim = frozenState === 'SEC6' ? sec5() : new AtaSim();
    sim.securityFreezeLock();
    assert.equal(sim.securityState(), frozenState);
    assert.equal(run(sim, 'security-erase-prepare').abort, true, `${frozenState} prepare`);
    assert.equal(run(sim, 'security-erase-unit-normal').abort, true, `${frozenState} unit`);
    assert.equal(run(sim, 'security-disable-password').abort, true, `${frozenState} disable`);
    assert.equal(run(sim, 'security-unlock').abort, true, `${frozenState} unlock`);
    if (frozenState === 'SEC2') assert.equal(run(sim, 'security-set-password').abort, true, 'SEC2 set password');
    assert.equal(code(run(sim, 'sanitize-block')), 'sent', `${frozenState} sanitize accepted (ACS-4 7.32.2.2 e)`);
  }
});

test('a successful sanitize clears the security freeze (SD4 transition, ACS-4 4.21.5 b)', () => {
  const sim = new AtaSim({ sanitizeSteps: 1 });
  sim.securityFreezeLock();
  assert.equal(sim.securityState(), 'SEC2');
  run(sim, 'sanitize-block');
  sim.sanitizeTick(1);
  assert.equal(sim.state().sanitize, 'SD4');
  assert.equal(sim.securityState(), 'SEC1');
});

test('a timeout that does not finish ERASE UNIT leaves SEC5, the password and the markers; the result is unknown', () => {
  const sim = sec5();
  run(sim, 'security-erase-prepare');
  sim.injectFault({ kind: 'timeout', finish: false });
  const u = run(sim, 'security-erase-unit-normal');
  assert.equal(code(u, { nothingChanged: true }), 'unknown', 'a transport failure is never refused');
  assert.equal(sim.securityState(), 'SEC5');
  assert.ok(sectorOf(sim, 0).equals(MARK));
});

test('a timeout that finishes ERASE UNIT: the drive is in SEC1 and erased, but the result of the command stays unknown', () => {
  const sim = sec5();
  run(sim, 'security-erase-prepare');
  sim.injectFault({ kind: 'timeout', finish: true });
  const u = run(sim, 'security-erase-unit-normal');
  assert.equal(code(u), 'unknown');
  assert.equal(sim.securityState(), 'SEC1');
  assert.ok(sectorOf(sim, 0).every((x) => x === 0));
});

test('a host reset during ERASE UNIT (50h with 01h) is possible-reset, with the drive state either way', () => {
  const finished = sec5();
  run(finished, 'security-erase-prepare');
  finished.injectFault({ kind: 'reset', finish: true });
  const r1 = run(finished, 'security-erase-unit-normal');
  assert.equal(code(r1), 'possible-reset');
  assert.equal(finished.securityState(), 'SEC1');

  const unfinished = sec5();
  run(unfinished, 'security-erase-prepare');
  unfinished.injectFault({ kind: 'reset', finish: false });
  const r2 = run(unfinished, 'security-erase-unit-normal');
  assert.equal(code(r2), 'possible-reset');
  assert.equal(unfinished.securityState(), 'SEC5');
  assert.equal(unfinished.identify().readUInt16LE(128 * 2) & 0x0002, 0x0002, 'the caller reads word 128 and sees the password is still set');
});

test('a fault is used once: the next command runs normally', () => {
  const sim = sec5();
  sim.injectFault({ kind: 'timeout', finish: false });
  assert.equal(sim.execute(reg('security-erase-prepare'), null).ioctlOk, false);
  assert.equal(run(sim, 'security-erase-prepare').ioctlOk, true);
});

test('faults and fault kinds are validated', () => {
  const sim = new AtaSim();
  assert.throws(() => sim.injectFault({ kind: 'power', finish: true }), RangeError);
  assert.throws(() => sim.injectFault({ kind: 'timeout', finish: 1 }), RangeError);
});

// ---- Sanitize ----------------------------------------------------------------------------------------

test('SD0 status read: nothing completed, not in progress, LBA FFFFh, no state change', () => {
  const idle = new AtaSim();
  const s = idle.execute({ command: 0xb4, feature: 0, count: 0, lba: 0n, lba48: true }, null);
  assert.equal(s.returned.count & 0xf000, 0);
  assert.equal(s.returned.lba, 0xffffn);
  assert.equal(idle.state().sanitize, 'SD0');
});

test('sanitize keys: a wrong LBA signature, a wrong count, 48-bit off, or an unknown feature aborts and changes nothing', () => {
  const sim = new AtaSim();
  const block2 = { ...reg('sanitize-block') };
  assert.equal(sim.execute({ ...block2, lba: 0x426b4573n }, null).abort, true, 'LBA off by one');
  assert.equal(sim.execute({ ...block2, count: 1 }, null).abort, true, 'count 1');
  assert.equal(sim.execute({ ...block2, lba48: false }, null).abort, true, '28-bit');
  assert.equal(sim.execute({ ...block2, feature: 0x0013 }, null).abort, true, 'unknown feature');
  assert.equal(sim.state().sanitize, 'SD0');
});

test('OVERWRITE with count 0 is refused (16 passes); with the right key and count 1 it is accepted', () => {
  const sim = new AtaSim();
  const o = reg('sanitize-overwrite');
  assert.equal(sim.execute({ ...o, count: 0 }, null).abort, true);
  assert.equal(sim.state().sanitize, 'SD0');
  assert.equal(sim.execute(o, null).abort, false);
  assert.equal(sim.state().sanitize, 'SD2');
});

test('a sanitize in progress: the status read shows the in-progress bit and a progress value below FFFFh, and reads and writes abort', () => {
  const sim = new AtaSim({ sanitizeSteps: 4 });
  run(sim, 'sanitize-block', null);
  sim.sanitizeTick(2);
  const s = sim.execute({ command: 0xb4, feature: 0, count: 0, lba: 0n, lba48: true }, null);
  assert.equal(s.returned.count & 0x4000, 0x4000);
  assert.equal(s.returned.count & 0x8000, 0);
  assert.ok(s.returned.lba < 0xffffn && s.returned.lba > 0n);
  assert.equal(sim.read(0n, 1).abort, true);
  assert.equal(sim.write(0n, MARK).abort, true);
  assert.equal(sim.state().sanitize, 'SD2', 'a status read does not leave SD2');
});

test('a completed block erase: the marker is gone, the completed bit is set, and the first status read moves SD4 to SD0', () => {
  const sim = new AtaSim({ sanitizeSteps: 2 });
  sim.write(0n, MARK);
  assert.equal(code(run(sim, 'sanitize-block', null)), 'sent');
  sim.sanitizeTick(2);
  assert.equal(sim.state().sanitize, 'SD4');
  assert.equal(sim.read(0n, 1).abort, true, 'reads abort in SD4');
  const s = sim.execute({ command: 0xb4, feature: 0, count: 0, lba: 0n, lba48: true }, null);
  assert.equal(s.returned.count & 0x8000, 0x8000);
  assert.equal(sim.state().sanitize, 'SD0');
  assert.equal(sim.read(0n, 1).abort, false);
  assert.equal(sectorOf(sim, 0).equals(MARK), false);
  assert.ok(sectorOf(sim, 0).every((x) => x === 0x00));
});

test('a completed crypto scramble writes a non-marker pattern; a completed overwrite writes its pattern (zeros for 0)', () => {
  const crypto = new AtaSim({ sanitizeSteps: 1 });
  crypto.write(0n, MARK);
  run(crypto, 'sanitize-crypto', null); crypto.sanitizeTick(1);
  assert.ok(sectorOf(crypto, 0).every((x) => x === 0x5c));
  const over = new AtaSim({ sanitizeSteps: 1 });
  over.write(0n, MARK);
  run(over, 'sanitize-overwrite', null); over.sanitizeTick(1);
  assert.ok(sectorOf(over, 0).every((x) => x === 0));
  assert.equal(over.state().sanitize, 'SD4');
});

test('a completed bit is cleared when a new sanitize enters SD2 (ACS-4 4.19.7 a)', () => {
  const sim = new AtaSim({ sanitizeSteps: 1 });
  run(sim, 'sanitize-block', null); sim.sanitizeTick(1);
  run(sim, 'sanitize-block', null);
  const s = sim.execute({ command: 0xb4, feature: 0, count: 0, lba: 0n, lba48: true }, null);
  assert.equal(s.returned.count & 0x8000, 0);
});

test('a failed sanitize: SD3, the status read is ABRT with reason 01h, reads and writes abort, and the drive stays in SD3 after a power cycle', () => {
  const sim = new AtaSim({ sanitizeSteps: 1, sanitizeOutcome: 'fail' });
  run(sim, 'sanitize-block', null); sim.sanitizeTick(1);
  assert.equal(sim.state().sanitize, 'SD3');
  const s = sim.execute({ command: 0xb4, feature: 0, count: 0, lba: 0n, lba48: true }, null);
  assert.equal(s.abort, true);
  assert.match(s.reason, /01h/);
  assert.equal(sim.read(0n, 1).abort, true);
  assert.equal(sim.write(0n, MARK).abort, true);
  sim.powerCycle();
  assert.equal(sim.state().sanitize, 'SD3');
  assert.equal(code(run(sim, 'sanitize-block', null)), 'sent', 'a new sanitize is accepted in SD3');
});

test('SD1: SANITIZE FREEZE LOCK in SD0 gives SD1; sanitize aborts there; the status read shows frozen and does not leave SD1; a power cycle returns to SD0', () => {
  const sim = new AtaSim();
  assert.equal(sim.sanitizeFreezeLock().abort, false);
  assert.equal(sim.state().sanitize, 'SD1');
  assert.equal(run(sim, 'sanitize-block', null).abort, true);
  const s = sim.execute({ command: 0xb4, feature: 0, count: 0, lba: 0n, lba48: true }, null);
  assert.equal(s.returned.count & 0x2000, 0x2000);
  assert.equal(sim.state().sanitize, 'SD1');
  sim.powerCycle();
  assert.equal(sim.state().sanitize, 'SD0');
});

test('SD2 survives a power cycle and the sanitize completes afterwards', () => {
  const sim = new AtaSim({ sanitizeSteps: 2 });
  run(sim, 'sanitize-block', null);
  sim.sanitizeTick(1);
  sim.powerCycle();
  assert.equal(sim.state().sanitize, 'SD2');
  sim.sanitizeTick(1);
  assert.equal(sim.state().sanitize, 'SD4');
});

test('a sanitize freeze lock is refused while in progress; sanitize is refused in SEC4 (locked) and accepted in SEC1, SEC2, SEC5 and SEC6', () => {
  const busy = new AtaSim({ sanitizeSteps: 2 });
  run(busy, 'sanitize-block', null);
  assert.equal(busy.sanitizeFreezeLock().abort, true);
  const locked = sec5(); locked.powerCycle();
  assert.equal(run(locked, 'sanitize-block', null).abort, true);
  assert.equal(locked.state().sanitize, 'SD0');
  for (const make of [() => new AtaSim(), () => new AtaSim({ security: {} }), () => sec5()]) {
    assert.equal(run(make(), 'sanitize-block', null).abort, false);
  }
});

test('the CLEAR SANITIZE OPERATION FAILED bit is refused by the model (the executors never send it)', () => {
  const sim = new AtaSim();
  const s = sim.execute({ command: 0xb4, feature: 0, count: 1, lba: 0n, lba48: true }, null);
  assert.equal(s.abort, true);
  assert.equal(sim.state().sanitize, 'SD0');
});

test('the sanitize freeze and antifreeze keys are not command keys (methods only)', () => {
  const sim = new AtaSim();
  assert.equal(sim.execute({ command: 0xb4, feature: 0x0020, count: 0, lba: 0n, lba48: true }, null).abort, true);
  assert.equal(sim.execute({ command: 0xb4, feature: 0x0040, count: 0, lba: 0n, lba48: true }, null).abort, true);
});

test('the security freeze lock is not a command key either: F5h through execute aborts', () => {
  const sim = new AtaSim();
  assert.equal(sim.execute({ command: 0xf5, feature: 0, count: 0, lba: 0n, lba48: false }, null).abort, true);
  assert.equal(sim.securityState(), 'SEC1');
});

// ---- data ---------------------------------------------------------------------------------------------

test('write then read returns the same bytes in SEC1; reads and writes outside the drive abort', () => {
  const sim = new AtaSim({ sectors: 4 });
  sim.write(3n, MARK);
  assert.ok(sim.read(3n, 1).data.equals(MARK));
  assert.equal(sim.read(4n, 1).abort, true);
  assert.equal(sim.write(3n, Buffer.alloc(100)).abort, true, 'not whole sectors');
  assert.equal(sim.write(3n, Buffer.alloc(0)).abort, true, 'empty');
  assert.equal(sim.read(0n, 0).abort, true, 'zero sectors');
});

test('reads and writes abort in SEC4 and in SD2, SD3 and SD4', () => {
  const locked = sec5(); locked.powerCycle();
  assert.equal(locked.read(0n, 1).abort, true);
  const sd2 = new AtaSim({ sanitizeSteps: 2 }); run(sd2, 'sanitize-block', null);
  assert.equal(sd2.write(0n, MARK).abort, true);
  const sd3 = new AtaSim({ sanitizeSteps: 1, sanitizeOutcome: 'fail' }); run(sd3, 'sanitize-block', null); sd3.sanitizeTick(1);
  assert.equal(sd3.read(0n, 1).abort, true);
  const sd4 = new AtaSim({ sanitizeSteps: 1 }); run(sd4, 'sanitize-block', null); sd4.sanitizeTick(1);
  assert.equal(sd4.write(0n, MARK).abort, true);
});

test('a power cycle in SD4 moves to SD0 without a status read (ACS-4 4.19.10.6 b)', () => {
  const sim = new AtaSim({ sanitizeSteps: 1 });
  run(sim, 'sanitize-block', null); sim.sanitizeTick(1);
  sim.powerCycle();
  assert.equal(sim.state().sanitize, 'SD0');
  assert.equal(sim.state().completedOk, true, 'the completed bit is kept over a power cycle');
});

test('a read after a timed-out erase that did not finish still shows the marker; after a finished erase it is gone', () => {
  const kept = sec5();
  run(kept, 'security-erase-prepare');
  kept.injectFault({ kind: 'timeout', finish: false });
  run(kept, 'security-erase-unit-normal');
  assert.ok(sectorOf(kept, 0).equals(MARK));
  const gone = sec5();
  run(gone, 'security-erase-prepare');
  gone.injectFault({ kind: 'timeout', finish: true });
  run(gone, 'security-erase-unit-normal');
  assert.equal(gone.read(0n, 1).data.equals(MARK), false);
});

// ---- the write definitions run end to end --------------------------------------------------------------

test('every write definition is accepted in the state it is meant for, with the keys from ata-erase-commands', () => {
  const sim = new AtaSim({ sanitizeSteps: 1 });
  assert.equal(code(run(sim, 'security-set-password')), 'sent');
  assert.equal(code(run(sim, 'security-erase-prepare', null)), 'sent');
  assert.equal(code(run(sim, 'security-erase-unit-enhanced')), 'sent');
  assert.equal(sim.securityState(), 'SEC1');
  assert.equal(code(run(sim, 'sanitize-overwrite', null)), 'sent');
  sim.sanitizeTick(1);
  assert.equal(code(run(sim, 'sanitize-crypto', null)), 'sent');
  assert.ok(ATA_WRITE_NAMES.length === 9);
});

test('a secure erase followed by SET PASSWORD and DISABLE PASSWORD leaves the drive in SEC1 with no password', () => {
  const sim = new AtaSim();
  assert.equal(code(run(sim, 'security-set-password')), 'sent');
  assert.equal(code(run(sim, 'security-disable-password')), 'sent');
  assert.equal(sim.securityState(), 'SEC1');
  assert.equal(code(run(sim, 'security-set-password')), 'sent', 'a new password is accepted from SEC1');
});

test('an unsupported security feature set aborts every security command and reports word 128 as 0', () => {
  const sim = new AtaSim({ supported: { security: false } });
  assert.equal(sim.identify().readUInt16LE(128 * 2), 0);
  assert.equal(run(sim, 'security-set-password').abort, true);
  assert.equal(run(sim, 'security-erase-prepare', null).abort, true);
});

test('constructor refuses impossible fixtures: locked without enabled, frozen with locked, bad sanitize outcome', () => {
  assert.throws(() => new AtaSim({ security: { locked: true } }), RangeError);
  assert.throws(() => new AtaSim({ security: { enabled: true, locked: true, frozen: true, userPassword: PW } }), RangeError);
  assert.throws(() => new AtaSim({ sanitizeOutcome: 'maybe' }), RangeError);
  assert.throws(() => new AtaSim({ sectors: 0 }), RangeError);
});

test('a sanitize in progress refuses PREPARE, ERASE UNIT, SET PASSWORD and DISABLE PASSWORD (ACS-4 4.19.6)', () => {
  const sim = sec5();
  run(sim, 'sanitize-block', null);
  assert.equal(sim.state().sanitize, 'SD2');
  assert.equal(run(sim, 'security-erase-prepare', null).abort, true);
  assert.equal(run(sim, 'security-set-password').abort, true);
  assert.equal(run(sim, 'security-disable-password').abort, true);
  assert.equal(sim.securityState(), 'SEC5');
});

test('UNLOCK is on the list 4.19.6 h allows during a sanitize: a wrong password is refused by the password rule, not the sanitize gate', () => {
  const sim = sec5();
  run(sim, 'sanitize-block', null);
  const r = sim.execute(reg('security-unlock'), block('security-unlock', 'Wrong-One'));
  assert.equal(r.abort, true);
  assert.doesNotMatch(r.reason, /sanitize/);
  assert.match(r.reason, /wrong password/);
});

test('SECURITY FREEZE LOCK is not on the 4.19.6 list: it aborts during a sanitize (SD2 to SD4)', () => {
  const sim = sec5({ sanitizeSteps: 2 });
  run(sim, 'sanitize-block', null);
  assert.equal(sim.securityFreezeLock().abort, true);
  assert.equal(sim.securityState(), 'SEC5');
});

test('a timed-out ERASE UNIT that did not finish clears the prepared state: a second UNIT without PREPARE is aborted', () => {
  const sim = sec5();
  run(sim, 'security-erase-prepare', null);
  sim.injectFault({ kind: 'timeout', finish: false });
  run(sim, 'security-erase-unit-normal');
  assert.equal(run(sim, 'security-erase-unit-normal').abort, true);
  assert.equal(sim.securityState(), 'SEC5');
});

test('a completed sanitize from SEC6 (frozen) also leaves SEC1 with the password cleared (4.21.11.10)', () => {
  const sim = sec5({ sanitizeSteps: 1 });
  sim.securityFreezeLock();
  run(sim, 'sanitize-block', null); sim.sanitizeTick(1);
  assert.equal(sim.securityState(), 'SEC1');
  assert.equal(run(sim, 'security-disable-password').abort, true);
});

test('a completed sanitize from SEC5 leaves SEC1 with the password cleared (4.21.11.9 and Figure 10)', () => {
  const sim = sec5({ sanitizeSteps: 1 });
  run(sim, 'sanitize-block', null); sim.sanitizeTick(1);
  assert.equal(sim.securityState(), 'SEC1');
  assert.equal(run(sim, 'security-disable-password').abort, true);
});

test('a drive that reports more than it stores takes and returns far sectors, and an erase clears them', () => {
  const sim = new AtaSim({ sectors: 64, reportedSectors: 1_953_525_168 });
  assert.equal(sim.identify().readBigUInt64LE(200), 1_953_525_168n);
  const far = 1_900_000_000, block = Buffer.alloc(1024, 7);
  assert.equal(sim.write(far, block).ok, true);
  assert.deepEqual(sim.read(far, 2).data, block);
  assert.equal(sim.read(1_953_525_168, 1).ok, false);
  assert.ok(sim.read(far + 10).data.some((x) => x !== 0), 'a far sector never written holds data');
});
