import test from 'node:test';
import assert from 'node:assert/strict';
import { openSync, closeSync } from 'node:fs';
import { runAtaErase, recoverAtaDrive } from '../../src/ata/ata-erase-flow.js';
import { openWindowsAtaHelper } from '../../src/windows/win-ata-io.js';
import { bench, SERIAL, setForeignPassword, allPasswords } from '../kits/ata-erase-test-kit.js';
import { findPassword } from '../kits/ata-erase-search-kit.js';
import { rig, skip, goodMachine, DISK } from '../kits/win-ata-test-kit.js';

const METHOD = 'ata-security-erase';
const is = (command) => (e) => e.regs?.command === command;

// One erase over the Windows layer with a fault on one call of the lowest layer.
async function eraseWith(fault, { method = METHOD, options = {}, more = {} } = {}) {
  const b = bench();
  const r = rig({ sim: b.sim, fault, ...options });
  const { io, session, windowsErrors, shown } = await r.open(more);
  const report = await runAtaErase(io, { method, serial: SERIAL });
  return { b, r, io, session, windowsErrors, shown, report, done: async () => { await session.close(); r.done(); } };
}

const commands = (r) => r.drive.log.filter((e) => e.regs).map((e) => e.regs.command);

test('Windows refuses every Security command: nothing changes and the error is kept', { skip }, async () => {
  const t = await eraseWith((e) => ([0xf1, 0xf2, 0xf3, 0xf4, 0xf6].includes(e.regs?.command) ? { code: 5 } : null));
  try {
    assert.equal(t.report.ok, false);
    assert.equal(t.b.sim.erasesStarted(), 0);
    assert.equal(t.b.sim.securityState(), 'SEC1');
    assert.equal(commands(t.r).includes(0xf3), false);
    assert.deepEqual(t.windowsErrors.map((w) => [w.command, w.code]), [['SECURITY SET PASSWORD', 5]]);
    assert.match(t.windowsErrors[0].message, /\S/);
    assert.match(t.report.result, /rejected SET PASSWORD/);
    assert.equal(t.report.passwordFile.state, 'removed');
  } finally { await t.done(); }
});

test('Windows refuses the sanitize status read: nothing is written or sent', { skip }, async () => {
  const t = await eraseWith((e) => (e.regs?.command === 0xb4 ? { code: 50 } : null), { method: 'ata-sanitize-crypto' });
  try {
    assert.equal(t.report.sent, false);
    assert.equal(t.r.drive.log.some((c) => 'write' in c || 'prep' in c), false);
    assert.equal(t.windowsErrors[0].command, 'SANITIZE');
  } finally { await t.done(); }
});

test('Windows lets SET PASSWORD through but refuses ERASE UNIT and DISABLE: the drive keeps the password and it is kept', { skip }, async () => {
  const t = await eraseWith((e) => ([0xf4, 0xf6, 0xf2].includes(e.regs?.command) ? { code: 5 } : null));
  try {
    assert.equal(t.report.ok, false);
    assert.equal(t.b.sim.securityState() === 'SEC1', false);
    assert.equal(t.report.passwordMayBeSet, true);
    assert.equal(t.report.passwordFile.state, 'kept');
    assert.equal(t.r.host.offline, true);
    assert.equal(t.shown.at(-1).password, allPasswords({ shown: t.shown, passwords: new Map() })[0]);
    assert.deepEqual(t.windowsErrors.map((w) => w.command), ['SECURITY ERASE UNIT', 'SECURITY DISABLE PASSWORD']);
    assert.equal(t.report.commandState, 'refused');
  } finally { await t.done(); }
});

for (const [name, fault] of [
  ['the helper dies', { die: true }],
  ['no answer comes', { silent: true }],
]) {
  test(`${name} during ERASE UNIT: unknown, the disk is left offline, a new helper can recover`, { skip }, async () => {
    const t = await eraseWith((e) => (e.regs?.command === 0xf4 ? fault : null), { more: fault.silent ? { requestMs: (s) => (s > 60 ? 8000 : 120000) } : {} });
    try {
      assert.equal(t.report.commandState, 'unknown');
      assert.match(t.report.error, /ERASE STATE UNKNOWN/);
      assert.equal(t.session.gone(), true);
      assert.equal(t.r.host.offline, true);
      assert.equal(t.r.drive.log.filter((c) => 'prep' in c && Number(c.prep) === 0x7c0f4).length, 1, 'taken offline once, never brought online');
      assert.equal(t.report.passwordFile.state, 'kept');
      // The new helper has the drive only after the old one has exited.
      for (const c of t.r.children) if (c.exitCode === null) await new Promise((ok) => c.once('exit', ok));
      const next = await t.r.open();
      const after = await recoverAtaDrive(next.io, { serial: SERIAL, action: 'unlock-disable' });
      assert.equal(after.passwordRemoved, true);
      await next.session.close();
      assert.equal(t.r.host.offline, false);
    } finally { await t.done(); }
  });
}

test('an answer that comes after the wait is ignored, and no second helper gets the drive before the first exits', { skip }, async () => {
  const b = bench();
  let late = false;
  const r = rig({ sim: b.sim, fault: (e) => (e.regs?.command === 0xf4 ? (late = true, { late: 25000 }) : null) });
  try {
    const { io, session } = await r.open({ requestMs: (s) => (s > 60 ? 1500 : 60000) });
    const report = await runAtaErase(io, { method: METHOD, serial: SERIAL });
    assert.equal(late, true);
    assert.equal(report.commandState, 'unknown');
    assert.equal(r.children[0].exitCode, null, 'not ended by force');
    await assert.rejects(openWindowsAtaHelper(r.script(), r.helperDeps), /earlier command for this drive is still running/);
    await new Promise((ok) => r.children[0].once('exit', ok));
    assert.equal(session.gone(), true);
    assert.equal(report.commandState, 'unknown');
    const again = await r.open();
    await again.session.close();
  } finally { r.done(); }
});

test('a second helper for the same drive sends nothing while the first one lives', { skip }, async () => {
  const b = bench();
  const r = rig({ sim: b.sim });
  try {
    const first = await r.open();
    const before = commands(r).length;
    await assert.rejects(openWindowsAtaHelper(r.script(), r.helperDeps), /earlier command for this drive is still running/);
    assert.equal(commands(r).length, before);
    await first.session.close();
    const again = await r.open();
    await again.session.close();
  } finally { r.done(); }
});

for (const [name, fault] of [
  ['the call fails', { code: 1117 }],
  ['the return is short and the drive never ran it', { short: true, notRun: true }],
]) {
  test(`ERASE UNIT: ${name}: never reported as success`, { skip }, async () => {
    const t = await eraseWith((e) => (e.regs?.command === 0xf4 ? fault : null));
    try {
      assert.equal(t.report.ok, false);
      assert.equal(t.report.commandState, 'unknown');
      assert.equal(t.report.passwordFile.state, 'kept');
    } finally { await t.done(); }
  });
}

// The drive did erase but the answer was lost: success only because the drive and the test blocks show it.
for (const [name, fault] of [['the return is short', { short: true }], ['no registers come back', { noRegisters: true, returned: 112 }]]) {
  test(`ERASE UNIT ran but ${name}: success only on the read-back proof`, { skip }, async () => {
    const t = await eraseWith((e) => (e.regs?.command === 0xf4 ? fault : null));
    try {
      assert.match(t.report.protocolNote, /no clean result/);
      assert.equal(t.report.verify.passed, true);
    } finally { await t.done(); }
  });
}

test('a locked volume refuses the job before anything is written or a password made', { skip }, async () => {
  const machine = goodMachine({ partitions: [{ AccessPaths: ['\\\\?\\Volume{11111111-1111-1111-1111-111111111111}\\'] }] });
  const t = await eraseWith((e) => (e.prep === String(0x90018) ? { code: 5 } : null), { options: { machine } });
  try {
    assert.match(t.report.error, /lock refused/);
    assert.equal(t.shown.length, 0);
    assert.equal(commands(t.r).some((c) => c === 0xf1), false);
    assert.equal(t.r.drive.log.some((c) => 'write' in c), false);
  } finally { await t.done(); }
});

for (const [name, changes, message] of [
  ['another serial on the disk number', { disk: { SerialNumber: 'OTHER1', UniqueId: 'x' } }, /identity mismatch/],
  ['the system disk', { disk: { IsSystem: true } }, /system or boot/],
  ['the boot disk', { disk: { IsBoot: true } }, /system or boot/],
  ['a clustered disk', { disk: { IsClustered: true } }, /clustered/],
  ['a pool member', { physical: [{ DeviceId: String(DISK), CannotPoolReason: 'In a Pool' }] }, /pool member/],
  ['a page file disk', { partitions: [{ AccessPaths: ['Q:\\'] }], pageFiles: [{ Name: 'Q:\\pagefile.sys' }] }, /page file/],
]) {
  test(`${name} is refused and nothing is sent`, { skip }, async () => {
    const b = bench();
    const r = rig({ sim: b.sim, machine: goodMachine(changes) });
    try {
      await assert.rejects(openWindowsAtaHelper(r.script(), r.helperDeps), message);
      assert.equal(commands(r).filter((c) => c !== 0xec).length, 0);
      assert.equal(r.drive.log.some((c) => 'write' in c || 'prep' in c), false);
    } finally { r.done(); }
  });
}

test('an adapter that drops IDENTIFY is named', { skip }, async () => {
  const b = bench();
  const r = rig({ sim: b.sim, machine: goodMachine({ disk: { BusType: 'USB' } }), fault: (e) => (is(0xec)(e) ? { code: 1 } : null) });
  try {
    await assert.rejects(openWindowsAtaHelper(r.script(), r.helperDeps), /refused IDENTIFY with error 1.*adapter drops these commands/);
  } finally { r.done(); }
});

test('no output or request line outside the password blocks holds the password', { skip }, async () => {
  const t = await eraseWith(null);
  try {
    assert.equal(t.report.ok, true);
    const passwords = allPasswords({ shown: t.shown, passwords: new Map() });
    assert.equal(passwords.length, 1);
    const find = (text) => findPassword(text, passwords[0]);
    assert.equal(find(t.r.output.join('\n')), false);
    assert.equal(find(JSON.stringify(t.report)), false);
    assert.equal(find(t.r.script()), false);
  } finally { await t.done(); }
});

test('a typed password someone else set stays out of every output', { skip }, async () => {
  const b = bench();
  setForeignPassword(b.sim, 'Their Pass 42');
  const r = rig({ sim: b.sim });
  try {
    const { io, session } = await r.open();
    const { Secret } = await import('../../src/ata/ata-secret.js');
    const report = await recoverAtaDrive(io, { serial: SERIAL, action: 'unlock-disable', operatorPassword: { secret: new Secret('Their Pass 42'), identifier: 'user' } });
    await session.close();
    assert.equal(report.passwordRemoved, true);
    const find = (text) => findPassword(text, 'Their Pass 42');
    assert.equal(find(r.output.join('\n')), false);
    assert.equal(find(JSON.stringify(report)), false);
  } finally { r.done(); }
});
