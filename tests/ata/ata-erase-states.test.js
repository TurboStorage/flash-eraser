// What a run says and keeps when a password file, a delete or the drive does not behave.
import test from 'node:test';
import assert from 'node:assert/strict';
import { runAtaErase, recoverAtaDrive, inspectAtaDrive, forgetAtaPassword } from '../../src/ata/ata-erase-flow.js';
import { Secret } from '../../src/ata/ata-secret.js';
import { bench, wrap, setForeignPassword, SERIAL, OK, LOST } from '../kits/ata-erase-test-kit.js';

const METHOD = 'ata-security-erase';
const run = (io, method = METHOD) => runAtaErase(io, { method, serial: SERIAL });
const passwordStays = { prepareThenErase: async () => ({ prepare: { ...LOST }, unit: { ...LOST } }) };

test('a password file that cannot be read at the end: the report still says the drive may hold a password, and shows it', async () => {
  const b = bench();
  let broken = false;
  const io = wrap(b.io, {
    prepareThenErase: async () => { broken = true; return { prepare: { ...LOST }, unit: { ...LOST } }; },
    findPasswords: async (find, serial) => (broken ? (await find(serial)).map((p) => ({ jobId: p.jobId, unreadable: true })) : find(serial)),
  });
  const r = await run(io);
  assert.equal(r.passwordMayBeSet, true);
  assert.equal(r.passwordFile.state, 'kept');
  assert.equal(b.storage.shown.length, 2, 'shown before SET PASSWORD and again at the end');
  assert.match(r.notice, /may still hold/);
});

test('a password file that cannot be deleted after a passed erase: success stays clean and the saved blocks go', async () => {
  const b = bench();
  const r = await run(wrap(b.io, { deletePassword: async () => { const e = new Error('busy'); e.code = 'EBUSY'; throw e; } }));
  assert.equal(r.ok, true);
  assert.equal(r.error, null);
  assert.equal(r.passwordMayBeSet, false);
  assert.equal(r.passwordFile.state, 'kept');
  assert.match(r.warnings.join(' '), /could not be deleted/);
  assert.equal(b.storage.originals.size, 0);
});

test('saved blocks that could not be deleted are deleted by a later settle', async () => {
  const b = bench();
  const r = await run(wrap(b.io, { deleteOriginals: async () => { throw new Error('busy'); } }));
  assert.equal(r.ok, true);
  assert.equal(b.storage.originals.size, 1);
  await recoverAtaDrive(b.io, { serial: SERIAL, action: 'settle' });
  assert.equal(b.storage.originals.size, 0);
});

for (const [name, change] of [['another model', { driveModel: 'Other Drive' }], ['another size', { driveSize: 123 }]]) {
  test(`records and passwords of ${name} with the same serial are left alone`, async () => {
    const b = bench();
    await run(wrap(b.io, passwordStays));
    const [jobId] = b.storage.passwords.keys();
    for (const map of [b.storage.passwords, b.storage.records]) for (const v of map.values()) Object.assign(v, change);
    b.sim.powerCycle();
    const c = bench();
    const forgot = await forgetAtaPassword(wrap(c.io, { findPasswords: b.io.findPasswords, listRecords: b.io.listRecords, deletePassword: b.io.deletePassword }), { serial: SERIAL, jobId });
    assert.equal(forgot.removed, false);
    assert.equal(b.storage.passwords.size, 1);
    const read = await inspectAtaDrive(b.io, { serial: SERIAL });
    assert.match(read.warnings.join(' '), /another model or size/);
    assert.ok(read.nextActions.includes('enter-password'), 'the password is not taken for this drive\'s own');
    const settled = await recoverAtaDrive(c.io, { serial: SERIAL, action: 'settle' });
    assert.equal(settled.ok, false);
  });
}

test('a password entry without model and size is judged by the record of its job', async () => {
  const b = bench();
  await run(wrap(b.io, passwordStays));
  for (const v of b.storage.passwords.values()) { delete v.driveModel; delete v.driveSize; }
  for (const v of b.storage.records.values()) v.driveModel = 'Other Drive';
  b.sim.powerCycle();
  const read = await inspectAtaDrive(b.io, { serial: SERIAL });
  assert.ok(read.nextActions.includes('enter-password'));
  assert.equal(read.passwordFile, undefined);
});

test('the newest saved password is the newest job, whatever the clock said', async () => {
  const b = bench();
  await run(wrap(b.io, passwordStays));
  const [first] = b.storage.passwords.keys();
  // A later job, stamped earlier by a clock that was set back, on the same drive with a new password.
  await recoverAtaDrive(b.io, { serial: SERIAL, action: 'unlock-disable' });
  b.clock.ms = -3600000;
  await run(wrap(b.io, passwordStays));
  const newest = [...b.storage.passwords.keys()].find((k) => k !== first) ?? first;
  b.storage.passwords.set('old-job', { ...b.storage.passwords.get(newest), jobId: 'old-job', createdAt: '2999-01-01T00:00:00Z', password: 'NotThisOne' });
  b.storage.records.set('old-job', { ...structuredClone(b.storage.records.get(newest)), jobId: 'old-job' });
  const order = [b.storage.records.get('old-job'), b.storage.records.get(newest)];
  b.storage.records.delete(newest);
  b.storage.records.delete('old-job');
  for (const r of order) b.storage.records.set(r.jobId, r);
  const r = await recoverAtaDrive(b.io, { serial: SERIAL, action: 'unlock-disable' });
  assert.equal(r.passwordRemoved, true);
});

test('records and passwords carry the model and size of the drive', async () => {
  const b = bench();
  await run(wrap(b.io, passwordStays));
  for (const map of [b.storage.passwords, b.storage.records]) {
    for (const v of map.values()) assert.deepEqual([v.driveModel, v.driveSize], ['Simulated SATA SSD', 4 * 1024 * 1024]);
  }
});

test('SET PASSWORD ends cleanly but the drive shows no password: the file is kept', async () => {
  const b = bench();
  const r = await run(wrap(b.io, { send: async (send, n, ...rest) => (n === 'security-set-password' ? { ...OK } : send(n, ...rest)) }));
  assert.equal(r.ok, false);
  assert.equal(r.passwordFile.state, 'kept');
  assert.equal(b.storage.passwords.size, 1);
  assert.match(r.warnings.join(' '), /file is kept/);
});

test('a kept file of a job after which the drive had no password is not tried against a password set since', async () => {
  const b = bench();
  await run(wrap(b.io, { send: async (send, n, ...rest) => (n === 'security-set-password' ? { ...LOST } : send(n, ...rest)) }));
  assert.equal(b.storage.passwords.size, 1);
  setForeignPassword(b.sim, 'Their Pass 42');
  const read = await inspectAtaDrive(b.io, { serial: SERIAL });
  assert.ok(read.nextActions.includes('enter-password'));
  assert.match(read.warnings.join(' '), /not tried by itself/);
  let sent = 0;
  const r = await recoverAtaDrive(wrap(b.io, { send: async (send, ...a) => { sent++; return send(...a); } }), { serial: SERIAL, action: 'unlock-disable' });
  assert.equal(sent, 0, 'no try is spent');
  assert.match(r.error, /may be the one of job/);
  // Named by its job it is still used.
  const [jobId] = b.storage.passwords.keys();
  await recoverAtaDrive(b.io, { serial: SERIAL, action: 'unlock-disable', jobId });
  assert.ok(b.storage.records.get(jobId).steps.some((x) => x.name === 'disable-password'));
});

test('a completed sanitize of another tool is not credited to a job whose command never went out', async () => {
  const b = bench({ sanitize: { completedOk: false } });
  // The job stops after noting the command and before sending it.
  let dead = false;
  const io = Object.fromEntries(Object.entries(b.io).map(([k, fn]) => [k, ['limits', 'now', 'passwordFile'].includes(k) ? fn : async (...a) => {
    if (dead) throw new Error('power lost');
    const out = await fn(...a);
    if (k === 'writeRecord' && a[0].steps.some((x) => x.name === 'sanitize')) dead = true;
    return out;
  }]));
  await run(io, 'ata-sanitize-block').catch(() => null);
  await b.io.send('sanitize-block', null, 60);
  for (let i = 0; i < 4; i++) await b.io.wait(1000);
  const r = await recoverAtaDrive(b.io, { serial: SERIAL, action: 'settle' });
  assert.equal(r.ok, false);
  assert.match(r.error, /UNKNOWN/);
  assert.equal(b.host.offline, false, 'settle reads no sanitize running, so the disk comes back');
  assert.match(r.instructions, /brought online/);
});

test('once the drive cannot be reached the status is not polled on', async () => {
  const b = bench({ sanitizeSteps: 1000 });
  let lost = false, polls = 0;
  const io = wrap(b.io, {
    sanitizeStatus: async (status) => { if (lost) { polls++; return { ...LOST }; } return status(); },
    send: async (send, ...a) => { const o = await send(...a); lost = true; return o; },
  });
  const r = await run({ ...io, lost: () => lost }, 'ata-sanitize-block');
  assert.equal(r.commandState, 'unknown');
  assert.ok(polls <= 3, `${polls} polls`);
});

test('the password block of ERASE UNIT is wiped when noting the step fails', async () => {
  const b = bench();
  const blocks = [];
  const alloc = Buffer.alloc;
  const io = wrap(b.io, { writeRecord: async (write, record) => { if (record.steps.some((x) => x.name === 'erase-unit')) throw new Error('disk full'); return write(record); } });
  Buffer.alloc = (...a) => { const x = alloc(...a); if (a[0] === 512) blocks.push(x); return x; };
  try { await run(io); } finally { Buffer.alloc = alloc; }
  const [password] = [...new Set(b.storage.shown.map((s) => s.password))];
  assert.equal(blocks.some((x) => x.includes(Buffer.from(password, 'latin1'))), false);
});

test('a typed character without a byte of its own is refused, not cut down', () => {
  assert.throws(() => new Secret('passŁword'), (e) => e instanceof RangeError && !e.message.includes('Ł'));
  assert.equal(new Secret('café').reveal(), 'café');
});

test('a password that arrived after SET PASSWORD was lost is offered, shown and not tried by itself', async () => {
  const b = bench();
  let late = null;
  const lose = { send: async (send, n, block, seconds) => { if (n !== 'security-set-password') return send(n, block, seconds); late = [n, Buffer.from(block), seconds]; return { ...LOST }; } };
  await runAtaErase(wrap(b.io, lose), { method: 'ata-security-erase', serial: SERIAL });
  await b.io.send(...late);
  const found = await inspectAtaDrive(b.io, { serial: SERIAL });
  assert.match(found.result, /may be the one of job/);
  assert.ok(found.jobId);
  assert.ok(found.nextActions.includes('unlock-disable'));
  assert.equal(found.passwordMayBeSet, true);
  const done = await recoverAtaDrive(b.io, { serial: SERIAL, action: 'unlock-disable', jobId: found.jobId });
  assert.equal(done.passwordRemoved, true);
});

test('a kept file of a job that left no password is never claimed for a password set since, also after a try by name', async () => {
  const b = bench();
  const first = await run(wrap(b.io, { deletePassword: async () => { throw new Error('busy'); } }));
  assert.equal(first.passwordMayBeSet, false, 'fixture: the file stayed and the drive has no password');
  setForeignPassword(b.sim);
  const sent = [];
  const watch = wrap(b.io, { send: async (send, n, ...rest) => { sent.push(n); return send(n, ...rest); } });
  const settled = await recoverAtaDrive(watch, { serial: SERIAL, action: 'settle' });
  assert.equal(settled.passwordMayBeSet, false);
  assert.ok(!settled.nextActions.includes('unlock-disable'));
  await recoverAtaDrive(watch, { serial: SERIAL, action: 'unlock-disable' });
  assert.deepEqual(sent, []);
  await recoverAtaDrive(watch, { serial: SERIAL, action: 'unlock-disable', jobId: first.jobId });
  sent.length = 0;
  b.sim.powerCycle();
  await recoverAtaDrive(watch, { serial: SERIAL, action: 'settle' });
  const after = await recoverAtaDrive(watch, { serial: SERIAL, action: 'unlock-disable' });
  assert.deepEqual(sent, []);
  assert.equal(after.passwordMayBeSet, false);
});

// SET PASSWORD of a job is lost, the drive gets another password, and something then touches that job.
for (const [name, touch] of [
  ['a failed try by name', (io, jobId) => recoverAtaDrive(io, { serial: SERIAL, action: 'unlock-disable', jobId })],
  ['a settle', (io) => recoverAtaDrive(io, { serial: SERIAL, action: 'settle' })],
  ['a crash during a try by name', (io, jobId) => {
    let dead = false;
    const dying = Object.fromEntries(Object.entries(io).map(([k, fn]) => [k, ['limits', 'now', 'passwordFile'].includes(k) ? fn : async (...args) => {
      if (dead) throw new Error('crash');
      const out = await fn(...args);
      if (k === 'writeRecord') dead = true;
      return out;
    }]));
    return recoverAtaDrive(dying, { serial: SERIAL, action: 'unlock-disable', jobId }).catch(() => null);
  }],
]) {
  test(`a password in doubt is not tried by itself after ${name}`, async () => {
    const b = bench();
    await run(wrap(b.io, { send: async (send, n, ...rest) => (n === 'security-set-password' ? { ...LOST } : send(n, ...rest)) }));
    setForeignPassword(b.sim, 'Their Pass 42');
    const [jobId] = b.storage.passwords.keys();
    await touch(b.io, jobId);
    b.sim.powerCycle();
    const sent = [];
    await recoverAtaDrive(wrap(b.io, { send: async (send, n, ...rest) => { sent.push(n); return send(n, ...rest); } }), { serial: SERIAL, action: 'unlock-disable' });
    assert.deepEqual(sent, []);
  });
}
