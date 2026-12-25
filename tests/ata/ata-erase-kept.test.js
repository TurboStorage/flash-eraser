// What a later run may delete, claim, bring online or report as restored.
import test from 'node:test';
import assert from 'node:assert/strict';
import { runAtaErase, recoverAtaDrive, inspectAtaDrive, markerBlock } from '../../src/ata/ata-erase-flow.js';
import { bench, wrap, setForeignPassword, SERIAL, SECTORS, LOST } from '../kits/ata-erase-test-kit.js';
import { buildAtaWrite, buildAtaWriteBlock } from '../../src/ata/ata-erase-commands.js';

const METHOD = 'ata-security-erase';
const run = (io, method = METHOD) => runAtaErase(io, { method, serial: SERIAL });
const settle = (io) => recoverAtaDrive(io, { serial: SERIAL, action: 'settle' });
const unlock = (io, jobId = null) => recoverAtaDrive(io, { serial: SERIAL, action: 'unlock-disable', jobId });

// Every call after the first one for which stop(name, args) is true fails, as after a power cut.
function dying(io, stop) {
  let dead = false;
  return Object.fromEntries(Object.entries(io).map(([k, fn]) => [k, ['limits', 'now', 'passwordFile'].includes(k) ? fn : async (...args) => {
    if (dead) throw new Error('power lost');
    const out = await fn(...args);
    if (stop(k, args)) dead = true;
    return out;
  }]));
}
const sends = (io, sent) => wrap(io, { send: async (send, n, ...rest) => { sent.push(n); return send(n, ...rest); } });
const marked = (b, offset) => b.sim.read(offset / 512, 8).data.toString('latin1').startsWith('FLASH-ERASER-MARKER ');

test('a run that erased nothing keeps the saved blocks of other jobs', async () => {
  const b = bench();
  const a = await run(wrap(b.io, { deletePassword: async () => { throw new Error('busy'); } }));
  assert.equal(a.ok, true);
  await run(dying(b.io, (k, [n]) => k === 'send' && n === 'security-set-password')).catch(() => null);
  b.sim.powerCycle();
  const other = [...b.storage.records.values()].find((r) => r.jobId !== a.jobId);
  assert.ok(b.storage.originals.has(other.nonce), 'fixture: the second job saved its blocks');
  const r = await unlock(b.io, a.jobId);
  assert.equal(r.ok, false);
  assert.ok(b.storage.originals.has(other.nonce));
});

test('a disk left offline stays recorded so until it is brought online, and settle brings it online', async () => {
  const b = bench();
  await run(wrap(b.io, { send: async () => ({ ...LOST }) }), 'ata-sanitize-block');
  assert.equal(b.host.offline, true, 'fixture: the state is unknown and the disk is offline');
  const record = () => [...b.storage.records.values()].at(-1);
  await settle(wrap(b.io, { sanitizeStatus: async () => { throw new Error('no answer'); } }));
  assert.equal(record().diskOffline, true);
  assert.ok((await inspectAtaDrive(b.io, { serial: SERIAL })).nextActions.includes('settle'));
  const r = await settle(b.io);
  assert.equal(b.host.offline, false);
  assert.equal(record().diskOffline, false);
  assert.equal(r.diskOffline, false);
});

test('a password that was saved and never sent is not claimed for the drive', async () => {
  const b = bench();
  await run(dying(b.io, (k) => k === 'showPassword')).catch(() => null);
  assert.equal(b.storage.passwords.size, 1, 'fixture: a password file exists');
  setForeignPassword(b.sim, 'Their Pass 42');
  const sent = [];
  const settled = await settle(sends(b.io, sent));
  assert.ok(!settled.nextActions.includes('unlock-disable'));
  assert.equal(settled.passwordMayBeSet, false);
  await unlock(sends(b.io, sent));
  assert.deepEqual(sent, []);
});

test('a password that was being sent when the job stopped is said to be unproven', async () => {
  const b = bench();
  await run(dying(b.io, (k, [a]) => k === 'writeRecord' && a.steps.some((s) => s.name === 'set-password'))).catch(() => null);
  setForeignPassword(b.sim, 'Their Pass 42');
  const r = await inspectAtaDrive(b.io, { serial: SERIAL });
  assert.match(r.result, /whether it arrived is not known/);
  assert.doesNotMatch(r.result, /password from this app/);
});

test('a changed accessible size: the password is offered with the reason, and a named job is tried', async () => {
  const b = bench();
  await run(wrap(b.io, { prepareThenErase: async () => ({ prepare: { ...LOST }, unit: { ...LOST } }) }));
  b.sim.powerCycle();
  for (const x of [...b.storage.records.values(), ...b.storage.passwords.values()]) x.driveSize = SECTORS * 512 * 2;
  const [jobId] = b.storage.passwords.keys();
  const found = await inspectAtaDrive(b.io, { serial: SERIAL });
  assert.match(found.result, /reported another size/);
  assert.equal(found.jobId, jobId);
  const done = await unlock(b.io, jobId);
  assert.equal(done.passwordRemoved, true);
  assert.match(done.warnings.join(' '), /used because the job is named/);
  assert.equal(b.storage.records.size, 1, 'the job keeps its record');
});

test('a drive that reports no size is recorded with none, not with 0', async () => {
  const b = bench();
  const noSize = {
    identify: async (identify) => {
      const o = await identify();
      const data = Buffer.from(o.data);
      data.fill(0, 120, 124);
      data.fill(0, 200, 208);
      if (data[510] === 0xa5) data[511] = (256 - (data.subarray(0, 511).reduce((n, x) => n + x, 0) % 256)) % 256;
      return { ...o, data };
    },
  };
  const jobs = [];
  await run(wrap(b.io, { ...noSize, writeRecord: async (write, r) => { jobs.push(r.driveSize); return write(r); } }));
  assert.ok(jobs.length > 0, 'fixture: a record was written');
  assert.equal(jobs[0], null);
});

test('the notice says the password is shown only when it was', async () => {
  const b = bench();
  let shows = 0;
  const r = await run(wrap(b.io, {
    prepareThenErase: async () => ({ prepare: { ...LOST }, unit: { ...LOST } }),
    showPassword: async (show, ...a) => (++shows > 1 ? false : show(...a)),
  }));
  assert.equal(r.passwordShown, false, 'fixture: the second showing failed');
  assert.match(r.notice, /kept in the password file/);
  assert.doesNotMatch(r.notice, /shown in the app window/);
});

test('saved blocks that cannot be read: new test blocks go elsewhere and nothing is called restored', async () => {
  const b = bench();
  await run(dying(b.io, (() => { let n = 0; return (k) => k === 'writeBlocks' && ++n === 3; })())).catch(() => null);
  b.sim.powerCycle();
  const [old] = b.storage.records.values();
  assert.ok(marked(b, old.markers[0]), 'fixture: the old test blocks are on the drive');
  const r = await run(wrap(b.io, {
    readOriginals: async (read, key) => { if (key === old.nonce) throw new Error('unreadable'); return read(key); },
    send: async (send, n, ...rest) => (n === 'security-set-password' ? { ...LOST, refusedBySystem: true } : send(n, ...rest)),
  }));
  const next = b.storage.records.get(r.jobId);
  assert.ok(next.markers.every((offset) => !old.markers.includes(offset)));
  for (const offset of old.markers) assert.ok(b.sim.read(offset / 512, 8).data.equals(markerBlock(old.nonce, offset)), 'the old block is not written over');
  assert.equal(r.markersRestored, false);
});

test('an erase that ends without a read-back still removes the saved blocks of earlier jobs', async () => {
  const b = bench();
  await run(wrap(b.io, { prepareThenErase: async () => ({ prepare: { ...LOST }, unit: { ...LOST } }) }));
  b.sim.powerCycle();
  const [job] = b.storage.records.values();
  b.storage.records.set('earlier', { ...structuredClone(job), jobId: 'earlier', originals: ['earlier-1'], markersRestored: true, nonce: 'earlier-1' });
  b.storage.originals.set('earlier-1', []);
  const r = await recoverAtaDrive(b.io, { serial: SERIAL, action: 'erase-again', method: METHOD });
  assert.deepEqual([r.ok, r.error, r.readBackGap], [false, null, 'none']);
  assert.equal(r.verify, undefined, 'fixture: a locked drive gets no read-back');
  assert.equal(b.storage.originals.has('earlier-1'), false);
});

test('a saved password that failed once is sent again only when its job is picked', async () => {
  const b = bench();
  await run(dying(b.io, (k, [a]) => k === 'writeRecord' && a.steps.some((s) => s.name === 'set-password'))).catch(() => null);
  setForeignPassword(b.sim, 'Their Pass 42');
  b.sim.powerCycle();
  const sent = [];
  for (let i = 0; i < 3; i++) await unlock(sends(b.io, sent));
  assert.equal(sent.length, 1);
  const found = await inspectAtaDrive(b.io, { serial: SERIAL });
  assert.match(found.result, /tried it 1 time without success.*does not report how many are left/);
  assert.ok(found.nextActions.includes('enter-password'));
  await unlock(sends(b.io, sent), found.jobId);
  assert.equal(sent.length, 2);
});

test('after a restart of the system a disk with a password is not reported offline', async () => {
  const b = bench();
  await run(wrap(b.io, { prepareThenErase: async () => ({ prepare: { ...LOST }, unit: { ...LOST } }) }));
  assert.equal(b.host.offline, true, 'fixture: the run left the disk offline');
  b.sim.powerCycle();
  b.host.offline = false;
  const r = await settle(b.io);
  assert.equal(r.diskOffline, false);
  assert.equal([...b.storage.records.values()].at(-1).diskOffline, false);
});

test('a password file whose job record was lost, after an unlock with no result, is offered in doubt with its path', async () => {
  const b = bench();
  await run(wrap(b.io, { prepareThenErase: async () => ({ prepare: { ...LOST }, unit: { ...LOST } }) }));
  b.sim.powerCycle();
  b.storage.records.clear();
  const [jobId] = b.storage.passwords.keys();
  await unlock(wrap(b.io, { send: async () => ({ ...LOST }) }));
  const found = await inspectAtaDrive(b.io, { serial: SERIAL });
  assert.match(found.result, /may be the one of job/);
  assert.doesNotMatch(found.result, /did not set/);
  assert.ok(found.result.includes(b.io.passwordFile(jobId)), found.result);
  assert.equal(found.jobId, jobId);
  assert.doesNotMatch(found.warnings.join(' '), /had no password after/);
  const sent = [];
  await unlock(sends(b.io, sent));
  assert.deepEqual(sent, [], 'it is not tried by itself');
});

test('a password that unlocked the drive is not counted as failed when the disable after it fails', async () => {
  const b = bench();
  await run(wrap(b.io, { prepareThenErase: async () => ({ prepare: { ...LOST }, unit: { ...LOST } }) }));
  b.sim.powerCycle();
  await unlock(wrap(b.io, { send: async (send, n, ...rest) => (n === 'security-disable-password' ? { ...LOST } : send(n, ...rest)) }));
  assert.equal([...b.storage.records.values()].at(-1).passwordTries, undefined);
  const sent = [];
  const r = await unlock(sends(b.io, sent));
  assert.ok(sent.length > 0, 'it is used again without being named');
  assert.equal(r.passwordRemoved, true);
});

test('settle is offered while test blocks are not restored, after the offline note was cleared on the locked drive', async () => {
  const b = bench();
  await run(wrap(b.io, { prepareThenErase: async () => ({ prepare: { ...LOST }, unit: { ...LOST } }) }));
  b.sim.powerCycle();
  b.host.offline = false;
  await settle(b.io);
  assert.equal([...b.storage.records.values()].at(-1).diskOffline, false, 'fixture: nothing says offline');
  const [entry] = b.storage.passwords.values();
  for (const name of ['security-unlock', 'security-disable-password']) b.sim.execute(buildAtaWrite(name), buildAtaWriteBlock(name, entry.password, {}));
  const found = await inspectAtaDrive(b.io, { serial: SERIAL });
  assert.ok(found.nextActions.includes('settle'), found.result);
});

test('every password file that cannot be read is named, and one no record names is not called this drive\'s', async () => {
  const b = bench();
  b.storage.passwords.set('torn-1', { jobId: 'torn-1', torn: true });
  const r = await inspectAtaDrive(b.io, { serial: SERIAL });
  const said = r.warnings.join(' ');
  assert.ok(said.includes(b.io.passwordFile('torn-1')), said);
  assert.match(said, /not known whether it belongs to this drive/);
});

// ---- what can no longer be written back is said once and not offered again ------------------------------------

const offered = async (io) => (await inspectAtaDrive(io, { serial: SERIAL })).nextActions.includes('settle');
const lastRecord = (b) => [...b.storage.records.values()].at(-1);
const START = 1024 * 1024;
// An erase whose result was lost, and whose password was then removed outside the app.
async function lostErase(b) {
  await run(wrap(b.io, { prepareThenErase: async () => ({ prepare: { ...LOST }, unit: { ...LOST } }) }));
  b.sim.powerCycle();
  b.host.offline = false;
  const [entry] = b.storage.passwords.values();
  for (const name of ['security-unlock', 'security-disable-password']) b.sim.execute(buildAtaWrite(name), buildAtaWriteBlock(name, entry.password, {}));
}
// A record as an earlier version left it: finished, open, with nothing decided about its blocks.
const reopen = (b) => { delete lastRecord(b).blocksEnd; };

for (const frozen of [false, true]) {
  test(`blocks still on the drive after an erase that may have run: one settle ends it${frozen ? ', frozen' : ''}`, async () => {
    const b = bench();
    await lostErase(b);
    reopen(b);
    if (frozen) b.sim.securityFreezeLock();
    assert.ok(await offered(b.io), 'not looked at yet');
    const r = await settle(b.io);
    const said = r.warnings.join(' ');
    assert.match(said, /were still on it/);
    assert.match(said, /an erase may have run/);
    assert.match(said, /original content stays in the job folder, also after an overwrite of the drive/);
    assert.doesNotMatch(said, /may still be on the drive/);
    assert.ok(marked(b, START), 'nothing is written back');
    assert.equal(b.storage.originals.size, 1);
    assert.equal(lastRecord(b).markersRestored, false);
    assert.equal(await offered(b.io), false);
  });
}

test('test blocks that are gone from the drive are said to be gone, and the saved copy is kept', async () => {
  const b = bench();
  await lostErase(b);
  reopen(b);
  b.sim.partialErase();
  b.sim.write(SECTORS - 2048, Buffer.alloc(4096));
  b.sim.write(Math.floor(SECTORS * 512 / 2 / 4096) * 8, Buffer.alloc(4096));
  const r = await settle(b.io);
  assert.match(r.warnings.join(' '), /no longer held the test blocks/);
  assert.equal(b.storage.originals.size, 1);
  assert.equal(await offered(b.io), false);
});

test('a test block that holds other data ends in one settle, and is not called restored', async () => {
  const b = bench();
  await assert.doesNotReject(run(wrap(b.io, { send: async () => { throw new Error('stop'); } })).catch(() => {}));
  const record = lastRecord(b);
  Object.assign(record, { markersRestored: false, finished: true });
  if (!b.storage.originals.has(record.nonce)) record.originalsSaved = false;
  assert.ok(record.markers, 'fixture: blocks were written');
  b.storage.originals.set(record.nonce, record.markers.map((offset) => ({ offset, data: Buffer.alloc(4096, 1).toString('base64') })));
  Object.assign(record, { originalsSaved: true, originals: [record.nonce] });
  delete record.blocksEnd;
  b.sim.write(START / 512, Buffer.alloc(4096, 7));
  await settle(b.io);
  assert.equal(lastRecord(b).markersRestored, false);
  assert.equal(b.storage.originals.size, 1);
  assert.equal(await offered(b.io), false);
});

test('saved blocks that are gone for good are not offered again; a read that can succeed later is', async () => {
  for (const [error, again] of [[null, false], [Object.assign(new Error('busy'), { code: 'EBUSY' }), true]]) {
    const b = bench();
    await lostErase(b);
    reopen(b);
    const record = lastRecord(b);
    record.steps = record.steps.filter((s) => s.name !== 'erase-unit');
    const io = wrap(b.io, { readOriginals: async () => { if (error) throw error; return null; } });
    await settle(io);
    assert.equal(await offered(io), again, String(error?.code));
  }
});

test('a frozen drive with blocks still to be looked at offers settle and the ways out of frozen', async () => {
  const b = bench();
  await lostErase(b);
  reopen(b);
  b.sim.securityFreezeLock();
  const found = await inspectAtaDrive(b.io, { serial: SERIAL });
  assert.ok(found.nextActions.includes('settle'));
  assert.ok(found.nextActions.length > 1, String(found.nextActions));
});

test('a drive without the Sanitize feature set: one settle ends it, and no sanitize status is asked for', async () => {
  const b = bench({ supported: { sanitize: false } });
  await lostErase(b);
  reopen(b);
  let asked = 0;
  const io = wrap(b.io, { sanitizeStatus: async (real) => { asked++; return real(); } });
  assert.ok(await offered(io));
  await settle(io);
  assert.equal(await offered(io), false);
  assert.equal(asked, 0);
});

test('what was found on the drive is said as of the time it was looked at', async () => {
  const b = bench();
  await lostErase(b);
  reopen(b);
  const said = (await settle(b.io)).warnings.join(' ');
  const [{ blocksEnd }] = await b.io.listRecords(SERIAL);
  assert.ok(said.includes(`When the drive was looked at on ${new Date(blocksEnd.at).toLocaleString()}, test blocks of job `), said);
  assert.match(said, /were still on it, at byte/);
  assert.match(said, /also after an overwrite of the drive/);
  assert.doesNotMatch(said, /until an erase of this drive/);
});

test('a saved copy that is gone or cannot be read is not said to stay in the job folder', async () => {
  for (const [error, text] of [[null, /saved copy of their original content was not found/], [new SyntaxError('torn'), /saved copy of their original content cannot be read/]]) {
    const b = bench();
    await lostErase(b);
    reopen(b);
    const r = await settle(wrap(b.io, { readOriginals: async () => { if (error) throw error; return null; } }));
    const said = r.warnings.join(' ');
    assert.match(said, text);
    assert.doesNotMatch(said, /original content stays in the job folder/);
  }
});
