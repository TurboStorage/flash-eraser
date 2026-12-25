// Test blocks an earlier job left on the drive are written back before another job saves "originals".
import test from 'node:test';
import assert from 'node:assert/strict';
import { runAtaErase, recoverAtaDrive } from '../../src/ata/ata-erase-flow.js';
import { bench, wrap, SERIAL, SECTORS, LOST } from '../kits/ata-erase-test-kit.js';

const METHOD = 'ata-security-erase';
const MIB = 1 << 20;
const intact = (b) => assert.equal(b.data.equals(b.sim.read(0, SECTORS).data), true, 'the data on the drive is as before');
const dropsPassword = { send: async (send, n, ...rest) => (n === 'security-set-password' ? { ...LOST, refusedBySystem: true } : send(n, ...rest)) };

// Ends a job as a power cut would: from the nth test-block write on, every call fails.
function cutAfterMarkers(io, writes = 3) {
  let n = 0, dead = false;
  return Object.fromEntries(Object.entries(io).map(([k, fn]) => [k, ['limits', 'now', 'passwordFile'].includes(k) ? fn : async (...args) => {
    if (dead) throw new Error('power lost');
    const out = await fn(...args);
    if (k === 'writeBlocks' && ++n === writes) dead = true;
    return out;
  }]));
}

async function leftOpen(b, method = METHOD) {
  await runAtaErase(cutAfterMarkers(b.io), { method, serial: SERIAL }).catch(() => null);
  b.sim.powerCycle();
  assert.equal(b.data.equals(b.sim.read(0, SECTORS).data), false, 'fixture: the test blocks are on the drive');
}

for (const method of [METHOD, 'ata-sanitize-block']) {
  test(`${method}: a new job writes an earlier job's test blocks back before it saves its own`, async () => {
    const b = bench();
    await leftOpen(b, method);
    const refuse = { send: async (send, n, ...rest) => (n === 'security-set-password' || n === 'sanitize-block' ? { ...LOST, refusedBySystem: true } : send(n, ...rest)) };
    const r = await runAtaErase(wrap(b.io, refuse), { method, serial: SERIAL });
    assert.equal(r.markersRestored, true);
    intact(b);
    assert.ok([...b.storage.records.values()].every((x) => x.markersRestored), 'no record stays open');
  });
}

test('settle works through every open record', async () => {
  const b = bench();
  await leftOpen(b);
  // A second job that never heard of the first (as before this write-back existed): its saved blocks are the first one's test blocks.
  const blind = wrap(cutAfterMarkers(b.io), { listRecords: async () => [] });
  await runAtaErase(blind, { method: METHOD, serial: SERIAL }).catch(() => null);
  b.sim.powerCycle();
  await recoverAtaDrive(b.io, { serial: SERIAL, action: 'settle' });
  intact(b);
});

test('an earlier test block that cannot be written back stops a new job, with the way on', async () => {
  const b = bench();
  await leftOpen(b);
  const r = await runAtaErase(wrap(b.io, { writeBlocks: async () => { throw new Error('write refused'); } }), { method: METHOD, serial: SERIAL });
  assert.equal(r.sent, false);
  assert.match(r.error, /earlier job.*could not be written back.*write refused/);
  assert.deepEqual(r.nextActions, ['settle']);
  assert.equal(b.storage.records.size, 1, 'no new record');
  assert.equal(b.host.offline, false);
});

test('erase-again goes no further when an earlier test block cannot be written back', async () => {
  const c = bench();
  // A job that stopped after SET PASSWORD: the drive keeps the password, the test blocks stay.
  await runAtaErase(wrap(c.io, { prepareThenErase: async () => { throw new Error('gone'); } }), { method: METHOD, serial: SERIAL }).catch(() => null);
  for (const rec of c.storage.records.values()) { rec.steps = rec.steps.filter((x) => x.name !== 'erase-unit'); rec.finished = false; }
  assert.notEqual(c.sim.securityState(), 'SEC1', 'fixture: the drive has a password');
  const before = c.sim.erasesStarted();
  const r = await recoverAtaDrive(wrap(c.io, { writeBlocks: async () => { throw new Error('write refused'); } }), { serial: SERIAL, action: 'erase-again', method: METHOD });
  assert.equal(c.sim.erasesStarted(), before);
  assert.match(r.error, /earlier job.*could not be written back/);
});

test('an earlier test block that holds other data now is left alone and the job runs', async () => {
  const b = bench();
  await leftOpen(b);
  const other = Buffer.alloc(4096, 0x5a);
  await b.io.writeBlocks(MIB, other);
  const r = await runAtaErase(wrap(b.io, dropsPassword), { method: METHOD, serial: SERIAL });
  assert.match(r.warnings.join(' '), /holds other data now/);
  assert.equal(b.sim.read(MIB / 512, 8).data.equals(other), true);
});

test('nothing older than a job whose erase may have run is written back', async () => {
  const b = bench();
  await leftOpen(b);
  for (const rec of b.storage.records.values()) rec.steps.push({ name: 'erase-unit', state: 'unknown' });
  const r = await runAtaErase(wrap(b.io, dropsPassword), { method: METHOD, serial: SERIAL });
  assert.match(r.warnings.join(' '), /test block of an earlier job is still on the drive/);
});

test('a test block that no record explains is named', async () => {
  const b = bench();
  await leftOpen(b);
  b.storage.records.clear();
  const r = await runAtaErase(wrap(b.io, dropsPassword), { method: METHOD, serial: SERIAL });
  assert.match(r.warnings.join(' '), /no record here holds what was there before/);
});

test('settle says when an earlier test block cannot be written back, and offers itself again', async () => {
  const b = bench();
  await leftOpen(b);
  const r = await recoverAtaDrive(wrap(b.io, { writeBlocks: async () => { throw new Error('write refused'); } }), { serial: SERIAL, action: 'settle' });
  assert.match(r.warnings.join(' '), /could not be written back: write refused/);
  assert.ok(r.nextActions.includes('settle'));
});
