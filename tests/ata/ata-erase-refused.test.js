// A command the system itself refuses before it reaches the drive, and the text of a frozen drive on a system
// that gives its own note about it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { runAtaErase, recoverAtaDrive, inspectAtaDrive, METHODS, FROZEN_TEXT } from '../../src/ata/ata-erase-flow.js';
import { bench, wrap, SERIAL, METHOD_IDS, SECTORS, LOST } from '../kits/ata-erase-test-kit.js';

const REFUSED = Object.freeze({ ...LOST, refusedBySystem: true });
const security = (method) => METHODS[method].kind === 'security';
// The command the method changes the drive with first: the drive never sees it.
const firstWrite = (method) => (security(method) ? 'security-set-password' : METHODS[method].name);
const refuse = (name, answer = REFUSED) => ({ send: async (send, n, ...rest) => (n === name ? { ...answer } : send(n, ...rest)) });
const intact = (b) => assert.equal(b.data.equals(b.sim.read(0, SECTORS).data), true, 'the data on the drive is as before');

for (const method of METHOD_IDS) {
  test(`${method}: refused by the system with nothing changed ends as refused, the drive as it was`, async () => {
    const b = bench();
    const r = await runAtaErase(wrap(b.io, refuse(firstWrite(method))), { method, serial: SERIAL });
    assert.equal(r.ok, false);
    assert.doesNotMatch(r.error ?? r.result, /UNKNOWN/);
    assert.match(r.result, /rejected.*shows no change/);
    assert.equal(r.commandState, security(method) ? 'not-sent' : 'refused');
    assert.equal(r.markersRestored, true);
    assert.equal(r.diskOffline, false);
    assert.equal(b.host.offline, false);
    assert.equal(r.passwordMayBeSet, false);
    assert.equal(b.storage.passwords.size, 0);
    if (security(method)) assert.equal(r.passwordFile.state, 'removed');
    intact(b);
  });

  test(`${method}: the same answer without the evidence stays unknown`, async () => {
    const b = bench();
    // A test block no longer reads as written when the answer comes.
    const spoil = { send: async (send, n, ...rest) => { if (n !== firstWrite(method)) return send(n, ...rest); await b.io.writeBlocks(1 << 20, Buffer.alloc(4096, 1)); return { ...REFUSED }; } };
    const r = await runAtaErase(wrap(b.io, spoil), { method, serial: SERIAL });
    assert.equal(r.ok, false);
    if (security(method)) { assert.equal(r.passwordFile.state, 'kept'); assert.match(r.result, /not set \(unknown\)/); }
    else assert.match(r.error, /UNKNOWN/);
  });

  test(`${method}: a timeout is not a refusal`, async () => {
    const b = bench();
    const r = await runAtaErase(wrap(b.io, refuse(firstWrite(method), LOST)), { method, serial: SERIAL });
    assert.doesNotMatch(r.result, /rejected/);
  });

  test(`${method}: the power cut at every point of a refused run, then settle: never a success, the data intact`, async () => {
    for (let cut = 1; ; cut++) {
      const b = bench();
      let calls = 0, dead = false;
      const gate = (fn) => (...args) => { if (dead || ++calls === cut) { dead = true; return Promise.reject(new Error('power lost')); } return fn(...args); };
      const io = Object.fromEntries(Object.entries(wrap(b.io, refuse(firstWrite(method)))).map(([k, fn]) => [k, ['limits', 'now', 'passwordFile'].includes(k) ? fn : gate(fn)]));
      const first = await runAtaErase(io, { method, serial: SERIAL }).catch(() => null);
      if (!dead) break;
      b.sim.powerCycle();
      const settled = await recoverAtaDrive(b.io, { serial: SERIAL, action: 'settle' });
      assert.notEqual(first?.ok, true, `cut ${cut}`);
      assert.notEqual(settled.ok, true, `cut ${cut}`);
      // A cut between noting the command and noting its answer leaves it open whether it ran: the test blocks then
      // stay, with their originals saved.
      const open = [...b.storage.records.values()].some((r) => r.steps.some((x) => x.name === 'sanitize' && x.state === 'unknown'));
      if (open) assert.ok(b.storage.originals.size > 0, `cut ${cut}`);
      else { intact(b); assert.equal(b.host.offline, false, `cut ${cut}: ${settled.result}`); }
    }
  });
}

test('ERASE UNIT refused by the system: the password this run set is removed again', async () => {
  const b = bench();
  const unit = { prepareThenErase: async (both, ...args) => { await b.io.send('security-erase-prepare', null, 60); return { prepare: { issued: true, ioctlOk: true, returnComplete: true, status: 0x50, error: 0 }, unit: { ...REFUSED } }; } };
  const r = await runAtaErase(wrap(b.io, unit), { method: 'ata-security-erase', serial: SERIAL });
  assert.equal(r.commandState, 'refused');
  assert.equal(r.passwordFile.state, 'removed');
  assert.equal(r.markersRestored, true);
  assert.equal(b.sim.securityState(), 'SEC1');
  intact(b);
});

test('a rejected UNLOCK or DISABLE is refused only when the security word reads as before', async () => {
  for (const changed of [false, true]) {
    const b = bench();
    await runAtaErase(wrap(b.io, { prepareThenErase: async () => ({ prepare: { ...LOST }, unit: { ...LOST } }) }), { method: 'ata-security-erase', serial: SERIAL });
    let after = false;
    const io = wrap(b.io, {
      send: async () => { after = true; return { ...REFUSED }; },
      // The count-expired bit of word 128 appears after the command.
      identify: async (identify) => { const o = await identify(); if (after && changed) { o.data = Buffer.from(o.data); o.data[256] |= 0x10; o.data[510] = 0; } return o; },
    });
    const r = await recoverAtaDrive(io, { serial: SERIAL, action: 'unlock-disable' });
    assert.ok(r.steps.includes(`disable-password: ${changed ? 'unknown' : 'refused'}`), r.steps.join('; '));
  }
});

const NOTE = 'This system freezes it again.';
const frozenIo = (b) => ({ ...b.io, limits: () => ({ ...b.io.limits(), frozenNote: NOTE }) });

test('a frozen drive: the note of the system replaces the advice, and Read again stays', async () => {
  const b = bench({ security: { frozen: true } });
  const r = await runAtaErase(frozenIo(b), { method: 'ata-security-erase', serial: SERIAL });
  assert.match(r.error, new RegExp(`frozen.*${NOTE}`));
  assert.doesNotMatch(r.error, /sleep/);
  assert.deepEqual(r.nextActions, ['read-again']);
  const read = await inspectAtaDrive(frozenIo(b), { serial: SERIAL });
  assert.match(read.result, new RegExp(NOTE));
  assert.deepEqual(read.nextActions, ['read-again']);
  const plain = await runAtaErase(b.io, { method: 'ata-security-erase', serial: SERIAL });
  assert.equal(plain.error, FROZEN_TEXT);
});
