// Every recovery action through the Windows layer ends as it does through the reference interface. Each starts from
// the same earlier job, cut short by one lost answer, and runs on a new helper.
import test from 'node:test';
import assert from 'node:assert/strict';
import { runAtaErase, recoverAtaDrive, forgetAtaPassword } from '../../src/ata/ata-erase-flow.js';
import { bench, wrap, SERIAL, LOST } from '../kits/ata-erase-test-kit.js';
import { rig, skip } from '../kits/win-ata-test-kit.js';
import { normalized } from '../../src/windows/win-ata-compare.js';

const METHOD = 'ata-security-erase';
// ERASE UNIT never reaches the drive: the password stays set and saved.
const eraseLost = { prepareThenErase: async () => ({ prepare: { ...LOST }, unit: { ...LOST } }) };
// SET PASSWORD runs but its answer is lost: the password is removed again and its file is kept.
const setAnswerLost = { send: async (send, name, ...rest) => { const o = await send(name, ...rest); return name === 'security-set-password' ? { ...LOST } : o; } };

for (const [action, cut, act] of [
  ['settle', eraseLost, (io) => recoverAtaDrive(io, { serial: SERIAL, action: 'settle' })],
  ['unlock-disable', eraseLost, (io) => recoverAtaDrive(io, { serial: SERIAL, action: 'unlock-disable' })],
  ['erase-again', eraseLost, (io) => recoverAtaDrive(io, { serial: SERIAL, action: 'erase-again', method: METHOD })],
  ['forget', setAnswerLost, async (io) => forgetAtaPassword(io, { serial: SERIAL, jobId: (await io.listRecords(SERIAL)).at(-1).jobId })],
]) {
  test(`${action} after a job that was cut short`, { skip, timeout: 120000 }, async () => {
    const ref = bench();
    await runAtaErase(wrap(ref.io, cut), { method: METHOD, serial: SERIAL });
    const expected = await act(ref.io);
    const b = bench();
    const r = rig({ sim: b.sim });
    try {
      const first = await r.open();
      await runAtaErase(wrap(first.io, cut), { method: METHOD, serial: SERIAL });
      await first.session.close();
      const next = await r.open();
      const got = await act(next.io);
      await next.session.close();
      assert.deepEqual(normalized(got), normalized(expected));
      assert.equal(b.sim.securityState(), ref.sim.securityState());
      if (action === 'forget') assert.equal(got.removed, true);
    } finally { r.done(); }
  });
}
