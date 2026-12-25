import test from 'node:test';
import assert from 'node:assert/strict';
import { runAtaErase, inspectAtaDrive } from '../../src/ata/ata-erase-flow.js';
import { bench, SERIAL, METHOD_IDS } from '../kits/ata-erase-test-kit.js';
import { rig, skip } from '../kits/win-ata-test-kit.js';
import { normalized } from '../../src/windows/win-ata-compare.js';

for (const method of METHOD_IDS) {
  test(`${method}: the Windows layer ends as the reference interface does`, { skip }, async () => {
    const ref = bench();
    const expected = await runAtaErase(ref.io, { method, serial: SERIAL });
    assert.equal(expected.ok, true);
    const b = bench();
    const r = rig({ sim: b.sim });
    try {
      const { io, session } = await r.open();
      const got = await runAtaErase(io, { method, serial: SERIAL });
      await session.close();
      assert.deepEqual(normalized(got), normalized(expected));
      assert.equal(b.sim.erasesStarted(), ref.sim.erasesStarted());
      assert.equal(r.host.offline, false);
    } finally { r.done(); }
  });
}

test('inspect reads only and ends as the reference interface does', { skip }, async () => {
  const ref = bench();
  const expected = await inspectAtaDrive(ref.io, { serial: SERIAL });
  const b = bench();
  const r = rig({ sim: b.sim });
  try {
    const { io, session } = await r.open();
    assert.deepEqual(normalized(await inspectAtaDrive(io, { serial: SERIAL })), normalized(expected));
    await session.close();
    assert.equal(r.drive.log.some((c) => 'write' in c || 'prep' in c), false);
    assert.deepEqual([...new Set(r.drive.log.map((c) => c.regs?.command))].sort(), [0xec, 0xb4].sort());
  } finally { r.done(); }
});
