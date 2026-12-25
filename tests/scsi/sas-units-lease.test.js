// The other logical units of a SAS drive, with their own serial numbers, while a job that reaches them runs through the
// server. Simulated drives only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiskLeases } from '../../src/server/server.js';
import { wiringBench, openWindow } from '../kits/drive-wiring-test-kit.js';

const BLOCK = 'scsi-sanitize-block';
const gate = () => { let open; const done = new Promise((r) => { open = r; }); return { done, open }; };
const KINDS = {
  sas: { listed: { name: 'sdc', serial: 'UNITB', designator: '5000c500000000b2', unit: '0:0:0:1' }, path: '/dev/sdc' },
  'sas-win': { listed: { number: 4, serial: 'UNITB', uniqueId: '5000C500000000B2', unit: { target: '0:0:1', lun: 1 } }, path: '\\\\.\\PhysicalDrive4' },
};

async function setup(t, kind, over = {}) {
  const b = wiringBench(t, kind, { mlu: 2 }, { server: over.server });
  const { listed, path } = KINDS[kind];
  b.bench.state.others = [listed];
  const unit = { id: kind === 'sas' ? path : 'disk-4', path, model: 'OTHER UNIT', serial: 'UNITB', reportedUniqueId: '5000C500000000B2', size: 1e12, bus: 'sas', volumes: [], system: false, boot: false };
  b.state.others.push(unit);
  const w = await openWindow(t, b.make());
  const start = async () => {
    const { plan, ...shown } = await w.look();
    const units = plan.methods.find((m) => m.method === BLOCK).otherUnits;
    return w.send('/api/erase', 'erase', { body: { ...shown, method: BLOCK, confirm: 'ERASE', expected: { ...shown.expected, otherUnits: units } } });
  };
  // What a program can ask of the other unit.
  const ask = async () => {
    const { snapshotId: snapshot } = await w.list();
    const expected = { model: unit.model, serial: unit.serial, uniqueId: unit.reportedUniqueId, size: unit.size, path };
    return {
      overwrite: await w.send('/api/erase', 'erase', { body: { snapshot, device: unit.id, method: 'overwrite', confirm: 'ERASE', expected } }),
      second: await w.send('/api/erase', 'erase', { body: { snapshot, device: unit.id, method: BLOCK, confirm: 'ERASE', expected } }),
      scan: await w.send('/api/scan', 'scan', { body: { snapshot, device: unit.id, mode: 'fingerprint' } }),
      prepare: await w.send('/api/drive/action', 'drive', { body: { snapshot, device: unit.id, action: 'prepare' } }),
      read: await w.send(`/api/ata?device=${encodeURIComponent(unit.id)}&snapshot=${snapshot}`, 'ata'),
    };
  };
  return { b, w, start, ask, unit };
}
const taken = (answers) => Object.entries(answers).filter(([, r]) => r.status === 409 && /Another operation \(erase\)|erase is running/.test(r.json?.error)).map(([k]) => k);
const ALL = ['overwrite', 'second', 'scan', 'prepare', 'read'];

for (const kind of Object.keys(KINDS)) {
  const skip = kind === 'sas-win' && process.platform !== 'win32';
  for (const ending of ['ends', 'throws']) {
    test(`${kind}: nothing reaches the other unit while the erase runs, and it is free when the job ${ending}`, { skip }, async (t) => {
      const held = gate();
      let reads = 0;
      const { w, start, ask, b } = await setup(t, kind, { server: ({ executors }) => ({ eraseExecutors: { scsi: async (r) => {
        await held.done;
        if (ending === 'throws') throw new Error('the layer failed');
        return executors.scsi(r);
      } } }) });
      const job = await start();
      assert.equal(job.status, 202, job.text);
      reads = b.calls.reads;
      assert.deepEqual(taken(await ask()), ALL);
      assert.equal(b.calls.reads, reads, 'the unit was not read');
      held.open();
      await w.finish(job.json.jobId);
      const after = await ask().catch((e) => e);
      assert.deepEqual(taken(after), []);
    });
  }

  test(`${kind}: a scan already running on the other unit keeps the erase from starting`, { skip }, async (t) => {
    const scanning = gate();
    const { start, ask, b } = await setup(t, kind, { server: () => ({ scanRunner: async () => { await scanning.done; return { ok: false, error: 'stopped' }; } }) });
    const { scan } = await ask();
    assert.equal(scan.status, 202, scan.text);
    const job = await start();
    assert.equal(job.status, 409, job.text);
    assert.match(job.json.error, /Another operation \(scan\) is already running on another logical unit of this drive/);
    assert.deepEqual(b.bench.changes(), []);
    scanning.open();
  });
}

test('a lease takes in another disk, holds both and lets both go', () => {
  const leases = createDiskLeases(), a = { id: 'a', serial: 'A' }, b = { id: 'b', serial: 'B' };
  const lease = leases.acquire(a, 'erase');
  lease.quiet = true;
  assert.equal(lease.extend(b), lease);
  assert.ok(leases.quiet(b));
  assert.match(leases.acquire(b, 'scan').error, /erase/);
  assert.equal(lease.extend({ id: 'b2', serial: 'A' }), lease, 'a disk that shares an identifier with the job is part of it');
  lease.release();
  assert.ok(!leases.quiet(b) && !leases.acquire(b, 'scan').error);
  const other = leases.acquire({ id: 'c' }, 'erase');
  assert.equal(other.extend(b).holder, 'scan');
});
