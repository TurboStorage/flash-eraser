import test from 'node:test';
import assert from 'node:assert/strict';
import { scanPlan, runScan, openReadOnly, devicePathAllowed, latencyMap } from '../../src/scan/surface-scan.js';
import { main } from '../../tools/surface-scan.mjs';

const MiB = 1 << 20;
function fakeHandle({ slowAt = new Set(), badAt = new Set() } = {}, clock = { t: 0 }) {
  return { reads: [], async read(buf, off, len, pos) { this.reads.push(pos); clock.t += slowAt.has(pos) ? 250 : 0.5; if (badAt.has(pos)) throw Object.assign(new Error('io'), { code: 'EIO' }); return { bytesRead: len }; }, async close() {} };
}

test('plans spread samples across the whole drive, or read every chunk', () => {
  const p = scanPlan({ sizeBytes: 100 * MiB, mode: 'sample', samples: 10 });
  assert.equal(p.count, 10); assert.equal(p.offsetOf(0), 0); assert.equal(p.offsetOf(9), 99 * MiB);
  assert.equal(scanPlan({ sizeBytes: 100 * MiB, mode: 'full' }).count, 100);
  assert.throws(() => scanPlan({ sizeBytes: 100, mode: 'full' }), RangeError);
  assert.throws(() => scanPlan({ sizeBytes: 100 * MiB, chunkBytes: 1000 }), RangeError);
});

test('scan records latency buckets, slow spots and errors without writing', async () => {
  const clock = { t: 0 };
  const plan = scanPlan({ sizeBytes: 64 * MiB, mode: 'full', regions: 8 });
  const h = fakeHandle({ slowAt: new Set([10 * MiB]), badAt: new Set([20 * MiB]) }, clock);
  assert.equal(typeof h.write, 'undefined');
  const r = await runScan(h, plan, { now: () => clock.t });
  assert.equal(r.status, 'complete-with-errors'); assert.equal(r.read, 63); assert.equal(r.errors[0].lba, 20 * MiB / 512);
  assert.equal(r.slowest[0].offset, 10 * MiB); assert.equal(r.buckets[4], 1);
  assert.match(latencyMap(r.regions), /#/); assert.match(latencyMap(r.regions), /X/);
});

test('only whole-disk paths open, and the open is read-only', async () => {
  assert.ok(devicePathAllowed('\\\\.\\PhysicalDrive3', 'win32')); assert.ok(!devicePathAllowed('C:\\x', 'win32'));
  assert.ok(devicePathAllowed('/dev/nvme0n1', 'linux')); assert.ok(!devicePathAllowed('/dev/nvme0n1p1', 'linux'));
  let flags; await openReadOnly('/dev/sda', 'linux', async (p, f) => { flags = f; return {}; }); assert.equal(flags, 'r');
  await assert.rejects(openReadOnly('/etc/passwd', 'linux'), RangeError);
});

test('CLI flags an identity change after the scan', async () => {
  const d = { path: '/dev/nvme1n1', model: 'M', serial: 'S', size: 16 * MiB, logicalSector: 512 };
  let n = 0;
  const lines = [];
  await main(['--device', '/dev/nvme1n1', '--samples', '4'], { platform: 'linux', out: l => lines.push(l), deps: { discover: async () => (n++ ? [{ ...d, serial: 'OTHER' }] : [d]), open: async () => fakeHandle() } });
  assert.ok(lines.some(l => /CHANGED OR MISSING/.test(l)));
});
