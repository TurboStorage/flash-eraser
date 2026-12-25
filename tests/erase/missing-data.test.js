// A check never passes on data that was not read: a short read, an empty list of samples or a scan that ended early.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { judge, readSamples, verdict } from '../../src/erase/erase-exec.js';
import { analyzeCapacity } from '../../src/erase/capacity-check.js';
import { readBackPassed } from '../../src/erase/read-back.js';
import { readBackOf } from '../../src/erase/assurance.js';
import { withVerify } from '../../src/windows/win-verify.js';
import { withCapacity } from '../../src/windows/win-overwrite.js';
import { summarizeScan } from '../../src/scan/media-scan.js';
import { runLinuxScanDirect } from '../../src/linux/linux-scan.js';
import { runAtaErase } from '../../src/ata/ata-erase-flow.js';
import { runSasSanitize } from '../../src/scsi/scsi-sanitize-flow.js';
import { ScsiSim, createSimIo, simStorage } from '../../simulator/scsi-sim.js';
import { bench, wrap, SERIAL, ABORT } from '../kits/ata-erase-test-kit.js';

const state = { device: { path: '/dev/nvme0n1' }, format: { lbaBytes: 512 }, ns: { sizeBlocks: 1_000_000 } };

test('NVMe on Linux: a read shorter than one block is an error, not a block of zeros', async () => {
  for (const bytes of [0, 100, 511]) await assert.rejects(readSamples(state, async () => Buffer.alloc(bytes)), new RegExp(`short read at LBA \\d+ \\(${bytes} of 512 bytes\\)`));
  await assert.rejects(readSamples(state, async () => undefined), /short read/);
  assert.ok((await readSamples(state, async () => Buffer.alloc(526))).every((s) => s.data.length === 512));
});

test('NVMe on Linux: an empty block shows nothing, and no samples give no result', () => {
  const [s] = judge('SER', [{ lba: 5, data: Buffer.alloc(0) }], 0);
  assert.deepEqual([s.zero, s.erasedPattern, s.marker], [false, false, false]);
  assert.match(verdict([], [], 0), /^not checked/);
  assert.match(verdict([], [], null), /^not checked/);
});

test('the shared rule: every planned sample must have been read', () => {
  const good = { markersLeft: 0, signatures: [], samples: 67, samplesOff: 0, dataSurvived: 0, error: null };
  assert.equal(readBackPassed(good, 67), true);
  assert.equal(readBackPassed({ ...good, samples: 66 }, 67), false);
  assert.equal(readBackPassed({ ...good, samples: 0 }, 0), false, 'nothing planned is nothing checked');
  assert.equal(readBackPassed(good), false, 'no plan is nothing checked');
  for (const over of [{ markersLeft: 1 }, { signatures: ['x'] }, { samplesOff: 1 }, { dataSurvived: 1 }, { error: 'x' }, { markersLeft: undefined }, { signatures: undefined }, { samplesOff: undefined }]) assert.equal(readBackPassed({ ...good, ...over }, 67), false, JSON.stringify(over));
});

test('Windows: a check that reports a pass without samples is not a pass, in the result and in the certificate', () => {
  for (const samples of [0, undefined, null]) {
    const verify = { passed: true, expect: 'zeros', samples, markersLeft: 0, signatures: [], samplesOff: 0 };
    const r = withVerify({ ok: true, sent: true, verify });
    assert.equal(r.ok, false); assert.equal(r.verified, null); assert.match(r.error, /not checked/);
    assert.equal(readBackOf('sanitize', { verify }).passed, false);
  }
});

test('capacity check: nothing scanned or an unknown amount is no verdict; a write or read failure keeps its own', () => {
  const none = { mismatchBlocks: 0, cellMismatch: [], samples: [] };
  assert.equal(analyzeCapacity({ ...none, size: 1 << 30, length: 0, bytesScanned: 0 }).verdict, 'incomplete');
  assert.equal(analyzeCapacity({ ...none, size: 1 << 30 }).verdict, 'incomplete');
  assert.equal(analyzeCapacity({ ...none, size: 1 << 30, bytesScanned: 1 << 30 }).verdict, 'ok');
  assert.equal(analyzeCapacity({ ...none, size: 1 << 30, length: 0, bytesScanned: 0, writeFailedAt: 0 }).verdict, 'missing');
  assert.equal(analyzeCapacity({ ...none, size: 1 << 30, bytesScanned: 4096, firstUnreadable: 4096, stopReason: 'too many unreadable chunks' }).verdict, 'missing');
  const scan = { length: 1 << 20, MismatchBlocks: 0, FirstMismatches: [], CellMismatch: [], BytesRead: 1 << 20 };
  assert.equal(withCapacity({ size: 1 << 20, ok: true, capacityScan: scan }).ok, true);
  assert.equal(withCapacity({ size: 1 << 20, capacityScan: scan }).ok, false, 'a script that never said ok');
});

test('media scan: stopped, cut short or empty is not a passed scan', () => {
  const full = { ok: true, expect: 'zeros', length: 8 << 20, BytesRead: 8 << 20, Seconds: 1, ChunksRead: 2, ChunksPlanned: 2, ZeroBlocks: 2048, FfBlocks: 0, DataBlocks: 0, MismatchBlocks: 0, UnreadableSectors: 0, Buckets: [2, 0, 0, 0, 0, 0], Stopped: false };
  assert.equal(summarizeScan(full).ok, true);
  const half = { ...full, BytesRead: 4 << 20, ChunksRead: 1 };
  assert.equal(summarizeScan({ ...half, Stopped: true }).ok, false); assert.match(summarizeScan({ ...half, Stopped: true }).result, /stopped/);
  assert.match(summarizeScan({ ...half, Stopped: true, StopReason: 'time budget reached' }).result, /time budget reached/);
  assert.equal(summarizeScan(half).ok, false); assert.match(summarizeScan(half).result, /ended early/);
  assert.equal(summarizeScan({ ...full, length: 0, BytesRead: 0, ChunksRead: 0, ChunksPlanned: 0 }).ok, false);
  for (const gone of ['BytesRead', 'length', 'UnreadableSectors', 'MismatchBlocks']) assert.equal(summarizeScan({ ...full, [gone]: undefined }).ok, false, gone);
  // Sampled: the last chunk may be a partial one, so the chunks are counted.
  assert.equal(summarizeScan({ ...full, Sampled: true, length: 80 << 20, BytesRead: (8 << 20) - 4096 }).ok, true);
  assert.equal(summarizeScan({ ...full, Sampled: true, length: 80 << 20, ChunksRead: 1 }).ok, false);
});

const chunk = (i, len = 4 << 20) => `${JSON.stringify({ kind: 'chunk', offset: i * (4 << 20), len, latencyUs: 100, error: null, zeroBlocks: len / 4096, ffBlocks: 0, dataBlocks: 0, mismatchBlocks: 0, mismatchOffsets: [], badSectors: [], sha256: '11'.repeat(32) })}\n`;
const end = (data = {}) => `${JSON.stringify({ schemaVersion: 1, ok: true, data: { directIo: true, stopped: false, stopReason: null, ...data } })}\n`;
async function helper(lines, opts = {}) {
  const stdout = new PassThrough(), child = Object.assign(new EventEmitter(), { stdout, kill() {} });
  const p = runLinuxScanDirect(child, { size: 8 << 20, sector: 512 }, { expect: 'zeros', ...opts });
  for (const l of lines) stdout.write(l);
  stdout.end(); child.emit('exit', 0);
  stdout.on('close', () => child.emit('close', 0));
  return p;
}
test('Linux scan helper: an end without a result, or with chunks missing, is a scan that did not finish', async () => {
  const good = await helper([chunk(0), chunk(1), end()]);
  assert.equal(good.ok, true); assert.equal(summarizeScan(good).ok, true); assert.ok(good.Sha256);
  for (const [name, lines] of Object.entries({ 'no output': [], 'no result line': [chunk(0), chunk(1)], 'a chunk missing': [chunk(0), end()], 'stopped by itself': [chunk(0), end({ stopped: true })] })) {
    const r = await helper(lines);
    assert.equal(r.ok, false, name); assert.ok(r.error, name); assert.equal(summarizeScan(r).ok, false, name);
  }
  const bounded = await helper([chunk(0), end({ stopped: true, stopReason: 'too many unreadable chunks' })]);
  assert.equal(bounded.error, undefined, 'a stop with a reason stays a result for the capacity check'); assert.equal(summarizeScan(bounded).ok, false);
});

for (const [name, cut] of [['empty', () => Buffer.alloc(0)], ['short', (b) => b.subarray(0, 512)]]) {
  test(`SATA: ${name} reads after the erase are no read-back`, async () => {
    const b = bench();
    const io = wrap(b.io, { readBlocks: async (real, ...a) => (b.sim.erasesStarted() ? cut(await real(...a)) : real(...a)) });
    const r = await runAtaErase(io, { method: 'ata-security-erase', serial: SERIAL });
    assert.equal(b.sim.erasesStarted(), 1); assert.equal(r.ok, false); assert.equal(r.verify.passed, false); assert.match(r.verify.error, /short read/);
  });

  test(`SATA: with ${name} reads nothing is written back over the drive`, async () => {
    const b = bench(); let refused = false, wrote = 0;
    const io = wrap(b.io, {
      send: async (real, what, ...a) => { if (what === 'security-set-password') { refused = true; return ABORT; } return real(what, ...a); },
      readBlocks: async (real, ...a) => (refused ? cut(await real(...a)) : real(...a)),
      writeBlocks: async (real, ...a) => { if (refused) wrote++; return real(...a); },
    });
    const r = await runAtaErase(io, { method: 'ata-security-erase', serial: SERIAL });
    assert.equal(refused, true); assert.equal(wrote, 0); assert.match(r.restoreError, /short read/);
  });
}

const TAIL = 8192 * 512 - 4096;
for (const at of [0, 3584]) {
  test(`SATA: a backup GPT at byte ${at} of the last 4 KiB is found after the erase`, async () => {
    const b = bench();
    const io = wrap(b.io, { readBlocks: async (real, offset, n) => { const d = Buffer.from(await real(offset, n)); if (b.sim.erasesStarted() && offset === TAIL) d.write('EFI PART', at, 'latin1'); return d; } });
    const r = await runAtaErase(io, { method: 'ata-security-erase', serial: SERIAL });
    assert.equal(r.ok, false); assert.deepEqual(r.verify.signatures, ['backup GPT header at the end of the disk']);
  });
}

test('SATA: blocks not readable before the erase are counted and named in the certificate', async () => {
  const b = bench(); let marked = 0;
  const io = wrap(b.io, { readBlocks: async (real, offset, n) => { if (!b.sim.erasesStarted() && offset === TAIL && marked++ === 0) throw new Error('unreadable'); return real(offset, n); } });
  const r = await runAtaErase(io, { method: 'ata-security-erase', serial: SERIAL });
  assert.equal(r.ok, true, r.error); assert.equal(r.verify.dataUnread, 1);
  assert.match(readBackOf('ata', { verify: r.verify }).detail, /1 block picked before the erase could not be read then, so it was not compared/);
});

function sasBench() {
  const sim = new ScsiSim({}), host = { offline: false }, clock = { ms: 0 }, real = createSimIo({ sim, storage: simStorage(), host, clock });
  return { sim, real, run: (readBlocks) => runSasSanitize({ ...real, readBlocks }, { method: 'scsi-sanitize-block', serial: 'SIMSAS0001' }).then((r) => r.report) };
}
test('SAS: a backup GPT at the last block, and blocks not readable before the erase', async () => {
  const last = 32768 - 1, a = sasBench();
  const gpt = await a.run(async (lba, count) => { const r = await a.real.readBlocks(lba, count); if (!a.sim.completed || lba !== last) return r; const data = Buffer.from(r.data); data.write('EFI PART', 0, 'latin1'); return { ...r, data }; });
  assert.equal(gpt.ok, false); assert.deepEqual(gpt.verify.signatures, ['backup GPT header at the end of the disk']);
  const b = sasBench();
  const unread = await b.run(async (lba, count) => { const r = await b.real.readBlocks(lba, count); return !b.sim.completed && lba === last ? { ...r, data: r.data.subarray(0, 100) } : r; });
  assert.equal(unread.ok, true, unread.error); assert.equal(unread.verify.dataUnread, 1);
});
