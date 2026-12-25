// Capacity check on Linux: write failures, short writes, bounded scans, and the real scan engine
// (linux-scan.js, no stub) on image files that behave like fake drives.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, open, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { overwriteLinux, capacityCheckLinux, patternAt } from '../../src/linux/linux-overwrite.js';
import { driveIdentity } from '../../src/erase/erase-confirm.js';

const disk = (size) => ({ path: '/dev/sdy', serial: 'CAP1', kernelDeviceNumber: '259:1', model: 'M', size, volumes: [], topology: { holders: [] } });

test('a drive that fails writes past its real size gets a capacity verdict, placed to within 64 MiB', async () => {
  const size = 256 << 20, real = 100 << 20, mem = Buffer.alloc(size); let pending = false;
  const fh = {
    stat: async () => ({ rdev: 0x10301n }),
    write: async (b, o, n, pos) => { if (pos >= real) pending = true; else b.copy(mem, pos, o, o + n); return { bytesWritten: n }; },
    sync: async () => { if (pending) { const e = new Error('EIO'); e.code = 'EIO'; throw e; } },
    read: async (b, o, n, pos) => { mem.copy(b, o, pos, pos + n); return { bytesRead: n }; }, close: async () => {},
  };
  const scans = [], flushes = [];
  const scan = async (t, opts) => { scans.push(opts); return { length: opts.length, MismatchBlocks: 0, FirstMismatches: [], CellMismatch: [0], UnreadableSectors: 0, UnreadableChunks: 0, FirstUnreadable: -1, StopReason: null, Seconds: 0, BytesRead: opts.length }; };
  const r = await overwriteLinux('CAP1', { execute: true, confirm: 'ERASE', expected: driveIdentity(disk(size)), verify: 'capacity', deps: { discover: async () => [disk(size)], open: async () => fh, exec: async (...a) => { flushes.push(a); return {}; }, isRoot: () => true, seed: 9n, scan } });
  assert.equal(r.ok, false); assert.equal(r.capacity.verdict, 'missing');
  assert.equal(r.writeFailedAt, 64 << 20, 'the last clean fsync before the failure'); assert.equal(r.capacity.realCapacityEstimate, 64 << 20);
  assert.equal(scans[0].length, 64 << 20, 'only the written part is scanned'); assert.equal(scans[0].noBisect, true); assert.equal(scans[0].maxBadChunks, 64); assert.ok(scans[0].timeBudgetSeconds >= 3600);
  assert.ok(flushes.length >= 2, 'cache dropped after the write and again before the sample reads');
  assert.match(r.steps.join('\n'), /writes failed after 67108864 bytes \(EIO\)/);
});

test('outside the capacity check a write failure still ends the run with an error; short writes continue', async () => {
  const size = 8 << 20, mem = Buffer.alloc(size);
  const fh = { stat: async () => ({ rdev: 0x10301n }), write: async (b, o, n, pos) => { const k = Math.min(n, 4096); b.copy(mem, pos, o, o + k); return { bytesWritten: k }; }, sync: async () => {}, read: async (b, o, n, pos) => { mem.copy(b, o, pos, pos + n); return { bytesRead: n }; }, close: async () => {} };
  const deps = { discover: async () => [disk(size)], open: async () => fh, exec: async () => ({}), isRoot: () => true, seed: 4n };
  const r = await overwriteLinux('CAP1', { execute: true, confirm: 'ERASE', expected: driveIdentity(disk(size)), verify: 'full', deps });
  assert.equal(r.ok, true, r.error); assert.ok(mem.equals(patternAt(4n, 0, size)), 'every byte written despite 4 KiB short writes');
  const bad = { ...fh, sync: async () => { throw Object.assign(new Error('EIO'), { code: 'EIO' }); } };
  const r2 = await overwriteLinux('CAP1', { execute: true, confirm: 'ERASE', expected: driveIdentity(disk(size)), deps: { ...deps, open: async () => bad } });
  assert.equal(r2.ok, false); assert.match(r2.error, /EIO/);
});

test('a scan stopped by read errors is a verdict; a scan stopped by the user is not', async () => {
  const fh = { read: async (b) => ({ bytesRead: 4096 }) };
  const stopped = await capacityCheckLinux('/dev/sdy', { fh, size: 1 << 30, seed: 1n, scan: async (t, o) => ({ length: o.length, MismatchBlocks: 65536, FirstMismatches: [1 << 28], CellMismatch: [0, 1], UnreadableSectors: 1 << 19, UnreadableChunks: 64, FirstUnreadable: 1 << 28, StopReason: 'too many unreadable chunks', Stopped: true, Seconds: 1, BytesRead: (1 << 28) + (64 << 22) }) });
  assert.equal(stopped.verdict, 'missing'); assert.equal(stopped.realCapacityEstimate, 1 << 28); assert.match(stopped.summary, /reads fail from about byte 268435456/);
  const user = await capacityCheckLinux('/dev/sdy', { fh, size: 1 << 30, seed: 1n, scan: async (t, o) => ({ length: o.length, Stopped: true, StopReason: null, Seconds: 1 }) });
  assert.equal(user.verdict, 'incomplete');
});

// Real engine on image files: the scan workers read the file; the sample reads go through a file handle.
async function image(dir, name, size, readOf) {
  const p = path.join(dir, name), fh = await open(p, 'w+'), C = 4 << 20;
  for (let a = 0; a < size; a += C) {
    const n = Math.min(C, size - a), out = Buffer.alloc(n);
    for (let b = 0; b < n; b += 4096) { const v = readOf((a + b) / 4096); if (typeof v === 'number') patternAt(77n, v * 4096, 4096).copy(out, b); else if (v === 'junk') out.fill(0x5a, b, b + 4096); }
    await fh.write(out, 0, n, a);
  }
  await fh.close(); return p;
}
test('real scan engine on image files: honest ok, a 16 MiB wrap of a 64 MiB drive, writes lost past 24 MiB', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'fe-cap-')), size = 64 << 20, N = size / 4096, R = (16 << 20) / 4096;
  try {
    const check = async (p) => { const fh = await open(p, 'r'); try { return await capacityCheckLinux(p, { fh, size, seed: 77n }); } finally { await fh.close(); } };
    assert.equal((await check(await image(dir, 'ok.img', size, (a) => a))).verdict, 'ok');
    const last = (m) => { let a = m; while (a + R < N) a += R; return a; };
    const w = await check(await image(dir, 'wrap.img', size, (a) => last(a % R)));
    assert.equal(w.verdict, 'wrapped'); assert.equal(w.realCapacityEstimate, 16 << 20); assert.equal(w.bytesScanned, size);
    const lost = await check(await image(dir, 'lost.img', size, (a) => (a < (24 << 20) / 4096 ? a : 'junk')));
    assert.equal(lost.verdict, 'missing'); assert.equal(lost.realCapacityEstimate, 24 << 20);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
