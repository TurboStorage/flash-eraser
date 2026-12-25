import test from 'node:test';
import assert from 'node:assert/strict';
import { splitmix64, unsplitmix64, sourceBlock, sourceWord, classifyBlock, analyzeCapacity, samplePlan } from '../../src/erase/capacity-check.js';
import { fillStreamWords, streamMismatches } from '../../src/erase/overwrite-stream.js';
import { sectorWrapImage } from '../kits/capacity-fixtures.js';
import { splitmix64 as winSplitmix64 } from '../../src/windows/win-overwrite.js';
import { streamBlock } from '../../src/erase/overwrite-stream.js';

test('splitmix64 matches the Windows reference and unsplitmix64 inverts it', () => {
  for (const x of [0n, 1n, 511n, 0x0123456789abcdefn, (1n << 64n) - 1n, 0x9e3779b97f4a7c15n]) {
    assert.equal(splitmix64(x), winSplitmix64(x));
    assert.equal(unsplitmix64(splitmix64(x)), x);
  }
  let x = 12345n; for (let i = 0; i < 2000; i++) { x = splitmix64(x); assert.equal(splitmix64(unsplitmix64(x)), x); }
});

test('sourceBlock: a stream block names its own index; wrong seed, zeros and one changed byte give null', () => {
  const seed = 0xfeedfacecafebeefn;
  for (const b of [0, 1, 511, 512, 1000003, 488378646]) assert.equal(sourceBlock(seed, streamBlock(seed, b)), b);
  assert.equal(sourceBlock(seed + 1n, streamBlock(seed, 7)), null);
  assert.equal(sourceBlock(seed, Buffer.alloc(4096)), null);
  const one = streamBlock(seed, 9); one[4000] ^= 1; assert.equal(sourceBlock(seed, one), null, 'whole block checked, not just word 0');
});

test('classifyBlock: ok, alias with source, zeros, ones, other', () => {
  const s = 5n;
  assert.deepEqual(classifyBlock(s, 10, streamBlock(s, 10)), { cls: 'ok' });
  assert.deepEqual(classifyBlock(s, 10, streamBlock(s, 266)), { cls: 'alias', fromByte: 266 * 4096 });
  assert.deepEqual(classifyBlock(s, 10, Buffer.alloc(4096)), { cls: 'zeros' });
  assert.deepEqual(classifyBlock(s, 10, Buffer.alloc(4096, 0xff)), { cls: 'ones' });
  assert.deepEqual(classifyBlock(s, 10, Buffer.alloc(4096, 0x42)), { cls: 'other' });
});

test('analyzeCapacity: honest drive is ok', () => {
  const r = analyzeCapacity({ size: 1 << 30, mismatchBlocks: 0, cellMismatch: new Array(64).fill(0), bytesScanned: 1 << 30 });
  assert.equal(r.verdict, 'ok'); assert.equal(r.ok, true); assert.equal(r.goodBytes, 1 << 30); assert.deepEqual(r.ranges, []);
});

test('analyzeCapacity: the last, shorter block counts as a block', () => {
  const length = 64 * 1048576 + 1536, scan = (mismatchBlocks, firstMismatch = null) => analyzeCapacity({ size: length, mismatchBlocks, firstMismatch, cellMismatch: [mismatchBlocks], bytesScanned: length });
  const r = scan(0);
  assert.equal(r.ok, true); assert.equal(r.blocks, 16385); assert.equal(r.goodBytes, length);
  assert.match(r.summary, /^all 16385 blocks \(67110400 bytes\)/);
  const bad = scan(1, 64 * 1048576);
  assert.equal(bad.ok, false); assert.equal(bad.goodBytes, 64 * 1048576); assert.match(bad.summary, /^1 of 16385 blocks/);
});

// Drive models after a full stream write (f3's taxonomy plus misdirection), N blocks. readOf(a) says
// what block a reads back: a number = the stream block it holds, or 'zeros' | 'junk' | 'stale' | 'unreadable'.
// The scan totals and the sample are computed the way the real code computes them (samplePlan, then a
// class per sampled block), so the verdicts below are what a run would report.
const N = 40000;
function run(readOf, { cells = 2048 } = {}) {
  const length = N * 4096, cellMismatch = new Array(cells).fill(0), first = [];
  let mm = 0;
  for (let a = 0; a < N; a++) { if (readOf(a) === a) continue; mm++; if (first.length < 50) first.push(a * 4096); cellMismatch[Math.min(cells - 1, Math.floor((a * 4096 * cells) / length))]++; }
  const offs = samplePlan({ length, firstMismatches: first, cellMismatch });
  const samples = offs.map((o) => { const v = readOf(o / 4096); return { offset: o, ...(v === o / 4096 ? { cls: 'ok' } : typeof v === 'number' ? { cls: 'alias', fromByte: v * 4096 } : { cls: { zeros: 'zeros', junk: 'other', stale: 'other', unreadable: 'unreadable' }[v] }) }; });
  return analyzeCapacity({ size: length, mismatchBlocks: mm, firstMismatch: first[0] ?? null, cellMismatch, samples, bytesScanned: length });
}
const lastWriter = (m, M) => { let a = m; while (a + M < N) a += M; return a; }; // highest address with this residue
const R = 10000, M = 16384;

test('verdicts by shape: limbo, chain and wraparound fakes give the real capacity', () => {
  const limboZeros = run((a) => (a < R ? a : 'zeros'));
  assert.equal(limboZeros.verdict, 'missing'); assert.equal(limboZeros.realCapacityEstimate, R * 4096);
  const limboJunk = run((a) => (a < R ? a : 'junk'));
  assert.equal(limboJunk.verdict, 'missing', 'junk in the lost tail is still lost capacity'); assert.equal(limboJunk.realCapacityEstimate, R * 4096);
  const staleTail = run((a) => (a < R ? a : 'stale'));
  assert.equal(staleTail.verdict, 'missing'); assert.equal(staleTail.realCapacityEstimate, R * 4096);
  const chain = run((a) => { const m = a % M; return m < R ? lastWriter(m, M) : 'junk'; });
  assert.equal(chain.verdict, 'wrapped'); assert.equal(chain.realCapacityEstimate, R * 4096); assert.equal(chain.wrapPeriodBytes, M * 4096);
  const wrap = run((a) => lastWriter(a % R, R));
  assert.equal(wrap.verdict, 'wrapped'); assert.equal(wrap.realCapacityEstimate, R * 4096); assert.equal(wrap.wrapPeriodBytes, R * 4096);
  const wrapReadsZero = run((a) => (a < R ? lastWriter(a, R) : 'zeros'));
  assert.equal(wrapReadsZero.verdict, 'wrapped'); assert.ok(Math.abs(wrapReadsZero.realCapacityEstimate - R * 4096) <= 20 * 4096, 'no block reads right: the aliased region (to one map cell) is the capacity');
  const errorsPastR = run((a) => (a < R ? a : 'unreadable'));
  assert.equal(errorsPastR.verdict, 'missing'); assert.equal(errorsPastR.realCapacityEstimate, R * 4096);
});

test('verdicts by shape: honest drives with a few bad blocks never get a fake-capacity estimate', () => {
  for (const [x, y] of [[3, 39990], [1000, 20000], [100, 100 + N - 1 - 100]]) {
    const swapped = run((a) => (a === x ? y : a === y ? x : a));
    assert.equal(swapped.verdict, 'misdirected', `swap ${x}/${y}`); assert.equal(swapped.realCapacityEstimate, null);
    assert.ok(swapped.misdirected.some((m) => m.at === x * 4096 && m.holdsDataFor === y * 4096));
  }
  const oneBlank = run((a) => (a === 777 ? 'zeros' : a));
  assert.equal(oneBlank.verdict, 'corrupt'); assert.equal(oneBlank.realCapacityEstimate, null);
  const junk = run((a) => (a >= 12800 && a < 13056 ? 'junk' : a));
  assert.equal(junk.verdict, 'corrupt'); assert.equal(junk.mismatchBlocks, 256);
  const lastBlockBlank = run((a) => (a === N - 1 ? 'zeros' : a));
  assert.equal(lastBlockBlank.verdict, 'missing', 'a bad final block is a (tiny) lost tail'); assert.equal(lastBlockBlank.realCapacityEstimate, (N - 1) * 4096);
  const cachedWrap = run((a) => (a % 80 === 0 ? a : lastWriter(a % R, R))); // a drive cache keeps 1 in 80 blocks right
  assert.equal(cachedWrap.verdict, 'wrapped');
});

test('bounded scans and failed writes: reads or writes failing from a point are missing capacity; a short scan is no verdict', () => {
  const stop = analyzeCapacity({ size: 1 << 30, mismatchBlocks: 100, firstMismatch: 0, cellMismatch: [1], samples: [], bytesScanned: 1 << 28, firstUnreadable: 1 << 27, unreadableChunks: 64, stopReason: 'too many unreadable chunks' });
  assert.equal(stop.verdict, 'missing'); assert.equal(stop.realCapacityEstimate, 1 << 27); assert.match(stop.summary, /reads fail from about byte 134217728/);
  const wf = analyzeCapacity({ size: 1 << 30, length: 1 << 26, mismatchBlocks: 0, cellMismatch: [0], samples: [], writeFailedAt: 1 << 26 });
  assert.equal(wf.verdict, 'missing'); assert.equal(wf.realCapacityEstimate, 1 << 26); assert.match(wf.summary, /writes fail from about byte 67108864/);
  const short = analyzeCapacity({ size: 1 << 30, mismatchBlocks: 0, cellMismatch: [0], samples: [], bytesScanned: 1 << 20 });
  assert.equal(short.verdict, 'incomplete'); assert.equal(short.ok, false, '"ok" needs every byte read');
});

test('samplePlan: first mismatches plus evenly spaced blocks in mismatching cells, block aligned, bounded', () => {
  const p = samplePlan({ length: 64 * 4096, firstMismatches: [4096 * 3 + 0], cellMismatch: [1, 0, 0, 2], perCell: 4 });
  assert.ok(p.includes(3 * 4096)); assert.ok(p.every((o) => o % 4096 === 0 && o < 64 * 4096));
  assert.ok(p.some((o) => o >= 48 * 4096)); assert.ok(!p.some((o) => o >= 16 * 4096 && o < 48 * 4096));
  assert.equal(samplePlan({ length: 1 << 30, cellMismatch: new Array(100).fill(1), perCell: 100, max: 50 }).length, 50);
});

test('samplePlan spreads a small budget over every mismatching cell, front to back', () => {
  const cm = new Array(1000).fill(1), p = samplePlan({ length: 1000 * 64 * 4096, cellMismatch: cm, perCell: 16, max: 100 });
  assert.equal(p.length, 100); assert.ok(p[0] < 64 * 4096); assert.ok(p.at(-1) > 900 * 64 * 4096, 'reaches the back');
});

test('a wrap at a sector (not 4 KiB) granularity is "wrapped" with the right real size and period, not "corrupt"', () => {
  const seed = 0x77n, size = 4 << 20, Rs = 2051, R = Rs * 512, blocks = size / 4096, cells = 64;
  const img = sectorWrapImage(seed, size, Rs);
  // sourceWord finds a 4 KiB run that starts mid-block in the stream (sector 3 of block 9).
  const shifted = Buffer.alloc(4096); fillStreamWords(seed, 9 * 512 + 3 * 64, new Uint32Array(shifted.buffer, shifted.byteOffset, 1024));
  assert.equal(sourceWord(seed, shifted), 9 * 512 + 3 * 64); assert.equal(sourceBlock(seed, shifted), null, 'sourceBlock alone only knows 4 KiB starts');
  assert.deepEqual(classifyBlock(seed, 0, shifted), { cls: 'alias', fromByte: 9 * 4096 + 3 * 512 });
  const bad = streamMismatches(seed, 0, img), cellMismatch = new Array(cells).fill(0);
  for (const b of bad) cellMismatch[Math.floor((b * cells) / blocks)]++;
  const offs = samplePlan({ length: size, firstMismatches: bad.slice(0, 50).map((b) => b * 4096), cellMismatch });
  const samples = offs.map((o) => ({ offset: o, ...classifyBlock(seed, o / 4096, img.subarray(o, o + 4096)) }));
  assert.ok(samples.some((x) => x.cls === 'alias' && x.fromByte % 4096 !== 0), 'aliases at sector offsets are recognised');
  const r = analyzeCapacity({ size, mismatchBlocks: bad.length, firstMismatch: bad[0] * 4096, cellMismatch, samples, bytesScanned: size });
  assert.equal(r.verdict, 'wrapped', r.summary);
  assert.ok(Math.abs(r.realCapacityEstimate - R) < 4096, `real ${r.realCapacityEstimate} vs ${R}`);
  assert.equal(r.wrapPeriodBytes % R, 0, `period ${r.wrapPeriodBytes} is a multiple of ${R}`);
});
