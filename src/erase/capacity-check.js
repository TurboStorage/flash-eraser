// Write-then-verify capacity test (fake capacity and misdirected writes), the analysis half; no I/O.
// Like f3 or H2testw, but block-addressed: the whole drive is first written with Flash Eraser's
// overwrite stream (block b holds words splitmix64(seed ^ (b * 512 + k))), synced and its cache
// dropped, then every block is read back and compared. A block that does not match is classed by
// what it does hold:
//   - another place's stream ("alias"): splitmix64 is a bijection, so word 0 inverts to
//     seed ^ w, the stream word index it was written for; when w is a 512-byte sector boundary
//     (w % 64 == 0) the whole 4 KiB is checked against the stream from w, which also catches a drive
//     that wraps at a sector, not a 4 KiB, granularity. The source is reported as fromByte = w * 8;
//   - zeros or 0xFF; a read error on the sample read (unreadable); anything else (other).
// The verdict comes from the shape of the failures (see analyzeCapacity), the classes only describe it.
// Order matters: verify only after everything is written, never per chunk (a wrap overwrites earlier
// blocks later, and a per-chunk read-back would pass).

import { fillStream, fillStreamWords } from './overwrite-stream.js';

const M = (1n << 64n) - 1n;
const C1 = 0x9e3779b97f4a7c15n, M1 = 0xbf58476d1ce4e5b9n, M2 = 0x94d049bb133111ebn;
// Inverse of an odd number mod 2^64 (Newton: each step doubles the correct low bits).
const inv64 = (a) => { let x = a; for (let i = 0; i < 6; i++) x = (x * (2n - a * x)) & M; return x; };
const IM1 = inv64(M1), IM2 = inv64(M2);
const unxorshift = (z, s) => { let x = z; for (let i = 0; i < 64 / s + 1; i++) x = z ^ (x >> BigInt(s)); return x & M; };

// splitmix64 (as in win-overwrite.js) and its inverse.
export function splitmix64(x) {
  let z = (BigInt.asUintN(64, x) + C1) & M;
  z = ((z ^ (z >> 30n)) * M1) & M; z = ((z ^ (z >> 27n)) * M2) & M;
  return z ^ (z >> 31n);
}
export function unsplitmix64(z) {
  let x = unxorshift(BigInt.asUintN(64, z), 31);
  x = unxorshift((x * IM2) & M, 27); x = unxorshift((x * IM1) & M, 30);
  return (x - C1) & M;
}

// Which stream block a 4 KiB buffer holds, or null. Verified over the whole block, not just word 0.
export function sourceBlock(seed, buf, scratch = new Uint32Array(1024)) {
  const v = unsplitmix64(buf.readBigUInt64LE(0)) ^ BigInt.asUintN(64, seed);
  if (v % 512n !== 0n) return null;
  const b = v / 512n; if (b > BigInt(Number.MAX_SAFE_INTEGER) / 4096n) return null;
  fillStream(seed, Number(b), scratch);
  const got = new Uint32Array(buf.buffer, buf.byteOffset, 1024);
  for (let k = 0; k < 1024; k++) if (got[k] !== scratch[k]) return null;
  return Number(b);
}

// Which stream word a 4 KiB buffer starts at, when it is a whole run of the stream starting on a
// 512-byte sector boundary, or null. Verified over the whole buffer.
export function sourceWord(seed, buf, scratch = new Uint32Array(1024)) {
  const v = unsplitmix64(buf.readBigUInt64LE(0)) ^ BigInt.asUintN(64, seed);
  if (v % 64n !== 0n || v > BigInt(Number.MAX_SAFE_INTEGER) / 8n) return null;
  fillStreamWords(seed, Number(v), scratch);
  const got = new Uint32Array(buf.buffer, buf.byteOffset, 1024);
  for (let k = 0; k < 1024; k++) if (got[k] !== scratch[k]) return null;
  return Number(v);
}

// Class of the 4 KiB block read at block address `block`: ok | zeros | ones | alias (with fromByte,
// the byte address the data was written to; a multiple of 512) | other.
export function classifyBlock(seed, block, buf, scratch) {
  if (buf.every((v) => v === 0)) return { cls: 'zeros' };
  if (buf.every((v) => v === 0xff)) return { cls: 'ones' };
  const w = sourceWord(seed, buf, scratch);
  if (w === block * 512) return { cls: 'ok' };
  if (w !== null) return { cls: 'alias', fromByte: w * 8 };
  return { cls: 'other' };
}

const gcd = (a, b) => { while (b) [a, b] = [b, a % b]; return a; };

// Verdict from a full stream scan and the classified sample of mismatching blocks ([{ offset, cls, fromByte? }]).
// Decided by the SHAPE of the failures, not by a majority of sampled classes (f3's model of fake drives,
// read in AltraMayor/f3 src/libdevs.c and its docs, facts only: the address is masked to a power of two;
// "limbo" drives lose writes past the real size and are the most common kind, "chain" drives wrap at a
// period M between the real and the reported size, "wraparound" drives wrap at the real size R):
//   wrapped     later writes landed on earlier addresses: at least 8 sampled aliases, every alias holding
//               the data of a HIGHER address, and at least 1% of the drive (16 blocks minimum) wrong. Real
//               capacity = the blocks that read right (each physical block keeps its last write: R for
//               wraparound and chain), or the alias period when nothing reads right.
//   missing     a good prefix and then a mostly bad tail, whatever the tail holds (zeros, junk, stale data,
//               read errors): real capacity = the first mismatch. Also when writes or reads start failing
//               (writeFailedAt / firstUnreadable from a bounded scan).
//   misdirected aliases without the wrap shape (e.g. two swapped blocks): no capacity estimate.
//   corrupt     anything else (scattered blank or wrong blocks): no capacity estimate.
//   incomplete  the scan read less than the span (and did not stop on read errors).
export function analyzeCapacity({ size, length = size, mismatchBlocks, firstMismatch = null, cellMismatch = [], samples = [], bytesScanned = null, firstUnreadable = -1, unreadableChunks = 0, stopReason = null, writeFailedAt = null }) {
  const blocks = Math.ceil(length / 4096), cells = cellMismatch.length, cellBytes = cells ? length / cells : length;
  const counts = { zeros: 0, ones: 0, unreadable: 0, alias: 0, other: 0, ok: 0 };
  for (const s of samples) counts[s.cls] = (counts[s.cls] ?? 0) + 1;
  // Mismatching areas: runs of map cells that hold mismatches, each with the classes sampled in it.
  const ranges = [];
  for (let c = 0; c < cells; c++) {
    if (!cellMismatch[c]) continue;
    const start = Math.floor(c * cellBytes), end = Math.floor((c + 1) * cellBytes), prev = ranges.at(-1);
    if (prev && prev.endCell === c - 1) { prev.end = end; prev.endCell = c; prev.mismatchBlocks += cellMismatch[c]; }
    else ranges.push({ start, end, endCell: c, mismatchBlocks: cellMismatch[c] });
  }
  for (const r of ranges) {
    r.classes = {}; for (const s of samples) if (s.offset >= r.start && s.offset < r.end) r.classes[s.cls] = (r.classes[s.cls] ?? 0) + 1;
    delete r.endCell;
  }
  const aliases = samples.filter((s) => s.cls === 'alias'), good = blocks - mismatchBlocks, goodBytes = Math.min(good * 4096, length);
  // Alias distances in 512-byte sectors, so a wrap at a sector (not 4 KiB) granularity gives its true period.
  const deltas = aliases.map((s) => Math.abs(s.fromByte - s.offset) / 512).filter((d) => d > 0), period = deltas.length ? deltas.reduce(gcd) * 512 : null;
  const mix = Object.entries(counts).filter(([k, v]) => v && k !== 'ok').map(([k, v]) => `${v} ${k}`).join(', ') || 'none sampled';
  const base = { blocks, mismatchBlocks, goodBytes, firstMismatch, sampled: samples.length, classes: counts, ranges, unreadableChunks, firstUnreadable: firstUnreadable >= 0 ? firstUnreadable : null,
    misdirected: aliases.slice(0, 20).map((s) => ({ at: s.offset, holdsDataFor: s.fromByte })), wrapPeriodBytes: null, realCapacityEstimate: null };
  const out = (verdict, summary, extra = {}) => ({ verdict, ok: verdict === 'ok', summary, ...base, ...extra });
  if (writeFailedAt != null) return out('missing', `writes fail from about byte ${writeFailedAt} of the ${size} reported (fake capacity likely)${mismatchBlocks ? `; before that, ${mismatchBlocks} block(s) read back wrong (${mix})` : ''}`, { realCapacityEstimate: writeFailedAt });
  if (stopReason && firstUnreadable >= 0) return out('missing', `reads fail from about byte ${firstUnreadable} of the ${size} reported (${unreadableChunks} unreadable chunk(s); scan stopped: ${stopReason}); fake capacity likely`, { realCapacityEstimate: firstUnreadable });
  if (!(length > 0) || bytesScanned == null) return out('incomplete', 'nothing was read back, or it is not known how much; no verdict');
  if (bytesScanned < length) return out('incomplete', `the scan read ${bytesScanned} of ${length} bytes${stopReason ? ` (${stopReason})` : ''}; no verdict`);
  if (mismatchBlocks === 0) return out('ok', `all ${blocks} blocks (${length} bytes) read back the data written to them: the reported capacity is real`);
  const laterOnly = aliases.length >= 8 && aliases.every((s) => s.fromByte > s.offset), substantial = mismatchBlocks >= Math.max(16, Math.floor(blocks / 100));
  if (laterOnly && substantial) {
    // Nothing reads right (reads past R fail or read blank): every alias may come from the same lap, so the
    // period can be a multiple of R; the region holding aliases (to map-cell precision) is the real part.
    const lastAlias = Math.max(...aliases.map((s) => s.offset)), extent = cells ? Math.floor(Math.min(length, (Math.floor(lastAlias / cellBytes) + 1) * cellBytes) / 4096) * 4096 : lastAlias + 4096;
    const real = good > 0 ? goodBytes : Math.min(extent, period ?? Infinity);
    return out('wrapped', `${mismatchBlocks} of ${blocks} blocks hold data that was written to higher addresses: writes wrap (fake capacity)${real != null ? `; about ${real} bytes of the ${size} reported are real` : ''}${period ? `; the wrap period is ${period} bytes` : ''} (sampled: ${mix})`,
      { realCapacityEstimate: real, wrapPeriodBytes: period });
  }
  const F = firstMismatch != null ? Math.floor(firstMismatch / 4096) : null, tail = F != null ? blocks - F : 0;
  if (F != null && tail - mismatchBlocks <= Math.max(1, Math.floor(tail / 100))) {
    return out('missing', `${mismatchBlocks} of ${blocks} blocks read back wrong, from byte ${firstMismatch} to the end (sampled: ${mix}): writes past about ${firstMismatch} bytes are lost (fake capacity likely)`, { realCapacityEstimate: firstMismatch });
  }
  if (aliases.length) return out('misdirected', `${mismatchBlocks} of ${blocks} blocks read back wrong, some holding data written to other addresses (misdirected writes), first at byte ${firstMismatch} (sampled: ${mix})`);
  return out('corrupt', `${mismatchBlocks} of ${blocks} blocks read back other data than was written, first at byte ${firstMismatch} (sampled: ${mix})`);
}

// Which blocks to read back and classify after the scan: the scan's first mismatches plus up to
// evenly spaced blocks spread over every map cell that held a mismatch: up to `perCell` per cell, fewer
// when that would pass `max`, and a stride over the cells when there are more of them than `max`.
export function samplePlan({ length, firstMismatches = [], cellMismatch = [], perCell = 16, max = 4096 }) {
  const cells = cellMismatch.length, cellBytes = length / cells, out = new Set(firstMismatches.map((o) => o - (o % 4096)));
  let bad = []; for (let c = 0; c < cells; c++) if (cellMismatch[c]) bad.push(c);
  const room = Math.max(1, max - out.size);
  if (bad.length > room) bad = Array.from({ length: room }, (_, i) => bad[Math.floor((i * bad.length) / room)]);
  const per = Math.max(1, Math.min(perCell, Math.floor(room / Math.max(1, bad.length))));
  for (const c of bad) {
    const a = Math.ceil(Math.floor(c * cellBytes) / 4096), b = Math.floor(Math.floor((c + 1) * cellBytes) / 4096), n = Math.max(0, b - a), k = Math.min(per, n);
    for (let i = 0; i < k; i++) out.add((a + Math.floor((i * n) / k)) * 4096);
  }
  return [...out].filter((o) => o + 4096 <= length).sort((x, y) => x - y).slice(0, max);
}
