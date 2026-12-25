// Flash Eraser's overwrite stream in plain JavaScript, fast enough to write and verify whole drives:
// word k of 4 KiB block b is splitmix64(seed XOR (b * 512 + k)), stored little-endian. The same
// stream as the Windows overwrite (win-overwrite.js, C#) and its BigInt reference patternBlock(), so
// a drive overwritten on either system can be verified on either system. 64-bit math is done in two
// 32-bit halves with 16-bit limbs for the multiplications (exact in doubles, no BigInt in the loop).

const C1H = 0x9e3779b9, C1L = 0x7f4a7c15;           // splitmix64 increment
const M1 = [0x1ce4e5b9, 0xbf58476d], M2 = [0x133111eb, 0x94d049bb]; // [lo, hi] multipliers
const limbs = (lo, hi) => [lo & 0xffff, lo >>> 16, hi & 0xffff, hi >>> 16, lo, hi];
const L1 = limbs(...M1), L2 = limbs(...M2);
const TWO32 = 4294967296;

// Low 64 bits of (hi:lo) * (bh:bl): low word by Math.imul; high word = high 32 bits of lo*bl (16-bit
// pieces, exact) + lo*bh + hi*bl, all mod 2^32. Result in out[0] = lo, out[1] = hi.
function mulc(lo, hi, b, out) {
  const bl = b[4], bh = b[5];
  const a0 = lo & 0xffff, a1 = lo >>> 16, b0 = bl & 0xffff, b1 = bl >>> 16;
  const p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
  const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
  const hiLoBl = p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16);
  out[0] = Math.imul(lo, bl) >>> 0;
  out[1] = (hiLoBl + Math.imul(lo, bh) + Math.imul(hi, bl)) >>> 0;
}

const tmp = new Uint32Array(2);
// splitmix64 of (hi:lo); writes [lo, hi] to dst at index j (Uint32Array, little-endian word order).
function mix(lo, hi, dst, j) {
  let l = lo + C1L; const carry = l >= TWO32 ? 1 : 0; l >>>= 0; let h = (hi + C1H + carry) >>> 0;
  let nl = ((l >>> 30) | (h << 2)) >>> 0, nh = h >>> 30; l = (l ^ nl) >>> 0; h = (h ^ nh) >>> 0;
  mulc(l, h, L1, tmp); l = tmp[0]; h = tmp[1];
  nl = ((l >>> 27) | (h << 5)) >>> 0; nh = h >>> 27; l = (l ^ nl) >>> 0; h = (h ^ nh) >>> 0;
  mulc(l, h, L2, tmp); l = tmp[0]; h = tmp[1];
  nl = ((l >>> 31) | (h << 1)) >>> 0; nh = h >>> 31;
  dst[j] = (l ^ nl) >>> 0; dst[j + 1] = (h ^ nh) >>> 0;
}

export const seedParts = (seed) => { const s = BigInt.asUintN(64, BigInt(seed)); return [Number(s & 0xffffffffn), Number(s >> 32n)]; };

// Fills u32 (length a multiple of 1024 = one 4 KiB block per 1024 entries) with the stream for blocks
// starting at firstBlock.
export function fillStream(seed, firstBlock, u32) { return fillStreamWords(seed, firstBlock * 512, u32); }
// The same stream from any 64-bit word index (block b starts at word b * 512): word i is
// splitmix64(seed ^ i), so a 512-byte sector s starts at word s * 64.
export function fillStreamWords(seed, firstWord, u32) {
  const [sl, sh] = seedParts(seed);
  for (let j = 0, i = firstWord; j < u32.length; j += 2, i++) {
    const il = i >>> 0, ih = Math.floor(i / TWO32);
    mix((sl ^ il) >>> 0, (sh ^ ih) >>> 0, u32, j);
  }
  return u32;
}
export function streamBlock(seed, blockIndex) { const b = Buffer.alloc(4096); fillStream(seed, blockIndex, new Uint32Array(b.buffer, b.byteOffset, 1024)); return b; }

// Count of 4 KiB blocks in buf (starting at firstBlock) that differ from the stream; scratch is reused.
export function streamMismatches(seed, firstBlock, buf, scratch = new Uint32Array(1024)) {
  const got = new Uint32Array(buf.buffer, buf.byteOffset, buf.length >>> 2), bad = [];
  for (let blk = 0; blk < buf.length / 4096; blk++) {
    fillStream(seed, firstBlock + blk, scratch);
    for (let k = 0; k < 1024; k++) if (got[blk * 1024 + k] !== scratch[k]) { bad.push(blk); break; }
  }
  return bad;
}
