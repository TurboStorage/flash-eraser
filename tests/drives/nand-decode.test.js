import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeFlashId, summarizeBanks, parseIdBytes } from '../../src/drives/nand-decode.js';

test('Kioxia BiCS6 ID decodes the same way VLO reported it', () => {
  const d = decodeFlashId('0x98,0x49,0xa9,0x3,0x7e,0xe5,0x8,0x16');
  assert.equal(d.maker, 'Kioxia / Toshiba'); assert.equal(d.diesPerCe, 2); assert.equal(d.cellType, 'TLC'); assert.equal(d.pageKiB, 16);
  assert.match(d.known.name, /BiCS6 162-layer/);
});

test('Micron IDs give the maker only; bad input is rejected', () => {
  const d = decodeFlashId([0x2c, 0xd3, 0x08, 0x32, 0xe8, 0x30]);
  assert.equal(d.maker, 'Micron'); assert.equal(d.cellType, undefined); assert.match(d.basis, /own ID layout/);
  assert.equal(decodeFlashId('00 11 22 33').maker, null);
  assert.throws(() => parseIdBytes('zz'), RangeError); assert.throws(() => parseIdBytes(''), RangeError);
});

test('bank summary totals dies and flags mixed parts', () => {
  const k = '98 49 a9 03 7e e5 08 16';
  const s = summarizeBanks(Array(16).fill(k));
  assert.equal(s.chipEnables, 16); assert.equal(s.dies, 32); assert.equal(s.mixed, false);
  assert.equal(summarizeBanks([k, '2c d3 08 32']).mixed, true); assert.equal(summarizeBanks([k, '2c d3 08 32']).dies, null);
});
