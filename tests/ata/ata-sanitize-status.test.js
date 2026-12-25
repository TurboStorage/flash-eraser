import test from 'node:test';
import assert from 'node:assert/strict';
import { SANITIZE_STATUS, sanitizeStatusRegs, sanitizeStatusCdb, decodeSanitizeStatus } from '../../src/ata/ata-sanitize-status.js';

const regsOf = (countHigh, countLow, lba) => ({ cur: [0, countLow, lba & 0xff, (lba >> 8) & 0xff, 0, 0x40, 0xb4, 0], prev: [0, countHigh, 0, 0, 0, 0, 0, 0] });

test('the status read is B4h, feature 0000h, count 0, 48-bit, and its registers are zero but the command and device', () => {
  assert.equal(SANITIZE_STATUS.command, 0xb4); assert.equal(SANITIZE_STATUS.feature, 0); assert.equal(SANITIZE_STATUS.count, 0); assert.equal(SANITIZE_STATUS.lba48, true);
  const r = sanitizeStatusRegs();
  assert.deepEqual([...r.cur], [0, 0, 0, 0, 0, 0x40, 0xb4, 0]);
  assert.deepEqual([...r.prev], [0, 0, 0, 0, 0, 0, 0, 0]);
});

test('the CDB is SAT 85h with CK_COND set, non-data protocol 3, EXTEND set, command B4h', () => {
  const cdb = sanitizeStatusCdb();
  assert.equal(cdb[0], 0x85); assert.equal((cdb[2] >> 5) & 1, 1); assert.equal((cdb[1] >> 1) & 0x0f, 3); assert.equal(cdb[1] & 1, 1); assert.equal(cdb[14], 0xb4);
  assert.equal(cdb[5] | cdb[6], 0, 'count zero');
});

test('completed without error (count bit 15 in the high-order byte), idle: LBA FFFFh', () => {
  const d = decodeSanitizeStatus(regsOf(0x80, 0x00, 0xffff));
  assert.deepEqual(d, { readable: true, completedOk: true, inProgress: false, frozen: false, antifreeze: false, progress: 0xffff });
});

test('in progress (bit 14) with a progress value below FFFFh', () => {
  const d = decodeSanitizeStatus(regsOf(0x40, 0x00, 0x8000));
  assert.equal(d.readable, true); assert.equal(d.inProgress, true); assert.equal(d.completedOk, false); assert.equal(d.progress, 0x8000);
});

test('frozen (bit 13) and antifreeze (bit 12) are read from the high-order byte', () => {
  const f = decodeSanitizeStatus(regsOf(0x20, 0x00, 0xffff));
  assert.equal(f.frozen, true); assert.equal(f.antifreeze, false);
  const a = decodeSanitizeStatus(regsOf(0x10, 0x00, 0xffff));
  assert.equal(a.antifreeze, true);
});

test('a return without the high-order (Previous) registers is not readable, never "not in progress"', () => {
  const d = decodeSanitizeStatus({ cur: [0, 0, 0xff, 0xff, 0, 0x40, 0xb4, 0] });
  assert.equal(d.readable, false); assert.match(d.reason, /high-order/);
  assert.equal(decodeSanitizeStatus({ cur: [0, 0, 0xff, 0xff, 0, 0x40, 0xb4, 0], prev: [0, 0, 0, 0, 0, 0, 0] }).readable, false, 'seven bytes');
  assert.equal(decodeSanitizeStatus({ cur: [0, 0, 0xff, 0xff, 0, 0x40, 0xb4], prev: [0, 0, 0, 0, 0, 0, 0, 0] }).readable, false, 'seven current bytes');
});

test('the in-progress bit decides: an odd progress value leaves progress unknown, never the whole return', () => {
  for (const [hi, lba, inProgress] of [[0x40, 0xffff, true], [0x00, 0x1234, false], [0x00, 0x0000, false], [0x80, 0x0000, false]]) {
    const d = decodeSanitizeStatus(regsOf(hi, 0x00, lba));
    assert.deepEqual([d.readable, d.inProgress, d.progress], [true, inProgress, null], `${hi}/${lba}`);
  }
});

test('an all-zero return reads as neither running nor completed', () => {
  const d = decodeSanitizeStatus({ cur: new Array(8).fill(0), prev: new Array(8).fill(0) });
  assert.deepEqual([d.readable, d.inProgress, d.completedOk, d.progress], [true, false, false, null]);
});

test('an all-one return is not readable', () => {
  const d = decodeSanitizeStatus({ cur: new Array(8).fill(255), prev: new Array(8).fill(255) });
  assert.equal(d.readable, false);
});

test('count bit 0 set (CLEAR SANITIZE OPERATION FAILED) is not readable', () => {
  assert.equal(decodeSanitizeStatus(regsOf(0x80, 0x01, 0xffff)).readable, false);
});

test('missing, null, non-byte and wrong-length inputs are not readable and never throw', () => {
  for (const bad of [undefined, null, 'x', {}, { cur: null, prev: null }, { cur: [1, 2], prev: [1] }, { cur: [0, 0, 0, 0, 0, 0, 0, 256], prev: new Array(8).fill(0) }, { cur: new Array(8).fill(0), prev: [0, 0, 0, 0, 0, 0, 0, -1] }, { cur: new Array(8).fill(0), prev: new Array(8).fill(1.5) }]) {
    assert.equal(decodeSanitizeStatus(bad).readable, false, JSON.stringify(bad));
  }
});

test('a typed array of eight bytes is accepted as a register file', () => {
  const cur = Uint8Array.from([0, 0, 0xff, 0xff, 0, 0x40, 0xb4, 0]);
  const prev = Uint8Array.from([0, 0x80, 0, 0, 0, 0, 0, 0]);
  assert.equal(decodeSanitizeStatus({ cur, prev }).completedOk, true);
});
