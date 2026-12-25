import test from 'node:test';
import assert from 'node:assert/strict';
import { buildSatAta16Cdb, satReadCdb } from '../../src/ata/sat-cdb.js';

// Expected CDBs are written byte by byte from the SAT-5 ATA PASS-THROUGH (16) map, not taken from the builder.
const bytes = (s) => Buffer.from(s.replace(/\s+/g, ''), 'hex');

test('IDENTIFY DEVICE: PIO data-in (4), 1 sector in COUNT, T_DIR in, BYTE_BLOCK, T_LENGTH 2, 28-bit, command ECh', () => {
  assert.deepEqual(satReadCdb('identify').cdb, bytes('85 08 0e 00 00 00 01 00 00 00 00 00 00 40 ec 00'));
});

test('SMART READ DATA: feature D0h in byte 4, LBA mid 4Fh in byte 10, LBA high C2h in byte 12, command B0h', () => {
  assert.deepEqual(satReadCdb('smart-read-data').cdb, bytes('85 08 0e 00 d0 00 01 00 00 00 4f 00 c2 40 b0 00'));
});

test('SMART READ THRESHOLDS: feature D1h in byte 4, same signature bytes', () => {
  assert.deepEqual(satReadCdb('smart-read-thresh').cdb, bytes('85 08 0e 00 d1 00 01 00 00 00 4f 00 c2 40 b0 00'));
});

test('READ LOG EXT log 00h (GPL directory): EXTEND set (byte 1 bit 0), log in LBA 7:0 (byte 8), command 2Fh', () => {
  assert.deepEqual(satReadCdb('read-log-ext', { log: 0x00 }).cdb, bytes('85 09 0e 00 00 00 01 00 00 00 00 00 00 40 2f 00'));
});

test('byte 0 is the SAT opcode 85h and byte 15 (CONTROL) is zero for every allowlisted read', () => {
  for (const [name, options] of [['identify'], ['smart-read-data'], ['smart-read-thresh'], ['read-log-ext', { log: 0 }]]) {
    const { cdb } = satReadCdb(name, options);
    assert.equal(cdb.length, 16); assert.equal(cdb[0], 0x85); assert.equal(cdb[15], 0);
  }
});

test('a non-data command is protocol 3 with T_DIR, BYTE_BLOCK and T_LENGTH all 0', () => {
  const cdb = buildSatAta16Cdb({ command: 0xe7, feature: 0, count: 0, lba: 0n, lba48: false, direction: 'none' });
  assert.deepEqual(cdb, bytes('85 06 00 00 00 00 00 00 00 00 00 00 00 40 e7 00'));
});

test('48-bit LBA bytes follow the SAT order: 31:24 at 7, 7:0 at 8, 39:32 at 9, 15:8 at 10, 47:40 at 11, 23:16 at 12', () => {
  const cdb = buildSatAta16Cdb({ command: 0x2f, feature: 0, count: 1, lba: 0x0000_1122_3344_5566n, lba48: true, direction: 'in' });
  assert.deepEqual([...cdb.subarray(7, 13)], [0x33, 0x66, 0x22, 0x55, 0x11, 0x44]);
  assert.equal(cdb[1] & 1, 1, 'EXTEND set for 48-bit');
});

test('the builder refuses bad input instead of building a partial CDB', () => {
  assert.throws(() => buildSatAta16Cdb(null), RangeError);
  assert.throws(() => buildSatAta16Cdb({ command: 0xec, direction: 'out' }), RangeError);
  assert.throws(() => buildSatAta16Cdb({ command: 0xec, direction: 'in', lba: 1n << 48n }), RangeError);
  assert.throws(() => buildSatAta16Cdb({ command: 0xec, direction: 'in', count: 0x10000 }), RangeError);
});
