import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildAtaPassThrough16, STATUS_READS, STATUS_READ_NAMES, buildStatusReadCdb,
  parseAtaStatusReturn, ataStatusFlags,
} from '../../src/ata/sat-ata16.js';

// Expected CDBs are written byte by byte from the SAT ATA PASS-THROUGH (16) byte map
// (layout read in smartmontools scsiata.cpp), not taken from the builder.
const hex = (s) => Buffer.from(s.replace(/\s+/g, ''), 'hex');

// ---- CDB builder -----------------------------------------------------------------------------

test('SMART RETURN STATUS (B0h, feature DAh, LBA mid 4Fh high C2h): non-data protocol 3, CK_COND set, byte 2 = 20h', () => {
  const cdb = buildStatusReadCdb('smart-return-status');
  assert.deepEqual(cdb, hex('85 06 20 00 da 00 00 00 00 00 4f 00 c2 40 b0 00'));
});

test('CHECK POWER MODE (E5h): non-data protocol 3 with CK_COND, no feature, no LBA', () => {
  const cdb = buildStatusReadCdb('check-power-mode');
  assert.deepEqual(cdb, hex('85 06 20 00 00 00 00 00 00 00 00 00 00 40 e5 00'));
});

test('IDENTIFY DEVICE with CK_COND: protocol 4 PIO data-in, T_DIR 1, BYTE_BLOCK 1, T_LENGTH 2, byte 2 = 2Eh', () => {
  const cdb = buildAtaPassThrough16({ command: 0xec, count: 1, protocol: 4, ckCond: true });
  assert.deepEqual(cdb, hex('85 08 2e 00 00 00 01 00 00 00 00 00 00 40 ec 00'));
});

test('without CK_COND a non-data command leaves byte 2 at 00h (CK_COND is bit 5 of byte 2 only when asked)', () => {
  const cdb = buildAtaPassThrough16({ command: 0xe5, protocol: 3, ckCond: false });
  assert.equal(cdb[2], 0x00);
});

test('PIO data-out (protocol 5) sets T_DIR 0, BYTE_BLOCK 1, T_LENGTH 2 and protocol bits 5 << 1', () => {
  const cdb = buildAtaPassThrough16({ command: 0x30, count: 1, protocol: 5, ckCond: false });
  assert.equal(cdb[1], 0x0a);
  assert.equal(cdb[2], 0x06);
});

test('EXTEND (byte 1 bit 0) is set for a 48-bit command and the LBA bytes follow the SAT order', () => {
  const cdb = buildAtaPassThrough16({ command: 0x2f, count: 1, lba: 0x0000_1122_3344_5566n, lba48: true, protocol: 4 });
  assert.equal(cdb[1] & 1, 1);
  assert.deepEqual([...cdb.subarray(7, 13)], [0x33, 0x66, 0x22, 0x55, 0x11, 0x44]);
});

test('FEATURES and COUNT are split into high and low bytes (3/4 and 5/6)', () => {
  const cdb = buildAtaPassThrough16({ command: 0xb0, feature: 0x1234, count: 0xabcd, protocol: 3 });
  assert.deepEqual([cdb[3], cdb[4], cdb[5], cdb[6]], [0x12, 0x34, 0xab, 0xcd]);
});

test('the CDB builder refuses bad inputs: unknown protocol, wide feature, 49-bit LBA, non-integer command', () => {
  assert.throws(() => buildAtaPassThrough16({ command: 0xec, protocol: 6 }), RangeError);
  assert.throws(() => buildAtaPassThrough16({ command: 0xec, protocol: 3, feature: 0x10000 }), RangeError);
  assert.throws(() => buildAtaPassThrough16({ command: 0xec, protocol: 3, lba: 1n << 48n, lba48: true }), RangeError);
  assert.throws(() => buildAtaPassThrough16({ command: 1.5, protocol: 3 }), RangeError);
  assert.throws(() => buildAtaPassThrough16(null), RangeError);
});

test('CDB length is always 16 and CONTROL (byte 15) is zero', () => {
  for (const name of STATUS_READ_NAMES) {
    const cdb = buildStatusReadCdb(name);
    assert.equal(cdb.length, 16); assert.equal(cdb[0], 0x85); assert.equal(cdb[15], 0);
  }
});

// ---- Status allowlist ------------------------------------------------------------------------

test('the status allowlist holds only the two register-return reads and nothing that writes or changes state', () => {
  assert.deepEqual([...STATUS_READ_NAMES].sort(), ['check-power-mode', 'smart-return-status']);
  for (const name of STATUS_READ_NAMES) assert.equal(STATUS_READS[name].protocol, 3, `${name} must be non-data`);
});

test('unknown or destructive names are refused before any CDB is built', () => {
  for (const name of ['sanitize-status', 'set-password', 'erase-unit', 'identify', 'toString', '__proto__', undefined]) {
    assert.throws(() => buildStatusReadCdb(name), RangeError, String(name));
  }
});

test('the status allowlist is frozen', () => {
  assert.equal(Object.isFrozen(STATUS_READS), true);
  assert.equal(Object.isFrozen(STATUS_READS['smart-return-status']), true);
});

// ---- Status return parser (SAT ATA Status Return descriptor 09h, sense response code 72h/73h) ----
// Sense header (8 bytes): response code, sense key, ASC, ASCQ, 3 reserved, additional length.
// Descriptor 09h (14 bytes here): 0 type, 1 additional length 0Ch, 2 EXTEND, 3 ERROR, 4/5 COUNT 15:8/7:0,
// 6/7 LBA 31:24/7:0, 8/9 LBA 39:32/15:8, 10/11 LBA 47:40/23:16, 12 DEVICE, 13 STATUS.
// Fixtures below are synthetic, built from that byte map; no recorded device bytes exist yet.

const descriptor = (over = {}) => {
  const d = [0x09, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4f, 0x00, 0xc2, 0x40, 0x50];
  for (const [i, v] of Object.entries(over)) d[Number(i)] = v;
  return d;
};
const sense = (desc, { key = 0x01, asc = 0x00, ascq = 0x1d, code = 0x72, addLen } = {}) => {
  const head = [code, key, asc, ascq, 0, 0, 0, addLen ?? desc.length];
  return Buffer.from([...head, ...desc]);
};

test('SMART normal fixture: status 50h, LBA 23:8 = C24Fh gives the normal signature, sense key 01h and ASC/ASCQ 00h/1Dh', () => {
  const r = parseAtaStatusReturn(sense(descriptor()));
  assert.equal(r.ok, true);
  assert.equal(r.senseKey, 0x01); assert.equal(r.asc, 0x00); assert.equal(r.ascq, 0x1d);
  assert.equal(r.registers.status, 0x50); assert.equal(r.registers.error, 0x00);
  assert.equal(r.registers.lba, 0xc24f00n); assert.equal(r.registers.extend, false);
  assert.equal(r.registers.device, 0x40);
});

test('SMART threshold-exceeded fixture: LBA mid F4h and high 2Ch (2CF4h), status still 50h', () => {
  const r = parseAtaStatusReturn(sense(descriptor({ 9: 0xf4, 11: 0x2c })));
  assert.equal(r.ok, true);
  assert.equal(r.registers.lba, 0x2cf400n);
  assert.equal(r.registers.status, 0x50);
});

test('CHECK POWER MODE fixture: count FFh in the count register, status 50h', () => {
  const r = parseAtaStatusReturn(sense(descriptor({ 5: 0xff })));
  assert.equal(r.ok, true);
  assert.equal(r.registers.count, 0xff);
});

test('EXTEND set: count and LBA are the 48-bit values built from the high-order bytes', () => {
  const r = parseAtaStatusReturn(sense(descriptor({ 2: 0x01, 4: 0x00, 5: 0x02, 6: 0x11, 7: 0x22, 8: 0x33, 9: 0x44, 10: 0x55, 11: 0x66 })));
  assert.equal(r.ok, true);
  assert.equal(r.registers.extend, true);
  assert.equal(r.registers.count, 0x0002);
  // 47:40 = 55h, 39:32 = 33h, 31:24 = 11h, 23:16 = 66h, 15:8 = 44h, 7:0 = 22h
  assert.equal(r.registers.lba, 0x553311664422n);
});

test('EXTEND clear: high-order bytes are not used for the value (28-bit form)', () => {
  const r = parseAtaStatusReturn(sense(descriptor({ 6: 0xaa, 8: 0xbb, 10: 0xcc })));
  assert.equal(r.ok, true);
  assert.equal(r.registers.lba, 0xc24f00n);
});

test('a too-short descriptor (additional length 0Bh) is refused with no registers, not read past its end', () => {
  const d = [0x09, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4f, 0x00, 0xc2, 0x40];
  const r = parseAtaStatusReturn(sense(d));
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'descriptor-too-short');
  assert.equal(r.registers, null);
});

test('a missing descriptor (additional length 0) is reported as no-ATA-status-descriptor, with no registers', () => {
  const r = parseAtaStatusReturn(sense([], { addLen: 0 }));
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'no-ata-status-descriptor');
  assert.equal(r.registers, null);
});

test('another descriptor type first (00h, len 2) is skipped and the 09h after it is still found', () => {
  const other = [0x00, 0x02, 0xaa, 0xbb];
  const r = parseAtaStatusReturn(sense([...other, ...descriptor()]));
  assert.equal(r.ok, true);
  assert.equal(r.registers.status, 0x50);
});

test('a descriptor whose length runs past the sense length is an overrun, never a read past the buffer', () => {
  const full = sense(descriptor());
  const r = parseAtaStatusReturn(full.subarray(0, full.length - 3));
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'descriptor-overrun');
  assert.equal(r.registers, null);
});

test('fixed-format sense (70h) has no descriptor and is refused as fixed-format-sense', () => {
  const fixed = Buffer.alloc(18); fixed[0] = 0x70; fixed[2] = 0x01;
  const r = parseAtaStatusReturn(fixed);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'fixed-format-sense');
});

test('a sense buffer shorter than the 8-byte header is short-sense; an absent buffer is no-sense; neither throws', () => {
  assert.equal(parseAtaStatusReturn(Buffer.from([0x72, 0x01, 0x00])).reason, 'short-sense');
  assert.equal(parseAtaStatusReturn(null).reason, 'no-sense');
  assert.equal(parseAtaStatusReturn(undefined).reason, 'no-sense');
  assert.equal(parseAtaStatusReturn('not bytes').reason, 'no-sense');
});

test('the status byte decides: a sense key of 0Bh (aborted) with a status of 50h still reports status 50h, sense key kept', () => {
  const r = parseAtaStatusReturn(sense(descriptor({ 13: 0x50 }), { key: 0x0b, asc: 0x47, ascq: 0x00 }));
  assert.equal(r.ok, true);
  assert.equal(r.senseKey, 0x0b);
  assert.equal(r.registers.status, 0x50);
});

test('a 09h descriptor with ABRT set in the error register and status 51h is returned as the drive wrote it', () => {
  const r = parseAtaStatusReturn(sense(descriptor({ 3: 0x04, 13: 0x51 })));
  assert.equal(r.ok, true);
  assert.equal(r.registers.error, 0x04);
  assert.equal(r.registers.status, 0x51);
});

test('raw bytes are kept next to the decoded fields (the descriptor as hex)', () => {
  const r = parseAtaStatusReturn(sense(descriptor()));
  assert.equal(r.descriptorHex, hex('09 0c 00 00 00 00 00 00 00 4f 00 c2 40 50').toString('hex'));
});

test('a 72h sense with a 73h response code is accepted, a 00h code is refused as unknown-sense-format', () => {
  assert.equal(parseAtaStatusReturn(sense(descriptor(), { code: 0x73 })).ok, true);
  assert.equal(parseAtaStatusReturn(sense(descriptor(), { code: 0x00 })).reason, 'unknown-sense-format');
});

test('the parser never throws: 2000 deterministic random buffers give a result object each time', () => {
  let seed = 0x2f1a3b;
  const rnd = () => { seed = (seed * 1103515245 + 12345) >>> 0; return seed >>> 8; };
  for (let i = 0; i < 2000; i++) {
    const len = rnd() % 40;
    const buf = Buffer.alloc(len);
    for (let j = 0; j < len; j++) buf[j] = rnd() & 0xff;
    if (len > 0 && i % 3 === 0) buf[0] = 0x72;
    const r = parseAtaStatusReturn(buf);
    assert.equal(typeof r.ok, 'boolean');
    if (r.ok) assert.equal(r.registers.status >= 0 && r.registers.status <= 0xff, true);
  }
});

// ---- Status flags ----------------------------------------------------------------------------

test('ataStatusFlags reads ERR bit 0, DRQ bit 3, DF bit 5, DRDY bit 6, BSY bit 7 of the STATUS byte', () => {
  assert.deepEqual(ataStatusFlags(0x50), { bsy: false, drdy: true, df: false, drq: false, err: false });
  assert.deepEqual(ataStatusFlags(0x51), { bsy: false, drdy: true, df: false, drq: false, err: true });
  assert.deepEqual(ataStatusFlags(0xa8), { bsy: true, drdy: false, df: true, drq: true, err: false });
});
