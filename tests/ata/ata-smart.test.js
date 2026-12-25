import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeSmartValues, decodeSmartThresholds, decodeGplDirectory } from '../../src/ata/ata-smart.js';

// Fixtures are 512-byte blocks laid out by hand from the field definitions in ata-smart.js (header comment).
function addChecksum(b) { b[511] = 0; b[511] = (-b.reduce((n, x) => n + x, 0)) & 0xff; }

function smartValues() {
  const b = Buffer.alloc(512);
  b.writeUInt16LE(0x0010, 0);                       // revision
  // slot 0: id 5, flags 0033h (bit 0 = pre-failure), current 100, worst 100, raw 0x12345678 (6 bytes LE)
  b[2] = 5; b.writeUInt16LE(0x0033, 3); b[5] = 100; b[6] = 100; b[7] = 0x78; b[8] = 0x56; b[9] = 0x34; b[10] = 0x12; b[11] = 0; b[12] = 0;
  // slot 1: id 194 (C2h), flags 0022h, current 30, worst 25, raw 0x0000_0000_0028 (temperature-like)
  b[14] = 194; b.writeUInt16LE(0x0022, 15); b[17] = 30; b[18] = 25; b[19] = 0x28;
  b[362] = 0x82;                                    // offline data collection status
  b[363] = 0xf1;                                    // self-test status: high nibble F = in progress, low nibble 1
  addChecksum(b);
  return b;
}

test('SMART READ DATA: every non-zero slot is decoded with flags, current, worst and the 48-bit raw value (raw bytes kept)', () => {
  const d = decodeSmartValues(smartValues());
  assert.equal(d.status, 'reported'); assert.equal(d.revision, 0x0010);
  assert.equal(d.attributes.length, 2);
  const a = d.attributes[0];
  assert.equal(a.id, 5); assert.equal(a.flags, 0x0033); assert.equal(a.prefailure, true); assert.equal(a.current, 100); assert.equal(a.worst, 100);
  assert.equal(a.raw, 0x12345678); assert.equal(a.rawHex, '78563412' + '0000');
  assert.equal(d.attributes[1].prefailure, false);
  assert.equal(d.attributes[1].raw, 0x28);
});

test('SMART READ DATA: self-test in progress is read from byte 363 high nibble; offline status byte 362 is kept raw', () => {
  const d = decodeSmartValues(smartValues());
  assert.equal(d.selfTest.inProgress, true); assert.equal(d.selfTest.statusNibble, 0x0f); assert.equal(d.selfTest.raw, 0xf1);
  assert.equal(d.offlineStatus.raw, 0x82);
});

test('SMART READ DATA: a bad checksum is reported, not hidden; a wrong length gives a status and no exception', () => {
  const b = smartValues(); b[100] ^= 0x01;
  assert.equal(decodeSmartValues(b).checksum, 'bad');
  assert.equal(decodeSmartValues(smartValues()).checksum, 'ok');
  assert.equal(decodeSmartValues(Buffer.alloc(511)).status, 'invalid-length');
});

test('SMART READ THRESHOLDS: id and threshold per slot, checksum checked', () => {
  const b = Buffer.alloc(512); b.writeUInt16LE(0x0010, 0); b[2] = 5; b[3] = 36; b[14] = 194; b[15] = 0; addChecksum(b);
  const d = decodeSmartThresholds(b);
  assert.equal(d.status, 'reported'); assert.deepEqual(d.thresholds, [{ id: 5, threshold: 36 }, { id: 194, threshold: 0 }]);
  assert.equal(d.checksum, 'ok');
  assert.equal(decodeSmartThresholds(Buffer.alloc(3)).status, 'invalid-length');
});

test('GPL log directory (ACS-4 9.2, Table 206): word 0 is the version, word n the page count of log n; other versions are not trusted', () => {
  const b = Buffer.alloc(512); b.writeUInt16LE(0x0001, 0); b.writeUInt16LE(3, 4 * 2); b.writeUInt16LE(2, 0x30 * 2);
  const d = decodeGplDirectory(b);
  assert.equal(d.status, 'reported'); assert.deepEqual(d.logs, { 4: 3, 48: 2 });
  b.writeUInt16LE(0x0002, 0); assert.equal(decodeGplDirectory(b).status, 'unknown-version');
});

