import test from 'node:test';
import assert from 'node:assert/strict';
import { buildAtaRead, ATA_READ_NAMES } from '../../src/ata/ata-commands.js';

// Erase, security, sanitize, SET MAX / SET ACCESSIBLE MAX / FREEZE, DCO SET / RESTORE / FREEZE and the
// register-return opcodes that were never buildable from this module must stay refused for every name.
const FORBIDDEN_COMMANDS = new Set([0xf1, 0xf3, 0xf4, 0xf5, 0xf6, 0xe7, 0xe8, 0xb4, 0xea, 0x30, 0x35, 0x39, 0xf9, 0x37]);
// The only (command, feature) pairs the allowlist may build. Each is a read: IDENTIFY, SMART data and thresholds,
// READ LOG EXT (log 00h), GET NATIVE MAX ADDRESS EXT (ACS-4 7.2.2, 78h/0000h), READ NATIVE MAX ADDRESS EXT (27h),
// READ NATIVE MAX ADDRESS (F8h), and DEVICE CONFIGURATION IDENTIFY (B1h, feature C2h only; C0h, C1h, C3h refused).
const ALLOWED = new Set(['0xec/0x0', '0xb0/0xd0', '0xb0/0xd1', '0x2f/0x0', '0x78/0x0', '0x27/0x0', '0xf8/0x0', '0xb1/0xc2']);

test('the allowlist is exactly the eight read commands: the four SATA reads plus the three native max reads and DCO identify', () => {
  assert.deepEqual([...ATA_READ_NAMES].sort(), ['dco-identify', 'get-native-max', 'identify', 'read-log-ext', 'read-native-max', 'read-native-max-ext', 'smart-read-data', 'smart-read-thresh']);
});

test('identify builds IDENTIFY DEVICE ECh, PIO data-in, 512 bytes, 28-bit (ACS-4 7.12)', () => {
  const r = buildAtaRead('identify');
  assert.equal(r.command, 0xec); assert.equal(r.feature, 0); assert.equal(r.count, 1); assert.equal(r.lba, 0n);
  assert.equal(r.lba48, false); assert.equal(r.direction, 'in'); assert.equal(r.dataLength, 512);
});

test('SMART READ DATA and THRESHOLDS use B0h with D0h/D1h and the C24Fh signature (LBA mid 4Fh, high C2h)', () => {
  for (const [name, feature] of [['smart-read-data', 0xd0], ['smart-read-thresh', 0xd1]]) {
    const r = buildAtaRead(name);
    assert.equal(r.command, 0xb0); assert.equal(r.feature, feature); assert.equal(r.lba, 0xc24f00n); assert.equal(r.lba48, false);
    assert.equal(r.dataLength, 512);
  }
});

test('READ LOG EXT builds 2Fh for the GPL directory (log 00h): log in LBA 7:0, 48-bit, one sector', () => {
  const dir = buildAtaRead('read-log-ext', { log: 0x00 });
  assert.equal(dir.command, 0x2f); assert.equal(dir.lba48, true); assert.equal(dir.lba, 0n); assert.equal(dir.count, 1);
});

// READ LOG EXT for log 04h (Device Statistics) is refused on purpose. Reason: ACS-4 rev 14 clause 9.5 says the
// device saves changed statistics to non-volatile storage when this log is read, so the read changes drive state.
test('READ LOG EXT for log 04h (Device Statistics) is refused for every page, ACS-4 r14 9.5', () => {
  for (let page = 0; page <= 255; page++) assert.throws(() => buildAtaRead('read-log-ext', { log: 0x04, page }), RangeError, `page ${page}`);
  assert.throws(() => buildAtaRead('read-log-ext', { log: 0x04 }), RangeError);
});

test('READ LOG EXT refuses every log and page outside the allowlist', () => {
  for (let log = 0; log <= 255; log++) for (let page = 0; page <= 255; page++) {
    const allowed = log === 0x00 && page === 0;
    if (allowed) { assert.equal(buildAtaRead('read-log-ext', { log, page }).lba, (BigInt(page) << 8n) | BigInt(log)); }
    else assert.throws(() => buildAtaRead('read-log-ext', { log, page }), RangeError, `log ${log} page ${page}`);
  }
  assert.throws(() => buildAtaRead('read-log-ext', { log: 0x30 }), RangeError);
  assert.throws(() => buildAtaRead('read-log-ext', { log: 0x04, page: 0x00 }), RangeError);
  assert.throws(() => buildAtaRead('read-log-ext', { log: 0x04, count: 2 }), RangeError);
  assert.throws(() => buildAtaRead('read-log-ext', { log: 0x04, feature: 0x10 }), RangeError);
  assert.throws(() => buildAtaRead('read-log-ext', { log: '4' }), RangeError);
  assert.throws(() => buildAtaRead('read-log-ext', 4), RangeError);
});

// ACS-4 7.2.2: GET NATIVE MAX ADDRESS EXT is 78h with feature 0000h, 48-bit, non-data.
test('GET NATIVE MAX ADDRESS EXT builds 78h/0000h, 48-bit, non-data, register return (ACS-4 7.2.2, Table 28)', () => {
  const r = buildAtaRead('get-native-max');
  assert.equal(r.command, 0x78); assert.equal(r.feature, 0); assert.equal(r.lba48, true); assert.equal(r.count, 0); assert.equal(r.lba, 0n);
  assert.equal(r.direction, 'none'); assert.equal(r.dataLength, 0); assert.equal(r.regs, true);
});

// hdparm 9.65 do_get_native_max_sectors: READ NATIVE MAX ADDRESS EXT 27h (48-bit, no data, registers back).
test('READ NATIVE MAX ADDRESS EXT builds 27h, 48-bit, non-data, register return', () => {
  const r = buildAtaRead('read-native-max-ext');
  assert.equal(r.command, 0x27); assert.equal(r.feature, 0); assert.equal(r.lba48, true); assert.equal(r.direction, 'none'); assert.equal(r.dataLength, 0); assert.equal(r.regs, true);
});

test('READ NATIVE MAX ADDRESS builds F8h, 28-bit, non-data, register return', () => {
  const r = buildAtaRead('read-native-max');
  assert.equal(r.command, 0xf8); assert.equal(r.feature, 0); assert.equal(r.lba48, false); assert.equal(r.direction, 'none'); assert.equal(r.dataLength, 0); assert.equal(r.regs, true);
});

// DCO IDENTIFY: B1h with feature C2h only, PIO data-in, one sector (hdparm 9.65 get_dco_identify_data).
test('DEVICE CONFIGURATION IDENTIFY builds B1h/C2h, 28-bit, data-in, 512 bytes; it is not a register return', () => {
  const r = buildAtaRead('dco-identify');
  assert.equal(r.command, 0xb1); assert.equal(r.feature, 0xc2); assert.equal(r.count, 1); assert.equal(r.lba, 0n); assert.equal(r.lba48, false);
  assert.equal(r.direction, 'in'); assert.equal(r.dataLength, 512); assert.equal(r.regs, false);
});

// No option can change a feature or count on the native max or DCO reads: every feature value is refused and
// the built register file keeps the fixed value. The DCO identify feature C2h is the only B1h feature built.
test('feature is fixed for the native max reads (0000h) and for DCO identify (C2h): every other 16-bit value is refused', () => {
  for (const name of ['get-native-max', 'read-native-max-ext', 'read-native-max']) {
    for (let f = 0; f <= 0xffff; f++) assert.throws(() => buildAtaRead(name, { feature: f }), RangeError, `${name} feature ${f}`);
    assert.equal(buildAtaRead(name).feature, 0);
  }
  for (let f = 0; f <= 0xff; f++) assert.throws(() => buildAtaRead('dco-identify', { feature: f }), RangeError, `dco feature ${f}`);
  assert.equal(buildAtaRead('dco-identify').feature, 0xc2);
});

test('every name outside the allowlist is refused, including the DCO and SET MAX words that are not reads', () => {
  for (const name of ['sanitize-status', 'smart-status', 'set-max-address', 'set-accessible-max', 'freeze-accessible-max', 'dco-restore', 'dco-freeze', 'dco-set',
    'security-erase', 'sanitize', 'erase', 'set-password', 'smart-enable', 'smart-read', '', 'constructor', '__proto__', 'toString', undefined, null, 7]) {
    assert.throws(() => buildAtaRead(name), RangeError, String(name));
  }
});

test('identify, SMART, native max and DCO reads refuse options other than their own keys', () => {
  assert.throws(() => buildAtaRead('identify', { log: 0 }), RangeError);
  assert.throws(() => buildAtaRead('smart-read-data', { feature: 0xd6 }), RangeError);
  assert.throws(() => buildAtaRead('get-native-max', { count: 1 }), RangeError);
  assert.throws(() => buildAtaRead('dco-identify', { count: 2 }), RangeError);
});

// The allowlist test: every buildable read's (command, feature) pair is one of the eight reads and no buildable read
// carries an erase, security, sanitize, SET MAX, FREEZE or DCO SET / RESTORE / FREEZE opcode or feature.
test('allowlist sweep: every buildable read is one of the eight (command, feature) pairs; no write or destructive feature is reachable', () => {
  const seen = new Set();
  for (const name of ATA_READ_NAMES) {
    const variants = name === 'read-log-ext' ? [{ log: 0, page: 0 }] : [undefined];
    for (const options of variants) {
      const r = buildAtaRead(name, options);
      assert.equal(FORBIDDEN_COMMANDS.has(r.command), false, name);
      assert.ok(r.command !== 0xb1 || r.feature === 0xc2, `${name}: DCO feature must be C2h`);
      assert.equal(r.device, 0x40, name);
      const key = `0x${r.command.toString(16)}/0x${r.feature.toString(16)}`;
      assert.ok(ALLOWED.has(key), `${name} builds ${key}`);
      assert.ok(r.direction === 'in' || r.direction === 'none', `${name} must be data-in or non-data`);
      seen.add(key);
    }
  }
  assert.equal(seen.size, 8);
});
