import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ATA_WRITE_NAMES, buildAtaWrite, ataWriteCdb, buildAtaWriteBlock, generatePassword, PASSWORD_MAX } from '../../src/ata/ata-erase-commands.js';

const CUR = (name) => [...buildAtaWrite(name).regs.cur];
const PREV = (name) => [...buildAtaWrite(name).regs.prev];

// The eight (command, feature) pairs the write module may build, plus the security commands that
// carry no feature. Anything else is refused.
const EXPECTED_NAMES = ['sanitize-block', 'sanitize-crypto', 'sanitize-overwrite', 'security-set-password', 'security-unlock',
  'security-erase-prepare', 'security-erase-unit-normal', 'security-erase-unit-enhanced', 'security-disable-password'];

test('the write allowlist is exactly the nine named definitions', () => {
  assert.deepEqual([...ATA_WRITE_NAMES].sort(), [...EXPECTED_NAMES].sort());
});

// Register bytes (48-bit Windows CurrentTaskFile / PreviousTaskFile, byte order as in
// ACS-4 r14 7.32.2.2 c, 7.32.3.2 c, 7.32.4.2 c and the Table 88/90 keys).
test('BLOCK ERASE EXT B4h/0012h: LBA 31:0 = 426B4572h, count 0, 48-bit (ACS-4 7.32.2.2 c)', () => {
  assert.deepEqual(CUR('sanitize-block'), [0x12, 0x00, 0x72, 0x45, 0x6b, 0x40, 0xb4, 0x00]);
  assert.deepEqual(PREV('sanitize-block'), [0x00, 0x00, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00]);
});

test('CRYPTO SCRAMBLE EXT B4h/0011h: LBA 31:0 = 43727970h, count 0, 48-bit (ACS-4 7.32.3.2 c)', () => {
  assert.deepEqual(CUR('sanitize-crypto'), [0x11, 0x00, 0x70, 0x79, 0x72, 0x40, 0xb4, 0x00]);
  assert.deepEqual(PREV('sanitize-crypto'), [0x00, 0x00, 0x43, 0x00, 0x00, 0x00, 0x00, 0x00]);
});

test('OVERWRITE EXT B4h/0014h: LBA 47:32 = 4F57h, LBA 31:0 = pattern 0, pass count 1 (ACS-4 7.32.4.2 c)', () => {
  assert.deepEqual(CUR('sanitize-overwrite'), [0x14, 0x01, 0x00, 0x00, 0x00, 0x40, 0xb4, 0x00]);
  assert.deepEqual(PREV('sanitize-overwrite'), [0x00, 0x00, 0x00, 0x57, 0x4f, 0x00, 0x00, 0x00]);
});

// A pass count of 0 means sixteen passes (ACS-4 7.32.4.3.4). The overwrite count is fixed at 1 and no
// caller can change it.
test('sanitize overwrite always builds pass count 1; a count of 0 is impossible', () => {
  const r = buildAtaWrite('sanitize-overwrite');
  assert.equal(r.count, 1);
  assert.equal(r.regs.cur[1], 1); assert.equal(r.regs.prev[0], 0); assert.equal(r.regs.prev[1], 0);
  for (const options of [{ count: 0 }, { count: 16 }, { pass: 0 }, {}, { count: 1 }]) assert.throws(() => buildAtaWrite('sanitize-overwrite', options), RangeError, JSON.stringify(options));
});

test('sanitize commands are 48-bit (EXTEND set in the CDB) and their count is 0', () => {
  for (const name of ['sanitize-block', 'sanitize-crypto', 'sanitize-overwrite']) {
    const r = buildAtaWrite(name);
    assert.equal(r.lba48, true, name);
    assert.equal(r.feature === 0x0012 || r.feature === 0x0011 || r.feature === 0x0014, true, name);
    assert.equal(ataWriteCdb(name)[1] & 1, 1, `${name} CDB EXTEND bit`);
  }
  assert.equal(buildAtaWrite('sanitize-block').count, 0);
  assert.equal(buildAtaWrite('sanitize-crypto').count, 0);
});

// Security commands (ACS-4 7.33 to 7.38): 28-bit. No register table is given for them, so the choice
// here is count 1 for the 512-byte PIO data-out commands (SAT takes the transfer length from COUNT), count 0
// for ERASE PREPARE (non-data), feature 0 and LBA 0. Those values are asserted here, not taken from a table.
test('SECURITY SET PASSWORD F1h, UNLOCK F2h, DISABLE PASSWORD F6h, ERASE UNIT F4h: 28-bit, PIO data-out, one 512-byte block', () => {
  for (const [name, command] of [['security-set-password', 0xf1], ['security-unlock', 0xf2], ['security-disable-password', 0xf6], ['security-erase-unit-normal', 0xf4], ['security-erase-unit-enhanced', 0xf4]]) {
    const r = buildAtaWrite(name);
    assert.equal(r.command, command, name); assert.equal(r.feature, 0, name); assert.equal(r.count, 1, name); assert.equal(r.lba, 0n, name);
    assert.equal(r.lba48, false, name); assert.equal(r.protocol, 5, name); assert.equal(r.dataLength, 512, name);
    assert.deepEqual(CUR(name), [0x00, 0x01, 0x00, 0x00, 0x00, 0x40, command, 0x00], name);
    assert.deepEqual(PREV(name), [0, 0, 0, 0, 0, 0, 0, 0], name);
  }
});

test('SECURITY ERASE PREPARE F3h: non-data, count 0, 28-bit', () => {
  const r = buildAtaWrite('security-erase-prepare');
  assert.equal(r.command, 0xf3); assert.equal(r.count, 0); assert.equal(r.protocol, 3); assert.equal(r.dataLength, 0); assert.equal(r.lba48, false);
  assert.deepEqual(CUR('security-erase-prepare'), [0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0xf3, 0x00]);
});

test('the write allowlist uses only the command bytes B4h, F1h, F2h, F3h, F4h and F6h', () => {
  const commands = new Set(ATA_WRITE_NAMES.map((n) => buildAtaWrite(n).command));
  assert.deepEqual([...commands].sort((a, b) => a - b), [0xb4, 0xf1, 0xf2, 0xf3, 0xf4, 0xf6]);
});

// Keyed on (command, feature): every B4h definition has one of the three sanitize features and no other.
test('every B4h definition is keyed on feature 0011h, 0012h or 0014h; no other sanitize feature is built', () => {
  const features = ATA_WRITE_NAMES.filter((n) => buildAtaWrite(n).command === 0xb4).map((n) => buildAtaWrite(n).feature).sort((a, b) => a - b);
  assert.deepEqual(features, [0x0011, 0x0012, 0x0014]);
});

// No definition exists for: CLEAR SANITIZE OPERATION FAILED (B4h/0000h with count bit 0), SANITIZE STATUS EXT,
// SANITIZE ANTIFREEZE LOCK (B4h/0040h), SANITIZE FREEZE LOCK (B4h/0020h), SECURITY FREEZE LOCK (F5h), SET MAX
// ADDRESS (F9h, 37h), SET ACCESSIBLE MAX (78h/0001h), FREEZE ACCESSIBLE MAX (78h/0002h), DCO SET, RESTORE and
// FREEZE (B1h C3h, C0h, C1h).
test('no definition for freeze locks, CLEAR SANITIZE OPERATION FAILED, SET MAX, SET ACCESSIBLE MAX or any DCO change', () => {
  const pairs = ATA_WRITE_NAMES.map((n) => `${buildAtaWrite(n).command}/${buildAtaWrite(n).feature}`);
  for (const forbidden of ['180/32', '180/64', '245/0', '249/0', '55/0', '120/1', '120/2', '177/192', '177/193', '177/195']) {
    assert.equal(pairs.includes(forbidden), false, forbidden);
  }
  for (const name of ATA_WRITE_NAMES) assert.ok(!/freeze|antifreeze|max|dco|status/i.test(name), name);
});

test('an unknown name, an inherited key, a non-string or any options object is refused', () => {
  for (const name of ['sanitize-status', 'security-freeze-lock', 'security-erase', 'sanitize', 'erase', 'constructor', '__proto__', 'toString', '', undefined, null, 7]) {
    assert.throws(() => buildAtaWrite(name), RangeError, String(name));
    assert.throws(() => ataWriteCdb(name), RangeError, String(name));
  }
  assert.throws(() => buildAtaWrite('security-unlock', { feature: 0x0001 }), RangeError);
  assert.throws(() => buildAtaWrite('security-erase-unit-normal', { enhanced: true }), RangeError);
  assert.throws(() => buildAtaWrite('sanitize-block', { lba: 0n }), RangeError);
});

test('returned register files are frozen and each call gives a fresh object', () => {
  const a = buildAtaWrite('sanitize-block');
  assert.ok(Object.isFrozen(a));
  assert.throws(() => { a.count = 1; }, TypeError);
  assert.notEqual(buildAtaWrite('sanitize-block'), a);
});

// SAT ATA PASS-THROUGH (16) CDB: opcode 85h, CK_COND set (the executor needs the registers back), command in byte 14.
test('the CDB has CK_COND set, opcode 85h, the command byte and PROTOCOL for each kind', () => {
  for (const name of ATA_WRITE_NAMES) {
    const cdb = ataWriteCdb(name);
    assert.equal(cdb.length, 16, name); assert.equal(cdb[0], 0x85, name);
    assert.equal((cdb[2] >> 5) & 1, 1, `${name} CK_COND`);
    assert.equal(cdb[14], buildAtaWrite(name).command, name);
    assert.equal((cdb[1] >> 1) & 0x0f, buildAtaWrite(name).protocol, `${name} PROTOCOL`);
  }
  assert.equal(ataWriteCdb('security-unlock')[2] & 0x08, 0x00, 'data-out: T_DIR (bit 3) is 0');
  assert.equal(ataWriteCdb('security-unlock')[2] & 0x04, 0x04, 'data-out: BYTE_BLOCK (bit 2) is 1');
});

// ---- password block ---------------------------------------------------------------------

test('SET PASSWORD block: word 0 is 0000h (user, High), password raw in bytes 2-33 with no word swap, word 17 zero', () => {
  const b = buildAtaWriteBlock('security-set-password', 'ABCDEFGH');
  assert.equal(b.length, 512);
  assert.equal(b.readUInt16LE(0), 0x0000);
  assert.equal(b[2], 0x41); assert.equal(b[3], 0x42); assert.equal(b[9], 0x48);
  assert.equal(b[10], 0x00);
  assert.equal(b.subarray(10, 34).every((x) => x === 0), true, 'NUL padding to byte 33');
  assert.equal(b.readUInt16LE(34), 0x0000, 'word 17 keeps the master identifier');
  assert.equal(b.subarray(36).every((x) => x === 0), true, 'reserved words are zero');
});

test('a 32-byte password fills bytes 2-33 exactly, with no NUL after it', () => {
  const pw = 'A'.repeat(31) + 'Z';
  const b = buildAtaWriteBlock('security-set-password', pw);
  assert.equal(b[2], 0x41); assert.equal(b[33], 0x5a); assert.equal(b[34], 0);
});

test('ERASE UNIT normal block: word 0 = 0000h; enhanced block: byte 0 bit 1 set; neither sets the master capability', () => {
  const n = buildAtaWriteBlock('security-erase-unit-normal', 'pw1');
  const e = buildAtaWriteBlock('security-erase-unit-enhanced', 'pw1');
  assert.equal(n.readUInt16LE(0), 0x0000);
  assert.equal(e.readUInt16LE(0), 0x0002);
  assert.equal(e[0] & 0x01, 0, 'identifier is user');
  assert.equal(e[1] & 0x01, 0, 'capability High');
  assert.deepEqual(e.subarray(2), n.subarray(2), 'the password part is the same');
});

test('the identifier is user and the capability High for every password block; enhanced is ERASE UNIT only', () => {
  for (const name of ['security-set-password', 'security-unlock', 'security-disable-password', 'security-erase-unit-normal']) {
    const b = buildAtaWriteBlock(name, 'pw1');
    assert.equal(b[0] & 0x03, 0, `${name} byte 0 bits 1:0`);
    assert.equal(b[1], 0, `${name} byte 1`);
  }
  assert.equal(buildAtaWriteBlock('security-erase-unit-enhanced', 'pw1')[0], 0x02);
});

test('a block for a command with no data (ERASE PREPARE, sanitize) is refused', () => {
  for (const name of ['security-erase-prepare', 'sanitize-block', 'sanitize-crypto', 'sanitize-overwrite']) assert.throws(() => buildAtaWriteBlock(name, 'pw1'), RangeError, name);
});

test('password rules: 1 to 32 printable ASCII characters with no space; anything else throws without echoing the password', () => {
  const bad = ['', 'A'.repeat(33), 'pass word', 'p\u00e9ss', 'tab\tx', 'nul\u0000', 'ctl\u001f', 12345, null, undefined, ['pw']];
  for (const pw of bad) {
    let message = '';
    try { buildAtaWriteBlock('security-unlock', pw); } catch (err) { message = String(err?.message); assert.ok(err instanceof RangeError, String(pw)); }
    if (typeof pw === 'string' && pw.length > 0) assert.equal(message.includes(pw), false, 'the password is not in the error text');
  }
  assert.throws(() => buildAtaWriteBlock('security-unlock', 'A'.repeat(33)), RangeError);
  assert.doesNotThrow(() => buildAtaWriteBlock('security-unlock', 'A'.repeat(32)));
  assert.equal(PASSWORD_MAX, 32);
});

test('each block is a new Buffer, so a caller cannot change the next one', () => {
  const a = buildAtaWriteBlock('security-unlock', 'pw1');
  a[2] = 0x7a;
  assert.equal(buildAtaWriteBlock('security-unlock', 'pw1')[2], 0x70);
});

// ---- generated passwords ---------------------------------------------------------------------------

test('generatePassword: default 24 characters, letters and digits only, no look-alike characters', () => {
  const alphabet = /^[A-HJ-NP-Za-hjkmnp-z2-9]+$/;
  for (let i = 0; i < 2000; i++) {
    const p = generatePassword();
    assert.equal(p.length, 24);
    assert.match(p, alphabet);
    assert.doesNotMatch(p, /[0O1lIioO]/);
  }
});

test('generatePassword accepts lengths 1 to 32 and refuses every other length', () => {
  for (let n = 1; n <= 32; n++) assert.equal(generatePassword(n).length, n);
  for (const n of [0, -1, 33, 1.5, NaN, '8', null, Infinity]) assert.throws(() => generatePassword(n), RangeError, String(n));
});

test('generatePassword draws from a cryptographic source and gives different values', () => {
  const src = readFileSync(new URL('../../src/ata/ata-erase-commands.js', import.meta.url), 'utf8');
  assert.match(src, /import \{[^}]*randomInt[^}]*\} from 'node:crypto'/);
  assert.doesNotMatch(src, /Math\.random/);
  const seen = new Set(Array.from({ length: 500 }, () => generatePassword()));
  assert.equal(seen.size, 500);
});

test('UNLOCK, DISABLE and ERASE UNIT carry the master identifier; SET PASSWORD carries identifier and level', () => {
  for (const name of ['security-unlock', 'security-disable-password', 'security-erase-unit-normal', 'security-erase-unit-enhanced']) {
    assert.equal(buildAtaWriteBlock(name, 'pw1', { identifier: 'master' })[0] & 0x01, 1, name);
    assert.equal(buildAtaWriteBlock(name, 'pw1', { identifier: 'user' })[0] & 0x01, 0, name);
  }
  assert.equal(buildAtaWriteBlock('security-set-password', 'pw1', { level: 'maximum' })[1], 0x01);
  assert.equal(buildAtaWriteBlock('security-set-password', 'pw1', { identifier: 'master', level: 'high' })[0], 0x01);
  assert.throws(() => buildAtaWriteBlock('security-unlock', 'pw1', { level: 'maximum' }), RangeError);
  assert.throws(() => buildAtaWriteBlock('security-unlock', 'pw1', { identifier: 'both' }), RangeError);
});

test('a password the operator typed may hold spaces; a generated one may not', () => {
  assert.equal(buildAtaWriteBlock('security-unlock', 'my old pass', { entered: true }).toString('latin1', 2, 13), 'my old pass');
  for (const pw of ['', 'A'.repeat(33), 'tab\tx', 'p\u00e9ss']) assert.throws(() => buildAtaWriteBlock('security-unlock', pw, { entered: true }), RangeError);
});
