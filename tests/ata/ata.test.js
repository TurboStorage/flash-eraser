import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeAtaErase, decodeAtaIdentify, blankBlock, decodeEraseTime, ataAssurance, ATA_METHODS, hiddenAreaOf, hiddenAreaWarning } from '../../src/ata/ata.js';

// Fixture: a 512-byte IDENTIFY DEVICE block built from ACS-4 rev 14 word definitions (clause 7.12.6; word
// numbers as in its table, values chosen by hand). Strings: ASCII, each word's two bytes swapped.
const W = (b, word, value) => b.writeUInt16LE(value, word * 2);
function putText(b, startWord, words, text) {
  const s = text.padEnd(words * 2, ' ');
  for (let i = 0; i < words; i++) { b[(startWord + i) * 2] = s.charCodeAt(i * 2 + 1); b[(startWord + i) * 2 + 1] = s.charCodeAt(i * 2); }
}
function addChecksum(b) { b[510] = 0xa5; b[511] = 0; b[511] = (-b.reduce((n, x) => n + x, 0)) & 0xff; }
function fixture() {
  const b = Buffer.alloc(512);
  putText(b, 10, 10, 'TEST-SERIAL'); putText(b, 23, 4, 'FW1'); putText(b, 27, 20, 'TEST MODEL');
  W(b, 0, 0x0000);            // word 0: ATA device (bit 15 = 0), complete (bit 2 = 0)
  b.writeUInt32LE(0x0fffffff, 60 * 2); // words 60-61: 28-bit user sectors (ignored while 48-bit is valid)
  W(b, 59, 0xf000);           // word 59: sanitize feature set and its three methods (bits 12-15)
  W(b, 82, 0x4001);           // word 82: valid, SMART supported (bit 0), security not supported (bit 1 = 0)
  W(b, 83, 0x4400);          // word 83: valid (bit 14 = 1, bit 15 = 0), 48-bit addressing (bit 10)
  W(b, 84, 0x4120);           // word 84: valid, WWN (bit 8) and GPL (bit 5) supported
  W(b, 85, 0x4001);           // word 85: SMART enabled (bit 0), security not enabled (bit 1 = 0)
  W(b, 87, 0x4000);           // word 87: valid
  W(b, 106, 0x4000);          // word 106: valid, logical sector 512 (bit 12 = 0), one per physical (bit 13 = 0)
  W(b, 128, 0x0000);          // word 128: security not supported
  b.writeBigUInt64LE(1000000n, 100 * 2); // words 100-103: 48-bit user sectors
  W(b, 217, 0x0001);          // word 217: non-rotating (SSD)
  W(b, 222, 0x1005);          // word 222: transport type 1 in bits 15:12, major bits 0x005
  return b;
}

test('ACS-4 word 255: checksum not-used without A5h, ok when the byte sum is zero, bad otherwise', () => {
  const b = fixture();
  assert.equal(decodeAtaIdentify(b).checksum, 'not-used');
  addChecksum(b); assert.equal(decodeAtaIdentify(b).checksum, 'ok');
  b[100] ^= 1; const d = decodeAtaIdentify(b);
  assert.equal(d.checksum, 'bad'); assert.equal(d.valid, false);
});

test('ATA strings are byte-swapped per word and padding is removed; raw hex is kept beside them', () => {
  const b = fixture(); addChecksum(b); const d = decodeAtaIdentify(b);
  assert.equal(d.strings.serial.text, 'TEST-SERIAL'); assert.equal(d.strings.model.text, 'TEST MODEL'); assert.equal(d.strings.firmware.text, 'FW1');
  assert.equal(d.strings.serial.rawHex.length, 20 * 2);
});

test('48-bit accessible sectors come from words 100-103 when word 83 bit 10 is set; extended words need word 69 bit 3', () => {
  const b = fixture(); addChecksum(b); let d = decodeAtaIdentify(b);
  assert.equal(d.capacity.accessibleSectors, 1000000n); assert.equal(d.capacity.extended, null);
  W(b, 69, 1 << 3); b.writeBigUInt64LE(2000000n, 230 * 2); addChecksum(b);
  d = decodeAtaIdentify(b); assert.equal(d.capacity.accessibleSectors, 2000000n); assert.equal(d.capacity.extended, 2000000n);
});

test('logical and physical sector sizes follow word 106 (bit 12: words 117-118 give the size in 16-bit words; bit 13 with bits 3:0: logical per physical)', () => {
  const b = fixture(); W(b, 106, 0x7003); b.writeUInt32LE(2048, 117 * 2); addChecksum(b); // 2048 words = 4096 bytes
  const d = decodeAtaIdentify(b);
  assert.equal(d.sector.logicalBytes, 4096); assert.equal(d.sector.physicalBytes, 32768);
});

test('word 106 with its validity gate failing is unknown (null), never a default 512', () => {
  const b = fixture(); W(b, 106, 0x0000); addChecksum(b);
  assert.equal(decodeAtaIdentify(b).sector.logicalBytes, null);
});

test('security: SEC1 when supported and not enabled; locked with frozen is inconsistent', () => {
  const b = fixture(); W(b, 82, 0x4003); W(b, 128, (1 << 0) | (1 << 5)); addChecksum(b); // word 82 bit 1 = security supported
  let d = decodeAtaIdentify(b);
  assert.equal(d.security.supported, true); assert.equal(d.security.secState, 'SEC1'); assert.equal(d.security.enhancedErase, true);
  assert.equal(d.valid, true);
  W(b, 128, (1 << 0) | (1 << 2) | (1 << 3)); addChecksum(b);
  d = decodeAtaIdentify(b); assert.equal(d.security.secState, 'inconsistent'); assert.equal(d.valid, false);
});

test('security copies in words 82/85 that disagree with word 128 make the block inconsistent (their gates pass)', () => {
  const b = fixture(); W(b, 128, (1 << 0) | (1 << 1)); addChecksum(b); // supported and enabled, but word 82 bit 1 = 0
  const d = decodeAtaIdentify(b); assert.equal(d.security.inconsistent, true); assert.equal(d.valid, false);
});

test('packet device (word 0 bit 15) and incomplete identify (word 0 bit 2, or word 2 = 37C8h or 8C73h) make the block invalid', () => {
  const packet = fixture(); W(packet, 0, 0x8000); addChecksum(packet);
  assert.equal(decodeAtaIdentify(packet).packetDevice, true); assert.equal(decodeAtaIdentify(packet).valid, false);
  const word2 = fixture(); W(word2, 2, 0x37c8); addChecksum(word2);
  assert.equal(decodeAtaIdentify(word2).incomplete, true); assert.equal(decodeAtaIdentify(word2).valid, false);
  const bit2 = fixture(); W(bit2, 0, 0x0004); addChecksum(bit2);
  assert.equal(decodeAtaIdentify(bit2).incomplete, true);
});

test('media from word 217: 0001h is SSD, 0401h-FFFEh is HDD, others unknown; raw word kept', () => {
  const b = fixture(); addChecksum(b);
  assert.deepEqual(decodeAtaIdentify(b).media, { kind: 'ssd', rotationWord: 1 });
  W(b, 217, 7200); addChecksum(b); assert.equal(decodeAtaIdentify(b).media.kind, 'hdd');
  W(b, 217, 0x0002); addChecksum(b); assert.equal(decodeAtaIdentify(b).media.kind, null);
});

test('WWN (words 108-111, most significant word first) is reported only when word 84 bit 8 is set', () => {
  const b = fixture(); W(b, 108, 0x5000); W(b, 109, 0x0000); W(b, 110, 0xabcd); W(b, 111, 0x0123); addChecksum(b);
  assert.equal(decodeAtaIdentify(b).wwn, '50000000abcd0123');
  W(b, 84, 0x4000 | (1 << 5)); addChecksum(b); assert.equal(decodeAtaIdentify(b).wwn, null);
});

test('transport word 222: type from bits 15:12 and major bits 11:0 kept; FFFFh, 0000h and E000h are not valid', () => {
  const b = fixture(); addChecksum(b);
  assert.deepEqual(decodeAtaIdentify(b).transport, { word: 0x1005, valid: true, type: 1, majorBits: 5 });
  W(b, 222, 0xffff); addChecksum(b); assert.equal(decodeAtaIdentify(b).transport.valid, false);
});

test('the decoder never throws on hostile bytes and keeps the full raw block; a wrong length is refused', () => {
  for (let seed = 0; seed < 64; seed++) {
    const b = Buffer.alloc(512); for (let i = 0; i < 512; i++) b[i] = (i * 131 + seed * 17) & 0xff;
    assert.equal(decodeAtaIdentify(b).raw.length, 1024);
  }
  assert.throws(() => decodeAtaIdentify(Buffer.alloc(511)), RangeError);
});

test('decodeAtaErase output (pinned shape and values; erase time is an object, not a number)', () => {
  const words = new Uint16Array(256); words[59] = 0xf000; words[128] = 0x0023; words[89] = 0x0002;
  const none = { minutes: null, atLeast: false, format: 'short', raw: 0 };
  assert.deepEqual(decodeAtaErase(words), {
    sanitize: { supported: true, cryptoScramble: true, overwrite: true, blockErase: true },
    media: { kind: null, rotationWord: 0 },
    security: { supported: true, enabled: true, locked: false, frozen: false, countExpired: false, enhancedErase: true,
      eraseTime: { minutes: 4, atLeast: false, format: 'short', raw: 2 }, enhancedEraseTime: none },
  });
});

// ACS-4 9.11.8.4/9.11.8.5 (Tables 257-260): bit 15 selects the format. Short: bits 7:0, 255 = more than
// 508 minutes. Extended: bits 14:0, 32767 = more than 65,532 minutes. 0 = not reported. Stray bits are never read.
test('erase time, short format (bit 15 = 0): value x 2 minutes; 255 is "more than 508"; 0 is not reported', () => {
  assert.deepEqual(decodeEraseTime(0x0002), { minutes: 4, atLeast: false, format: 'short', raw: 2 });
  assert.deepEqual(decodeEraseTime(0x00fe), { minutes: 508, atLeast: false, format: 'short', raw: 0xfe }, '254 is an exact 508, not a floor');
  assert.deepEqual(decodeAtaErase(Object.assign(new Uint16Array(256), { 89: 0x00ff })).security.eraseTime, { minutes: 508, atLeast: true, format: 'short', raw: 0xff });
  assert.deepEqual(decodeEraseTime(0x0000), { minutes: null, atLeast: false, format: 'short', raw: 0 });
});

test('erase time, short format ignores bits 14:8 (reserved): 0x0102 is 4 minutes, not 516', () => {
  assert.deepEqual(decodeEraseTime(0x0102), { minutes: 4, atLeast: false, format: 'short', raw: 0x0102 });
  // 0x7FFF has bit 15 clear, so it is short format with value 255: "more than 508", not "65,534".
  assert.deepEqual(decodeEraseTime(0x7fff), { minutes: 508, atLeast: true, format: 'short', raw: 0x7fff });
});

test('erase time, extended format (bit 15 = 1): bits 14:0; 32767 is "more than 65,532"; 0 is not reported', () => {
  assert.deepEqual(decodeEraseTime(0x8000 | 100), { minutes: 200, atLeast: false, format: 'extended', raw: 0x8064 });
  assert.deepEqual(decodeEraseTime(0x8000 | 32766), { minutes: 65532, atLeast: false, format: 'extended', raw: 0xfffe });
  assert.deepEqual(decodeEraseTime(0xffff), { minutes: 65532, atLeast: true, format: 'extended', raw: 0xffff });
  assert.deepEqual(decodeEraseTime(0x8000), { minutes: null, atLeast: false, format: 'extended', raw: 0x8000 });
});

test('erase time: normal word 89 and enhanced word 90 are decoded separately, each with its own format', () => {
  const w = new Uint16Array(256); w[89] = 0x8000 | 300; w[90] = 0x0000;
  const s = decodeAtaErase(w).security;
  assert.deepEqual(s.eraseTime, { minutes: 600, atLeast: false, format: 'extended', raw: 0x812c });
  assert.deepEqual(s.enhancedEraseTime, { minutes: null, atLeast: false, format: 'short', raw: 0 });
});

// Table A-8 rows for ATA sanitize: block erase SSD purge, HDD not listed; crypto scramble purge on both;
// overwrite SSD not in the SSD rows, HDD purge. Every cell is pinned, unknown media gives no class.
test('ATA Sanitize intended class by media: block SSD purge, crypto purge on both, overwrite HDD purge only', () => {
  const m = (id) => ATA_METHODS.find((x) => x.id === id);
  const cell = (id, media) => ataAssurance(m(id), media);
  assert.equal(cell('ata-sanitize-block', 'ssd'), 'purge'); assert.equal(cell('ata-sanitize-block', 'hdd'), null); assert.equal(cell('ata-sanitize-block', null), null);
  assert.equal(cell('ata-sanitize-crypto', 'ssd'), 'purge'); assert.equal(cell('ata-sanitize-crypto', 'hdd'), 'purge'); assert.equal(cell('ata-sanitize-crypto', null), null);
  assert.equal(cell('ata-sanitize-overwrite', 'ssd'), null); assert.equal(cell('ata-sanitize-overwrite', 'hdd'), 'purge'); assert.equal(cell('ata-sanitize-overwrite', null), null);
});

test('media kind from IDENTIFY word 217 (0001h SSD, 0401h-FFFEh HDD, else unknown) is kept in the erase decode', () => {
  const at = (rot) => { const w = new Uint16Array(256); w[217] = rot; return decodeAtaErase(w).media; };
  assert.deepEqual(at(0x0001), { kind: 'ssd', rotationWord: 1 });
  assert.deepEqual(at(0x0401), { kind: 'hdd', rotationWord: 0x0401 });
  assert.deepEqual(at(0x0000), { kind: null, rotationWord: 0 });
  assert.deepEqual(at(0x0002), { kind: null, rotationWord: 2 });
});

// NIST SP 800-88 Rev. 1 Table A-8, ATA SSD and ATA HDD rows: Security Erase classes depend on media.
test('Security Erase intended class by media: enhanced SSD clear, enhanced HDD purge, normal SSD clear, normal HDD and unknown null', () => {
  const enh = ATA_METHODS.find((m) => m.id === 'ata-security-erase-enhanced'), norm = ATA_METHODS.find((m) => m.id === 'ata-security-erase');
  assert.equal(ataAssurance(enh, 'ssd'), 'clear'); assert.equal(ataAssurance(enh, 'hdd'), 'purge'); assert.equal(ataAssurance(enh, null), null);
  assert.equal(ataAssurance(norm, 'ssd'), 'clear'); assert.equal(ataAssurance(norm, 'hdd'), null); assert.equal(ataAssurance(norm, null), null);
});

test('an all-zero or all-FFh 512-byte block is no data: blank is set and valid is false', () => {
  const zero = Buffer.alloc(512); const dz = decodeAtaIdentify(zero);
  assert.equal(dz.blank, 'zero'); assert.equal(dz.valid, false);
  const ff = Buffer.alloc(512, 0xff); const df = decodeAtaIdentify(ff);
  assert.equal(df.blank, 'ff'); assert.equal(df.valid, false);
  assert.equal(blankBlock(Buffer.alloc(512, 1)), null);
});

test('valid needs word 0 nonzero or word 83 valid: a block with neither is invalid even with a good checksum', () => {
  const b = fixture(); W(b, 0, 0x0000); W(b, 83, 0x0000); addChecksum(b);
  const d = decodeAtaIdentify(b);
  assert.equal(d.checksum, 'ok'); assert.equal(d.blank, null); assert.equal(d.valid, false);
});

test('strings: a non-printable byte gives text null with the raw hex kept; a real trailing ? is never trimmed', () => {
  const bad = fixture(); bad[20] = 0x01; addChecksum(bad); // inside the serial words
  const d = decodeAtaIdentify(bad);
  assert.equal(d.strings.serial.text, null); assert.equal(d.strings.serial.rawHex.length, 40);
  const q = fixture(); putText(q, 10, 10, 'SN-7?'); addChecksum(q);
  assert.equal(decodeAtaIdentify(q).strings.serial.text, 'SN-7?');
  const spaces = fixture(); putText(spaces, 10, 10, '  A B  '); addChecksum(spaces);
  assert.equal(decodeAtaIdentify(spaces).strings.serial.text, '  A B');
});

// Hidden = native max - accessible max (sectors), plus DCO hidden when the DCO max is above native.
// A missing input is "not read" (checked false, sectors null), never zero. Values may be BigInt (IDENTIFY decode).
test('hiddenAreaOf: HPA sectors from native minus accessible; DCO above native adds; a missing input is not checked', () => {
  assert.deepEqual(hiddenAreaOf({ accessible: 1000, native: 1000, dco: 1000 }), { checked: true, sectors: 0, hpa: 0, dcoHidden: 0, bytes: 0 });
  assert.deepEqual(hiddenAreaOf({ accessible: 1000n, native: 1008, dco: 1008 }), { checked: true, sectors: 8, hpa: 8, dcoHidden: 0, bytes: 8 * 512 });
  assert.deepEqual(hiddenAreaOf({ accessible: 1000, native: 1000, dco: 1016 }), { checked: true, sectors: 16, hpa: 0, dcoHidden: 16, bytes: 16 * 512 });
  assert.deepEqual(hiddenAreaOf({ accessible: 1000, native: null, dco: 1000 }), { checked: false, sectors: null, reason: 'native max or DCO max not read' });
  assert.equal(hiddenAreaOf({ accessible: 1000, native: 1000, dco: undefined }).checked, false, 'DCO not read is not checked');
  assert.equal(hiddenAreaOf({ accessible: 1000, native: 1000, dco: 1000, sectorBytes: 4096 }).bytes, 0);
  assert.equal(hiddenAreaOf({ accessible: 1000, native: 1002, dco: 1002, sectorBytes: 4096 }).bytes, 2 * 4096);
});

// Planner text (verbatim where it fits the sentence length).
test('hiddenAreaWarning: hidden sectors name the count and GB; not checked says the Clear class is withheld', () => {
  assert.match(hiddenAreaWarning({ checked: true, sectors: 8, bytes: 8 * 512 }), /^8 sectors \(0\.0 GB\) are hidden from the operating system \(Host Protected Area or Accessible Max Address\)\./);
  assert.match(hiddenAreaWarning({ checked: true, sectors: 8, bytes: 8 * 512 }), /NIST SP 800-88 Rev\. 1 recommends removing such limits before sanitizing; Flash Eraser does not change them\./);
  assert.match(hiddenAreaWarning({ checked: false, sectors: null }), /Hidden-area check not run.*Clear class is withheld/);
});
