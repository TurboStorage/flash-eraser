import { openWindow, wiringBench } from '../kits/drive-wiring-test-kit.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeNativeMaxRegs, decodeDcoIdentify, nativeReadFor, readHiddenArea } from '../../src/ata/ata-hidden.js';
import { decodeAtaIdentify, decodeAtaErase, hiddenAreaOf } from '../../src/ata/ata.js';
import { queryAtaDrive } from '../../src/ata/ata-query.js';
import { planErase } from '../../src/erase/erase-plan.js';

// Fixtures are built from the field definitions only. Nothing here opens a device.
const SERIAL = 'SN-TEST-0002', MODEL = 'TEST MODEL HID';
function putText(b, startWord, words, text) {
  const s = text.padEnd(words * 2, ' ');
  for (let i = 0; i < words; i++) { b[(startWord + i) * 2] = s.charCodeAt(i * 2 + 1); b[(startWord + i) * 2 + 1] = s.charCodeAt(i * 2); }
}
// IDENTIFY DEVICE block. over.w82 / w83 / w86 / w119 set the support words; over.count fills words 100-103 (48-bit
// count); over.lba28 fills words 60-61 (28-bit count, used when the 48-bit feature set bit is clear).
function identifyBlock(over = {}) {
  const b = Buffer.alloc(512);
  const W = (i, v) => b.writeUInt16LE(v & 0xffff, i * 2);
  putText(b, 10, 10, SERIAL); putText(b, 27, 20, MODEL);
  W(0, 0x0000); W(82, over.w82 ?? 0x4001); W(83, over.w83 ?? 0x4400); W(84, 0x4000); W(85, 0x4000);
  W(86, over.w86 ?? 0x0000); W(106, 0x4000); W(119, over.w119 ?? 0x0000); W(128, 0); W(217, 1); W(222, 0x1005);
  if (over.count !== undefined) b.writeBigUInt64LE(BigInt(over.count), 200);
  if (over.lba28 !== undefined) { W(60, Number(over.lba28 & 0xffffn)); W(61, Number(BigInt(over.lba28) >> 16n)); }
  // over.ext: words 230-233 (Accessible Max Address, used as the accessible count when word 69 bit 3 is set).
  if (over.ext !== undefined) { W(69, 0x0008); b.writeBigUInt64LE(BigInt(over.ext), 230 * 2); }
  b[510] = 0xa5; b[511] = 0; b[511] = (-b.reduce((n, x) => n + x, 0)) & 0xff;
  return b;
}
// Output task files of GET NATIVE MAX ADDRESS EXT / READ NATIVE MAX ADDRESS EXT (48-bit): LBA 23:0 in CurrentTaskFile
// LBA registers, LBA 47:24 in PreviousTaskFile (HOB) LBA registers. F8h (28-bit): LBA 23:0 in CurrentTaskFile, and
// LBA 27:24 in the DEVICE register bits 3:0 of CurrentTaskFile (hdparm 9.65 do_get_native_max_sectors reads
// r.lob.dev & 0x0f << 24; the ATA Status Return carries the DEVICE byte, bit 6 = LBA mode). ACS-4 Table 322: LBA = maximum LBA.
function regsFor(maxLba, { lba48 = true, hob = true, status = 0x50, err = 0 } = {}) {
  const cur = Buffer.alloc(8), prev = Buffer.alloc(8), m = BigInt(maxLba);
  const lo = m & 0xffffffn;
  cur[0] = err; cur[2] = Number(lo & 0xffn); cur[3] = Number((lo >> 8n) & 0xffn); cur[4] = Number((lo >> 16n) & 0xffn);
  cur[5] = 0x40; cur[6] = status;
  if (lba48 && hob) { const h = m >> 24n; prev[2] = Number(h & 0xffn); prev[3] = Number((h >> 8n) & 0xffn); prev[4] = Number((h >> 16n) & 0xffn); }
  if (!lba48) cur[5] = 0x40 | Number((m >> 24n) & 0x0fn);
  return { cur, prev };
}
// DCO IDENTIFY: word 0 revision, words 3-5 the 48-bit max LBA (hdparm identify.c dco_identify_print adds 1 for
// "Real max sectors"), word 255 low byte A5h, byte 511 the 2's complement checksum (hdparm dco_verify_checksum).
function dcoBlock(maxLba, { rev = 2, badChecksum = false, kludge = false } = {}) {
  const b = Buffer.alloc(512), m = BigInt(maxLba);
  b.writeUInt16LE(rev, 0); b.writeUInt32LE(Number(m & 0xffffffffn), 6); b.writeUInt16LE(Number((m >> 32n) & 0xffffn), 10);
  if (kludge) b.writeUInt16LE(0x0001, 416);
  b[510] = 0xa5;
  let sum = 0; for (let i = 0; i < 310; i++) sum += b[i];
  if (b.readUInt16LE(416) !== 0) sum += b[416] + b[417];
  sum += b[510];
  b[511] = (-sum) & 0xff; if (badChecksum) b[511] ^= 0x01;
  return b;
}
const hex = (b) => b.toString('hex');

// ---- register decode (ACS-4 Table 322, hdparm 9.65 do_get_native_max_sectors) ----

test('48-bit native max: low 24 bits from CurrentTaskFile LBA registers, bits 47:24 from the HOB (PreviousTaskFile) LBA registers', () => {
  for (const m of [999999n, 1000007n, (1n << 30n) + 5n, (1n << 47n) + 123n]) {
    const r = decodeNativeMaxRegs('get-native-max', regsFor(m));
    assert.equal(r.maxLba, m, String(m));
    assert.equal(decodeNativeMaxRegs('read-native-max-ext', regsFor(m)).maxLba, m, `27h ${m}`);
  }
});

test('the native max keeps its raw register bytes next to the decoded value', () => {
  const r = decodeNativeMaxRegs('get-native-max', regsFor(1000007n));
  assert.equal(r.raw.cur, hex(regsFor(1000007n).cur)); assert.equal(r.raw.prev, hex(regsFor(1000007n).prev));
});

test('28-bit READ NATIVE MAX ADDRESS (F8h): bits 27:24 come from the DEVICE register bits 3:0 (hdparm 9.65 "(r.lob.dev & 0x0f) << 24")', () => {
  const m = (1n << 27n) + 5n;
  assert.equal(decodeNativeMaxRegs('read-native-max', regsFor(m, { lba48: false })).maxLba, m);
  // Device nibble 8 with HOB LBA-low 0: the decode must take the device nibble.
  const dev8 = regsFor(5n, { lba48: false }); dev8.cur[5] = 0x48;
  assert.equal(decodeNativeMaxRegs('read-native-max', dev8).maxLba, (8n << 24n) + 5n, 'device nibble read');
});

test('28-bit F8h: the HOB LBA-low register is not read, so a HOB nibble with a zero device nibble decodes to zero top bits', () => {
  // HOB LBA-low = 0x08 (would mean bits 27:24 = 8 if read), device nibble 0: the answer must be 5, not 8<<24 + 5.
  const hobOnly = regsFor(5n, { lba48: false }); hobOnly.prev[2] = 0x08; hobOnly.cur[5] = 0x40;
  assert.equal(decodeNativeMaxRegs('read-native-max', hobOnly).maxLba, 5n, 'HOB register ignored');
});

test('28-bit F8h: only device bits 3:0 count; the LBA-mode bit 6 and the other device bits are masked out', () => {
  const top = (cur5) => { const r = regsFor(5n, { lba48: false }); r.cur[5] = cur5; return decodeNativeMaxRegs('read-native-max', r).maxLba; };
  assert.equal(top(0x4f), (0x0fn << 24n) + 5n, 'bits 3:0 all set, bit 6 set');
  assert.equal(top(0xe3), (0x03n << 24n) + 5n, 'bits 7:5 set are masked out');
  assert.equal(top(0x40), 5n, 'LBA mode bit alone adds nothing');
});

test('a register return with ERR, DF or DRQ set is refused, with status and error in the message', () => {
  for (const status of [0x51, 0x70, 0x58]) {
    assert.throws(() => decodeNativeMaxRegs('get-native-max', regsFor(1000n, { status })), /ATA status 0x/);
  }
  assert.throws(() => decodeNativeMaxRegs('get-native-max', regsFor(1000n, { status: 0x51, err: 0x04 })), /error 0x04/);
});

test('register blocks of the wrong length, and names that are not register reads, are refused', () => {
  assert.throws(() => decodeNativeMaxRegs('get-native-max', { cur: Buffer.alloc(7), prev: Buffer.alloc(8) }), RangeError);
  assert.throws(() => decodeNativeMaxRegs('get-native-max', { cur: Buffer.alloc(8), prev: undefined }), RangeError);
  assert.throws(() => decodeNativeMaxRegs('identify', regsFor(1n)), RangeError);
});

// ---- DCO IDENTIFY (hdparm identify.c / hdparm.c) ----

test('DCO IDENTIFY: words 3-5 are the 48-bit max LBA; the 2 s-complement checksum must hold', () => {
  const r = decodeDcoIdentify(dcoBlock(1000007n));
  assert.equal(r.maxLba, 1000007n); assert.equal(r.revision, 2);
  assert.equal(decodeDcoIdentify(dcoBlock((1n << 40n) + 9n)).maxLba, (1n << 40n) + 9n);
});

test('DCO IDENTIFY: a bad checksum is refused, and so is an unknown revision (hdparm prints those as unknown)', () => {
  assert.throws(() => decodeDcoIdentify(dcoBlock(1000n, { badChecksum: true })), /checksum/);
  assert.throws(() => decodeDcoIdentify(dcoBlock(1000n, { rev: 0 })), /revision/);
  assert.throws(() => decodeDcoIdentify(dcoBlock(1000n, { rev: 3 })), /revision/);
  assert.throws(() => decodeDcoIdentify(Buffer.alloc(511)), RangeError);
});

test('DCO IDENTIFY: hdparm\'s word-208 checksum rule is applied (a non-zero word 208 is added to the sum)', () => {
  assert.equal(decodeDcoIdentify(dcoBlock(77n, { kludge: true })).maxLba, 77n);
});

// ---- Which read (AMAC first, then HPA; DCO only when its gate says so) ----

test('AMA supported: GET NATIVE MAX ADDRESS EXT (78h), whatever the HPA bit says', () => {
  assert.deepEqual(nativeReadFor({ amac: true, hpa: false, lba48: true }), { name: 'get-native-max', lba48: true });
  assert.deepEqual(nativeReadFor({ amac: true, hpa: true, lba48: true }), { name: 'get-native-max', lba48: true });
});

test('AMA not supported and HPA supported: 27h when the 48-bit feature set is on, F8h when it is off', () => {
  assert.deepEqual(nativeReadFor({ amac: false, hpa: true, lba48: true }), { name: 'read-native-max-ext', lba48: true });
  assert.deepEqual(nativeReadFor({ amac: false, hpa: true, lba48: false }), { name: 'read-native-max', lba48: false });
});

test('AMA and HPA both reported unsupported: no native read at all (checked, none)', () => {
  assert.deepEqual(nativeReadFor({ amac: false, hpa: false, lba48: true }), { name: null });
});

test('an unknown gate is not checked, never unsupported: word 119 not valid, word 82 not valid, word 83 not valid', () => {
  assert.equal(nativeReadFor({ amac: null, hpa: false, lba48: true }).notChecked, true);
  assert.match(nativeReadFor({ amac: null, hpa: false, lba48: true }).reason, /word 119/);
  assert.match(nativeReadFor({ amac: false, hpa: null, lba48: true }).reason, /word 82/);
  assert.match(nativeReadFor({ amac: false, hpa: true, lba48: null }).reason, /word 83/);
});

test('IDENTIFY decode: AMA gate needs word 86 bit 15 and a valid word 119; HPA and DCO gates need a valid word 82 / 83', () => {
  const ama = decodeAtaIdentify(identifyBlock({ w86: 0x8000, w119: 0x4100 })).hiddenArea;
  assert.equal(ama.amacSupported, true); assert.equal(ama.hpaSupported, false); assert.equal(ama.dcoSupported, false);
  const hpa = decodeAtaIdentify(identifyBlock({ w82: 0x4401, w83: 0x4c00 })).hiddenArea;
  assert.equal(hpa.amacSupported, null, 'word 86 bit 15 clear: AMA support unknown');
  assert.equal(hpa.hpaSupported, true); assert.equal(hpa.dcoSupported, true);
  const invalid = decodeAtaIdentify(identifyBlock({ w86: 0x8000, w119: 0x0100 })).hiddenArea;
  assert.equal(invalid.amacSupported, null, 'word 119 bit 14 clear: not valid');
});

// ---- the read path end to end through readHiddenArea (fixture registers, no device) ----

// Fake readers that record every read name. readRegs serves register blocks, readData serves 512-byte blocks.
function fakeHidden(regsByName, dataByName = {}) {
  const reads = [];
  const readRegs = async (name) => { reads.push(name); const v = regsByName[name]; if (v instanceof Error) throw v; if (!v) throw new Error(`no fixture ${name}`); return v; };
  const readData = async (name) => { reads.push(name); const v = dataByName[name]; if (v instanceof Error) throw v; if (!v) throw new Error(`no fixture ${name}`); return { raw: v }; };
  return { readRegs, readData, reads };
}
const ACC = 1000000n;

test('AMA, 0 hidden sectors: checked, zero, and only GET NATIVE MAX ADDRESS EXT is sent', async () => {
  const f = fakeHidden({ 'get-native-max': regsFor(999999n) });
  const r = await readHiddenArea({ accessibleSectors: ACC, gates: { amac: true, hpa: false, lba48: true, dco: false }, readRegs: f.readRegs, readData: f.readData });
  assert.deepEqual(r.planner, { checked: true, sectors: 0, hpa: 0, dcoHidden: 0, bytes: 0 });
  assert.deepEqual(f.reads, ['get-native-max']);
});

test('AMA with N hidden sectors: the count is native minus accessible, in sectors and bytes', async () => {
  const f = fakeHidden({ 'get-native-max': regsFor(1000007n) });
  const r = await readHiddenArea({ accessibleSectors: ACC, gates: { amac: true, hpa: false, lba48: true, dco: false }, readRegs: f.readRegs, readData: f.readData });
  assert.equal(r.planner.checked, true); assert.equal(r.planner.sectors, 8); assert.equal(r.planner.hpa, 8); assert.equal(r.planner.bytes, 8 * 512);
});

test('off by one: accessible count 1000 with native max LBA 1000 hides 1 sector; native max LBA 999 hides none', async () => {
  const gates = { amac: true, hpa: false, lba48: true, dco: false };
  const one = await readHiddenArea({ accessibleSectors: 1000n, gates, ...fakeHidden({ 'get-native-max': regsFor(1000n) }) });
  assert.equal(one.planner.sectors, 1);
  const none = await readHiddenArea({ accessibleSectors: 1000n, gates, ...fakeHidden({ 'get-native-max': regsFor(999n) }) });
  assert.equal(none.planner.checked, true); assert.equal(none.planner.sectors, 0);
});

test('HPA 48-bit: 27h is sent and its registers decode the same way', async () => {
  const f = fakeHidden({ 'read-native-max-ext': regsFor(1000007n) });
  const r = await readHiddenArea({ accessibleSectors: ACC, gates: { amac: false, hpa: true, lba48: true, dco: false }, readRegs: f.readRegs, readData: f.readData });
  assert.equal(r.planner.sectors, 8); assert.deepEqual(f.reads, ['read-native-max-ext']);
});

test('HPA 28-bit: F8h is sent (28-bit feature set only) and a 28-bit accessible max decodes', async () => {
  const f = fakeHidden({ 'read-native-max': regsFor(1000007n, { lba48: false }) });
  const r = await readHiddenArea({ accessibleSectors: ACC, gates: { amac: false, hpa: true, lba48: false, dco: false }, readRegs: f.readRegs, readData: f.readData });
  assert.equal(r.planner.sectors, 8); assert.deepEqual(f.reads, ['read-native-max']);
});

test('DCO absent (word 83 bit 11 clear): no DCO read; DCO adds nothing', async () => {
  const f = fakeHidden({ 'get-native-max': regsFor(999999n) });
  const r = await readHiddenArea({ accessibleSectors: ACC, gates: { amac: true, hpa: false, lba48: true, dco: false }, readRegs: f.readRegs, readData: f.readData });
  assert.equal(r.planner.dcoHidden, 0); assert.equal(f.reads.includes('dco-identify'), false);
});

test('DCO present with a factory max above native: the DCO part is counted as hidden', async () => {
  // native LBA 999,999 (1,000,000 sectors, nothing HPA-hidden); DCO factory max LBA 1,000,007 hides 8 sectors.
  const f = fakeHidden({ 'get-native-max': regsFor(999999n) }, { 'dco-identify': dcoBlock(1000007n) });
  const r = await readHiddenArea({ accessibleSectors: ACC, gates: { amac: true, hpa: false, lba48: true, dco: true }, readRegs: f.readRegs, readData: f.readData });
  assert.equal(r.planner.checked, true); assert.equal(r.planner.dcoHidden, 8); assert.equal(r.planner.sectors, 8);
  assert.deepEqual(f.reads, ['get-native-max', 'dco-identify']);
});

test('nothing supported (AMA, HPA and DCO all reported 0): checked, zero, and no read at all', async () => {
  const f = fakeHidden({}, {});
  const r = await readHiddenArea({ accessibleSectors: ACC, gates: { amac: false, hpa: false, lba48: true, dco: false }, readRegs: f.readRegs, readData: f.readData });
  assert.deepEqual(r.planner, { checked: true, sectors: 0, hpa: 0, dcoHidden: 0, bytes: 0 });
  assert.deepEqual(f.reads, []);
});

test('DCO gate not reported (word 83 not valid): not checked, even when the native max is zero', async () => {
  const f = fakeHidden({ 'get-native-max': regsFor(999999n) });
  const r = await readHiddenArea({ accessibleSectors: ACC, gates: { amac: true, hpa: false, lba48: true, dco: null }, readRegs: f.readRegs, readData: f.readData });
  assert.equal(r.planner.checked, false); assert.match(r.planner.reason, /DCO support not reported/);
});

test('failures are "not checked", each with its reason: native read fails, DCO read fails, DCO checksum bad, DCO reply refused', async () => {
  const gates = { amac: true, hpa: false, lba48: true, dco: false };
  const failed = await readHiddenArea({ accessibleSectors: ACC, gates, ...fakeHidden({ 'get-native-max': new Error('ATA status 0x51 error 0x04') }) });
  assert.equal(failed.planner.checked, false); assert.match(failed.planner.reason, /get-native-max failed: ATA status 0x51/);
  const withDco = { ...gates, dco: true };
  const dcoFail = await readHiddenArea({ accessibleSectors: ACC, gates: withDco, ...fakeHidden({ 'get-native-max': regsFor(999999n) }, { 'dco-identify': new Error('no') }) });
  assert.equal(dcoFail.planner.checked, false); assert.match(dcoFail.planner.reason, /dco-identify failed/);
  const dcoBad = await readHiddenArea({ accessibleSectors: ACC, gates: withDco, ...fakeHidden({ 'get-native-max': regsFor(999999n) }, { 'dco-identify': dcoBlock(999999n, { badChecksum: true }) }) });
  assert.equal(dcoBad.planner.checked, false); assert.match(dcoBad.planner.reason, /dco-identify reply refused: DCO IDENTIFY checksum/);
  const noAccessible = await readHiddenArea({ accessibleSectors: null, gates, ...fakeHidden({}) });
  assert.equal(noAccessible.planner.checked, false); assert.match(noAccessible.planner.reason, /accessible capacity not read/);
});

test('a native max below the accessible max is not checked (HOB bytes dropped or truncated)', async () => {
  const f = fakeHidden({ 'get-native-max': regsFor(999999n, { hob: false }) });
  const r = await readHiddenArea({ accessibleSectors: ACC + 5000000n, gates: { amac: true, hpa: false, lba48: true, dco: false }, readRegs: f.readRegs, readData: f.readData });
  assert.equal(r.planner.checked, false); assert.match(r.planner.reason, /below the accessible max/);
});

test('a 48-bit native max with zero HOB bytes on a drive above 2^24 sectors is not checked', async () => {
  const big = (1n << 24n) + 100n;
  const f = fakeHidden({ 'get-native-max': regsFor(big + 4n, { hob: false }) });
  const r = await readHiddenArea({ accessibleSectors: big, gates: { amac: true, hpa: false, lba48: true, dco: false }, readRegs: f.readRegs, readData: f.readData });
  assert.equal(r.planner.checked, false); assert.match(r.planner.reason, /HOB registers not returned/);
});

test('an accessible max above the DCO max is inconsistent: not checked', async () => {
  const f = fakeHidden({ 'get-native-max': regsFor(999999n) }, { 'dco-identify': dcoBlock(10n) });
  const r = await readHiddenArea({ accessibleSectors: ACC, gates: { amac: true, hpa: false, lba48: true, dco: true }, readRegs: f.readRegs, readData: f.readData });
  assert.equal(r.planner.checked, false); assert.match(r.planner.reason, /above the DCO max/);
});

test('a DCO max below the native max is not checked (accessible 1,000,000 <= DCO 1,000,003 < native 1,000,008)', async () => {
  const f = fakeHidden({ 'get-native-max': regsFor(1000007n) }, { 'dco-identify': dcoBlock(1000002n) });
  const r = await readHiddenArea({ accessibleSectors: ACC, gates: { amac: true, hpa: false, lba48: true, dco: true }, readRegs: f.readRegs, readData: f.readData });
  assert.equal(r.planner.checked, false); assert.match(r.planner.reason, /DCO max below native max/);
});

test('a 48-bit native max with zero HOB bytes is refused when IDENTIFY words 100-103 say >= 2^24, even if the accessible count is small', async () => {
  // Accessible count from another source is 1,000,000 (below 2^24); words 100-103 (48-bit max) say 2^24 + 100.
  const f = fakeHidden({ 'get-native-max': regsFor(999999n, { hob: false }) });
  const r = await readHiddenArea({ accessibleSectors: ACC, max48Sectors: (1n << 24n) + 100n, gates: { amac: true, hpa: false, lba48: true, dco: false }, readRegs: f.readRegs, readData: f.readData });
  assert.equal(r.planner.checked, false); assert.match(r.planner.reason, /HOB registers not returned/);
});

test('words 100-103 below 2^24 and a small accessible count with zero HOB bytes stay checked (current logic kept)', async () => {
  const f = fakeHidden({ 'get-native-max': regsFor(999999n, { hob: false }) });
  const r = await readHiddenArea({ accessibleSectors: ACC, max48Sectors: 1000000n, gates: { amac: true, hpa: false, lba48: true, dco: false }, readRegs: f.readRegs, readData: f.readData });
  assert.equal(r.planner.checked, true); assert.equal(r.planner.sectors, 0);
});

test('the result the planner gets is hiddenAreaOf\'s: sector counts from native and accessible max LBA + 1', () => {
  assert.deepEqual(hiddenAreaOf({ accessible: 1000n, native: 1001n, dco: 1001n }), { checked: true, sectors: 1, hpa: 1, dcoHidden: 0, bytes: 512 });
});

// ---- end to end: IDENTIFY and register fixtures -> queryAtaDrive -> observation.hiddenArea -> planErase -> row ----

const sata = { bus: 'sata', path: '\\\\.\\PhysicalDrive4', serial: SERIAL, model: MODEL, size: 1e12 };
function e2eReader(id, regs, data = {}) {
  const calls = [];
  const readAta = async (name) => { calls.push(name); if (name === 'identify') return { raw: id }; if (data[name]) return { raw: data[name] }; throw new Error(`no fixture ${name}`); };
  const readAtaRegs = async (name) => { calls.push(name); if (regs instanceof Error) throw regs; return regs; };
  return { readAta, readAtaRegs, calls };
}
function overwriteRow(hiddenArea, id) {
  const words = new Uint16Array(256);
  for (let i = 0; i < 256; i++) words[i] = id.readUInt16LE(i * 2);
  const plan = planErase({ platform: 'win32', osBuild: 26300, device: sata, ataErase: decodeAtaErase(words), hiddenArea });
  return plan.methods.find((m) => m.method === 'overwrite');
}

test('end to end, 0 hidden: the query gives the planner a checked zero, and the overwrite row keeps Clear', async () => {
  const id = identifyBlock({ w86: 0x8000, w119: 0x4100, count: 1000000n });
  const reader = e2eReader(id, regsFor(999999n));
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta: reader.readAta, readAtaRegs: reader.readAtaRegs, driverService: 'storahci' });
  assert.equal(r.status, 'reported');
  assert.equal(r.hiddenArea.checked, true); assert.equal(r.hiddenArea.sectors, 0);
  assert.equal(overwriteRow(r.hiddenArea, id).assurance, 'clear');
  assert.ok(reader.calls.includes('get-native-max'));
});

test('end to end, N hidden: the same drive with native max LBA 1000007 withholds the overwrite Clear class', async () => {
  const id = identifyBlock({ w86: 0x8000, w119: 0x4100, count: 1000000n });
  const reader = e2eReader(id, regsFor(1000007n));
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta: reader.readAta, readAtaRegs: reader.readAtaRegs, driverService: 'storahci' });
  assert.equal(r.hiddenArea.sectors, 8);
  const row = overwriteRow(r.hiddenArea, id);
  assert.equal(row.assurance, null);
  assert.ok(row.warnings.some((x) => /^8 sectors \(0\.0 GB\) are hidden/.test(x)));
});

test('end to end, a failed native read: the overwrite row says hidden area not checked and Clear is withheld', async () => {
  const id = identifyBlock({ w86: 0x8000, w119: 0x4100, count: 1000000n });
  const reader = e2eReader(id, new Error('ATA status 0x51 error 0x04'));
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta: reader.readAta, readAtaRegs: reader.readAtaRegs, driverService: 'storahci' });
  assert.equal(r.hiddenArea.checked, false);
  const row = overwriteRow(r.hiddenArea, id);
  assert.equal(row.assurance, null); assert.equal(row.hiddenArea.checked, false);
});

test('end to end, DCO present and decoded: the DCO part counts as hidden (8 sectors) and the overwrite row withholds Clear', async () => {
  const id = identifyBlock({ w86: 0x8000, w119: 0x4100, w83: 0x4c00, count: 1000000n });
  const reader = e2eReader(id, regsFor(999999n), { 'dco-identify': dcoBlock(1000007n) });
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta: reader.readAta, readAtaRegs: reader.readAtaRegs, driverService: 'storahci' });
  assert.equal(r.hiddenArea.checked, true); assert.equal(r.hiddenArea.sectors, 8);
  assert.equal(overwriteRow(r.hiddenArea, id).assurance, null);
});

test('end to end: words 100-103 at 2^24 or more with zero HOB bytes are refused even when the accessible count (words 230-233) is small', async () => {
  const id = identifyBlock({ w86: 0x8000, w119: 0x4100, ext: 1000000n, count: (1n << 24n) + 100n });
  const reader = e2eReader(id, regsFor(999999n, { hob: false }));
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta: reader.readAta, readAtaRegs: reader.readAtaRegs, driverService: 'storahci' });
  assert.equal(r.hiddenArea.checked, false); assert.match(r.hiddenArea.reason, /HOB registers not returned/);
});

// ---- ATA Security Erase and Sanitize rows carry the same hidden-area gate as the NVMe overwrite row ----
function ataRows(hiddenArea, id) {
  const words = new Uint16Array(256);
  for (let i = 0; i < 256; i++) words[i] = id.readUInt16LE(i * 2);
  const plan = planErase({ platform: 'win32', osBuild: null, device: sata, ataErase: decodeAtaErase(words), hiddenArea });
  return Object.fromEntries(plan.methods.filter((m) => m.method.startsWith('ata-')).map((m) => [m.method, m]));
}

test('ATA Security Erase and Sanitize rows withhold their class when the hidden area is not checked or has hidden sectors', () => {
  const id = identifyBlock({ w86: 0x8000, w119: 0x4100, count: 1000000n });
  for (const hidden of [undefined, { checked: false, sectors: null, reason: 'not read' }, { checked: true, sectors: 8, hpa: 8, dcoHidden: 0, bytes: 4096 }]) {
    const rows = ataRows(hidden, id);
    assert.ok(rows['ata-security-erase'] && rows['ata-sanitize-block'], 'the ATA rows are planned');
    for (const row of Object.values(rows)) assert.equal(row.assurance, null, `${row.method} for ${JSON.stringify(hidden)}`);
  }
});

test('ATA rows keep their class with a checked zero, and carry the hidden-area observation the NVMe overwrite row carries', () => {
  const id = identifyBlock({ w86: 0x8000, w119: 0x4100, count: 1000000n });
  const hidden = { checked: true, sectors: 0, hpa: 0, dcoHidden: 0, bytes: 0 };
  const rows = ataRows(hidden, id);
  assert.equal(rows['ata-security-erase'].assurance, 'clear');
  assert.equal(rows['ata-sanitize-block'].assurance, 'purge');
  assert.deepEqual(rows['ata-security-erase'].hiddenArea, hidden);
});

// ---- the server's plan sites pass the observation's own planner inputs (ataErase, hiddenArea) ----
import { ataPlanInputs } from '../../src/ata/ata-query.js';
import { readFileSync } from 'node:fs';

test('ataPlanInputs passes the observation\'s ataErase and hiddenArea, and null when absent', () => {
  assert.deepEqual(ataPlanInputs(null), { ataErase: null, hiddenArea: null });
  assert.deepEqual(ataPlanInputs({ status: 'unavailable' }), { ataErase: null, hiddenArea: null });
});

test('SATA plan through the observation: ataErase and hiddenArea from the query reach planErase; 0 hidden Clear, N hidden withheld', async () => {
  const id = identifyBlock({ w86: 0x8000, w119: 0x4100, count: 1000000n });
  const zero = await queryAtaDrive(sata, { platform: 'win32', ...e2eReaders(id, regsFor(999999n)), driverService: 'storahci' });
  const hidden = await queryAtaDrive(sata, { platform: 'win32', ...e2eReaders(id, regsFor(1000007n)), driverService: 'storahci' });
  assert.ok(zero.ataErase && typeof zero.ataErase === 'object', 'the observation carries ataErase');
  const planFor = (info) => planErase({ platform: 'win32', osBuild: null, device: sata, tcg: null, ...ataPlanInputs(info) });
  const rowOf = (p) => p.methods.find((m) => m.method === 'overwrite');
  assert.equal(rowOf(planFor(zero)).assurance, 'clear');
  assert.equal(rowOf(planFor(hidden)).assurance, null);
  assert.ok(rowOf(planFor(hidden)).warnings.some((x) => /^8 sectors/.test(x)));
  assert.equal(rowOf(planFor({ status: 'unavailable' })).hiddenArea.checked, false, 'no observation: not checked');
});

test('both server plan sites spread ataPlanInputs(info) into planErase (job runner plan and the elevated non-NVMe branch)', () => {
  const src = readFileSync(new URL('../../src/server/server.js', import.meta.url), 'utf8');
  const planLines = src.split('\n').filter((l) => /planErase\(/.test(l) && /ataPlanInputs\(/.test(l));
  assert.ok(planLines.length >= 2, `found ${planLines.length} server plan sites with ataPlanInputs`);
});

test('a SATA disk is read through the one ATA query, for the page and for the job runner', async (t) => {
  const b = wiringBench(t, 'ata');
  const w = await openWindow(t, b.make());
  const { plan, ...seen } = await w.look();
  assert.ok(plan?.methods?.length, 'the page plans from what was read');
  assert.equal(b.calls.reads, 1);
  const list = await w.list();
  const erase = await w.send('/api/erase', 'erase', { body: { ...seen, snapshot: list.snapshotId, method: 'ata-security-erase', confirm: 'ERASE' } });
  assert.ok(erase.json?.jobId, erase.text);
  assert.equal(b.calls.reads, 2, 'the job runner read it the same way');
  assert.equal((await w.finish(erase.json.jobId)).st.state, 'passed');
});

// Helper: the readers queryAtaDrive takes, built from one IDENTIFY block and one register reply.
function e2eReaders(id, regs) {
  const readAta = async (name) => { if (name === 'identify') return { raw: id }; throw new Error(`no fixture ${name}`); };
  const readAtaRegs = async () => regs;
  return { readAta, readAtaRegs };
}
