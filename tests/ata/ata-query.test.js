import test from 'node:test';
import { source } from '../kits/source.js';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { queryAtaDrive, bindAtaReader } from '../../src/ata/ata-query.js';
import { buildAtaRead } from '../../src/ata/ata-commands.js';
import { readLinuxAtaRead, readLinuxAtaRegs, linuxSataGate } from '../../src/linux/linux-ata-read.js';

// Fixtures: 512-byte blocks built from the field definitions (ata.js, ata-smart.js headers).
const SERIAL = 'SN-TEST-0001', MODEL = 'TEST MODEL';
function putText(b, startWord, words, text) {
  const s = text.padEnd(words * 2, ' ');
  for (let i = 0; i < words; i++) { b[(startWord + i) * 2] = s.charCodeAt(i * 2 + 1); b[(startWord + i) * 2 + 1] = s.charCodeAt(i * 2); }
}
function identify(over = {}) {
  const b = Buffer.alloc(512);
  const W = (word, v) => b.writeUInt16LE(v, word * 2);
  putText(b, 10, 10, SERIAL); putText(b, 27, 20, MODEL);
  W(0, over.word0 ?? 0x0000); W(82, over.w82 ?? 0x4001); W(83, over.w83 ?? 0x4400); W(84, over.word84 ?? 0x4120); W(85, over.word85 ?? 0x4001);
  W(86, over.w86 ?? 0x0000); W(87, 0x4000); W(106, 0x4000); W(119, over.w119 ?? 0x0000); W(128, 0); W(217, over.word217 ?? 1); W(222, 0x1005);
  b.writeBigUInt64LE(BigInt(over.count ?? 1000000n), 200);
  b[510] = 0xa5; b[511] = 0; b[511] = (-b.reduce((n, x) => n + x, 0)) & 0xff;
  return b;
}
function smart() {
  const b = Buffer.alloc(512); b.writeUInt16LE(0x0010, 0); b[2] = 5; b.writeUInt16LE(0x0033, 3); b[5] = 100; b[6] = 100; b[7] = 1; b[511] = 0; b[511] = (-b.reduce((n, x) => n + x, 0)) & 0xff; return b;
}
function gplDir() { const b = Buffer.alloc(512); b.writeUInt16LE(1, 0); b.writeUInt16LE(3, 8); return b; }
// A fake platform reader that serves fixtures by read name and records every call.
function fakeReader(map) {
  const calls = [];
  const readAta = async (name, options) => {
    calls.push({ name, options });
    const key = options ? `${name}:${options.log}:${options.page ?? 0}` : name;
    if (!(key in map)) throw new Error(`no fixture for ${key}`);
    const v = map[key];
    if (v instanceof Error) throw v;
    return { raw: v };
  };
  return { readAta, calls };
}
const fullMap = () => ({ identify: identify(), 'smart-read-data': smart(), 'smart-read-thresh': smart(), 'read-log-ext:0:0': gplDir() });
const sata = { bus: 'sata', path: '\\\\.\\PhysicalDrive3', serial: SERIAL, model: MODEL };

test('a non-SATA disk gets no reads at all', async () => {
  const { readAta, calls } = fakeReader(fullMap());
  const r = await queryAtaDrive({ bus: 'nvme', path: '\\\\.\\PhysicalDrive1' }, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.equal(r.status, 'unavailable'); assert.equal(calls.length, 0);
});

test('Windows: only the inbox storahci driver is read; other or unknown drivers get no reads', async () => {
  for (const driverService of ['stornvme', 'iaStorAC', null]) {
    const { readAta, calls } = fakeReader(fullMap());
    const r = await queryAtaDrive(sata, { platform: 'win32', readAta, driverService });
    assert.equal(r.status, 'unavailable', String(driverService)); assert.equal(calls.length, 0);
  }
});

test('Windows storahci: IDENTIFY, SMART data and thresholds, GPL log directory only', async () => {
  const { readAta, calls } = fakeReader(fullMap());
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.equal(r.status, 'reported');
  assert.equal(r.sections.identify.identify.media.kind, 'ssd');
  assert.equal(r.sections.smart.status, 'reported'); assert.equal(r.sections.smart.attributes[0].id, 5);
  assert.equal(r.sections.thresholds.status, 'reported');
  assert.deepEqual(r.sections.gplDirectory.logs, { 4: 3 });
  assert.equal(r.sections.deviceStatistics, undefined);
  assert.deepEqual(r.errors, {});
  assert.deepEqual(calls.map((c) => c.name), ['identify', 'smart-read-data', 'smart-read-thresh', 'read-log-ext']);
  assert.deepEqual(calls[3].options, { log: 0x00 });
});

test('every read the orchestrator makes is an allowlisted read (buildAtaRead accepts it)', async () => {
  const { readAta, calls } = fakeReader(fullMap());
  await queryAtaDrive(sata, { platform: 'win32', readAta, driverService: 'storahci' });
  for (const c of calls) {
    const built = buildAtaRead(c.name, c.options);
    assert.ok([0xec, 0xb0, 0x2f].includes(built.command), c.name);
  }
});

test('SMART disabled on the drive (word 85 bit 0 = 0): no SMART read and no SMART ENABLE', async () => {
  const map = fullMap(); map.identify = identify({ word85: 0x4000 });
  const { readAta, calls } = fakeReader(map);
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.equal(r.sections.smart.status, 'not-enabled');
  assert.equal(calls.some((c) => c.name.startsWith('smart')), false);
});

test('GPL not reported (word 84 bit 5 = 0): no READ LOG EXT at all', async () => {
  const map = fullMap(); map.identify = identify({ word84: 0x4000 });
  const { readAta, calls } = fakeReader(map);
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.equal(r.sections.gplDirectory.status, 'not-supported');
  assert.equal(calls.some((c) => c.name === 'read-log-ext'), false);
});

test('log 04h is never read, even when the GPL directory lists it (ACS-4 r14 9.5: reading it saves statistics)', async () => {
  const { readAta, calls } = fakeReader(fullMap());
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.deepEqual(r.sections.gplDirectory.logs, { 4: 3 });
  assert.equal(calls.some((c) => c.options?.log === 0x04), false);
  assert.equal(r.sections.deviceStatistics, undefined);
});

test('a failed read is kept as a reason on its own section; the others still report', async () => {
  const map = fullMap(); map['smart-read-data'] = new Error('ATA status 0x51 error 0x04');
  const { readAta } = fakeReader(map);
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.equal(r.status, 'reported'); assert.equal(r.sections.smart.status, 'unavailable'); assert.equal(r.sections.smart.reason, 'read failed');
  assert.equal(r.sections.thresholds.status, 'reported'); assert.ok(r.errors.smart);
});

test('an access-denied read says needs administrator (unknown), not unsupported', async () => {
  const map = fullMap(); map.identify = Object.assign(new Error('Access is denied.'), {});
  const { readAta } = fakeReader(map);
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.equal(r.status, 'unavailable'); assert.match(r.reason, /needs administrator \(unknown, not unsupported\)/);
});

test('a bad IDENTIFY checksum or a packet device stops after identify; no SMART or log reads', async () => {
  const bad = fullMap(); const b = identify(); b[100] ^= 1; bad.identify = b;
  const f1 = fakeReader(bad);
  const r1 = await queryAtaDrive(sata, { platform: 'win32', readAta: f1.readAta, driverService: 'storahci' });
  assert.equal(r1.status, 'partial'); assert.equal(r1.reason, 'IDENTIFY checksum bad'); assert.equal(f1.calls.length, 1);
  const packet = fullMap(); const p = identify(); p.writeUInt16LE(0x8000, 0); packet.identify = p;
  const f2 = fakeReader(packet);
  const r2 = await queryAtaDrive(sata, { platform: 'win32', readAta: f2.readAta, driverService: 'storahci' });
  assert.equal(r2.reason, 'packet device (ATAPI)'); assert.equal(f2.calls.length, 1);
});

test('Linux: a disk is read only when sysfs says the vendor is ATA (libata SAT layer)', async () => {
  const sysfsGate = async () => ({ ok: false, reason: 'sysfs vendor "NVMe", not libata ATA' });
  const { readAta, calls } = fakeReader(fullMap());
  const r = await queryAtaDrive({ bus: 'sata', path: '/dev/sda' }, { platform: 'linux', readAta, sysfsGate });
  assert.equal(r.status, 'unavailable'); assert.equal(calls.length, 0);
});

test('bindAtaReader: Windows needs a PhysicalDrive path, and Linux reads the /dev/sdX path', async () => {
  const seen = [];
  const win = bindAtaReader({ path: '\\\\.\\PhysicalDrive7' }, { platform: 'win32', windowsRead: async (d, n) => seen.push(['w', d, n]), driverService: 'storahci' });
  await win.readAta('identify'); assert.deepEqual(seen, [['w', 7, 'identify']]);
  assert.equal(bindAtaReader({ path: '/dev/sda' }, { platform: 'win32', windowsRead: async () => {} }).readAta, null);
  const lin = bindAtaReader({ path: '/dev/sdb' }, { platform: 'linux', linuxRead: async (p, n) => seen.push(['l', p, n]), readFile: async () => 'ATA\n' });
  await lin.readAta('smart-read-thresh'); assert.deepEqual(seen[1], ['l', '/dev/sdb', 'smart-read-thresh']);
  assert.equal(await lin.sysfsGate().then((g) => g.ok), true);
});

test('linux-ata-read: sg_raw gets the SAT CDB for IDENTIFY, data-in, 512 bytes, /dev/sdX only', async () => {
  const seen = [];
  const execute = async (exe, args) => { seen.push([exe, args]); return { stdout: Buffer.alloc(512, 1) }; };
  const r = await readLinuxAtaRead('/dev/sda', 'identify', undefined, { execute });
  assert.equal(seen[0][0], '/usr/bin/sg_raw');
  assert.deepEqual(seen[0][1], ['-r', '512', '-o', '-', '/dev/sda', '85', '08', '0e', '00', '00', '00', '01', '00', '00', '00', '00', '00', '00', '40', 'ec', '00']);
  assert.equal(r.raw.length, 512);
  await assert.rejects(() => readLinuxAtaRead('/dev/nvme0n1', 'identify', undefined, { execute }), RangeError);
  await assert.rejects(() => readLinuxAtaRead('/dev/sda', 'sanitize-status', undefined, { execute }), RangeError);
  await assert.rejects(() => readLinuxAtaRead('/dev/sda', 'identify', undefined, { execute: async () => ({ stdout: Buffer.alloc(10) }) }), RangeError);
});

test('linuxSataGate reads sysfs only, for /dev/sdX, and needs the vendor string ATA', async () => {
  assert.equal((await linuxSataGate('/dev/sda', { readFile: async () => 'ATA     \n' })).ok, true);
  assert.equal((await linuxSataGate('/dev/sda', { readFile: async () => 'ATA' })).ok, true);
  assert.equal((await linuxSataGate('/dev/sda', { readFile: async () => { throw new Error('nope'); } })).ok, false);
  assert.equal((await linuxSataGate('/dev/nvme0n1', { readFile: async () => 'ATA' })).ok, false);
});

test('import graph: the SATA read modules pull in no erase, security, sanitize, vendor, TCG or NVMe code', () => {
  for (const file of ['ata-query.js', 'linux-ata-read.js', 'win-ata.js', 'sat-cdb.js', 'ata-commands.js', 'ata-smart.js', 'ata.js', 'ata-hidden.js']) {
    const src = source(file);
    const specs = [...src.matchAll(/from '([^']+)'/g)].map((m) => m[1]);
    for (const spec of specs) assert.doesNotMatch(spec, /erase|security|sanit|vendor|tcg|nvme|driver|flash/i, `${file} imports ${spec}`);
  }
});

// Identity: the IDENTIFY serial and model must match the inventory record before any SMART or log read.
test('identity mismatch on serial: stop after IDENTIFY, no SMART or log reads', async () => {
  const { readAta, calls } = fakeReader(fullMap());
  const r = await queryAtaDrive({ ...sata, serial: 'SN-OTHER-9' }, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.equal(r.status, 'identity-mismatch'); assert.match(r.reason, /serial/);
  assert.deepEqual(calls.map((c) => c.name), ['identify']);
});

test('identity mismatch on model, and a missing inventory serial, both stop after IDENTIFY', async () => {
  const f1 = fakeReader(fullMap());
  const r1 = await queryAtaDrive({ ...sata, model: 'OTHER MODEL' }, { platform: 'win32', readAta: f1.readAta, driverService: 'storahci' });
  assert.equal(r1.status, 'identity-mismatch'); assert.match(r1.reason, /model/); assert.equal(f1.calls.length, 1);
  const f2 = fakeReader(fullMap());
  const r2 = await queryAtaDrive({ ...sata, serial: undefined }, { platform: 'win32', readAta: f2.readAta, driverService: 'storahci' });
  assert.equal(r2.status, 'identity-mismatch'); assert.equal(f2.calls.length, 1);
});

test('identity compares with case and spaces removed; a matching record reports', async () => {
  const { readAta } = fakeReader(fullMap());
  const r = await queryAtaDrive({ ...sata, serial: ' sn-test-0001 ', model: 'testmodel' }, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.equal(r.status, 'reported');
});

// Rotating drives: SMART and log reads could spin up a sleeping hard drive. Only IDENTIFY is read there.
test('rotating drive (word 217 = 7200 rpm): IDENTIFY only, SMART and log not read, with the stated reason', async () => {
  const map = fullMap(); map.identify = identify({ word217: 7200 });
  const { readAta, calls } = fakeReader(map);
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.equal(r.status, 'reported');
  assert.deepEqual(calls.map((c) => c.name), ['identify']);
  assert.equal(r.sections.smart.status, 'not-read');
  assert.equal(r.sections.smart.reason, 'SMART not read: reading could spin up a sleeping hard drive');
  assert.equal(r.sections.gplDirectory.status, 'not-read');
});

test('unknown rotation (word 217 = 0000h): treated as rotating, IDENTIFY only', async () => {
  const map = fullMap(); map.identify = identify({ word217: 0 });
  const { readAta, calls } = fakeReader(map);
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.deepEqual(calls.map((c) => c.name), ['identify']);
  assert.equal(r.sections.smart.reason, 'SMART not read: reading could spin up a sleeping hard drive');
});

test('SSD (word 217 = 0001h) reads SMART and the log directory, as before', async () => {
  const { readAta, calls } = fakeReader(fullMap());
  await queryAtaDrive(sata, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.deepEqual(calls.map((c) => c.name), ['identify', 'smart-read-data', 'smart-read-thresh', 'read-log-ext']);
});

// sg_raw: exit status alone is not success; stderr, short or blank output are refused.
test('linux-ata-read refuses an sg_raw exit error, any stderr text, and a blank block', async () => {
  const exitErr = Object.assign(new Error('Command failed'), { code: 3, stderr: Buffer.from('') });
  await assert.rejects(() => readLinuxAtaRead('/dev/sda', 'identify', undefined, { execute: async () => { throw exitErr; } }));
  const sense = { stdout: Buffer.alloc(512, 1), stderr: Buffer.from('Sense key: Illegal request\n') };
  await assert.rejects(() => readLinuxAtaRead('/dev/sda', 'identify', undefined, { execute: async () => sense }), /sg_raw reported: Sense key/);
  await assert.rejects(() => readLinuxAtaRead('/dev/sda', 'identify', undefined, { execute: async () => ({ stdout: Buffer.alloc(512, 0), stderr: '' }) }), /all-zero/);
  await assert.rejects(() => readLinuxAtaRead('/dev/sda', 'identify', undefined, { execute: async () => ({ stdout: Buffer.alloc(512, 0xff), stderr: '' }) }), /all-ff/);
  const ok = await readLinuxAtaRead('/dev/sda', 'identify', undefined, { execute: async () => ({ stdout: Buffer.alloc(512, 1), stderr: '' }) });
  assert.equal(ok.raw.length, 512);
});

test('the notice names the read commands, including the native max and DCO reads', async () => {
  const { readAta } = fakeReader(fullMap());
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.match(r.notice, /sends only these read commands/);
  assert.match(r.notice, /GET NATIVE MAX ADDRESS EXT/); assert.match(r.notice, /DEVICE CONFIGURATION IDENTIFY/);
  assert.match(r.notice, /never sends SET MAX|SET MAX, SET ACCESSIBLE MAX/);
  assert.doesNotMatch(r.notice, /Nothing is written/);
});

// ---- Hidden-area reads wired into the query ----
const withAma = () => { const m = fullMap(); m.identify = identify({ w86: 0x8000, w119: 0x4100, count: 1000000n }); return m; };
function regsReader(map, regs) {
  const calls = [];
  const readAtaRegs = async (name) => { calls.push(name); if (regs instanceof Error) throw regs; return regs; };
  const { readAta, calls: dataCalls } = fakeReader(map);
  return { readAta, readAtaRegs, calls, dataCalls };
}
const regsFor = (max) => { const cur = Buffer.alloc(8); const lo = BigInt(max) & 0xffffffn; cur[2] = Number(lo & 0xffn); cur[3] = Number((lo >> 8n) & 0xffn); cur[4] = Number((lo >> 16n) & 0xffn); cur[5] = 0x40; cur[6] = 0x50; return { cur, prev: Buffer.alloc(8) }; };

test('SSD with AMA: GET NATIVE MAX ADDRESS EXT is sent after identity, and the observation carries the planner input', async () => {
  const f = regsReader(withAma(), regsFor(999999n));
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta: f.readAta, readAtaRegs: f.readAtaRegs, driverService: 'storahci' });
  assert.deepEqual(f.calls, ['get-native-max']);
  assert.equal(r.sections.hiddenArea.status, 'reported');
  assert.deepEqual(r.hiddenArea, { checked: true, sectors: 0, hpa: 0, dcoHidden: 0, bytes: 0 });
});

test('SSD without a valid word 119 (AMA unknown): no native read, the planner input says not checked', async () => {
  const f = regsReader(fullMap(), regsFor(999999n));
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta: f.readAta, readAtaRegs: f.readAtaRegs, driverService: 'storahci' });
  assert.equal(f.calls.length, 0);
  assert.equal(r.hiddenArea.checked, false); assert.match(r.hiddenArea.reason, /word 119/);
  assert.equal(r.sections.hiddenArea.status, 'not-checked');
  assert.deepEqual(r.errors, {}, 'not checked is a reason, not an error');
});

test('rotating drive: no native max or DCO read (spin-up rule), the planner input says the read was not made', async () => {
  const map = withAma(); map.identify = identify({ w86: 0x8000, w119: 0x4100, count: 1000000n, word217: 7200 });
  const f = regsReader(map, regsFor(999999n));
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta: f.readAta, readAtaRegs: f.readAtaRegs, driverService: 'storahci' });
  assert.equal(f.calls.length, 0); assert.equal(f.dataCalls.length, 1);
  assert.equal(r.sections.hiddenArea.status, 'not-read');
  assert.equal(r.hiddenArea.checked, false);
});

test('Windows reader not bound: the planner input is not checked (no silent zero)', async () => {
  const { readAta } = fakeReader(withAma());
  const r = await queryAtaDrive(sata, { platform: 'win32', readAta, driverService: 'storahci' });
  assert.equal(r.hiddenArea.checked, false); assert.match(r.hiddenArea.reason, /not bound/);
});

// Linux register reads now go through SG_IO (linux-ata-sgio.test.js covers the decode). Here: the name is refused
// through the query's binding and the injected fake runs with no real open.
test('Linux register-return reads: a name outside the register reads is refused before any open or SG_IO call', async () => {
  const opened = [];
  const openFd = async (p) => { opened.push(p); return { fd: 3, close: async () => {} }; };
  await assert.rejects(() => readLinuxAtaRegs('/dev/sda', 'identify', { openFd, runSgIo: async () => { throw new Error('no'); } }), RangeError);
  await assert.rejects(() => readLinuxAtaRead('/dev/sda', 'get-native-max', undefined, { execute: async () => { throw new Error('no'); } }), RangeError);
  assert.equal(opened.length, 0);
});

test('bindAtaReader: register reads go to the Windows register reader and to the Linux register reader', async () => {
  const seen = [];
  const win = bindAtaReader({ path: '\\\\.\\PhysicalDrive5' }, { platform: 'win32', windowsRead: async () => {}, windowsRegs: async (d, n) => seen.push(['w', d, n]), driverService: 'storahci' });
  await win.readAtaRegs('get-native-max'); assert.deepEqual(seen, [['w', 5, 'get-native-max']]);
  const lin = bindAtaReader({ path: '/dev/sdc' }, { platform: 'linux', linuxRead: async () => {}, linuxRegs: async (p, n) => seen.push(['l', p, n]), readFile: async () => 'ATA\n' });
  await lin.readAtaRegs('get-native-max'); assert.deepEqual(seen[1], ['l', '/dev/sdc', 'get-native-max']);
});
