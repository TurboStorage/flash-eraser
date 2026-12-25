// The operating-system notice of the Windows drive list, and that it blocks nothing. Made-up listing rows, boot
// variables and layout bytes; no disk is opened and no firmware variable is read.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { runPowerShell, FAKE_CSHARP, tempJobs } from '../kits/ps-fixture.js';
import { normalizeWindows, windowsInventoryScript } from '../../src/drives/devices.js';
import { identityPs, refusalPs } from '../../src/windows/win-prep.js';
import { NOT_CHECKED } from '../../src/drives/system-partitions.js';
import { planErase } from '../../src/erase/erase-plan.js';
import { parseBootEntry, bootEntries, parseGptNames, readBootEntries, readGptNames, readGptNamesAll, cachedBootEntries, bindFirmwareApi } from '../../src/windows/win-notice.js';

const skip = process.platform !== 'win32';
const EFI = '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}', MSR = '{e3c9e316-0b5c-4db8-817d-f92df00215ae}', BASIC = '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}';
const RECOVERY = '{de94bba4-06d1-4d40-a16a-bfd50179d6ac}', ROOT = '{4f68bce3-e8cd-4db1-96e7-fbcaf984b709}';
const GUID = '01234567-89ab-cdef-0123-456789abcdef';
const disk = (parts, extra = {}) => ({ Number: 2, PartitionStyle: 'GPT', Partitions: parts.map((p, i) => ({ Number: i + 1, ...p })), ...extra });
const notice = (d, extra) => normalizeWindows([d], extra)[0].systemNotice;

// A boot variable: attributes, path length, description, one hard drive node, the end node.
function bootVariable({ active = true, description = 'Other system', kind = 2, guid = GUID, signature = 0, number = 1 } = {}) {
  const node = Buffer.alloc(42);
  node[0] = 4; node[1] = 1; node.writeUInt16LE(42, 2); node.writeUInt32LE(number, 4); node[41] = kind;
  if (kind === 2) {
    const h = Buffer.from(guid.replace(/-/g, ''), 'hex');
    Buffer.concat([Buffer.from(h.subarray(0, 4)).reverse(), Buffer.from(h.subarray(4, 6)).reverse(), Buffer.from(h.subarray(6, 8)).reverse(), h.subarray(8)]).copy(node, 24);
  } else node.writeUInt32LE(signature, 24);
  const text = Buffer.from(`${description}\0`, 'utf16le'), head = Buffer.alloc(6);
  head.writeUInt32LE(active ? 1 : 0, 0); head.writeUInt16LE(node.length + 4, 4);
  return Buffer.concat([head, text, node, Buffer.from([0x7f, 0xff, 4, 0])]);
}

test('old Windows and Linux disks and an unknown type get a notice; blank and empty data disks get none', () => {
  assert.equal(notice(disk([{ GptType: EFI }, { GptType: MSR }, { GptType: BASIC }, { GptType: RECOVERY }])).title, 'This drive appears to hold a Windows installation.');
  assert.equal(notice(disk([{ GptType: EFI }, { GptType: MSR }])).title, 'This drive may hold an operating system or its start-up files.');
  assert.equal(notice(disk([{ GptType: EFI }, { GptType: ROOT }])).title, 'This drive appears to hold a Linux installation.');
  assert.deepEqual(notice(disk([{ GptType: '' }])), { title: NOT_CHECKED, found: ['partition 1: its type could not be read'], unread: true });
  assert.deepEqual(notice(disk([{ MbrType: 7, IsActive: true }], { PartitionStyle: 'MBR' })).found, ['partition 1: marked as the active (boot) partition']);
  assert.equal(notice({ Number: 2, PartitionStyle: 'RAW', Partitions: [] }), null);
  assert.equal(notice(disk([{ GptType: MSR }, { GptType: BASIC, Label: 'Data' }])), null);
  assert.equal(notice(disk([{ GptType: BASIC }])), null);
});

test('a check that fails is said, and a disk read as empty needs none', () => {
  const data = disk([{ GptType: BASIC }]), boot = "This PC's boot entries could not be read.", names = 'Its partition names could not be read.';
  assert.match(NOT_CHECKED, /^Could not check whether this drive holds another Windows or Linux installation\. Make sure it is the right drive\.$/);
  assert.deepEqual(notice({ Number: 2, PartitionStyle: 'GPT', Partitions: null }), { title: NOT_CHECKED, found: ['Its partitions could not be read.'], unread: true });
  assert.deepEqual(notice(data, { entriesUnread: true }), { title: NOT_CHECKED, found: [boot], unread: true });
  assert.deepEqual(notice(data, { names: new Map([[2, null]]) }), { title: NOT_CHECKED, found: [names], unread: true });
  assert.deepEqual(notice(disk([{ GptType: RECOVERY }]), { entriesUnread: true, names: new Map([[2, null]]) }),
    { title: 'This drive appears to hold a Windows installation.', found: ['partition 1: Windows recovery partition', boot, names] });
  assert.equal(notice({ Number: 2, PartitionStyle: 'RAW', Partitions: [] }, { entriesUnread: true }), null);
});

test('the volume label and the GPT partition name both count', () => {
  assert.deepEqual(notice(disk([{ GptType: BASIC, Label: 'rootfs' }])).found, ['partition 1: labeled "rootfs"']);
  assert.deepEqual(notice(disk([{ GptType: BASIC }]), { names: new Map([[2, new Map([[1, 'EFI System Partition']])]]) }).found, ['partition 1: labeled "EFI System Partition"']);
  const layout = Buffer.alloc(48 + 144);
  layout.writeUInt32LE(1, 0); layout.writeUInt32LE(1, 4); layout.writeUInt32LE(3, 48 + 24); layout.write('boot\0', 48 + 72, 'utf16le');
  assert.deepEqual([...parseGptNames(layout)], [[3, 'boot']]);
  assert.equal(parseGptNames(layout.subarray(0, 100)).size, 0);
});

test('a boot entry is matched to its disk by partition GUID, or MBR signature and number', () => {
  const entry = parseBootEntry(bootVariable({ description: 'Second\u0007 system' }));
  assert.deepEqual(entry, { active: true, description: 'Second system', partition: { guid: GUID } });
  const gpt = disk([{ GptType: BASIC, Guid: `{${GUID.toUpperCase()}}` }]);
  assert.deepEqual(notice(gpt, { entries: [entry] }), { title: 'This PC has a boot entry for this drive (Second system).', found: [] });
  assert.equal(notice(disk([{ GptType: BASIC, Guid: '{11111111-2222-3333-4444-555555555555}' }]), { entries: [entry] }), null);
  const mbr = parseBootEntry(bootVariable({ kind: 1, signature: 0xcafe, number: 1, description: 'Old' }));
  assert.equal(notice(disk([{ MbrType: 7 }], { PartitionStyle: 'MBR', Signature: 0xcafe }), { entries: [mbr] }).title, 'This PC has a boot entry for this drive (Old).');
  assert.equal(notice(disk([{ MbrType: 7 }], { PartitionStyle: 'MBR', Signature: 0xbeef }), { entries: [mbr] }), null);
});

test('only active entries named in BootOrder are read, one that is missing is left out, and one that cannot be read is reported', () => {
  const vars = { BootOrder: Buffer.from([1, 0, 0x0a, 0, 3, 0]), Boot0001: bootVariable(), Boot000A: bootVariable({ active: false }), Boot0003: Buffer.from([1, 2]), Boot0002: bootVariable() };
  const all = bootEntries((name) => vars[name] ?? null);
  assert.equal(all.entries.length, 1); assert.equal(all.unread, true, 'Boot0003 is not a load option');
  assert.deepEqual(bootEntries((name) => (name === 'BootOrder' ? Buffer.from([1, 0, 9, 0]) : name === 'Boot0001' ? bootVariable() : null)).unread, false, 'Boot0009 does not exist');
  assert.deepEqual(bootEntries(() => { throw new Error('no read'); }), { entries: [], unread: true });
  assert.deepEqual(readBootEntries(() => { throw new Error('no binding'); }), { entries: [], unread: true });
  const asked = [];
  const api = (missing = 203) => ({ error: () => missing, process: () => -1, token: (_p, _a, t) => { t[0] = 1; return 1; }, privilege: () => 1, adjust: () => 1, close: () => 1,
    variable: (name, _guid, out) => { asked.push(name); const v = vars[name]; if (!v) return 0; v.copy(out); return v.length; } });
  assert.equal(readBootEntries(() => api()).entries.length, 1);
  assert.deepEqual(asked, ['BootOrder', 'Boot0001', 'Boot000A', 'Boot0003']);
  delete vars.BootOrder;
  for (const [error, unread] of [[1, false], [203, false], [1314, true], [5, true]]) assert.deepEqual(readBootEntries(() => api(error)), { entries: [], unread }, `error ${error}`);
});

test('the Windows calls bind', { skip }, () => {
  assert.equal(typeof bindFirmwareApi().variable, 'function');
});

test('the listing script reads what the notice needs, with no call added per partition', () => {
  const s = windowsInventoryScript();
  for (const word of ['MbrType=$part.MbrType', 'IsActive=$part.IsActive', 'Guid=[string]$part.Guid', 'Label=$label', 'Signature=$disk.Signature', '$v.FileSystemLabel']) assert.ok(s.includes(word), word);
  assert.equal(s.match(/Get-Volume/g).length, 3);
  assert.doesNotMatch(s, /FirmwareEnvironment|Add-Type/);
});

test('the notice refuses nothing; the system and boot disk stays refused', () => {
  const base = { path: '\\\\.\\PhysicalDrive2', bus: 'NVMe', model: 'M', serial: 'S', size: 1e12, volumes: [], systemNotice: { title: 'x', found: [] } };
  const id = { oacs: { formatNvm: true }, sanicap: { blockErase: true }, fna: {}, namespaces: 1 };
  const blockers = (device) => planErase({ platform: 'win32', osBuild: 26100, device, identifyController: id }).methods.flatMap((m) => m.blockers);
  assert.deepEqual(blockers({ ...base, system: false, boot: false }), blockers({ ...base, system: false, boot: false, systemNotice: null }));
  assert.ok(blockers({ ...base, system: true, boot: false }).some((b) => /system or boot disk/.test(b)));
  assert.match(readFileSync(new URL('../../src/windows/win-prep.js', import.meta.url), 'utf8'), /^(?![\s\S]*(systemNotice|BootOrder))/);
});

test('the erase checks pass a disk with old system partitions', { skip }, () => {
  for (const type of [EFI, ROOT, RECOVERY, '']) {
    const out = runPowerShell(`$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'\n${FAKE_CSHARP}\n'@
function Get-Disk { param($Number) [pscustomobject]@{ Number = 1; SerialNumber = 'S'; UniqueId = 'U'; Size = 1; IsOffline = $false; PartitionStyle = 'GPT'; IsSystem = $false; IsBoot = $false; IsClustered = $false; IsHighlyAvailable = $false } }
function Get-PhysicalDisk { } function Get-CimInstance { param($ClassName, $ErrorAction) } function Get-Partition { param($DiskNumber, $ErrorAction, $ErrorVariable) [pscustomobject]@{ GptType = '${type}'; MbrType = 0; AccessPaths = @('E:\\') } }
$o = [ordered]@{}
try {\n${identityPs(1, Buffer.from('S').toString('base64'))}\n${refusalPs(1)}\n'PASS' } catch { $_.Exception.Message }`).trim();
    assert.equal(out, 'PASS', type);
  }
});

test('a koffi in a folder above the app is never loaded', async () => {
  const jobs = tempJobs();
  try {
    const fake = path.join(jobs.dir, 'node_modules', 'koffi'), root = path.join(jobs.dir, 'app');
    mkdirSync(fake, { recursive: true }); mkdirSync(root);
    writeFileSync(path.join(fake, 'package.json'), '{ "name": "koffi", "main": "index.js" }');
    writeFileSync(path.join(fake, 'index.js'), "globalThis.fakeKoffiLoaded = true; module.exports = { load: () => ({ func: () => () => 0 }) };");
    const api = () => bindFirmwareApi(root);
    assert.throws(api, /is missing/);
    assert.deepEqual(readBootEntries(api), { entries: [], unread: true });
    assert.equal(await readGptNames(3, api), null);
    assert.equal(globalThis.fakeKoffiLoaded, undefined);
  } finally { jobs.done(); }
});

// A kernel32 whose open succeeds and whose layout ioctl answers only when told to.
function stuckApi(seen) {
  const call = (result) => ({ async: (...args) => { queueMicrotask(() => args.at(-1)(null, result)); } });
  return () => ({ open: call(7), close: () => { seen.closed++; }, control: { async: (...args) => { seen.started++; seen.answer = () => args.at(-1)(null, 0); } } });
}

test('a disk that never answers does not hold the list, gets no second read, and closes its own handle later', { timeout: 20000 }, async () => {
  const seen = { started: 0, closed: 0 }, api = stuckApi(seen);
  const read = (n) => (n === 1 ? readGptNames(n, api) : Promise.resolve(new Map([[1, 'boot']])));
  for (let i = 0; i < 2; i++) {
    const t = Date.now();
    const names = await readGptNamesAll([1, 2], { read, limitMs: 200 });
    assert.ok(Date.now() - t < 2000);
    assert.equal(names.get(1), null); assert.equal(names.get(2).get(1), 'boot');
  }
  assert.deepEqual([seen.started, seen.closed], [1, 0]);
  seen.answer();
  await new Promise((done) => { setTimeout(done, 20); });
  assert.equal(seen.closed, 1);
  assert.deepEqual([...(await readGptNamesAll([1], { read: async () => new Map([[1, 'x']]), limitMs: 200 })).keys()], [1]);
});

test('the firmware is read once in a process, and again only after a read that failed', () => {
  let reads = 0;
  const read = () => ({ entries: [], unread: ++reads === 1 });
  assert.equal(cachedBootEntries(read).unread, true);
  cachedBootEntries(read); cachedBootEntries(read);
  assert.equal(reads, 2);
});
