// The layout of two drives' own pages, with made-up serial numbers, temperatures and usage counts: a Samsung 980 PRO behind Intel RST (VMD) and a Plextor M9P Plus
// on Microsoft's NVMe driver. Pages: native-probe/drive-routes/fixtures.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { decodeIdentifyController, decodeIdentifyNamespace, isIdentifyController, decodeSmartLog, FEATURES } from '../../src/drives/nvme-decode.js';
import { WINDOWS_QUERIES, dropUntrusted, optionalSupport, queryNvme } from '../../src/drives/nvme-query.js';
import { controllerModelFromPci, identifyControllerFamily } from '../../src/drives/controller-id.js';
import { planErase } from '../../src/erase/erase-plan.js';
import { hardwareView } from '../../src/drives/controller-specs.js';
import { normalizeWindows } from '../../src/drives/devices.js';
import { decodeLevel0, assessTcg } from '../../src/tcg/tcg.js';
import { parsePciInstance } from '../../src/server/os-info.js';
import { assessTrim, parseOptimizerEvents } from '../../src/drives/trim.js';
import { assessEncryption } from '../../src/drives/encryption.js';
import { flush, loadPanel, textOf } from '../kits/ui-fixture.js';

const page = name => readFileSync(new URL(`../../native/native-probe/drive-routes/fixtures/${name}.bin`, import.meta.url));
const samsung = { path: '\\\\.\\PhysicalDrive0', bus: 'NVMe', model: 'NVMe Samsung SSD 980 PRO 2TB', serial: '0025_3800_1122_3344.', reportedUniqueId: 'eui.0025380011223344', size: 2000398934016 };
const b64 = name => ({ data: page(name).toString('base64'), dw0: 0 });

test('the Intel driver\'s namespace page is never decoded as the controller', () => {
  const wrong = page('980pro-query-identify');
  assert.equal(isIdentifyController(wrong), false);
  assert.throws(() => decodeIdentifyController(wrong), /not an Identify Controller page/);
  for (const name of ['980pro-identify', 'm9p-identify']) assert.equal(isIdentifyController(page(name)), true);
});

test('when the driver answers with another page, its settings are not shown either', async () => {
  const raw = dropUntrusted({ identifyController: page('980pro-query-identify'), features: { 4: { dw0: 0, data: null } }, logs: {}, errors: {} });
  assert.equal(raw.identifyController, null);
  assert.deepEqual(raw.features, {});
  const sections = { identifyController: b64('980pro-query-identify'), identifyNamespace: b64('980pro-namespace'), 'log:smart': b64('980pro-health'), 'feat:4': { data: '', dw0: 0 } };
  const seen = await queryNvme(samsung, { platform: 'win32', tcg: false, nativeProbe: async () => ({ used: true, ok: true, data: { build: 26300, access: 'read', sections } }) });
  assert.equal(seen.identifyController, null);
  assert.equal(seen.logs.smart.temperature.celsius, 45);
  assert.match(seen.errors.identifyController, /did not return the drive's own/);
});

test('through the Intel route the drive is itself, and the hidden link is said, not guessed', async () => {
  const storageDriver = { name: "Intel's RST driver", service: 'iaStorVD', version: '19.2.0.1003', route: 'Intel RST pass-through', experimental: false, hidesDrive: true, reason: null };
  const sections = { identifyController: b64('980pro-identify'), identifyNamespace: b64('980pro-namespace'), 'log:smart': b64('980pro-health'), 'feat:4': { data: '', dw0: 0x163 } };
  const seen = await queryNvme(samsung, { platform: 'win32', tcg: false, nativeProbe: async () => ({ used: true, ok: true, data: { build: 26300, access: 'read', storageDriver, sections } }) });
  assert.equal(seen.identifyController.model, 'Samsung SSD 980 PRO 2TB');
  assert.equal(seen.identity.result, 'match');
  assert.equal(seen.features['Temperature Threshold'].thresholdC, 82);
  assert.equal(seen.identifyController.ieeeOui, '002538');
  const os = { controller: { pci: parsePciInstance('PCI\\VEN_8086&DEV_9A0B&SUBSYS_00000000&REV_00\\3&11111111&0&70'), link: { currentSpeed: null, currentWidth: null, maxSpeed: null, maxWidth: null }, driver: { service: 'iaStorVD' } } };
  const live = hardwareView({ nvme: seen, os, model: null }).live;
  assert.equal(live.pciId, "hidden by Intel's RST driver");
  assert.equal(live.link, "hidden by Intel's RST driver");
  assert.equal(live.linkDegraded, null);
});

test('the listed name keeps its place in the checks and loses the driver\'s prefix on screen', () => {
  const [disk] = normalizeWindows({ Number: 0, FriendlyName: 'NVMe Samsung SSD 980 PRO 2TB', BusType: 'NVMe' });
  assert.equal(disk.model, 'NVMe Samsung SSD 980 PRO 2TB');
  assert.equal(disk.shownModel, 'Samsung SSD 980 PRO 2TB');
  assert.equal(normalizeWindows({ Number: 1, FriendlyName: 'PLEXTOR PX-1TM9PGN +', BusType: 'NVMe' })[0].shownModel, 'PLEXTOR PX-1TM9PGN +');
});

test('the Plextor: no space to assign without namespace management, its maker and its controller', () => {
  const id = decodeIdentifyController(page('m9p-identify'));
  assert.equal(id.model, 'PLEXTOR PX-1TM9PGN +');
  assert.equal(id.oacs.namespaceManagement, false);
  assert.equal(id.unallocatedCapacityBytes, null);
  assert.equal(id.totalCapacityBytes, '1024209543168');
  assert.equal(id.ieeeOui, '002303');
  assert.deepEqual([id.warningTempK - 273, id.criticalTempK - 273], [83, 85]);
  assert.equal(identifyControllerFamily(id).vendor, 'Lite-On');
  assert.equal(identifyControllerFamily(id).boardVendor, 'Marvell');
  assert.equal(controllerModelFromPci(parsePciInstance('PCI\\VEN_14A4&DEV_35F1&SUBSYS_10921B4B&REV_01\\4&11111111&0&0030')).model, 'Marvell 88SS1092');
  assert.equal(decodeIdentifyNamespace(page('m9p-namespace')).deallocatedReads, 'not reported');
  assert.deepEqual(decodeSmartLog(page('m9p-health')).sensors.map(s => s.celsius), [40]);
});

test('a drive is asked only for what it says it has', () => {
  const asked = WINDOWS_QUERIES.map(q => q[0]);
  assert.ok(!asked.includes('feat:128'), 'Software Progress Marker has no capability bit');
  assert.ok(FEATURES.some(([fid]) => fid === 0x80), 'it is still decoded');
  const without = Buffer.from(page('m9p-identify'));
  assert.ok(optionalSupport(without).has('selfTest') && optionalSupport(without).has(0x06));
  without[256] &= ~0x10; without[525] = 0;
  assert.ok(!optionalSupport(without).has('selfTest') && !optionalSupport(without).has(0x06));
});

test('locking on both drives reads as supported and never set up', () => {
  for (const [name, kind] of [['980pro-tcg', 'Opal SSC 2.0'], ['m9p-tcg', 'Pyrite SSC 2.0']]) {
    const discovery = decodeLevel0(page(name));
    assert.deepEqual(discovery.ssc, [kind]);
    assert.equal(assessTcg({ securityCommands: true, protocols: [0, 1, 2], discovery }).state, 'not-enabled');
  }
});

test('a disk shrink analysis is not a failed TRIM', () => {
  const shrink = { id: 259, time: '2026-12-19T18:29:30', message: 'A volume shrink analysis was initiated on volume (C:). This event log entry details information about the last unmovable file' };
  const good = { id: 258, time: '2026-12-18T10:00:00', message: 'The storage optimizer successfully completed retrim on (C:)' };
  const bad = { id: 259, time: '2026-12-20T10:00:00', message: "The storage optimizer couldn't complete retrim on (C:) because: the parameter is incorrect" };
  assert.deepEqual(parseOptimizerEvents([shrink], ['C']), {});
  assert.equal(parseOptimizerEvents([shrink, good], ['C']).C.ok, true);
  assert.equal(parseOptimizerEvents([shrink, good, bad], ['C']).C.ok, false);
});

test('the health card warns only when the drive reports a warning', async () => {
  const smart = decodeSmartLog(page('980pro-health')), warned = Buffer.from(page('980pro-health')); warned[0] = 1;
  const card = async (log) => {
    const device = { id: 'a', model: 'M', path: '/dev/nvme0n1', bus: 'NVMe' };
    const p = await loadPanel('app.js', { fetch: (url) => url === '/api/devices' ? { body: { snapshotId: 's', observedAt: 't', devices: [device] } } : String(url).startsWith('/api/nvme') ? { body: { nvme: { status: 'reported', logs: { smart: log }, features: {}, errors: {} } } } : { body: {} } });
    await flush(); await p.q('#devices').children[0].click(); await flush(); await p.q('#capabilities').click(); await flush(20);
    return textOf(p.q('#capabilities-table'));
  };
  assert.match(await card(smart), /Healthy/);
  assert.match(await card(decodeSmartLog(warned)), /Warning active/);
});

test('the FuzeDrive P200: user data secure erase and overwrite, never crypto or Sanitize', () => {
  const id = decodeIdentifyController(page('p200-identify')), ns = decodeIdentifyNamespace(page('p200-namespace'));
  assert.deepEqual([id.model, id.firmware, id.namespaces, id.unallocatedCapacityBytes, id.sanicap.raw, id.fna.raw], ['PCIe SSD', 'ECFQ52.1', 1, null, 0, 0]);
  const asked = optionalSupport(page('p200-identify'));
  for (const log of ['sanitize', 'commandEffects', 'supportedLogs', 'featureSupport']) assert.ok(!asked.has(log), `${log} is not asked for`);
  assert.equal(identifyControllerFamily(id).vendor, 'Enmotus');
  assert.match(controllerModelFromPci({ vendorId: '0x1c44', deviceId: '0x1100' }).model, /E12S/);
  const size = Number(id.totalCapacityBytes);
  assert.equal(Number(ns.sizeBlocks) * 512, size);
  const base = { bus: 'NVMe', size, serial: id.serial, model: id.model, system: false, boot: false, volumes: [] };
  const plan = (platform, device, extra) => planErase({ platform, device: { ...base, ...device }, identifyController: id, identifyNamespace: ns, identity: { result: 'match' }, selfTestLog: { current: 'none', currentPercent: 0, results: [] }, ...extra });
  const linux = plan('linux', { path: '/dev/nvme0n1', swap: false }, { linuxControllerPath: '/dev/nvme0' });
  const windows = plan('win32', { path: '\\\\.\\PhysicalDrive1', pageFile: false }, { osBuild: 26300 });
  assert.deepEqual(linux.methods.filter((m) => m.available).map((m) => m.method), ['format-user-data', 'overwrite']);
  assert.deepEqual(windows.methods.filter((m) => m.available).map((m) => m.method), ['win-format-user-data', 'overwrite']);
  const row = linux.methods.find((m) => m.method === 'format-user-data');
  assert.equal(row.scope, 'namespace 1'); assert.match(row.dryRunCommand, /^nvme format \/dev\/nvme0n1 --ses=1 --namespace-id=1$/);
  for (const p of [linux, windows]) for (const m of p.methods.filter((x) => /crypto|sanitize/.test(x.method))) assert.ok(!m.available && m.blockers.some((b) => /SANICAP|FNA bit 2/.test(b)), m.method);
});

test('the second part of a split drive names its own namespace', () => {
  const buf = Buffer.from(page('p200-identify')); buf.writeUInt32LE(4, 516);
  const id = decodeIdentifyController(buf), ns = decodeIdentifyNamespace(page('p200-namespace'));
  const p = planErase({ platform: 'linux', device: { path: '/dev/nvme0n2', bus: 'NVMe', size: 128e9, serial: id.serial, system: false, boot: false, swap: false, volumes: [] }, identifyController: id, identifyNamespace: ns, identity: { result: 'match' }, linuxControllerPath: '/dev/nvme0', selfTestLog: { current: 'none', currentPercent: 0, results: [] } });
  const row = p.methods.find((m) => m.method === 'format-user-data');
  assert.equal(row.scope, 'namespace 2'); assert.match(row.dryRunCommand, /nvme0n2 .*--namespace-id=2$/);
  assert.match(row.warnings.join(' '), /every namespace that exists/);
  assert.equal(p.methods.find((m) => m.method === 'sanitize-block').scope, 'whole controller (all namespaces)');
});

test('Linux says only what is known about TRIM and BitLocker on a drive that is not mounted', () => {
  const linux = { discardGranularity: 512, discardMaxBytes: 2 ** 40, fstrimTimer: true, discardMounts: [] };
  const idle = assessTrim({ oncs: 0x5d, linux: { ...linux, mounted: false } });
  assert.equal(idle.state, 'active-unproven'); assert.match(idle.summary, /no volume of this disk is mounted/);
  const timed = assessTrim({ oncs: 0x5d, linux: { ...linux, mounted: true } });
  assert.equal(timed.state, 'active-working'); assert.doesNotMatch(timed.summary, /succeeded/);
  const drive = (filesystem) => ({ source: 'Linux lsblk', volumes: [{ path: '/dev/nvme0n1p1', filesystem }] });
  const bitlocker = (device) => assessEncryption({ tcg: { state: 'no-tcg' }, device }).items.find((i) => i.layer === 'BitLocker').summary;
  assert.equal(bitlocker(drive('vfat')), 'No BitLocker volumes on this disk'); assert.equal(bitlocker(drive('BitLocker')), 'BitLocker on /dev/nvme0n1p1');
  assert.equal(assessEncryption({ tcg: { state: 'no-tcg' }, device: drive('BitLocker') }).encrypted, true);
});
