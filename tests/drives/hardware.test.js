import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { controllerSpecs, hardwareView, CONTROLLER_SPECS } from '../../src/drives/controller-specs.js';

test('every published spec value carries a source', () => {
  for (const [model, spec] of Object.entries(CONTROLLER_SPECS))
    for (const [k, v] of Object.entries(spec)) if (k !== 'partNumber') assert.ok(v.value && v.source, `${model}.${k}`);
  assert.equal(controllerSpecs('Vendor-P E26').channels.value, '8 channels, 32 chip enables');
  assert.equal(controllerSpecs('Unknown X'), null);
});

test('hardware view combines live data, flags DRAM-less and a degraded link', () => {
  const nvme = { identifyController: { hmbPreferred: 16384, namespaces: 1, version: '2.0.0', firmware: 'F', firmwareUpdates: { slots: 3 }, warningTempK: 363, criticalTempK: 368, oacs: { securitySendReceive: true }, totalCapacityBytes: '1' },
    identifyNamespace: { formats: [{ lbaBytes: 512, metadataBytes: 0, inUse: true }, { lbaBytes: 4096, inUse: false }] }, features: { 'Host Memory Buffer': { enabled: true }, 'Volatile Write Cache': { enabled: true } }, powerStates: [{ maxWatts: 8.8 }] };
  const os = { controller: { pci: { vendorId: '0x1987', deviceId: '0x5027' }, link: { currentSpeed: '8 GT/s (Gen3)', currentWidth: 4, maxSpeed: '16 GT/s (Gen4)', maxWidth: 4 }, driver: { service: 'stornvme' } } };
  const hw = hardwareView({ nvme, os, model: 'Vendor-P E27T' });
  assert.match(hw.live.memory, /64 MiB of host memory.*in use/); assert.equal(hw.live.linkDegraded, true);
  assert.equal(hw.live.warningTemp, '90 °C'); assert.equal(hw.live.formatsAvailable, '512, 4096'); assert.equal(hw.controller.partNumber, 'PS5027-E27T');
});

test('glossary gives plain names for common code names', async () => {
  const ctx = { globalThis: {} }; vm.createContext(ctx);
  vm.runInContext(await readFile(new URL('../../ui/glossary.js', import.meta.url), 'utf8'), ctx);
  const g = ctx.globalThis.FE_GLOSSARY;
  for (const k of ['percentageUsed', 'sanicap.cryptoErase', 'oacs.formatNvm', 'hmbPreferred', 'mediaErrors', 'globalDataErased', 'maxWatts'])
    assert.ok(Array.isArray(g[k]) && g[k][0] && g[k][1], k);
});

test('media type resolves from Get-PhysicalDisk, spindle speed and bus, with its source', async () => {
  const { resolveMedia, normalizeWindows } = await import('../../src/drives/devices.js');
  assert.deepEqual(resolveMedia({ MediaType: 'SSD', SpindleSpeed: 0, BusType: 'NVMe' }), { media: 'SSD', mediaSource: 'Windows physical disk media type' });
  assert.equal(resolveMedia({ MediaType: 'HDD', SpindleSpeed: 7200, BusType: 'SATA' }).media, 'HDD (7200 rpm)');
  assert.deepEqual(resolveMedia({ MediaType: 'Unspecified', SpindleSpeed: 0, BusType: 'USB' }), { media: 'SSD', mediaSource: 'Windows spindle speed 0 (non-rotational media)' });
  assert.equal(resolveMedia({ MediaType: 'Unspecified', SpindleSpeed: 5400, BusType: 'USB' }).media, 'HDD (5400 rpm)');
  assert.equal(resolveMedia({ MediaType: 'Unspecified', SpindleSpeed: 4294967295, BusType: 'NVMe' }).media, 'SSD');
  assert.deepEqual(resolveMedia({ MediaType: 'Unspecified', SpindleSpeed: 4294967295, BusType: 'USB' }), { media: null, mediaSource: 'Windows reports neither media type nor spindle speed' });
  assert.equal(normalizeWindows([{ Number: 5, MediaType: 'Unspecified', SpindleSpeed: 0, BusType: 'USB' }])[0].media, 'SSD');
});

test('firmware prefers the live device descriptor and notes a stale Storage Management value; RAW and pool resolve', async () => {
  const { resolveFirmware, normalizeWindows } = await import('../../src/drives/devices.js');
  assert.deepEqual(resolveFirmware({ DeviceFirmware: 'RT5B58.1', PhysicalDiskFirmware: 'EQFM22.3', FirmwareVersion: 'EQFM22.3' }),
    { firmware: 'RT5B58.1', firmwareSource: 'device storage descriptor (Win32_DiskDrive)', firmwareNote: 'Windows storage management still reports EQFM22.3 (cached from before a firmware update)' });
  assert.deepEqual(resolveFirmware({ DeviceFirmware: '', PhysicalDiskFirmware: 'TESTFW12', FirmwareVersion: '' }), { firmware: 'TESTFW12', firmwareSource: 'Windows physical disk', firmwareNote: null });
  assert.equal(resolveFirmware({}).firmware, null);
  const [d] = normalizeWindows([{ Number: 1, CanPool: true, PoolReason: '', PartitionStyle: 'RAW', Partitions: [] }]);
  assert.equal(d.poolMember, false); assert.equal(d.partitionStyle, 'RAW'); assert.deepEqual(d.volumes, []);
  assert.equal(normalizeWindows([{ Number: 2, PoolReason: 'In a Pool' }])[0].poolMember, true);
});
