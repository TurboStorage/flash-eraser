import test from 'node:test';
import assert from 'node:assert/strict';
import { renderReport, nandHint } from '../../src/drives/report.js';

const drive = {
  host: 'h', platform: 'linux', collectedAt: 't', controllerModel: 'Vendor-P E18', device: { path: '/dev/nvme0n1', model: 'Test SSD <x>', serial: 'S' },
  nvme: { identifyController: { model: 'Test B47R SSD <x>', serial: 'S', firmware: 'F', version: '1.4.0', totalCapacityBytes: '2000398934016', hmbPreferred: 0, selfTestMinutes: 10,
    sanicap: { cryptoErase: false, blockErase: false, overwrite: false }, fna: { cryptoEraseSupported: false, formatAllNamespaces: false },
    oacs: { formatNvm: true, securitySendReceive: true, deviceSelfTest: true, firmwareDownload: true, namespaceManagement: false }, firmwareUpdates: { slots: 1 }, volatileWriteCache: true },
    identifyNamespace: { formats: [{ lbaBytes: 512, inUse: true }, { lbaBytes: 4096 }] }, logs: { smart: null }, errors: { sanitize: 'x' }, features: {}, powerStates: [], controllerInfo: {} },
  os: { controller: { pci: { vendorId: '0x1987', deviceId: '0x5018' }, link: { currentSpeed: '16 GT/s', currentWidth: 4, maxSpeed: '16 GT/s', maxWidth: 4 } } },
  tcg: { summary: 'Pyrite SSC 1.0: locking supported but not enabled' },
  plan: { methods: [{ label: 'Format NVM: user data erase (SES=1)', method: 'format-user-data', available: true, dryRunCommand: 'nvme format /dev/nvme0n1 --ses=1', blockers: [] }, { label: 'Sanitize: crypto erase', method: 'sanitize-crypto', available: false, blockers: ['controller does not report Sanitize cryptoErase (SANICAP)'] }] },
};

test('report lays out glance, specs, support, erase plan and escapes device text', () => {
  const html = renderReport([drive]);
  assert.match(html, /At a glance/); assert.match(html, /Vendor-P E18/); assert.match(html, /Micron 176-layer TLC \(B47R\)/);
  assert.match(html, /PS5018-E18/); assert.match(html, /nvme format \/dev\/nvme0n1 --ses=1/); assert.match(html, /needs vendor read/);
  assert.match(html, /Pyrite SSC 1.0/); assert.ok(!html.includes('<x>')); assert.match(html, /&lt;x&gt;/);
  assert.equal(nandHint('Test SSD 8TB'), null);
});

test('archived readings attach only on exact model and firmware, and fill internals', async () => {
  const { referenceFor, renderReport } = await import('../../src/drives/report.js');
  const rec = { model: 'Test B47R SSD <x>', identifyFw: 'F', controller: 'PS5018-E18', otherLines: { 'CPU Clk': '1000', 'DRAM Type': 'DDR4', 'DRAM Size,MB': '2048', 'Flash Channel': '8', 'Flash CE': '32', 'FlashR Clk,MT': '1600' }, banks: [{ bank: 'Bank00', idHex: '2c c3 08 32 ea 30 00 00', decode: 'Micron 176L(B47R) TLC' }] };
  assert.equal(referenceFor(drive, [{ ...rec, identifyFw: 'OTHER' }]), null);
  const d = { ...drive, reference: referenceFor(drive, [rec]) };
  const html = renderReport([d]);
  assert.match(html, /1000 MHz/); assert.match(html, /8 channels, 32 CE/); assert.match(html, /Not read live from this unit/);
});
