import test from 'node:test';
import assert from 'node:assert/strict';
import { parsePciInstance, normalizeWindowsOs, linuxOsInfo, windowsOsScript } from '../../src/server/os-info.js';
import { controllerModelFromPci } from '../../src/drives/controller-id.js';

test('OS info parses PCI IDs and Linux sysfs without touching a device', async () => {
  const pci = parsePciInstance('PCI\\VEN_1987&DEV_5026&SUBSYS_50261987&REV_00\\4&11111111&0&000A');
  assert.deepEqual(pci, { vendorId: '0x1987', deviceId: '0x5026', subsystem: '0x50261987', revision: '0x00' });
  assert.equal(controllerModelFromPci(pci).model, 'Vendor-P E26');
  assert.equal(controllerModelFromPci({ vendorId: '0x1987', deviceId: '0x9999' }).model, null);
  const w = normalizeWindowsOs({ controllerInstance: 'PCI\\VEN_1987&DEV_5018&REV_01\\x', controller: { PciDevice_CurrentLinkSpeed: 4, PciDevice_CurrentLinkWidth: 4, Device_Service: 'stornvme' } });
  assert.equal(w.controller.link.currentSpeed, '16 GT/s (Gen4)'); assert.equal(w.controller.driver.service, 'stornvme');
  assert.throws(() => windowsOsScript('3; x'), RangeError);
  const files = { '/sys/class/nvme/nvme0/transport': 'pcie', '/sys/class/nvme/nvme0/address': '0000:01:00.0', '/sys/bus/pci/devices/0000:01:00.0/vendor': '0x1987', '/sys/bus/pci/devices/0000:01:00.0/device': '0x5021', '/sys/bus/pci/devices/0000:01:00.0/current_link_speed': '16.0 GT/s PCIe' };
  const l = await linuxOsInfo('/dev/nvme0', { read: async p => { if (p in files) return files[p]; throw new Error('ENOENT'); }, link: async () => '../../../bus/pci/drivers/nvme' });
  assert.equal(l.controller.pci.deviceId, '0x5021'); assert.equal(l.controller.link.currentSpeed, '16.0 GT/s PCIe'); assert.equal(l.controller.driver.service, 'nvme');
  assert.equal((await linuxOsInfo('/dev/sda')).errors.controller, 'controller not resolved');
});
