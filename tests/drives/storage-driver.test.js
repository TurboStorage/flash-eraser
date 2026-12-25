import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { windowsDriverWords, linuxDriverWords, windowsDriverArgs, attachWindowsDrivers, readLinuxDriver, SIT_HIGHER } from '../../src/drives/storage-driver.js';

const svc = (service, version = '10.0.26100.1', extra = {}) => ({ service, file: `${service}.sys`, version, description: '', maker: 'Microsoft Corporation', ...extra });
const raw = (controller, disk = 'disk', more = {}) => ({ disk: 0, controller: controller && svc(controller), diskDriver: disk && svc(disk), filters: { disk: [], volumes: [] }, ...more });

test('Windows drivers in plain words, with the file version', () => {
  const words = (c, d) => windowsDriverWords(raw(c, d)).text;
  assert.equal(words('stornvme'), 'Standard Windows NVMe driver (disk.sys with stornvme.sys 10.0.26100.1)');
  assert.equal(words('stornvme', 'nvmedisk'), 'Native Windows NVMe driver (nvmedisk.sys 10.0.26100.1)');
  assert.equal(words('iaStorVD'), 'Intel RST driver (iaStorVD.sys 10.0.26100.1)');
  assert.equal(words('iaStorAC'), 'Intel RST driver (iaStorAC.sys 10.0.26100.1)');
  assert.equal(words('iaVROC'), 'Intel VROC driver (iaVROC.sys 10.0.26100.1)');
  assert.equal(words('secnvme'), 'Samsung NVMe driver (secnvme.sys 10.0.26100.1)');
  assert.equal(words('rcbottom'), 'AMD storage driver (rcbottom.sys 10.0.26100.1)');
  assert.equal(words('storahci'), 'AHCI, the standard Windows SATA driver (storahci.sys 10.0.26100.1)');
  assert.equal(words('UASPStor'), 'USB storage with UASP (UASPStor.sys 10.0.26100.1)');
  assert.equal(words('USBSTOR'), 'Old USB storage, Bulk-Only (USBSTOR.sys 10.0.26100.1)');
  assert.equal(words('vhdmp'), 'Windows virtual disk driver (vhdmp.sys 10.0.26100.1)');
  assert.equal(words('spaceport'), 'Windows Storage Spaces driver (spaceport.sys 10.0.26100.1)');
  assert.equal(words('somethingnew'), 'Storage driver somethingnew (somethingnew.sys 10.0.26100.1)');
});

test('the native driver is marked; a version or a driver that was not read is said so', () => {
  assert.equal(windowsDriverWords(raw('stornvme', 'nvmedisk')).native, true);
  assert.equal(windowsDriverWords(raw('stornvme')).native, false);
  assert.equal(windowsDriverWords(raw('stornvme', 'disk', { controller: svc('stornvme', '') })).text, 'Standard Windows NVMe driver (disk.sys with stornvme.sys, version not read)');
  const none = windowsDriverWords({ disk: 0, controller: null, diskDriver: null, filters: null, error: 'Windows names no device for this disk' });
  assert.equal(none.status, 'unavailable');
  assert.equal(none.text, 'Storage driver not read: Windows names no device for this disk.');
});

test('a hostile answer stays text and never throws', () => {
  for (const x of [null, 7, 'x', {}, { controller: 'stornvme' }, { controller: { service: 9 } }]) assert.equal(windowsDriverWords(x).status, 'unavailable');
  const long = windowsDriverWords(raw('a'.repeat(5000) + '\u0007\u202e'));
  assert.ok(long.text.length < 400 && !/[\u0000-\u001f\u202e]/.test(long.text));
  const f = windowsDriverWords({ ...raw('stornvme'), filters: { disk: [null, 4, { service: 'partmgr' }], volumes: 'no' } });
  assert.deepEqual(f.filters.disk.map((x) => x.service), ['partmgr']);
  assert.deepEqual(f.filters.volumes, []);
});

const VOL = '\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\';
const rows = [
  { Number: 0, PnpId: 'SCSI\\DISK&VEN_NVME&PROD_TEST\\1', Partitions: [{ AccessPaths: ['C:\\', VOL] }, { AccessPaths: null }] },
  { Number: 2, PnpId: 'USBSTOR\\DISK&VEN_X\\2', Partitions: null },
  { Number: 3, PnpId: null, Partitions: [] },
];

test('one question for all disks: each disk, its device ID and its volumes', () => {
  assert.deepEqual(windowsDriverArgs(rows), ['--disk', '0', '--id', rows[0].PnpId, '--volume', VOL, '--disk', '2', '--id', rows[1].PnpId]);
});

test('the drivers come with the list from one call; disks the listing left out are never named', async () => {
  const calls = [];
  const devices = [{ id: 'disk-0', path: '\\\\.\\PhysicalDrive0' }, { id: 'disk-2', path: '\\\\.\\PhysicalDrive2' }, { id: 'disk-3', path: '\\\\.\\PhysicalDrive3' }];
  const out = await attachWindowsDrivers(devices, rows, async (...a) => { calls.push(a); return { used: true, ok: true, data: { drives: [raw('stornvme'), { ...raw('UASPStor'), disk: 2 }] } }; });
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], 'drivers');
  assert.match(out[0].driverStack.text, /^Standard Windows NVMe/);
  assert.match(out[1].driverStack.text, /^USB storage with UASP/);
  assert.equal(out[2].driverStack.text, 'Storage driver not read: Windows named no device ID for this disk.');
  calls.length = 0;
  const none = await attachWindowsDrivers([], [], async (...a) => { calls.push(a); });
  assert.deepEqual([none, calls.length], [[], 0]);
});

test('a helper that cannot answer never fails the list, and the reason is shown', async () => {
  const devices = [{ id: 'disk-0', path: '\\\\.\\PhysicalDrive0' }];
  for (const [answer, reason] of [
    [async () => ({ used: false, reason: 'binary-missing' }), 'the helper program dist/native-probe.exe is missing'],
    [async () => ({ used: false, reason: 'disabled-by-env' }), 'the helper program is turned off'],
    [async () => ({ used: false, reason: 'timeout' }), 'the helper program did not answer in time'],
    [async () => ({ used: true, ok: false, error: 'unknown subcommand: drivers' }), 'unknown subcommand: drivers'],
    [async () => ({ used: true, ok: true, data: {} }), 'the helper program sent no answer for this disk'],
    [async () => { throw new Error('boom'); }, 'boom'],
  ]) {
    const [d] = await attachWindowsDrivers(devices, rows, answer);
    assert.equal(d.driverStack.status, 'unavailable');
    assert.ok(d.driverStack.text.includes(reason), d.driverStack.text);
  }
});

// A made-up sysfs: links map a path to what it resolves to, files hold text, dirs list names.
function sysfs({ links = {}, files = {}, dirs = {}, release = '6.8.0-test' }) {
  const need = (map, key) => { if (Object.hasOwn(map, key)) return map[key]; throw Object.assign(new Error(`ENOENT ${key}`), { code: 'ENOENT' }); };
  return { release, realpath: async (p) => need(links, p), readFile: async (p) => need(files, p), readdir: async (p) => need(dirs, p) };
}
const drivers = (map) => Object.fromEntries(Object.entries(map).map(([dir, name]) => [`${dir}/driver`, `/sys/bus/x/drivers/${name}`]));
const chain = (disk, at, map, more = {}) => sysfs({ links: { [`/sys/block/${disk}/device`]: at, ...drivers(map) }, dirs: { [`/sys/block/${disk}/holders`]: [], [`/sys/block/${disk}`]: [] }, ...more });
const PCI = '/sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0';

test('Linux: the NVMe driver of the PCI function, the kernel version when the module has none', async () => {
  const d = await readLinuxDriver('/dev/nvme0n1', chain('nvme0n1', `${PCI}/nvme/nvme0`, { [PCI]: 'nvme', '/sys/devices/pci0000:00/0000:00:1d.0': 'pcieport' }));
  assert.equal(d.text, 'Linux NVMe driver (nvme, part of kernel 6.8.0-test)');
  assert.equal(d.native, false);
});

test('Linux: behind Intel VMD, over a fabric, and with native multipath', async () => {
  const under = '/sys/devices/pci0000:00/0000:00:0e.0/pci10000:e0/10000:e1:00.0';
  const vmd = await readLinuxDriver('/dev/nvme0n1', chain('nvme0n1', `${under}/nvme/nvme0`, { [under]: 'nvme', '/sys/devices/pci0000:00/0000:00:0e.0': 'vmd' }));
  assert.equal(vmd.text, 'Linux NVMe driver behind Intel VMD (nvme, part of kernel 6.8.0-test)');
  const subsys = '/sys/devices/virtual/nvme-subsystem/nvme-subsys0';
  const multi = sysfs({ links: { '/sys/block/nvme0n1/device': subsys, '/sys/class/nvme/nvme3': `${PCI}/nvme/nvme3`, ...drivers({ [PCI]: 'nvme' }) }, dirs: { [subsys]: ['nvme3', 'model', 'nvme0n1'], '/sys/block/nvme0n1/holders': [], '/sys/block/nvme0n1': [] } });
  assert.match((await readLinuxDriver('/dev/nvme0n1', multi)).text, /^Linux NVMe driver \(nvme,/);
  const fabric = '/sys/devices/virtual/nvme-fabrics/ctl/nvme0';
  const tcp = chain('nvme0n1', fabric, {}, { files: { '/sys/class/nvme/nvme0/transport': 'tcp\n', '/sys/module/nvme_tcp/version': '1.0\n' } });
  assert.equal((await readLinuxDriver('/dev/nvme0n1', tcp)).text, 'Linux NVMe over TCP driver (nvme_tcp 1.0)');
});

test('Linux: SATA, both USB drivers, SAS, MegaRAID and virtual disks', async () => {
  const scsi = (below, map) => chain('sda', `${below}/host0/target0:0:0/0:0:0:0`, { [`${below}/host0/target0:0:0/0:0:0:0`]: 'sd', ...map });
  const sata = '/sys/devices/pci0000:00/0000:00:17.0/ata1';
  assert.match((await readLinuxDriver('/dev/sda', scsi(sata, { '/sys/devices/pci0000:00/0000:00:17.0': 'ahci' }))).text, /^AHCI, the Linux SATA driver \(ahci,/);
  const usb = '/sys/devices/pci0000:00/0000:00:14.0/usb2/2-1';
  for (const [drv, words] of [['uas', 'USB storage with UASP (uas,'], ['usb-storage', 'Old USB storage, Bulk-Only (usb-storage,']]) {
    const d = await readLinuxDriver('/dev/sda', scsi(`${usb}/2-1:1.0`, { [`${usb}/2-1:1.0`]: drv, [usb]: 'usb', '/sys/devices/pci0000:00/0000:00:14.0': 'xhci_hcd' }));
    assert.ok(d.text.startsWith(words), d.text);
  }
  const hba = '/sys/devices/pci0000:00/0000:01:00.0';
  assert.match((await readLinuxDriver('/dev/sda', scsi(hba, { [hba]: 'mpt3sas' }))).text, /^Linux Broadcom SAS driver \(mpt3sas,/);
  assert.match((await readLinuxDriver('/dev/sda', scsi(hba, { [hba]: 'megaraid_sas' }))).text, /^Linux MegaRAID driver \(megaraid_sas,/);
  const virt = '/sys/devices/pci0000:00/0000:00:05.0/virtio2';
  assert.match((await readLinuxDriver('/dev/vda', chain('vda', virt, { [virt]: 'virtio_blk' }))).text, /^Linux driver for virtual disks \(virtio_blk,/);
  // The USB bus driver is not a storage driver: an interface with no driver is said to have none.
  const bare = await readLinuxDriver('/dev/sda', scsi(`${usb}/2-1:1.0`, { [usb]: 'usb' }));
  assert.equal(bare.status, 'unavailable');
});

test('Linux: the module version under the name the module has', async () => {
  const usb = '/sys/devices/usb1/1-1/1-1:1.0';
  const io = chain('sda', `${usb}/host0`, { [usb]: 'usb-storage' }, { files: { '/sys/module/usb_storage/version': '2.0' } });
  assert.equal((await readLinuxDriver('/dev/sda', io)).text, 'Old USB storage, Bulk-Only (usb-storage 2.0)');
});

test('Linux: a driver that cannot be read says why, and never throws', async () => {
  const gone = await readLinuxDriver('/dev/zram0', sysfs({}));
  assert.equal(gone.status, 'unavailable');
  assert.match(gone.text, /^Storage driver not read: .*\.$/);
  assert.equal(gone.layers, null);
  for (const p of [null, '', '/dev/../etc', 'sda', '/dev/mapper/x']) assert.equal((await readLinuxDriver(p, sysfs({}))).status, 'unavailable');
});

test('Linux: layers by kind only, through partitions and stacked layers, each once', async () => {
  const at = (n) => `/sys/block/${n}`;
  const io = sysfs({
    dirs: { [at('sdq')]: ['sdq1', 'sdq2', 'queue'], [`${at('sdq')}/holders`]: [], [`${at('sdq')}/sdq1/holders`]: ['dm-0'], [`${at('sdq')}/sdq2/holders`]: ['md0'],
      [at('dm-0')]: [], [`${at('dm-0')}/holders`]: ['dm-1'], [at('dm-1')]: [], [`${at('dm-1')}/holders`]: ['dm-0'], [at('md0')]: ['md0p1'], [`${at('md0')}/holders`]: [], [`${at('md0')}/md0p1/holders`]: ['dm-2'], [at('dm-2')]: [], [`${at('dm-2')}/holders`]: [] },
    files: { [`${at('sdq')}/sdq1/partition`]: '1', [`${at('sdq')}/sdq2/partition`]: '2', [`${at('md0')}/md0p1/partition`]: '1', [`${at('dm-0')}/dm/uuid`]: 'CRYPT-LUKS2-0123-private-name', [`${at('dm-1')}/dm/uuid`]: 'LVM-abc', [`${at('md0')}/md/level`]: 'raid1\n', [`${at('dm-2')}/dm/uuid`]: 'mpath-abc' },
  });
  const d = await readLinuxDriver('/dev/sdq', io);
  assert.deepEqual([...d.layers].sort(), ['encryption (dm-crypt)', 'logical volumes (LVM)', 'several paths to one disk (multipath)', 'software RAID (md, raid1)']);
  assert.ok(!JSON.stringify(d).includes('private'));
  const plain = await readLinuxDriver('/dev/sdq', sysfs({ dirs: { [at('sdq')]: [], [`${at('sdq')}/holders`]: [] } }));
  assert.deepEqual(plain.layers, []);
});

test('the sentence about filters that sit higher is one string', () => {
  assert.equal(SIT_HIGHER, 'Virus scanners and many backup filters sit at the file system and are not in this list.');
});

test('the Windows helper names Windows 10 in its manifest, so Windows gives it the real version of its own drivers', async (t) => {
  const { readFileSync, existsSync } = await import('node:fs');
  const at = (f) => new URL(f, import.meta.url), id = '8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a';
  assert.ok(readFileSync(at('../../native/native-probe/native-probe.manifest'), 'utf8').includes(id));
  assert.match(readFileSync(at('../../native/native-probe/build.rs'), 'utf8'), /MANIFESTINPUT/);
  if (!existsSync(at('../../dist/native-probe.exe'))) return t.skip('dist/native-probe.exe is not built here');
  assert.ok(readFileSync(at('../../dist/native-probe.exe')).includes(id));
});
