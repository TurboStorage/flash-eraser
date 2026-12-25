import test from 'node:test';
import assert from 'node:assert/strict';
import { bridgeFor, realtekCdb, asmediaCdb, bridgeReads, windowsBridgeScript, windowsUsbIdScript, linuxSgRawArgs, findUsbBridge } from '../../src/drives/bridges.js';
import { main } from '../../tools/bridge.mjs';

test('bridge CDBs match the smartmontools layouts', () => {
  assert.equal(realtekCdb({ opcode: 6, cdw10: 1, nsid: 0 }, 4096).toString('hex'), 'e4001006010000000000000000000000');
  const a = asmediaCdb({ opcode: 6, cdw10: 1, nsid: 0, cdw12: 0, cdw13: 0 });
  assert.equal(a[0], 0xe6); assert.equal(a[1], 6); assert.equal(a[3], 1);
  assert.throws(() => realtekCdb({ opcode: 2, cdw10: 2, nsid: 0 }, 4096), RangeError);
});

test('only Identify can be built; no log reads, nothing writes', () => {
  assert.throws(() => realtekCdb({ opcode: 0x84, cdw10: 4, nsid: 0 }, 0), /only Identify/);
  assert.throws(() => asmediaCdb({ opcode: 0x80, cdw10: 0, nsid: 1 }), /only Identify/);
  assert.throws(() => realtekCdb({ opcode: 6, cdw10: 0, nsid: 2 }, 4096), /only Identify/);
  assert.throws(() => bridgeReads('jmicron'), /not supported/);
  for (const p of ['realtek', 'asmedia']) {
    const reads = bridgeReads(p);
    assert.deepEqual(reads.map(r => r[0]), ['identifyController', 'identifyNamespace']);
    for (const [, cdb] of reads) assert.equal(cdb[p === 'realtek' ? 3 : 1], 0x06);
  }
  // Get Log Page cannot carry RAE through E4h/E6h, so every LID/NSID is refused, RAE bit or not.
  for (const cdw10 of [2, (127 << 16) | 2, ((127 << 16) | 0x8002) >>> 0, (127 << 16) | 1, (127 << 16) | 3]) for (const nsid of [0, 0xffffffff]) {
    assert.throws(() => realtekCdb({ opcode: 2, cdw10, nsid }, 512), /only Identify/);
    assert.throws(() => asmediaCdb({ opcode: 2, cdw10, nsid, cdw12: 0, cdw13: 0 }), /only Identify/);
  }
  assert.equal(bridgeFor('0BDA:9210').name, 'Realtek RTL9210'); assert.equal(bridgeFor('1234:5678'), null);
});

test('scripts and argv validate their inputs', () => {
  assert.throws(() => windowsBridgeScript('4;x', []), RangeError); assert.throws(() => windowsBridgeScript(4, [['x;', Buffer.alloc(16), 1]]), RangeError);
  assert.match(windowsBridgeScript(4, bridgeReads('realtek')), /0x4D004/); assert.match(windowsUsbIdScript(4), /Get-Disk -Number 4/);
  assert.deepEqual(linuxSgRawArgs('/dev/sdb', Buffer.from('e4', 'hex'), 512).slice(0, 5), ['-r', '512', '-o', '-', '/dev/sdb']);
  assert.throws(() => linuxSgRawArgs('/dev/nvme0n1', Buffer.alloc(1), 1), RangeError);
});

test('Linux bridge lookup walks sysfs parents to idVendor/idProduct', async () => {
  const files = { '/sys/devices/pci/usb2/2-1/idVendor': '174c\n', '/sys/devices/pci/usb2/2-1/idProduct': '2362\n' };
  const b = await findUsbBridge({ path: '/dev/sdb' }, { platform: 'linux', resolve: async () => '/sys/devices/pci/usb2/2-1/2-1:1.0/host3/target3:0:0/3:0:0:0', read: async p => { if (p in files) return files[p]; throw new Error('ENOENT'); } });
  assert.equal(b.name, 'ASMedia ASM2362');
});

test('bridge CLI decodes the inner drive and reports open failures plainly', async () => {
  const id = Buffer.alloc(4096); id.writeUInt16LE(0x1987, 0); id.write('INNER'.padEnd(20), 4, 'latin1'); id.write('Inner SSD'.padEnd(40), 24, 'latin1');
  const deps = { discover: async () => [{ path: '\\\\.\\PhysicalDrive4', model: 'Enclosure', serial: 'E1' }], findBridge: async () => ({ usbId: '0bda:9210', name: 'Realtek RTL9210', protocol: 'realtek' }),
    queryRaw: async () => ({ identifyController: id, identifyNamespace: null, logs: {}, errors: {} }) };
  const lines = [];
  await main(['--disk', '4'], { platform: 'win32', out: l => lines.push(l), deps });
  assert.ok(lines.some(l => /Inside: Inner SSD/.test(l)));
  await assert.rejects(main(['--disk', '4'], { platform: 'win32', out: () => {}, deps: { ...deps, queryRaw: async () => ({ logs: {}, errors: { open: 'Access is denied.' } }) } }), /run as administrator/);
});
