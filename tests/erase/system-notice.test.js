// The notice about a system installed on a disk: what the Linux listing finds, and that the page and the command line
// tools show it before their confirmation. Recorded lsblk trees and fake readers; no device is opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import { discover } from '../../src/drives/devices.js';
import { checkTarget } from '../../src/linux/linux-overwrite.js';
import { readSystemFacts } from '../../src/linux/linux-system-use.js';
import { NOT_CHECKED } from '../../src/drives/system-partitions.js';
import * as confirm from '../../src/erase/erase-confirm.js';
import { planErase } from '../../src/erase/erase-plan.js';
import { loadPanel, textOf } from '../kits/ui-fixture.js';

const ESP = 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b', MSR = 'e3c9e316-0b5c-4db8-817d-f92df00215ae', DATA = 'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7';
const RECOVERY = 'de94bba4-06d1-4d40-a16a-bfd50179d6ac', LINUX_ROOT = '4f68bce3-e8cd-4db1-96e7-fbcaf984b709';
const GUID = '01020304-0506-0708-090a-0b0c0d0e0f10', OTHER = '11121314-1516-1718-191a-1b1c1d1e1f20';

let numbers = 0;
const part = (path, parttype, over = {}) => ({ path, kname: path, type: 'part', parttype, pttype: 'gpt', partflags: null, fstype: null, label: null, partlabel: null, partuuid: null, uuid: null, mountpoints: [null], 'maj:min': `259:${++numbers}`, ...over });
const disk = (path, children = [], over = {}) => ({ path, kname: path, type: 'disk', model: 'M', serial: path.slice(5).toUpperCase(), size: 1e12, mountpoints: [null], 'maj:min': `259:${++numbers}`, ...(children.length ? { children } : {}), ...over });

// EFI_LOAD_OPTION behind the 4 attribute bytes of efivarfs, with one hard drive node for the GPT partition.
function entry(description, guid, { active = true } = {}) {
  const [a, b, c, d, e] = guid.split('-'), swap = (hex) => Buffer.from(hex, 'hex').reverse();
  const node = Buffer.alloc(42); node[0] = 4; node[1] = 1; node.writeUInt16LE(42, 2); node[40] = 2; node[41] = 2;
  Buffer.concat([swap(a), swap(b), swap(c), Buffer.from(d + e, 'hex')]).copy(node, 24);
  const list = Buffer.concat([node, Buffer.from([0x7f, 0xff, 4, 0])]), head = Buffer.alloc(10);
  head.writeUInt32LE(7, 0); head.writeUInt32LE(active ? 1 : 0, 4); head.writeUInt16LE(list.length, 8);
  return Buffer.concat([head, Buffer.from(`${description}\0`, 'utf16le'), list]);
}

// boot: { current: number, order: [numbers], entries: { number: variable } }.
async function listing(disks, { boot = null } = {}) {
  const u16 = (list) => { const b = Buffer.alloc(4 + 2 * list.length); list.forEach((n, i) => b.writeUInt16LE(n, 4 + 2 * i)); return b; };
  const missing = () => Object.assign(new Error('no'), { code: 'ENOENT' });
  const readFacts = () => readSystemFacts({
    sector: async () => Buffer.alloc(512),
    read: async (p) => {
      if (p === '/etc/fstab' || p === '/proc/cmdline') return '';
      const name = p.split('/').at(-1).replace(/-8be4.*/, '');
      if (boot && name === 'BootCurrent') return u16([boot.current]);
      if (boot?.order instanceof Error && name === 'BootOrder') throw boot.order;
      if (boot && name === 'BootOrder') return u16(boot.order);
      const variable = boot?.entries[Number.parseInt(name.slice(4), 16)];
      if (variable instanceof Error) throw variable;
      if (variable) return variable;
      throw missing();
    },
    list: async (p) => {
      if (p === '/sys/firmware/efi' && boot) return ['efivars'];
      throw missing();
    },
    realpath: async (p) => p,
  });
  const listed = await discover({ platform: 'linux', exec: async () => ({ stdout: JSON.stringify({ blockdevices: disks }) }), readFacts });
  return Object.fromEntries(listed.map((d) => [d.path, { notice: d.systemNotice, blockers: checkTarget(listed, d.serial).blockers, device: d }]));
}

const windows = () => disk('/dev/nvme1n1', [part('/dev/nvme1n1p1', ESP, { fstype: 'vfat' }), part('/dev/nvme1n1p2', MSR), part('/dev/nvme1n1p3', DATA, { fstype: 'ntfs' }), part('/dev/nvme1n1p4', RECOVERY, { fstype: 'ntfs' })]);

test('a disk with an old Windows or Linux installation is allowed, with a notice of what was found', async () => {
  const w = (await listing([windows()]))['/dev/nvme1n1'];
  assert.deepEqual(w.blockers, []);
  assert.equal(w.notice.title, 'This drive appears to hold a Windows installation.');
  assert.deepEqual(w.notice.found, ['/dev/nvme1n1p1: EFI system partition', '/dev/nvme1n1p4: Windows recovery partition']);
  const l = (await listing([disk('/dev/sdb', [part('/dev/sdb1', '0x83', { pttype: 'dos', partflags: '0x80', fstype: 'ext4' }), part('/dev/sdb2', '0x82', { pttype: 'dos', fstype: 'swap' })]),
    disk('/dev/sdc', [part('/dev/sdc1', LINUX_ROOT, { fstype: 'ext4', label: 'rootfs' })])]));
  assert.deepEqual(l['/dev/sdb'].blockers, []);
  assert.deepEqual(l['/dev/sdb'].notice, { title: 'This drive may hold an operating system or its start-up files.', found: ['/dev/sdb1: marked as the active (boot) partition', '/dev/sdb2: Linux swap partition'] });
  assert.match(l['/dev/sdc'].notice.title, /Linux installation/);
});

test('the active flag counts on a dos table only, and a partition label is read', async () => {
  const got = await listing([disk('/dev/sdb', [part('/dev/sdb1', DATA, { partflags: '0x80' }), part('/dev/sdb2', DATA, { partlabel: 'Recovery ' })])]);
  assert.deepEqual(got['/dev/sdb'].notice.found, ['/dev/sdb2: labeled "Recovery"']);
});

test('a second system with a boot entry is allowed and its entry is named; the current entry stays refused', async () => {
  const mine = disk('/dev/nvme0n1', [part('/dev/nvme0n1p1', ESP, { partuuid: GUID })]);
  const second = disk('/dev/nvme1n1', [part('/dev/nvme1n1p1', ESP, { partuuid: OTHER })]);
  const boot = { current: 1, order: [1, 2, 3, 4], entries: { 1: entry('Linux', GUID), 2: entry('Windows Boot\u0007 Manager', OTHER), 3: entry('Off', OTHER, { active: false }) } };
  const got = await listing([mine, second], { boot });
  assert.deepEqual(got['/dev/nvme1n1'].blockers, []);
  assert.deepEqual(got['/dev/nvme1n1'].notice.found, ['/dev/nvme1n1p1: EFI system partition', 'This PC has a boot entry for this drive (Windows Boot Manager).']);
  assert.match(got['/dev/nvme0n1'].blockers.join(' '), /system or boot disk.*boot entry the firmware started this system from/);
});

test('a partition of unknown type on a disk that is not this computer\'s is allowed, with a notice', async () => {
  const got = await listing([disk('/dev/sdb', [part('/dev/sdb1', DATA, { parttype: null })])]);
  assert.deepEqual(got['/dev/sdb'].blockers, []);
  assert.deepEqual(got['/dev/sdb'].notice, { title: NOT_CHECKED, found: ['/dev/sdb1: its type could not be read'], unread: true });
});

test('boot entries that cannot be read are said, the erase stays allowed, and a missing entry is no failure', async () => {
  const denied = Object.assign(new Error('no'), { code: 'EACCES' });
  const mine = disk('/dev/nvme0n1', [part('/dev/nvme0n1p1', ESP, { partuuid: GUID })]), data = disk('/dev/sdb', [part('/dev/sdb1', DATA, { partuuid: OTHER })]), blank = disk('/dev/sdc');
  const at = async (order, entries = {}) => listing([mine, data, blank], { boot: { current: 1, order, entries: { 1: entry('Linux', GUID), ...entries } } });
  for (const got of [await at(denied), await at([1, 2], { 2: denied }), await at([1, 2], { 2: Buffer.from([7, 0, 0, 0, 1]) })]) {
    assert.deepEqual(got['/dev/sdb'].notice, { title: NOT_CHECKED, found: ["This PC's boot entries could not be read."], unread: true });
    assert.deepEqual(got['/dev/sdb'].blockers, []);
    assert.equal(got['/dev/sdc'].notice, null);
  }
  assert.equal((await at([1, 9]))['/dev/sdb'].notice, null);
});

test('partitions that any system may have do not name one', async () => {
  const got = await listing([disk('/dev/sdb', [part('/dev/sdb1', ESP), part('/dev/sdb2', MSR), part('/dev/sdb3', '0fc63daf-8483-4772-8e79-3d69d8477de4', { fstype: 'ext4' })])]);
  assert.deepEqual(got['/dev/sdb'].notice, { title: 'This drive may hold an operating system or its start-up files.', found: ['/dev/sdb1: EFI system partition'] });
});

test('a blank disk, an empty data partition and one beside a Microsoft Reserved partition have no notice', async () => {
  const got = await listing([disk('/dev/sdb'), disk('/dev/sdc', [part('/dev/sdc1', DATA)]), disk('/dev/sdd', [part('/dev/sdd1', MSR), part('/dev/sdd2', DATA, { fstype: 'ntfs', label: 'Photos' })])]);
  for (const path of ['/dev/sdb', '/dev/sdc', '/dev/sdd']) { assert.equal(got[path].notice, null, path); assert.deepEqual(got[path].blockers, [], path); }
});

const NOTICE = { title: 'This drive appears to hold a Windows installation.', found: ['/dev/sdb1: EFI system partition', 'This PC has a boot entry for this drive (Windows).'] };
const shown = /This drive appears to hold a Windows installation\.[\s\S]*EFI system partition[\s\S]*boot entry for this drive \(Windows\)/;

test('the page shows the notice in the erase plan and in the confirmation, before the word is typed', async () => {
  const selected = { id: 'sdb', path: '/dev/sdb', model: 'M', serial: 'S1', size: 1e12, volumes: [], systemNotice: NOTICE };
  const methods = [{ method: 'overwrite', label: 'Overwrite', assurance: 'clear', available: true, blockers: [], warnings: [] }];
  const p = await loadPanel('erase-ui.js', { globals: { selected, selectedCapabilities: { erasePlan: { methods } } }, fetch: (url) => (url === '/api/erase/mode' ? { body: { enabled: true, guided: ['overwrite'] } } : { body: { jobs: [] } }) });
  p.fire('fe:plan');
  assert.match(textOf(p.q('#erase-routes')), shown);
  assert.match(textOf(p.q('#erase-drive')), shown);
  assert.match(textOf(p.q('#erase-drive')), /Serial S1 Size 1\.00 TB[\s\S]*This drive appears/, 'after the drive facts');
});

test('the confirmation says that the check failed; the plan says it where an erase can start', async () => {
  const selected = { id: 'sdb', path: '/dev/sdb', model: 'M', serial: 'S1', size: 1e12, volumes: [], systemNotice: { title: NOT_CHECKED, found: ["This PC's boot entries could not be read."], unread: true } };
  const methods = [{ method: 'overwrite', label: 'Overwrite', assurance: 'clear', available: true, blockers: [], warnings: [] }];
  for (const enabled of [true, false]) {
    const p = await loadPanel('erase-ui.js', { globals: { selected, selectedCapabilities: { erasePlan: { methods } } }, fetch: (url) => (url === '/api/erase/mode' ? { body: { enabled, guided: ['overwrite'] } } : { body: { jobs: [] } }) });
    p.fire('fe:plan');
    assert.equal(textOf(p.q('#erase-routes')).includes(NOT_CHECKED), enabled);
    if (enabled) assert.match(textOf(p.q('#erase-drive')), /Could not check whether this drive holds another Windows or Linux installation\. Make sure it is the right drive\.[\s\S]*boot entries could not be read/);
  }
});

test('a command line tool whose drive is not in the list says that nothing was checked', () => {
  for (const list of [[], [{ serial: 'S2' }], null]) { const notes = []; confirm.tellNotice(list, 'S1', (l) => notes.push(l)); assert.deepEqual(notes, [NOT_CHECKED]); }
  const notes = []; confirm.tellNotice([{ serial: 'S1', systemNotice: null }], 'S1', (l) => notes.push(l)); assert.deepEqual(notes, []);
});

test('the plan says when a page file or swap could not be looked for', () => {
  const said = (platform, over) => JSON.stringify(planErase({ platform, osBuild: 26100, device: { path: 'x', bus: 'NVMe', model: 'M', serial: 'S', size: 1e12, volumes: [], system: false, boot: false, ...over } }).methods.map((m) => m.warnings));
  assert.match(said('win32', { pageFile: null }), /Could not check whether a page file is active/); assert.doesNotMatch(said('win32', { pageFile: false }), /Could not check/);
  assert.match(said('linux', { swapUnread: true }), /Could not check whether a swap file or partition is active/); assert.doesNotMatch(said('linux', { swapUnread: false }), /Could not check/);
});

const linux = { id: '/dev/sdb', path: '/dev/sdb', model: 'M', serial: 'S1', size: 1e12, bus: 'usb', volumes: [], topology: { holders: [] }, systemNotice: NOTICE };
const win = { ...linux, id: 'disk-3', path: '\\\\.\\PhysicalDrive3', size: 1e12 };
const stop = async () => { throw new Error('stopped here'); };

test('command line tools print model, serial, size and the notice before their confirmation', async (t) => {
  const tool = async (name) => (await import(`../../tools/${name}.mjs`)).main;
  const list = async () => [linux], windowsList = async () => [win];
  for (const [name, argv, options] of [
    ['prepare-linux', ['--prepare', '/dev/sdb'], { platform: 'linux', deps: { discover: list, identity: async () => ({ serial: 'S1', duplicates: [] }), stat: () => undefined, prepare: stop } }],
    ['erase', ['--serial', 'S1', '--action', 'erase', '--execute', '--confirm', 'no'], { platform: 'linux', deps: { discover: list, nvme: stop, mark: () => ({ release() {} }) } }],
    ['overwrite-linux', ['--serial', 'S1', '--execute', '--confirm', 'no'], { platform: 'linux', deps: { discover: list, isRoot: () => false } }],
    ['tcg-erase', ['--serial', 'S1', '--flow', 'msid'], { platform: 'linux', env: {}, deps: { discover: list, inspect: stop } }],
    ['erase-ata', ['--serial', 'S1', '--action', 'erase', '--method', 'ata-sanitize-block', '--execute', '--confirm', 'no'], { platform: 'linux', deps: { discover: list, uid: 1000, openFile: stop, send: stop } }],
    ['erase-sas', ['--serial', 'S1'], { platform: 'linux', find: list, deps: { exec: stop, open: () => { throw new Error('stopped here'); } } }],
    ['overwrite-win', ['--disk', '3', '--execute', '--confirm', 'no', '--serial', 'S1'], { platform: 'win32', deps: { discover: windowsList, run: stop } }],
    ['erase-win', ['--disk', '3', '--method', 'sanitize-block', '--execute', '--confirm', 'no', '--serial', 'S1'], { platform: 'win32', deps: { discover: windowsList, query: async () => ({}), stack: async () => ({ stack: 'classic' }), run: stop } }],
    ['erase-win-ata', ['--disk', '3', '--action', 'erase', '--method', 'ata-sanitize-block'], { platform: 'win32', deps: { discover: windowsList, runAta: async () => ({}) } }],
    ['tcg-erase-win', ['--disk', '3', '--flow', 'msid'], { platform: 'win32', env: {}, deps: { discover: windowsList, query: stop } }],
  ]) {
    await t.test(name, async () => {
      const notes = [];
      try { await (await tool(name))(argv, { out: () => {}, note: (line) => notes.push(line), ...options }); } catch { /* the run stops after the notice */ }
      const text = notes.join('\n');
      assert.match(text, /^M, serial S1, size 1000\.0 GB$/m);
      assert.match(text, shown);
    });
  }
});

test('the command line text carries no control characters from the drive', () => {
  const text = confirm.noticeText({ model: 'A\u001b[2J', serial: 'S', size: 1e9, systemNotice: { title: 'T\u0007', found: ['/dev/sdb1: labeled "boot\u009b31m"'] } });
  assert.doesNotMatch(text.replace(/\n/g, ''), /[\u0000-\u001f\u007f-\u009f]/);
  assert.equal(confirm.noticeText({ systemNotice: null }), null);
});
