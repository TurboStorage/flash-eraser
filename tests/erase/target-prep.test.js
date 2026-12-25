import test from 'node:test';
import assert from 'node:assert/strict';
import { linuxInUse, linuxExclusiveOpen } from '../../src/erase/target-prep.js';
import { planErase } from '../../src/erase/erase-plan.js';

const free = path => ({ source: 'Linux sysfs', holders: [], slaves: [] });
const disk = extra => ({ id: 'd', path: '/dev/nvme1n1', bus: 'NVMe', system: false, boot: false, topology: free(), volumes: [], ...extra });

test('in-use checks: mounts, swap, active stacks and holders block; member signatures and unreadable holders warn', () => {
  assert.deepEqual(linuxInUse(disk({ volumes: [{ path: '/dev/nvme1n1p1', type: 'part', filesystem: 'ext4', mountpoints: [], topology: free() }] })), { blockers: [], warnings: [] });
  const r = linuxInUse(disk({ volumes: [
    { path: '/dev/nvme1n1p1', type: 'part', filesystem: 'ext4', mountpoints: ['/data'], topology: free() },
    { path: '/dev/nvme1n1p2', type: 'part', filesystem: 'swap', mountpoints: ['[SWAP]'], topology: free() },
    { path: '/dev/nvme1n1p3', type: 'part', filesystem: 'LVM2_member', mountpoints: [], topology: { holders: ['dm-0'] } },
    { path: '/dev/mapper/vg-lv', type: 'lvm', filesystem: 'xfs', mountpoints: [], topology: free() },
    { path: '/dev/nvme1n1p4', type: 'part', filesystem: 'zfs_member', mountpoints: [], topology: null },
  ] }));
  assert.ok(r.blockers.some(b => /Unmount first: \/dev\/nvme1n1p1 on \/data/.test(b)));
  assert.ok(r.blockers.some(b => /swapoff/.test(b)));
  assert.ok(r.blockers.some(b => /held by dm-0/.test(b)));
  assert.ok(r.blockers.some(b => /vg-lv \(lvm\) is active/.test(b)));
  assert.ok(r.warnings.some(w => /ZFS pool member/.test(w)));
  assert.ok(r.warnings.some(w => /Holder list not readable for \/dev\/nvme1n1p4/.test(w)));
  assert.ok(linuxInUse(disk({ topology: null })).warnings.some(w => /not readable for \/dev\/nvme1n1/.test(w)));
});

test('exclusive open: busy blocks, permission is unknown, success closes the handle, only namespace paths', async () => {
  let closed = false;
  assert.equal((await linuxExclusiveOpen('/dev/nvme1n1', { openFile: async () => ({ close: async () => { closed = true; } }) })).exclusive, true);
  assert.equal(closed, true);
  const fail = code => async () => { const e = new Error(code); e.code = code; throw e; };
  assert.equal((await linuxExclusiveOpen('/dev/nvme1n1', { openFile: fail('EBUSY') })).exclusive, false);
  assert.deepEqual(await linuxExclusiveOpen('/dev/nvme1n1', { openFile: fail('EACCES') }), { exclusive: null, reason: 'needs root' });
  assert.equal((await linuxExclusiveOpen('/dev/sda', { openFile: async () => { throw new Error('must not open'); } })).exclusive, null);
});

test('planner on Linux uses the in-use and exclusive-open results', () => {
  const id = { oacs: { securitySendReceive: false, formatNvm: true }, sanicap: { cryptoErase: false, blockErase: true, overwrite: false }, fna: { cryptoEraseSupported: false }, namespaces: 1 };
  const base = { platform: 'linux', identifyController: id, identity: { result: 'match' }, linuxControllerPath: '/dev/nvme1' };
  const block = p => p.methods.find(m => m.method === 'sanitize-block');
  assert.equal(planErase({ ...base, device: disk(), exclusive: { exclusive: true } }).recommended, 'sanitize-block');
  assert.ok(block(planErase({ ...base, device: disk(), exclusive: { exclusive: false, reason: 'busy' } })).blockers.some(b => /Exclusive open refused/.test(b)));
  const unknown = block(planErase({ ...base, device: disk(), exclusive: { exclusive: null, reason: 'needs root' } }));
  assert.equal(unknown.available, true); assert.ok(unknown.warnings.some(w => /Exclusive-use check not done \(needs root\)/.test(w)));
  const held = block(planErase({ ...base, device: disk({ volumes: [{ path: '/dev/nvme1n1p1', type: 'part', filesystem: 'linux_raid_member', mountpoints: [], topology: { holders: ['md0'] } }] }), exclusive: { exclusive: true } }));
  assert.equal(held.available, false); assert.ok(held.blockers.some(b => /held by md0/.test(b)));
});
