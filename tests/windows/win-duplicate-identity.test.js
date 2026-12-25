import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { windowsIdentityAmbiguous } from '../../src/drives/identifiers.js';
import { identityPs } from '../../src/windows/win-prep.js';
import { main as overwrite } from '../../tools/overwrite-win.mjs';
import { main as sanitize } from '../../tools/erase-win.mjs';
import { main as tcg } from '../../tools/tcg-erase-win.mjs';

const disk = { path: '\\\\.\\PhysicalDrive3', serial: 'AB_12', reportedUniqueId: 'UID-1', model: 'M' };
const other = { path: '\\\\.\\PhysicalDrive4', serial: 'ab. 12', reportedUniqueId: 'UID-2', model: 'M' };

for (const [name, main, args] of [['overwrite', overwrite], ['Sanitize', sanitize], ['Sanitize route scsi', sanitize, ['--route', 'scsi']], ['Sanitize restore', sanitize, ['--restore-markers', '0a1b2c3d-1111-2222-3333-444455556666']], ['TCG', tcg, ['--flow', 'msid']]]) {
  test(`${name} CLI refuses duplicate normalized serial before querying or running`, async () => {
    let touched = false;
    const deps = { discover: async () => [disk, other], query: async () => { touched = true; }, selfTestPoll: async () => { touched = true; }, run: async () => { touched = true; }, restore: async () => { touched = true; }, resolvePsid: async () => null };
    await assert.rejects(main(['--disk', '3', ...(args ?? [])], { platform: 'win32', out: () => {}, deps }), /serial or UniqueId is reported by more than one disk/);
    assert.equal(touched, false);
  });
}

test('Sanitize --status stays allowed with a duplicate identity (read only)', async () => {
  let ran = false;
  const deps = { discover: async () => [disk, other], query: async (_d, o) => { assert.equal(o.tcg, false); return { identifyController: { model: 'M ', serial: 'AB_12' }, logs: { sanitize: { statusCode: 2, progressPercent: 10 } } }; }, run: async () => { ran = true; }, jobsDir: 'C:\\no-such-folder-flash-eraser' };
  const r = await sanitize(['--disk', '3', '--status'], { platform: 'win32', out: () => {}, deps });
  assert.equal(r.action, 'status'); assert.match(r.advice, /running inside the drive/); assert.deepEqual(r.savedBlocks, []); assert.equal(ran, false);
});

test('duplicate UniqueIds and cross-field matches are refused after normalization', () => {
  assert.equal(windowsIdentityAmbiguous(disk, [disk, { ...other, serial: 'other', reportedUniqueId: 'uid-1' }]), true);
  assert.equal(windowsIdentityAmbiguous(disk, [disk, { ...other, serial: 'uid-1', reportedUniqueId: 'other' }]), true);
  assert.equal(windowsIdentityAmbiguous(disk, [disk, { ...other, serial: 'other', reportedUniqueId: 'different' }]), false);
});

// The real identity PowerShell against a fake Get-Disk. The control case (one disk with that serial)
// must be accepted, so the refusal below is shown to come from the duplicate and nothing else.
function identityRun(disks, serial = 'AB_12') {
  const list = disks.map((d) => `[pscustomobject]@{ Number = ${d.n}; SerialNumber = '${d.s}'; UniqueId = '${d.u}'; FriendlyName = 'M'; BusType = 'NVMe'; Size = 1; IsOffline = $false }`).join(', ');
  const script = `$disks = @(${list})
function Get-Disk { param($Number) if ($PSBoundParameters.ContainsKey('Number')) { $disks | Where-Object Number -eq $Number } else { $disks } }
$o = @{}
try { ${identityPs(3, Buffer.from(serial).toString('base64'))}; 'accepted' } catch { $_.Exception.Message }`;
  return execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8', timeout: 30000, env: { ...process.env } }).trim();
}
test('PowerShell identity re-check refuses a duplicate immediately before disk operations; one matching disk is accepted', { skip: process.platform !== 'win32' }, () => {
  assert.match(identityRun([{ n: 3, s: 'AB_12', u: 'UID-1' }, { n: 4, s: 'ab. 12', u: 'UID-2' }]), /reported by more than one disk/);
  assert.match(identityRun([{ n: 3, s: 'AB_12', u: 'UID-1' }, { n: 4, s: 'other', u: 'uid-1' }]), /reported by more than one disk/, 'a UniqueId duplicate is refused too');
  assert.equal(identityRun([{ n: 3, s: 'AB_12', u: 'UID-1' }, { n: 4, s: 'CD_34', u: 'UID-2' }]), 'accepted', 'control: one disk with the serial');
  assert.match(identityRun([{ n: 3, s: 'AB_12', u: 'UID-1' }], 'XY'), /identity mismatch/);
});
