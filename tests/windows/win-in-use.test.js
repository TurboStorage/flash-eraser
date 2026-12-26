// A disk in use without a volume on it: a program that opened the disk itself, or a virtual PC that was given it (WSL, Hyper-V).
// Stand-ins and recorded access lists only; no disk is opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import { windowsEraseScript } from '../../src/windows/win-erase.js';
import { windowsFormatScript } from '../../src/windows/win-format.js';
import { overwriteScript } from '../../src/windows/win-overwrite.js';
import { prepareScript } from '../../src/drives/drive-tools.js';
import { windowsPrepScript, refusalPs, heldDiskPs, identityPs, PREP_CSHARP } from '../../src/windows/win-prep.js';
import { runPowerShell, FAKE_CSHARP } from '../kits/ps-fixture.js';

const skip = process.platform !== 'win32';
const N = '12345678-aaaa-bbbb-cccc-1234567890ab';

// The form Windows 11 gives a virtual disk before, while and after WSL has it (wsl --mount --bare), offline each time; the account numbers are made up.
const FREE = 'D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FX;;;WD)(A;;FX;;;RC)(A;;0x12019f;;;UD)';
const GIVEN = 'D:PAI(A;;FA;;;S-1-15-3-1024-1000000001-1000000002-1000000003-1000000004-1000000005-1000000006-1000000007-1000000008)(A;;FA;;;S-1-5-83-1-1111111111-2222222222-3333333333-444444444)(A;;FA;;;BA)(A;;FA;;;SY)(A;;FX;;;WD)(A;;FX;;;RC)(A;;0x12019f;;;UD)';
const GIVEN_BACK = 'D:PAI(A;;FA;;;BA)(A;;FA;;;SY)(A;;FX;;;WD)(A;;FX;;;RC)(A;;0x12019f;;;UD)';

test('the access list of a disk tells whether a virtual PC has it; no list or a broken one is no answer', { skip }, () => {
  const out = runPowerShell(`$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${PREP_CSHARP}
'@
function Look($sddl) { $d = New-Object Security.AccessControl.RawSecurityDescriptor $sddl; $b = New-Object byte[] $d.BinaryLength; $d.GetBinaryForm($b, 0); try { [string][FlashEraserPrep]::GivenToVirtualPc($b) } catch { 'unreadable' } }
Look '${FREE}'
Look '${GIVEN}'
Look '${GIVEN_BACK}'
Look 'D:P(A;;FA;;;S-1-5-83-0)(A;;FA;;;SY)'
Look 'D:P(A;;FA;;;S-1-5-8)(A;;FA;;;S-1-5-830-1)'
Look 'O:SYG:SY'
try { [string][FlashEraserPrep]::GivenToVirtualPc((New-Object byte[] 4)) } catch { 'unreadable' }`).trim().split(/\r?\n/);
  assert.deepEqual(out, ['False', 'True', 'False', 'True', 'False', 'unreadable', 'unreadable']);
});

test('every route asks before it locks, and asks for sole use of the disk with the lock', () => {
  const e = { diskSerial: 'S', identifySerial: 'I', nonce: N, backupPath: 'C:\\jobs\\a.markers.json', manifestPath: 'C:\\jobs\\m.json' };
  const scripts = {
    sanitize: windowsEraseScript(7, 'sanitize-block', { ...e, route: 'scsi' }),
    format: windowsFormatScript(7, 'win-format-user-data', e),
    overwrite: overwriteScript(7, { diskSerial: 'S', seed: 1n }),
    prepare: prepareScript(7, 'S', { fs: 'NTFS' }),
    offline: windowsPrepScript(7, 'prepare', 'S'),
  };
  for (const [name, s] of Object.entries(scripts)) {
    const ask = s.indexOf('[FlashEraserPrep]::VirtualPc(7)'), lock = s.indexOf('[FlashEraserPrep]::LockAll([string[]]$vols, 20, 7)');
    assert.ok(ask > 0 && lock > ask, `${name}: ${ask} ${lock}`);
  }
  for (const name of ['sanitize', 'format', 'overwrite', 'prepare']) assert.ok(scripts[name].includes('[FlashEraserPrep]::VirtualPc($th, 7)'), `${name}: asked again on the open handle`);
});

const machine = (knobs) => `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'\n${FAKE_CSHARP}\n'@
[FlashEraserPrep]::DiskSerial = 'S'; [FlashEraserPrep]::Size = 1; ${knobs}
function Get-Disk { param($Number) [pscustomobject]@{ Number = 1; SerialNumber = 'S'; UniqueId = 'U'; FriendlyName = 'M'; BusType = 'NVMe'; Size = 1; IsOffline = $true; PartitionStyle = 'GPT'; IsSystem = $false; IsBoot = $false; IsClustered = $false; IsHighlyAvailable = $false } }
function Get-PhysicalDisk { [pscustomobject]@{ DeviceId = '1'; CannotPoolReason = '' } } function Get-CimInstance { param($ClassName, $ErrorAction) } function Get-Partition { param($DiskNumber, $ErrorAction, $ErrorVariable) }
$o = [ordered]@{}; $boundSerial = 'S'; $boundLength = [long]1`;
const checks = (knobs) => runPowerShell(`${machine(knobs)}
try {\n${identityPs(1, Buffer.from('S').toString('base64'))}\n${refusalPs(1)}\n'PASS' } catch { $_.Exception.Message }`).trim();
const beforeSend = (knobs) => runPowerShell(`${machine(knobs)}
$th = [FlashEraserPrep]::Hold(1)
try {\n${heldDiskPs(1, 'S')}\n'PASS' } catch { $_.Exception.Message }`).trim();

test('an offline disk a virtual PC has is refused, first and again right before a command; an unread answer too', { skip }, () => {
  for (const run of [checks, beforeSend]) {
    assert.equal(run(''), 'PASS');
    assert.match(run("[FlashEraserPrep]::VmWhy = 'a virtual PC (WSL or Hyper-V) has this disk'"), /^refusing: a virtual PC/);
    assert.match(run('[FlashEraserPrep]::VmFails = $true'), /^refusing: whether a virtual PC uses this disk could not be read \(.*fixture access list failure.*\)/);
  }
});
