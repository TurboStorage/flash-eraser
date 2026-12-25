// The checks that keep a Windows run on the confirmed disk. The generated PowerShell runs against in-memory fakes
// (ps-fixture.js); no disk is opened or queried.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { runPowerShell, tempJobs, fixtureScript, fakeDiskPs, FAKE_CSHARP, COUNTERS_PS, parseTwo, discoveryHex, ADMIN_ACL_FIXTURE_PS } from '../kits/ps-fixture.js';
import { identityPs, refusalPs } from '../../src/windows/win-prep.js';
import { windowsEraseScript } from '../../src/windows/win-erase.js';
import { windowsFormatScript } from '../../src/windows/win-format.js';
import { overwriteScript } from '../../src/windows/win-overwrite.js';
import { windowsTcgHelperScript, classifyRevert } from '../../src/windows/win-tcg.js';
import { restoreMarkersPs } from '../../src/windows/win-verify.js';
import { prepareScript } from '../../src/drives/drive-tools.js';
import { lockHelperScript } from '../../src/windows/win-lock.js';

const skip = process.platform !== 'win32';
const N = '12345678-aaaa-bbbb-cccc-1234567890ab';
const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
const ids = { diskSerial: 'S', identifySerial: 'I' };

// One executor run. knobs sets the FlashEraserPrep fakes: what the held handle and Get-Disk report, and from when.
function runRoute(route, knobs = '', extra = {}) {
  const jobs = tempJobs();
  try {
    const backupPath = join(jobs.dir, `${N}.markers.json`), manifestPath = join(jobs.dir, N, 'manifest.json');
    mkdirSync(join(jobs.dir, N));
    const o = { ...ids, nonce: N, backupPath, manifestPath, settleSeconds: 0 };
    let s, start = 'try {\n  $o.build =', setup = '';
    if (['scsi', 'reinitialize', 'nvme'].includes(route)) {
      s = windowsEraseScript(1, 'sanitize-block', { ...o, route, pollSeconds: 1 }).replace('$o.driver = Get-NvmeDriver 1', "$o.driver = [ordered]@{ disk = 'disk'; controller = 'stornvme' }");
      setup = "[FlashEraserScsi]::Plan = 'ok'; [FlashEraserPassthru]::Plan = 'success'; [FlashEraserNvme]::SetLogs('257,0;1,0;257,2')";
    } else if (route === 'format') {
      s = windowsFormatScript(1, 'win-format-user-data', o).replace('$o.driver = Get-NvmeDriver 1', "$o.driver = [ordered]@{ disk = 'disk'; controller = 'stornvme'; major = 10; build = 26100; revision = 10248 }");
      setup = "[FlashEraserNvme]::Sanicap = 0; [FlashEraserNvme]::Oacs = 2; [FlashEraserScsi]::Plan = 'ok'";
    } else {
      s = overwriteScript(1, { diskSerial: 'S', seed: 1n, standard: 'dod-5220-22-m', ...extra });
      start = 'try {\n  $norm =';
    }
    const ps = fixtureScript(s, { start, setup: `${ADMIN_ACL_FIXTURE_PS}\n${setup}; ${knobs}`, after: COUNTERS_PS });
    return parseTwo(runPowerShell(ps));
  } finally { jobs.done(); }
}
const commands = (c) => c.sends + c.scsiCalls + c.reinit;
const bad = (what, when) => `[FlashEraserPrep]::Bad = '${what}'; [FlashEraserPrep]::When = ${when}; [FlashEraserPrep]::AfterReads = ${what === 'serial' ? 2 : 0}`;
const WHY = { serial: /open handle reports another serial/, size: /size on the open handle/, unreadable: /not read on the open handle/, system: /system or boot disk/, sysnull: /does not say whether/ };

test('the confirmed disk goes through: each route sends its command', { skip }, () => {
  for (const route of ['scsi', 'reinitialize', 'nvme', 'format']) {
    const { result, counters } = runRoute(route);
    assert.equal(commands(counters), 1, `${route}: ${result.error}`);
  }
  assert.equal(runRoute('overwrite').counters.passes, 3);
});

for (const route of ['scsi', 'reinitialize', 'nvme', 'format']) {
  test(`${route}: serial, size or system disk differing or unread on the open handle, after the marker blocks: nothing is sent`, { skip }, () => {
    for (const what of route === 'scsi' ? Object.keys(WHY) : ['serial', 'sysnull']) {
      const { result, counters } = runRoute(route, bad(what, 3));
      assert.equal(commands(counters), 0, `${what}: a command was sent`);
      assert.equal(result.commandState, 'not-sent', what); assert.match(result.error, WHY[what], what);
    }
  });
  test(`${route}: a disk that changed before the marker blocks is not written to`, { skip }, () => {
    const { counters } = runRoute(route, bad('serial', 0));
    assert.equal(counters.writes, 0); assert.equal(commands(counters), 0);
  });
}

test('overwrite: a handle that is not the confirmed disk gets no pass, and a changed identity leaves the disk offline', { skip }, () => {
  for (const what of Object.keys(WHY)) {
    const { result, counters } = runRoute('overwrite', bad(what, 0));
    assert.equal(counters.passes, 0, what); assert.notEqual(result.sent, true, what); assert.match(result.error, WHY[what], what);
  }
  const { result, counters } = runRoute('overwrite', bad('serial', 0));
  assert.equal(result.identityChanged, true); assert.ok(!counters.prep.includes('online'), 'left offline');
});

test('overwrite: the disk is checked again before every pass', { skip }, () => {
  const { result, counters } = runRoute('overwrite', bad('serial', 1));
  assert.equal(counters.passes, 1); assert.match(result.error, WHY.serial);
});

// identityPs and refusalPs themselves, against fake storage cmdlets.
function check({ disk = {}, parts = '', expected } = {}) {
  const d = { Number: 1, SerialNumber: "'S'", UniqueId: "'U'", FriendlyName: "'Model A'", BusType: "'NVMe'", Size: 1000, IsOffline: '$false', IsSystem: '$false', IsBoot: '$false', IsClustered: '$false', IsHighlyAvailable: '$false', ...disk };
  return runPowerShell(`$ErrorActionPreference='Stop'
function Get-Disk { param($Number) [pscustomobject]@{ ${Object.entries(d).map(([k, v]) => `${k} = ${v}`).join('; ')} } }
function Get-PhysicalDisk { } function Get-CimInstance { param($ClassName, $ErrorAction) }
Add-Type -TypeDefinition @'
${FAKE_CSHARP}
'@
function Get-Partition { param($DiskNumber, $ErrorAction, $ErrorVariable) ${parts} }
$o = [ordered]@{}
try {
${identityPs(1, b64('S'), expected ? { expected } : {})}
${refusalPs(1)}
'PASS' } catch { $_.Exception.Message }`).trim();
}

test('the confirmed model and size are checked next to the serial', { skip }, () => {
  assert.equal(check({ expected: { model: 'Model A', size: 1000 } }), 'PASS');
  assert.match(check({ expected: { model: 'Model B', size: 1000 } }), /identity mismatch: disk reports model/);
  assert.match(check({ expected: { model: 'Model A', size: 2000 } }), /identity mismatch: disk reports size/);
  assert.match(check({ expected: { size: 1000 }, disk: { Size: '$null' } }), /identity mismatch: disk reports size/);
});

test('a dynamic disk is refused', { skip }, () => {
  const why = /part of a volume that can span other disks/;
  for (const part of ['[pscustomobject]@{ MbrType = [uint16]66; GptType = $null; AccessPaths = @() }',
    "[pscustomobject]@{ MbrType = $null; GptType = '{5808C8AA-7E8F-42E0-85D2-E1E90434CFB3}'; AccessPaths = @() }",
    "[pscustomobject]@{ MbrType = $null; GptType = '{af9b60a0-1431-4f62-bc68-3311714a69ad}'; AccessPaths = @() }"]) assert.match(check({ parts: part }), why, part);
  assert.equal(check({ parts: "[pscustomobject]@{ MbrType = [uint16]7; GptType = '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'; AccessPaths = @() }" }), 'PASS');
});

test('a disk Windows does not call system or boot either way is refused', { skip }, () => {
  for (const disk of [{ IsSystem: '$null' }, { IsBoot: '$null' }, { IsSystem: "''" }]) assert.match(check({ disk }), /does not say whether/, JSON.stringify(disk));
  assert.match(check({ disk: { IsBoot: '$true' } }), /system or boot disk/);
});

test('a saved block is written back only over this run\'s test block or over itself', { skip }, () => {
  const out = runPowerShell(`Add-Type -TypeDefinition @'\n${FAKE_CSHARP}\n'@
$ErrorActionPreference='Stop'
$originals = @(); foreach ($off in 1, 2, 3) { $originals += @{ offset = $off * 1MB; data = [Convert]::ToBase64String([byte[]](@($off) * 4096)) } }
$o = @{ markersWritten = $true; markersRestored = $false; steps = @() }
[FlashEraserVerify]::Seed(1MB, [FlashEraserVerify]::Marker('${N}', 1MB))
[FlashEraserVerify]::Seed(2MB, [byte[]](@(2) * 4096))
[FlashEraserVerify]::Seed(3MB, [byte[]](@(77) * 4096))
$why = ''; try {
${restoreMarkersPs(1, N, '$null = $th')}
} catch { $why = $_.Exception.Message }
"$([FlashEraserVerify]::Writes)|$($o.markersRestored)|$why"
[FlashEraserVerify]::Seed(3MB, [FlashEraserVerify]::Marker('${N}', 3MB))
${restoreMarkersPs(1, N, '$null = $th')}
"$([FlashEraserVerify]::Writes)|$($o.markersRestored)"`).trim().split(/\r?\n/);
  assert.match(out[0], /^0\|False\|.*neither this run's test block nor the original/);
  assert.equal(out[1], '2|True', 'the block that already held its original is not written');
});

// The TCG helper, one request per line.
function runTcg(knobs, input = []) {
  const jobs = tempJobs();
  try {
    const s = windowsTcgHelperScript(3, 'S', 'abcdef12-3456', { identifySerial: 'I', backupPath: join(jobs.dir, 'j.markers.json') });
    const ps = fixtureScript(s.replace(/^  exit 1$/m, `  ${COUNTERS_PS}\n  exit 1`), { start: 'try {\n  $norm =', setup: `[FlashEraserSec]::Discovery = '${discoveryHex(0x07)}'\n${knobs}`, after: COUNTERS_PS });
    const lines = runPowerShell(ps, { input: input.map((q) => `${JSON.stringify(q)}\n`).join(''), allowFail: true }).trim().split(/\r?\n/).filter((l) => l.startsWith('{')).map((l) => JSON.parse(l));
    return { lines, counters: lines.at(-1) };
  } finally { jobs.done(); }
}
const SEND = { op: 'send', comId: 1, data: 'AAAA' };

test('TCG: nothing is written when the disk changed before the test blocks', { skip }, () => {
  const { lines, counters } = runTcg(bad('serial', 0));
  assert.equal(lines[0].ready, false); assert.equal(counters.writes, 0);
});

test('TCG: a change seen on the Security handle stops before the Revert and writes nothing back', { skip }, () => {
  for (const what of ['serial', 'sysnull', 'size']) {
    const { lines, counters } = runTcg(bad(what, 3), [SEND]);
    assert.equal(lines[0].ready, false, what); assert.ok(!counters.sec.includes('send'), what);
    if (what !== 'sysnull') { assert.equal(lines[0].markersRestored, false, what); assert.equal(lines[0].nowOffline, true, what); }
  }
  const identify = runTcg("[FlashEraserNvme]::IdFrom = 3; [FlashEraserNvme]::Serial2 = 'X'", [SEND]);
  assert.equal(identify.lines[0].ready, false); assert.match(identify.lines[0].error, /Identify serial changed/);
  const level0 = runTcg(`[FlashEraserSec]::DiscoveryAfterWrites = '${discoveryHex(0x03)}'`, [SEND]);
  assert.equal(level0.lines[0].ready, false); assert.match(level0.lines[0].error, /Level 0 Discovery changed/);
});

test('TCG: each send checks the open handle first, and a refusal says nothing was sent', { skip }, () => {
  const { lines, counters } = runTcg(`${bad('serial', 3)}; [FlashEraserPrep]::AfterReads = 4`, [SEND, { op: 'end', online: true }]);
  assert.equal(lines[0].ready, true); assert.equal(lines[1].ok, false); assert.equal(lines[1].notSent, true); assert.match(lines[1].error, WHY.serial);
  assert.ok(!counters.sec.includes('send')); assert.ok(!counters.prep.includes('online'), 'left offline');
});

test('TCG: a send the helper refused counts as not sent', () => {
  assert.equal(classifyRevert({ flowError: Object.assign(new Error('x'), { revertSent: true }), events: [{ kind: 'send', revert: true, error: 'refusing', notSent: true }] }).state, 'not-sent');
});

function runLock(knobs) {
  const s = lockHelperScript(3, { serial: 'S' }).replace(/Add-Type -TypeDefinition @'\r?\n[\s\S]*?\r?\n'@/g, '');
  const ps = `Add-Type -TypeDefinition @'\n${FAKE_CSHARP}\n'@\n[FlashEraserPrep]::DiskSerial = 'S'; ${knobs}\n${fakeDiskPs()}\n${s}\n'{"sec":"' + ([FlashEraserSec]::Ops -join ',') + '"}'`;
  const lines = runPowerShell(ps, { input: `${JSON.stringify(SEND)}\n{"op":"end"}\n`, allowFail: true }).trim().split(/\r?\n/).filter((l) => l.startsWith('{')).map((l) => JSON.parse(l));
  return lines;
}

test('Opal lock helper: the serial and the system disk are checked on the handle it opens', { skip }, () => {
  const good = runLock('');
  assert.equal(good[0].ready, true, good[0].error); assert.equal(good.at(-1).sec, 'open,send,close');
  for (const what of ['serial', 'unreadable', 'system', 'sysnull']) {
    const lines = runLock(bad(what, 0));
    assert.equal(lines[0].ready, false, what); assert.match(lines[0].error, WHY[what], what);
    assert.ok(!lines.some((l) => String(l.sec).includes('send')), what);
  }
});

// Prepare for use: every cmdlet that changes the disk is recorded.
function runPrepare(knobs = '', onOnline = '') {
  const s = prepareScript(1, 'S', { fs: 'NTFS' }, { expected: { size: 1000 } }).replace(/Add-Type -TypeDefinition @'\r?\n[\s\S]*?\r?\n'@/g, '');
  const ps = `Add-Type -TypeDefinition @'\n${FAKE_CSHARP}\n'@
[FlashEraserPrep]::DiskSerial = 'S'; [FlashEraserPrep]::Size = 1000; ${knobs}
$did = New-Object System.Collections.ArrayList; $script:serial = 'S'; $script:offline = $true
function Get-Disk { param($Number) [pscustomobject]@{ Number = 1; SerialNumber = $script:serial; UniqueId = ''; Size = 1000; IsOffline = $script:offline; IsReadOnly = $false; PartitionStyle = 'GPT'; IsSystem = $(if ([FlashEraserPrep]::Swapped('sysnull')) { $null } else { [FlashEraserPrep]::Swapped('system') }); IsBoot = $false; IsClustered = $false; IsHighlyAvailable = $false } }
function Set-Disk { param($Number, $IsOffline, $IsReadOnly) $script:offline = $false; ${onOnline} }
function Get-PhysicalDisk { } function Get-CimInstance { param($ClassName, $ErrorAction) }
function Get-Partition { param($DiskNumber, $ErrorAction, $ErrorVariable) [pscustomobject]@{ MbrType = $null; GptType = ''; AccessPaths = @("\\\\?\\Volume{1}\\") } }
function Clear-Disk { param($Number, [switch]$RemoveData, [switch]$RemoveOEM, $Confirm) [void]$did.Add('clear') }
function Initialize-Disk { param($Number, $PartitionStyle, $ErrorAction) [void]$did.Add('init') }
function New-Partition { param($DiskNumber, [switch]$UseMaximumSize, [switch]$AssignDriveLetter) [void]$did.Add('partition'); [pscustomobject]@{ PartitionNumber = 1; DriveLetter = $null } }
function Format-Volume { param([Parameter(ValueFromPipeline=$true)]$p, $FileSystem, $NewFileSystemLabel, [switch]$Force, $Confirm) [pscustomobject]@{ Size = 1; SizeRemaining = 1 } }
${s}
'{"did":"' + ($did -join ',') + '","prep":"' + ([FlashEraserPrep]::Calls -join ',') + '"}'`;
  const lines = runPowerShell(ps).trim().split(/\r?\n/).filter((l) => l.startsWith('{')).map((l) => JSON.parse(l));
  return { result: lines[0], ...lines[1] };
}

test('prepare: volumes are locked and the disk is read again right before it is cleared', { skip }, () => {
  const good = runPrepare();
  assert.equal(good.did, 'clear,init,partition', good.result.error); assert.match(good.prep, /^lock,dismount,unlock/);
  const locked = runPrepare("[FlashEraserPrep]::LockError = 'in use'");
  assert.equal(locked.did, ''); assert.match(locked.result.error, /lock failed/);
  const swapped = runPrepare('', "$script:serial = 'OTHER'");
  assert.equal(swapped.did, ''); assert.match(swapped.result.error, /identity mismatch/);
  for (const what of ['serial', 'size', 'system', 'sysnull']) {
    const r = runPrepare(bad(what, 0));
    assert.equal(r.did, '', what); assert.match(r.result.error, WHY[what], what);
  }
});

