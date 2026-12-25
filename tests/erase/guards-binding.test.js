// The held handles: what is checked on them, how long they are kept, and how the drive's own wording of its serial
// number is bound to the confirmed disk. Generated PowerShell against in-memory fakes; no disk is opened or queried.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { runPowerShell, tempJobs, fixtureScript, fakeDiskPs, FAKE_CSHARP, COUNTERS_PS, parseTwo, discoveryHex, ADMIN_ACL_FIXTURE_PS } from '../kits/ps-fixture.js';
import { PREP_CSHARP, identityPs, refusalPs, heldDiskPs, PARTITIONS_UNREAD } from '../../src/windows/win-prep.js';
import { planErase } from '../../src/erase/erase-plan.js';
import { windowsEraseScript, commandLineLength } from '../../src/windows/win-erase.js';
import { windowsFormatScript } from '../../src/windows/win-format.js';
import { windowsTcgHelperScript } from '../../src/windows/win-tcg.js';
import { prepareScript, ejectScript } from '../../src/drives/drive-tools.js';
import { lockHelperScript } from '../../src/windows/win-lock.js';
import { handleTcgLock } from '../../src/tcg/tcg-lock-route.js';
import * as server from '../../src/server/server.js';
import { runAtaErase } from '../../src/ata/ata-erase-flow.js';
import { bench, SERIAL, METHOD_IDS } from '../kits/ata-erase-test-kit.js';
import { rig, goodMachine } from '../kits/win-ata-test-kit.js';
import { scsiHelperScript, REFUSAL_PS } from '../../src/windows/win-scsi-io.js';

const skip = process.platform !== 'win32';
const N = '12345678-aaaa-bbbb-cccc-1234567890ab';
const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
const strip = (s) => s.replace(/Add-Type -TypeDefinition @'\r?\n[\s\S]*?\r?\n'@/g, '');
const jsons = (out) => out.trim().split(/\r?\n/).filter((l) => l.startsWith('{')).map((l) => JSON.parse(l));
const knob = (what, afterReads = 0, when = 0) => `[FlashEraserPrep]::Bad = '${what}'; [FlashEraserPrep]::AfterReads = ${afterReads}; [FlashEraserPrep]::When = ${when}`;

function runRoute(route, knobs = '') {
  const jobs = tempJobs();
  try {
    const backupPath = join(jobs.dir, `${N}.markers.json`), manifestPath = join(jobs.dir, N, 'manifest.json');
    mkdirSync(join(jobs.dir, N));
    const o = { diskSerial: 'S', identifySerial: 'I', nonce: N, backupPath, manifestPath, settleSeconds: 0 };
    let s, setup = '';
    if (route === 'sanitize') { s = windowsEraseScript(1, 'sanitize-block', { ...o, route: 'scsi', pollSeconds: 1 }).replace('$o.driver = Get-NvmeDriver 1', "$o.driver = [ordered]@{ disk = 'disk'; controller = 'stornvme' }"); setup = "[FlashEraserScsi]::Plan = 'ok'; [FlashEraserNvme]::SetLogs('257,0;1,0;257,2')"; }
    else if (route === 'refused-sanitize') { s = windowsEraseScript(1, 'sanitize-block', { ...o, route: 'scsi', pollSeconds: 1 }).replace('$o.driver = Get-NvmeDriver 1', "$o.driver = [ordered]@{ disk = 'disk'; controller = 'stornvme' }"); setup = "[FlashEraserScsi]::Plan = 'not-issued'; [FlashEraserNvme]::SetLogs('257,0;1,0')"; }
    else if (route === 'format') { s = windowsFormatScript(1, 'win-format-user-data', o).replace('$o.driver = Get-NvmeDriver 1', "$o.driver = [ordered]@{ disk = 'disk'; controller = 'stornvme'; major = 10; build = 26100; revision = 10248 }"); setup = "[FlashEraserNvme]::Sanicap = 0; [FlashEraserNvme]::Oacs = 2; [FlashEraserScsi]::Plan = 'ok'"; }
    return parseTwo(runPowerShell(fixtureScript(s, { start: 'try {\n  $o.build =', setup: `${ADMIN_ACL_FIXTURE_PS}\n${setup}; ${knobs}`, after: COUNTERS_PS })));
  } finally { jobs.done(); }
}
const sent = (r) => r.result.commandState === 'sent';

test('a drive or bridge that words the serial number differently, or gives none, is still erased', { skip }, () => {
  for (const wording of ["'3BOX-9931'", "''"]) {
    for (const route of ['sanitize', 'format']) {
      const r = runRoute(route, `[FlashEraserPrep]::Wording = ${wording}`);
      assert.ok(sent(r), `${route} ${wording}: ${r.result.error}`);
    }
  }
});

test('a disk swapped for one that words its serial differently is still refused', { skip }, () => {
  const r = runRoute('sanitize', `[FlashEraserPrep]::Wording = '3BOX-9931'; ${knob('serial', 2, 3)}`);
  assert.equal(r.counters.scsiCalls, 0); assert.match(r.result.error, /open handle reports another serial/);
});

test('marker blocks are written on the held handle that was checked', { skip }, () => {
  for (const route of ['sanitize', 'format']) {
    const { counters, result } = runRoute(route);
    assert.equal(counters.writes, 3, result.error); assert.equal(counters.heldWrites, 3, route);
  }
});

test('the automatic restore checks the handle it writes on: a swapped disk gets nothing back', { skip }, () => {
  const good = runRoute('refused-sanitize');
  assert.equal(good.result.markersRestored, true, good.result.restoreError); assert.equal(good.counters.heldWrites, 6);
  const swapped = runRoute('refused-sanitize', knob('serial', 4));
  assert.equal(swapped.counters.writes, 3); assert.equal(swapped.result.markersRestored, false);
  assert.match(swapped.result.restoreError, /another serial/);
});

test('TCG marker blocks are written on the held handle', { skip }, () => {
  const jobs = tempJobs();
  try {
    const s = windowsTcgHelperScript(3, 'S', N, { identifySerial: 'I', backupPath: join(jobs.dir, 'j.markers.json') });
    const lines = jsons(runPowerShell(fixtureScript(s, { start: 'try {\n  $norm =', setup: `[FlashEraserSec]::Discovery = '${discoveryHex(0x07)}'; [FlashEraserPrep]::Wording = 'BRIDGE 1'`, after: COUNTERS_PS }), { input: '', allowFail: true }));
    assert.equal(lines[0].ready, true, lines[0].error); assert.equal(lines.at(-1).heldWrites, 3);
  } finally { jobs.done(); }
});

// Prepare for use: what each cmdlet that writes saw when it ran.
function runPrepare({ knobs = '', style = 'GPT', onClear = '', onInit = '' } = {}) {
  const s = strip(prepareScript(1, 'S', { fs: 'NTFS' }, { expected: { size: 1000 } }));
  const ps = `Add-Type -TypeDefinition @'\n${FAKE_CSHARP}\n'@
[FlashEraserPrep]::DiskSerial = 'S'; [FlashEraserPrep]::Size = 1000; ${knobs}
$did = New-Object System.Collections.ArrayList; $script:serial = 'S'
function Note($what) { [void]$did.Add("$($what):$([FlashEraserPrep]::Live)") }
function Get-Disk { param($Number) [pscustomobject]@{ Number = 1; SerialNumber = $script:serial; UniqueId = ''; Size = 1000; IsOffline = $false; IsReadOnly = $false; PartitionStyle = '${style}'; IsSystem = $false; IsBoot = $false; IsClustered = $false; IsHighlyAvailable = $false } }
function Get-PhysicalDisk { } function Get-CimInstance { param($ClassName, $ErrorAction) }
function Get-Partition { param($DiskNumber, $ErrorAction, $ErrorVariable) }
function Clear-Disk { param($Number, [switch]$RemoveData, [switch]$RemoveOEM, $Confirm) Note 'clear'; ${onClear} }
function Initialize-Disk { param($Number, $PartitionStyle, $ErrorAction) Note 'init'; ${onInit} }
function New-Partition { param($DiskNumber, [switch]$UseMaximumSize, [switch]$AssignDriveLetter) Note 'partition'; [pscustomobject]@{ PartitionNumber = 1; DriveLetter = $null } }
function Format-Volume { param([Parameter(ValueFromPipeline=$true)]$p, $FileSystem, $NewFileSystemLabel, [switch]$Force, $Confirm) Note 'format'; [pscustomobject]@{ Size = 1; SizeRemaining = 1 } }
${s}
'{"did":"' + ($did -join ',') + '"}'`;
  const [result, { did }] = jsons(runPowerShell(ps));
  return { result, did };
}

test('prepare: the checked handle stays open until the format has ended', { skip }, () => {
  const { did, result } = runPrepare();
  assert.equal(did, 'clear:1,init:1,partition:1,format:1', result.error);
});

test('prepare: the disk is checked again before it is initialized and before it is formatted', { skip }, () => {
  assert.equal(runPrepare({ onClear: "$script:serial = 'OTHER'" }).did, 'clear:1');
  assert.equal(runPrepare({ onInit: "$script:serial = 'OTHER'" }).did, 'clear:1,init:1,partition:1');
  // A blank disk has nothing to clear: Initialize-Disk is its first write, and has a check of its own.
  assert.equal(runPrepare({ style: 'RAW', knobs: knob('serial', 3) }).did, '');
});

test('eject refuses a system or boot flag that was not read', { skip }, () => {
  const run = (system) => jsons(runPowerShell(`$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
public static class FlashEraserEject { public static string Eject(string id) { return ""; } }
'@
function Get-Disk { param($Number) [pscustomobject]@{ Number = 1; SerialNumber = 'S1'; UniqueId = ''; BusType = 'USB'; FriendlyName = 'M'; Size = 1; IsOffline = $false; IsSystem = ${system}; IsBoot = $false } }
function Get-CimInstance { param($ClassName, $Filter) [pscustomobject]@{ PNPDeviceID = 'X' } }
${strip(ejectScript(1, 'S1'))}`))[0];
  assert.equal(run('$false').ok, true, run('$false').error);
  assert.match(run('$null').error, /does not say whether/);
});

// The layout structs of winioctl.h (SDK 10.0.26100), declared to get their offsets from the runtime.
const LAYOUT_STRUCTS = String.raw`
using System; using System.Runtime.InteropServices;
public static class L {
  [StructLayout(LayoutKind.Sequential)] public struct GptDisk { public Guid DiskId; public long StartingUsableOffset, UsableLength; public uint MaxPartitionCount; }
  [StructLayout(LayoutKind.Sequential)] public struct Mbr { public byte PartitionType, BootIndicator, RecognizedPartition; public uint HiddenSectors; public Guid PartitionId; }
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct Gpt { public Guid PartitionType, PartitionId; public ulong Attributes; [MarshalAs(UnmanagedType.ByValTStr, SizeConst=36)] public string Name; }
  [StructLayout(LayoutKind.Explicit)] public struct Entry { [FieldOffset(0)] public int Style; [FieldOffset(8)] public long StartingOffset; [FieldOffset(16)] public long Length; [FieldOffset(24)] public uint Number; [FieldOffset(28)] public byte Rewrite; [FieldOffset(29)] public byte Service; [FieldOffset(32)] public Guid GptType; [FieldOffset(32)] public byte MbrType; [FieldOffset(136)] public ulong End; }
  [StructLayout(LayoutKind.Sequential)] public struct Head { public uint Style, Count; public GptDisk Gpt; public Entry First; }
}`;

test('drive layout (winioctl.h): offsets, and the partition types that are refused', { skip }, () => {
  const out = runPowerShell(`$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${PREP_CSHARP}
'@
Add-Type -TypeDefinition @'
${LAYOUT_STRUCTS}
'@ -WarningAction SilentlyContinue
$m = [Runtime.InteropServices.Marshal]
"$($m::SizeOf([type][L+Entry])) $($m::OffsetOf([type][L+Head], 'First')) $($m::SizeOf([type][L+Gpt])) $($m::OffsetOf([type][L+Gpt], 'PartitionType')) $($m::OffsetOf([type][L+Mbr], 'PartitionType'))"
function Layout($style, $types) {
  $b = New-Object byte[] (48 + 144 * [Math]::Max(1, $types.Count))
  [BitConverter]::GetBytes([uint32]$style).CopyTo($b, 0); [BitConverter]::GetBytes([uint32]$types.Count).CopyTo($b, 4)
  for ($i = 0; $i -lt $types.Count; $i++) { $at = 48 + 144 * $i + 32; if ($style -eq 0) { $b[$at] = $types[$i] } else { ([Guid]$types[$i]).ToByteArray().CopyTo($b, $at) } }
  try { "[$([FlashEraserPrep]::ParseLayout($b, $b.Length))]" } catch { 'unreadable' }
}
Layout 0 @(7, 0x42)
Layout 1 @('ebd0a0a2-b9e5-4433-87c0-68b6b72699c7', '5808c8aa-7e8f-42e0-85d2-e1e90434cfb3')
Layout 1 @('af9b60a0-1431-4f62-bc68-3311714a69ad')
Layout 1 @('e75caf8f-f680-4cee-afa3-b001e56efc2d')
Layout 1 @('ebd0a0a2-b9e5-4433-87c0-68b6b72699c7')
Layout 0 @(7)
Layout 2 @()
try { [void][FlashEraserPrep]::ParseLayout((New-Object byte[] 4), 4); 'read' } catch { 'unreadable' }
$short = New-Object byte[] 100; $short[0] = 1; $short[4] = 9; try { [void][FlashEraserPrep]::ParseLayout($short, 100); 'read' } catch { 'unreadable' }`).trim().split(/\r?\n/);
  const dynamic = '[dynamic disk: part of a volume that can span other disks. If its data is not needed, delete its volumes and convert it to basic in Disk Management, then refresh.]';
  assert.deepEqual(out, ['144 48 112 0 0', dynamic, dynamic, dynamic, '[Storage Spaces pool member. If its data is not needed, remove the disk from its pool in Storage Spaces (a disk left over from a pool that is gone: run Reset-PhysicalDisk on it in PowerShell), then refresh.]', '[]', '[]', '[]', 'unreadable', 'unreadable']);
});

function refusal({ clustered = '$false', style = 'GPT', knobs = '', ha = '$false', system = '$false', pool = '', part = '', page = '', layoutHold = '' } = {}) {
  return runPowerShell(`$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'\n${FAKE_CSHARP}\n'@
${knobs}
function Get-Disk { param($Number) [pscustomobject]@{ Number = 1; SerialNumber = 'S'; UniqueId = 'U'; FriendlyName = 'M'; BusType = 'NVMe'; Size = 1; IsOffline = $false; PartitionStyle = '${style}'; IsSystem = ${system}; IsBoot = $false; IsClustered = ${clustered}; IsHighlyAvailable = ${ha} } }
function Get-PhysicalDisk { [pscustomobject]@{ DeviceId = '1'; CannotPoolReason = '${pool}' } } function Get-CimInstance { param($ClassName, $ErrorAction) ${page} } function Get-Partition { param($DiskNumber, $ErrorAction, $ErrorVariable) ${part} }
$o = [ordered]@{}
try {\n${identityPs(1, b64('S'))}\n${refusalPs(1)}\n'PASS' } catch { $_.Exception.Message }`).trim();
}

test('the layout on the handle refuses even when Windows lists no partitions; unread refuses, RAW without one does not', { skip }, () => {
  assert.match(refusal({ knobs: "[FlashEraserPrep]::LayoutWhy = 'Storage Spaces pool member'" }), /refusing: Storage Spaces pool member/);
  assert.match(refusal({ knobs: '[FlashEraserPrep]::LayoutFails = $true' }), /partitions of the disk could not be read/);
  assert.equal(refusal({ knobs: '[FlashEraserPrep]::LayoutFails = $true', style: 'RAW' }), 'PASS');
  assert.match(refusal({ clustered: '$null' }), /clustered/);
  assert.equal(refusal(), 'PASS');
});

function runLock(knobs, options = {}) {
  const s = strip(lockHelperScript(3, { serial: 'S', expected: { model: 'M', size: 1000 }, lock: true, ...options }));
  return jsons(runPowerShell(`Add-Type -TypeDefinition @'\n${FAKE_CSHARP}\n'@
[FlashEraserPrep]::DiskSerial = 'S'; [FlashEraserPrep]::Size = 1000; $pool = ''; $clustered = $false; $model = 'M'; ${knobs}
function Get-Disk { param($Number) [pscustomobject]@{ Number = 3; SerialNumber = 'S'; UniqueId = ''; FriendlyName = $model; BusType = 'NVMe'; Size = 1000; IsOffline = $false; PartitionStyle = 'GPT'; IsSystem = $false; IsBoot = $false; IsClustered = $clustered; IsHighlyAvailable = $false } }
function Get-PhysicalDisk { [pscustomobject]@{ DeviceId = '3'; CannotPoolReason = $pool } }
function Get-CimInstance { param($ClassName, $ErrorAction) } function Get-Partition { param($DiskNumber, $ErrorAction, $ErrorVariable) }
${s}`, { input: '{"op":"end"}\n', allowFail: true }))[0];
}

test('Opal lock: pool, cluster, dynamic disk, model and size are refused before the drive is locked', { skip }, () => {
  assert.equal(runLock('').ready, true, runLock('').error);
  assert.equal(runLock("[FlashEraserPrep]::Wording = 'BRIDGE 1'").ready, true);
  for (const [knobs, why] of [["$pool = 'In a Pool'", /pool member/], ['$clustered = $true', /clustered/], ["[FlashEraserPrep]::LayoutWhy = 'dynamic disk'", /dynamic disk/],
    ["$model = 'Other'", /model/], ['[FlashEraserPrep]::Size = 2000', /size/]]) {
    const r = runLock(knobs);
    assert.equal(r.ready, false, knobs); assert.match(r.error, why, knobs);
  }
});

test('Opal lock route: the transport learns which action it opens for', async () => {
  const got = [];
  const device = { path: '\\\\.\\PhysicalDrive3', model: 'M', serial: 'S', size: 1000, system: false, boot: false };
  await handleTcgLock({ body: { action: 'lock', password: 'p', hash: 'none' }, device, platform: 'win32', resolveController: async () => null, holdersOf: async () => ({ ok: true, volumes: [], holders: [] }),
    readDiscovery: async () => ({ discovery: { features: [{ code: '0x0203', decoded: { baseComId: 0x07fe } }] } }), openTransport: async (o) => { got.push(o.action); throw new Error('stop'); } });
  assert.deepEqual(got, ['lock']);
});

for (const method of METHOD_IDS.filter((m) => /security-erase$|sanitize-block/.test(m))) {
  test(`SATA ${method}: a swapped disk gets no marker block and no security password command`, { skip }, async () => {
    const b = bench();
    const held = {};
    const r = rig({ sim: b.sim, held, fault: (what) => { if (what.prep === String(0x7c0f4)) held.serial = 'OTHER'; return undefined; } });
    try {
      const { io, session, refusals } = await r.open();
      const got = await runAtaErase(io, { method, serial: SERIAL });
      await session.close();
      assert.notEqual(got.ok, true);
      assert.equal(r.drive.log.some((c) => 'write' in c), false, 'no marker block');
      assert.equal(r.drive.log.some((c) => [0xf1, 0xf4, 0xf6].includes(c.regs?.command)), false, 'no password command');
      assert.equal(b.sim.erasesStarted(), 0);
    } finally { r.done(); }
  });
}

test('SATA: after a swap the helper sends neither SET PASSWORD nor DISABLE PASSWORD, and writes nothing back', { skip }, async () => {
  const b = bench(), held = {}, r = rig({ sim: b.sim, held });
  try {
    const { io, session } = await r.open();
    await io.takeOffline();
    held.serial = 'OTHER';
    for (const name of ['security-set-password', 'security-disable-password']) assert.equal((await io.send(name, Buffer.alloc(512), 30)).issued, false, name);
    await assert.rejects(io.writeBlocks(1 << 20, Buffer.alloc(4096)), /another serial/);
    await session.close();
  } finally { r.done(); }
});

test('--prepare-image=path is refused on Windows and read like the form with a space elsewhere', () => {
  assert.match(String(server.prepareImageRefusal('win32', ['node', 'server.js', '--prepare-image=x.img'])), /not available on Windows/);
  assert.equal(server.prepareImageArg(['node', 'server.js', '--prepare-image=x.img']), 'x.img');
  assert.equal(server.prepareImageArg(['node', 'server.js', '--prepare-image', 'y.img']), 'y.img');
  assert.equal(server.prepareImageArg(['node', 'server.js']), null);
});

test('each refusal says one way to clear it', { skip }, () => {
  const part = "[pscustomobject]@{ MbrType = 66; AccessPaths = @('E:\\') }";
  const cases = [
    [{ clustered: '$null' }, /does not say whether this is a clustered disk\. Restart the PC, then refresh\./],
    [{ clustered: '$true' }, /clustered disk\. Remove the disk from the cluster/],
    [{ system: '$null' }, /system or boot disk\. Restart the PC, then refresh\./],
    [{ pool: 'In a Pool' }, /pool member\. If its data is not needed, remove the disk from its pool/],
    [{ part }, /dynamic disk.*convert it to basic in Disk Management, then refresh\./],
    [{ part: "[pscustomobject]@{ MbrType = 7; AccessPaths = @('E:\\') }", page: "[pscustomobject]@{ Name = 'E:\\pagefile.sys' }" }, /page file E:\\pagefile\.sys\. Move the page file to another drive.*then refresh\./],
  ];
  for (const [o, why] of cases) assert.match(refusal(o), why, JSON.stringify(o));
});

test('an empty IsHighlyAvailable is not read as "no"', { skip }, () => {
  assert.match(refusal({ ha: '$null' }), /does not say whether this is a clustered disk/);
  assert.match(refusal({ ha: "''" }), /does not say whether this is a clustered disk/);
});

test('the partition layout is read on a handle opened for reading only', () => {
  assert.match(PREP_CSHARP, /HoldRead\(int disk\)[^\n]*0x80000000u/);
  assert.match(refusalPs(1), /\[FlashEraserPrep\]::HoldRead\(1\); \$why = \[FlashEraserPrep\]::LayoutRefusal/);
});

const noLength = (w) => (w.prep === String(0x7405c) ? { code: 23 } : undefined);

test('SATA: an unreadable length at start lets recovery start, and still stops writes and erase commands', { skip }, async () => {
  const b = bench(), r = rig({ sim: b.sim, fault: noLength });
  try {
    const { io, session } = await r.open();
    await io.takeOffline();
    assert.equal((await io.send('security-disable-password', Buffer.alloc(512), 30)).issued, true, 'password removal is recovery');
    assert.equal((await io.send('security-set-password', Buffer.alloc(512), 30)).issued, false);
    await assert.rejects(io.writeBlocks(1 << 20, Buffer.alloc(4096)), /size not read/);
    await session.close();
  } finally { r.done(); }
});

test('SATA: a drive with no reported size says so, not that the serial changed', { skip }, async () => {
  const b = bench(), machine = goodMachine({ disk: { Size: null } }), r = rig({ sim: b.sim, machine });
  try {
    const { io, session } = await r.open();
    await io.takeOffline();
    await assert.rejects(io.writeBlocks(1 << 20, Buffer.alloc(4096)), /Windows reports no size for this disk/);
    await session.close();
  } finally { r.done(); }
});

test('SAS: an unreadable length at start lets the helper start and read, and stops WRITE (16) and SANITIZE', { skip }, () => {
  const s = strip(scsiHelperScript({ disk: 3, serial: 'S', size: 1000, change: true }));
  const out = jsons(runPowerShell(`Add-Type -TypeDefinition @'\n${FAKE_CSHARP}\n'@
Add-Type -TypeDefinition 'public static class FlashEraserSas { public static object Held = 1; public static bool Issued, IoctlOk; public static int Win32Error, ScsiStatus; public static string Reason = ""; public static byte[] Sense = new byte[0], Data = new byte[0]; public static void KeepAwake() {} public static void Open(int d) {} public static void Close() {} public static void Update() {} public static void Send(byte[] c, int a, int b, byte[] d, int t) { Issued = true; IoctlOk = true; } }'
[FlashEraserPrep]::DiskSerial = 'S'; [FlashEraserPrep]::Size = 1000; [FlashEraserPrep]::Bad = 'nolength'
function Get-Disk { param($Number) [pscustomobject]@{ Number = 3; SerialNumber = 'S'; UniqueId = ''; Size = 1000; IsSystem = $false; IsBoot = $false } }
${s}`, { input: ['48020000000000000000 0 0', '8a080000000000000000000000010000 2 512', '88000000000000000000000000010000 1 512', '000000000000 0 0'].map((c) => `scsi ${c} 10 -`).concat('end', '').join(String.fromCharCode(10)), allowFail: true }));
  assert.equal(out[0].ready, true, out[0].error);
  for (const [n, what] of [[1, 'SANITIZE'], [2, 'WRITE (16)']]) { assert.equal(out[n].issued, false, what); assert.match(out[n].reason, /size not read/, what); }
  for (const n of [3, 4]) assert.equal(out[n].issued, true, JSON.stringify(out[n]));
});

test('the prepare script stays under the Windows command line limit', () => {
  const s = prepareScript(4096, 'S'.repeat(200), { fs: 'NTFS', label: 'L'.repeat(32), unit: 65536, compression: false, full: true, retrim: true }, { expected: { model: 'M'.repeat(200), size: Number.MAX_SAFE_INTEGER } });
  const n = commandLineLength(s);
  assert.ok(n < 32767, `${n} characters`);
});

test('the refusals about flags, size, page file, unread partitions and pool membership name a step', () => {
  const step = /then (refresh|try again)\./;
  const plan = (device) => planErase({ platform: 'win32', osBuild: 26100, device: { path: '\\\\.\\PhysicalDrive3', bus: 'NVMe', model: 'M', serial: 'S', size: 1e12, volumes: [], system: false, boot: false, ...device } }).methods[0].blockers;
  for (const [device, why] of [[{ system: null }, /system or boot disk/], [{ pageFile: true }, /page file/]]) assert.match(plan(device).find((b) => why.test(b)), step);
  for (const why of ['partitions of the disk could not be read', 'partition layout of the disk could not be read', 'could not list all partitions']) {
    const line = refusalPs(1).split('\n').map((l) => l.match(new RegExp(`'refusing: [^']*${why}[^']*'`))?.[0]).find(Boolean);
    assert.match(line, step, why);
  }
  assert.match(heldDiskPs(1, 'S', { needLength: '$true' }), /reports no size for this disk; nothing was sent\. [^']*then try again\./);
  assert.match(REFUSAL_PS, /pool membership could not be read\. [^']*then refresh\./);
  assert.match(PARTITIONS_UNREAD, step);
  assert.doesNotMatch(readFileSync(new URL('../../src/scsi/scsi-sanitize-flow.js', import.meta.url), 'utf8'), /'refusing: the partitions of the disk/);
});

test('SATA: SECURITY UNLOCK is checked on the held handle, length not required', { skip }, async () => {
  const b = bench(), held = {}, r = rig({ sim: b.sim, held, fault: noLength });
  try {
    const { io, session } = await r.open();
    await io.takeOffline();
    assert.equal((await io.send('security-unlock', Buffer.alloc(512), 30)).issued, true);
    held.serial = 'OTHER';
    assert.equal((await io.send('security-unlock', Buffer.alloc(512), 30)).issued, false);
    await session.close();
  } finally { r.done(); }
});

test('SATA: the plain request refuses ERASE PREPARE and ERASE UNIT', { skip }, async () => {
  const b = bench(), r = rig({ sim: b.sim });
  try {
    const { session } = await r.open();
    for (const command of [243, 244]) {
      const reply = await session.request(`ata ${command} 0 0 0 0 ${command === 243 ? '0 0' : '2 512'} 30 ${command === 243 ? '-' : Buffer.alloc(512).toString('base64')}`);
      assert.equal(reply.issued, false, String(command)); assert.match(reply.guard, /only as one erase/);
    }
    assert.equal(r.drive.log.some((c) => [0xf3, 0xf4].includes(c.regs?.command)), false);
    await session.close();
  } finally { r.done(); }
});
