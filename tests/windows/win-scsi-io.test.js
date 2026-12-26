// The SAS flow through the real Windows layer, with a stand-in for the PowerShell helper and the drive simulated.
// On Windows the helper's C# is also compiled and its own command list checked; nothing opens a device.
import { PARTITIONS_UNREAD } from '../../src/erase/erase-notes.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { workMarkPs } from '../../src/windows/win-erase-mutex.js';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { APP_ROOT } from '../../src/server/app-data.js';
import { REFUSAL_PS, SCSI_JOB_CSHARP, hostFacts, runScsi, scsiHelperScript } from '../../src/windows/win-scsi-io.js';
import { METHODS } from '../../src/scsi/scsi-sanitize-flow.js';
import { SCSI_COMMAND_NAMES, scsiCommand } from '../../src/scsi/scsi-commands.js';
import { normalizeWindows, windowsPowershellPath } from '../../src/drives/devices.js';
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import { MODEL, SERIAL, recordFolder, winBench } from '../kits/scsi-layer-test-kit.js';

const BLOCK = 'scsi-sanitize-block';
const erase = (b, extra = {}) => runScsi({ action: 'erase', method: BLOCK, expected: b.expected, deps: b.deps, ...extra });
const settle = (b, extra = {}) => runScsi({ action: 'settle', expected: b.expected, deps: b.deps, ...extra });
const changing = (cdb) => ['48', '8a'].includes(cdb.slice(0, 2));
const untouched = (b) => {
  assert.equal(b.log.filter((c) => changing(c.cdb)).length, 0, 'nothing that changes the drive was sent');
  assert.equal(b.state.lines.includes('offline'), false);
};

for (const method of Object.keys(METHODS)) {
  for (const blockLength of [512, 520, 4096]) {
    test(`${method}, ${blockLength}-byte blocks: erased and verified through the helper`, async (t) => {
      const b = winBench(t, { options: { blockLength } });
      const stages = [];
      const r = await erase(b, { method, onLive: (e) => stages.push(e.stage) });
      assert.equal(r.ok, true, r.error);
      assert.equal(r.verify.passed, true);
      assert.equal(b.sim.sanitizeCommands, 1);
      assert.equal(b.state.spawned, 1, 'one helper for the whole job');
      assert.equal(b.state.offline.size, 0);
      assert.equal(b.state.lines.at(-1), 'end');
      assert.deepEqual([...new Set(stages)], ['check', 'lock', 'mark', 'erase', 'verify', 'finish']);
    });
  }
}

test('inspect takes nothing offline and writes nothing', async (t) => {
  const b = winBench(t);
  const r = await runScsi({ action: 'inspect', expected: b.expected, deps: b.deps });
  assert.match(r.result, /No sanitize/);
  untouched(b);
});

test('the request lines carry the defined bytes, lengths and time limits', async (t) => {
  const b = winBench(t);
  await erase(b, { method: 'scsi-sanitize-overwrite' });
  const first = (op) => b.log.find((c) => c.cdb.startsWith(op));
  assert.deepEqual(first('48'), { cdb: '48810000000000000800', direction: 'to-dev', length: 8, timeout: 60 });
  assert.equal(first('8a08').length, 512);
});

const DIFFERENT = [
  ['model', 'X', /model/],
  ['serial', 'NOPE', /different drive: serial/],
  ['identifySerial', 'NOPE', /different drive: serial/],
  ['uniqueId', 'NOPE', /unique ID/],
  ['size', 512, /size changed/],
  ['path', '\\\\.\\PhysicalDrive4', /moved|no longer listed|reports no|different drive/],
];
for (const [field, value, why] of DIFFERENT) {
  test(`wrong disk, another ${field}: nothing is sent that changes it`, async (t) => {
    const b = winBench(t);
    for (const run of [erase, settle]) {
      const r = await run(b, { expected: { ...b.expected, [field]: value } });
      assert.match(r.error, why);
      assert.equal(r.commandState, 'not-sent');
    }
    untouched(b);
  });
}

test('a field Windows or the drive no longer reports refuses; so does a list that cannot be read', async (t) => {
  for (const [me, why] of [[{ model: '' }, /model not reported/], [{ serial: '' }, /reports no serial/], [{ uniqueId: '' }, /reports no unique ID/], [{ size: 0 }, /size changed: 0 bytes/]]) {
    const b = winBench(t, { me });
    assert.match((await erase(b)).error, why);
    untouched(b);
  }
  const list = winBench(t);
  list.state.disksError = 'Get-Disk failed';
  assert.match((await erase(list)).error, /could not be read: Get-Disk failed/);
  untouched(list);
  const id = winBench(t, { fault: (cdb) => (cdb[0] === 0x12 && cdb[2] === 0x80 ? { win32: 1, notDelivered: true } : null) });
  assert.match((await erase(id)).error, /readable serial number/);
  untouched(id);
});

test('the drive as devices.js lists it is the drive the layer reads, also with no size and padded text', async (t) => {
  for (const me of [{}, { size: 0, model: ' SIM  SAS DISK ' }, { size: null }]) {
    const b = winBench(t, { me });
    const raw = { Number: 3, FriendlyName: me.model ?? MODEL, SerialNumber: SERIAL, UniqueId: b.sim.designator.toUpperCase(), Size: 'size' in me ? me.size : b.sim.blocks * b.sim.blockLength };
    const [row] = normalizeWindows([raw]);
    for (const action of ['inspect', 'settle']) {
      const r = await runScsi({ action, expected: driveIdentity(row, SERIAL), deps: b.deps });
      assert.doesNotMatch(r.error ?? '', /different drive|size changed|moved|reports no|to compare/);
    }
  }
});

test('a drive whose listed serial differs from the one it answers with is erased', async (t) => {
  const b = winBench(t, { me: { serial: 'LISTED_FORM' } });
  const r = await erase(b, { expected: { ...b.expected, serial: 'LISTED_FORM' } });
  assert.equal(r.ok, true, r.error);
  assert.equal(r.identifySerial, SERIAL);
});

test('another path Windows refuses, or whose use it could not determine, counts as in use', async (t) => {
  const b = winBench(t, { others: [{ number: 4, serial: SERIAL, uniqueId: '5000C500A1B2C3D4', refusal: PARTITIONS_UNREAD }] });
  assert.match((await erase(b)).error, /another path to this drive/);
  assert.equal(b.log.filter((c) => changing(c.cdb)).length, 0);
});

test('a job that can write has the helper hold the record folder even when it is missing', async (t) => {
  const dir = path.join(APP_ROOT, 'data', 'sas-secure-test-absent');
  for (const [action, held] of [['erase', true], ['inspect', false]]) {
    const b = winBench(t);
    let script = '';
    const deps = { ...b.deps, records: null, recordDir: dir, createFolder: () => {}, writeScript: (s) => { script = s; return { file: 'script' }; } };
    b.state.ready = { ready: false, error: 'refusing: stop here' };
    await runScsi({ action, method: BLOCK, expected: b.expected, deps });
    assert.equal(script.includes(Buffer.from(dir).toString('base64')), held, action);
  }
});

test('Windows: the refusal checks run for any disk number', { skip: process.platform !== 'win32' }, (t) => {
  const script = path.join(recordFolder(t), 'refusal.ps1');
  writeFileSync(script, `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
public static class FlashEraserPrep { public sealed class H : System.IDisposable { public void Dispose() { } } public static H Hold(int d) { return new H(); } public static H HoldRead(int d) { return new H(); } public static string LayoutRefusal(H h) { return ""; } public static string VirtualPc(int d) { return ""; } }
'@
function Get-Disk($Number) { [pscustomobject]@{ IsSystem = ($Number -eq 0); IsBoot = $false; IsClustered = $false; IsHighlyAvailable = $false } }
function Get-PhysicalDisk { [CmdletBinding()] param($DeviceNumber) if ($DeviceNumber -eq 2) { [pscustomobject]@{ CannotPoolReason = 'In a Pool' } } }
function Get-Partition { [CmdletBinding()] param($DiskNumber)
  if ($DiskNumber -eq 3) { Write-Error 'no access' -Category PermissionDenied; return }
  if ($DiskNumber -eq 4) { Write-Error 'none' -Category ObjectNotFound; return }
  [pscustomobject]@{ AccessPaths = @('\\\\?\\Volume{1}\\') } }
function Get-CimInstance { }
${REFUSAL_PS}
foreach ($n in 0..4) { "$n=$(Get-Refusal $n)|$($script:vols.Count)" }
`);
  const out = execFileSync(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script], { encoding: 'utf8', env: { ...process.env, PSModulePath: '' } }).trim().split(/\r?\n/);
  assert.deepEqual(out, ['0=refusing: system or boot disk|0', '1=|1', '2=refusing: Storage Spaces pool member. If its data is not needed, remove the disk from its pool in Storage Spaces (a disk left over from a pool that is gone: run Reset-PhysicalDisk on it in PowerShell), then refresh.|0', `3=${PARTITIONS_UNREAD}|0`, '4=|0']);
});

// The helper's own request loop under Windows PowerShell, with the storage cmdlets and both C# classes stood in.
test('Windows: the helper asks only about the disks near the job\'s own, and says what it could not read', { skip: process.platform !== 'win32' }, async (t) => {
  const whole = scsiHelperScript({ disk: 3, serial: 'X', change: true });
  const loop = whole.slice(whole.indexOf('while ($true) {'), whole.indexOf('[FlashEraserSas]::Close(); [FlashEraserPrep]::UnlockAll()\nif ($mutex)'));
  const file = path.join(recordFolder(t), 'loop.ps1');
  writeFileSync(file, `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
public static class FlashEraserSas { public static void Update() { } public static void Open(int d) { FlashEraserPrep.Log += "open " + d + ";"; } public static void Close() { FlashEraserPrep.Log += "close;"; } }
public static class FlashEraserPrep {
  public sealed class H : System.IDisposable { public int N; public void Dispose() { } } public static H Hold(int d) { return new H { N = d }; } public static H HoldRead(int d) { return new H { N = d }; }
  public static string LayoutRefusal(H h) { if (System.Environment.GetEnvironmentVariable("FE_NOLAYOUT") == h.N.ToString()) throw new System.Exception("fixture"); return ""; }
  public static string Log = "";
  public static void UnlockAll() { }
  public static string VirtualPc(int d) { return ""; }
  public static string LockAll(string[] v, int n, params int[] d) { Log += "lock " + string.Join(",", v) + " alone " + string.Join(",", d) + ";"; return null; }
  public static void DismountAll() { }
  public static void SoleUse(int d) { Log += "sole " + d + ";"; if (System.Environment.GetEnvironmentVariable("FE_INUSE") == d.ToString()) throw new System.Exception("another program has the disk open"); }
  public static void SetOffline(int d, bool o) { Log += (o ? "off " : "on ") + d + ";"; }
}
'@
$asked = New-Object System.Collections.ArrayList
# 3: the disk. 4: its second path. 5: the other unit. 6: that unit's second path. 7: an unrelated disk.
function Get-CimInstance { [CmdletBinding()] param([Parameter(Position=0)]$ClassName)
  if ($ClassName -eq 'Win32_PageFileUsage' -and $env:FE_PAGE) { return [pscustomobject]@{ Name = "\\\\?\\Volume{$($env:FE_PAGE)}\\pagefile.sys" } }
  if ($ClassName -ne 'Win32_DiskDrive') { return }
  $rows = @(@(3,'A',1,0), @(4,'A',2,0), @(5,'B',1,1), @(6,'B',2,1), @(7,'C',5,0))
  if ($env:FE_TWIN -eq '1') { $rows += ,@(8,'',6,0) }
  foreach ($d in $rows) {
    [pscustomobject]@{ Index = $d[0]; SerialNumber = $d[1]; SCSIPort = 0; SCSIBus = 0; SCSITargetId = $d[2]; SCSILogicalUnit = $d[3] } } }
function Get-Disk { [CmdletBinding()] param($Number)
  if ($null -eq $Number) { [void]$asked.Add('all'); return }
  [void]$asked.Add($Number)
  if ($env:FE_FAIL_DISK -eq [string]$Number) { Write-Error 'no access'; return }
  [pscustomobject]@{ Number = $Number; FriendlyName = 'M'; SerialNumber = $(if ($Number -eq 3) { 'S' } else { "S$Number" }); UniqueId = $(if ($Number -eq 8) { "U3" } else { "U$Number" }); Size = 1; IsSystem = $false; IsBoot = $false; IsClustered = $false; IsHighlyAvailable = $false; IsOffline = $false } }
function Get-PhysicalDisk { [CmdletBinding()] param($DeviceNumber) }
function Get-Partition { [CmdletBinding()] param($DiskNumber)
  if ($env:FE_NOPART -eq [string]$DiskNumber) { return }
  if ($env:FE_UNREAD -eq '1') { Write-Error 'no access' -Category PermissionDenied; return }
  [pscustomobject]@{ MbrType = $(if ($env:FE_LDM -eq [string]$DiskNumber) { 66 } else { 7 }); AccessPaths = @("\\\\?\\Volume{$DiskNumber}\\") } }
function Say($r) { [Console]::Out.WriteLine((ConvertTo-Json $r -Compress -Depth 5)) }
function Why($e) { $e.Exception.Message }
${REFUSAL_PS}
$wasOffline = @{}
${loop}
Say @{ asked = @($asked); log = [FlashEraserPrep]::Log }
`);
  const run = (lines, env = {}) => execFileSync(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', file],
    { encoding: 'utf8', input: `${[...lines, 'end'].join('\n')}\n`, env: { ...process.env, PSModulePath: '', ...env } }).trim().split(/\r?\n/).map((l) => JSON.parse(l));

  const [disks, , after] = run(['disks']);
  assert.deepEqual(disks.disks.map((d) => d.number), [3, 4, 5, 6]);
  assert.equal(disks.partial, false);
  assert.ok(after.asked.includes(7) && !after.asked.includes('all'), `asked: ${after.asked}`);
  // A disk with an erase job at work is asked nothing: another process holds its mark, as a job does.
  const holder = spawn(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', `${workMarkPs(7)}; 'held'; [void][Console]::In.ReadLine()`], { env: { ...process.env, PSModulePath: '' } });
  t.after(() => holder.kill());
  await new Promise((resolve) => { holder.stdout.once('data', resolve); });
  const quiet = run(['disks']).at(-1);
  assert.ok(!quiet.asked.includes(7), `asked: ${quiet.asked}`);
  // Its serial number says it is another drive.
  assert.equal(run(['disks'])[0].busy, false);
  // Nor is it asked for its offline state, which is then not reported; the job's own disk always is.
  const [marked, afterState] = [run(['state 3,7'])[0], run(['state 3,7']).at(-1)];
  assert.deepEqual(marked.disks.map((d) => d.number), [3]);
  assert.ok(!afterState.asked.includes(7), `asked: ${afterState.asked}`);
  holder.stdin.end('\n');
  // A second path listed without a serial number and on another target, known only by its unique ID.
  assert.deepEqual(run(['disks'], { FE_TWIN: '1' })[0].disks.map((d) => d.number), [3, 4, 5, 6, 8]);
  // Held by a job, the disk without a serial number may be a path to this drive: it is left out and said to be unread.
  const other = spawn(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', `${workMarkPs(8)}; 'held'; [void][Console]::In.ReadLine()`], { env: { ...process.env, PSModulePath: '' } });
  t.after(() => other.kill());
  await new Promise((resolve) => { other.stdout.once('data', resolve); });
  const held = run(['disks'], { FE_TWIN: '1' })[0];
  assert.deepEqual([held.disks.map((d) => d.number), held.busy, held.held], [[3, 4, 5, 6], true, [8]]);
  other.stdin.end('\n');
  assert.equal(run(['disks'], { FE_FAIL_DISK: '5' })[0].partial, true);

  const [me, state] = run(['me', 'state 3,4']);
  assert.equal(me.disk.uniqueId, 'U3');
  assert.deepEqual(state.disks.map((d) => [d.number, d.offline]), [[3, false], [4, false]]);

  const [off, , log] = run(['offline 4 5 -']);
  assert.equal(off.ok, true, off.error);
  assert.match(log.log, /^close;lock .*Volume\{3\}.* alone 3,4,5;off 3;off 4;off 5;sole 3;sole 4;sole 5;open 3;/);
  assert.deepEqual(off.took, [3, 4, 5]);
  // Somebody opened the second path in the meantime: everything goes back, and the helper has its disk again.
  const [late, , back] = run(['offline 4 5 -'], { FE_INUSE: '4' });
  assert.equal(late.ok, false); assert.match(late.error, /another program has the disk open/);
  assert.match(back.log, /sole 3;sole 4;(on \d;){3}open 3;$/);
  assert.equal(run(['offline - - -'], { FE_UNREAD: '1' })[0].ok, false);
  assert.equal(run(['offline 4 - 3,4'], { FE_UNREAD: '1' })[0].ok, true);
  // The unit with the failed sanitize is excused; the healthy one with unreadable partitions is not.
  assert.equal(run(['offline - 5 3'], { FE_UNREAD: '1' })[0].ok, false);
  // A partition layout that cannot be read is excused for a failed unit on which no partition is listed, only.
  const none = { FE_NOLAYOUT: '4', FE_NOPART: '4' };
  assert.equal(run(['offline 4 - -'], none)[0].ok, false);
  assert.equal(run(['offline 4 - 4'], none)[0].ok, true);
  assert.equal(run(['offline - - 3'], { FE_NOLAYOUT: '3', FE_NOPART: '3' })[0].ok, true);
  assert.match(run(['offline 4 - 4'], { FE_NOLAYOUT: '4' })[0].error, /partition layout of the disk could not be read/);
  // What Windows did list is still checked before the unread partitions are excused.
  assert.match(run(['offline 4 - 4'], { FE_NOLAYOUT: '4', FE_PAGE: '4' })[0].error, /page file/);
  assert.match(run(['offline 4 - 4'], { FE_NOLAYOUT: '4', FE_LDM: '4' })[0].error, /dynamic disk/);
  assert.match(run(['online 4,5']).at(-1).log, /on 4;on 5;/);
});

test('a disk swapped between the check and the first write gets no write', async (t) => {
  for (const swap of [(b) => { b.sim.serial = 'SWAPPED'; }, (b) => { b.state.me.size = 4096; }]) {
    const b = winBench(t);
    let done = false;
    const r = await erase(b, { onLive: (e) => { if (e.stage === 'lock' && !done) { done = true; swap(b); } } });
    assert.match(r.error, /Nothing was sent/);
    assert.equal(b.log.filter((c) => changing(c.cdb)).length, 0);
    assert.equal(b.state.offline.size, 0);
  }
});

const REFUSED = [
  ['system disk', { me: { system: true } }, /system or boot disk/],
  ['refused by the Windows checks', { refusal: 'refusing: page file C:\\pagefile.sys' }, /page file/],
  ['same serial, another drive', { others: [{ number: 4, serial: SERIAL }] }, /same serial number/],
  ['other path that is a system disk', { others: [{ number: 4, serial: SERIAL, uniqueId: '5000C500A1B2C3D4', system: true }] }, /system or boot disk/],
  ['other logical unit mounted', { options: { mlu: 2 }, others: [{ number: 4, unit: { target: '0:0:1', lun: 1 }, mounted: ['G:\\'] }] }, /other logical units/],
];
for (const [name, setup, why] of REFUSED) {
  test(`refused, ${name}: nothing is sent that changes the drive`, async (t) => {
    const b = winBench(t, setup);
    assert.match((await erase(b)).error, why);
    assert.equal(b.log.filter((c) => changing(c.cdb)).length, 0);
  });
}

test('two paths: both are taken offline', async (t) => {
  const b = winBench(t, { others: [{ number: 4, serial: SERIAL, uniqueId: '5000C500A1B2C3D4' }] });
  let held = [];
  const r = await erase(b, { onLive: (e) => { if (e.stage === 'erase') held = [...b.state.offline]; } });
  assert.equal(r.ok, true, r.error);
  assert.deepEqual(held, [3, 4]);
});

const SEND = [
  ['refused in the helper', { refused: true }, 'not-sent'],
  ['Windows error 1', { win32: 1, notDelivered: true }, 'unknown'],
  ['Windows error 5', { win32: 5, notDelivered: true }, 'unknown'],
  ['the helper dies', { die: true }, 'unknown'],
];
for (const [name, plan, state] of SEND) {
  test(`SANITIZE, ${name}: ${state}, ${state === 'unknown' ? 'the codes alone' : 'the error and the route shown'}`, async (t) => {
    const b = winBench(t, { fault: (cdb) => (cdb[0] === 0x48 ? plan : null) });
    const r = await erase(b);
    assert.equal(r.ok, false);
    assert.equal(r.commandState, state);
    if (state === 'unknown') assert.doesNotMatch(`${r.error} ${r.result}`, /plain HBA|did not pass|refused/);
    else assert.match(r.error, /from Linux, or connect the drive to a plain HBA/);
    if (plan.win32) assert.equal(r.transport.win32Error, plan.win32);
  });
}

test('SANITIZE delivered but Windows reports an error: the drive shows it running and it is followed', async (t) => {
  const b = winBench(t, { fault: (cdb) => (cdb[0] === 0x48 ? { win32: 121 } : null) });
  const r = await erase(b);
  assert.equal(r.ok, true, r.error);
});

test('the helper dies while the drive is sanitizing: unknown at once, and settle finishes it', async (t) => {
  let dies = true;
  let sent = false;
  let readings = 0;
  const b = winBench(t, { options: { steps: 9 }, fault: (cdb) => { if (cdb[0] === 0x48) sent = true; else if (sent && cdb[0] === 0x03) readings++; return dies && readings >= 2 && cdb[0] === 0x03 ? { die: true } : null; } });
  const r = await erase(b);
  assert.equal(r.commandState, 'unknown');
  assert.match(r.error, /can no longer be reached/);
  dies = false;
  const later = await settle(b);
  assert.equal(later.ok, true, later.error);
  assert.equal(b.sim.sanitizeCommands, 1);
});

test('a short read gets no test blocks; a helper that cannot take the disk sends nothing', async (t) => {
  const short = winBench(t, { fault: (cdb) => (cdb[0] === 0x88 ? { short: 8 } : null) });
  assert.equal((await erase(short)).markersWritten, false);
  const b = winBench(t);
  b.state.ready = { ready: false, error: 'refusing: an earlier command for this drive is still running' };
  assert.match((await erase(b)).error, /still running/);
  assert.equal(b.log.length, 0);
});

test('designators and UniqueId: how other disks are told apart', () => {
  const me = { number: 3, serial: 'S', uniqueId: 'AB', system: false, mounted: [], unit: { target: '1', lun: 0 } };
  const facts = hostFacts({ disks: [me, { ...me, number: 4 }, { ...me, number: 5, uniqueId: 'CD' }] }, 3, 'naa.ab');
  assert.deepEqual(facts.paths.map((p) => p.number), [4]);
  assert.deepEqual(facts.duplicates, ['disk 5']);
  assert.equal(hostFacts({ disks: me }, 9, null).system, null);
});

test('the helper script names only the disk, and holds no block of data', () => {
  const s = scsiHelperScript({ disk: 3, serial: SERIAL, change: true });
  assert.doesNotMatch(s, new RegExp(SERIAL));
  assert.throws(() => scsiHelperScript({ disk: -1, serial: SERIAL }), RangeError);
});

test('Windows: the helper script parses and its C# takes exactly the defined commands', { skip: process.platform !== 'win32' }, (t) => {
  const dir = recordFolder(t);
  const rows = SCSI_COMMAND_NAMES.map((n) => scsiCommand(n));
  rows.push(scsiCommand('read-16', { lba: 5, count: 2, blockLength: 520 }), scsiCommand('write-16', { lba: 5, count: 2, blockLength: 520, data: Buffer.alloc(1040) }), scsiCommand('synchronize-cache-16', { lba: 5, count: 2 }));
  const dirs = { none: 0, 'from-dev': 1, 'to-dev': 2 };
  const bytes = (b) => (b ? `([byte[]]@(${[...b].join(',')}))` : '$null');
  const call = (cdb, d, len, data) => `[int][FlashEraserSas]::Allowed(${bytes(cdb)}, ${d}, ${len}, ${bytes(data)})`;
  const bad = (name, at, value) => { const c = scsiCommand(name); c.cdb[at] = value; return call(c.cdb, dirs[c.direction], c.dataLength, c.dataOut); };
  const script = path.join(dir, 'check.ps1');
  writeFileSync(path.join(dir, 'helper.ps1'), scsiHelperScript({ disk: 3, serial: SERIAL, change: true }));
  writeFileSync(script, `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${SCSI_JOB_CSHARP}
'@
[void][ScriptBlock]::Create([IO.File]::ReadAllText('${path.join(dir, 'helper.ps1')}'))
[FlashEraserSas]::StructSize()
${rows.map((c) => call(c.cdb, dirs[c.direction], c.dataLength, c.dataOut)).join('\n')}
${bad('sanitize-block-erase', 1, 0x1f)}
${bad('sanitize-block-erase', 1, 0xa2)}
${bad('test-unit-ready', 0, 0x04)}
${call(Buffer.from('8a200000000000000005000000010000', 'hex'), 2, 512, Buffer.alloc(512))}
`);
  const out = execFileSync(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script], { encoding: 'utf8', env: { ...process.env, PSModulePath: '' } }).trim().split(/\r?\n/).map(Number);
  assert.deepEqual(out, [process.arch === 'ia32' ? 44 : 56, ...rows.map(() => 1), 0, 0, 0, 0]);
});
