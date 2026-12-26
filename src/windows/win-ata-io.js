// The Windows drive interface of ata-erase-flow.js. One PowerShell helper per job, started with the hash-checked
// loader (win-script-file.js), holds the disk's handle, the volume locks, the offline state and a per-drive mutex
// from start to end. Right before an erase command, a write and SECURITY SET or
// DISABLE PASSWORD it checks serial number, size and system disk again on that handle (win-prep.js heldDiskPs). Requests are one line each on its standard input, "<op> <values>", split in .NET so that no
// cmdlet ever receives a password block; each answer is one JSON line. A block that holds a password is never put in
// an answer or an error. Erase commands go out only through FlashEraserAta (win-ata-erase.js).
//
//   ata <cmd> <feature> <count> <lba> <lba48> <dir> <length> <seconds> <block|->
//   erase <seconds> <block>            ERASE PREPARE, then ERASE UNIT on the same handle
//   read <offset> <length> | write <offset> <data>
//   offline                            lock and dismount every volume, take the disk offline
//   online | end
//
// A helper that stops or does not answer makes the outcome "issued, no result". It is never ended by force while a
// command may be running: its standard input is closed and it exits when the command returns. It does not bring the
// disk online on the way out. While it lives, the mutex keeps a second helper from sending anything to the drive.
import { spawn } from 'node:child_process';
import { ATA_SEND_CSHARP } from './win-ata-erase.js';
import { PREP_CSHARP, identityPs, refusalPs, heldDiskPs, bindDiskPs, SERIAL_RE } from './win-prep.js';
import { PINNED_ADD_TYPE_PS } from './win-manifest.js';
import { writeScriptFile, removeScriptFile, scriptLaunchArgs } from './win-script-file.js';
import { eraseMutexPs } from './win-erase-mutex.js';
import { WINDOWS_FROZEN_NOTE } from '../ata/ata.js';
import { spawnHelper } from './win-helper-spawn.js';
import { buildAtaWrite } from '../ata/ata-erase-commands.js';
import { SANITIZE_STATUS } from '../ata/ata-sanitize-status.js';

export const WINDOWS_LIMIT_SECONDS = 108000;
// Win32 errors taken to mean that a driver rejected a request without sending it to the drive. Names and message
// texts are from the Windows SDK 10.0.26100.0, shared\winerror.h; that they mean "not sent" is an inference, which
// an error list does not state:
//    1 ERROR_INVALID_FUNCTION   "Incorrect function."
//    5 ERROR_ACCESS_DENIED      "Access is denied."
//   50 ERROR_NOT_SUPPORTED      "The request is not supported."
//   87 ERROR_INVALID_PARAMETER  "The parameter is incorrect." (Microsoft Learn's IOCTL_ATA_PASS_THROUGH page gives
//                               STATUS_INVALID_PARAMETER for an improperly set field of the request.)
// A timeout, device error or lost device (21 ERROR_NOT_READY, 121 ERROR_SEM_TIMEOUT, 1117 ERROR_IO_DEVICE, 1167
// ERROR_DEVICE_NOT_CONNECTED) is never one of them. The list alone proves nothing: the flow reads the drive and its
// test blocks before it takes such a command as refused.
export const SYSTEM_REFUSALS = Object.freeze([1, 5, 50, 87]);
export const OVER_LIMIT_NOTE = 'On Windows this app gives a command at most 108000 seconds, the limit the opensea-transport library uses there; no Microsoft statement of it was found. Linux can run this erase.';
export const USB_NOTE = 'This drive is behind a USB adapter. The adapter may reset during a long command and leave the drive locked with the password that was shown.';
export const WINDOWS_NOTE = 'Microsoft documents that Windows 8 and later allows ATA Security commands only in Windows PE and with one fixed password, and the CRYPTO SCRAMBLE sanitize only in Windows PE. A normal Windows system is expected to refuse them; Linux can run them.';

const DISK_CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserAtaDisk {
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetFilePointerEx(SafeFileHandle h, long d, out long np, uint m);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool ReadFile(SafeFileHandle h, byte[] b, int n, out int r, IntPtr o);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool WriteFile(SafeFileHandle h, byte[] b, int n, out int w, IntPtr o);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool FlushFileBuffers(SafeFileHandle h);
  [DllImport("kernel32.dll")] static extern uint SetThreadExecutionState(uint flags);
  static void Chk(bool ok, string w) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), w); }
  public static byte[] Read(SafeFileHandle h, long off, int len) { long np; Chk(SetFilePointerEx(h, off, out np, 0), "seek"); byte[] b = new byte[len]; int r; Chk(ReadFile(h, b, len, out r, IntPtr.Zero), "read"); if (r != len) throw new Exception("short read"); return b; }
  public static void Write(SafeFileHandle h, long off, byte[] b) { long np; Chk(SetFilePointerEx(h, off, out np, 0), "seek"); int w; Chk(WriteFile(h, b, b.Length, out w, IntPtr.Zero), "write"); if (w != b.Length) throw new Exception("short write"); Chk(FlushFileBuffers(h), "flush"); }
  // ES_CONTINUOUS | ES_SYSTEM_REQUIRED for this thread: the PC does not sleep while the helper lives.
  public static void KeepAwake() { SetThreadExecutionState(0x80000001u); }
}`;

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');

// The helper script for one disk. It holds no password: only the disk number, the serial and the job folder.
// The disk and its partitions are asked for by this disk's number. The pool check goes through Get-PhysicalDisk,
// which lists every physical disk whatever it is asked for. Two disks with one serial number are refused by the
// caller, on its inventory, before the helper starts.
export function ataHelperScript({ disk, serial, folder, readOnly = false, testOwnerSid = null }) {
  if (!Number.isSafeInteger(disk) || disk < 0 || disk > 4096) throw new RangeError('disk number');
  if (typeof serial !== 'string' || !SERIAL_RE.test(serial)) throw new RangeError('serial');
  if (testOwnerSid !== null && !/^S-1-[0-9-]+$/.test(testOwnerSid)) throw new RangeError('test owner SID');
  return `$ErrorActionPreference='Stop'
${PINNED_ADD_TYPE_PS}
Add-Type -TypeDefinition @'
${ATA_SEND_CSHARP}
'@
Add-Type -TypeDefinition @'
${PREP_CSHARP}
'@
Add-Type -TypeDefinition @'
${DISK_CSHARP}
'@
function Say($r) { [Console]::Out.WriteLine((ConvertTo-Json $r -Compress -Depth 4)); [Console]::Out.Flush() }
function WinText([int]$code) { if ($code -eq 0) { return '' }; return [ComponentModel.Win32Exception]::new($code).Message }
function Part($issued, $ok, $complete, $code, $regs) { @{ issued = $issued; ioctlOk = $ok; complete = $complete; code = $code; message = (WinText $code); regs = [Convert]::ToBase64String($regs) } }
$o = @{}; $folderHandle = $null; $mutex = $null; $taken = $false; $boundSerial = $null; $boundLength = -1
# The disk on the held handle is still this one: serial number, size, system disk. Returns why not, or ''.
function Test-Held([bool]$needLength = $true) {
  $o = @{}; $th = [FlashEraserAta]::Held
  try {
${heldDiskPs(disk, serial, { needLength: '$needLength' })}
    ''
  } catch { $_.Exception.Message }
}
try {
${identityPs(disk, b64(serial), { ownDiskOnly: true })}
${readOnly ? '' : refusalPs(disk)}
  $folderHandle = [FePinned]::OpenFolderPinned([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(folder)}')), ${testOwnerSid === null ? '$null' : `'${testOwnerSid}'`})
${eraseMutexPs(disk)}
  [FlashEraserAta]::Hold(${disk})
  [FlashEraserAta]::Sat = $o.busType -eq 'USB'
  [FlashEraserAta]::Send(${disk}, 0xec, 0, 1, 0, $false, 1, $null, 512, 30)
  $id = [FlashEraserAta]::DataOut
  $through = $o.busType -eq 'USB'
  $drops = if ($through) { ' The USB adapter drops these commands; connect the drive to a SATA port.' } else { '' }
  if ([FlashEraserAta]::Refused) { throw "IDENTIFY was not sent: $([FlashEraserAta]::RefusedReason)" }
  if (-not [FlashEraserAta]::IoctlOk) { throw "Windows refused IDENTIFY with error $([FlashEraserAta]::Win32Error): $(WinText ([FlashEraserAta]::Win32Error))$drops" }
  $sum = 0; foreach ($x in $id) { $sum += $x }
  if ($through -and -not [FlashEraserAta]::ReturnComplete) { throw 'The USB adapter returns no registers for IDENTIFY, or not all of its data, so the result of a command cannot be read. Connect the drive to a SATA port.' }
  if (-not [FlashEraserAta]::ReturnComplete -or $id.Length -ne 512 -or ($id[510] -eq 0xA5 -and ($sum % 256) -ne 0)) { throw "IDENTIFY did not come through whole.$drops" }
  if ($through -and $id[510] -ne 0xA5) { throw "IDENTIFY came through without its checksum.$drops" }
  [FlashEraserAtaDisk]::KeepAwake()
${readOnly ? '' : `${bindDiskPs(disk, serial, { size: '$o.size', lengthOptional: true })}\n`}  Say @{ ready = $true; model = [string]$o.model; serial = ([string]$d.SerialNumber).Trim(); uniqueId = ([string]$d.UniqueId).Trim(); path = '\\\\.\\PhysicalDrive' + $d.Number; busType = [string]$o.busType; size = [long]$o.size; wasOffline = [bool]$o.wasOffline; identify = [Convert]::ToBase64String($id) }
} catch {
  $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }
  [FlashEraserAta]::Release(); if ($mutex) { $mutex.Dispose() }; if ($folderHandle) { $folderHandle.Dispose() }
  Say @{ ready = $false; error = $m }; exit 1
}
while ($true) {
  $line = [Console]::In.ReadLine()
  if ($line -eq $null) { break }
  $p = $line.Split(' ')
  $r = @{ ok = $false; error = 'unknown request' }
  try {
    # Checked first: a write, SECURITY UNLOCK (F2h), ERASE UNIT, the SANITIZE operations (B4h with a feature other than SANITIZE STATUS), and
    # SECURITY SET PASSWORD (F1h) and DISABLE PASSWORD (F6h).
    $why = ''; if ($p[0] -eq 'write' -or $p[0] -eq 'erase' -or ($p[0] -eq 'ata' -and (([int]$p[1] -eq 180 -and [int]$p[2] -ne 0) -or @(241, 242, 246) -contains [int]$p[1]))) { $why = [string](Test-Held (-not ($p[0] -eq 'ata' -and @(242, 246) -contains [int]$p[1]))) }
    if ($p[0] -eq 'ata' -and @(243, 244) -contains [int]$p[1]) { $why = 'SECURITY ERASE PREPARE and ERASE UNIT are sent only as one erase' }
    if ($why -and $p[0] -eq 'write') { $r = @{ ok = $false; error = $why } }
    elseif ($why) {
      $no = Part $false $false $false 0 (New-Object byte[] 16)
      if ($p[0] -eq 'erase') { $r = @{ ok = $true; guard = $why; prepare = $no; unit = $null } }
      else { $r = $no; $r.ok = $true; $r.guard = $why; $r.data = '' }
    } elseif ($p[0] -eq 'ata') {
      $block = $null; if ($p[9] -ne '-') { $block = [Convert]::FromBase64String($p[9]) }
      try { [FlashEraserAta]::Send(${disk}, [int]$p[1], [int]$p[2], [int]$p[3], [long]$p[4], ($p[5] -eq '1'), [int]$p[6], $block, [int]$p[7], [int]$p[8]) }
      finally { if ($block) { [Array]::Clear($block, 0, $block.Length) } }
      $r = Part ([FlashEraserAta]::Issued) ([FlashEraserAta]::IoctlOk) ([FlashEraserAta]::ReturnComplete) ([FlashEraserAta]::Win32Error) ([FlashEraserAta]::Regs)
      $r.ok = $true; $r.reason = [FlashEraserAta]::RefusedReason; $r.data = [Convert]::ToBase64String([FlashEraserAta]::DataOut)
    } elseif ($p[0] -eq 'erase') {
      $block = [Convert]::FromBase64String($p[2])
      try { [void][FlashEraserAta]::PrepareThenUnit(${disk}, $block, [int]$p[1], $false) } finally { [Array]::Clear($block, 0, $block.Length) }
      $r = @{ ok = $true; reason = [FlashEraserAta]::RefusedReason
        prepare = Part ([FlashEraserAta]::PrepIssued) ([FlashEraserAta]::PrepIoctlOk) ([FlashEraserAta]::PrepReturnComplete) ([FlashEraserAta]::PrepError) ([FlashEraserAta]::PrepRegs)
        unit = $null }
      if ([FlashEraserAta]::UnitSent) { $r.unit = Part $true ([FlashEraserAta]::UnitIoctlOk) ([FlashEraserAta]::UnitReturnComplete) ([FlashEraserAta]::UnitError) ([FlashEraserAta]::UnitRegs) }
    } elseif ($p[0] -eq 'read') {
      $r = @{ ok = $true; data = [Convert]::ToBase64String([FlashEraserAtaDisk]::Read([FlashEraserAta]::Held, [long]$p[1], [int]$p[2])) }
    } elseif ($p[0] -eq 'write') {
      [FlashEraserAtaDisk]::Write([FlashEraserAta]::Held, [long]$p[1], [Convert]::FromBase64String($p[2]))
      $r = @{ ok = $true }
    } elseif ($p[0] -eq 'offline' -and $taken) {
      # Already offline by this helper: the locks it holds stay as they are.
      $r = @{ ok = $true }
    } elseif ($p[0] -eq 'offline') {
      $o = @{}
${identityPs(disk, b64(serial), { ownDiskOnly: true })}
${refusalPs(disk)}
      # A disk that is offline already has no volume to lock or dismount, and may still be in use. The helper lets go of
      # its own handle for the look; Test-Held checks the new one before anything is sent.
      if ($o.wasOffline) { $vols = @() }
      $went = $false
      [FlashEraserAta]::Release()
      try {
        $err = [FlashEraserPrep]::LockAll([string[]]$vols, 20, ${disk})
        if ($err) { throw "lock failed: $err" }
        if (-not $o.wasOffline) { [FlashEraserPrep]::DismountAll(); [FlashEraserPrep]::SetOffline(${disk}, $true); $went = $true; [FlashEraserPrep]::SoleUse(${disk}) }
        [FlashEraserAta]::Hold(${disk})
      } catch {
        [FlashEraserPrep]::UnlockAll()
        if ($went) { try { [FlashEraserPrep]::SetOffline(${disk}, $false) } catch { } }
        try { [FlashEraserAta]::Hold(${disk}) } catch { }
        throw
      }
      $taken = $true
      $r = @{ ok = $true }
    } elseif ($p[0] -eq 'online') {
      $o = @{}
${identityPs(disk, b64(serial), { ownDiskOnly: true })}
      [FlashEraserPrep]::SetOffline(${disk}, $false); [FlashEraserPrep]::UnlockAll(); $taken = $false
      $r = @{ ok = $true }
    } elseif ($p[0] -eq 'end') {
      Say @{ ok = $true }
      break
    }
  } catch {
    $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }
    if ($p[0] -eq 'ata' -or $p[0] -eq 'erase') { $m = 'the helper could not carry out the command' }
    $r = @{ ok = $false; error = $m }
  }
  Say $r
}
[FlashEraserAta]::Release(); [FlashEraserPrep]::UnlockAll()
$mutex.ReleaseMutex(); $mutex.Dispose(); $folderHandle.Dispose()`;
}

export class HelperGone extends Error {}

// Starts the helper and waits for it to have the drive. Returns { info, gone(), request(line, ms), close() }.
export async function openWindowsAtaHelper(script, { spawnFn = spawn, writeScript = writeScriptFile, removeScript = removeScriptFile, launchArgs = scriptLaunchArgs, startMs = 120000 } = {}) {
  const written = writeScript(script);
  let child;
  try { child = spawnHelper(spawnFn, written, launchArgs); }
  catch (e) { removeScript(written); throw e; }
  let gone = false, waiting = null, buf = '';
  const lose = (why) => { gone = true; const w = waiting; waiting = null; w?.reject(new HelperGone(why)); };
  const ended = () => { lose('the helper stopped'); try { removeScript(written); } catch { /* the folder stays, admin only */ } };
  child.on('exit', ended);
  child.on('error', ended);
  child.stdin.on('error', () => {});
  child.stderr?.on('data', () => {});
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buf += chunk;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
      if (!line.startsWith('{')) continue;
      let r; try { r = JSON.parse(line); } catch { continue; }
      const w = waiting; waiting = null; w?.resolve(r);
    }
  });
  const answer = (ms) => new Promise((resolve, reject) => {
    const t = setTimeout(() => { lose('the helper did not answer in time'); child.stdin.end(); }, ms);
    waiting = { resolve: (r) => { clearTimeout(t); resolve(r); }, reject: (e) => { clearTimeout(t); reject(e); } };
  });
  const info = await answer(startMs);
  if (!info.ready) { child.stdin.end(); throw new Error(info.error || 'the helper could not open the drive'); }
  return {
    info,
    gone: () => gone,
    async request(line, ms = 120000) {
      if (gone) throw new HelperGone('the helper stopped');
      const p = answer(ms);
      child.stdin.write(`${line}\n`);
      return p;
    },
    async close() {
      if (gone) return;
      try { await this.request('end'); } catch { /* already gone */ }
      child.stdin.end();
    },
  };
}

const NOT_SENT = Object.freeze({ issued: false, ioctlOk: false, returnComplete: false, status: null, error: null });
const LOST = Object.freeze({ issued: true, ioctlOk: false, returnComplete: false, status: null, error: null });
const DIR = Object.freeze({ none: 0, in: 1, out: 2 });
const IDENTIFY = Object.freeze({ command: 0xec, feature: 0, count: 1, lba: 0, lba48: false, dir: DIR.in, length: 512 });
const SMART = Object.freeze({ command: 0xb0, feature: 0xd0, count: 1, lba: 0xc24f00, lba48: false, dir: DIR.in, length: 512 });
const STATUS = Object.freeze({ command: SANITIZE_STATUS.command, feature: SANITIZE_STATUS.feature, count: 0, lba: 0, lba48: true, dir: DIR.none, length: 0 });
const NAMES = Object.freeze({ 0xb4: 'SANITIZE', 0xf1: 'SECURITY SET PASSWORD', 0xf2: 'SECURITY UNLOCK', 0xf3: 'SECURITY ERASE PREPARE', 0xf4: 'SECURITY ERASE UNIT', 0xf6: 'SECURITY DISABLE PASSWORD' });

function observationOf(part) {
  if (!part.issued) return { ...NOT_SENT };
  if (!part.ioctlOk) return SYSTEM_REFUSALS.includes(part.code) ? { ...LOST, refusedBySystem: true } : { ...LOST };
  if (!part.complete) return { ...LOST, ioctlOk: true };
  const regs = Buffer.from(part.regs, 'base64');
  return { issued: true, ioctlOk: true, returnComplete: true, status: regs[14], error: regs[8], cur: [...regs.subarray(8, 16)], prev: [...regs.subarray(0, 8)] };
}

// The io object of ata-erase-flow.js over an open helper and a store (win-ata-store.js).
// showPassword is the secret channel; leaveOffline keeps a disk offline that was so before this app touched it.
// windowsErrors collects what Windows answered for each Security or Sanitize command it did not carry out.
export function createWinAtaIo({ session, store, showPassword, leaveOffline = false, now = Date.now, wait = (ms) => new Promise((r) => setTimeout(r, ms)), marginMs = 120000, requestMs = (seconds) => seconds * 1000 + marginMs }) {
  const windowsErrors = [], refusals = [];
  // What the helper found when it opened the disk, then what this job did to it.
  let offline = session.info?.wasOffline === true;
  const note = (command, part) => {
    if (part.issued && !part.ioctlOk && part.code && NAMES[command] && !windowsErrors.some((e) => e.command === NAMES[command] && e.code === part.code)) {
      windowsErrors.push({ command: NAMES[command], code: part.code, message: part.message, rejection: SYSTEM_REFUSALS.includes(part.code) });
    }
  };
  // A helper that was already gone got nothing; one lost after the request leaves the command without a result.
  const call = async (line, seconds, lost, notSent) => {
    if (session.gone()) return notSent;
    try { return await session.request(line, requestMs(seconds)); } catch (e) { if (e instanceof HelperGone) return lost; throw e; }
  };
  async function ata(r, block, seconds) {
    const line = `ata ${r.command} ${r.feature} ${r.count} ${r.lba} ${r.lba48 ? 1 : 0} ${r.dir} ${r.length} ${seconds} ${block ? block.toString('base64') : '-'}`;
    const reply = await call(line, seconds, { observation: { ...LOST } }, { observation: { ...NOT_SENT } });
    if (reply.observation) return { ...reply.observation, data: null };
    if (!reply.ok) return { ...LOST, data: null };
    if (reply.guard) refusals.push(reply.guard);
    note(r.command, reply);
    const data = Buffer.from(reply.data ?? '', 'base64');
    return { ...observationOf(reply), data: data.length ? data : null };
  }
  async function need(line) {
    const r = await session.request(line, marginMs);
    if (!r.ok) throw new Error(r.error);
    return r;
  }
  const io = {
    identify: () => ata(IDENTIFY, null, 30),
    smartData: () => ata(SMART, null, 30),
    async sanitizeStatus() {
      const o = await ata(STATUS, null, 30);
      return { ...o, cur: o.cur ?? null, prev: o.prev ?? null };
    },
    async send(name, block, limitSeconds) {
      const d = buildAtaWrite(name);
      const { data, ...o } = await ata({ command: d.command, feature: d.feature, count: d.count, lba: d.lba.toString(), lba48: d.lba48, dir: d.dataLength ? DIR.out : DIR.none, length: d.dataLength }, block, limitSeconds);
      return o;
    },
    async prepareThenErase(name, block, limitSeconds) {
      const d = buildAtaWrite(name);
      const lost = { both: { prepare: { ...LOST }, unit: { ...LOST } } };
      const reply = await call(`erase ${limitSeconds} ${block.toString('base64')}`, Math.min(limitSeconds, 60) + limitSeconds, lost, { both: { prepare: { ...NOT_SENT }, unit: null } });
      if (reply.both) return reply.both;
      if (!reply.ok) return lost.both;
      if (reply.guard) refusals.push(reply.guard);
      note(0xf3, reply.prepare);
      if (reply.unit) note(d.command, reply.unit);
      return { prepare: observationOf(reply.prepare), unit: reply.unit ? observationOf(reply.unit) : null };
    },
    async readBlocks(offset, length) { return Buffer.from((await need(`read ${offset} ${length}`)).data, 'base64'); },
    async writeBlocks(offset, buffer) { await need(`write ${offset} ${buffer.toString('base64')}`); },
    async takeOffline() { await need('offline'); offline = true; },
    async bringOnline() { if (!leaveOffline) { await need('online'); offline = false; } },
    async diskOffline() { return offline; },
    savePassword: (entry, secret) => store.savePassword(entry, secret),
    findPasswords: (serial) => store.findPasswords(serial),
    deletePassword: (jobId) => store.deletePassword(jobId),
    passwordFile: (jobId) => store.passwordFile(jobId),
    showPassword,
    saveOriginals: (key, blocks) => store.saveOriginals(key, blocks),
    readOriginals: (key) => store.readOriginals(key),
    deleteOriginals: (key) => store.deleteOriginals(key),
    writeRecord: (record) => store.writeRecord(record),
    listRecords: (serial) => store.listRecords(serial),
    limits: () => ({ maxSeconds: WINDOWS_LIMIT_SECONDS, unknownSeconds: WINDOWS_LIMIT_SECONDS, overLimitNote: OVER_LIMIT_NOTE, frozenNote: WINDOWS_FROZEN_NOTE }),
    now,
    wait,
    lost: () => session.gone(),
  };
  return { io, windowsErrors, refusals };
}
