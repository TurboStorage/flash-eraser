// The Windows layer of the SAS erase. One PowerShell helper per job, started with the hash-checked loader
// (win-script-file.js), holds the disk's handle, a per-drive mutex, the volume locks and the offline state from
// start to end, and sends every command with IOCTL_SCSI_PASS_THROUGH (0x4D004). It makes no erase decision.
// Requests are one line each on its standard input; each answer is one JSON line:
//
//   scsi <cdb hex> <dir 0|1|2> <length> <seconds> <base64|->   one command of scsi-commands.js, checked again in C#
//   disks                                                      this disk and those that can be a path or logical unit of
//                                                              this drive or share its serial number or unique ID, and why
//                                                              this one is refused. Win32_DiskDrive is asked for every
//                                                              disk, and Get-Disk for every disk that has no erase job at
//                                                              work; the other storage queries name only the disks listed.
//   me                                                         this disk as Windows lists it now
//   state <disk numbers>                                       whether each of them is offline, and its unique ID
//   offline <other paths' disk numbers|-> <other units'|-> <disks with a failed sanitize|->
//                                                              lock and dismount every volume, take the disks offline
//   online <disk numbers|->                                    the disks this helper took offline, and those named
//   probe <disk number>                                        REQUEST SENSE and TEST UNIT READY of another logical unit
//   online | end
//
// A helper that stops or does not answer makes a command "issued, no answer". It is never ended by force while a
// command may be running: its standard input is closed and it exits when the command returns. It does not bring a
// disk online on the way out.
//
// Sources: IOCTL_SCSI_PASS_THROUGH and SCSI_PASS_THROUGH (ntddscsi.h; the same layout as win-tcg.js and win-erase.js).
import { spawn } from 'node:child_process';
import { eraseMutexPs } from './win-erase-mutex.js';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { APP_ROOT, ensureDir } from '../server/app-data.js';
import { createProtectedDir, ADMIN_ONLY_SDDL } from '../server/elevated-paths.js';
import { PARTITIONS_UNREAD, PREP_CSHARP, heldDiskPs, bindDiskPs, SERIAL_RE, refusalPs } from './win-prep.js';
import { PINNED_ADD_TYPE_PS } from './win-manifest.js';
import { writeScriptFile, removeScriptFile, scriptLaunchArgs } from './win-script-file.js';
import { spawnHelper } from './win-helper-spawn.js';
import { MAX_TRANSFER, SCSI_COMMAND_NAMES, decodeVpdDeviceId, definedCommand, scsiCommand } from '../scsi/scsi-commands.js';
import { RECORD_DIR, fileRecords } from '../scsi/scsi-records.js';
import { runScsiJob } from '../scsi/scsi-job.js';

export const SENSE_LENGTH = 252;

// The pool check of win-prep.js, asked for the one disk, so that no other disk is queried.
const ALL_PHYSICAL = "$pd = Get-PhysicalDisk | Where-Object { $_.DeviceId -eq '$n' }";
const ONE_PHYSICAL = `$de = @(); $pd = Get-PhysicalDisk -DeviceNumber $n -ErrorAction SilentlyContinue -ErrorVariable de
    if (@($de | Where-Object { [string]$_.CategoryInfo.Category -ne 'ObjectNotFound' }).Count) { throw 'refusing: the storage pool membership could not be read. Restart the PC, then refresh.' }`;

// PowerShell: why disk $n must not be written, or ''. Sets $script:vols to its volumes.
export const REFUSAL_PS = `function Get-Refusal($n) {
  $o = @{}; $script:vols = @()
  try {
    $d = Get-Disk -Number $n
${refusalPs('$n').replace(ALL_PHYSICAL, () => ONE_PHYSICAL)}
    $script:vols = $vols
    ''
  } catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $m }
}`;
const DIR = Object.freeze({ none: 0, 'from-dev': 1, 'to-dev': 2 });
// ERROR_FILE_NOT_FOUND, ERROR_DEV_NOT_EXIST, ERROR_NO_SUCH_DEVICE, ERROR_DEVICE_NOT_CONNECTED.
const GONE = new Set([2, 55, 433, 1167]);
const norm = (s) => String(s ?? '').replace(/[\s._-]/g, '').toUpperCase();

// The fixed commands as the C# holds them: CDB, direction, length and data, in hex.
const fixedRows = () => SCSI_COMMAND_NAMES.map((n) => {
  const c = scsiCommand(n);
  return `"${c.cdb.toString('hex')} ${DIR[c.direction]} ${c.dataLength} ${c.dataOut ? c.dataOut.toString('hex') : '-'}"`;
}).join(',\n    ');

const PROBE = ['request-sense', 'test-unit-ready'];
const probeRows = () => `@(${PROBE.map((n) => {
  const c = scsiCommand(n);
  return `@{ cdb = [byte[]](${[...c.cdb].join(',')}); dir = ${DIR[c.direction]}; len = ${c.dataLength}; seconds = ${c.timeoutSeconds} }`;
}).join(', ')})`;

export const SCSI_JOB_CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserSas {
  [StructLayout(LayoutKind.Sequential)]
  public struct SPT { public ushort Length; public byte ScsiStatus, PathId, TargetId, Lun, CdbLength, SenseInfoLength, DataIn;
    public uint DataTransferLength, TimeOutValue; public UIntPtr DataBufferOffset; public uint SenseInfoOffset;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst=16)] public byte[] Cdb; }
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool DeviceIoControl(SafeFileHandle h, uint c, IntPtr i, int il, IntPtr o, int ol, out int r, IntPtr ov);
  [DllImport("kernel32.dll")] static extern uint SetThreadExecutionState(uint flags);
  static SafeFileHandle H;
  static readonly string[] Fixed = new string[] {
    ${fixedRows()}
  };
  public static bool Issued, IoctlOk; public static int Win32Error, ScsiStatus; public static string Reason = "";
  public static byte[] Sense = new byte[0], Data = new byte[0];
  public static void Open(int disk) {
    H = CreateFileW("\\\\.\\PhysicalDrive" + disk, 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    if (H.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
  }
  public static void Close() { if (H != null) H.Dispose(); }
  public static SafeFileHandle Held { get { return H; } }
  // Another unit of the drive for a moment, and back to the held disk.
  public static SafeFileHandle Swap(int disk) { SafeFileHandle held = H; try { Open(disk); } catch { H = held; throw; } return held; }
  public static void Restore(SafeFileHandle held) { Close(); H = held; }
  // ES_CONTINUOUS | ES_SYSTEM_REQUIRED for this thread: the PC does not sleep while the helper lives.
  public static void KeepAwake() { SetThreadExecutionState(0x80000001u); }
  // IOCTL_DISK_UPDATE_PROPERTIES: Windows reads the partition table of the disk again.
  public static void Update() { int r; if (H != null) DeviceIoControl(H, 0x70140, IntPtr.Zero, 0, IntPtr.Zero, 0, out r, IntPtr.Zero); }
  public static int StructSize() { return Marshal.SizeOf(typeof(SPT)); }
  static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }
  // A fixed definition byte for byte, or READ (16), WRITE (16) with FUA or SYNCHRONIZE CACHE (16).
  public static bool Allowed(byte[] cdb, int dir, int len, byte[] data) {
    if (cdb == null || cdb.Length < 6 || cdb.Length > 16 || (dir == 2 ? data == null || data.Length != len : data != null)) return false;
    string row = Hex(cdb) + " " + dir + " " + len + " " + (data == null || cdb[0] != 0x48 ? "-" : Hex(data));
    if (cdb[0] != 0x88 && cdb[0] != 0x8A && cdb[0] != 0x91) return Array.IndexOf(Fixed, row) >= 0;
    if (cdb.Length != 16 || cdb[14] != 0 || cdb[15] != 0) return false;
    long count = ((long)cdb[10] << 24) | ((long)cdb[11] << 16) | ((long)cdb[12] << 8) | cdb[13];
    if (count < 1) return false;
    if (cdb[0] == 0x91) return cdb[1] == 0 && dir == 0 && len == 0;
    if (cdb[0] == 0x88 ? (cdb[1] != 0x00 || dir != 1) : (cdb[1] != 0x08 || dir != 2)) return false;
    return len > 0 && len <= ${MAX_TRANSFER} && len % count == 0 && len / count >= 256 && len / count <= 65536;
  }
  // Never throws once DeviceIoControl has been called: every outcome is recorded.
  public static void Send(byte[] cdb, int dir, int len, byte[] data, int timeoutSec) {
    Issued = false; IoctlOk = false; Win32Error = 0; ScsiStatus = 0; Reason = ""; Sense = new byte[0]; Data = new byte[0];
    if (H == null || H.IsInvalid) { Reason = "no disk is held"; return; }
    if (timeoutSec < 1 || timeoutSec > 600) { Reason = "timeout out of range"; return; }
    int size = Marshal.SizeOf(typeof(SPT)), senseAt = size, dataAt = (size + ${SENSE_LENGTH} + 7) & ~7, total = dataAt + len;
    SPT s = new SPT(); s.Length = (ushort)size; s.CdbLength = (byte)cdb.Length; s.SenseInfoLength = ${SENSE_LENGTH};
    s.DataIn = (byte)(dir == 2 ? 0 : dir == 1 ? 1 : 2); s.DataTransferLength = (uint)len; s.TimeOutValue = (uint)timeoutSec;
    s.DataBufferOffset = new UIntPtr((uint)(len > 0 ? dataAt : 0)); s.SenseInfoOffset = (uint)senseAt; s.Cdb = new byte[16]; Array.Copy(cdb, s.Cdb, cdb.Length);
    IntPtr p = Marshal.AllocHGlobal(total);
    try {
      for (int i = 0; i < total; i++) Marshal.WriteByte(p, i, 0);
      Marshal.StructureToPtr(s, p, false);
      if (dir == 2) Marshal.Copy(data, 0, new IntPtr(p.ToInt64() + dataAt), len);
      // Checked here, with nothing between this and the call.
      if (!Allowed(cdb, dir, len, data)) { Reason = "not a defined SCSI command"; return; }
      int r; Issued = true;
      IoctlOk = DeviceIoControl(H, 0x4D004, p, total, p, total, out r, IntPtr.Zero);
      if (!IoctlOk) { Win32Error = Marshal.GetLastWin32Error(); return; }
      SPT x = (SPT)Marshal.PtrToStructure(p, typeof(SPT));
      ScsiStatus = x.ScsiStatus;
      if (ScsiStatus != 0) { Sense = new byte[Math.Min((int)x.SenseInfoLength, ${SENSE_LENGTH})]; Marshal.Copy(new IntPtr(p.ToInt64() + senseAt), Sense, 0, Sense.Length); }
      if (dir == 1) { Data = new byte[(int)Math.Min((long)x.DataTransferLength, (long)len)]; Marshal.Copy(new IntPtr(p.ToInt64() + dataAt), Data, 0, Data.Length); }
    } finally { Marshal.FreeHGlobal(p); }
  }
}`;

// The helper script for one disk. change: the job may lock and take the disk offline.
export function scsiHelperScript({ disk, serial, size = null, change, folder = null, testOwnerSid = null }) {
  if (!Number.isSafeInteger(disk) || disk < 0 || disk > 4096) throw new RangeError('disk number');
  if (typeof serial !== 'string' || !SERIAL_RE.test(serial)) throw new RangeError('serial');
  if (testOwnerSid !== null && !/^S-1-[0-9-]+$/.test(testOwnerSid)) throw new RangeError('test owner SID');
  const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
  return `$ErrorActionPreference='Stop'
${PINNED_ADD_TYPE_PS}
Add-Type -TypeDefinition @'
${SCSI_JOB_CSHARP}
'@
Add-Type -TypeDefinition @'
${PREP_CSHARP}
'@
function Say($r) { [Console]::Out.WriteLine((ConvertTo-Json $r -Compress -Depth 5)); [Console]::Out.Flush() }
function Why($e) { $m = $e.Exception.InnerException.Message; if (-not $m) { $m = $e.Exception.Message }; $m }
${REFUSAL_PS}
# Right before SANITIZE and WRITE (16): the disk on the held handle is still this one (serial number, size, system disk). Returns why not, or ''.
function Test-Held {
  $o = @{}; $th = [FlashEraserSas]::Held
  try {
${heldDiskPs(disk, serial, { needLength: '$true' })}
    ''
  } catch { $_.Exception.Message }
}
$folderHandle = $null; $mutex = $null; $wasOffline = @{}; $boundSerial = $null; $boundLength = -1
try {
${folder === null ? '' : `  $folderHandle = [FePinned]::OpenFolderPinned([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(folder)}')), ${testOwnerSid === null ? '$null' : `'${testOwnerSid}'`})
`}${change ? `${eraseMutexPs(disk)}
  [FlashEraserSas]::KeepAwake()
` : ''}  [FlashEraserSas]::Open(${disk})
${change ? `  $o = @{}\n${size === null ? `  $ds = (Get-Disk -Number ${disk}).Size\n` : ''}${bindDiskPs(disk, serial, { size: size ?? '$ds', lengthOptional: true })}\n` : ''}  Say @{ ready = $true }
} catch {
  $m = Why $_
  [FlashEraserSas]::Close(); if ($mutex) { $mutex.Dispose() }; if ($folderHandle) { $folderHandle.Dispose() }
  Say @{ ready = $false; error = $m }; exit 1
}
while ($true) {
  $line = [Console]::In.ReadLine()
  if ($line -eq $null) { break }
  $p = $line.Split(' ')
  # Holds the at-work mark of a disk; nothing when an erase job at work has it.
  $claim = { param($n) try { $m = [Threading.Mutex]::new($false, "Global\\FlashEraserAtWork-$n"); $got = $false
    try { $got = $m.WaitOne(0) } catch [Threading.AbandonedMutexException] { $got = $true }
    if ($got) { return $m }; $m.Dispose() } catch { }; $null }
  $r = @{ ok = $false; error = 'unknown request' }
  try {
    if ($p[0] -eq 'scsi') {
      $data = $null; if ($p[5] -ne '-') { $data = [Convert]::FromBase64String($p[5]) }
      $cdb = [byte[]]@(for ($i = 0; $i -lt $p[1].Length; $i += 2) { [Convert]::ToByte($p[1].Substring($i, 2), 16) })
      $why = ''; if (@(0x48, 0x8A) -contains $cdb[0]) { $why = [string](Test-Held) }
      if ($why) { $r = @{ ok = $true; issued = $false; reason = $why } }
      else {
      [FlashEraserSas]::Send($cdb, [int]$p[2], [int]$p[3], $data, [int]$p[4])
      $r = @{ ok = $true; issued = [FlashEraserSas]::Issued; ioctlOk = [FlashEraserSas]::IoctlOk; win32 = [FlashEraserSas]::Win32Error
        status = [FlashEraserSas]::ScsiStatus; reason = [FlashEraserSas]::Reason
        sense = [Convert]::ToBase64String([FlashEraserSas]::Sense); data = [Convert]::ToBase64String([FlashEraserSas]::Data) }
      }
    } elseif ($p[0] -eq 'disks') {
      $ce = @(); $de = @(); $address = @{}; foreach ($w in @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue -ErrorVariable ce)) { $address[[int]$w.Index] = $w }
      $b = $address[${disk}]; $near = @{ ${disk} = $true }
      $sn = { param($w) ([string]$w.SerialNumber).Trim() }
      $at = { param($w) "$($w.SCSIPort):$($w.SCSIBus):$($w.SCSITargetId)" }
      # Twice, so that the other paths to another logical unit are found too.
      if ($b) { foreach ($pass in 1, 2) { foreach ($n in @($address.Keys)) { foreach ($m in @($near.Keys)) {
        $x = $address[$n]; $y = $address[$m]
        if ($y -and (((& $sn $x) -and (& $sn $x) -eq (& $sn $y)) -or (& $at $x) -eq (& $at $y))) { $near[$n] = $true } } } } }
      # A disk with an erase job at work is asked nothing unless the address or serial number points to this drive.
      $disks = @(foreach ($n in @($near.Keys | Sort-Object)) { Get-Disk -Number $n -ErrorAction SilentlyContinue -ErrorVariable +de })
      $ids = @{}; $serials = @{}
      foreach ($x in $disks) { if ($x.UniqueId) { $ids[[string]$x.UniqueId] = $true }; if ([int]$x.Number -eq ${disk} -and ([string]$x.SerialNumber).Trim()) { $serials[([string]$x.SerialNumber).Trim()] = $true } }
      # Windows can list a second path without its serial number: Get-Disk still shows the unique ID.
      $busy = @()
      $disks += @(foreach ($n in @($address.Keys | Sort-Object)) {
        if ($near[$n]) { continue }
        # Held while the disk is asked, so that a job starting on it waits until the question is answered.
        # One that a job holds is not asked. Without a serial number it may be a path to this drive.
        $mark = & $claim $n; if (-not $mark) { if (-not (& $sn $address[$n])) { $busy += $n }; continue }
        $fe = @(); try { $x = Get-Disk -Number $n -ErrorAction SilentlyContinue -ErrorVariable fe } finally { $mark.ReleaseMutex(); $mark.Dispose() }
        if (@($fe | Where-Object { [string]$_.CategoryInfo.Category -ne 'ObjectNotFound' }).Count) { $de += $fe }
        if ($x -and (($x.UniqueId -and $ids[[string]$x.UniqueId]) -or $serials[([string]$x.SerialNumber).Trim()])) { $x }
      })
      # Without the addresses there is nothing to choose from.
      if (-not $address.Count) { $disks = @(Get-Disk) }
      $me = $disks | Where-Object { [int]$_.Number -eq ${disk} }
      $list = @(foreach ($x in $disks) {
        $a = $address[[int]$x.Number]
        $mounted = @(Get-Partition -DiskNumber $x.Number -ErrorAction SilentlyContinue | ForEach-Object { @($_.AccessPaths) } | Where-Object { $_ })
        # The checks run for the disks that can be this drive: same serial number, unique ID or SCSI target.
        $why = ''
        if ($me -and [int]$x.Number -ne ${disk} -and ($address.Count -or ($x.UniqueId -and $x.UniqueId -eq $me.UniqueId) -or ($x.SerialNumber -and ([string]$x.SerialNumber).Trim() -eq ([string]$me.SerialNumber).Trim()) -or ($a -and $b -and $a.SCSIPort -eq $b.SCSIPort -and $a.SCSIBus -eq $b.SCSIBus -and $a.SCSITargetId -eq $b.SCSITargetId))) { $why = [string](Get-Refusal ([int]$x.Number)) }
        @{ number = [int]$x.Number; model = [string]$x.FriendlyName; serial = [string]$x.SerialNumber; uniqueId = [string]$x.UniqueId; size = [long]$x.Size
          system = $(if ($x.IsSystem -eq $true -or $x.IsBoot -eq $true) { $true } elseif ($x.IsSystem -is [bool] -and $x.IsBoot -is [bool]) { $false } else { $null }); mounted = @($mounted); refusal = $why
          unit = $(if ($a) { @{ target = "$($a.SCSIPort):$($a.SCSIBus):$($a.SCSITargetId)"; lun = [int]$a.SCSILogicalUnit } } else { $null }) }
      })
      # A disk that could not be read may be a path or a logical unit of this drive.
      $r = @{ ok = $true; disks = @($list); partial = [bool]($ce.Count + $de.Count); busy = [bool]$busy.Count; held = @($busy); refusal = [string](Get-Refusal ${disk}) }
    } elseif ($p[0] -eq 'me') {
      $x = Get-Disk -Number ${disk} -ErrorAction SilentlyContinue
      $r = @{ ok = $true; disk = $(if ($x) { @{ model = [string]$x.FriendlyName; serial = [string]$x.SerialNumber; uniqueId = [string]$x.UniqueId; size = [long]$x.Size } } else { $null }) }
    } elseif ($p[0] -eq 'state') {
      # A recorded number can be another drive's by now: one with an erase job at work is left out, which reads as unknown.
      $r = @{ ok = $true; disks = @(foreach ($n in $p[1].Split(',')) {
        $mark = $null; if ([int]$n -ne ${disk}) { $mark = & $claim ([int]$n); if (-not $mark) { continue } }
        try { $x = Get-Disk -Number ([int]$n) -ErrorAction SilentlyContinue } finally { if ($mark) { $mark.ReleaseMutex(); $mark.Dispose() } }
        if ($x) { @{ number = [int]$n; offline = [bool]$x.IsOffline; uniqueId = [string]$x.UniqueId } }
      }) }
    } elseif ($p[0] -eq 'offline') {
      $others = @(); foreach ($list in $p[1], $p[2]) { if ($list -ne '-') { $others += @($list.Split(',') | ForEach-Object { [int]$_ }) } }
      $lock = @()
      # A unit with a failed sanitize gives no data, so its partitions may not be readable. No other disk is excused.
      $failed = @(if ($p[3] -ne '-') { $p[3].Split(',') | ForEach-Object { [int]$_ } })
      $expected = { param($why, $n) $failed -contains $n -and $why -eq '${PARTITIONS_UNREAD}' }
      foreach ($n in $others) {
        $why = Get-Refusal $n
        if ($why -and -not (& $expected $why $n)) { throw "disk $n, another path or logical unit of this drive: $why" }
        $lock += @($script:vols)
      }
      # Last, so that the refusal is that of this disk.
      $why = Get-Refusal ${disk}
      if ($why -and -not (& $expected $why ${disk})) { throw $why }
      $lock = @(@($script:vols) + $lock | Where-Object { $_ } | Select-Object -Unique)
      [FlashEraserPrep]::UnlockAll()
      # The helper lets go of its own handle while it looks for other users.
      [FlashEraserSas]::Close()
      try { $err = [FlashEraserPrep]::LockAll([string[]]$lock, 20, [int[]](@(${disk}) + $others)) } catch { $err = "$_" }
      if ($err) { try { [FlashEraserSas]::Open(${disk}) } catch { }; throw "lock failed: $err" }
      try {
        [FlashEraserPrep]::DismountAll()
        $numbers = @(${disk}) + $others
        foreach ($n in $numbers) {
          if (-not $wasOffline.ContainsKey($n)) { $wasOffline[$n] = [bool](Get-Disk -Number $n).IsOffline }
          [FlashEraserPrep]::SetOffline($n, $true)
        }
        foreach ($n in $numbers) { [FlashEraserPrep]::SoleUse($n) }
        [FlashEraserSas]::Open(${disk})
      } catch {
        foreach ($n in @($wasOffline.Keys)) { if (-not $wasOffline[$n]) { try { [FlashEraserPrep]::SetOffline($n, $false) } catch { } } }
        [FlashEraserPrep]::UnlockAll(); try { [FlashEraserSas]::Open(${disk}) } catch { }; throw
      }
      $r = @{ ok = $true; took = @($wasOffline.Keys | Where-Object { -not $wasOffline[$_] } | Sort-Object) }
    } elseif ($p[0] -eq 'online') {
      [FlashEraserSas]::Update()
      # A disk that was offline before this job stays offline.
      foreach ($n in @($wasOffline.Keys)) { if (-not $wasOffline[$n]) { [FlashEraserPrep]::SetOffline($n, $false) } }
      # Disks an earlier job took offline; the caller has matched each to this drive.
      if ($p[1] -ne '-') { foreach ($n in $p[1].Split(',')) { [FlashEraserPrep]::SetOffline([int]$n, $false) } }
      $wasOffline = @{}; [FlashEraserPrep]::UnlockAll()
      $r = @{ ok = $true }
    } elseif ($p[0] -eq 'probe') {
      $held = [FlashEraserSas]::Swap([int]$p[1])
      try {
        $replies = @(foreach ($c in ${probeRows()}) {
          [FlashEraserSas]::Send($c.cdb, $c.dir, $c.len, $null, $c.seconds)
          @{ ok = $true; issued = [FlashEraserSas]::Issued; ioctlOk = [FlashEraserSas]::IoctlOk; win32 = [FlashEraserSas]::Win32Error
            status = [FlashEraserSas]::ScsiStatus; reason = [FlashEraserSas]::Reason
            sense = [Convert]::ToBase64String([FlashEraserSas]::Sense); data = [Convert]::ToBase64String([FlashEraserSas]::Data) }
        })
      } finally { [FlashEraserSas]::Restore($held) }
      $r = @{ ok = $true; replies = $replies }
    } elseif ($p[0] -eq 'end') {
      Say @{ ok = $true }
      break
    }
  } catch { $r = @{ ok = $false; error = (Why $_) } }
  Say $r
}
[FlashEraserSas]::Close(); [FlashEraserPrep]::UnlockAll()
if ($mutex) { $mutex.ReleaseMutex(); $mutex.Dispose() }; if ($folderHandle) { $folderHandle.Dispose() }`;
}

export class HelperGone extends Error {}

// Starts the helper and waits for it to hold the drive. Returns { gone(), request(line, ms), close() }.
export async function openWindowsScsiHelper(script, { spawnFn = spawn, writeScript = writeScriptFile, removeScript = removeScriptFile, launchArgs = scriptLaunchArgs, startMs = 120000 } = {}) {
  const written = writeScript(script);
  let child;
  // The helper outlives Node and ends when its input closes, so a command in the middle of running is not cut off.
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
  // Each request has its own time limit; the job as a whole has none.
  const answer = (ms) => new Promise((resolve, reject) => {
    const t = setTimeout(() => { lose('the helper did not answer in time'); child.stdin.end(); }, ms);
    waiting = { resolve: (r) => { clearTimeout(t); resolve(r); }, reject: (e) => { clearTimeout(t); reject(e); } };
  });
  const request = async (line, ms = 180000) => {
    if (gone) throw new HelperGone('the helper stopped');
    const p = answer(ms);
    child.stdin.write(`${line}\n`);
    return p;
  };
  const info = await answer(startMs);
  if (!info.ready) { child.stdin.end(); throw new Error(info.error || 'the helper could not open the disk'); }
  return {
    gone: () => gone,
    request,
    async close() {
      if (gone) return;
      try { await request('end'); } catch { /* already gone */ }
      child.stdin.end();
    },
  };
}

// Creates the record folder, for Administrators and SYSTEM only. An existing one must be a plain folder; who may open
// it is checked by the helper through the folder's handle.
export function ensureRecordFolder(dir = RECORD_DIR, { top = APP_ROOT, create = createProtectedDir } = {}) {
  ensureDir(path.dirname(dir), top);
  if (!existsSync(dir)) create(dir, ADMIN_ONLY_SDDL);
  else ensureDir(dir, top);
}

const list = (v) => (Array.isArray(v) ? v : v ? [v] : []);
const unreadable = (d) => d.refusal === PARTITIONS_UNREAD;
// Why a disk of this drive counts as in use. A second path to this disk is not a user of it: its volumes are locked
// and dismounted with this disk's. Another logical unit with a drive letter or folder is in use.
const refusedFor = (d) => [...(d.system ? ['it is the system or boot disk'] : d.system === null ? ['Windows does not say whether it is the system or boot disk'] : []), ...(d.refusal && !unreadable(d) ? [d.refusal] : [])];
const mountedAt = (d) => list(d.mounted).filter((m) => !m.startsWith('\\\\?\\')).map((m) => `a volume is mounted at ${m}`);

// What Windows knows about the disk `number`, as the job wants it.
export function hostFacts({ disks, refusal, partial = false, busy = false, held = [] }, number, designator) {
  const all = list(disks);
  const me = all.find((d) => d.number === number);
  if (!me) return { system: null, inUse: ['the disk is no longer listed by Windows'], paths: [], otherUnits: [], unitsKnown: false, duplicates: [] };
  // Windows reports a disk's NAA or EUI designator as its UniqueId.
  const hex = designator ? norm(designator.slice(designator.indexOf('.') + 1)) : '';
  const lost = unreadable({ refusal });
  const out = { system: me.system, inUse: refusal && !lost ? [refusal] : [], partitionsUnread: lost, paths: [], otherUnits: [], unitsKnown: !partial && all.every((d) => Boolean(d.unit)), duplicates: [] };
  const others = all.filter((d) => d !== me);
  const paths = others.filter((d) => hex && norm(d.uniqueId) === hex);
  for (const d of paths) {
    out.paths.push({ name: `disk ${d.number}`, designator, inUse: refusedFor(d), partitionsUnread: unreadable(d), number: d.number });
    if (d.system) out.system = true;
    else if (d.system === null && out.system === false) out.system = null;
  }
  // Other logical units: the same target, by any path to this unit, under another unit number; and every path to those.
  const seenAt = [me, ...paths].map((d) => d.unit).filter(Boolean);
  const units = others.filter((d) => !paths.includes(d) && d.unit && seenAt.some((u) => u.target === d.unit.target && u.lun !== d.unit.lun));
  units.push(...others.filter((d) => !paths.includes(d) && !units.includes(d) && norm(d.uniqueId) && units.some((u) => norm(u.uniqueId) === norm(d.uniqueId))));
  for (const d of units) out.otherUnits.push({ name: `disk ${d.number}`, id: d.uniqueId || null, inUse: [...refusedFor(d), ...mountedAt(d)], partitionsUnread: unreadable(d), number: d.number });
  for (const d of others) {
    if (paths.includes(d) || units.includes(d)) continue;
    const sameId = norm(me.uniqueId) && norm(d.uniqueId) === norm(me.uniqueId);
    if (!sameId && !(norm(me.serial) && norm(d.serial) === norm(me.serial))) continue;
    // Its own unique ID and no address to compare: perhaps another unit of this drive, which is not known.
    if (!sameId && norm(me.uniqueId) && norm(d.uniqueId) && (!me.unit || !d.unit)) out.unitsKnown = false;
    else out.duplicates.push(`disk ${d.number}`);
  }
  // unitsBusy: a disk was left unasked only because another job holds it.
  if (busy) Object.assign(out, { unitsBusy: true, heldDisks: list(held) });
  return out;
}

export function windowsSystem({
  spawnFn, writeScript, removeScript, launchArgs, recordDir = RECORD_DIR, records = null, createFolder = createProtectedDir,
  wait = null, now = null, serial = null, size = null,
} = {}) {
  async function open(devicePath, { change }) {
    const m = /^\\\\\.\\PhysicalDrive(\d{1,4})$/.exec(devicePath);
    if (!m) throw new Error(`${devicePath} is not a disk path (\\\\.\\PhysicalDriveN)`);
    const disk = Number(m[1]);
    if (change && !records) ensureRecordFolder(recordDir, { create: createFolder });
    // A job that can write holds the folder through the helper: a missing or replaced one refuses the job. An
    // inspection that found no folder has no records, whatever appears there later.
    const folder = !records && (change || existsSync(recordDir)) ? recordDir : null;
    const stored = records ?? (folder ? fileRecords({ dir: recordDir, prepare: (dir) => ensureRecordFolder(dir, { create: createFolder }) }) : async () => []);
    // Identity is checked by the job over the handle.
    const helper = await openWindowsScsiHelper(scsiHelperScript({ disk, serial: serial || `disk-${disk}`, size, change, folder }), { spawnFn, writeScript, removeScript, launchArgs });
    let goneWhy = null;
    let designator = null;
    // The disks this job took offline, besides its own.
    let held = [];
    const ask = async (line, ms) => {
      const r = await helper.request(line, ms);
      if (!r.ok) throw new Error(r.error);
      return r;
    };
    const facts = async () => hostFacts(await ask('disks'), disk, designator);

    // The helper's answer about one command, as the flow takes it.
    function replyOf(r, command) {
      const none = { status: null, sense: null, data: null };
      if (!r.ok) return { issued: true, ok: false, ...none, os: { system: r.error } };
      if (!r.issued) return { issued: false, ok: false, ...none, os: { system: r.reason } };
      if (!r.ioctlOk) return { issued: true, ok: false, ...none, os: { win32Error: r.win32 } };
      const sense = Buffer.from(r.sense ?? '', 'base64');
      const data = Buffer.from(r.data ?? '', 'base64');
      return { issued: true, ok: true, status: r.status, sense: sense.length ? sense : null, data: command.direction === 'from-dev' ? data : null, os: {} };
    }

    async function send(command) {
      if (!definedCommand(command)) throw new Error('not a defined SCSI command; nothing was sent');
      const none = { status: null, sense: null, data: null };
      // A helper that was already gone got nothing; one lost after the request leaves the command without an answer.
      if (helper.gone()) return { issued: false, ok: false, ...none, os: { system: 'the helper had stopped' } };
      const line = `scsi ${command.cdb.toString('hex')} ${DIR[command.direction]} ${command.dataLength} ${command.timeoutSeconds} ${command.dataOut ? command.dataOut.toString('base64') : '-'}`;
      let r;
      try { r = await helper.request(line, command.timeoutSeconds * 1000 + 120000); }
      catch (e) { return { issued: true, ok: false, ...none, os: { system: e.message } }; }
      if (r.ok && r.issued && !r.ioctlOk && GONE.has(r.win32)) goneWhy = `Windows reports the device gone, error ${r.win32}`;
      const reply = replyOf(r, command);
      // The designator tells the other paths to this disk apart from other disks.
      if (command.name === 'vpd-device-id' && reply.status === 0) designator = decodeVpdDeviceId(reply.data);
      return reply;
    }

    const session = {
      send,
      gone: () => goneWhy ?? (helper.gone() ? 'the Windows helper stopped' : null),
      async readNow() {
        const me = (await ask('me')).disk;
        if (!me) return { model: null, serial: null, uniqueId: null, size: null, path: null };
        const text = (v) => String(v ?? '').trim() || null;
        return { model: text(me.model), serial: text(me.serial), uniqueId: text(me.uniqueId), size: Number(me.size) || 0, path: devicePath };
      },
      host: facts,
      async takeOffline({ units = false, failed = false, failedUnits = [] } = {}) {
        const raw = await ask('disks');
        const { paths, otherUnits } = hostFacts(raw, disk, designator);
        const numbers = (disks) => disks.map((d) => d.number).join(',') || '-';
        const reached = units ? otherUnits : [];
        const excused = [...(failed ? [{ number: disk }, ...paths] : []), ...reached.filter((u) => failedUnits.includes(u.name))];
        const { took } = await ask(`offline ${numbers(paths)} ${numbers(reached)} ${numbers(excused)}`);
        held = [...paths, ...reached].map((d) => d.number);
        const idOf = (n) => list(raw.disks).find((d) => d.number === n)?.uniqueId ?? null;
        return list(took).map((n) => ({ name: `disk ${n}`, id: idOf(n) }));
      },
      async diskStates(taken = []) {
        if (helper.gone()) return null;
        const recorded = new Map(taken.map((t) => [Number(/^disk (\d+)$/.exec(t.name)?.[1]), t.id]).filter(([n]) => Number.isInteger(n)));
        const numbers = [...new Set([disk, ...held, ...recorded.keys()])];
        const read = list((await ask(`state ${numbers.join(',')}`)).disks);
        return numbers.map((n) => {
          const d = read.find((x) => x.number === n);
          const same = d && (!recorded.get(n) || norm(recorded.get(n)) === norm(d.uniqueId));
          return { name: `disk ${n}`, offline: same ? d.offline === true : null };
        });
      },
      // A recorded disk is brought back only while its number and unique ID are still a disk of this drive.
      async bringOnline(taken = []) {
        let numbers = [];
        if (taken.length) {
          const raw = await ask('disks');
          const { paths, otherUnits } = hostFacts(raw, disk, designator);
          const mine = [disk, ...paths.map((p) => p.number), ...otherUnits.map((u) => u.number)];
          numbers = list(raw.disks).filter((d) => mine.includes(d.number) && taken.some((t) => t.name === `disk ${d.number}` && norm(t.id) === norm(d.uniqueId))).map((d) => d.number);
        }
        await ask(`online ${numbers.join(',') || '-'}`);
      },
      async unitState(name) {
        const { replies } = await ask(`probe ${Number(/^disk (\d+)$/.exec(name)?.[1])}`);
        const [requestSense, testUnitReady] = list(replies).map((r, i) => replyOf(r, scsiCommand(PROBE[i])));
        return { requestSense, testUnitReady };
      },
      record: stored,
      close: () => helper.close(),
    };
    if (wait) session.wait = wait;
    if (now) session.now = now;
    return session;
  }
  return { platform: 'win32', open };
}

// One action on a SAS drive: { action: 'inspect' | 'erase' | 'settle', expected (erase-confirm.js),
// method, jobId, onLive, shouldStop, deps }.
export function runScsi({ deps = {}, ...request } = {}) {
  return runScsiJob(windowsSystem({ ...deps, serial: request.expected?.serial || request.expected?.uniqueId || null, size: request.expected?.size ?? null }), request);
}
