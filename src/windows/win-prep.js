// Windows target preparation: lock every volume on the disk, dismount, take the disk offline.
// Read nothing, write no data. Needs an administrator. Two callers: tools/prep-disk.mjs (dry run
// by default) and POST /api/drive/action in server.js for the check, offline and online actions
// (administrator session, the session key and the per-disk lease first).
//
// Order (all or nothing):
//   1. Re-read the disk in the same process: serial (or UniqueId, for disks with no serial
//      such as VHDs) must match, and it must not be the
//      system, boot or page-file disk, clustered, a Storage Spaces pool member or a dynamic disk.
//   2. Open every volume by its \\?\Volume{GUID} path (covers partitions with no letter) and
//      FSCTL_LOCK_VOLUME it, trying for about 10 s. If any lock fails, unlock and close all,
//      change nothing, report what refused. A lock only succeeds when no other handle is
//      open on the volume, so it doubles as the "is anything using it" test.
//      The disk itself has users without a volume: a virtual PC with a raw disk, any program that opened
//      \\.\PhysicalDriveN. With the volumes locked the disk is opened once for this program alone, which Windows refuses
//      while somebody else has it open for reading or writing. Hyper-V and WSL take a disk below that level. Windows gives
//      their virtual PC the right to the disk instead, and that entry in the disk's access list is what is looked for.
//   3. FSCTL_DISMOUNT_VOLUME each locked volume (never dismount without the lock: a forced
//      dismount invalidates other programs' open files).
//   4. IOCTL_DISK_SET_DISK_ATTRIBUTES, DISK_ATTRIBUTE_OFFLINE, Persist = FALSE, so a reboot
//      always brings the disk back online (Microsoft Learn, SET_DISK_ATTRIBUTES, 2026-11-21).
//      If this fails, the volumes are unlocked again and the disk stays online.
// Locks end when the process exits; only the offline state lasts. The future executor must
// run these steps and the erase command in one process, holding the locks throughout.
//
// Codes: FSCTL_LOCK_VOLUME 0x90018, FSCTL_UNLOCK_VOLUME 0x9001C, FSCTL_DISMOUNT_VOLUME 0x90020,
// IOCTL_DISK_SET_DISK_ATTRIBUTES 0x7C0F4 (winioctl.h CTL_CODE values).

import { PARTITIONS_UNREAD } from '../erase/erase-notes.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { windowsPowershellPath } from '../drives/devices.js';
import { nameHolders, heldByText } from './win-holders.js';
import { runNativeProbe } from '../drives/native-probe.js';
const run = promisify(execFile);

export const ACTIONS = Object.freeze(['check', 'prepare', 'online']);
export const STEPS = Object.freeze({
  check: ['Re-read the disk: serial, system/boot/page file, cluster, pool', 'Lock every volume (proves nothing else has it open)', 'Unlock again; nothing changed'],
  prepare: ['Re-read the disk: serial, system/boot/page file, cluster, pool', 'Lock every volume (all or nothing)', 'Dismount every locked volume', 'Take the disk offline until reboot (Persist = FALSE)'],
  online: ['Re-read the disk: serial', 'Bring the disk back online (Persist = FALSE)'],
});

const CSHARP = String.raw`
using System; using System.Collections.Generic; using System.ComponentModel; using System.Runtime.InteropServices; using System.Security.AccessControl; using System.Threading; using Microsoft.Win32.SafeHandles;
public static class FlashEraserPrep {
  [DllImport("advapi32.dll", SetLastError=true)]
  static extern bool GetKernelObjectSecurity(SafeFileHandle h, uint what, byte[] sd, int len, out int need);
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);
  static SafeFileHandle Open(string p) {
    SafeFileHandle h = CreateFileW(p, 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
    return h;
  }
  static void Io(SafeFileHandle h, uint code, byte[] inBuf) {
    int ret; if (!DeviceIoControl(h, code, inBuf, inBuf == null ? 0 : inBuf.Length, null, 0, out ret, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
  }
  public static List<SafeFileHandle> Locked = new List<SafeFileHandle>();
  // Volume paths come without the trailing backslash (\\?\Volume{GUID}).
  // Windows services (link tracking) let go of a volume a few seconds after the first lock request, so keep trying for about 10 s.
  // disks: nobody else may have these open; this program must not hold them itself.
  public static string LockAll(string[] volumes, int tries, params int[] disks) {
    foreach (string v in volumes) {
      SafeFileHandle h; try { h = Open(v); } catch (Exception e) { UnlockAll(); return v + ": open failed: " + e.Message; }
      string err = null;
      for (int i = 0; i < tries; i++) { try { Io(h, 0x90018, null); err = null; break; } catch (Exception e) { err = e.Message; Thread.Sleep(500); } }
      if (err != null) { h.Dispose(); UnlockAll(); return v + ": lock refused (in use): " + err; }
      Locked.Add(h);
    }
    foreach (int d in disks) { string who = OpenElsewhere(d, tries); if (who != null) { UnlockAll(); return who; } }
    return null;
  }
  // Opens the disk with no sharing and closes it again. ERROR_SHARING_VIOLATION (32): somebody has it open. Programs that
  // only look at a disk let go within moments, so a user has to stay for all tries, half a second apart.
  static string OpenElsewhere(int disk, int tries) {
    string p = "\\\\.\\PhysicalDrive" + disk;
    for (int i = 0; ; i++) {
      using (SafeFileHandle h = CreateFileW(p, 0xC0000000u, 0, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
        int e = Marshal.GetLastWin32Error();
        if (!h.IsInvalid) return null;
        if (e != 32) return p + ": whether another program has the disk open could not be checked: " + new Win32Exception(e).Message;
      }
      if (i + 1 >= tries) return p + ": lock refused (in use): another program has the disk open";
      Thread.Sleep(500);
    }
  }
  // Once more when the disk is offline, right before this program opens it to write.
  public static void SoleUse(int disk) { string who = OpenElsewhere(disk, 4); if (who != null) throw new InvalidOperationException(who); }
  // sd: a security descriptor as Windows returns it. Every virtual PC has an account S-1-5-83-1-...; Hyper-V and WSL enter it
  // in the access list of a disk they hand over, and take it out when they give the disk back.
  public static bool GivenToVirtualPc(byte[] sd) {
    RawAcl acl = new RawSecurityDescriptor(sd, 0).DiscretionaryAcl;
    if (acl == null) throw new ArgumentException("the disk has no access list");
    foreach (GenericAce a in acl) { KnownAce k = a as KnownAce; if (k != null && k.SecurityIdentifier.Value.StartsWith("S-1-5-83-", StringComparison.Ordinal)) return true; }
    return false;
  }
  public static string VirtualPc(int disk) { using (SafeFileHandle h = HoldRead(disk)) return VirtualPc(h, disk); }
  // Why the disk on this handle is refused, or "".
  public static string VirtualPc(SafeFileHandle h, int disk) {
    byte[] sd = new byte[65536]; int need;
    if (!GetKernelObjectSecurity(h, 4, sd, sd.Length, out need)) throw new Win32Exception(Marshal.GetLastWin32Error()); // DACL_SECURITY_INFORMATION
    return GivenToVirtualPc(sd) ? "a virtual PC (WSL or Hyper-V) has this disk. For WSL run: wsl --unmount \\\\.\\PHYSICALDRIVE" + disk + ". In Hyper-V remove the disk from the virtual PC. Then refresh. If no virtual PC uses it any more, restart the PC." : "";
  }
  public static void UnlockAll() { foreach (SafeFileHandle h in Locked) { try { Io(h, 0x9001C, null); } catch { } h.Dispose(); } Locked.Clear(); }
  public static void DismountAll() { foreach (SafeFileHandle h in Locked) Io(h, 0x90020, null); }
  // The disk on a handle the caller keeps, and what the drive on that handle says about itself.
  public static SafeFileHandle Hold(int disk) { return Open("\\\\.\\PhysicalDrive" + disk); }
  // GENERIC_READ: enough for IOCTL_DISK_GET_DRIVE_LAYOUT_EX (FILE_ANY_ACCESS, winioctl.h).
  public static SafeFileHandle HoldRead(int disk) { SafeFileHandle h = CreateFileW("\\\\.\\PhysicalDrive" + disk, 0x80000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero); if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error()); return h; }
  // STORAGE_DEVICE_DESCRIPTOR (winioctl.h, SDK 10.0.26100): SerialNumberOffset is the ULONG at byte 24; the string is
  // zero-terminated ASCII. 0 or FFFFFFFFh: the drive gives no serial number. n is the number of bytes returned.
  public static string ParseSerial(byte[] d, int n) {
    if (d == null || n < 36 || n > d.Length) throw new ArgumentException("short device descriptor");
    uint at = BitConverter.ToUInt32(d, 24);
    if (at == 0 || at == 0xFFFFFFFFu) return "";
    if (at < 36 || at >= n) throw new ArgumentException("serial number offset outside the device descriptor");
    int end = (int)at; while (end < n && d[end] != 0) end++;
    return System.Text.Encoding.ASCII.GetString(d, (int)at, end - (int)at).Trim();
  }
  // IOCTL_STORAGE_QUERY_PROPERTY with STORAGE_PROPERTY_QUERY { StorageDeviceProperty, PropertyStandardQuery } (12 bytes).
  public static string Serial(SafeFileHandle h) {
    byte[] o = new byte[1024]; int ret;
    if (!DeviceIoControl(h, 0x2D1400, new byte[12], 12, o, o.Length, out ret, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
    return ParseSerial(o, ret);
  }
  // IOCTL_DISK_GET_LENGTH_INFO: one LARGE_INTEGER, the size of the disk in bytes.
  public static long Length(SafeFileHandle h) {
    byte[] o = new byte[8]; int ret;
    if (!DeviceIoControl(h, 0x7405C, null, 0, o, 8, out ret, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
    if (ret != 8) throw new ArgumentException("short length reply");
    return BitConverter.ToInt64(o, 0);
  }
  // IOCTL_DISK_GET_DRIVE_LAYOUT_EX (read only). Returns why a disk with this layout is refused, or "".
  // winioctl.h (SDK 10.0.26100): DRIVE_LAYOUT_INFORMATION_EX is PartitionStyle (0 MBR, 1 GPT, 2 RAW), PartitionCount,
  // the MBR/GPT union (40 bytes), then 144-byte PARTITION_INFORMATION_EX entries from byte 48; the MBR PartitionType byte
  // and the GPT PartitionType GUID are both at byte 32 of an entry.
  public static string ParseLayout(byte[] d, int n) {
    if (d == null || n < 8 || n > d.Length) throw new ArgumentException("short drive layout");
    uint style = BitConverter.ToUInt32(d, 0), count = BitConverter.ToUInt32(d, 4);
    if (style == 2) return "";
    if (style > 2 || (count > 0 && (n < 48 || count > (uint)((n - 48) / 144)))) throw new ArgumentException("malformed drive layout");
    string dynamic = "dynamic disk: part of a volume that can span other disks. If its data is not needed, delete its volumes and convert it to basic in Disk Management, then refresh.";
    for (int i = 0; i < count; i++) {
      int at = 48 + i * 144 + 32;
      if (style == 0) { if (d[at] == 0x42) return dynamic; continue; }
      byte[] g = new byte[16]; Array.Copy(d, at, g, 0, 16); string type = new Guid(g).ToString("D");
      if (type == "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3" || type == "af9b60a0-1431-4f62-bc68-3311714a69ad") return dynamic;
      if (type == "e75caf8f-f680-4cee-afa3-b001e56efc2d") return "Storage Spaces pool member. If its data is not needed, remove the disk from its pool in Storage Spaces (a disk left over from a pool that is gone: run Reset-PhysicalDisk on it in PowerShell), then refresh.";
    }
    return "";
  }
  public static string LayoutRefusal(SafeFileHandle h) {
    byte[] o = new byte[48 + 144 * 256]; int ret;
    if (!DeviceIoControl(h, 0x70050, null, 0, o, o.Length, out ret, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
    return ParseLayout(o, ret);
  }
  public static void SetOffline(int disk, bool offline) {
    byte[] b = new byte[40];                       // SET_DISK_ATTRIBUTES
    BitConverter.GetBytes(40).CopyTo(b, 0);        // Version = sizeof
    b[4] = 0;                                      // Persist = FALSE
    BitConverter.GetBytes(offline ? 1L : 0L).CopyTo(b, 8);  // Attributes
    BitConverter.GetBytes(1L).CopyTo(b, 16);       // AttributesMask = DISK_ATTRIBUTE_OFFLINE
    using (SafeFileHandle h = Open("\\\\.\\PhysicalDrive" + disk)) Io(h, 0x7C0F4, b);
  }
}`;

export const SERIAL_RE = /^[\x20-\x7e]{1,200}$/;
export { CSHARP as PREP_CSHARP };

const utf8Ps = (s) => `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${Buffer.from(s, 'utf8').toString('base64')}'))`;
// IsSystem and IsBoot must both be read as false: a value Windows leaves empty is not "no".
export const notSystemPs = (v) => `    if (-not (${v}.IsSystem -is [bool] -and ${v}.IsBoot -is [bool])) { throw 'refusing: Windows does not say whether this is the system or boot disk. Restart the PC, then refresh.' }
    if (${v}.IsSystem -or ${v}.IsBoot) { throw 'refusing: system or boot disk' }`;

// How a drive on a handle is told apart. A USB bridge, SATA driver or RAID stack may word the serial number of the
// descriptor differently from Get-Disk, so the two are not compared: Get-Disk must show the confirmed serial (or
// UniqueId) before the first handle is opened and again after it is read, and what that handle reports is recorded.
// Every later handle must report the same, with Get-Disk read again beside it.
const wantedPs = (serial) => {
  const want = String(serial).replace(/[\s._]/g, '').toUpperCase();
  if (!want) throw new RangeError('serial');
  return `  $gn = { param($s) ([string]$s) -replace '[\\s._]', '' }
  $gw = ${utf8Ps(want)}
  $mine = { param($g) (& $gn $g.SerialNumber).ToUpperInvariant() -eq $gw -or (& $gn $g.UniqueId).ToUpperInvariant() -eq $gw }`;
};
const UNREAD = '$m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $o.identityChanged = $true; throw "refusing: serial number or size not read on the open handle ($m); nothing was sent"';
// $hl stays $null when only the length cannot be read and lengthOptional is set.
const readHandlePs = (h, lengthOptional = false) => `  try { $hs = (& $gn ([FlashEraserPrep]::Serial(${h}))).ToUpperInvariant() }
  catch { ${UNREAD} }
  $hl = $null; try { $hl = [long][FlashEraserPrep]::Length(${h}) } catch { ${lengthOptional ? '' : UNREAD} }`;

// PowerShell: records $boundSerial and $boundLength for this disk. size: the confirmed size in bytes, a number or a
// PowerShell variable. Expects $o. Needs FlashEraserPrep.
// lengthOptional (recovery helpers): a length that cannot be read, or a size Windows does not report, does not stop the
// binding; heldDiskPs still requires both before a write or an erase.
export function bindDiskPs(diskNumber, serial, { size = '$d.Size', lengthOptional = false } = {}) {
  if (!Number.isSafeInteger(size) && !/^\$[A-Za-z.]+$/.test(size)) throw new RangeError('size');
  return `${wantedPs(serial)}
  if (-not (& $mine (Get-Disk -Number ${diskNumber}))) { $o.identityChanged = $true; throw 'refusing: disk identity changed before the handle was opened' }
  $bh = [FlashEraserPrep]::Hold(${diskNumber})
  try {
${readHandlePs('$bh', lengthOptional)}
    if (-not (& $mine (Get-Disk -Number ${diskNumber}))) { $o.identityChanged = $true; throw 'refusing: disk identity changed while the handle was opened' }
  } finally { $bh.Dispose() }
  if (${lengthOptional ? `$null -ne $hl -and [long]${size} -gt 0 -and ` : ''}$hl -ne [long]${size}) { $o.identityChanged = $true; throw 'refusing: the size on the open handle is not the confirmed size; nothing was sent' }
  $boundSerial = $hs; $boundLength = ${lengthOptional ? `$(if ([long]${size} -gt 0) { [long]${size} } else { -1 })` : '$hl'}`;
}

// PowerShell for right before a command or a write: the drive on the open handle $th must still be the bound one.
// Get-Disk for the same number must still show the confirmed serial (or UniqueId) and system and boot flags read as false.
// Expects $o and the variables of bindDiskPs.
// needLength (a PowerShell expression): false only for a recovery command, which may run without a length.
export function heldDiskPs(diskNumber, serial, { needLength = null } = {}) {
  return `${wantedPs(serial)}
${readHandlePs('$th', needLength !== null)}
  $gd = Get-Disk -Number ${diskNumber}
  if (-not (& $mine $gd)) { $o.identityChanged = $true; throw 'refusing: disk identity changed before the send' }
  if ($hs -ne $boundSerial) { $o.identityChanged = $true; throw 'refusing: the open handle reports another serial number; nothing was sent' }
${needLength === null ? '' : `  if (${needLength}) {
    if ($boundLength -lt 0) { throw 'refusing: Windows reports no size for this disk; nothing was sent. Reconnect the drive or restart the PC, then try again.' }
    if ($null -eq $hl) { $o.identityChanged = $true; throw 'refusing: serial number or size not read on the open handle; nothing was sent' }
  }
  if ($null -ne $hl -and $boundLength -ge 0 -and `}${needLength === null ? '  if (' : ''}$hl -ne $boundLength) { $o.identityChanged = $true; throw 'refusing: the size on the open handle is not the confirmed size; nothing was sent' }
${notSystemPs('$gd')}
${virtualPcPs(`$th, ${diskNumber}`)}`;
}

// expected (erase-confirm.js): the model and size that were shown; each one given must be what Get-Disk reports now.
const shownPs = (expected) => {
  const model = typeof expected?.model === 'string' ? expected.model.trim() : '', size = expected?.size ?? null;
  if (size !== null && !Number.isSafeInteger(size)) throw new RangeError('expected size');
  return (model ? `  if (([string]$d.FriendlyName).Trim() -ne ${utf8Ps(model)}) { throw "identity mismatch: disk reports model '$($d.FriendlyName)', not the confirmed one" }
` : '') + (size !== null ? `  if ($null -eq $d.Size -or [long]$d.Size -ne ${size}) { throw "identity mismatch: disk reports size '$($d.Size)', not the confirmed ${size} bytes" }
` : '');
};
export const identityPs = (diskNumber, serialB64, { ownDiskOnly = false, expected = null } = {}) => `  $norm = { param($s) ([string]$s) -replace '[\\s._]', '' }
  $d = Get-Disk -Number ${diskNumber}
  $want = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${serialB64}'))
  $w = (& $norm $want).ToUpperInvariant()
  if (-not $w -or ((& $norm $d.SerialNumber).ToUpperInvariant() -ne $w -and (& $norm $d.UniqueId).ToUpperInvariant() -ne $w)) { throw "identity mismatch: disk reports serial '$($d.SerialNumber)' UniqueId '$($d.UniqueId)'" }
${ownDiskOnly ? '' : `  $allDisks = @(Get-Disk)
  foreach ($key in @($d.SerialNumber, $d.UniqueId)) {
    $k = (& $norm $key).ToUpperInvariant(); if (-not $k) { continue }
    $hits = @($allDisks | Where-Object { ((& $norm $_.SerialNumber).ToUpperInvariant() -eq $k) -or ((& $norm $_.UniqueId).ToUpperInvariant() -eq $k) })
    if ($hits.Count -ne 1 -or $hits[0].Number -ne ${diskNumber}) { throw 'refusing: serial or UniqueId is reported by more than one disk' }
  }
`}${shownPs(expected)}  $o.model = $d.FriendlyName; $o.busType = [string]$d.BusType; $o.size = $d.Size; $o.wasOffline = $d.IsOffline`;
export { PARTITIONS_UNREAD };
// PowerShell: refuses when a virtual PC has the disk, or when that cannot be read. which: a disk number, or an open handle and the number.
const virtualPcPs = (which) => `    $vm = ''; try { $vm = [FlashEraserPrep]::VirtualPc(${which}) }
    catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; throw "refusing: whether a virtual PC uses this disk could not be read ($m). Restart the PC, then refresh." }
    if ($vm) { throw "refusing: $vm" }`;
// Refuses system/boot, clustered, pool member and page-file disks and disks a virtual PC has. Sets $vols (volume GUID paths).
export const refusalPs = diskNumber => `${notSystemPs('$d')}
${virtualPcPs(diskNumber)}
    if (-not ($d.IsClustered -is [bool] -and $d.IsHighlyAvailable -is [bool])) { throw 'refusing: Windows does not say whether this is a clustered disk. Restart the PC, then refresh.' }
    if ($d.IsClustered -or $d.IsHighlyAvailable) { throw 'refusing: clustered disk. Remove the disk from the cluster in Failover Cluster Manager, then refresh.' }
    # The partition types, read from the disk itself: Windows may list no partitions for a dynamic or pooled disk.
    $why = ''; $lt = $null; $noLayout = $false
    try { $lt = [FlashEraserPrep]::HoldRead(${diskNumber}); $why = [FlashEraserPrep]::LayoutRefusal($lt) }
    catch { $noLayout = [string]$d.PartitionStyle -ne 'RAW' }
    finally { if ($lt) { $lt.Dispose() } }
    if ($why) { throw "refusing: $why" }
    $pd = Get-PhysicalDisk | Where-Object { $_.DeviceId -eq '${diskNumber}' }
    if ($pd -and [string]$pd.CannotPoolReason -match 'In a Pool') { throw 'refusing: Storage Spaces pool member. If its data is not needed, remove the disk from its pool in Storage Spaces (a disk left over from a pool that is gone: run Reset-PhysicalDisk on it in PowerShell), then refresh.' }
    # No partition is an answer (ObjectNotFound); any other failure leaves the volumes unknown.
    $pe = @(); $parts = @(Get-Partition -DiskNumber ${diskNumber} -ErrorAction SilentlyContinue -ErrorVariable pe)
    $partsUnread = @($pe | Where-Object { [string]$_.CategoryInfo.Category -ne 'ObjectNotFound' }).Count -gt 0
    # Dynamic (LDM) disks: MBR type 42h, GPT metadata and data partition types.
    foreach ($p in $parts) { if ([int]$p.MbrType -eq 66 -or @('5808c8aa-7e8f-42e0-85d2-e1e90434cfb3', 'af9b60a0-1431-4f62-bc68-3311714a69ad') -contains ([string]$p.GptType).Trim('{}').ToLowerInvariant()) { throw 'refusing: dynamic disk: part of a volume that can span other disks. If its data is not needed, delete its volumes and convert it to basic in Disk Management, then refresh.' } }
    $fe = @(); $pf = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue -ErrorVariable fe | ForEach-Object { $_.Name })
    if ($fe.Count) { throw 'refusing: the page files of Windows could not be read. Restart the PC, then refresh.' }
    foreach ($p in $parts) { foreach ($a in @($p.AccessPaths)) { foreach ($f in $pf) { if ($a -and $f.StartsWith($a, [StringComparison]::OrdinalIgnoreCase)) { throw "refusing: page file $f. Move the page file to another drive (System Properties, Performance, Virtual memory), restart the PC, then refresh." } } } }
    $vols = @($parts | ForEach-Object { @($_.AccessPaths) | Where-Object { $_ -like '\\\\?\\Volume{*' } } | ForEach-Object { $_.TrimEnd('\\') })
    # Last, so that what Windows did list is checked first. Excusable (PARTITIONS_UNREAD) only with no partition listed.
    if ($noLayout -and $parts.Count) { throw 'refusing: the partition layout of the disk could not be read, though Windows lists partitions on it. Reconnect the drive or restart the PC so that Windows reads it again, then refresh. A drive locked with a password may stay unreadable in Windows; unlock it with Flash Eraser on Linux.' }
    if ($noLayout -or $partsUnread) { throw $(if ($parts.Count) { 'refusing: Windows could not list all partitions of the disk. Reconnect the drive or restart the PC so that Windows reads it again, then refresh.' } else { '${PARTITIONS_UNREAD}' }) }`;
export function windowsPrepScript(diskNumber, action, expectedSerial) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  if (!ACTIONS.includes(action)) throw new RangeError('action');
  if (typeof expectedSerial !== 'string' || !SERIAL_RE.test(expectedSerial)) throw new RangeError('serial');
  const serialB64 = Buffer.from(expectedSerial, 'utf8').toString('base64');
  return `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${CSHARP.replace(/^[ \t]+/gm, '')}
'@
$o = [ordered]@{ disk = ${diskNumber}; action = '${action}'; steps = @() }
try {
${identityPs(diskNumber, serialB64)}
  if ('${action}' -ne 'online') {
${refusalPs(diskNumber)}
    $o.volumes = $vols; $o.steps += 'disk re-read and checks passed'
    $err = [FlashEraserPrep]::LockAll([string[]]$vols, 20, ${diskNumber})
    if ($err) { $o.refused = $err; throw "lock failed: $err" }
    $o.steps += "locked $($vols.Count) volume(s)"
    if ('${action}' -eq 'check') { [FlashEraserPrep]::UnlockAll(); $o.steps += 'unlocked; nothing changed' }
    else {
      try { [FlashEraserPrep]::DismountAll(); $o.steps += 'dismounted'; [FlashEraserPrep]::SetOffline(${diskNumber}, $true); $o.steps += 'disk offline until reboot' }
      catch { [FlashEraserPrep]::UnlockAll(); try { [FlashEraserPrep]::SetOffline(${diskNumber}, $false) } catch { }; throw }
      [FlashEraserPrep]::UnlockAll()
    }
  } else { [FlashEraserPrep]::SetOffline(${diskNumber}, $false); $o.steps += 'disk online' }
  $o.ok = $true
} catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $o.ok = $false; $o.error = $m; [FlashEraserPrep]::UnlockAll() }
try { $o.nowOffline = (Get-Disk -Number ${diskNumber}).IsOffline } catch { }
ConvertTo-Json $o -Compress -Depth 4`;
}

export async function runWindowsPrep(diskNumber, action, expectedSerial, { execute = run, dryRun = true, nativeProbe } = {}) {
  const script = windowsPrepScript(diskNumber, action, expectedSerial);
  if (dryRun) return { dryRun: true, disk: diskNumber, action, steps: STEPS[action] };
  const { stdout } = await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], { timeout: 120000, windowsHide: true, maxBuffer: 1024 * 1024 });
  const result = { dryRun: false, ...JSON.parse(stdout) };
  if (!result.ok && result.refused && (execute === run || nativeProbe)) {
    const hRes = await (nativeProbe ?? runNativeProbe)('handles', ['--disk', String(diskNumber)], { timeoutMs: 20000 });
    if (hRes?.used && hRes.ok && Array.isArray(hRes.data?.holders) && hRes.data.holders.length) {
      result.holders = await nameHolders(hRes.data.holders, { execute });
      result.refused = `${result.refused} — ${heldByText(result.holders)}`;
      result.error = `lock failed: ${result.refused}`;
    }
  }
  return result;
}
