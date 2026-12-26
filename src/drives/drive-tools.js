// Drive tools for Windows: what is using a drive (read only), safely eject a USB drive, and prepare
// a drive for use after an erase (partition table, one partition, file system, optional TRIM).
// Offline / online / "is anything using it" come from win-prep.js (lock test, dismount, offline).
// Every script re-reads the disk and checks its serial first; prepare also refuses system, boot,
// page-file, clustered and pool disks. Prepare destroys whatever is on the disk.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { windowsPowershellPath } from './devices.js';
import { identityPs, refusalPs, notSystemPs, heldDiskPs, bindDiskPs, PREP_CSHARP, SERIAL_RE } from '../windows/win-prep.js';
import { assertCommandLine, compactCs } from '../windows/win-erase.js';
import { WINDOWS_FS, TABLES, validateFormat } from './format-options.js';
import { runNativeProbe } from './native-probe.js';
import { nameHolders } from '../windows/win-holders.js';
const run = promisify(execFile);
const b64 = (s) => Buffer.from(String(s), 'utf8').toString('base64');
const diskOk = (n) => Number.isSafeInteger(n) && n >= 0 && n <= 4096;

export const FILESYSTEMS = WINDOWS_FS;
export const STYLES = Object.freeze({ GPT: TABLES.GPT, MBR: TABLES.MBR });

// Read only: processes running from, or with files loaded from, the disk's volumes; plus the volumes.
export function holdersScript(disk) {
  if (!diskOk(disk)) throw new RangeError('disk');
  return `$ErrorActionPreference='Stop'
$o = [ordered]@{ disk = ${disk}; volumes = @(); holders = @(); limited = $false }
try {
  $parts = @(Get-Partition -DiskNumber ${disk} -ErrorAction SilentlyContinue)
  $roots = @()
  foreach ($p in $parts) {
    $v = $null; try { $v = $p | Get-Volume -ErrorAction Stop } catch { }
    $paths = @($p.AccessPaths | Where-Object { $_ -and $_ -notlike '\\\\?\\Volume{*' })
    $letter = ''; if ($p.DriveLetter -and [int][char]$p.DriveLetter -ne 0) { $letter = [string]$p.DriveLetter }
    $o.volumes += [ordered]@{ partition = $p.PartitionNumber; type = [string]$p.Type; letter = $letter; paths = $paths; label = $v.FileSystemLabel; fs = $v.FileSystem; sizeBytes = $p.Size }
    $roots += $paths
  }
  $roots = @($roots | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\\') + '\\' })
  if ($roots.Count) {
    foreach ($pr in Get-Process) {
      $why = $null
      try { if ($pr.Path) { foreach ($r in $roots) { if ($pr.Path.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)) { $why = "runs from $r" } } } } catch { }
      if (-not $why) { try { foreach ($m in $pr.Modules) { foreach ($r in $roots) { if ($m.FileName -and $m.FileName.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)) { $why = "has $($m.ModuleName) loaded from $r"; break } }; if ($why) { break } } } catch { $o.limited = $true } }
      if ($why) { $o.holders += [ordered]@{ pid = $pr.Id; name = $pr.ProcessName; reason = $why } }
    }
  }
  $o.ok = $true
} catch { $o.ok = $false; $o.error = $_.Exception.Message }
ConvertTo-Json $o -Compress -Depth 5`;
}

const EJECT_CSHARP = String.raw`
using System; using System.Runtime.InteropServices; using System.Text;
public static class FlashEraserEject {
  [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern int CM_Locate_DevNodeW(out uint devInst, string id, int flags);
  [DllImport("cfgmgr32.dll")] static extern int CM_Get_Parent(out uint parent, uint devInst, int flags);
  [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern int CM_Request_Device_EjectW(uint devInst, out int vetoType, StringBuilder vetoName, int nameLen, int flags);
  // Eject the disk's device node; if Windows refuses, try its parent (the USB device). "" = ejected.
  public static string Eject(string pnpId) {
    uint dev; int cr = CM_Locate_DevNodeW(out dev, pnpId, 0); if (cr != 0) return "device not found (CR " + cr + ")";
    string last = null;
    for (int level = 0; level < 2; level++) {
      int veto; var name = new StringBuilder(260);
      cr = CM_Request_Device_EjectW(dev, out veto, name, name.Capacity, 0);
      if (cr == 0 && veto == 0) return "";
      last = "refused: veto " + veto + (name.Length > 0 ? " by " + name : "") + " (CR " + cr + ")";
      uint parent; if (CM_Get_Parent(out parent, dev, 0) != 0) break; dev = parent;
    }
    return last;
  }
}`;

export function ejectScript(disk, serial) {
  if (!diskOk(disk)) throw new RangeError('disk');
  if (typeof serial !== 'string' || !SERIAL_RE.test(serial)) throw new RangeError('serial');
  return `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${EJECT_CSHARP}
'@
$o = [ordered]@{ disk = ${disk}; action = 'eject'; steps = @() }
try {
${identityPs(disk, b64(serial))}
${notSystemPs('$d')}
  if ([string]$d.BusType -ne 'USB') { throw "refusing: safe eject is for USB drives (this disk is $($d.BusType))" }
  $dd = Get-CimInstance Win32_DiskDrive -Filter "Index=${disk}"
  if (-not $dd.PNPDeviceID) { throw 'device instance not reported' }
  $o.steps += 'disk re-read: USB, serial matches'
  $r = [FlashEraserEject]::Eject($dd.PNPDeviceID)
  if ($r) { throw "Windows did not eject it: $r. Close programs using the drive (check 'What is using it') and try again." }
  $o.steps += 'ejected: safe to unplug'; $o.ok = $true
} catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $o.ok = $false; $o.error = $m }
ConvertTo-Json $o -Compress -Depth 4`;
}

// Refuses anything but an own GPT/MBR key: prepareScript runs Clear-Disk before
// Initialize-Disk, so a style Initialize-Disk rejects would leave a wiped, half-prepared disk.
export function validatePrepare(opts = {}, sizeBytes = null) {
  const o = validateFormat('win32', { ...opts, table: opts.table ?? opts.style ?? 'GPT' }, sizeBytes);
  if (typeof o.table !== 'string' || !Object.hasOwn(STYLES, o.table)) throw new RangeError('partition table: GPT or MBR');
  if (typeof o.fs !== 'string' || !Object.hasOwn(FILESYSTEMS, o.fs)) throw new RangeError(`file system: ${Object.keys(FILESYSTEMS).join(', ')}`);
  return { style: o.table, fs: o.fs, label: o.label, unit: o.unit, full: o.full, retrim: o.retrim, compression: o.compression };
}

// Destroys the disk's contents: clears the partition table, creates one partition over the whole
// disk, formats it and (optionally) TRIMs the free space so an SSD starts fast.
export function prepareScript(disk, serial, opts, { expected = null } = {}) {
  if (!diskOk(disk)) throw new RangeError('disk');
  if (typeof serial !== 'string' || !SERIAL_RE.test(serial)) throw new RangeError('serial');
  const o = validatePrepare(opts);
  // The handle $th stays open from the first check until the format has ended; checked before each cmdlet that writes.
  return `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${compactCs(PREP_CSHARP)}
'@
$o = [ordered]@{ disk = ${disk}; action = 'prepare'; style = '${o.style}'; fs = '${o.fs}'; steps = @() }
try {
${identityPs(disk, b64(serial), { expected })}
${refusalPs(disk)}
  $o.steps += 'disk re-read and checks passed'
  if ($d.IsOffline) { Set-Disk -Number ${disk} -IsOffline $false; $o.steps += 'brought online' }
  if ($d.IsReadOnly) { Set-Disk -Number ${disk} -IsReadOnly $false; $o.steps += 'read-only flag cleared' }
  # Online now: read the disk again, lock and dismount every volume (all or nothing), then let go of them so
  # that the cmdlets below can work, and check the disk on an open handle right before it is cleared.
${identityPs(disk, b64(serial), { expected })}
${refusalPs(disk)}
  $err = [FlashEraserPrep]::LockAll([string[]]$vols, 20, ${disk})
  if ($err) { throw "lock failed: $err" }
  try { [FlashEraserPrep]::DismountAll() } finally { [FlashEraserPrep]::UnlockAll() }
  $o.steps += "locked and dismounted $($vols.Count) volume(s)"
${bindDiskPs(disk, serial)}
  function Assert-Held {
${heldDiskPs(disk, serial)}
  }
  [FlashEraserPrep]::SoleUse(${disk})
  $th = [FlashEraserPrep]::Hold(${disk})
  try {
  Assert-Held
  ${o.fs === 'FAT32' ? `if ($d.Size -gt ${WINDOWS_FS.FAT32.maxBytes}) { throw 'refusing: FAT32 only up to 32 GB in Windows' }` : ''}
  if ([string]$d.PartitionStyle -ne 'RAW') { Clear-Disk -Number ${disk} -RemoveData -RemoveOEM -Confirm:$false; $o.steps += 'partition table cleared' }
  Assert-Held
  Initialize-Disk -Number ${disk} -PartitionStyle ${o.style} -ErrorAction Stop; $o.steps += 'initialized as ${o.style}'
  $p = New-Partition -DiskNumber ${disk} -UseMaximumSize -AssignDriveLetter; $o.steps += "partition $($p.PartitionNumber) created, letter $($p.DriveLetter)"
  $label = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(o.label)}'))
  Assert-Held
  $v = $p | Format-Volume -FileSystem ${o.fs} -NewFileSystemLabel $label ${o.unit ? `-AllocationUnitSize ${o.unit} ` : ''}${o.compression ? '-Compress ' : ''}${o.full ? '-Full ' : ''}-Force -Confirm:$false
  $o.steps += "formatted ${o.fs}${o.unit ? `, ${o.unit / 1024} KiB units` : ''}${o.compression ? ', compression on' : ''}${o.full ? ' (full: every block written)' : ' (quick)'}"
  ${o.retrim ? `if ($p.DriveLetter -and [int][char]$p.DriveLetter -ne 0) { try { Optimize-Volume -DriveLetter $p.DriveLetter -ReTrim -ErrorAction Stop; $o.steps += 'TRIM sent for all free space' } catch { $o.steps += "TRIM not sent: $($_.Exception.Message)" } }` : ''}
    } finally { $th.Dispose() }
  $o.letter = if ($p.DriveLetter -and [int][char]$p.DriveLetter -ne 0) { [string]$p.DriveLetter } else { '' }; $o.sizeBytes = $v.Size; $o.free = $v.SizeRemaining; $o.ok = $true
} catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $o.ok = $false; $o.error = $m; [FlashEraserPrep]::UnlockAll() }
ConvertTo-Json $o -Compress -Depth 4`;
}

const ps = async (script, execute = run, timeout = 120000) => (assertCommandLine(script), JSON.parse((await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], { timeout, windowsHide: true, maxBuffer: 4 * 1024 * 1024 })).stdout));

export function normalizeNativeHolders(disk, data) {
  const holders = (data?.holders || []).map((h) => ({
    pid: h.pid,
    name: h.processName,
    reason: `has open handle: ${h.dosPath || h.path}`,
    path: h.path,
    dosPath: h.dosPath ?? null,
    accessMask: h.accessMask,
  }));
  return {
    ok: true,
    disk,
    volumes: (data?.targetPrefixes || []).map((p) => ({ letter: '', type: 'NT Volume', label: p, fs: '', paths: [p] })),
    holders,
    limited: Boolean(data?.limited),
    skippedBlacklisted: data?.skippedBlacklisted ?? 0,
    source: 'NtQuerySystemInformation(64) (native-probe)',
  };
}

export async function runHolders(disk, { execute, nativeProbe } = {}) {
  if (!diskOk(disk)) throw new RangeError('disk');
  if (!execute || nativeProbe) {
    const res = await (nativeProbe ?? runNativeProbe)('handles', ['--disk', String(disk)], { timeoutMs: 20000 });
    if (res?.used && res.ok) return { ...normalizeNativeHolders(disk, res.data), holders: await nameHolders(res.data?.holders, { execute }) };
  }
  return ps(holdersScript(disk), execute);
}

export const runEject = (disk, serial, { execute } = {}) => ps(ejectScript(disk, serial), execute);
export const runPrepare = (disk, serial, opts, { execute, expected } = {}) => ps(prepareScript(disk, serial, opts, { expected }), execute, opts?.full ? 7 * 24 * 3600 * 1000 : 600000);
