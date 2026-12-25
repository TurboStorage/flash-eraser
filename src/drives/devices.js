import { execFile } from 'node:child_process';
import { noticeFor, cachedBootEntries, readGptNamesAll } from '../windows/win-notice.js';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import { readLinuxBlockLinks } from '../linux/linux-topology.js';
import { observeLinuxSwap } from '../linux/linux-swap.js';
import { sameReportedIdentifier } from './identifiers.js';
import { runNativeProbe } from './native-probe.js';
import { attachWindowsDrivers, readLinuxDriver } from './storage-driver.js';
import { BOOT_MOUNTS, LSBLK_COLUMNS, markSystemUse, readSystemFacts } from '../linux/linux-system-use.js';
import path from 'node:path';
const run = promisify(execFile);
const clean = x => x == null || String(x).trim() === '' ? null : String(x).trim();
const flag = x => typeof x === 'boolean' ? x : x === 1 ? true : x === 0 ? false : null;
const size = x => { const n = typeof x === 'number' || (typeof x === 'string' && /^\d+$/.test(x)) ? Number(x) : NaN; return Number.isSafeInteger(n) && n > 0 ? n : 0; };
const deviceNumber = x => typeof x === 'string' && /^\d{1,6}:\d{1,10}$/.test(x) ? x : null;
// Off Windows (tests of Windows code on Linux) the default path is only a string; nothing runs it there.
export function windowsPowershellPath(systemRoot = process.env.SystemRoot ?? (process.platform === 'win32' ? undefined : 'C:\\Windows')) {
  if (typeof systemRoot !== 'string' || !/^[A-Za-z]:\\[^\0]*$/.test(systemRoot) || !path.win32.isAbsolute(systemRoot)) throw new Error('Windows system directory unavailable');
  return path.win32.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
}
function linuxChildren(device) {
  const descendants = [];
  // A filesystem can live directly on a disk, without a partition.
  if (device.fstype || (Array.isArray(device.mountpoints) && device.mountpoints.some(clean))) {
    descendants.push({ path: clean(device.path), type: clean(device.type), filesystem: clean(device.fstype), mountpoints: Array.isArray(device.mountpoints) ? device.mountpoints.map(clean).filter(Boolean) : [], ...(deviceNumber(device['maj:min']) ? { kernelDeviceNumber: deviceNumber(device['maj:min']) } : {}) });
  }
  function visit(node) {
    for (const child of Array.isArray(node.children) ? node.children : []) {
      if (!child || typeof child !== 'object') continue;
      descendants.push({ path: clean(child.path), type: clean(child.type), filesystem: clean(child.fstype), mountpoints: Array.isArray(child.mountpoints) ? child.mountpoints.map(clean).filter(Boolean) : [], ...(deviceNumber(child['maj:min']) ? { kernelDeviceNumber: deviceNumber(child['maj:min']) } : {}) });
      visit(child);
    }
  }
  visit(device);
  return descendants;
}
// Media type: Get-PhysicalDisk MediaType (SSD, HDD, SCM) first. When Windows says Unspecified
// (common behind USB bridges), SpindleSpeed decides: 0 means non-rotational media, UInt32 max
// means unknown (Microsoft Learn, MSFT_PhysicalDisk). An NVMe bus is always solid state.
export function resolveMedia(d) {
  const t = clean(d.MediaType), spin = Number(d.SpindleSpeed), bus = String(d.BusType ?? '').toLowerCase();
  if (t && /^(SSD|HDD|SCM)$/i.test(t)) return { media: t.toUpperCase() === 'HDD' ? `HDD${spin > 0 && spin < 4294967295 ? ` (${spin} rpm)` : ''}` : t.toUpperCase(), mediaSource: 'Windows physical disk media type' };
  if (bus === 'nvme') return { media: 'SSD', mediaSource: 'NVMe bus (always solid state)' };
  if (spin === 0) return { media: 'SSD', mediaSource: 'Windows spindle speed 0 (non-rotational media)' };
  if (spin > 0 && spin < 4294967295) return { media: `HDD (${spin} rpm)`, mediaSource: 'Windows spindle speed' };
  return { media: null, mediaSource: 'Windows reports neither media type nor spindle speed' };
}
// Firmware: Win32_DiskDrive.FirmwareRevision comes from the device's own storage descriptor and
// follows firmware updates; Get-Disk / Get-PhysicalDisk (Storage Management) can keep an older
// value cached (seen 2026-11-22: Get-Disk EQFM22.3 while the drive and Identify report RT5B58.1).
export function resolveFirmware(d) {
  const live = clean(d.DeviceFirmware), pd = clean(d.PhysicalDiskFirmware), gd = clean(d.FirmwareVersion);
  const fw = live || pd || gd;
  const others = [...new Set([pd, gd].filter((v) => v && v !== fw))];
  return { firmware: fw, firmwareSource: live ? 'device storage descriptor (Win32_DiskDrive)' : pd ? 'Windows physical disk' : gd ? 'Windows Get-Disk' : null,
    firmwareNote: others.length ? `Windows storage management still reports ${others.join(', ')} (cached from before a firmware update)` : null };
}
// File systems Windows does not report: the EFI System Partition's volume is hidden from the
// volume list (UEFI spec: FAT32 by convention, readable only by an administrator), and the
// Microsoft Reserved partition never has one. Identified by GPT partition type GUID.
const GPT_FS = { 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b': 'FAT (EFI System Partition; Windows does not list this volume)', 'e3c9e316-0b5c-4db8-817d-f92df00215ae': 'none (Microsoft Reserved, by design)' };
export function partitionFsFallback(gptType) { return GPT_FS[String(gptType ?? '').replace(/[{}]/g, '').toLowerCase()] ?? null; }
// Some storage drivers put "NVMe " in front of the drive's name. Shown without it; the safety checks keep the name as listed.
export function shownModel(d) {
  const name = clean(d.FriendlyName);
  return String(d.BusType ?? '').toLowerCase() === 'nvme' && name ? name.replace(/^NVMe\s+(?=\S)/i, '') : name;
}
export function normalizeWindows(data, { entries = [], entriesUnread = false, names = new Map() } = {}) {
  return (Array.isArray(data) ? data : data ? [data] : []).map(d => ({
    systemNotice: noticeFor(d, { entries, entriesUnread, names: names.get(d.Number) }),
    id: Number.isSafeInteger(d.Number) && d.Number >= 0 ? `disk-${d.Number}` : null, path: Number.isSafeInteger(d.Number) && d.Number >= 0 ? `\\\\.\\PhysicalDrive${d.Number}` : null, model: clean(d.FriendlyName), shownModel: shownModel(d), serial: clean(d.SerialNumber), reportedUniqueId: clean(d.UniqueId), ...resolveFirmware(d),
    size: size(d.Size), bus: clean(d.BusType), ...resolveMedia(d), logicalSector: Number(d.LogicalSectorSize) || null,
    physicalSector: Number(d.PhysicalSectorSize) || null, health: clean(d.HealthStatus), operational: clean(d.OperationalStatus),
    system: flag(d.IsSystem), boot: flag(d.IsBoot), readOnly: flag(d.IsReadOnly), offline: flag(d.IsOffline), clustered: flag(d.IsClustered),
    poolMember: typeof d.PoolReason === 'string' && /In a Pool/i.test(d.PoolReason) ? true : d.CanPool === true || typeof d.PoolReason === 'string' ? false : null, partitionStyle: clean(d.PartitionStyle), pageFile: d.PageFileObserved === true ? true : d.PageFileObserved === false ? false : null,
    pagingSource: typeof d.PageFileObserved === 'boolean' ? 'Windows page-file usage and partition access paths' : null,
    volumes: Array.isArray(d.Partitions) ? d.Partitions.map(p => ({
      // PowerShell can serialize a missing access path as {}; only a string is a path.
      path: typeof p.Path === 'string' ? clean(p.Path) : null, partition: Number.isSafeInteger(p.Number) && p.Number > 0 ? p.Number : null,
      type: clean(p.Type), filesystem: clean(p.FileSystem) ?? partitionFsFallback(p.GptType),
      mountpoints: Array.isArray(p.AccessPaths) ? p.AccessPaths.map(clean).filter(Boolean) : []
    })) : null,
    source: 'Windows Get-Disk'
  }));
}
export function normalizeLinux(data) {
  return (data.blockdevices || []).filter(d => d.type === 'disk').map(d => {
    const volumes = linuxChildren(d);
    const mounts = volumes.flatMap(volume => volume.mountpoints);
    return {
    id: clean(d.path), path: clean(d.path), model: clean(d.model), serial: clean(d.serial), reportedUniqueId: clean(d.wwn), firmware: clean(d.rev), kernelDeviceNumber: deviceNumber(d['maj:min']), size: size(d.size),
    bus: clean(d.tran), media: d.rota === true || d.rota === 1 ? 'HDD' : d.rota === false || d.rota === 0 ? 'SSD' : null, mediaSource: d.rota == null ? 'Linux does not report rotation' : 'Linux rotational flag (ROTA)',
    logicalSector: Number(d['log-sec']) || null, physicalSector: Number(d['phy-sec']) || null, health: null,
    // An observed root or boot mount is a protection warning. Absence from
    // this incomplete namespace view never establishes false.
    system: mounts.includes('/') ? true : null, boot: mounts.some(m => BOOT_MOUNTS.includes(m)) ? true : null,
    swap: mounts.includes('[SWAP]') ? true : null,
    readOnly: flag(d.ro), volumes, source: 'Linux lsblk'
  }; });
}
export async function queryWindowsMounts({ platform = process.platform, nativeProbe = runNativeProbe } = {}) {
  if (platform !== 'win32') return null;
  const res = await nativeProbe('mounts', []);
  return res?.used && res.ok && Array.isArray(res.data?.mounts) ? res.data.mounts : null;
}

export function annotateVirtualMounts(devices, mounts) {
  if (!Array.isArray(devices) || !Array.isArray(mounts) || !mounts.length) return devices;
  const byLetter = new Map();
  for (const m of mounts) {
    if (!m?.letter) continue;
    byLetter.set(String(m.letter).toUpperCase().replace(/\\+$/, ''), m);
  }
  return devices.map((d) => {
    const hits = [];
    for (const v of d.volumes || []) {
      for (const mp of v.mountpoints || []) {
        const key = String(mp).toUpperCase().replace(/\\+$/, '');
        const match = byLetter.get(key);
        if (match?.virtual) hits.push(match);
      }
    }
    if (!hits.length && String(d.bus || '').toLowerCase() === 'file backed virtual') {
      hits.push({ letter: null, kind: 'virtual', virtual: true, detail: 'File Backed Virtual disk' });
    }
    return hits.length ? { ...d, virtualMounts: hits } : d;
  });
}

// The inventory script. skip: disk numbers to leave out. With any, no call asks for every disk: each names the
// others (Win32_DiskDrive by a filter that excludes them, the storage cmdlets by number), and partitions and volumes
// are asked disk by disk. What the Windows provider does inside those calls is not known from here.
export function windowsInventoryScript(skip = [], only = []) {
  const left = skip.filter(Number.isInteger);
  const wanted = only.filter(Number.isInteger);
  // With either list, each call names the disks it asks for.
  const named = left.length > 0 || wanted.length > 0;
  const filter = left.map((n) => `Index<>${n}`).join(' AND ');
  const drives = `Get-CimInstance Win32_DiskDrive ${named ? `-Filter '${filter}' ` : ''}-ErrorAction Stop`;
  const physical = named ? '@(foreach ($n in $others) { Get-PhysicalDisk -DeviceNumber $n -ErrorAction Stop })' : 'Get-PhysicalDisk -ErrorAction Stop';
  const batched = named ? '' : `try { $allParts = @(Get-Partition -ErrorAction Stop); $partsRead = $true } catch { }
try { foreach ($v in @(Get-Volume -ErrorAction Stop)) { if ($v.Path) { $volFs[[string]$v.Path] = $v.FileSystem; $volLabel[[string]$v.Path] = $v.FileSystemLabel } } } catch { }
`;
  const disks = named ? '@(foreach ($n in $others) { Get-Disk -Number $n -ErrorAction SilentlyContinue })' : 'Get-Disk';
  return `$ErrorActionPreference='Stop'
$pageFiles = @(); $pageFilesRead = $false
try { $pageFiles = @(Get-CimInstance Win32_PageFileUsage -ErrorAction Stop | ForEach-Object { $_.Name }); $pageFilesRead = $true } catch { }
$ddFw = @{}; $ddPnp = @{}
$others = @(${wanted.join(',')})
${wanted.length ? '' : `try { ${drives} | ForEach-Object { $others += [int]$_.Index; $ddFw[[string]$_.Index] = [string]$_.FirmwareRevision; $ddPnp[[string]$_.Index] = [string]$_.PNPDeviceID } } catch { }`}
$poolReason = @{}
$pdMedia = @{}; $pdSpindle = @{}; $pdFw = @{}; $pdCanPool = @{}
try { ${physical} | ForEach-Object { $poolReason[[string]$_.DeviceId] = [string]$_.CannotPoolReason; $pdMedia[[string]$_.DeviceId] = [string]$_.MediaType; $pdSpindle[[string]$_.DeviceId] = $_.SpindleSpeed; $pdFw[[string]$_.DeviceId] = [string]$_.FirmwareVersion; $pdCanPool[[string]$_.DeviceId] = $_.CanPool } } catch { }
# Partitions and volumes in one call each (per-disk Get-Partition plus a Get-Volume per partition took
# about 2 s on a 6-disk PC, these two 0.13 s; same file systems found). A volume is matched to its
# partition by the volume GUID path in the partition's AccessPaths.
$allParts = @(); $partsRead = $false
$volFs = @{}; $volLabel = @{}
${batched}function Part-Row($part, [bool]$batched) {
  $fs = $null; $label = $null
  if ($batched) { foreach ($a in @($part.AccessPaths)) { if ($volFs.ContainsKey([string]$a)) { $fs = $volFs[[string]$a]; $label = $volLabel[[string]$a] } } }
  else { try { $v = $part | Get-Volume -ErrorAction Stop; $fs = $v.FileSystem; $label = $v.FileSystemLabel } catch { } }
  [pscustomobject]@{ Number=$part.PartitionNumber; Path=[string](@($part.AccessPaths) | Select-Object -First 1); Type=[string]$part.Type; GptType=[string]$part.GptType; MbrType=$part.MbrType; IsActive=$part.IsActive; Guid=[string]$part.Guid; Label=$label; FileSystem=$fs; AccessPaths=@($part.AccessPaths) }
}
$result = @(${disks} | ForEach-Object {
  $disk = $_
  $partitions = $null
  $mine = @($allParts | Where-Object { $_.DiskNumber -eq $disk.Number })
  if ($partsRead -and $mine.Count -gt 0) { $partitions = @($mine | ForEach-Object { Part-Row $_ $true }) }
  else {
    # None in the batched list (or it failed): ask for this disk alone, as before.
    try { $partitions = @(Get-Partition -DiskNumber $disk.Number -ErrorAction Stop | ForEach-Object { Part-Row $_ $false }) } catch { $partitions = $null }
  }
  # A RAW disk has no partition table, so no partitions (Get-Partition errors instead of returning none).
  if ($null -eq $partitions -and [string]$disk.PartitionStyle -eq 'RAW') { $partitions = @() }
  $pageFileObserved = $null; if ($pageFilesRead) { $pageFileObserved = $false }
  foreach ($part in @($partitions)) { if ($null -ne $part) { foreach ($access in @($part.AccessPaths)) { if ($access -is [string] -and $access.Length -gt 0) { foreach ($file in $pageFiles) { if ($file -is [string] -and $file.StartsWith($access, [StringComparison]::OrdinalIgnoreCase)) { $pageFileObserved = $true } } } } } }
  [pscustomobject]@{ Number=$disk.Number; Signature=$disk.Signature; FriendlyName=$disk.FriendlyName; SerialNumber=$disk.SerialNumber; UniqueId=$disk.UniqueId; FirmwareVersion=$disk.FirmwareVersion; Size=$disk.Size; BusType=[string]$disk.BusType; MediaType=$pdMedia[[string]$disk.Number]; DeviceFirmware=$ddFw[[string]$disk.Number]; PhysicalDiskFirmware=$pdFw[[string]$disk.Number]; CanPool=$pdCanPool[[string]$disk.Number]; PartitionStyle=[string]$disk.PartitionStyle; SpindleSpeed=$pdSpindle[[string]$disk.Number]; LogicalSectorSize=$disk.LogicalSectorSize; PhysicalSectorSize=$disk.PhysicalSectorSize; HealthStatus=[string]$disk.HealthStatus; OperationalStatus=[string]$disk.OperationalStatus; IsSystem=$disk.IsSystem; IsBoot=$disk.IsBoot; IsReadOnly=$disk.IsReadOnly; IsOffline=$disk.IsOffline; IsClustered=$disk.IsClustered; PoolReason=$poolReason[[string]$disk.Number]; PageFileObserved=$pageFileObserved; Partitions=$partitions; PnpId=$ddPnp[[string]$disk.Number] }
})
ConvertTo-Json -InputObject $result -Depth 6 -Compress`;
}

// Linux reads lsblk and sysfs, which send no drive a command, so it lists every disk.
export async function discover({ nativeProbe, skip = [], only = [], platform = process.platform, exec = run, readFacts = readSystemFacts, firmwareEntries = cachedBootEntries, gptNames = readGptNamesAll, readDriver = readLinuxDriver } = {}) {
  if (platform === 'win32') {
    const script = windowsInventoryScript(skip, only);
    const [{ stdout }, mounts] = await Promise.all([
      run(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], { timeout: 15000, windowsHide: true }),
      // The mount reader walks every volume of the PC, so a listing of named disks leaves it out.
      only.length ? null : queryWindowsMounts({ platform: 'win32', ...(nativeProbe ? { nativeProbe } : {}) }),
    ]);
    const rows = [JSON.parse(stdout)].flat();
    const names = await gptNames(rows.filter((d) => String(d.PartitionStyle).toUpperCase() === 'GPT' && Number.isSafeInteger(d.Number)).map((d) => d.Number));
    const boot = firmwareEntries();
    const listed = annotateVirtualMounts(normalizeWindows(rows, { entries: boot.entries, entriesUnread: boot.unread, names }), mounts);
    // The drivers of all listed disks come from one helper call. A listing of named disks (a check) leaves them out.
    return only.length ? listed : attachWindowsDrivers(listed, rows, nativeProbe ?? runNativeProbe);
  }
  if (platform === 'linux') {
    const args = ['--json','--bytes','--paths','--tree','--output',LSBLK_COLUMNS];
    let result;
    try { result = await exec('/usr/bin/lsblk', args, { timeout: 15000 }); }
    catch (error) { if (error.code !== 'ENOENT') throw error; result = await exec('/bin/lsblk', args, { timeout: 15000 }); }
    const { stdout } = result;
    const listed = JSON.parse(stdout);
    const devices = await markSystemUse(normalizeLinux(listed), listed, await readFacts());
    const swap = await observeLinuxSwap();
    return Promise.all(devices.map(async device => ({ ...device,
      driverStack: await readDriver(device.path),
      swapUnread: swap.state !== 'observed',
      swap: device.swap === true || [device.kernelDeviceNumber, ...device.volumes.map(v => v.kernelDeviceNumber)].some(n => n && swap.deviceNumbers.includes(n)) ? true : null,
      pagingSource: [device.swap === true ? 'lsblk' : null, [device.kernelDeviceNumber, ...device.volumes.map(v => v.kernelDeviceNumber)].some(n => n && swap.deviceNumbers.includes(n)) ? '/proc/swaps and device metadata' : null].filter(Boolean).join(', ') || null,
      topology: device.kernelDeviceNumber ? await readLinuxBlockLinks(device.kernelDeviceNumber) : null,
      volumes: await Promise.all(device.volumes.map(async volume => ({ ...volume, topology: volume.kernelDeviceNumber ? await readLinuxBlockLinks(volume.kernelDeviceNumber) : null }))) })));
  }
  throw new Error('Only Windows and Linux are supported.');
}
export function assessment(d) {
  return { id: randomUUID(), time: new Date().toISOString(), device: d,
    identity: d.serial ? 'A serial number was reported; authenticity has not been established.' : 'No serial number was reported. Identity cannot be independently confirmed.',
    capacity: 'Reported capacity only. Read-only identification cannot verify writable capacity or rule out counterfeit media.',
    methods: 'Not assessed. Transport and device command support have not been queried.',
    sanitization: 'Not performed. No sanitization or standards compliance can be asserted.' };
}

// Informational only: absence of a warning cannot prove identity is unique.
export function inventoryWarnings(devices) {
  if (!Array.isArray(devices)) throw new TypeError('Invalid inventory');
  return devices.map(d => {
    const warnings = [];
    if (!d.serial) warnings.push('Serial number not reported.');
    if (!d.reportedUniqueId) warnings.push('Unique identifier not reported.');
    if (d.serial && devices.filter(other => sameReportedIdentifier(other.serial, d.serial)).length > 1) warnings.push('The same serial number appears on multiple inventory entries.');
    if (d.reportedUniqueId && devices.filter(other => sameReportedIdentifier(other.reportedUniqueId, d.reportedUniqueId)).length > 1) warnings.push('The same unique identifier appears on multiple inventory entries.');
    return warnings;
  });
}
