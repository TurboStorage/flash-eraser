// OS-side view of an NVMe drive: PCI vendor/device ID of the controller, PCIe link
// speed and width, driver, and disk attributes. Read-only (PnP properties, sysfs).
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFile, readlink } from 'node:fs/promises';
import { windowsPowershellPath } from '../drives/devices.js';
import { diskNumberFromPath, runNativeProbe } from '../drives/native-probe.js';
const run = promisify(execFile);

export const PCIE_SPEED = Object.freeze({ 1: '2.5 GT/s (Gen1)', 2: '5 GT/s (Gen2)', 3: '8 GT/s (Gen3)', 4: '16 GT/s (Gen4)', 5: '32 GT/s (Gen5)', 6: '64 GT/s (Gen6)' });

// "PCI\VEN_1987&DEV_5018&SUBSYS_50181987&REV_01\..." -> ids
export function parsePciInstance(id) {
  const m = typeof id === 'string' && /^PCI\\VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})(?:&SUBSYS_([0-9A-F]{8}))?(?:&REV_([0-9A-F]{2}))?/i.exec(id);
  if (!m) return null;
  return { vendorId: `0x${m[1].toLowerCase()}`, deviceId: `0x${m[2].toLowerCase()}`, subsystem: m[3] ? `0x${m[3].toLowerCase()}` : null, revision: m[4] ? `0x${m[4].toLowerCase()}` : null };
}

export function windowsOsScript(diskNumber) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('invalid disk number');
  return `$ErrorActionPreference='Stop'
$o = [ordered]@{}
$d = Get-Disk -Number ${diskNumber}
$o.disk = [ordered]@{ partitionStyle=[string]$d.PartitionStyle; offline=$d.IsOffline; offlineReason=[string]$d.OfflineReason; partitions=$d.NumberOfPartitions; allocatedBytes=$d.AllocatedSize; guid=$d.Guid; signature=$d.Signature; location=$d.Location; path=$d.Path }
try { $p = Get-PhysicalDisk | Where-Object { $_.DeviceId -eq '${diskNumber}' } | Select-Object -First 1; if ($p) { $o.physical = [ordered]@{ mediaType=[string]$p.MediaType; busType=[string]$p.BusType; usage=[string]$p.Usage; canPool=$p.CanPool; spindleSpeed=$p.SpindleSpeed; firmware=$p.FirmwareVersion; physicalLocation=$p.PhysicalLocation } } } catch { $o.physicalError = $_.Exception.Message }
try {
  $inst = ($d.Path -replace '^\\\\\\\\\\?\\\\','' -replace '#\\{[^}]+\\}$','') -replace '#','\\'
  $o.diskInstance = $inst
  $parent = (Get-PnpDeviceProperty -InstanceId $inst -KeyName DEVPKEY_Device_Parent).Data
  $o.controllerInstance = $parent
  $keys = 'DEVPKEY_PciDevice_CurrentLinkSpeed','DEVPKEY_PciDevice_CurrentLinkWidth','DEVPKEY_PciDevice_MaxLinkSpeed','DEVPKEY_PciDevice_MaxLinkWidth','DEVPKEY_Device_Service','DEVPKEY_Device_DriverDesc','DEVPKEY_Device_DriverVersion','DEVPKEY_Device_DriverProvider','DEVPKEY_Device_LocationInfo','DEVPKEY_NAME'
  $o.controller = [ordered]@{}
  # One call for every key (10 separate calls took 3.2 s on this PC, one batched call 0.34 s); keys the device lacks are skipped.
  foreach ($pp in @(Get-PnpDeviceProperty -InstanceId $parent -KeyName $keys -ErrorAction SilentlyContinue)) { if ($null -ne $pp.Data) { $o.controller[$pp.KeyName -replace '^DEVPKEY_',''] = $pp.Data } }
} catch { $o.pnpError = $_.Exception.Message }
ConvertTo-Json $o -Depth 4 -Compress`;
}

export function normalizeWindowsOs(j) {
  const c = j.controller || {};
  const speed = v => (Number.isSafeInteger(v) ? PCIE_SPEED[v] ?? `code ${v}` : null);
  return { disk: j.disk ?? null, physical: j.physical ?? null,
    controller: j.controllerInstance ? { instance: j.controllerInstance, pci: parsePciInstance(j.controllerInstance), name: c.NAME ?? null,
      link: { currentSpeed: speed(c.PciDevice_CurrentLinkSpeed), currentWidth: c.PciDevice_CurrentLinkWidth ?? null, maxSpeed: speed(c.PciDevice_MaxLinkSpeed), maxWidth: c.PciDevice_MaxLinkWidth ?? null },
      driver: { service: c.Device_Service ?? null, description: c.Device_DriverDesc ?? null, version: c.Device_DriverVersion ?? null, provider: c.Device_DriverProvider ?? null },
      location: c.Device_LocationInfo ?? null } : null,
    errors: Object.fromEntries([['physical', j.physicalError], ['pnp', j.pnpError]].filter(([, v]) => v)) };
}

const NVME_ATTRS = ['model', 'serial', 'firmware_rev', 'transport', 'address', 'state', 'cntlid', 'subsysnqn', 'queue_count', 'sqsize', 'numa_node', 'kato', 'hmb', 'cntrltype', 'dctype'];
const PCI_ATTRS = ['vendor', 'device', 'subsystem_vendor', 'subsystem_device', 'revision', 'class', 'current_link_speed', 'current_link_width', 'max_link_speed', 'max_link_width', 'numa_node'];

export async function linuxOsInfo(controllerPath, { read = p => readFile(p, 'utf8'), link = readlink } = {}) {
  const m = typeof controllerPath === 'string' && /^\/dev\/(nvme\d+)$/.exec(controllerPath);
  if (!m) return { errors: { controller: 'controller not resolved' } };
  const get = async p => { try { return (await read(p)).trim(); } catch { return null; } };
  const nvme = {};
  for (const a of NVME_ATTRS) { const v = await get(`/sys/class/nvme/${m[1]}/${a}`); if (v != null) nvme[a] = v; }
  const pci = {}; let driver = null;
  if (nvme.transport === 'pcie' && /^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$/i.test(nvme.address || '')) {
    for (const a of PCI_ATTRS) { const v = await get(`/sys/bus/pci/devices/${nvme.address}/${a}`); if (v != null) pci[a] = v; }
    try { driver = String(await link(`/sys/bus/pci/devices/${nvme.address}/driver`)).split('/').pop(); } catch { }
  }
  return { nvme, controller: { pci: pci.vendor ? { vendorId: pci.vendor, deviceId: pci.device, subsystem: pci.subsystem_vendor && pci.subsystem_device ? `${pci.subsystem_vendor}:${pci.subsystem_device}` : null, revision: pci.revision ?? null } : null,
    link: { currentSpeed: pci.current_link_speed ?? null, currentWidth: pci.current_link_width ?? null, maxSpeed: pci.max_link_speed ?? null, maxWidth: pci.max_link_width ?? null },
    driver: { service: driver }, location: nvme.address ?? null, numaNode: pci.numa_node ?? null }, errors: {} };
}

export function normalizeNativeLink(entry) {
  if (!entry) return null;
  return {
    disk: null,
    physical: null,
    controller: entry.controllerInstance ? {
      instance: entry.controllerInstance,
      pci: entry.pci ?? parsePciInstance(entry.controllerInstance),
      usb: entry.usb ?? null,
      name: entry.name ?? null,
      link: entry.link ? {
        currentSpeed: entry.link.currentSpeed ?? entry.link.summary ?? null,
        currentWidth: entry.link.currentWidth ?? null,
        maxSpeed: entry.link.maxSpeed ?? null,
        maxWidth: entry.link.maxWidth ?? null,
        summary: entry.link.summary ?? null,
      } : { currentSpeed: null, currentWidth: null, maxSpeed: null, maxWidth: null, summary: null },
      driver: entry.driver ?? { service: null, description: null, version: null, provider: null },
      location: entry.location ?? null,
      protocol: entry.protocol ?? null,
    } : null,
    errors: {},
  };
}

export async function queryOsInfo(device, { platform = process.platform, execute = run, controllerPath = null, read, link, nativeProbe } = {}) {
  try {
    if (platform === 'win32') {
      const diskNum = diskNumberFromPath(device?.path);
      if (diskNum === null) return { status: 'unavailable', reason: 'Windows disk number not reported' };
      if (execute === run || nativeProbe) {
        const res = await (nativeProbe ?? runNativeProbe)('links', ['--disk', String(diskNum)]);
        if (res?.used && res.ok) {
          const entry = res.data?.disks?.[String(diskNum)];
          if (entry) return { status: 'reported', source: 'Windows SetupAPI and CfgMgr32 (native-probe)', ...normalizeNativeLink(entry) };
        }
      }
      const { stdout } = await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', windowsOsScript(diskNum)], { timeout: 60000, windowsHide: true, maxBuffer: 1024 * 1024 });
      return { status: 'reported', source: 'Windows Storage and PnP properties', ...normalizeWindowsOs(JSON.parse(stdout)) };
    }
    if (platform === 'linux') return { status: 'reported', source: 'Linux sysfs', ...(await linuxOsInfo(controllerPath, { read, link })) };
    return { status: 'unavailable', reason: 'unsupported-platform' };
  } catch (e) { return { status: 'unavailable', reason: e.message }; }
}
