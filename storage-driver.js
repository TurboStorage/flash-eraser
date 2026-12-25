// Which driver serves each drive, in plain words, with the filter drivers (Windows) or layers (Linux) on it.
// Read only: on Windows the helper asks the device tree and reads driver files; on Linux this reads sysfs.
// Nothing is sent to a drive. What cannot be read is said so, with the reason.
import { readdir, readFile, realpath } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

export const SIT_HIGHER = 'Virus scanners and many backup filters sit at the file system and are not in this list.';

// Text from the system, made safe to show: control and direction characters out, length capped.
const text = (v, max = 100) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '').trim().slice(0, max) : '');
const sentence = (v) => { const t = text(v, 200).replace(/[.\s]+$/, ''); return t || 'no reason reported'; };
const notRead = (reason, extra) => ({ status: 'unavailable', text: `Storage driver not read: ${sentence(reason)}.`, reason: sentence(reason), native: false, note: SIT_HIGHER, ...extra });

// ---- Windows ----
const part = (p) => (p && typeof p === 'object' && text(p.service) ? { service: text(p.service), file: text(p.file) || `${text(p.service)}.sys`, version: text(p.version, 60), description: text(p.description), maker: text(p.maker) } : null);
const list = (v) => (Array.isArray(v) ? v.slice(0, 32).map(part).filter(Boolean) : []);
const file = (p) => (p.version ? `${p.file} ${p.version}` : `${p.file}, version not read`);
// The controller's driver by the start of its service name.
const WINDOWS_KINDS = [
  ['stornvme', 'Windows NVMe driver'], ['iavroc', 'Intel VROC driver'], ['iastor', 'Intel RST driver'], ['secnvme', 'Samsung NVMe driver'],
  ['rcbottom', 'AMD storage driver'], ['rcraid', 'AMD storage driver'], ['amd', 'AMD storage driver'], ['storahci', 'AHCI, the standard Windows SATA driver'],
  ['uaspstor', 'USB storage with UASP'], ['usbstor', 'Old USB storage, Bulk-Only'], ['vhdmp', 'Windows virtual disk driver'], ['spaceport', 'Windows Storage Spaces driver'],
];

export function windowsDriverWords(answer) {
  const a = answer && typeof answer === 'object' ? answer : {};
  const controller = part(a.controller), disk = part(a.diskDriver);
  const filters = a.filters && typeof a.filters === 'object' ? { disk: list(a.filters.disk), volumes: list(a.filters.volumes) } : null;
  const native = disk?.service.toLowerCase() === 'nvmedisk';
  if (!controller && !native) return notRead(a.error || 'Windows lists no driver for this drive', { system: 'windows', filters });
  let words;
  if (native) words = `Native Windows NVMe driver (${file(disk)})`;
  else {
    const service = controller.service.toLowerCase(), kind = WINDOWS_KINDS.find(([front]) => service.startsWith(front))?.[1];
    if (service === 'stornvme') {
      words = !disk ? `Windows NVMe driver (${file(controller)}); the disk's driver was not read`
        : disk.service.toLowerCase() === 'disk' ? `Standard Windows NVMe driver (disk.sys with ${file(controller)})`
          : `Windows NVMe driver (${file(controller)}) with ${disk.file} on the disk`;
    } else words = kind ? `${kind} (${file(controller)})` : `Storage driver ${controller.service} (${file(controller)})`;
  }
  return { status: 'read', system: 'windows', text: words, reason: null, native, note: SIT_HIGHER, controller, disk, filters };
}

const listedNumber = (d) => { const m = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(d?.path ?? ''); return m ? Number(m[1]) : null; };
const VOLUME = /^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$/;
const DEVICE_ID = (id) => typeof id === 'string' && id.length > 0 && id.length <= 400 && !/[\u0000-\u001f]/.test(id);

// rows: the listing's own rows (Number, PnpId, Partitions[].AccessPaths). Only disks in them are asked about.
export function windowsDriverArgs(rows) {
  return rows.filter((r) => Number.isSafeInteger(r?.Number) && r.Number >= 0 && r.Number <= 4096 && DEVICE_ID(r.PnpId)).flatMap((r) => {
    const volumes = (Array.isArray(r.Partitions) ? r.Partitions : []).flatMap((p) => (Array.isArray(p?.AccessPaths) ? p.AccessPaths : [])).filter((p) => typeof p === 'string' && VOLUME.test(p));
    return ['--disk', String(r.Number), '--id', r.PnpId, ...[...new Set(volumes)].flatMap((v) => ['--volume', v])];
  });
}

const HELPER = { 'binary-missing': 'the helper program dist/native-probe.exe is missing', 'disabled-by-env': 'the helper program is turned off', timeout: 'the helper program did not answer in time' };

// One helper call for all listed disks. Never fails the listing.
export async function attachWindowsDrivers(devices, rows, nativeProbe) {
  if (!devices.length) return devices;
  const args = windowsDriverArgs(rows);
  let answers = new Map(), why = null;
  if (args.length) {
    try {
      const res = await nativeProbe('drivers', args, { platform: 'win32', timeoutMs: 5000 });
      if (!res?.used) why = HELPER[res?.reason] ?? `the helper program could not run (${res?.reason ?? 'no reason reported'})`;
      else if (!res.ok) why = `the helper program answered: ${res.error ?? 'no reason reported'}`;
      else if (Array.isArray(res.data?.drives)) answers = new Map(res.data.drives.filter((d) => d && typeof d === 'object').map((d) => [d.disk, d]));
    } catch (e) { why = e.message; }
  }
  const named = new Set(rows.filter((r) => DEVICE_ID(r?.PnpId)).map((r) => r.Number));
  return devices.map((d) => {
    const n = listedNumber(d);
    const driverStack = !named.has(n) ? notRead('Windows named no device ID for this disk', { system: 'windows', filters: null })
      : why ? notRead(why, { system: 'windows', filters: null })
        : answers.has(n) ? windowsDriverWords(answers.get(n)) : notRead('the helper program sent no answer for this disk', { system: 'windows', filters: null });
    return { ...d, driverStack };
  });
}

// ---- Linux ----
const LINUX_KINDS = {
  nvme: 'Linux NVMe driver', ahci: 'AHCI, the Linux SATA driver', uas: 'USB storage with UASP', 'usb-storage': 'Old USB storage, Bulk-Only',
  mpt3sas: 'Linux Broadcom SAS driver', megaraid_sas: 'Linux MegaRAID driver', virtio_blk: 'Linux driver for virtual disks', virtio_scsi: 'Linux driver for virtual disks',
  nvme_tcp: 'Linux NVMe over TCP driver', nvme_rdma: 'Linux NVMe over RDMA driver', nvme_fc: 'Linux NVMe over Fibre Channel driver',
};
// Drivers of the SCSI disk itself, which lie above the one looked for, and of buses, which lie below it.
const ABOVE = new Set(['sd', 'sr', 'sg']);
const BUS = new Set(['usb', 'xhci_hcd', 'xhci-pci', 'ehci-pci', 'pcieport']);
const realIo = () => ({ realpath, readFile: (p) => readFile(p, 'utf8'), readdir, release: os.release() });
const ask = async (fn) => { try { return await fn(); } catch { return null; } };
const base = (p) => path.posix.basename(p);

// The controller's own sysfs folder. With native NVMe multipath the disk hangs on the subsystem, which lists its controllers.
async function controllerFolder(name, io) {
  const dev = await io.realpath(`/sys/block/${name}/device`);
  if (!/\/nvme-subsystem\/nvme-subsys\d+$/.test(dev)) return dev;
  const controller = (await io.readdir(dev)).filter((n) => /^nvme\d+$/.test(n)).sort()[0];
  return controller ? io.realpath(`/sys/class/nvme/${controller}`) : dev;
}

async function driverOf(name, io) {
  const start = await controllerFolder(name, io);
  if (/\/nvme-fabrics\//.test(start)) {
    const transport = (await ask(() => io.readFile(`/sys/class/nvme/${base(start)}/transport`)))?.trim();
    return /^(tcp|rdma|fc)$/.test(transport ?? '') ? { service: `nvme_${transport}`, module: `nvme_${transport}`, behindVmd: false } : null;
  }
  let found = null, behindVmd = false;
  for (let at = start, i = 0; i < 32 && at.startsWith('/sys/') && at !== '/sys/devices'; at = path.posix.dirname(at), i++) {
    const link = await ask(() => io.realpath(`${at}/driver`));
    if (!link) continue;
    const service = base(link);
    if (service === 'vmd') behindVmd = true;
    if (found || ABOVE.has(service)) continue;
    if (BUS.has(service)) break;
    const module = await ask(() => io.realpath(`${at}/driver/module`));
    found = { service: text(service, 60), module: module ? base(module) : service.replaceAll('-', '_') };
  }
  return found && { ...found, behindVmd };
}

// What a layer is, never what it is called: its own name can be private.
async function layerKind(name, io) {
  const at = `/sys/block/${name}`;
  const uuid = (await ask(() => io.readFile(`${at}/dm/uuid`)))?.trim() ?? null;
  if (uuid !== null) {
    return /^CRYPT-/.test(uuid) ? 'encryption (dm-crypt)' : /^LVM-/.test(uuid) ? 'logical volumes (LVM)' : /^mpath-/.test(uuid) ? 'several paths to one disk (multipath)' : 'device-mapper layer';
  }
  const level = (await ask(() => io.readFile(`${at}/md/level`)))?.trim();
  if (level !== undefined) return /^[a-z0-9]{1,12}$/.test(level) ? `software RAID (md, ${level})` : 'software RAID (md)';
  if (/^bcache\d+$/.test(name)) return 'SSD cache (bcache)';
  return 'another block layer';
}

// Holders of the disk, of its partitions and of the layers above, each once. null: not read.
async function layersOf(name, io) {
  const holders = async (folder) => ((await ask(() => io.readdir(`${folder}/holders`))) ?? []).filter((n) => /^[\w!-]+$/.test(n));
  const partitions = async (folder) => {
    const out = [];
    for (const entry of (await ask(() => io.readdir(folder))) ?? []) {
      if (await ask(() => io.readFile(`${folder}/${entry}/partition`)) !== null) out.push(`${folder}/${entry}`);
    }
    return out;
  };
  const top = `/sys/block/${name}`;
  if (await ask(() => io.readdir(`${top}/holders`)) === null) return null;
  const waiting = [...await holders(top)];
  for (const p of await partitions(top)) waiting.push(...await holders(p));
  const seen = new Set(), kinds = new Set();
  while (waiting.length && seen.size < 64) {
    const next = waiting.pop();
    if (seen.has(next)) continue;
    seen.add(next);
    kinds.add(await layerKind(next, io));
    const folder = `/sys/block/${next}`;
    waiting.push(...await holders(folder));
    for (const p of await partitions(folder)) waiting.push(...await holders(p));
  }
  return [...kinds];
}

export function linuxDriverWords({ service, version, kernel, behindVmd }) {
  const words = LINUX_KINDS[service] ?? 'Linux storage driver';
  const said = version ? `${service} ${version}` : `${service}, part of kernel ${kernel}`;
  return `${words}${behindVmd ? ' behind Intel VMD' : ''} (${said})`;
}

export async function readLinuxDriver(devicePath, io = realIo()) {
  const name = /^\/dev\/([a-z0-9]+)$/.exec(devicePath ?? '')?.[1];
  if (!name) return notRead('this device has no plain disk name', { system: 'linux', layers: null });
  try {
    const layers = await layersOf(name, io);
    let found = null, reason = 'no driver is listed for this drive in sysfs';
    try { found = await driverOf(name, io); } catch (e) { reason = `sysfs could not be read (${e.code ?? e.message})`; }
    if (!found) return notRead(reason, { system: 'linux', layers });
    const version = text((await ask(() => io.readFile(`/sys/module/${found.module}/version`))) ?? '', 60) || null;
    const kernel = text(io.release, 60) || 'unknown';
    return { status: 'read', system: 'linux', text: linuxDriverWords({ ...found, version, kernel }), reason: null, native: false, note: SIT_HIGHER, service: found.service, version, layers };
  } catch (e) { return notRead(e.message, { system: 'linux', layers: null }); }
}
