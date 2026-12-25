// Read-only NVMe data collection: Identify, standard log pages, Get Features and the
// vendor log pages a drive lists.
// Windows: IOCTL_STORAGE_QUERY_PROPERTY with STORAGE_PROTOCOL_SPECIFIC_DATA (StorNVMe),
//   via a fixed C# snippet compiled by the built-in Windows PowerShell. No pass-through
//   IOCTL is used here, so only Identify, Get Log Page and Get Features can be sent.
//   The TCG locking read (tcg.js) is separate: Security Receive only, through SCSI
//   pass-through on Windows (administrator) and nvme-cli on Linux (root).
// Linux: nvme-cli id-ctrl / id-ns / get-log / get-feature.
// Both return the same raw-buffer shape, decoded by nvme-decode.js.
import { execFile } from 'node:child_process';
import { readlink } from 'node:fs/promises';
import { promisify } from 'node:util';
import { windowsPowershellPath } from './devices.js';
import { LOG_PAGES, FEATURES as ALL_FEATURES, UNREQUESTED_FEATURES, decodeAll, decodeIdentifyNamespace, isIdentifyController } from './nvme-decode.js';
import { linuxController } from '../erase/erase-plan.js';
import { controllerReport } from './controller-id.js';
import { queryTcg } from '../tcg/tcg.js';
import { runNativeProbe } from './native-probe.js';
const run = promisify(execFile);
const FEATURES = ALL_FEATURES.filter(([fid]) => !UNREQUESTED_FEATURES.has(fid));

export const NVME_QUERY_CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserNvme {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);
  public static string Access = ""; public static uint LastDw0 = 0;
  public static SafeFileHandle Open(int disk) {
    string p = "\\\\.\\PhysicalDrive" + disk;
    // GENERIC_READ first (needs administrator), then no-access handle (query IOCTLs are FILE_ANY_ACCESS).
    uint[] modes = { 0x80000000u, 0u }; string[] names = { "read", "query-only" }; int err = 0;
    for (int i = 0; i < modes.Length; i++) {
      SafeFileHandle h = CreateFileW(p, modes[i], 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
      if (!h.IsInvalid) { Access = names[i]; return h; }
      err = Marshal.GetLastWin32Error();
    }
    throw new Win32Exception(err);
  }
  static void W(byte[] b, int o, int v) { BitConverter.GetBytes(v).CopyTo(b, o); }
  // propertyId 49 = StorageAdapterProtocolSpecificProperty, 50 = StorageDeviceProtocolSpecificProperty
  // dataType 1 = NVMeDataTypeIdentify, 2 = NVMeDataTypeLogPage, 3 = NVMeDataTypeFeature
  public static byte[] Query(SafeFileHandle h, int propertyId, int dataType, int value, int subValue, int length) {
    const int head = 8, psd = 40; // FIELD_OFFSET(STORAGE_PROPERTY_QUERY, AdditionalParameters), sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA)
    byte[] buf = new byte[head + psd + length];
    W(buf, 0, propertyId); W(buf, 4, 0);
    W(buf, head + 0, 3); W(buf, head + 4, dataType); W(buf, head + 8, value); W(buf, head + 12, subValue);
    W(buf, head + 16, length > 0 ? psd : 0); W(buf, head + 20, length);
    if (dataType == 2) W(buf, head + 36, 1); // SubValue4: Retain Asynchronous Event
    int ret;
    if (!DeviceIoControl(h, 0x2D1400, buf, buf.Length, buf, buf.Length, out ret, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
    // Output: STORAGE_PROTOCOL_DATA_DESCRIPTOR { Version, Size, STORAGE_PROTOCOL_SPECIFIC_DATA }
    int off = BitConverter.ToInt32(buf, 8 + 16), len = BitConverter.ToInt32(buf, 8 + 20);
    LastDw0 = BitConverter.ToUInt32(buf, 8 + 24); // FixedProtocolReturnData = completion dword 0
    if (length == 0) return new byte[0];
    if (off < psd || len <= 0 || 8 + off + len > buf.Length) throw new Exception("malformed protocol data descriptor");
    byte[] data = new byte[len]; Array.Copy(buf, 8 + off, data, 0, len); return data;
  }
  // StorageDeviceTrimProperty (PropertyId 8, PropertyStandardQuery): DEVICE_TRIM_DESCRIPTOR
  // { Version, Size, BOOLEAN TrimEnabled } - whether the storage stack passes TRIM to this disk.
  public static bool TrimEnabled(SafeFileHandle h) {
    byte[] q = new byte[12]; W(q, 0, 8); W(q, 4, 0);
    byte[] o = new byte[12]; int ret;
    if (!DeviceIoControl(h, 0x2D1400, q, q.Length, o, o.Length, out ret, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
    if (ret < 9) throw new Exception("short DEVICE_TRIM_DESCRIPTOR");
    return o[8] != 0;
  }
}`;

// [name, property, fallbackProperty, dataType, value, subValue, length]
export const WINDOWS_QUERIES = Object.freeze([
  ['identifyController', 49, 50, 1, 1, 0, 4096],
  ['identifyNamespace', 50, 50, 1, 0, 1, 4096],
  ...Object.entries(LOG_PAGES).map(([name, p]) => [`log:${name}`, 49, 50, 2, p.id, 0, p.length]),
  ...FEATURES.map(([fid, , len]) => [`feat:${fid}`, 49, 50, 3, fid, 0, len]),
]);
// Vendor log reads: 4096 bytes first, then 512 (some controllers reject longer reads).
export const vendorLogQueries = (ids, length = 4096) => ids.map(id => [length === 4096 ? `vlog:${id}` : `vlog:${id}:${length}`, 49, 50, 2, id, 0, length]);

export function windowsQueryScript(diskNumber, list = WINDOWS_QUERIES) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('invalid disk number');
  if (!list.every(q => /^[a-zA-Z0-9:]+$/.test(q[0]) && q.slice(1).every(Number.isSafeInteger) && [1, 2, 3].includes(q[3]))) throw new RangeError('invalid query list');
  // The comma in front keeps a list of one query a list: PowerShell takes @(@(1,2)) for @(1,2).
  const queries = list.map(q => `,@('${q[0]}',${q.slice(1).join(',')})`).join(' + ');
  return `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${NVME_QUERY_CSHARP}
'@
$out = [ordered]@{ build = [Environment]::OSVersion.Version.Build; access = $null; sections = [ordered]@{} }
try { $h = [FlashEraserNvme]::Open(${diskNumber}) } catch { $out.openError = $_.Exception.InnerException.Message; if (-not $out.openError) { $out.openError = $_.Exception.Message }; ConvertTo-Json $out -Depth 4 -Compress; exit }
$out.access = [FlashEraserNvme]::Access
try {
  foreach ($q in @(${queries})) {
    $r = $null; $ok = $false; $errs = @()
    foreach ($prop in @($q[1], $q[2]) | Select-Object -Unique) {
      try { $r = [Convert]::ToBase64String([FlashEraserNvme]::Query($h, $prop, $q[3], $q[4], $q[5], $q[6])); $ok = $true; break }
      catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $errs += "property $($prop): $m" }
    }
    if ($ok) { $out.sections[$q[0]] = @{ data = $r; dw0 = [FlashEraserNvme]::LastDw0 } } else { $out.sections[$q[0]] = @{ error = ($errs -join '; ') } }
  }
} finally { $h.Dispose() }
ConvertTo-Json $out -Depth 4 -Compress`;
}

const emptyRaw = () => ({ identifyController: null, identifyNamespace: null, logs: {}, features: {}, vendorLogs: {}, errors: {} });
const hexId = id => `0x${Number(id).toString(16)}`;

// Windows error text -> what it means for an NVMe query through StorNVMe.
export function explainWindowsError(msg) {
  const m = String(msg ?? '');
  if (/Incorrect function/i.test(m)) return `not passed by the Windows NVMe driver (StorNVMe answers "Incorrect function" for requests it does not forward) [${m}]`;
  if (/I\/O device error/i.test(m)) return `the drive rejected the request (usually: not supported by this drive) [${m}]`;
  if (/Access is denied/i.test(m)) return `needs administrator [${m}]`;
  return m;
}

export function rawFromWindows(json, raw = emptyRaw()) {
  if (json.openError) raw.errors.open = json.openError;
  const vendorErrors = {};
  for (const [name, s] of Object.entries(json.sections || {})) {
    const buf = s.error ? null : Buffer.from(String(s.data ?? ''), 'base64');
    if (name.startsWith('feat:')) {
      raw.features[Number(name.slice(5))] = s.error ? { error: explainWindowsError(s.error) } : { dw0: Number(s.dw0) >>> 0, data: buf.length ? buf : null };
      continue;
    }
    if (name.startsWith('vlog:')) {
      const id = hexId(name.split(':')[1]);
      if (buf && buf.length && !raw.vendorLogs[id]) raw.vendorLogs[id] = buf;
      else if (s.error) (vendorErrors[id] ||= []).push(s.error);
      continue;
    }
    const key = name.startsWith('log:') ? name.slice(4) : name;
    if (s.error) { raw.errors[key] = s.error; continue; }
    if (name.startsWith('log:')) raw.logs[key] = buf; else raw[key] = buf;
  }
  for (const [id, errs] of Object.entries(vendorErrors)) if (!raw.vendorLogs[id]) raw.errors[`vendorLog ${id}`] = errs[0];
  return raw;
}

// Vendor log IDs to read: the ones the drive lists in log 00h, or all C0h-FFh when the
// user opted in to probing (Get Log Page is a read, but unlisted vendor logs are undocumented).
export function vendorLogIds(supportedLogs, probe) {
  if (probe) return [...Array(64).keys()].map(i => 0xc0 + i);
  return supportedLogs?.vendor ?? [];
}
function supportedFrom(raw) {
  try { return raw.logs.supportedLogs ? LOG_PAGES.supportedLogs.decode(raw.logs.supportedLogs) : null; } catch { return null; }
}

// Optional logs and features are requested only when Identify Controller says the drive
// supports them; an unsupported request adds an entry to the drive's error log (seen on
// one drive: about 6 new entries per read before this check).
const OPTIONAL_LOGS = new Set(['supportedLogs', 'featureSupport', 'commandEffects', 'sanitize', 'selfTest']);
const OPTIONAL_FEATURES = new Set([0x06, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11]);
export function optionalSupport(idBuf) {
  const ok = Buffer.isBuffer(idBuf) && idBuf.length >= 4096;
  const ver = ok ? idBuf.readUInt32LE(80) : 0, major = ver >>> 16;
  const allow = new Set();
  if (!ok) return allow;
  if (major >= 2) { allow.add('supportedLogs'); allow.add('featureSupport'); }        // log 00h, 12h: NVMe 2.0
  if (idBuf[261] & 0x20) allow.add('supportedLogs');                                 // LPA bit 5: log 00h listed
  if (idBuf[261] & 0x02) allow.add('commandEffects');                                 // LPA bit 1
  if (idBuf.readUInt32LE(328) & 0x7) allow.add('sanitize');                           // SANICAP CES/BES/OWS
  if (idBuf[256] & 0x10) allow.add('selfTest');                                       // OACS bit 4
  if (idBuf[525] & 0x01) allow.add(0x06);                                             // VWC bit 0
  if (idBuf[265] & 0x01) allow.add(0x0c);                                             // APSTA
  if (idBuf.readUInt32LE(272) > 0) allow.add(0x0d);                                   // HMPRE
  if (idBuf.readUInt16LE(520) & 0x40) allow.add(0x0e);                                // ONCS timestamp
  if (idBuf.readUInt16LE(320) > 0) allow.add(0x0f);                                   // KAS
  if (idBuf.readUInt16LE(322) & 0x01) allow.add(0x10);                                // HCTMA
  if (idBuf.readUInt32LE(96) & 0x02) allow.add(0x11);                                 // CTRATT bit 1: Non-Operational Power State Permissive Mode
  return allow;
}
// A driver that reports success with another page: nothing it said through that query can be trusted except the health
// and namespace pages, which prove themselves. (Intel RST answers 0 for settings the drive has.)
export function dropUntrusted(raw) {
  if (!raw.identifyController || isIdentifyController(raw.identifyController)) return raw;
  raw.identifyController = null; raw.features = {};
  raw.errors.identifyController = 'the storage driver did not return the drive\'s own Identify Controller page';
  return raw;
}
const isOptional = q => (q[0].startsWith('log:') && OPTIONAL_LOGS.has(q[0].slice(4))) || (q[0].startsWith('feat:') && OPTIONAL_FEATURES.has(Number(q[0].slice(5))));
const allowed = (q, allow) => q[0].startsWith('log:') ? allow.has(q[0].slice(4)) : allow.has(Number(q[0].slice(5)));

// Which namespace a Windows disk is. Windows has no documented disk-to-NSID mapping: Microsoft's
// "Working with NVMe drives" says StorageDeviceProtocolSpecificProperty is a device/namespace request and
// that a namespace appears as a physical drive, and its examples use SubValue 0 only; whether StorNVMe
// passes SubValue on as the NSID or substitutes the disk's own is unproven (smartmontools os_win32.cpp
// sends NSID FFFFFFFFh with "TODO: Get NSID of current device"). So with more than one possible
// namespace (Identify Controller NN > 1) every NSID up to 32 is read and the one that belongs to this
// disk is kept: its EUI-64 or NGUID equals the disk's reported unique ID or serial, else (only when the
// probe covered every NSID up to NN) its size (NSZE x LBA size) equals the disk's size; exactly one may
// match, and identical answers for every NSID mean StorNVMe substituted this disk's own namespace. An
// inactive NSID returns zeros and never matches (NVMe Base 2.1 states this for CNS 08h). Unresolved
// means no Identify Namespace data, never NSID 1's by default.
export const MAX_NSID_PROBE = 32;
export function pickNamespace(device, candidates, { complete = true } = {}) {
  const ids = [device?.serial, device?.reportedUniqueId].map(norm).filter(Boolean), size = Number(device?.size ?? device?.sizeBytes) || null;
  const rows = [];
  for (const c of candidates) {
    if (!Buffer.isBuffer(c.buf) || c.buf.length < 4096 || c.buf.every((v) => v === 0)) continue;
    let ns; try { ns = decodeIdentifyNamespace(c.buf); } catch { continue; }
    const lba = ns.formats.find((f) => f.inUse)?.lbaBytes ?? null, bytes = lba ? Number(ns.sizeBlocks) * lba : null;
    rows.push({ nsid: c.nsid, buf: c.buf, byId: [ns.eui64, ns.nguid].map(norm).some((v) => v && ids.includes(v)), bySize: size !== null && bytes === size, bytes });
  }
  const byId = rows.filter((r) => r.byId), bySize = rows.filter((r) => r.bySize);
  const one = (list, by) => (list.length === 1 ? { nsid: list[0].nsid, buf: list[0].buf, by } : null);
  const sameData = (list) => list.length > 1 && list.every((r) => r.buf.equals(list[0].buf));
  return one(byId, 'EUI-64 or NGUID equals the disk unique ID') ?? (complete ? one(bySize, 'namespace size equals the disk size') : null)
    // StorNVMe may answer every NSID on a disk handle with that disk's own namespace: identical data is still this disk.
    ?? (sameData(byId.length ? byId : bySize) ? { nsid: null, buf: (byId.length ? byId : bySize)[0].buf, by: 'every NSID returned the same namespace data for this disk' } : null)
    ?? { nsid: null, buf: null, by: null, reason: !complete && !byId.length && bySize.length ? `only NSIDs up to ${MAX_NSID_PROBE} were read and no identifier matched; a size match alone is not trusted when the probe did not cover every namespace`
      : rows.length ? `${byId.length || bySize.length} namespaces match this disk (need exactly one): ${rows.map((r) => `NSID ${r.nsid} ${r.bytes ?? '?'} bytes`).join(', ')}` : 'no namespace data read' };
}
export const namespaceQueries = (nn) => Array.from({ length: Math.max(0, Math.min(nn, MAX_NSID_PROBE) - 1) }, (_, i) => [`identifyNamespace:${i + 2}`, 50, 50, 1, 0, i + 2, 4096]);

async function windowsRaw(device, execute, probeVendorLogs, nativeProbe) {
  const m = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device.path || '');
  if (!m) throw new Error('Windows disk number not reported');
  if (execute === run || nativeProbe) {
    const res = await (nativeProbe ?? runNativeProbe)('nvme-query', ['--disk', m[1], '--mode', 'full', ...(probeVendorLogs ? ['--probe-vendor'] : [])], { timeoutMs: 60000 });
    if (res?.used && res.ok && res.data) {
      const json = res.data;
      const raw = dropUntrusted(rawFromWindows(json));
      raw.storageDriver = json.storageDriver ?? null;
      const nn = raw.identifyController?.length >= 4096 ? raw.identifyController.readUInt32LE(516) : 0;
      if (nn > 1 && !json.openError) {
        const candidates = [{ nsid: 1, buf: raw.identifyNamespace }];
        for (const [k, v] of Object.entries(json.sections || {})) {
          if (k.startsWith('identifyNamespace:') && !v.error) candidates.push({ nsid: Number(k.split(':')[1]), buf: Buffer.from(String(v.data ?? ''), 'base64') });
        }
        const pick = pickNamespace(device, candidates, { complete: nn <= MAX_NSID_PROBE });
        raw.identifyNamespace = pick.buf; raw.namespace = { id: pick.nsid, by: pick.by, maxNamespaces: nn, probed: Math.min(nn, MAX_NSID_PROBE) };
        if (!pick.buf) raw.errors.identifyNamespace = `namespace of this disk not resolved: ${pick.reason}`;
      } else if (raw.identifyNamespace) raw.namespace = nn === 1 ? { id: 1, by: 'the controller supports one namespace', maxNamespaces: 1 } : { id: null, by: 'namespace count not read: data as Windows returned it for this disk (requested as NSID 1)', maxNamespaces: null };
      return { raw, osBuild: Number.isSafeInteger(json.build) ? json.build : null, access: json.access ?? null };
    }
  }
  const runScript = async list => JSON.parse((await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', windowsQueryScript(Number(m[1]), list)], { timeout: 120000, windowsHide: true, maxBuffer: 16 * 1024 * 1024 })).stdout);
  const json = await runScript(WINDOWS_QUERIES.filter(q => !isOptional(q)));
  const raw = dropUntrusted(rawFromWindows(json));
  // The namespace of this disk (see pickNamespace).
  const nn = raw.identifyController?.length >= 4096 ? raw.identifyController.readUInt32LE(516) : 0;
  if (nn > 1 && !json.openError) {
    const candidates = [{ nsid: 1, buf: raw.identifyNamespace }];
    try { const j = await runScript(namespaceQueries(nn)); for (const [k, v] of Object.entries(j.sections || {})) if (!v.error) candidates.push({ nsid: Number(k.split(':')[1]), buf: Buffer.from(String(v.data ?? ''), 'base64') }); }
    catch (e) { raw.errors.namespaces = `namespace read failed: ${e.message}`; }
    const pick = pickNamespace(device, candidates, { complete: nn <= MAX_NSID_PROBE });
    raw.identifyNamespace = pick.buf; raw.namespace = { id: pick.nsid, by: pick.by, maxNamespaces: nn, probed: Math.min(nn, MAX_NSID_PROBE) };
    if (!pick.buf) raw.errors.identifyNamespace = `namespace of this disk not resolved: ${pick.reason}`;
  } else if (raw.identifyNamespace) raw.namespace = nn === 1 ? { id: 1, by: 'the controller supports one namespace', maxNamespaces: 1 } : { id: null, by: 'namespace count not read: data as Windows returned it for this disk (requested as NSID 1)', maxNamespaces: null };
  const allow = optionalSupport(raw.identifyController);
  const second = WINDOWS_QUERIES.filter(q => isOptional(q) && allowed(q, allow));
  const pass = async (label, list) => { try { rawFromWindows(await runScript(list), raw); } catch (e) { raw.errors[label] = `read pass failed: ${e.message}`; } };
  if (second.length && !json.openError) await pass('optional logs and features', second);
  const ids = vendorLogIds(supportedFrom(raw), probeVendorLogs);
  if (ids.length && !json.openError) {
    await pass('vendor logs', vendorLogQueries(ids));
    const retry = ids.filter(id => !raw.vendorLogs[hexId(id)]);
    if (retry.length) { for (const id of retry) delete raw.errors[`vendorLog ${hexId(id)}`]; await pass('vendor logs (512 B)', vendorLogQueries(retry, 512)); }
  }
  return { raw, osBuild: Number.isSafeInteger(json.build) ? json.build : null, access: json.access ?? null };
}

// The controller is resolved through sysfs, not by trimming the name: with native
// multipath the X in nvmeXnY is a subsystem instance, not a controller.
export async function resolveLinuxController(nsPath, { link = readlink } = {}) {
  const m = typeof nsPath === 'string' && /^\/dev\/(nvme\d+n\d+)$/.exec(nsPath);
  if (!m) return null;
  let target;
  try { target = await link(`/sys/block/${m[1]}/device`); } catch { return null; }
  const base = String(target).split('/').pop();
  return /^nvme\d+$/.test(base) ? `/dev/${base}` : null;
}

const norm = v => typeof v === 'string' ? v.replace(/^(eui|nvme|naa)\./i, '').replace(/[^0-9a-z]/gi, '').toUpperCase().replace(/^0+/, '') : '';
// Ties the Identify data to the inventory entry it was read for.
export function checkIdentity(device, id, ns) {
  const fromOs = [device?.serial, device?.reportedUniqueId].map(norm).filter(Boolean);
  const fromDrive = [['serial', id?.serial], ['eui64', ns?.eui64], ['nguid', ns?.nguid]].map(([k, v]) => [k, norm(v)]).filter(([, v]) => v);
  if (!fromOs.length || !fromDrive.length) return { result: 'unknown', reason: 'identifiers missing' };
  const hit = fromDrive.find(([, v]) => fromOs.includes(v));
  return hit ? { result: 'match', field: hit[0] } : { result: 'mismatch', os: fromOs, drive: Object.fromEntries(fromDrive) };
}

export const parseFeatureValue = text => { const m = /value:\s*(?:0x)?([0-9a-f]+)/i.exec(text); return m ? parseInt(m[1], 16) >>> 0 : null; };

// Error Recovery belongs to a namespace. Asked without one, nvme-cli names all of them, which a drive may refuse and log as an error.
const NAMESPACE_FEATURES = new Set([0x05]);
async function linuxRaw(device, execute, link, probeVendorLogs) {
  const loc = linuxController(device.path);
  if (!loc) throw new Error('not a /dev/nvmeXnY path');
  loc.controller = await resolveLinuxController(device.path, { link });
  if (!loc.controller) throw new Error('controller not resolved through sysfs');
  let nvme = null;
  const raw = emptyRaw();
  // Linux drives NVMe itself, also behind Intel VMD, so the drive and its PCIe function are never hidden.
  raw.storageDriver = { name: "Linux's NVMe driver", service: 'nvme', version: null, route: "Linux's NVMe driver, with nvme-cli", experimental: false, hidesDrive: false, reason: null };
  const call = async (key, args, set, { quiet = false } = {}) => {
    for (const exe of nvme ? [nvme] : ['/usr/sbin/nvme', '/usr/bin/nvme']) {
      try { const { stdout } = await execute(exe, args, { timeout: 30000, encoding: 'buffer', maxBuffer: 1024 * 1024 }); nvme = exe; set(Buffer.from(stdout)); return true; }
      catch (e) {
        if (e.code === 'ENOENT' && !nvme) continue;
        if (!quiet) raw.errors[key] = e.killed ? 'timeout' : String(e.stderr || e.message).trim().split('\n')[0].slice(0, 300);
        return false;
      }
    }
    raw.errors[key] = 'nvme-cli not installed (apt install nvme-cli)';
    return false;
  };
  await call('identifyController', ['id-ctrl', loc.controller, '-b'], b => { raw.identifyController = b; });
  await call('identifyNamespace', ['id-ns', device.path, '-b'], b => { raw.identifyNamespace = b; });
  const allow = optionalSupport(raw.identifyController);
  for (const [name, p] of Object.entries(LOG_PAGES)) {
    if (OPTIONAL_LOGS.has(name) && !allow.has(name)) continue;
    await call(name, ['get-log', loc.controller, `--log-id=${p.id}`, `--log-len=${p.length}`, '--rae', '-b'], b => { raw.logs[name] = b; });
  }
  for (const [fid, name, len] of FEATURES) {
    if (OPTIONAL_FEATURES.has(fid) && !allow.has(fid)) continue;
    const key = `feature ${name}`;
    let dw0 = null, data = null;
    const ok = await call(key, ['get-feature', loc.controller, `--feature-id=${fid}`, ...(NAMESPACE_FEATURES.has(fid) ? [`--namespace-id=${loc.namespace}`] : [])], b => { dw0 = parseFeatureValue(b.toString('latin1')); });
    if (ok && len) await call(`${key} data`, ['get-feature', loc.controller, `--feature-id=${fid}`, `--data-len=${len}`, '-b'], b => { data = b.length ? b : null; });
    raw.features[fid] = ok && dw0 != null ? { dw0, data } : { error: raw.errors[key] ?? 'value not reported' };
    delete raw.errors[key];
  }
  for (const id of vendorLogIds(supportedFrom(raw), probeVendorLogs)) {
    const set = b => { raw.vendorLogs[hexId(id)] = b; };
    if (!await call(`vendorLog ${hexId(id)}`, ['get-log', loc.controller, `--log-id=${id}`, '--log-len=4096', '--rae', '-b'], set, { quiet: true }))
      await call(`vendorLog ${hexId(id)}`, ['get-log', loc.controller, `--log-id=${id}`, '--log-len=512', '--rae', '-b'], set);
  }
  raw.namespace = { id: loc.namespace, by: 'Linux namespace device node' };
  return { raw, osBuild: null, access: process.getuid?.() === 0 ? 'root' : 'user', controller: loc.controller };
}

// Light self-test status read for polling: Identify Controller, Identify Namespace (for the identity
// check) and log 06h only, in one PowerShell run on Windows (three nvme-cli calls on Linux). No
// features, vendor logs or TCG. On a multi-namespace drive Windows answers Identify Namespace for
// NSID 1, so the identity check can come back unknown there; the caller then needs the full read.
export const SELF_TEST_POLL_QUERIES = Object.freeze(WINDOWS_QUERIES.filter(q => ['identifyController', 'identifyNamespace', 'log:selfTest'].includes(q[0])));
export async function querySelfTestPoll(device, { platform = process.platform, execute = run, link = readlink, nativeProbe } = {}) {
  if (String(device?.bus || '').toLowerCase() !== 'nvme') return { status: 'unavailable', reason: 'not-reported-nvme' };
  const raw = emptyRaw();
  try {
    if (platform === 'win32') {
      const m = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device.path || '');
      if (!m) throw new Error('Windows disk number not reported');
      let json = null;
      if (execute === run || nativeProbe) {
        const res = await (nativeProbe ?? runNativeProbe)('nvme-query', ['--disk', m[1], '--mode', 'poll'], { timeoutMs: 30000 });
        if (res?.used && res.ok && res.data) json = res.data;
      }
      if (!json) json = JSON.parse((await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', windowsQueryScript(Number(m[1]), SELF_TEST_POLL_QUERIES)], { timeout: 60000, windowsHide: true, maxBuffer: 1024 * 1024 })).stdout);
      if (json.openError) throw new Error(`could not open the disk: ${explainWindowsError(json.openError)}`);
      rawFromWindows(json, raw);
    } else if (platform === 'linux') {
      if (!linuxController(device.path)) throw new Error('not a /dev/nvmeXnY path');
      const controller = await resolveLinuxController(device.path, { link });
      if (!controller) throw new Error('controller not resolved through sysfs');
      const get = async args => {
        for (const exe of ['/usr/sbin/nvme', '/usr/bin/nvme']) {
          try { return Buffer.from((await execute(exe, args, { timeout: 30000, encoding: 'buffer', maxBuffer: 1024 * 1024 })).stdout); }
          catch (e) { if (e.code !== 'ENOENT') throw e; }
        }
        throw new Error('nvme-cli not installed (apt install nvme-cli)');
      };
      raw.identifyController = await get(['id-ctrl', controller, '-b']);
      raw.identifyNamespace = await get(['id-ns', device.path, '-b']);
      raw.logs.selfTest = await get(['get-log', controller, `--log-id=${LOG_PAGES.selfTest.id}`, `--log-len=${LOG_PAGES.selfTest.length}`, '--rae', '-b']);
    } else return { status: 'unavailable', reason: 'unsupported-platform' };
  } catch (e) { return { status: 'unavailable', reason: String(e.stderr || e.message).trim().split('\n')[0].slice(0, 300) }; }
  let decoded; try { decoded = decodeAll(raw); } catch (e) { return { status: 'unavailable', reason: `decode failed: ${e.message}` }; }
  const identity = checkIdentity(device, decoded.identifyController, decoded.identifyNamespace), log = decoded.logs?.selfTest ?? null;
  if (!log) return { status: 'unavailable', reason: raw.errors.selfTest ? explainWindowsError(raw.errors.selfTest) : 'self-test log not returned', identity };
  return { status: 'reported', identity, log };
}

// Progress of a sanitize that runs on a Windows disk (read only): Identify Controller, to tie the answer to the drive,
// and the Sanitize Status log. Both are allowed while a sanitize runs. Returns { running, percent }, or null when the
// read failed, another drive answered or the log is short; a caller shows no number then.
export const SANITIZE_PROGRESS_QUERIES = Object.freeze(WINDOWS_QUERIES.filter(q => ['identifyController', 'log:sanitize'].includes(q[0])));
export async function querySanitizeProgress(diskNumber, identifySerial, { execute = run } = {}) {
  try {
    const json = JSON.parse((await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', windowsQueryScript(diskNumber, SANITIZE_PROGRESS_QUERIES)], { timeout: 60000, windowsHide: true, maxBuffer: 1024 * 1024 })).stdout);
    const raw = rawFromWindows(json), id = raw.identifyController, log = raw.logs.sanitize;
    const key = s => String(s ?? '').replace(/[\s._]/g, '').toUpperCase();
    if (!id || !log || log.length < 4 || !key(identifySerial) || key(id.toString('latin1', 4, 24)) !== key(identifySerial)) return null;
    const running = (log.readUInt16LE(2) & 7) === 2;
    return { running, percent: running ? Math.round(log.readUInt16LE(0) / 65.536) / 10 : null };
  } catch { return null; }
}

// Returns decoded data plus raw hex of every buffer (vendor bytes are kept).
export async function queryNvme(device, { platform = process.platform, execute = run, link = readlink, probeVendorLogs = false, tcg = true, nativeProbe } = {}) {
  const source = platform === 'win32' ? 'Windows IOCTL_STORAGE_QUERY_PROPERTY (StorNVMe)' : platform === 'linux' ? 'nvme-cli' : null;
  if (!source) return { status: 'unavailable', reason: 'unsupported-platform' };
  if (String(device?.bus || '').toLowerCase() !== 'nvme') return { status: 'unavailable', reason: 'not-reported-nvme', source };
  let result;
  try { result = platform === 'win32' ? await windowsRaw(device, execute, probeVendorLogs, nativeProbe) : await linuxRaw(device, execute, link, probeVendorLogs); }
  catch (e) { return { status: 'unavailable', reason: e.message, source }; }
  const decoded = decodeAll(result.raw);
  const hex = obj => Object.fromEntries(Object.entries(obj).map(([k, v]) => [k, v.toString('hex')]));
  const rawHex = { identifyController: result.raw.identifyController?.toString('hex') ?? null, identifyNamespace: result.raw.identifyNamespace?.toString('hex') ?? null,
    logs: hex(result.raw.logs), vendorLogs: hex(result.raw.vendorLogs),
    features: Object.fromEntries(Object.entries(result.raw.features).filter(([, v]) => v.data).map(([k, v]) => [hexId(k), v.data.toString('hex')])) };
  const anything = decoded.identifyController || decoded.identifyNamespace || Object.keys(decoded.logs).length;
  const identity = checkIdentity(device, decoded.identifyController, decoded.identifyNamespace);
  const controllerInfo = decoded.identifyController ? controllerReport({ identifyController: decoded.identifyController, commandEffects: decoded.logs.commandEffects ?? null, supportedLogs: decoded.logs.supportedLogs ?? null }) : null;
  // TCG locking state (Security Receive, read only); sent only when OACS reports Security Send/Receive.
  const tcgState = tcg && decoded.identifyController ? await queryTcg(device, { platform, identifyController: decoded.identifyController, controller: result.controller ?? null, execute }) : null;
  const why = anything ? undefined : (result.raw.errors.open ? `could not open the disk: ${explainWindowsError(result.raw.errors.open)}` : Object.entries(result.raw.errors).slice(0, 3).map(([k, v]) => `${k}: ${explainWindowsError(v)}`).join('; ') || 'the drive returned no Identify data');
  return { status: anything ? 'reported' : 'unavailable', ...(why ? { reason: why } : {}), source, probeVendorLogs, storageDriver: result.raw.storageDriver ?? null, tcg: tcgState, access: result.access, osBuild: result.osBuild, controller: result.controller ?? null, namespace: result.raw.namespace ?? null, identity, controllerInfo, ...decoded, rawHex };
}
