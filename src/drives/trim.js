// TRIM / Deallocate: is it allowed, enabled and actually working on this drive? Read only.
// Facts gathered, each with its source:
//   OS allows it    Windows: `fsutil behavior query DisableDeleteNotify` (0 = TRIM sent, per NTFS/ReFS;
//                   readable without administrator). Linux: the block queue's discard limits.
//   Path enabled    Windows: StorageDeviceTrimProperty (IOCTL_STORAGE_QUERY_PROPERTY PropertyId 8,
//                   TrimEnabled) on a query-only handle. Linux: discard_max_bytes > 0.
//   Drive supports  NVMe Identify ONCS bit 2 (Dataset Management, i.e. Deallocate); DLFEAT says
//                   what deallocated blocks read back as.
//   Working         Windows: Storage Optimizer events (Application log, Microsoft-Windows-Defrag
//                   258 "successfully completed retrim on ... (X:)", 264 failures) per volume on
//                   this disk; the message text is localized, so only id + drive letter are parsed.
//                   Linux: fstrim.timer enabled, or volumes mounted with the discard option.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFile } from 'node:fs/promises';
import { windowsPowershellPath } from './devices.js';
import { NVME_QUERY_CSHARP } from './nvme-query.js';
import { runNativeProbe } from './native-probe.js';
const run = promisify(execFile);

export function parseFsutil(text) {
  const out = {};
  for (const m = /(NTFS|ReFS)?\s*DisableDeleteNotify\s*=\s*(\d)/gi; ;) { const r = m.exec(String(text)); if (!r) break; out[(r[1] || 'NTFS').toUpperCase()] = r[2] === '0'; }
  return out; // { NTFS: true (TRIM allowed), REFS: true }
}

// Storage Optimizer events -> last retrim result per drive letter.
export function parseOptimizerEvents(events, letters) {
  const want = new Set(letters.map((l) => l.toUpperCase())), last = {};
  for (const e of events) {
    const m = /\(([A-Z]):\)/i.exec(e.message || ''), letter = m?.[1]?.toUpperCase();
    if (!letter || !want.has(letter)) continue;
    if (!/retrim/i.test(e.message || '')) continue; // 258 also logs defragmentation, and 259 the analysis before a volume is shrunk
    if (last[letter] && last[letter].time >= e.time) continue;
    last[letter] = { time: e.time, ok: e.id === 258, id: e.id };
  }
  return last;
}

export function assessTrim({ fsutil = null, trimEnabled = null, oncs = null, deallocatedReads = null, retrims = {}, linux = null, filesystems = [] }) {
  const facts = [];
  const fsUsed = [...new Set(filesystems.map((f) => String(f).toUpperCase()))].filter((f) => f === 'NTFS' || f === 'REFS');
  const osAllows = linux ? linux.discardMaxBytes > 0 : fsUsed.length ? fsUsed.every((f) => fsutil?.[f] === true) : fsutil ? Object.values(fsutil).every(Boolean) : null;
  if (linux) facts.push(`Linux discard limits: granularity ${linux.discardGranularity ?? '?'} B, max ${linux.discardMaxBytes ?? '?'} B`);
  else if (fsutil) facts.push(`Windows sends TRIM: ${Object.entries(fsutil).map(([k, v]) => `${k} ${v ? 'yes' : 'NO (DisableDeleteNotify=1)'}`).join(', ')}`);
  if (trimEnabled != null) facts.push(`Storage driver reports TRIM ${trimEnabled ? 'enabled' : 'disabled'} for this disk`);
  const dsm = oncs == null ? null : Boolean(oncs & 4);
  if (dsm != null) facts.push(`Drive ${dsm ? 'supports' : 'does not support'} NVMe Deallocate (ONCS bit 2)${deallocatedReads && deallocatedReads !== 'not reported' ? `; deallocated blocks read as ${deallocatedReads}` : ''}`);
  const ret = Object.entries(retrims);
  for (const [l, r] of ret) facts.push(`${l}: last Storage Optimizer retrim ${r.ok ? 'succeeded' : 'FAILED'} ${r.time}`);
  if (linux?.fstrimTimer != null) facts.push(`fstrim.timer ${linux.fstrimTimer ? 'enabled' : 'not enabled'}`);
  if (linux?.discardMounts?.length) facts.push(`mounted with discard: ${linux.discardMounts.join(', ')}`);
  const active = osAllows !== false && trimEnabled !== false && dsm !== false && (osAllows === true || trimEnabled === true);
  // fstrim.timer trims mounted volumes only, and neither it nor a discard mount says how the last trim went.
  const working = ret.length ? ret.every(([, r]) => r.ok) : linux ? (linux.discardMounts?.length > 0 || (linux.fstrimTimer === true && linux.mounted !== false)) || null : null;
  const state = osAllows === false || trimEnabled === false || dsm === false ? 'off' : active && working === true ? 'active-working' : active ? (working === false ? 'active-failing' : 'active-unproven') : 'unknown';
  const summary = { off: 'TRIM is not reaching this drive', 'active-working': !linux ? 'TRIM is enabled end to end and recent retrims succeeded' : linux.discardMounts?.length ? 'TRIM is enabled; volumes on this disk are mounted with discard' : 'TRIM is enabled; fstrim.timer trims the mounted volumes on a schedule', 'active-failing': 'TRIM is enabled but the last retrim on a volume failed', 'active-unproven': filesystems.length ? 'TRIM is enabled; no retrim result found for this disk\'s volumes yet' : (linux ? linux.mounted === false ? 'TRIM is enabled; no volume of this disk is mounted, so nothing trims it now' : 'TRIM is enabled; nothing schedules it for this disk' : 'TRIM is enabled; the disk has no volumes, so Windows never retrims it'), unknown: 'TRIM state could not be read' }[state];
  return { state, summary, osAllows, trimEnabled, deallocateSupported: dsm, deallocatedReads, retrims, facts };
}

export function windowsTrimScript(diskNumber, { includeCSharp = true } = {}) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  const csharpBlock = includeCSharp ? `Add-Type -TypeDefinition @'\n${NVME_QUERY_CSHARP}\n'@\n` : '';
  const trimBlock = includeCSharp ? `try {
  $h = [FlashEraserNvme]::Open(${diskNumber})
  try { $o.trimEnabled = [FlashEraserNvme]::TrimEnabled($h) } finally { $h.Dispose() }
} catch { $o.trimError = $_.Exception.Message }\n` : '';
  return `$ErrorActionPreference='Stop'
${csharpBlock}$o = [ordered]@{}
try { $o.fsutil = (& fsutil behavior query DisableDeleteNotify 2>&1 | Out-String) } catch { $o.fsutilError = $_.Exception.Message }
${trimBlock}$o.volumes = @(Get-Partition -DiskNumber ${diskNumber} -ErrorAction SilentlyContinue | Where-Object DriveLetter | ForEach-Object { $v = $_ | Get-Volume -ErrorAction SilentlyContinue; [ordered]@{ letter = [string]$_.DriveLetter; fs = [string]$v.FileSystem } })
try { $o.events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-Defrag'; StartTime = (Get-Date).AddDays(-90) } -MaxEvents 400 -ErrorAction Stop | ForEach-Object { [ordered]@{ id = $_.Id; time = $_.TimeCreated.ToString('o'); message = ($_.Message -replace '\\s+', ' ') } }) } catch { $o.events = @() }
ConvertTo-Json $o -Compress -Depth 4`;
}

export async function queryTrim(device, { platform = process.platform, identifyController = null, identifyNamespace = null, execute = run, fs = { readFile }, nativeProbe } = {}) {
  const base = { oncs: identifyController?.oncs ?? null, deallocatedReads: identifyNamespace?.deallocatedReads ?? null };
  if (platform === 'win32') {
    const m = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device?.path || '');
    if (!m) return { state: 'unknown', summary: 'Windows disk number not reported', facts: [] };
    let nativeTrim = null;
    if (execute === run || nativeProbe) {
      const res = await (nativeProbe ?? runNativeProbe)('nvme-query', ['--disk', m[1], '--mode', 'trim']);
      if (res?.used && res.ok && typeof res.data?.trimEnabled === 'boolean') nativeTrim = res.data.trimEnabled;
    }
    let raw;
    try { raw = JSON.parse((await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', windowsTrimScript(Number(m[1]), { includeCSharp: nativeTrim === null })], { timeout: 30000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 })).stdout); }
    catch (e) { return { state: 'unknown', summary: `TRIM query failed: ${e.message}`, facts: [] }; }
    const trimEnabled = nativeTrim !== null ? nativeTrim : (typeof raw.trimEnabled === 'boolean' ? raw.trimEnabled : null);
    const vols = Array.isArray(raw.volumes) ? raw.volumes : raw.volumes ? [raw.volumes] : [];
    const events = (Array.isArray(raw.events) ? raw.events : raw.events ? [raw.events] : []).map((e) => ({ id: e.id, time: e.time, message: e.message }));
    return assessTrim({ ...base, fsutil: raw.fsutil ? parseFsutil(raw.fsutil) : null, trimEnabled, retrims: parseOptimizerEvents(events, vols.map((v) => v.letter)), filesystems: vols.map((v) => v.fs) });
  }
  if (platform === 'linux') {
    const name = String(device?.path || '').replace(/^\/dev\//, '');
    if (!/^[a-z0-9]+$/.test(name)) return { state: 'unknown', summary: 'not a whole-disk device', facts: [] };
    const num = async (p) => { try { return Number((await fs.readFile(p, 'utf8')).trim()); } catch { return null; } };
    let timer = null;
    try { timer = String((await execute('systemctl', ['is-enabled', 'fstrim.timer'], { timeout: 10000 })).stdout).trim() === 'enabled'; } catch { timer = false; }
    let mounts = [];
    try { mounts = (await fs.readFile('/proc/mounts', 'utf8')).split('\n').map((l) => l.split(' ')).filter((f) => f[0]?.startsWith(`/dev/${name}`) && /(^|,)discard(,|$)/.test(f[3] || '')).map((f) => f[1]); } catch { mounts = []; }
    return assessTrim({ ...base, linux: { discardGranularity: await num(`/sys/block/${name}/queue/discard_granularity`), discardMaxBytes: await num(`/sys/block/${name}/queue/discard_max_bytes`), fstrimTimer: timer, discardMounts: mounts, mounted: Array.isArray(device?.volumes) ? [device, ...device.volumes].some((v) => v.mountpoints?.some(Boolean)) : null } });
  }
  return { state: 'unknown', summary: 'unsupported platform', facts: [] };
}
