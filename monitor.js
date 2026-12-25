// Live drive monitor: temperature and throughput samples for one disk, read only.
// Works during any workload (Flash Eraser's own overwrite, a file copy, a benchmark).
//
// Windows: one long-running PowerShell process per monitor. Each interval it reads the NVMe
//   SMART / Health Information log (02h) through IOCTL_STORAGE_QUERY_PROPERTY (the same read
//   nvme-query.js uses; works without administrator through a query-only handle) and the
//   PhysicalDisk "Disk Write/Read Bytes/sec" performance counters for that disk number.
// Linux: no child process. Throughput from /sys/block/<dev>/stat (sectors are 512 bytes),
//   temperature from the controller's hwmon node (/sys/class/nvme/nvmeX/hwmon*/temp*_input).
//
// SMART fields (NVMe Base 1.4, Health Information log): bytes 1-2 composite temperature (K),
//   192-195 warning composite temperature time (min), 196-199 critical time (min), 200-215 sensors
//   1-8 (K), 216-223 thermal management temperature 1/2 transition counts, 224-231 total time
//   (s) in thermal management 1/2 (throttling). Identify Controller 266-267 WCTEMP and 268-269
//   CCTEMP (K) are the drive's own warning and critical thresholds.

import { spawn } from 'node:child_process';
import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { windowsPowershellPath } from './devices.js';
import { NVME_QUERY_CSHARP } from './nvme-query.js';
import { diskNumberFromPath, runNativeProbe } from './native-probe.js';

export const MIN_INTERVAL_MS = 500, MAX_INTERVAL_MS = 10000;
const k2c = (k) => (k ? k - 273 : null);

// Decode the monitor-relevant part of a 512-byte SMART log buffer.
export function decodeSmartTemps(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 232) return null;
  const sensors = [];
  for (let i = 0; i < 8; i++) { const k = buf.readUInt16LE(200 + i * 2); if (k) sensors.push({ sensor: i + 1, celsius: k2c(k) }); }
  return {
    temperatureC: k2c(buf.readUInt16LE(1)), sensors,
    warningTempMinutes: buf.readUInt32LE(192), criticalTempMinutes: buf.readUInt32LE(196),
    throttle1Transitions: buf.readUInt32LE(216), throttle2Transitions: buf.readUInt32LE(220),
    throttle1Seconds: buf.readUInt32LE(224), throttle2Seconds: buf.readUInt32LE(228),
  };
}
export function decodeThresholds(idBuf) {
  if (!Buffer.isBuffer(idBuf) || idBuf.length < 270) return { warningC: null, criticalC: null };
  return { warningC: k2c(idBuf.readUInt16LE(266)), criticalC: k2c(idBuf.readUInt16LE(268)) };
}

export function windowsMonitorScript(diskNumber, intervalMs) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  if (!Number.isInteger(intervalMs) || intervalMs < MIN_INTERVAL_MS || intervalMs > MAX_INTERVAL_MS) throw new RangeError('interval');
  return `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${NVME_QUERY_CSHARP}
'@
function Emit($o) { [Console]::Out.WriteLine(($o | ConvertTo-Json -Compress -Depth 4)); [Console]::Out.Flush() }
$disk = ${diskNumber}
$h = $null; try { $h = [FlashEraserNvme]::Open($disk) } catch { Emit @{ kind = 'error'; error = "open: $($_.Exception.Message)" } }
function Smart() { if (-not $h) { return $null }; foreach ($p in 50, 49) { try { return [Convert]::ToBase64String([FlashEraserNvme]::Query($h, $p, 2, 2, 0, 512)) } catch { } }; return $null }
$id = $null; if ($h) { foreach ($p in 49, 50) { try { $id = [Convert]::ToBase64String([FlashEraserNvme]::Query($h, $p, 1, 1, 0, 4096)); break } catch { } } }
# PhysicalDisk counter instance names start with the disk number ("1", "1 G:").
$cat = New-Object System.Diagnostics.PerformanceCounterCategory('PhysicalDisk')
$inst = @($cat.GetInstanceNames() | Where-Object { $_ -eq "$disk" -or $_.StartsWith("$disk ") }) | Select-Object -First 1
$wr = $null; $rd = $null
if ($inst) { $wr = New-Object System.Diagnostics.PerformanceCounter('PhysicalDisk', 'Disk Write Bytes/sec', $inst, $true); $rd = New-Object System.Diagnostics.PerformanceCounter('PhysicalDisk', 'Disk Read Bytes/sec', $inst, $true); [void]$wr.NextValue(); [void]$rd.NextValue() }
Emit @{ kind = 'start'; identify = $id; counterInstance = $inst }
while ($true) {
  Start-Sleep -Milliseconds ${intervalMs}
  $s = @{ kind = 'sample'; t = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds(); smart = (Smart) }
  if ($wr) { $s.writeBps = [double]$wr.NextValue(); $s.readBps = [double]$rd.NextValue() }
  Emit $s
}`;
}

// Linux helpers: find the block device and its controller's hwmon temperature inputs.
async function linuxSources(devPath, fs) {
  const name = path.basename(devPath);
  if (!/^[a-z0-9]+$/.test(name)) throw new Error('device name');
  const stat = `/sys/block/${name}/stat`;
  const ctrl = /^(nvme\d+)n\d+$/.exec(name)?.[1];
  let temps = [];
  if (ctrl) {
    try {
      for (const d of await fs.readdir(`/sys/class/nvme/${ctrl}`)) if (d.startsWith('hwmon')) temps = (await fs.readdir(`/sys/class/nvme/${ctrl}/${d}`)).filter((f) => /^temp\d+_input$/.test(f)).map((f) => `/sys/class/nvme/${ctrl}/${d}/${f}`);
    } catch { temps = []; }
  }
  return { stat, temps };
}
// /sys/block/<dev>/stat: field 3 sectors read, field 7 sectors written (512-byte units).
export function parseBlockStat(text) {
  const f = String(text).trim().split(/\s+/).map(Number);
  return f.length >= 7 ? { readBytes: f[2] * 512, writeBytes: f[6] * 512 } : null;
}

// Starts a monitor. onEvent receives { kind: 'start' | 'sample' | 'error' | 'end', ... } with
// decoded fields. Returns { stop() }.
export function startMonitor(device, { platform = process.platform, intervalMs = 1000, onEvent, spawnFn = spawn, fs = { readFile, readdir }, now = Date.now, nativeProbe } = {}) {
  if (typeof onEvent !== 'function') throw new TypeError('onEvent');
  if (!Number.isInteger(intervalMs) || intervalMs < MIN_INTERVAL_MS || intervalMs > MAX_INTERVAL_MS) throw new RangeError('interval');
  let stopped = false;
  if (platform === 'win32') {
    const diskNum = diskNumberFromPath(device?.path);
    if (diskNum === null) throw new Error('Windows disk number not reported');
    if (nativeProbe || (spawnFn === spawn && process.env.FLASH_ERASER_NO_NATIVE !== '1')) {
      let timer = null, last = null, started = false;
      const tick = async () => {
        if (stopped) return;
        const res = await (nativeProbe ?? runNativeProbe)('monitor-tick', ['--disk', String(diskNum), ...(started ? [] : ['--identify'])], { platform: 'win32', timeoutMs: 5000 });
        if (!res?.used || !res.ok) {
          if (!started) {
            // Fall back to PowerShell monitor if native binary is unavailable
            const child = spawnFn(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', windowsMonitorScript(diskNum, intervalMs)], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
            let buf = '', thresholds = { warningC: null, criticalC: null };
            child.stdout.setEncoding('utf8');
            child.stdout.on('data', (chunk) => {
              buf += chunk; let i;
              while ((i = buf.indexOf('\n')) >= 0) {
                const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1); if (!line) continue;
                let o; try { o = JSON.parse(line); } catch { continue; }
                if (o.kind === 'start') { thresholds = decodeThresholds(o.identify ? Buffer.from(o.identify, 'base64') : null); onEvent({ kind: 'start', ...thresholds, speedSource: o.counterInstance ? `PhysicalDisk(${o.counterInstance})` : null, tempSource: o.identify ? 'NVMe SMART log' : null }); }
                else if (o.kind === 'sample') onEvent({ kind: 'sample', t: o.t, writeBps: o.writeBps ?? null, readBps: o.readBps ?? null, ...(decodeSmartTemps(o.smart ? Buffer.from(o.smart, 'base64') : null) ?? { temperatureC: null }) });
                else if (o.kind === 'error') onEvent({ kind: 'error', error: o.error });
              }
            });
            child.on('exit', (code) => { if (!stopped) onEvent({ kind: 'end', reason: `sampler exited (${code})` }); });
            child.on('error', (e) => onEvent({ kind: 'error', error: e.message }));
            timer = { kill: () => child.kill() };
          } else if (!stopped) timer = setTimeout(tick, intervalMs); // a busy drive can miss a reading: ask again
          return;
        }
        const d = res.data;
        if (!started) {
          started = true;
          onEvent({ kind: 'start', warningC: d.warningC ?? null, criticalC: d.criticalC ?? null, speedSource: d.speedSource ?? null, tempSource: d.tempSource ?? null });
        }
        const dt = last && d.t > last.t ? (d.t - last.t) / 1000 : null;
        onEvent({
          kind: 'sample',
          t: d.t,
          temperatureC: d.temperatureC ?? null,
          sensors: d.sensors ?? [],
          warningTempMinutes: d.warningTempMinutes ?? null,
          criticalTempMinutes: d.criticalTempMinutes ?? null,
          throttle1Transitions: d.throttle1Transitions ?? null,
          throttle2Transitions: d.throttle2Transitions ?? null,
          throttle1Seconds: d.throttle1Seconds ?? null,
          throttle2Seconds: d.throttle2Seconds ?? null,
          writeBps: dt && d.writeBytes != null && last.writeBytes != null ? (d.writeBytes - last.writeBytes) / dt : null,
          readBps: dt && d.readBytes != null && last.readBytes != null ? (d.readBytes - last.readBytes) / dt : null,
        });
        last = { t: d.t, readBytes: d.readBytes ?? null, writeBytes: d.writeBytes ?? null };
        if (!stopped) timer = setTimeout(tick, intervalMs);
      };
      tick();
      return { stop() { stopped = true; if (timer?.kill) timer.kill(); else if (timer) clearTimeout(timer); } };
    }
    const child = spawnFn(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', windowsMonitorScript(diskNum, intervalMs)], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    let buf = '', thresholds = { warningC: null, criticalC: null };
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      buf += chunk;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
        if (!line) continue;
        let o; try { o = JSON.parse(line); } catch { continue; }
        if (o.kind === 'start') { thresholds = decodeThresholds(o.identify ? Buffer.from(o.identify, 'base64') : null); onEvent({ kind: 'start', ...thresholds, speedSource: o.counterInstance ? `PhysicalDisk(${o.counterInstance})` : null, tempSource: o.identify ? 'NVMe SMART log' : null }); }
        else if (o.kind === 'sample') onEvent({ kind: 'sample', t: o.t, writeBps: o.writeBps ?? null, readBps: o.readBps ?? null, ...(decodeSmartTemps(o.smart ? Buffer.from(o.smart, 'base64') : null) ?? { temperatureC: null }) });
        else if (o.kind === 'error') onEvent({ kind: 'error', error: o.error });
      }
    });
    child.on('exit', (code) => { if (!stopped) onEvent({ kind: 'end', reason: `sampler exited (${code})` }); });
    child.on('error', (e) => onEvent({ kind: 'error', error: e.message }));
    return { stop() { stopped = true; child.kill(); } };
  }
  if (platform === 'linux') {
    let timer = null, last = null, started = false;
    (async () => {
      if (nativeProbe || (fs.readFile === readFile && fs.readdir === readdir && process.env.FLASH_ERASER_NO_NATIVE !== '1')) {
        const tickNative = async () => {
          if (stopped) return;
          const res = await (nativeProbe ?? runNativeProbe)('monitor-tick', ['--device', device?.path || '', ...(started ? [] : ['--identify'])], { platform: 'linux', timeoutMs: 5000 });
          if (res?.used && res.ok) {
            const d = res.data;
            if (!started) {
              started = true;
              onEvent({ kind: 'start', warningC: d.warningC ?? null, criticalC: d.criticalC ?? null, speedSource: d.speedSource ?? null, tempSource: d.tempSource ?? null });
            }
            const dt = last && d.t > last.t ? (d.t - last.t) / 1000 : null;
            onEvent({
              kind: 'sample',
              t: d.t,
              temperatureC: d.temperatureC ?? null,
              sensors: d.sensors ?? [],
              warningTempMinutes: d.warningTempMinutes ?? null,
              criticalTempMinutes: d.criticalTempMinutes ?? null,
              throttle1Transitions: d.throttle1Transitions ?? null,
              throttle2Transitions: d.throttle2Transitions ?? null,
              throttle1Seconds: d.throttle1Seconds ?? null,
              throttle2Seconds: d.throttle2Seconds ?? null,
              writeBps: dt && d.writeBytes != null && last.writeBytes != null ? (d.writeBytes - last.writeBytes) / dt : null,
              readBps: dt && d.readBytes != null && last.readBytes != null ? (d.readBytes - last.readBytes) / dt : null,
            });
            last = { t: d.t, readBytes: d.readBytes ?? null, writeBytes: d.writeBytes ?? null };
            if (!stopped) timer = setTimeout(tickNative, intervalMs);
            return;
          }
          if (started) return;
          // Fall through to sysfs fallback if native-probe unavailable
          startLinuxSysfs();
        };
        const startLinuxSysfs = async () => {
          let src;
          try { src = await linuxSources(device?.path || '', fs); } catch (e) { onEvent({ kind: 'error', error: e.message }); return; }
          onEvent({ kind: 'start', warningC: null, criticalC: null, speedSource: src.stat, tempSource: src.temps.length ? 'hwmon' : null });
          const tick = async () => {
            if (stopped) return;
            const t = now(); let io = null, temps = [];
            try { io = parseBlockStat(await fs.readFile(src.stat, 'utf8')); } catch { io = null; }
            for (const f of src.temps) { try { temps.push(Number(await fs.readFile(f, 'utf8')) / 1000); } catch { /* sensor gone */ } }
            const dt = last ? (t - last.t) / 1000 : null;
            onEvent({ kind: 'sample', t, temperatureC: temps[0] ?? null, sensors: temps.slice(1).map((c, i) => ({ sensor: i + 1, celsius: c })),
              writeBps: io && last?.io && dt > 0 ? (io.writeBytes - last.io.writeBytes) / dt : null, readBps: io && last?.io && dt > 0 ? (io.readBytes - last.io.readBytes) / dt : null });
            last = { t, io };
            if (!stopped) timer = setTimeout(tick, intervalMs);
          };
          tick();
        };
        tickNative();
        return;
      }
      let src;
      try { src = await linuxSources(device?.path || '', fs); } catch (e) { onEvent({ kind: 'error', error: e.message }); return; }
      onEvent({ kind: 'start', warningC: null, criticalC: null, speedSource: src.stat, tempSource: src.temps.length ? 'hwmon' : null });
      const tick = async () => {
        if (stopped) return;
        const t = now(); let io = null, temps = [];
        try { io = parseBlockStat(await fs.readFile(src.stat, 'utf8')); } catch { io = null; }
        for (const f of src.temps) { try { temps.push(Number(await fs.readFile(f, 'utf8')) / 1000); } catch { /* sensor gone */ } }
        const dt = last ? (t - last.t) / 1000 : null;
        onEvent({ kind: 'sample', t, temperatureC: temps[0] ?? null, sensors: temps.slice(1).map((c, i) => ({ sensor: i + 1, celsius: c })),
          writeBps: io && last?.io && dt > 0 ? (io.writeBytes - last.io.writeBytes) / dt : null, readBps: io && last?.io && dt > 0 ? (io.readBytes - last.io.readBytes) / dt : null });
        last = { t, io };
        if (!stopped) timer = setTimeout(tick, intervalMs);
      };
      tick();
    })();
    return { stop() { stopped = true; if (timer) clearTimeout(timer); } };
  }
  throw new Error('unsupported platform');
}
