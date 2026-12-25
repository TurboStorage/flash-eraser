import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { discover, windowsPowershellPath } from './devices.js';
import { diskNumberFromPath, runNativeProbe } from './native-probe.js';
const run = promisify(execFile);

// Parse tool output as observations, not as a health verdict. smartctl exit
// bits can signal partial data, command errors or device-reported failures.
export function parseSmartctl(stdout, processExitCode) {
  let data;
  try { data = JSON.parse(stdout); } catch { return { status: 'unavailable', reason: 'invalid-tool-output', source: 'smartctl' }; }
  const code = data?.smartctl?.exit_status;
  if (!Number.isInteger(code) || code < 0 || code > 255 || (Number.isInteger(processExitCode) && processExitCode !== code)) {
    return { status: 'unavailable', reason: 'invalid-exit-status', source: 'smartctl' };
  }
  const passed = data.smart_status?.passed;
  const count = x => Number.isSafeInteger(x) && x >= 0 ? x : null;
  const nvme = data.nvme_smart_health_information_log || {};
  return { status: code === 0 ? 'reported' : 'partial-or-error', source: 'smartctl', exitStatus: code,
    reportedOverallHealth: typeof passed === 'boolean' ? (passed ? 'passed' : 'failed') : 'unknown',
    temperatureCelsius: Number.isFinite(data.temperature?.current) ? data.temperature.current : null,
    powerOnHours: count(data.power_on_time?.hours), mediaErrors: count(nvme.media_errors), unsafeShutdowns: count(nvme.unsafe_shutdowns),
    criticalWarning: count(nvme.critical_warning),
    notice: 'Device-reported values; missing data and tool errors do not indicate health. This is not a capacity or sanitization test.' };
}

// Uses a fresh discovery snapshot, accepts only its exact disk path, and invokes
// a fixed read-only information query. No shell, sudo, self-test or write path.
export async function queryLinuxHealth(path, dependencies = {}) {
  const { platform = process.platform, discoverDevices = discover, execute = run } = dependencies;
  if (platform !== 'linux') return { status: 'unavailable', reason: 'unsupported-platform', source: 'smartctl' };
  if (typeof path !== 'string' || !path.startsWith('/dev/') || path.length > 4096) return { status: 'unavailable', reason: 'invalid-target', source: 'smartctl' };
  let devices;
  try { devices = await discoverDevices(); } catch { return { status: 'unavailable', reason: 'discovery-failed', source: 'smartctl' }; }
  if (devices.filter(d => d.path === path).length !== 1) return { status: 'unavailable', reason: 'target-not-unique', source: 'smartctl' };
  for (const executable of ['/usr/sbin/smartctl', '/usr/bin/smartctl']) {
    try {
      const { stdout } = await execute(executable, ['--json', '--info', '--health', '--attributes', '--nocheck=standby', path], { timeout: 15000, maxBuffer: 1024 * 1024 });
      return parseSmartctl(stdout, 0);
    } catch (error) {
      if (error.code === 'ENOENT') continue;
      if (error.killed) return { status: 'unavailable', reason: 'timeout', source: 'smartctl' };
      if (Number.isInteger(error.code) && typeof error.stdout === 'string' && error.stdout.trim()) return parseSmartctl(error.stdout, error.code);
      return { status: 'unavailable', reason: 'tool-or-permission-error', source: 'smartctl' };
    }
  }
  return { status: 'unavailable', reason: 'tool-not-installed-at-supported-path', source: 'smartctl' };
}

export function parseWindowsReliability(stdout) {
  let data;
  try { data = JSON.parse(stdout); } catch { return { status: 'unavailable', reason: 'invalid-tool-output', source: 'Windows Storage' }; }
  if (data?.status !== 'reported') return { status: 'unavailable', reason: ['not-unique', 'counter-unavailable'].includes(data?.reason) ? data.reason : 'invalid-tool-output', source: 'Windows Storage' };
  const number = x => typeof x === 'number' && Number.isFinite(x) && x >= 0 ? x : null;
  return { status: 'reported', source: 'Windows Storage', temperatureCelsius: number(data.temperature),
    powerOnHours: number(data.powerOnHours), wearPercent: number(data.wearPercent),
    readErrors: Number.isSafeInteger(data.readErrors) && data.readErrors >= 0 ? data.readErrors : null,
    writeErrors: Number.isSafeInteger(data.writeErrors) && data.writeErrors >= 0 ? data.writeErrors : null,
    notice: 'OS/device-reported values, not an independently verified health score or a capacity or sanitization test.' };
}

export async function queryWindowsTemp(devicePath, { platform = process.platform, nativeProbe = runNativeProbe } = {}) {
  if (platform !== 'win32') return { status: 'unavailable', reason: 'unsupported-platform', source: 'StorageDeviceTemperatureProperty' };
  const diskNum = diskNumberFromPath(devicePath);
  if (diskNum === null) return { status: 'unavailable', reason: 'invalid-target', source: 'StorageDeviceTemperatureProperty' };
  const res = await nativeProbe('temp', ['--disk', String(diskNum)]);
  if (!res?.used) return { status: 'unavailable', reason: res?.reason || 'native-unavailable', source: 'StorageDeviceTemperatureProperty' };
  if (!res.ok) return { status: 'unavailable', reason: res.error || 'temperature-unavailable', source: 'StorageDeviceTemperatureProperty' };
  const d = res.data || {};
  return {
    status: 'reported',
    source: 'Windows StorageDeviceTemperatureProperty',
    temperatureCelsius: Number.isFinite(d.temperatureCelsius) ? d.temperatureCelsius : null,
    warningCelsius: Number.isFinite(d.warningCelsius) ? d.warningCelsius : null,
    criticalCelsius: Number.isFinite(d.criticalCelsius) ? d.criticalCelsius : null,
    sensors: Array.isArray(d.sensors) ? d.sensors : [],
    notice: 'OS/device-reported temperature via IOCTL_STORAGE_QUERY_PROPERTY, not an independently verified health score or a capacity or sanitization test.',
  };
}

// Uses an exact unique ID match, not a UI-supplied command or transient index.
// The ID is passed as data in the environment, never interpolated into script.
export async function queryWindowsHealth(uniqueId) {
  if (process.platform !== 'win32') return { status: 'unavailable', reason: 'unsupported-platform', source: 'Windows Storage' };
  if (typeof uniqueId !== 'string' || !uniqueId.trim() || uniqueId.length > 256 || uniqueId.includes('\0')) return { status: 'unavailable', reason: 'invalid-target', source: 'Windows Storage' };
  const script = `$ErrorActionPreference='Stop'
try {
  $matches = @(Get-PhysicalDisk | Where-Object { $_.UniqueId -ceq $env:FLASH_ERASER_TARGET_ID })
  if ($matches.Count -ne 1) { @{status='unavailable';reason='not-unique'} | ConvertTo-Json -Compress; exit }
  $counter = $matches[0] | Get-StorageReliabilityCounter -ErrorAction Stop
  if ($null -eq $counter) { throw 'No counter' }
  @{status='reported';temperature=$counter.Temperature;powerOnHours=$counter.PowerOnHours;wearPercent=$counter.Wear;readErrors=$counter.ReadErrorsTotal;writeErrors=$counter.WriteErrorsTotal} | ConvertTo-Json -Compress
} catch { @{status='unavailable';reason='counter-unavailable'} | ConvertTo-Json -Compress }`;
  try {
    const { stdout } = await run(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script],
      { timeout: 15000, windowsHide: true, maxBuffer: 1024 * 1024, env: { ...process.env, FLASH_ERASER_TARGET_ID: uniqueId } });
    return parseWindowsReliability(stdout);
  } catch (error) { return { status: 'unavailable', reason: error.killed ? 'timeout' : 'tool-or-permission-error', source: 'Windows Storage' }; }
}
