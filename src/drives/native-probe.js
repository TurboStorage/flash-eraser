// Thin adapter for Flash Eraser's self-contained Rust probe helper (dist/native-probe[.exe]).
// Enforces finite typed subcommands, timeouts, bounded buffers, schemaVersion === 1, and
// clean fallback to existing JS/PowerShell/CLI implementations (including FLASH_ERASER_NO_NATIVE=1).

import { execFile, spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

export const NATIVE_SCHEMA_VERSION = 1;
export const ALLOWED_SUBCOMMANDS = Object.freeze([
  'links',
  'mounts',
  'drivers',
  'temp',
  'nvme-query',
  'usb-bridge',
  'handles',
  'scan-direct',
  'monitor-tick',
  'disk-perf',
]);

export function isNativeDisabled(env = process.env) {
  return String(env?.FLASH_ERASER_NO_NATIVE || '') === '1';
}

export function nativeProbePath({ platform = process.platform, root = ROOT } = {}) {
  if (platform === 'win32') return path.join(root, 'dist', 'native-probe.exe');
  if (platform === 'linux') return path.join(root, 'dist', 'native-probe');
  return null;
}

export function diskNumberFromPath(devicePath) {
  const m = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(String(devicePath || ''));
  if (!m) return null;
  const n = Number(m[1]);
  return Number.isSafeInteger(n) && n >= 0 && n <= 4096 ? n : null;
}

export function parseEnvelope(stdout) {
  const parsed = JSON.parse(String(stdout || '').trim());
  if (!parsed || typeof parsed !== 'object' || parsed.schemaVersion !== NATIVE_SCHEMA_VERSION || typeof parsed.ok !== 'boolean') {
    throw new Error('invalid native-probe envelope');
  }
  return parsed;
}

export async function runNativeProbe(
  subcommand,
  args = [],
  {
    platform = process.platform,
    timeoutMs = 15000,
    maxBuffer = 16 * 1024 * 1024,
    execute = execFileAsync,
    exists = existsSync,
    env = process.env,
    root = ROOT,
  } = {},
) {
  if (!ALLOWED_SUBCOMMANDS.includes(subcommand)) {
    throw new RangeError(`disallowed native-probe subcommand: ${subcommand}`);
  }
  if (isNativeDisabled(env)) return { used: false, reason: 'disabled-by-env' };
  const bin = nativeProbePath({ platform, root });
  if (!bin || !exists(bin)) return { used: false, reason: 'binary-missing' };

  const argv = [subcommand, ...args.map(String)];
  try {
    const { stdout } = await execute(bin, argv, { timeout: timeoutMs, windowsHide: true, maxBuffer });
    const envObj = parseEnvelope(stdout);
    if (!envObj.ok) return { used: true, ok: false, error: envObj.error || 'native-probe error' };
    return { used: true, ok: true, data: envObj.data };
  } catch (err) {
    // If the binary exited non-zero but wrote a valid JSON error envelope to stdout, surface it cleanly.
    if (typeof err?.stdout === 'string' && err.stdout.trim()) {
      try {
        const envObj = parseEnvelope(err.stdout);
        return { used: true, ok: false, error: envObj.error || err.message };
      } catch { /* fall through to fallback */ }
    }
    return { used: false, reason: err?.killed ? 'timeout' : (err?.code || err?.message || 'exec-failed') };
  }
}

export function spawnNativeProbe(
  subcommand,
  args = [],
  {
    platform = process.platform,
    spawnFn = spawn,
    exists = existsSync,
    env = process.env,
    root = ROOT,
  } = {},
) {
  if (!ALLOWED_SUBCOMMANDS.includes(subcommand)) {
    throw new RangeError(`disallowed native-probe subcommand: ${subcommand}`);
  }
  if (isNativeDisabled(env)) return null;
  const bin = nativeProbePath({ platform, root });
  if (!bin || !exists(bin)) return null;
  return spawnFn(bin, [subcommand, ...args.map(String)], {
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

export async function queryDiskPerf(devicePath, { platform = process.platform, nativeProbe = runNativeProbe } = {}) {
  let args;
  if (platform === 'win32') {
    const diskNum = diskNumberFromPath(devicePath);
    if (diskNum === null) return { status: 'unavailable', reason: 'invalid-target' };
    args = ['--disk', String(diskNum)];
  } else if (platform === 'linux') {
    if (typeof devicePath !== 'string' || !/^\/dev\/[a-z0-9]+$/.test(devicePath)) {
      return { status: 'unavailable', reason: 'invalid-target' };
    }
    args = ['--device', devicePath];
  } else {
    return { status: 'unavailable', reason: 'unsupported-platform' };
  }
  const res = await nativeProbe('disk-perf', args, { platform, timeoutMs: 5000 });
  if (!res?.used) return { status: 'unavailable', reason: res?.reason || 'native-unavailable' };
  if (!res.ok) return { status: 'unavailable', reason: res.error || 'perf-unavailable' };
  return { status: 'reported', ...res.data };
}
