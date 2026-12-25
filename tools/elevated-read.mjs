#!/usr/bin/env node
// Read-only administrator queries for one disk, started by the server through a UAC prompt:
// TCG discovery (via nvme-query.js, which reads it when the handle can be opened read/write),
// BitLocker volumes, storage reliability counters. Writes JSON to --out and exits. Sends no
// writing command of any kind.
//   node tools/elevated-read.mjs --disk 1 --id <uuid> --token <32 hex>   (result: <app>\data\runs\FlashEraser-run-<uuid>\result.json, admin-owned run folder)
import path from 'node:path';
import { makeRunDir, writeNew, ID_RE, TOKEN_RE, SERVER_RE, UNTIL_RE, staleLaunch, lockElevatedEnv, checkCleanNode } from '../src/server/elevated-paths.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { discover, windowsPowershellPath } from '../src/drives/devices.js';
import { queryNvme } from '../src/drives/nvme-query.js';
import { bitlockerPs } from '../src/drives/encryption.js';
import { marksHeld } from '../src/drives/helper-disks.js';
const run = promisify(execFile);

// --token: the server's one-time value for this launch, echoed in result.json.
export function parseArgs(argv) {
  const i = argv.indexOf('--disk'), o = argv.indexOf('--id'), t = argv.indexOf('--token');
  const disk = Number(argv[i + 1]), id = argv[o + 1], token = t < 0 ? undefined : argv[t + 1];
  if (i < 0 || !Number.isSafeInteger(disk) || disk < 0) throw new Error('--disk N');
  if (o < 0 || !ID_RE.test(id ?? '')) throw new Error('--id <uuid>');
  if (!TOKEN_RE.test(token ?? '')) throw new Error('--token <32 hex>');
  const value = (k) => { const n = argv.indexOf(k); return n < 0 ? undefined : argv[n + 1]; };
  const server = value('--server'), until = value('--until');
  if (!SERVER_RE.test(server ?? '')) throw new Error('--server <pid:start time>');
  if (!UNTIL_RE.test(until ?? '')) throw new Error('--until <time>');
  return { disk, id, token, server, until };
}

export async function main(argv, { deps = {} } = {}) {
  const a = parseArgs(argv);
  const dir = (deps.makeRunDir ?? makeRunDir)(a.id);
  (deps.lockEnv ?? lockElevatedEnv)(dir);
  const r = { disk: a.disk, at: new Date().toISOString(), token: a.token };
  try {
    const stale = (deps.stale ?? staleLaunch)(a);
    if (stale) throw new Error(stale);
    // A job of another window or of the command line marks its disk; the server that asked has no lease for it. Looking
    // asks no drive. The mark is not held, so no erase waits for this read.
    const held = await (deps.held ?? marksHeld)([a.disk]).catch(() => []);
    if (held.includes(a.disk)) { r.atWork = true; throw new Error(`another Flash Eraser job is at work on disk ${a.disk}; nothing was sent to it`); }
    // Only this disk is asked: another one may be in the middle of an erase.
    const dev = (await (deps.discover ?? discover)({ only: [a.disk] })).find((d) => d.path === `\\\\.\\PhysicalDrive${a.disk}`);
    if (!dev) throw new Error('disk not found');
    r.serial = dev.serial ?? null;
    if (String(dev.bus).toLowerCase() === 'nvme') { const n = await (deps.query ?? queryNvme)(dev, { platform: 'win32' }); r.tcg = n.tcg ?? null; r.access = n.access ?? null; }
    const script = `$ErrorActionPreference='Stop'\n${bitlockerPs(a.disk)}\n$rc = $null\ntry { $pd = Get-PhysicalDisk -DeviceNumber ${a.disk}; $c = $pd | Get-StorageReliabilityCounter -ErrorAction Stop; $rc = [ordered]@{ temperature = $c.Temperature; temperatureMax = $c.TemperatureMax; powerOnHours = $c.PowerOnHours; wear = $c.Wear; readErrorsTotal = $c.ReadErrorsTotal; writeErrorsTotal = $c.WriteErrorsTotal; startStopCycleCount = $c.StartStopCycleCount } } catch { }\nConvertTo-Json ([ordered]@{ bitlocker = @($bl); reliability = $rc }) -Compress -Depth 4`;
    const { stdout } = await (deps.execute ?? run)(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], { timeout: 60000, windowsHide: true });
    const x = JSON.parse(stdout); r.bitlocker = Array.isArray(x.bitlocker) ? x.bitlocker : x.bitlocker ? [x.bitlocker] : []; r.reliability = x.reliability ?? null;
  } catch (e) { r.error = e.message; }
  (deps.write ?? writeNew)(path.join(dir, 'result.json'), JSON.stringify(r));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  checkCleanNode();
  main(process.argv.slice(2)).catch((e) => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
