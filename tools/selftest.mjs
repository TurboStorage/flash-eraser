#!/usr/bin/env node
// Drive self-test (CLI). Shows status by default; starting or aborting needs --execute.
//   node tools/selftest.mjs --disk 3                          status (works unprivileged on Windows)
//   node tools/selftest.mjs --disk 3 --start short --execute  (administrator)
//   sudo node tools/selftest.mjs --device /dev/nvme1n1 --start extended --execute
import { discover } from '../src/drives/devices.js';
import { queryNvme, resolveLinuxController } from '../src/drives/nvme-query.js';
import { sendAdmin } from '../src/drives/passthru.js';
import { selfTestCommand, selfTestReadiness, describeSelfTestLog } from '../src/drives/selftest.js';
import { cliTemp } from '../src/server/app-data.js';
import { atWorkRefusal, refuseAtWork, typedDisk } from '../src/linux/linux-at-work.js';

export function parseArgs(argv) {
  const a = { disk: null, device: null, start: null, execute: false };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--disk') a.disk = Number(next());
    else if (k === '--device') a.device = next();
    else if (k === '--start') a.start = next();
    else if (k === '--execute') a.execute = true;
    else throw new Error(`unknown argument ${k}`);
  }
  if (a.start && !['short', 'extended', 'abort'].includes(a.start)) throw new Error('--start short | extended | abort');
  return a;
}

export const failed = (r) => 'ok' in r && !r.dryRun && r.ok !== true;

export async function main(argv, { platform = process.platform, out = console.log, deps = {} } = {}) {
  const a = parseArgs(argv);
  const path = platform === 'win32' ? `\\\\.\\PhysicalDrive${a.disk}` : typedDisk(a.device, { platform, realpath: deps.realpath });
  const listed = await (deps.discover ?? discover)();
  const matches = listed.filter(d => d.path === path);
  if (matches.length !== 1) throw new Error(`target ${path} not found exactly once`);
  const device = matches[0];
  // Nothing is sent to a disk another job is at work on.
  if (platform === 'linux') await refuseAtWork(device, { listed, check: deps.atWork ?? (deps.discover ? () => null : atWorkRefusal) });
  const info = await (deps.queryNvme ?? queryNvme)(device, { platform });
  if (info.status !== 'reported') throw new Error(`drive data unavailable: ${info.reason}`);
  out(`Target: ${device.model} ${device.serial} (${path})`);
  out(describeSelfTestLog(info.logs?.selfTest));
  if (!a.start) return { status: info.logs?.selfTest ?? null };
  const ready = selfTestReadiness({ identifyController: info.identifyController, selfTestLog: info.logs?.selfTest, sanitizeLog: info.logs?.sanitize });
  if (a.start !== 'abort' && !ready.canStart) throw new Error(`cannot start: ${ready.reasons.join('; ')}`);
  if (a.start === 'extended' && ready.extendedMinutes) out(`Extended test: the drive estimates ${ready.extendedMinutes} minutes.`);
  const target = platform === 'win32' ? { platform, diskNumber: a.disk } : { platform, controller: await (deps.resolve ?? resolveLinuxController)(device.path) };
  const r = await (deps.send ?? sendAdmin)(target, selfTestCommand(a.start), { dryRun: !a.execute });
  out(`${r.dryRun ? '[dry run] ' : ''}${r.command}${r.dryRun ? '  (add --execute to send)' : r.ok ? '  -> sent; run again without --start to see progress' : `  -> FAILED: ${r.error}`}`);
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r)) process.exitCode = 1; }).catch(e => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
