#!/usr/bin/env node
// Organized drive report (read-only).
//   node tools/drive-report.mjs --collect --disk 1 --out disk1.json            (Windows)
//   node tools/drive-report.mjs --collect --device /dev/nvme0n1 --sudo-nvme --out linux.json   (Linux; nvme via sudo -n)
//   node tools/drive-report.mjs --render disk1.json linux.json --out report.html
import { readFile, writeFile } from 'node:fs/promises';
import { hostname } from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { discover } from '../src/drives/devices.js';
import { VERSION } from '../src/server/version.js';
import { queryNvme } from '../src/drives/nvme-query.js';
import { readNvmeStack } from '../src/windows/win-stack.js';
import { queryOsInfo } from '../src/server/os-info.js';
import { planErase } from '../src/erase/erase-plan.js';
import { controllerModelFromPci } from '../src/drives/controller-id.js';
import { renderReport, referenceFor } from '../src/drives/report.js';
import { cliTemp } from '../src/server/app-data.js';
import { atWorkRefusal, refuseAtWork, typedDisk } from '../src/linux/linux-at-work.js';
import { queryDiskPerf } from '../src/drives/native-probe.js';
const run = promisify(execFile);

export async function collect({ disk, device: devPath, sudoNvme = false }, { platform = process.platform, deps = {} } = {}) {
  const path = platform === 'win32' ? `\\\\.\\PhysicalDrive${disk}` : typedDisk(devPath, { platform, realpath: deps.realpath });
  const listed = await (deps.discover ?? discover)();
  const matches = listed.filter(d => d.path === path);
  if (matches.length !== 1) throw new Error(`target ${path} not found exactly once`);
  const device = matches[0];
  // Nothing is sent to a disk another job is at work on.
  if (platform === 'linux') await refuseAtWork(device, { listed, check: deps.atWork ?? (deps.discover ? () => null : atWorkRefusal) });
  const execute = sudoNvme ? (exe, args, opts) => run('sudo', ['-n', exe, ...args], opts) : undefined;
  const nvme = await (deps.queryNvme ?? queryNvme)(device, { platform, ...(execute ? { execute } : {}) });
  const os = await (deps.queryOsInfo ?? queryOsInfo)(device, { platform, controllerPath: nvme.controller ?? null });
  const perf = await (deps.queryDiskPerf ?? queryDiskPerf)(path, { platform }).catch(() => null);
  // The Windows NVMe driver, for the plan's labels. With an injected query (a fixture drive) it is read only when a reader
  // is injected too.
  const readStack = deps.readNvmeStack ?? (deps.queryNvme ? null : readNvmeStack);
  const nvmeDriver = platform === 'win32' && readStack && nvme.status === 'reported' ? await readStack(disk).catch(() => null) : null;
  const plan = nvme.status === 'reported' ? planErase({ platform, osBuild: nvme.osBuild ?? null, device, identifyController: nvme.identifyController ?? null, identifyNamespace: nvme.identifyNamespace ?? null, sanitizeLog: nvme.logs?.sanitize ?? null, selfTestLog: nvme.logs?.selfTest ?? null, identity: nvme.identity ?? null, linuxControllerPath: nvme.controller ?? null, tcg: nvme.tcg ?? null, nvmeDriver }) : null;
  return { tool: { name: 'Flash Eraser', version: VERSION }, host: hostname(), platform, collectedAt: new Date().toISOString(), device, nvme, os, perf, tcg: nvme.tcg ?? null, plan, controllerModel: controllerModelFromPci(os.controller?.pci)?.model ?? null };
}

export async function main(argv) {
  const a = { collect: false, render: [], out: null, disk: null, device: null, sudoNvme: false };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (k === '--collect') a.collect = true;
    else if (k === '--render') { while (argv[i + 1] && !argv[i + 1].startsWith('--')) a.render.push(argv[++i]); }
    else if (k === '--out') a.out = argv[++i];
    else if (k === '--reference') a.reference = argv[++i];
    else if (k === '--disk') a.disk = Number(argv[++i]);
    else if (k === '--device') a.device = argv[++i];
    else if (k === '--sudo-nvme') a.sudoNvme = true;
    else throw new Error(`unknown argument ${k}`);
  }
  if (!a.out) throw new Error('--out file');
  if (a.collect) { await writeFile(a.out, JSON.stringify(await collect(a), null, 1)); console.log(`Saved ${a.out}`); return; }
  if (!a.render.length) throw new Error('--collect or --render files');
  const drives = await Promise.all(a.render.map(async f => JSON.parse(await readFile(f, 'utf8'))));
  // Optional private dataset of archived VLO readings; attached by exact model + firmware.
  if (a.reference) { const recs = JSON.parse(await readFile(a.reference, 'utf8')); for (const d of drives) d.reference ??= referenceFor(d, recs); }
  await writeFile(a.out, renderReport(drives));
  console.log(`Saved ${a.out}`);
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).catch(e => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
