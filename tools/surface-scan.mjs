#!/usr/bin/env node
// Read-only surface scan (CLI). Needs administrator (Windows) or root (Linux) to open the disk.
//   node tools/surface-scan.mjs --disk 3                    sample 4096 x 1 MiB spread across the drive
//   node tools/surface-scan.mjs --disk 3 --mode full        every MiB (8 TB takes hours)
//   sudo node tools/surface-scan.mjs --device /dev/nvme0n1 --samples 1024
//   add --json <file> to save the full result
import { writeFile } from 'node:fs/promises';
import { discover } from '../src/drives/devices.js';
import { scanPlan, runScan, openReadOnly, latencyMap, BUCKETS_MS } from '../src/scan/surface-scan.js';
import { cliTemp } from '../src/server/app-data.js';
import { atWorkRefusal, refuseAtWork, watchAtWork, typedDisk } from '../src/linux/linux-at-work.js';
import { TOOL } from '../src/server/version.js';

export function parseArgs(argv) {
  const a = { disk: null, device: null, mode: 'sample', samples: 4096, chunkMiB: 1, json: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--disk') a.disk = Number(next());
    else if (k === '--device') a.device = next();
    else if (k === '--mode') a.mode = next();
    else if (k === '--samples') a.samples = Number(next());
    else if (k === '--chunk-mib') a.chunkMiB = Number(next());
    else if (k === '--json') a.json = next();
    else throw new Error(`unknown argument ${k}`);
  }
  return a;
}

const same = (a, b) => ['path', 'serial', 'model', 'size'].every(k => a[k] === b[k]);

export const failed = (r) => r.status !== 'complete' || r.identityAfter !== 'unchanged';

export async function main(argv, { platform = process.platform, out = console.log, deps = {} } = {}) {
  const a = parseArgs(argv);
  const path = platform === 'win32' ? `\\\\.\\PhysicalDrive${a.disk}` : typedDisk(a.device, { platform, realpath: deps.realpath });
  const list = deps.discover ?? discover;
  const find = async () => (await list()).filter(d => d.path === path);
  const before = await find();
  if (before.length !== 1) throw new Error(`target ${path} not found exactly once`);
  const d = before[0];
  // Nothing is read from a disk another job is at work on.
  const check = platform === 'linux' ? deps.atWork ?? (deps.discover ? () => null : atWorkRefusal) : () => null;
  const listed = await list();
  await refuseAtWork(d, { listed, check });
  const watch = watchAtWork(d, check, { everyMs: 0, listed });
  const plan = scanPlan({ sizeBytes: d.size, sectorBytes: d.logicalSector || 512, mode: a.mode, chunkBytes: a.chunkMiB * (1 << 20), samples: a.samples });
  out(`Read-only ${plan.mode} scan of ${d.model} ${d.serial} (${path}): ${plan.count} reads of ${a.chunkMiB} MiB, ${(plan.coveredBytes / 1e9).toFixed(1)} GB of ${(d.size / 1e9).toFixed(1)} GB.`);
  const handle = await (deps.open ?? openReadOnly)(path, platform);
  let result;
  try {
    let last = 0;
    result = await runScan(handle, plan, { signal: { get aborted() { return watch.shouldStop(); } }, onProgress: p => { const pct = Math.floor(p.done * 100 / p.of); if (pct >= last + 10 || p.done === p.of) { last = pct; out(`  ${pct}%`); } } });
  } finally { await handle.close(); }
  if (watch.why) { result.status = 'stopped'; out(watch.why); }
  const after = await find();
  result.identityAfter = after.length === 1 && same(d, after[0]) ? 'unchanged' : 'CHANGED OR MISSING - result not trustworthy';
  out(`Status: ${result.status}. ${result.read} reads ok, ${result.errors.length} errors, avg ${result.avgMs} ms, ${result.mbPerSec} MB/s. Identity after scan: ${result.identityAfter}.`);
  out(`Latency: ${BUCKETS_MS.map((b, i) => `<${b} ms: ${result.buckets[i]}`).join(', ')}, >=${BUCKETS_MS.at(-1)} ms: ${result.buckets.at(-1)}`);
  out(`Map (start -> end; . <5 ms  : <20  + <100  # <500  @ >=500  X error):\n${latencyMap(result.regions)}`);
  for (const e of result.errors.slice(0, 10)) out(`  error at LBA ${e.lba}: ${e.code}`);
  if (a.json) { await writeFile(a.json, JSON.stringify({ tool: TOOL, device: { path, model: d.model, serial: d.serial, size: d.size }, ...result }, null, 2)); out(`Saved ${a.json}`); }
  return result;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r)) process.exitCode = 1; }).catch(e => { console.error(`Error: ${e.code === 'EPERM' || e.code === 'EACCES' ? 'needs an administrator (Windows) or root (Linux) shell' : e.message}`); process.exitCode = 1; });
}
