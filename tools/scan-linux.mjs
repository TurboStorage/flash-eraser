#!/usr/bin/env node
// Linux media scan (read only). Block devices need root (sudo node ...); image files do not.
//   node tools/scan-linux.mjs --dev /dev/sdb --mode full
//   node tools/scan-linux.mjs --file disk.img --mode fingerprint --report scan.json
// Modes: quick, full, fingerprint, verify (with --expect zeros|ones|pattern:<hex>|seed:<scanSeed>), precise.
// Options: --threads N, --samples N, --chunk-mib 1|4|16, --no-hash, --reread, --progress <file>, --stop <file>.
import { writeFile } from 'node:fs/promises';
import { runLinuxScan } from '../src/linux/linux-scan.js';
import { getMode, summarizeScan } from '../src/scan/media-scan.js';
import { cliTemp } from '../src/server/app-data.js';
import { discover } from '../src/drives/devices.js';
import { atWorkRefusal, refuseAtWork, watchAtWork, linkedPath, wholeDisk } from '../src/linux/linux-at-work.js';
import { TOOL } from '../src/server/version.js';

export function parseArgs(argv) {
  const a = { dev: null, file: null, mode: 'fingerprint', threads: null, samples: null, chunkMiB: 4, hash: null, reread: null, expect: null, pattern: null, progress: null, stop: null, report: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--dev') a.dev = next(); else if (k === '--file') a.file = next(); else if (k === '--mode') a.mode = next();
    else if (k === '--threads') a.threads = Number(next()); else if (k === '--samples') a.samples = Number(next()); else if (k === '--chunk-mib') a.chunkMiB = Number(next());
    else if (k === '--no-hash') a.hash = false; else if (k === '--reread') a.reread = true; else if (k === '--progress') a.progress = next(); else if (k === '--stop') a.stop = next(); else if (k === '--report') a.report = next();
    else if (k === '--expect') { const v = String(next()); if (['zeros', 'ones', 'none'].includes(v)) a.expect = v; else if (/^pattern:([0-9a-fA-F]{2}){1,16}$/.test(v)) { a.expect = 'pattern'; a.pattern = v.slice(8).match(/../g).map((h) => parseInt(h, 16)); } else if (/^seed:\d{1,20}$/.test(v)) { a.expect = 'seed'; a.seed = BigInt(v.slice(5)); } else throw new Error('--expect zeros | ones | pattern:<hex> | seed:<scanSeed>'); }
    else throw new Error(`unknown argument ${k}`);
  }
  if ((a.dev == null) === (a.file == null)) throw new Error('--dev /dev/X or --file <image>');
  if (!getMode(a.mode)) throw new Error('--mode quick | full | fingerprint | verify | precise');
  return a;
}

export const failed = (r) => r.ok !== true;

export async function main(argv, { platform = process.platform, out = console.log, scan = runLinuxScan, atWork = scan === runLinuxScan ? atWorkRefusal : () => null, find = discover, realpath } = {}) {
  if (platform !== 'linux') throw new Error('Linux only; on Windows use tools/scan-win.mjs');
  const a = parseArgs(argv), m = getMode(a.mode);
  const expect = a.expect ?? m.expect;
  if (m.id === 'verify' && expect === 'none') throw new Error('verify needs --expect');
  // Nothing is read from a disk another job is at work on.
  // The mark is looked for on the whole disk; what was typed is what gets scanned.
  const whole = a.dev ? wholeDisk(linkedPath(a.dev, { realpath })) : null;
  if (whole) await refuseAtWork({ path: whole }, { find, check: atWork, realpath });
  // Looked at again while the scan runs, under every name the system lists for the disk.
  let listed = [];
  if (a.dev) { try { listed = await find(); } catch { listed = []; } }
  const watch = a.dev ? watchAtWork(listed.find((d) => d.path === whole) ?? { path: whole }, atWork, { listed }) : null;
  const raw = await scan(a.dev ?? a.file, { shouldStop: watch?.shouldStop ?? null, threads: a.threads ?? m.threads, samples: a.samples ?? m.samples, hash: a.hash ?? m.hash, reread: a.reread ?? m.reread, chunkMiB: a.chunkMiB, expect, pattern: a.pattern, seed: a.seed ?? null, progressPath: a.progress, stopPath: a.stop });
  if (watch?.why) Object.assign(raw, { Stopped: true, AtWork: watch.why });
  const r = { mode: m.id, raw, ...summarizeScan(raw) };
  out(JSON.stringify({ mode: r.mode, result: r.result, ok: r.ok, content: r.content, latency: r.latency, unreadableSectors: r.unreadableSectors, mismatchBlocks: r.mismatchBlocks, fingerprint: r.fingerprint }, null, 2));
  if (a.report) await writeFile(a.report, JSON.stringify({ tool: TOOL, ...r }));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r)) process.exitCode = 1; }).catch((e) => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
