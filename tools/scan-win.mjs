#!/usr/bin/env node
// Media scan (read only): every sector read and timed, unreadable sectors located, content classed,
// optional expected-content check and SHA-256 fingerprint. Raw disks need an administrator prompt.
//   node tools/scan-win.mjs --disk 1                         full scan with fingerprint
//   node tools/scan-win.mjs --disk 1 --expect zeros          full post-erase check (zeros)
//   node tools/scan-win.mjs --disk 1 --expect pattern:FF     repeating byte pattern (hex bytes, up to 16)
//   node tools/scan-win.mjs --disk 1 --expect seed:<n>       Flash Eraser overwrite stream with that seed
//   node tools/scan-win.mjs --disk 1 --compare old.json      which 1 GiB regions changed since a saved scan
// Options: --offset/--length <bytes> (multiples of 4096), --region-gib <n>, --chunk-mib 1|2|4|8|16,
//   --no-hash, --progress <file>, --report <file.json>, --file <path> (scan an image file instead).
import { readFile, writeFile } from 'node:fs/promises';
import { runScan, compareScans } from '../src/scan/media-scan.js';
import { cliTemp } from '../src/server/app-data.js';
import { TOOL } from '../src/server/version.js';

export function parseArgs(argv) {
  const a = { disk: null, file: null, offset: 0, length: null, regionGiB: 1, chunkMiB: 4, hash: true, expect: 'none', pattern: null, seed: null, progress: null, report: null, compare: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--disk') a.disk = Number(next());
    else if (k === '--file') a.file = next();
    else if (k === '--offset') a.offset = Number(next());
    else if (k === '--length') a.length = Number(next());
    else if (k === '--region-gib') a.regionGiB = Number(next());
    else if (k === '--chunk-mib') a.chunkMiB = Number(next());
    else if (k === '--no-hash') a.hash = false;
    else if (k === '--progress') a.progress = next();
    else if (k === '--report') a.report = next();
    else if (k === '--compare') a.compare = next();
    else if (k === '--expect') {
      const v = String(next());
      if (['none', 'zeros', 'ones'].includes(v)) a.expect = v;
      else if (/^pattern:([0-9a-fA-F]{2}){1,16}$/.test(v)) { a.expect = 'pattern'; a.pattern = v.slice(8).match(/../g).map((h) => parseInt(h, 16)); }
      else if (/^seed:\d+$/.test(v)) { a.expect = 'seed'; a.seed = BigInt(v.slice(5)); }
      else throw new Error('--expect zeros | ones | pattern:<hex bytes> | seed:<number>');
    } else throw new Error(`unknown argument ${k}`);
  }
  if ((a.disk == null) === (a.file == null)) throw new Error('--disk <number> or --file <path>');
  if (a.disk != null && !(Number.isSafeInteger(a.disk) && a.disk >= 0)) throw new Error('--disk <number>');
  return a;
}

export const failed = (r) => r.ok !== true;

export async function main(argv, { platform = process.platform, out = console.log, deps = {} } = {}) {
  if (platform !== 'win32') throw new Error('Windows only for now');
  const a = parseArgs(argv);
  const opts = { offset: a.offset, length: a.length, regionGiB: a.regionGiB, chunkMiB: a.chunkMiB, hash: a.hash || Boolean(a.compare), expect: a.expect, pattern: a.pattern, seed: a.seed, progressPath: a.progress };
  const r = await (deps.scan ?? runScan)(a.disk != null ? { disk: a.disk } : { file: a.file }, opts);
  if (a.compare) r.comparison = compareScans(JSON.parse(await readFile(a.compare, 'utf8')).raw, r.raw, { regionGiB: a.regionGiB });
  const { raw, ...shown } = r;
  out(JSON.stringify({ ...shown, throughputSamples: raw?.Throughput?.length ?? 0, slowest: raw?.Slowest?.slice(0, 5) ?? [] }, null, 2));
  if (a.report) await writeFile(a.report, JSON.stringify({ tool: TOOL, ...r }, (k, v) => (typeof v === 'bigint' ? v.toString() : v), 2));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r)) process.exitCode = 1; }).catch((e) => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
