#!/usr/bin/env node
// Linux overwrite erase (CLI): the passes of an overwrite standard over a whole disk found by serial,
// last pass verified. NIST Clear. Preview by default; the erase needs root (sudo node ...), --execute
// and --confirm ERASE.
//   node tools/overwrite-linux.mjs --serial LNXTEST0000000000059 [--standard dod-5220-22-m]
//   node tools/overwrite-linux.mjs --standard list
//   sudo node tools/overwrite-linux.mjs --serial <serial> --execute --confirm ERASE [--standard <id>] [--verify full]
// Options: --standard <id> (default nist-800-88-clear; list prints them), --verify sample|full|capacity
// (default sample; capacity reads every block back and reports fake capacity or misdirected writes,
// and needs a standard whose last pass is random), --samples N (default 4096), --report <file.json>.
import { writeFile } from 'node:fs/promises';
import { overwriteLinux } from '../src/linux/linux-overwrite.js';
import { STANDARDS, getStandard, DEFAULT_STANDARD } from '../src/erase/overwrite-standards.js';
import { cliTemp } from '../src/server/app-data.js';
import { namedDrive, tellNotice } from '../src/erase/erase-confirm.js';
import { withKeepPowered } from '../src/erase/erase-notes.js';
import { atWorkRefusal, refuseAtWork } from '../src/linux/linux-at-work.js';
import { discover } from '../src/drives/devices.js';
import { TOOL } from '../src/server/version.js';

export function parseArgs(argv) {
  const a = { serial: null, standard: DEFAULT_STANDARD, execute: false, confirm: null, verify: 'sample', samples: 4096, report: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--serial') a.serial = next();
    else if (k === '--standard') a.standard = next();
    else if (k === '--execute') a.execute = true;
    else if (k === '--confirm') a.confirm = next();
    else if (k === '--verify') a.verify = next();
    else if (k === '--samples') a.samples = Number(next());
    else if (k === '--report') a.report = next();
    else throw new Error(`unknown argument ${k}`);
  }
  if (a.standard !== 'list' && !getStandard(a.standard)) throw new Error(`--standard: list | ${STANDARDS.map((s) => s.id).join(' | ')}`);
  if (a.standard !== 'list' && !a.serial) throw new Error('--serial <serial>');
  if (!['sample', 'full', 'capacity'].includes(a.verify)) throw new Error('--verify sample | full | capacity');
  if (a.verify === 'capacity' && a.standard !== 'list' && !getStandard(a.standard).passes.at(-1).random) throw new Error('--verify capacity needs a standard whose last pass is random');
  return a;
}

// Anything but a preview, the list of standards or a passed run ends with 1.
export const failed = (r) => !Array.isArray(r) && !r.dryRun && r.ok !== true;

export async function main(argv, { platform = process.platform, out = console.log, note = console.error, deps = {} } = {}) {
  const a = parseArgs(argv);
  if (a.standard === 'list') { const list = STANDARDS.map((x) => ({ id: x.id, name: x.name, passes: x.passes.length, origin: x.origin })); out(JSON.stringify(list, null, 2)); return list; }
  if (platform !== 'linux') throw new Error('Linux only; on Windows use tools/overwrite-win.mjs');
  // A preview reads the drive: not while another job is at work on it.
  if (!a.execute) { const simulated = Object.keys(deps).length > 0; await refuseAtWork({ serial: a.serial }, { find: simulated ? null : discover, check: deps.atWork ?? (simulated ? () => null : atWorkRefusal) }); }
  const list = deps.discover ?? (Object.keys(deps).length ? null : discover);
  if (list) tellNotice(await list(), a.serial, note);
  let last = '';
  const r = withKeepPowered(await overwriteLinux(a.serial, { execute: a.execute, expected: a.execute ? namedDrive(a) : null, verify: a.verify, samples: a.samples, standard: a.standard,
    deps: { ...deps, onProgress: (p) => { const s = p.phase === 'verify' ? `capacity check ${Math.floor((100 * p.verified) / p.of)}% (${p.mismatch} mismatching blocks)` : `pass ${p.pass} of ${p.passes} (${p.label}) ${Math.floor((100 * p.written) / p.size)}%`; if (s !== last) { last = s; process.stderr.write(`\r${s}   `); } } } }));
  out(JSON.stringify(r, null, 2));
  if (a.report) await writeFile(a.report, JSON.stringify({ tool: TOOL, ...r }, null, 2));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r)) process.exitCode = 1; }).catch(e => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
