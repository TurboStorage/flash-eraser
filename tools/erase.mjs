#!/usr/bin/env node
// NVMe erase executor CLI (Linux). Preview by default; writing steps need --execute and
// --confirm ERASE.
//   node tools/erase.mjs --serial <S> --action preview
//   node tools/erase.mjs --serial <S> --action seed   --execute --confirm ERASE   (test drives only)
//   node tools/erase.mjs --serial <S> --action flush  --execute --confirm ERASE   (no data change)
//   node tools/erase.mjs --serial <S> --action erase  --execute --confirm ERASE
//   node tools/erase.mjs --serial <S> --action wait                                          (read only: poll a running sanitize)
//   node tools/erase.mjs --serial <S> --action verify
// Options: --method format-user-data | format-crypto | sanitize-block | sanitize-crypto | sanitize-overwrite
// (default format-user-data; --ses 2 is the same as --method format-crypto), --report <file.json>.
// Sanitize erases every namespace on the controller. This tool must be able to hold an exclusive open
// on each of them while the command runs: run it as root (sudo node tools/erase.mjs ...) or as an
// account that may read the block devices.
import { writeFile } from 'node:fs/promises';
import { step, ACTIONS, METHODS } from '../src/erase/erase-exec.js';
import { cliTemp } from '../src/server/app-data.js';
import { namedDrive, tellNotice } from '../src/erase/erase-confirm.js';
import { atWorkRefusal, holdAtWork, noMark, refuseAtWork } from '../src/linux/linux-at-work.js';
import { discover } from '../src/drives/devices.js';
import { TOOL } from '../src/server/version.js';

export function parseArgs(argv) {
  const a = { serial: null, action: null, execute: false, confirm: null, ses: 1, method: null, report: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--serial') a.serial = next();
    else if (k === '--action') a.action = next();
    else if (k === '--execute') a.execute = true;
    else if (k === '--confirm') a.confirm = next();
    else if (k === '--ses') a.ses = Number(next());
    else if (k === '--method') a.method = next();
    else if (k === '--report') a.report = next();
    else throw new Error(`unknown argument ${k}`);
  }
  if (!a.serial) throw new Error('--serial <drive serial>');
  if (!ACTIONS.includes(a.action)) throw new Error(`--action ${ACTIONS.join(' | ')}`);
  if (a.method != null && !METHODS[a.method]) throw new Error(`--method ${Object.keys(METHODS).join(' | ')}`);
  if (a.method != null && a.ses === 2 && a.method !== 'format-crypto') throw new Error('--ses 2 conflicts with --method');
  if (![1, 2].includes(a.ses)) throw new Error('--ses 1 | 2');
  return a;
}

export async function main(argv, { platform = process.platform, out = console.log, note = console.error, deps = {} } = {}) {
  if (platform !== 'linux') throw new Error('Linux only; on Windows use tools/erase-win.mjs (Sanitize only)');
  const a = parseArgs(argv);
  // Tests bring their own drives. A step that writes marks the disk while it runs; a read leaves a marked disk alone.
  const simulated = Object.keys(deps).length > 0, writes = a.execute && ['seed', 'erase'].includes(a.action);
  if (!writes) await refuseAtWork({ serial: a.serial }, { find: simulated ? null : discover, check: deps.atWork ?? (simulated ? () => null : atWorkRefusal) });
  const mark = writes ? (deps.mark ?? (simulated ? noMark : holdAtWork))({ serial: a.serial }) : noMark();
  if (mark.warning) note(mark.warning);
  const list = deps.discover ?? (simulated ? null : discover);
  if (['preview', 'seed', 'erase'].includes(a.action) && list) tellNotice(await list(), a.serial, note);
  let r;
  try {
    r = await step(a.action, a.serial, { execute: a.execute, expected: a.execute ? namedDrive(a) : null, ses: a.ses, method: a.method, deps: { onStall: (s) => note(s.text), ...deps } });
  } finally { mark.release(); }
  out(JSON.stringify(r, null, 2));
  if (a.report) await writeFile(a.report, JSON.stringify({ tool: TOOL, ...r }, null, 2));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).catch(e => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
