#!/usr/bin/env node
// TCG Revert erase on Linux (CLI). Drive found by serial. Run it as root (sudo node): the Revert runs
// only while this tool holds an exclusive open on every namespace of the controller. Not run on a real drive (experimental.js).
// Preview by default; the erase needs --execute and --confirm ERASE.
// The PSID is never printed or written to the report.
//   node tools/tcg-erase.mjs --serial LNXTEST0000000000059 --flow msid
//   sudo node tools/tcg-erase.mjs --serial <serial> --flow psid --psid - --execute --confirm ERASE   (then type the PSID; or set FLASH_ERASER_PSID)
//   sudo node tools/tcg-erase.mjs --serial <serial> --status    (read only: saved test blocks, markers and Locking state after an earlier run)
// Putting back the 3 test blocks of a run that ended unknown, only when the drive shows nothing changed
// since (markers intact, Locking byte unchanged), checked again inside an exclusive hold:
//   sudo node tools/tcg-erase.mjs --serial <serial> --restore-markers <job-id>                                     (preview)
//   sudo node tools/tcg-erase.mjs --serial <serial> --restore-markers <job-id> --execute --confirm ERASE
import { writeFile } from 'node:fs/promises';
import { tcgEraseLinux, tcgStatusLinux, tcgRestoreLinux } from '../src/linux/linux-tcg.js';
import { FLOWS, resolvePsid, takeEnvSecrets } from '../src/tcg/tcg-erase.js';
import { cliTemp } from '../src/server/app-data.js';
import { namedDrive, tellNotice } from '../src/erase/erase-confirm.js';
import { withKeepPowered } from '../src/erase/erase-notes.js';
import { atWorkRefusal, refuseAtWork } from '../src/linux/linux-at-work.js';
import { discover } from '../src/drives/devices.js';
import { TOOL } from '../src/server/version.js';

const JOB_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function parseArgs(argv) {
  const a = { serial: null, flow: null, psid: null, execute: false, confirm: null, report: null, status: false, restoreMarkers: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--serial') a.serial = next();
    else if (k === '--flow') a.flow = next();
    else if (k === '--psid') a.psid = next();
    else if (k === '--execute') a.execute = true;
    else if (k === '--confirm') a.confirm = next();
    else if (k === '--report') a.report = next();
    else if (k === '--status') a.status = true;
    else if (k === '--restore-markers') a.restoreMarkers = next() ?? '';
    else throw new Error(`unknown argument ${k}`);
  }
  if (!a.serial) throw new Error('--serial <serial>');
  if (a.restoreMarkers !== null) {
    if (!JOB_RE.test(a.restoreMarkers)) throw new Error('--restore-markers <job id> (the UUID in data/tcg-secure/<job id>.markers.json)');
    if (a.status) throw new Error('--restore-markers and --status are separate steps');
    if (a.flow || a.psid) throw new Error('--restore-markers sends no TCG method: leave out --flow and --psid');
    if (a.execute) namedDrive(a);
    return a;
  }
  if (a.status) {
    if (a.execute || a.flow || a.psid || a.confirm) throw new Error('--status is read only: give only --serial (and --report)');
    return a;
  }
  if (!FLOWS.includes(a.flow)) throw new Error('--flow psid | msid');
  return a;
}

// A status or a preview without blockers ends with 0, any other run only when it is ok.
export const failed = (r) => (r.jobs ? false : !r.dryRun && r.ok !== true);

export async function main(argv, { platform = process.platform, out = console.log, note = console.error, env = process.env, deps: given = {} } = {}) {
  // What is said before the first write goes to the error output, apart from the result.
  const deps = { notice: (text) => console.error(text), ...given };
  if (platform !== 'linux') throw new Error('Linux only; on Windows use tools/tcg-erase-win.mjs');
  const a = parseArgs(argv);
  // The PSID is taken from the environment by resolvePsid (psid flow); every other flow, --status and
  // --restore-markers still start nvme children, so the secrets leave this process's environment first
  // (as tcg-erase-win.mjs).
  if (a.flow === 'psid') a.psid = await (deps.resolvePsid ?? resolvePsid)(a.psid, { env });
  takeEnvSecrets(env);
  const expected = a.execute ? namedDrive(a) : null;
  // A status or a preview reads the drive: not while another job is at work on it.
  if (a.status || !a.execute) { const simulated = Object.keys(given).length > 0; await refuseAtWork({ serial: a.serial }, { find: simulated ? null : discover, check: given.atWork ?? (simulated ? () => null : atWorkRefusal) }); }
  let r;
  if (a.restoreMarkers) r = await (deps.restore ?? ((s, o) => tcgRestoreLinux(s, { ...o, deps })))(a.serial, { jobId: a.restoreMarkers, execute: a.execute, expected });
  else if (a.status) r = await (deps.status ?? ((s) => tcgStatusLinux(s, { deps })))(a.serial);
  else {
    if (a.flow !== 'psid') a.psid = null;
    if (a.flow === 'psid' && a.execute && !a.psid) throw new Error('PSID needed: --psid - (read from stdin) or FLASH_ERASER_PSID');
    const list = given.discover ?? (Object.keys(given).length ? null : discover);
    if (list) tellNotice(await list(), a.serial, note);
    r = await tcgEraseLinux(a.serial, { flow: a.flow, psid: a.psid, execute: a.execute, expected, deps });
  }
  r = withKeepPowered(r);
  out(JSON.stringify(r, null, 2));
  if (a.report) await writeFile(a.report, JSON.stringify({ tool: TOOL, ...r }, null, 2));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r)) process.exitCode = 1; }).catch((e) => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
