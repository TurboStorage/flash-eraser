#!/usr/bin/env node
// Windows overwrite erase (CLI): one verified pass over every logical block of any disk Windows can
// write to. NIST SP 800-88 "Clear", the route of last resort (see win-overwrite.js). Administrator.
// Preview by default; the erase needs --execute, --serial <the drive's serial> and --confirm ERASE.
//   node tools/overwrite-win.mjs --disk 1
//   node tools/overwrite-win.mjs --disk 1 --serial <serial> --execute --confirm ERASE [--verify full] [--progress C:\path\progress.json]
// Options: --standard <id> (default nist-800-88-clear; --standard list prints them), --verify sample|full|capacity (default sample; capacity reads every block back and reports fake capacity or misdirected writes, last pass must be random), --samples N (default 4096), --report <file.json>.
import { STANDARDS, getStandard } from '../src/erase/overwrite-standards.js';
import { writeFile } from 'node:fs/promises';
import { discover } from '../src/drives/devices.js';
import { CONFIRM_WORD, driveIdentity, requireNamed, noticeText } from '../src/erase/erase-confirm.js';
import { runOverwrite, VERIFY_MODES } from '../src/windows/win-overwrite.js';
import { querySelfTestPoll } from '../src/drives/nvme-query.js';
import { selfTestCheck, driveLabel } from '../src/erase/erase-plan.js';
import { cliTemp } from '../src/server/app-data.js';
import { withKeepPowered } from '../src/erase/erase-notes.js';
import { windowsIdentityAmbiguous } from '../src/drives/identifiers.js';
import { overwriteAssurance, overwriteLevel } from '../src/erase/assurance.js';
import { TOOL } from '../src/server/version.js';

export function parseArgs(argv) {
  const a = { disk: null, standard: 'nist-800-88-clear', execute: false, confirm: null, serial: null, verify: 'sample', samples: 4096, progress: null, report: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--disk') a.disk = Number(next());
    else if (k === '--execute') a.execute = true;
    else if (k === '--confirm') a.confirm = next();
    else if (k === '--serial') a.serial = next();
    else if (k === '--verify') a.verify = next();
    else if (k === '--standard') a.standard = next();
    else if (k === '--samples') a.samples = Number(next());
    else if (k === '--progress') a.progress = next();
    else if (k === '--report') a.report = next();
    else throw new Error(`unknown argument ${k}`);
  }
  if (!Number.isSafeInteger(a.disk) || a.disk < 0) throw new Error('--disk <number>');
  if (!VERIFY_MODES.includes(a.verify)) throw new Error('--verify sample | full | capacity');
  if (a.verify === 'capacity' && a.standard !== 'list' && getStandard(a.standard) && !getStandard(a.standard).passes.at(-1).random) throw new Error('--verify capacity needs a standard whose last pass is random');
  if (a.standard !== 'list' && !getStandard(a.standard)) throw new Error(`--standard: ${STANDARDS.map((s) => s.id).join(' | ')}`);
  return a;
}

export function blockersFor(device) {
  const b = [];
  if (device.system === true || device.boot === true) b.push('system or boot disk');
  else if (device.system !== false || device.boot !== false) b.push('Windows does not say whether this is the system or boot disk');
  if (device.readOnly === true) b.push('the disk is read-only');
  if (device.offline === true) b.push('disk is offline; bring it online first (prep-disk --action online) so the checks can read it');
  if (device.clustered === true) b.push('cluster disk');
  if (device.poolMember === true) b.push('Storage Spaces pool member');
  if (!(device.sizeBytes > 0 || device.size > 0)) b.push('disk size not reported');
  return b;
}

// Anything but a preview, the list of standards or a passed run ends with 1.
export const failed = (r) => !Array.isArray(r) && !r.dryRun && r.ok !== true;

export async function main(argv, { platform = process.platform, out = console.log, note = console.error, deps = {} } = {}) {
  if (platform !== 'win32') throw new Error('Windows only');
  const a = parseArgs(argv);
  if (a.standard === 'list') { const list = STANDARDS.map((x) => ({ id: x.id, name: x.name, passes: x.passes.length, origin: x.origin })); out(JSON.stringify(list, null, 2)); return list; }
  const path = `\\\\.\\PhysicalDrive${a.disk}`;
  const devices = await (deps.discover ?? discover)();
  const matches = devices.filter(d => d.path === path);
  if (matches.length !== 1) throw new Error(`target ${path} not found exactly once`);
  const device = matches[0];
  const notice = noticeText(device);
  if (notice) note(notice);
  if (windowsIdentityAmbiguous(device, devices)) throw new Error('refusing: serial or UniqueId is reported by more than one disk');
  const diskSerial = device.serial || device.reportedUniqueId;
  const blockers = blockersFor(device);
  if (!diskSerial) blockers.push('disk reports no serial or UniqueId');
  // NVMe: a running device self-test blocks the overwrite, as in the planner (log 06h only, light read).
  const warnings = [], selfTest = blockers.length ? {} : await selfTestCheck(device, (deps.selfTestPoll ?? querySelfTestPoll), 'win32');
  if (selfTest.blocker) blockers.push(selfTest.blocker); if (selfTest.warning) warnings.push(selfTest.warning);
  const confirmWith = diskSerial ? CONFIRM_WORD : null;
  const preview = { action: a.execute ? 'erase' : 'preview', disk: a.disk, model: device.model, diskSerial, bus: device.bus, sizeBytes: device.sizeBytes ?? device.size,
    method: 'overwrite (one pass, per-run pattern, verified)', assurance: overwriteLevel(device.bus), blockers, warnings, confirmWith,
    ...((getStandard(a.standard)?.passes.length > 1 || a.verify === 'capacity') ? { experimental: driveLabel(device.bus) } : {}) };
  let r;
  const opts = { verify: a.verify, samples: a.samples, progressPath: a.progress, standard: a.standard };
  // A refused run carries no method class (assurance.js overwriteAssurance); the preview keeps the route's level.
  if (blockers.length) r = { ...preview, sent: false, refused: blockers, assurance: overwriteAssurance({ sent: false }) };
  else if (!a.execute) r = { ...preview, ...(await (deps.run ?? runOverwrite)(a.disk, { diskSerial }, { ...opts, dryRun: true })) };
  else {
    requireNamed(a, driveIdentity(device));
    r = { ...preview, ...(await (deps.run ?? runOverwrite)(a.disk, { diskSerial }, { ...opts, dryRun: false, expected: driveIdentity(device) })) };
  }
  r = withKeepPowered(r);
  out(JSON.stringify(r, null, 2));
  if (a.report) await writeFile(a.report, JSON.stringify({ tool: TOOL, ...r }, null, 2));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r)) process.exitCode = 1; }).catch(e => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
