#!/usr/bin/env node
// Windows NVMe erase (CLI): Sanitize, or Format on drives without Sanitize, Windows 11 or later, administrator shell.
// Preview by default (read only); the erase needs --execute, --serial <the drive's serial>
// and --confirm ERASE.
//   node tools/erase-win.mjs --disk 3 --method sanitize-block
//   node tools/erase-win.mjs --disk 3 --method sanitize-block --serial <serial> --execute --confirm ERASE
// Options: --method sanitize-block | sanitize-crypto | sanitize-overwrite, --poll <seconds> (default 10), --report <file.json>,
// win-format-user-data | win-format-crypto (Format NVM that StorNVMe builds from SCSI SANITIZE on a drive without
// that Sanitize action; win-format.js; --route and --poll do not apply),
// --route scsi | nvme | reinitialize. Default scsi: SCSI SANITIZE (48h) through IOCTL_SCSI_PASS_THROUGH,
// which StorNVMe turns into NVMe Sanitize (block and crypto erase); on the native NVMe driver (nvmedisk), reinitialize. --route nvme and sanitize-overwrite
// work in WinPE only: full Windows blocks that path. A refused command is never retried on another route.
// After an interruption: node tools/erase-win.mjs --disk 3 --status  (read only: Sanitize Status log,
// progress, whether the disk is still offline, and every saved-blocks file in data\jobs for the disk's
// serial). The drive finishes a started sanitize by itself.
// Putting back the 3 test blocks of a job that ended unknown (Sanitize, NVMe secure erase or TCG
// Revert), only when the drive shows nothing ran since:
//   node tools/erase-win.mjs --disk 3 --restore-markers <job-id>                       (preview)
//   node tools/erase-win.mjs --disk 3 --restore-markers <job-id> --serial <serial> --execute --confirm ERASE
// The whole run (checks, lock, dismount, offline, Sanitize, polling, online) is one PowerShell
// process; see win-erase.js and win-restore.js. What has run on hardware: docs/HARDWARE-VALIDATION.md.
import { writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { discover } from '../src/drives/devices.js';
import { CONFIRM_WORD, driveIdentity, namedDrive, requireNamed, noticeText } from '../src/erase/erase-confirm.js';
import { queryNvme, querySanitizeProgress } from '../src/drives/nvme-query.js';
import { followSanitize } from '../src/erase/erase-jobs.js';
import { FIRMWARE_HINT, duration, progressWatch, sanitizeEstimate, SANACT, stallAfterSeconds, withKeepPowered, withStall } from '../src/erase/erase-notes.js';
import { planErase } from '../src/erase/erase-plan.js';
import { runWindowsErase, WIN_METHODS, WIN_SANITIZE_BUILD, ROUTES, NVME_ROUTE_BLOCKED, defaultRoute } from '../src/windows/win-erase.js';
import { runWindowsFormat } from '../src/windows/win-format.js';
import { TRANSLATED_FORMAT_METHODS } from '../src/windows/windows-erase-transports.js';
import { readNvmeStack } from '../src/windows/win-stack.js';
import { experimentalNotice } from '../src/erase/experimental.js';
import { findSavedBlocks, savedBlocksAdvice, runRestore, JOB_RE, jobRecordBlocker } from '../src/windows/win-restore.js';
import { cliTemp, dataPath } from '../src/server/app-data.js';
import { manifestPathFor } from '../src/windows/win-manifest.js';
import { windowsIdentityAmbiguous } from '../src/drives/identifiers.js';
import { TOOL } from '../src/server/version.js';

// The erase call returns only when the drive has finished, so the percentage is read beside it, on the same schedule as
// a guided job (erase-jobs.js followSanitize). One line per standstill goes to standard error; nothing else is sent.
export async function eraseWithWatch(start, { read, estimate = null, note = console.error, now = Date.now, wait }) {
  const watch = progressWatch(estimate); let stage = null, ended = false, said = null;
  followSanitize({ read, ready: () => stage === 'erase', done: () => ended || ['verify', 'restore', 'finish'].includes(stage), ...(wait ? { wait } : {}),
    onProgress: (p) => { watch.read(p, now()); const s = watch.stall(); if (s && said !== s.percent) note(s.text); said = s?.percent ?? null; } }).catch(() => {});
  try { return withStall(await start((e) => { stage = e.stage; }), watch.stall()); } finally { ended = true; }
}

// In WinPE the system drive is X:. The erase script checks the MiniNT registry key itself.
const isWinPE = () => /^X:/i.test(process.env.SystemRoot ?? '');

export function parseArgs(argv) {
  const a = { disk: null, method: 'sanitize-block', route: null, execute: false, confirm: null, serial: null, poll: 10, report: null, status: false, restoreMarkers: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--disk') a.disk = Number(next());
    else if (k === '--method') a.method = next();
    else if (k === '--route') a.route = next();
    else if (k === '--execute') a.execute = true;
    else if (k === '--confirm') a.confirm = next();
    else if (k === '--serial') a.serial = next();
    else if (k === '--poll') a.poll = Number(next());
    else if (k === '--report') a.report = next();
    else if (k === '--status') a.status = true;
    else if (k === '--restore-markers') a.restoreMarkers = next() ?? '';
    else throw new Error(`unknown argument ${k}`);
  }
  if (!Number.isSafeInteger(a.disk) || a.disk < 0) throw new Error('--disk <number>');
  const format = Object.hasOwn(TRANSLATED_FORMAT_METHODS, a.method);
  if (!format && !WIN_METHODS[a.method]) throw new Error(`--method ${[...Object.keys(WIN_METHODS), ...Object.keys(TRANSLATED_FORMAT_METHODS)].join(' | ')}`);
  if (format && a.route !== null) throw new Error('--route does not apply to the win-format methods (one route: SCSI SANITIZE)');
  a.autoRoute = a.route === null; // main() picks again when the disk is on the native NVMe stack
  a.route ??= format ? 'scsi-format' : defaultRoute(a.method);
  if (!format && !ROUTES.includes(a.route)) throw new Error(`--route ${ROUTES.join(' | ')}`);
  if (a.route === 'scsi' && a.method === 'sanitize-overwrite') throw new Error('--route scsi is for sanitize-block and sanitize-crypto only');
  if (!Number.isInteger(a.poll) || a.poll < 1 || a.poll > 600) throw new Error('--poll 1..600');
  if (a.restoreMarkers !== null) {
    if (!JOB_RE.test(a.restoreMarkers)) throw new Error('--restore-markers <job id> (the UUID in data\\jobs\\<job id>.markers.json)');
    if (a.status) throw new Error('--restore-markers and --status are separate steps');
    if (a.execute) namedDrive(a);
  }
  return a;
}

// A status, a preview or a finished run that passed its check ends with 0; a refusal and every other end with 1.
export const failed = (r) => Boolean(r.refused?.length) || !(r.action === 'status' || r.action === 'restore-preview' || r.dryRun === true || r.ok === true);

export async function main(argv, { platform = process.platform, out = console.log, note = console.error, deps = {} } = {}) {
  if (platform !== 'win32') throw new Error('Windows only; on Linux use tools/erase.mjs');
  const a = parseArgs(argv);
  const path = `\\\\.\\PhysicalDrive${a.disk}`;
  const devices = await (deps.discover ?? discover)();
  const matches = devices.filter(d => d.path === path);
  if (matches.length !== 1) throw new Error(`target ${path} not found exactly once`);
  const device = matches[0];
  // --status reads only and stays allowed when identifiers are ambiguous (a running sanitize must stay
  // observable); everything that writes refuses the ambiguity.
  if (!a.status && windowsIdentityAmbiguous(device, devices)) throw new Error('refusing: serial or UniqueId is reported by more than one disk');
  const jobsDir = deps.jobsDir ?? dataPath('jobs');
  const diskSerial = device.serial || device.reportedUniqueId;
  // Read-only preview: Identify, logs and TCG state (TCG needs administrator), then the planner.
  // A recovery status check must not start even a read-only TCG session on an uncertain drive.
  const info = await (deps.query ?? queryNvme)(device, { platform: 'win32', ...(a.status || a.restoreMarkers ? { tcg: false } : {}) });
  const id = info.identifyController ?? null;
  const confirmWith = typeof id?.model === 'string' && typeof id?.serial === 'string' ? CONFIRM_WORD : null;
  if (a.status) {
    const san = info.logs?.sanitize ?? null, st = san?.statusCode;
    const advice = st === 2 ? `A sanitize is running inside the drive. Leave the drive powered; run --status again to follow it. If the percentage stays the same for more than ${duration(stallAfterSeconds(sanitizeEstimate(san, san.lastCommandDword10 & 7)))}: ${FIRMWARE_HINT}`
      : st === 3 ? 'The last sanitize FAILED. Run a sanitize again (the drive may refuse other commands until one completes).'
      : st === 1 || st === 4 ? 'The last sanitize completed.' : san ? 'No sanitize recorded.' : 'Sanitize Status log not readable (the drive may not support Sanitize).';
    const saved = findSavedBlocks({ dir: jobsDir, serial: diskSerial });
    const savedBlocks = saved.map((j) => ({ jobId: j.jobId, method: j.method, createdAt: j.createdAt, path: j.path, next: savedBlocksAdvice(j, san, a.disk, id?.serial?.trim()) }));
    const r = { action: 'status', disk: a.disk, model: id?.model?.trim() ?? device.model, sanitize: san, offline: device.offline === true, advice,
      ...(device.offline === true && (st === 1 || st === 3 || st === 4) ? { next: `The disk is still offline. Review the saved blocks and the recorded job before bringing it online with prep-disk.mjs --disk ${a.disk} --action online.` } : {}),
      savedBlocks, ...(saved.length ? { savedBlocksNote: 'Each saved-blocks file holds up to 12 KiB of user data in clear text; a successful --restore-markers deletes it.' } : {}) };
    out(JSON.stringify(r, null, 2)); if (a.report) await writeFile(a.report, JSON.stringify({ tool: TOOL, ...r }, null, 2)); return r;
  }
  if (a.restoreMarkers) {
    const job = findSavedBlocks({ dir: jobsDir, serial: diskSerial }).find((j) => j.jobId.toLowerCase() === a.restoreMarkers.toLowerCase());
    const blockers = [];
    if (!job) blockers.push(`no saved-blocks file for job ${a.restoreMarkers} with this disk's serial in ${jobsDir}`);
    const running = jobRecordBlocker({ dir: jobsDir, jobId: job?.jobId ?? a.restoreMarkers });
    if (running) blockers.push(running);
    if (!id) blockers.push(`Identify Controller not read (${info.reason ?? info.status})`);
    else if (!confirmWith) blockers.push('Identify Controller model and serial not read');
    if (!diskSerial) blockers.push('disk reports no serial or UniqueId');
    // Restore manifests: a job with no valid protected manifest is never restored by this app. A job that predates manifests,
    // or whose manifest is missing, has its markers left as they are; its saved-blocks file stays where it is.
    const manifestBase = deps.manifestBase ?? dataPath('manifests');
    const manifestFile = job ? manifestPathFor(job.jobId, manifestBase) : manifestPathFor(a.restoreMarkers, manifestBase);
    const manifestMissing = !existsSync(manifestFile);
    if (manifestMissing && job) blockers.push('refusing: this job predates manifests or its manifest is missing, so this app cannot restore its markers safely. The saved-blocks file is kept; nothing was restored.');
    const preview = { ...(String(job?.method).startsWith('tcg-') ? { experimental: experimentalNotice('nvme') } : {}), action: a.execute ? 'restore-markers' : 'restore-preview', disk: a.disk, jobId: a.restoreMarkers, method: job?.method ?? null, file: job?.path ?? null, offsets: job?.offsets ?? null,
      checks: ['Re-read the disk and Identify serial; refuse a duplicate identity', 'The guided job record (data\\jobs\\<job>.json), if there is one, must not say running','Lock, dismount and take the disk offline if it is online (a refused lock stops here)', 'All 3 marker blocks must still read back as written',
        ...(String(job?.method).startsWith('sanitize-') ? ['The Sanitize Status log must equal the reading taken after the markers (state, SCDW10, Global Data Erased, NDE), read twice 5 s apart'] : []),
        ...(String(job?.method).startsWith('tcg-') ? ['The Level 0 Discovery Locking byte must equal the one recorded before the markers'] : []),
        'The restore manifest (data\\manifests\\<job>\\manifest.json, written by the erase) must match the record: offsets and the SHA-256 of each block. A job with no manifest is refused: it predates manifests or its manifest is missing, so its markers are not restored by this app; the saved-blocks file is kept',
        'Only then write the 3 saved 4 KiB blocks back and read them back; delete the saved-blocks file; bring the disk online'],
      blockers, confirmWith };
    let r;
    if (blockers.length) r = { ...preview, restored: false, refused: blockers };
    else if (!a.execute) r = preview;
    else {
      requireNamed(a, driveIdentity(device, id.serial));
      r = { ...preview, ...(await (deps.restore ?? runRestore)(a.disk, { diskSerial, identifySerial: id.serial.trim() }, { jobId: job.jobId, file: job.path, manifestFile })) };
    }
    out(JSON.stringify(r, null, 2));
    if (a.report) await writeFile(a.report, JSON.stringify({ tool: TOOL, ...r }, null, 2));
    return r;
  }
  // The driver is read for both SCSI routes: it picks the Sanitize route and labels a driver that was not analysed.
  const readStack = deps.stack ?? (a.route === 'scsi' || !deps.query ? readNvmeStack : null);
  const stack = ['scsi', 'scsi-format'].includes(a.route) && readStack ? await readStack(a.disk) : null;
  if (stack && a.autoRoute && a.route === 'scsi') a.route = defaultRoute(a.method, stack.stack);
  const plan = planErase({ platform: 'win32', osBuild: info.osBuild ?? null, device, identifyController: id, identifyNamespace: info.identifyNamespace ?? null, sanitizeLog: info.logs?.sanitize ?? null, selfTestLog: info.logs?.selfTest ?? null, firmwareLog: info.logs?.firmware ?? null, identity: info.identity ?? null, tcg: info.tcg ?? null, nvmeDriver: stack });
  const m = plan.methods.find(x => x.method === a.method);
  const blockers = [...m.blockers, ...(m.supportUnknown ? [`not known: ${m.supportUnknown}`] : [])];
  const format = a.route === 'scsi-format';
  const erase = format ? (deps.runFormat ?? runWindowsFormat) : (deps.run ?? runWindowsErase);
  const notice = noticeText(device);
  if (notice) note(notice);
  if (!id) blockers.push(`Identify Controller not read (${info.reason ?? info.status})`);
  if (info.identity?.result !== 'match') blockers.push(`Identify data not tied to the inventory entry (${info.identity?.result ?? 'unknown'})`);
  if (!(info.osBuild >= WIN_SANITIZE_BUILD)) blockers.push(`Windows build ${info.osBuild ?? 'unknown'} has no in-OS path for this executor (Sanitize needs Windows 11 or Windows Server 2022 and later, build 20348 or later)`);
  if (a.route === 'nvme' && !(deps.winPE ?? isWinPE)()) blockers.push(`Route nvme: ${NVME_ROUTE_BLOCKED}.${a.method === 'sanitize-overwrite' ? '' : ' Use --route scsi.'}`);
  if (a.route === 'scsi' && stack.stack === 'native') blockers.push('Route scsi: this disk runs on the native NVMe driver (nvmedisk), which refuses SCSI SANITIZE. Use --route reinitialize.');
  if (device.offline === true) blockers.push('disk is already offline; bring it online first (prep-disk --action online) so the checks can read it');
  if (!diskSerial) blockers.push('disk reports no serial or UniqueId');
  const warnings = a.route === 'scsi' ? [...m.warnings, 'Route scsi: SCSI SANITIZE (48h, IMMED=0) through IOCTL_SCSI_PASS_THROUGH, translated by StorNVMe to NVMe Sanitize.'] : m.warnings;
  // What an erase from this run is bound to, next to the serial: the model and size read here.
  const expected = driveIdentity(device);
  const preview = { action: a.execute ? 'erase' : 'preview', disk: a.disk, listed: { model: device.model ?? null, sizeBytes: device.size ?? null }, model: id?.model ?? device.model, serial: id?.serial ?? null, diskSerial, osBuild: info.osBuild ?? null,
    method: a.method, route: a.route, ...(stack ? { nvmeStack: stack.stack } : {}), tcg: info.tcg ? { state: info.tcg.state, summary: info.tcg.summary } : null, sanitize: info.logs?.sanitize ?? null, blockers: [...new Set(blockers)], warnings, confirmWith };
  let r;
  if (preview.blockers.length) r = { ...preview, sent: false, refused: preview.blockers };
  else if (!a.execute) r = { ...preview, ...(await erase(a.disk, a.method, { diskSerial, identifySerial: id.serial.trim() }, { dryRun: true, ...(format ? {} : { route: a.route }) })) };
  else {
    requireNamed(a, driveIdentity(device, id.serial));
    const start = (onLive) => erase(a.disk, a.method, { diskSerial, identifySerial: id.serial.trim() }, { dryRun: false, expected, ...(format ? {} : { pollSeconds: a.poll, route: a.route, onLive }) });
    r = { ...preview, ...(format ? await start() : await eraseWithWatch(start, { read: () => (deps.progress ?? querySanitizeProgress)(a.disk, id.serial.trim()), estimate: sanitizeEstimate(info.logs?.sanitize, SANACT[a.method]), note, wait: deps.wait })) };
    r = withKeepPowered(r);
  }
  out(JSON.stringify(r, null, 2));
  if (a.report) await writeFile(a.report, JSON.stringify({ tool: TOOL, ...r }, null, 2));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r)) process.exitCode = 1; }).catch(e => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
