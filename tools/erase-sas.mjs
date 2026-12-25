#!/usr/bin/env node
// SAS erase (SCSI SANITIZE) from the command line, Windows and Linux. Preview by default; a step that can change the
// drive needs --execute --confirm ERASE.
//   node tools/erase-sas.mjs --serial <S> [--disk <N>]                                   (preview: reads only)
//   node tools/erase-sas.mjs --serial <S> [--disk <N>] --action erase  --method <M> --execute --confirm ERASE
//        [--also-erase <ids>] [--unread-units]
//   node tools/erase-sas.mjs --serial <S> [--disk <N>] --action settle --execute --confirm ERASE
// --method scsi-sanitize-block | scsi-sanitize-crypto | scsi-sanitize-overwrite. --disk: Windows disk number.
// --path /dev/sdX: Linux, when two paths lead to the drive, or the system lists another serial than the drive's own. --report <file.json>.
// --also-erase: every other logical unit the erase reaches, by id, separated by commas. --unread-units: whether the drive
// has other logical units could not be read. An erase runs only when both match what the drive and the system report; the
// preview prints the whole command.
// settle sends no erase: it follows or concludes an earlier job, and may write saved test blocks back.
// Run as administrator (Windows) or root (Linux).
import { openSync } from 'node:fs';
import { atWorkRefusal, busyForErase, linkedPath } from '../src/linux/linux-at-work.js';
import { writeFile } from 'node:fs/promises';
import { cliTemp } from '../src/server/app-data.js';
import { discover } from '../src/drives/devices.js';
import { CONFIRM_WORD, driveIdentity, requireNamed, noticeText } from '../src/erase/erase-confirm.js';
import { METHODS, unitsText } from '../src/scsi/scsi-sanitize-flow.js';
import { shellArg } from '../src/server/shell-arg.js';
import { TOOL } from '../src/server/version.js';
import { toolCommand } from '../src/server/tool-command.js';

export const ACTIONS = Object.freeze(['preview', 'erase', 'settle']);

export function parseArgs(argv, platform = process.platform) {
  const a = { serial: null, disk: null, path: null, action: 'preview', method: null, execute: false, confirm: null, report: null, alsoErase: [], unreadUnits: false };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (k === '--execute') { a.execute = true; continue; }
    if (k === '--unread-units') { a.unreadUnits = true; continue; }
    if (k === '--also-erase') {
      if (argv[i + 1] === undefined) throw new Error(`${k} needs a value`);
      a.alsoErase.push(...argv[++i].split(',').map((x) => x.trim()).filter(Boolean));
      continue;
    }
    if (!['--serial', '--disk', '--path', '--action', '--method', '--confirm', '--report'].includes(k)) throw new Error(`unknown argument ${k}`);
    if (argv[i + 1] === undefined) throw new Error(`${k} needs a value`);
    a[k.slice(2)] = argv[++i];
  }
  if (!a.serial?.trim()) throw new Error('--serial <drive serial>');
  if (!ACTIONS.includes(a.action)) throw new Error(`--action ${ACTIONS.join(' | ')}`);
  if (a.action === 'erase' && !METHODS[a.method]) throw new Error(`--method ${Object.keys(METHODS).join(' | ')}`);
  if (a.disk !== null && !/^\d{1,4}$/.test(a.disk)) throw new Error('--disk <number>');
  if (platform === 'win32' && a.disk === null) throw new Error('on Windows name the drive with --disk <number> and --serial');
  return a;
}

const same = (x, y) => String(x ?? '').replace(/[\s._-]/g, '').toUpperCase() === String(y ?? '').replace(/[\s._-]/g, '').toUpperCase();

// The listed drive the command line names. Windows: the disk number. Linux: --path, else the listed serial or unique
// ID. The serial itself is checked once the drive has answered with its own.
export function findDrive(devices, a, platform = process.platform) {
  const hits = devices.filter((d) => {
    if (platform === 'win32') return d.path === `\\\\.\\PhysicalDrive${a.disk}`;
    if (a.path !== null) return d.path === a.path || d.path === a.linked;
    return same(d.serial, a.serial) || same(String(d.reportedUniqueId ?? '').replace(/^0x/, ''), a.serial);
  });
  if (!hits.length) throw new Error(platform === 'win32' ? `no disk ${a.disk}` : `no drive with ${a.path !== null ? `path ${a.path}` : `serial ${a.serial} in the list (name it with --path /dev/sdX as well)`}`);
  // Two paths to one drive report the same world wide name; the job holds them all.
  if (hits.length > 1 && !hits.every((d) => d.reportedUniqueId && d.reportedUniqueId === hits[0].reportedUniqueId)) {
    throw new Error(`serial ${a.serial}: ${hits.length} drives report it (${hits.map((d) => d.path).join(', ')})${platform === 'linux' ? '; name one with --path /dev/sdX' : ''}`);
  }
  return hits[0];
}

// An id comes from the drive or the system. One holding anything a shell could read as more than text is written as the
// hex of its bytes, on the command line and in the comparison alike.
const idToken = (id) => (/^[\w.:-]+$/.test(id) ? id : `hex-${Buffer.from(id, 'utf8').toString('hex')}`);

// The whole erase command for this drive, ready to copy into a shell of this system.
export function eraseCommand(a, method, units, platform = process.platform) {
  const ids = units.ids.map(idToken).join(',');
  return [toolCommand('erase-sas.mjs'), '--serial', shellArg(a.serial, platform), ...(a.disk !== null ? ['--disk', a.disk] : []), ...(a.path !== null ? ['--path', shellArg(a.path, platform)] : []),
    '--action erase --method', method, ...(ids ? ['--also-erase', shellArg(ids, platform)] : []), ...(units.unread ? ['--unread-units'] : []),
    '--execute --confirm ERASE'].join(' ');
}

// Whether the command line names exactly what the erase reaches.
function namesAll(a, units) {
  const set = (list) => JSON.stringify([...new Set(list.map((x) => idToken(x).toLowerCase()))].sort());
  // A disk left unread only because another job holds it can be so at the preview and not at the start, or the reverse,
  // so --unread-units is then taken either way. It is never one too many.
  return set(a.alsoErase) === set(units.ids) && (a.unreadUnits || !units.unread || units.busy === true);
}

const changes = (argv) => { const a = parseArgs(argv); return a.execute && a.action !== 'preview'; };
// A read must have worked; a run that changes the drive must have completed and passed its check.
export const failed = (r, change) => (change ? r.ok !== true : Boolean(r.error));

export async function main(argv, { platform = process.platform, out = console.log, note = console.error, find = discover, deps = {} } = {}) {
  if (platform !== 'win32' && platform !== 'linux') throw new Error('Windows or Linux only');
  const a = parseArgs(argv, platform);
  // A link is followed to the disk it names. A partition is never taken for its disk here: this erases.
  if (platform === 'linux' && a.path !== null) a.linked = linkedPath(a.path, { realpath: deps.realpath });
  const found = findDrive(await find(), a, platform);
  const listed = driveIdentity(found);
  const change = a.action !== 'preview' && a.execute;
  const { runScsi } = await import(platform === 'win32' ? '../src/windows/win-scsi-io.js' : '../src/linux/linux-scsi-io.js');
  if (change && platform === 'linux') {
    const tryOpen = deps.openExclusive ?? (deps.exec || deps.open || find !== discover ? null : openSync);
    const taken = tryOpen && busyForErase(found, { check: deps.atWork ?? atWorkRefusal, open: tryOpen, close: deps.closeExclusive });
    if (taken) throw new Error(taken);
  }
  // Reads only: the serial the drive answers with.
  // Before an erase or a recovery this look is part of the job, which another job's mark does not stop.
  const look = await runScsi({ action: 'inspect', expected: listed, deps: change ? { ...deps, atWork: () => null } : deps });
  // Without the drive's own serial there is nothing to hold the erase to.
  if (change && !look.identifySerial) throw new Error(look.error ?? 'the drive did not answer with its serial number');
  const expected = { ...listed, identifySerial: look.identifySerial };
  const notice = a.action === 'preview' || a.action === 'erase' ? noticeText(found) : null;
  if (notice) note(notice);
  requireNamed({ confirm: change ? a.confirm : CONFIRM_WORD, serial: a.serial }, expected);
  // What an erase reaches besides this disk is named on the command line; the preview says how.
  if (!change && a.action !== 'settle') {
    for (const [method, units] of Object.entries(look.units ?? {})) {
      if (a.method !== null && a.method !== method) continue;
      if (unitsText(units)) note(`${method}: ${unitsText(units)}`);
      note(eraseCommand(a, method, units, platform));
    }
  }
  if (change && a.action === 'erase') {
    const units = look.units?.[a.method];
    if (units) {
      if (!namesAll(a, units)) {
        throw new Error(`Nothing was sent: the command line does not name exactly what this reaches. ${unitsText(units) || 'No other logical unit is reached.'} The command that does:\n${eraseCommand(a, a.method, units, platform)}`);
      }
      // Confirmed is what the command line says, not what this read found.
      expected.otherUnits = { ...units, unread: a.unreadUnits };
    }
  }
  let shown = null;
  const r = !change ? look : await runScsi({
    action: a.action, expected, method: a.method, deps,
    onLive: (e) => { const line = `${e.stage}${e.data?.percent != null ? ` ${e.data.percent}%` : ''}`; if (line !== shown) note(line); shown = line; },
  });
  if (!change && a.action !== 'preview') note(`Preview only. Add --execute --confirm ERASE to ${a.action}.`);
  out(JSON.stringify(r, null, 2));
  if (a.report) await writeFile(a.report, JSON.stringify({ tool: TOOL, ...r }, null, 2));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r, changes(process.argv.slice(2)))) process.exitCode = 1; }).catch((e) => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
