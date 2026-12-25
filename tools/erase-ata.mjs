#!/usr/bin/env node
// SATA erase and recovery from the command line (Linux, as root). Preview by default: an action that changes the
// drive runs only with --execute --confirm ERASE; the drive is named by --serial (the drive's own or the listed one).
//   sudo node tools/erase-ata.mjs --serial <S> --action inspect                              (reads only)
//   sudo node tools/erase-ata.mjs --serial <S> --action erase --method <M> [--execute --confirm ERASE]
//   sudo node tools/erase-ata.mjs --serial <S> --action settle         [--execute --confirm ERASE]
//   sudo node tools/erase-ata.mjs --serial <S> --action unlock-disable [--execute --confirm ERASE] [--typed-password user|master]
//   sudo node tools/erase-ata.mjs --serial <S> --action erase-again --method <M> [--execute --confirm ERASE] [--typed-password user|master]
//   sudo node tools/erase-ata.mjs --serial <S> --action forget --job <id> [--execute]        (removes a kept password file)
// Methods: ata-security-erase, ata-security-erase-enhanced, ata-sanitize-block, ata-sanitize-crypto, ata-sanitize-overwrite.
// --typed-password reads the password from standard input (not echoed at a terminal), never from an argument.
// The temporary password of a job is written to the terminal (/dev/tty) only, never to stdout or stderr. With no
// terminal it cannot be shown, and then no password is set.
import { openSync, writeSync, closeSync } from 'node:fs';
import { runAta, readIdentifySerial, ATA_ACTIONS, CHANGING } from '../src/linux/linux-ata-run.js';
import { driveIdentity, requireNamed, noticeText } from '../src/erase/erase-confirm.js';
import { cliTemp } from '../src/server/app-data.js';
import { METHODS } from '../src/ata/ata-erase-flow.js';
import { discover } from '../src/drives/devices.js';
import { Secret } from '../src/ata/ata-secret.js';
import { atWorkRefusal, busyForErase } from '../src/linux/linux-at-work.js';

export function parseArgs(argv) {
  const a = { serial: null, action: null, method: null, execute: false, confirm: null, job: null, typed: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--serial') a.serial = next();
    else if (k === '--action') a.action = next();
    else if (k === '--method') a.method = next();
    else if (k === '--execute') a.execute = true;
    else if (k === '--confirm') a.confirm = next();
    else if (k === '--job') a.job = next();
    else if (k === '--typed-password') a.typed = next();
    else throw new Error(`unknown argument ${k}`);
  }
  if (!a.serial) throw new Error('--serial <drive serial>');
  if (!ATA_ACTIONS.includes(a.action)) throw new Error(`--action ${ATA_ACTIONS.join(' | ')}`);
  if (a.method != null && !METHODS[a.method]) throw new Error(`--method ${Object.keys(METHODS).join(' | ')}`);
  if ((a.action === 'erase' || a.action === 'erase-again') && !a.method) throw new Error('--method is needed');
  if (a.action === 'forget' && !a.job) throw new Error('--job <id> is needed');
  if (a.typed != null && !['user', 'master'].includes(a.typed)) throw new Error('--typed-password user | master');
  return a;
}

// Writes to the terminal itself. Returns true only when all of it was written.
export function showOnTerminal(jobId, text, { open = openSync, write = writeSync, close = closeSync } = {}) {
  let fd;
  try { fd = open('/dev/tty', 'w'); } catch { return false; }
  const line = Buffer.from(`Temporary drive password of job ${jobId}: ${text}\nKeep it until a read of the drive shows security disabled.\n`, 'latin1');
  try {
    let at = 0;
    while (at < line.length) {
      const n = write(fd, line, at, line.length - at);
      if (!(n > 0)) return false;
      at += n;
    }
    return true;
  } catch { return false; } finally {
    line.fill(0);
    close(fd);
  }
}

// One line from standard input. At a terminal nothing is echoed.
export function readTyped({ input = process.stdin, note = (t) => process.stderr.write(t) } = {}) {
  return new Promise((resolve, reject) => {
    const bytes = [];
    const raw = input.isTTY === true;
    if (raw) { note('Drive password (not shown): '); input.setRawMode(true); }
    const end = (fail) => {
      input.removeListener('data', data);
      input.removeListener('end', done);
      if (raw) { input.setRawMode(false); note('\n'); }
      input.pause();
      if (fail) return reject(fail);
      const secret = new Secret(bytes);
      bytes.fill(0);
      resolve(secret);
    };
    const done = () => end();
    const data = (chunk) => {
      for (const c of chunk) {
        if (c === 0x0a || c === 0x0d) return end();
        if (raw && c === 0x03) return end(new Error('stopped'));
        if (raw && (c === 0x7f || c === 0x08)) bytes.pop();
        else bytes.push(c);
      }
    };
    input.on('data', data);
    input.on('end', done);
    input.resume();
  });
}

// 0 only for a read or preview that worked, a removed password (file) or an erase that completed and passed its check. A
// check of an earlier job repeats how that one ended.
export function failed(r) {
  if (r.dryRun || r.preview) return Boolean(r.drive?.error);
  if ('removed' in r) return r.removed !== true;
  if (r.error || r.stillRunning) return true;
  if (r.passwordRemoved === true) return false;
  if (r.statusOnly) return r.concluded?.ok !== true || r.concluded.gap != null;
  return r.method != null && r.ok !== true;
}

export async function main(argv, { platform = process.platform, out = console.log, note = (t) => console.error(t), show = showOnTerminal, typed = readTyped, deps = {} } = {}) {
  if (platform !== 'linux') throw new Error('Linux only');
  const a = parseArgs(argv);
  const devices = await (deps.discover ?? discover)();
  const norm = (s) => String(s ?? '').replace(/[\s._-]/g, '').toUpperCase();
  // Every disk the name fits, by the listed serial or by the one a SATA disk answers with: two different drives may
  // carry the same text in the two forms, so the search does not stop at the first.
  const hits = [];
  // A disk another job is at work on is not asked for its serial number, unless it is the one to be erased now.
  const busy = deps.atWork ?? (deps.send || deps.store || deps.discover ? () => null : atWorkRefusal);
  const erasing = a.execute && CHANGING.includes(a.action);
  const tryOpen = deps.openExclusive ?? (deps.send || deps.store || deps.discover ? null : openSync);
  for (const x of devices) {
    const why = busy(x, { listed: devices });
    const named = erasing && norm(x.serial) === norm(a.serial);
    // The one to be erased is not read while another job holds it: the erase could not open it either.
    if (why && named && tryOpen) { const taken = busyForErase(x, { check: () => why, open: tryOpen, close: deps.closeExclusive }); if (taken) throw new Error(taken); }
    const quiet = why && !named;
    const own = !quiet && /^\/dev\/sd[a-z]{1,3}$/.test(x.path ?? '') ? await readIdentifySerial(x.path, deps) : undefined;
    if (norm(a.serial) && (norm(x.serial) === norm(a.serial) || norm(own) === norm(a.serial))) hits.push({ d: x, own });
  }
  if (hits.length > 1) throw new Error(`--serial ${a.serial} fits ${hits.length} drives (${hits.map((h) => h.d.path).join(', ')}); they cannot be told apart. Disconnect all but one.`);
  const { d = null, own } = hits[0] ?? {};
  // What this command read first is what the run compares the drive with.
  const expected = d ? driveIdentity(d, own) : { serial: a.serial };
  const base = { action: a.action, expected, method: a.method, jobId: a.job, deps };
  const needsGo = CHANGING.includes(a.action) || a.action === 'forget';
  const notice = a.action.startsWith('erase') ? noticeText(d) : null;
  if (notice) note(notice);
  if (needsGo && a.execute) requireNamed({ confirm: a.confirm, serial: a.serial }, d ? expected : {});
  let result;
  if (needsGo && !a.execute) {
    // Preview: a read of the drive, and what --execute would need.
    const now = await runAta({ ...base, action: 'inspect', onSecret: null });
    result = { dryRun: true, action: a.action, method: a.method, expected, toRun: '--execute --confirm ERASE', drive: now };
  } else {
    const operatorPassword = a.typed ? { identifier: a.typed, secret: await typed() } : null;
    try {
      result = await runAta({
        ...base, operatorPassword, onSecret: (jobId, text) => show(jobId, text),
        onLive: (e) => note(e.data?.notice ?? (e.data?.percent != null ? `${e.stage} ${e.data.percent}%` : e.stage)),
      });
    } finally { operatorPassword?.secret.wipe(); }
  }
  out(JSON.stringify(result, null, 2));
  return result;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r)) process.exitCode = 1; }).catch((e) => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
