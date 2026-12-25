#!/usr/bin/env node
// SATA ATA Security Erase and Sanitize on Windows (win-ata-run.js). Administrator shell. Preview by default (reads
// only); an action that changes the drive needs --execute --confirm ERASE and the drive's serial.
//   node tools/erase-win-ata.mjs --disk 1
//   node tools/erase-win-ata.mjs --disk 1 --serial <serial> --execute --confirm ERASE --method ata-security-erase
// --action erase (default) | settle | unlock-disable | erase-again | forget | inspect
// --method ata-security-erase[-enhanced] | ata-sanitize-block | ata-sanitize-crypto | ata-sanitize-overwrite
// --job <id>          the job whose saved password is meant
// --password-stdin    a password someone else set, read from standard input; --master: it is the master password;
//                     --hex: it is given as hex bytes (1 to 32), for bytes that cannot be typed
// A job's password is written to the console itself (CONOUT$), never to standard output or error.
import { closeSync, openSync, writeSync } from 'node:fs';
import { discover } from '../src/drives/devices.js';
import { runAta, ATA_ACTIONS } from '../src/windows/win-ata-run.js';
import { WINDOWS_NOTE, USB_NOTE } from '../src/windows/win-ata-io.js';
import { METHODS } from '../src/ata/ata-erase-flow.js';
import { driveIdentity, requireNamed, noticeText } from '../src/erase/erase-confirm.js';
import { Secret, secretFromHex } from '../src/ata/ata-secret.js';
import { cliTemp } from '../src/server/app-data.js';

export function parseArgs(argv) {
  const a = { disk: null, serial: null, action: 'erase', method: null, job: null, execute: false, confirm: null, passwordStdin: false, master: false, hex: false };
  const values = { '--disk': 'disk', '--serial': 'serial', '--action': 'action', '--method': 'method', '--job': 'job', '--confirm': 'confirm' };
  const flags = { '--execute': 'execute', '--password-stdin': 'passwordStdin', '--master': 'master', '--hex': 'hex' };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (values[k]) a[values[k]] = argv[++i] ?? null;
    else if (flags[k]) a[flags[k]] = true;
    // The value is not repeated: a password typed here by mistake must not be printed.
    else throw new Error(`unknown argument at position ${i + 1}`);
  }
  a.disk = a.disk === null ? null : Number(a.disk);
  if (!Number.isSafeInteger(a.disk) || a.disk < 0) throw new Error('--disk <number>');
  if (!ATA_ACTIONS.includes(a.action)) throw new Error(`--action is one of ${ATA_ACTIONS.join(', ')}`);
  if (a.method !== null && !METHODS[a.method]) throw new Error(`--method is one of ${Object.keys(METHODS).join(', ')}`);
  if (a.execute && ['erase', 'erase-again'].includes(a.action) && !a.method) throw new Error('--method is needed for an erase');
  if (a.execute && a.action === 'forget' && !a.job) throw new Error('--job <id> is needed');
  return a;
}

const NOTICE = 'The password of this job follows. It is shown on this console only, in no output or log. Write it down and keep it until a read of the drive shows security disabled.';

// The secret channel of the command line. false when there is no console: the flow then sends no password.
export function consoleSecret({ open = openSync, write = writeSync, close = closeSync } = {}) {
  return async (jobId, text) => {
    let fd;
    try { fd = open('\\\\.\\CONOUT$', 'w'); } catch { return false; }
    try { write(fd, `\n${NOTICE}\nJob ${jobId}\n${text}\n\n`); return true; } catch { return false; } finally { close(fd); }
  };
}

// One line from standard input, without echo on a terminal.
export async function readLine(input = process.stdin, prompt = (t) => process.stderr.write(t)) {
  const terminal = input.isTTY === true;
  if (terminal) { prompt('Password (not shown): '); input.setRawMode(true); }
  let line = '';
  try {
    for await (const chunk of input) {
      for (const c of chunk.toString('utf8')) {
        if (c === '\n' || c === '\r') return line;
        if (terminal && c === '\u0003') throw new Error('stopped');
        if (terminal && (c === '\b' || c === '\u007f')) line = line.slice(0, -1);
        else line += c;
      }
    }
    return line;
  } finally { if (terminal) { input.setRawMode(false); prompt('\n'); } }
}

export async function main(argv, { platform = process.platform, out = console.log, note = console.error, deps = {} } = {}) {
  if (platform !== 'win32') throw new Error('Windows only; use the Linux tool there');
  const a = parseArgs(argv);
  const path = `\\\\.\\PhysicalDrive${a.disk}`;
  const matches = (await (deps.discover ?? discover)()).filter((d) => d.path === path);
  if (matches.length !== 1) throw new Error(`target ${path} not found exactly once`);
  const device = matches[0];
  const run = deps.runAta ?? runAta;
  const onSecret = deps.onSecret ?? consoleSecret();
  const show = (result) => { out(JSON.stringify(result, null, 2)); return result; };

  // Reads the drive first: it gives the drive's own serial, which the check before the action compares.
  const read = await run({ action: 'inspect', device, onSecret, deps: deps.run });
  const notice = a.action.startsWith('erase') ? noticeText(device) : null;
  if (notice) note(notice);
  if (!a.execute || a.action === 'inspect') {
    return show({
      preview: true, action: a.action, method: a.method, disk: a.disk, model: device.model, serial: read.identifySerial ?? device.serial,
      notes: [WINDOWS_NOTE, ...(/usb/i.test(device.bus ?? '') ? [USB_NOTE] : [])],
      next: a.action === 'inspect' ? null : `Add --serial <the drive's serial> --execute --confirm ERASE${a.method ? '' : ' --method <method>'} to run it.`,
      drive: read,
    });
  }
  const readNow = driveIdentity(device, read.security ? read.identifySerial : null);
  requireNamed({ confirm: a.confirm, serial: a.serial }, readNow);
  if (!read.security) throw new Error(read.error ?? read.result ?? 'the drive could not be read');
  let operatorPassword = null;
  if (a.passwordStdin) {
    const line = await (deps.readPassword ?? readLine)();
    // Neither failure repeats what was typed.
    operatorPassword = { secret: a.hex ? secretFromHex(line) : new Secret(line), identifier: a.master ? 'master' : 'user', bytes: a.hex };
  }
  try {
    return show(await run({
      action: a.action, method: a.method, device, expected: readNow, jobId: a.job, operatorPassword, onSecret,
      onLive: (e) => (deps.progress ?? ((t) => process.stderr.write(`${t}\n`)))(e.stage), deps: deps.run,
    }));
  } finally { operatorPassword?.secret.wipe(); }
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (!r.preview && (r.ok === false || r.removed === false)) process.exitCode = 1; }).catch((e) => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
