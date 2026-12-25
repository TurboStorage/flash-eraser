#!/usr/bin/env node
// Linux drive tools. Read-only by default; prepare destroys data and needs --execute --confirm ERASE
// and --serial <the disk's serial> (an image file has none and needs only the word).
//   node tools/prepare-linux.mjs --holders /dev/sdb
//   node tools/prepare-linux.mjs --unmount /dev/sdb          (udisks, or umount through sudo -n)
//   node tools/prepare-linux.mjs --power-off /dev/sdb        (USB only)
//   node tools/prepare-linux.mjs --prepare /dev/sdb --fs exfat --table GPT --label Data
//   node tools/prepare-linux.mjs --prepare /dev/sdb --fs exfat --table GPT --label Data --serial <serial> --execute --confirm ERASE
// Prepare options: --fs ext4|xfs|btrfs|f2fs|exfat|ntfs|vfat, --table GPT|MBR|none, --label, --unit <bytes>, --no-discard, --full.
// Before writing, prepareLinux re-reads the disk: mounts, swap, holders, and the serial confirmed here
// (refused if another disk reports the same serial or the name now points at another disk).
import { statSync } from 'node:fs';
import { holdersLinux, unmountLinux, powerOffLinux, prepareLinux, diskIdentityLinux } from '../src/linux/linux-drive.js';
import { validateFormat } from '../src/drives/format-options.js';
import { CONFIRM_WORD, requireNamed, tellNotice } from '../src/erase/erase-confirm.js';
import { discover } from '../src/drives/devices.js';
import { shQuote } from '../src/drives/identifiers.js';
import { cliTemp } from '../src/server/app-data.js';

export function parseArgs(argv) {
  const a = { action: null, target: null, fs: 'ext4', table: 'GPT', label: '', unit: 0, discard: true, full: false, execute: false, confirm: null, serial: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (['--holders', '--unmount', '--power-off', '--prepare'].includes(k)) { a.action = k.slice(2); a.target = next(); }
    else if (k === '--fs') a.fs = next(); else if (k === '--table') a.table = next(); else if (k === '--label') a.label = next(); else if (k === '--unit') a.unit = Number(next());
    else if (k === '--no-discard') a.discard = false; else if (k === '--full') a.full = true; else if (k === '--execute') a.execute = true; else if (k === '--confirm') a.confirm = next(); else if (k === '--serial') a.serial = next();
    else throw new Error(`unknown argument ${k}`);
  }
  if (!a.action || !a.target) throw new Error('--holders | --unmount | --power-off | --prepare <target>');
  return a;
}

export const failed = (r) => !r.preview && r.ok !== true;

export async function main(argv, { platform = process.platform, out = console.log, note = console.error, deps = {} } = {}) {
  if (platform !== 'linux') throw new Error('Linux only');
  const a = parseArgs(argv);
  let r;
  if (a.action === 'holders') r = await (deps.holders ?? holdersLinux)(a.target);
  else if (a.action === 'unmount') r = await (deps.unmount ?? unmountLinux)(a.target);
  else if (a.action === 'power-off') r = await (deps.powerOff ?? powerOffLinux)(a.target);
  else {
    const opts = { fs: a.fs, table: a.table, label: a.label, unit: a.unit, discard: a.discard, full: a.full };
    const o = validateFormat('linux', opts);
    const isFile = (deps.stat ?? statSync)(a.target, { throwIfNoEntry: false })?.isFile?.() === true;
    let serial = null;
    if (!isFile) {
      const id = await (deps.identity ?? diskIdentityLinux)(a.target);
      if (!id.serial) throw new Error(`${a.target} reports no serial; it cannot be told apart from another disk, so prepare is refused`);
      if (id.duplicates?.length) throw new Error(`${id.duplicates.join(', ')} report the same serial as ${a.target}; the target cannot be told apart, so prepare is refused`);
      serial = id.serial;
      // A listing that fails only loses the notice; the identity read above and prepare's own checks still decide.
      const list = deps.discover ?? (Object.keys(deps).length ? null : discover);
      if (list) tellNotice(await list().catch(() => []), serial, note);
    }
    if (!a.execute) r = { preview: true, target: a.target, options: o, confirmWith: CONFIRM_WORD, note: `Destroys everything on ${a.target}. Add ${serial ? `--serial ${shQuote(serial)} ` : ''}--execute --confirm ${CONFIRM_WORD} to run.` };
    else if (isFile && a.confirm !== CONFIRM_WORD) throw new Error(`--execute needs --confirm ${CONFIRM_WORD}`);
    else { if (!isFile) requireNamed(a, { serial }); r = await (deps.prepare ?? prepareLinux)(a.target, opts, isFile ? {} : { expectSerial: serial }); }
  }
  out(JSON.stringify(r, null, 2));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r)) process.exitCode = 1; }).catch((e) => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
