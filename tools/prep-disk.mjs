#!/usr/bin/env node
// Windows target preparation (CLI). Dry run by default: prints the steps.
//   node tools/prep-disk.mjs --disk 3 --action check                          (dry run)
//   node tools/prep-disk.mjs --disk 3 --action check   --execute --confirm-serial <serial>
//   node tools/prep-disk.mjs --disk 3 --action prepare --execute --confirm-serial <serial>
//   node tools/prep-disk.mjs --disk 3 --action online  --execute --confirm-serial <serial>
// check: lock and unlock every volume (changes nothing). prepare: lock, dismount, take the
// disk offline until reboot. online: bring it back. Needs an administrator shell.
import { discover } from '../src/drives/devices.js';
import { runWindowsPrep, ACTIONS } from '../src/windows/win-prep.js';
import { cliTemp } from '../src/server/app-data.js';

export function parseArgs(argv) {
  const a = { disk: null, action: null, execute: false, confirmSerial: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--disk') a.disk = Number(next());
    else if (k === '--action') a.action = next();
    else if (k === '--execute') a.execute = true;
    else if (k === '--confirm-serial') a.confirmSerial = next();
    else throw new Error(`unknown argument ${k}`);
  }
  if (!Number.isSafeInteger(a.disk) || a.disk < 0) throw new Error('--disk <number>');
  if (!ACTIONS.includes(a.action)) throw new Error(`--action ${ACTIONS.join(' | ')}`);
  return a;
}

const norm = s => String(s ?? '').replace(/[\s._]/g, '').toUpperCase();

export const failed = (r) => !r.dryRun && r.ok !== true;

export async function main(argv, { platform = process.platform, out = console.log, deps = {} } = {}) {
  if (platform !== 'win32') throw new Error('Windows only (Linux prep is a planner check: target-prep.js)');
  const a = parseArgs(argv);
  const path = `\\\\.\\PhysicalDrive${a.disk}`;
  const matches = (await (deps.discover ?? discover)()).filter(d => d.path === path);
  if (matches.length !== 1) throw new Error(`target ${path} not found exactly once`);
  const d = matches[0];
  out(`Target: ${d.model} serial ${d.serial ?? "none"}${d.reportedUniqueId ? ` UniqueId ${d.reportedUniqueId}` : ""} (${path}), ${d.volumes?.length ?? '?'} partition(s)`);
  if (a.action !== 'online' && (d.system === true || d.boot === true || d.pageFile === true)) throw new Error('refusing: system, boot or page-file disk');
  const ids = [d.serial, d.reportedUniqueId].map(norm).filter(Boolean);
  if (a.execute && (!a.confirmSerial || !ids.includes(norm(a.confirmSerial)))) throw new Error(`--confirm-serial must equal this disk's serial (${d.serial || 'none reported'}) or UniqueId (${d.reportedUniqueId || 'none'})`);
  const r = await (deps.run ?? runWindowsPrep)(a.disk, a.action, a.execute ? a.confirmSerial : (d.serial || d.reportedUniqueId || 'unknown'), { dryRun: !a.execute });
  if (r.dryRun) { out(`[dry run] ${a.action}:`); r.steps.forEach((s, i) => out(`  ${i + 1}. ${s}`)); }
  else {
    for (const s of r.steps ?? []) out(`  done: ${s}`);
    out(r.ok ? `OK. Disk now ${r.nowOffline ? 'offline' : 'online'}.` : `FAILED: ${r.error}. Disk now ${r.nowOffline ? 'offline' : 'online'}.`);
  }
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r)) process.exitCode = 1; }).catch(e => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
