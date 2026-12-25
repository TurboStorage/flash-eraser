#!/usr/bin/env node
// Opal management on Linux (CLI): take ownership, activate the Locking SP, Admin1 password, enable or
// disable locking, lock / unlock / read-only, GenKey (crypto erase of one range). Ported from sedutil
// (see tcg-opal.js). Not run on a real drive (experimental.js). Drive found by serial; nvme-cli through sudo -n when node
// is not root. Preview by default: the action, its steps and its risk; nothing is sent. Running it
// needs --execute; GenKey erases, so it also needs --confirm ERASE.
// Every action changes the drive: it runs only as root, on a drive nothing uses, with an exclusive open held on every
// namespace of the controller, and after the drive is read again inside that hold.
// Passwords never come from the command line: they are read from stdin, one per line, in the order
// the preview lists, without echo on a terminal (or FLASH_ERASER_SID / FLASH_ERASER_ADMIN1 /
// FLASH_ERASER_NEW, taken out of the environment before any child process starts).
//   node tools/tcg-manage.mjs --serial <serial> --action lock [--range 0]
//   node tools/tcg-manage.mjs --serial <serial> --action lock --execute
// Windows: not wired yet (the Windows TCG helper writes erase markers to the disk; a management
// helper without them is needed first).
import { writeFile } from 'node:fs/promises';
import { linuxInUse } from '../src/erase/target-prep.js';
import { ACTIONS, opalAction } from '../src/tcg/tcg-opal.js';
import { cliTemp } from '../src/server/app-data.js';
import { experimentalNotice } from '../src/erase/experimental.js';
import { CONFIRM_WORD, driveIdentity, requireNamed, noticeText } from '../src/erase/erase-confirm.js';
import { secretReader, takeEnvSecrets } from '../src/tcg/tcg-erase.js';
import { atWorkRefusal, refuseAtWork } from '../src/linux/linux-at-work.js';
import { discover } from '../src/drives/devices.js';
import { controllerScopeBlockers, holdExclusive } from '../src/erase/erase-exec.js';
import { nvmeChange } from '../src/linux/linux-recheck.js';
import { TOOL } from '../src/server/version.js';

// What the action needs to know about the drive (erase-exec.js inspect: identity, controller, TCG
// Level 0 Discovery, in-use state of every namespace on the controller), and why it must not run.
export function blockersFor(st, action, { root = process.getuid?.() === 0 } = {}) {
  const b = [];
  if (st.identity?.result === 'mismatch') b.push('Identify data does not match the inventory entry.');
  const d = st.tcg?.discovery;
  if (!d) b.push(`No TCG Level 0 Discovery (${st.tcg?.summary ?? st.tcg?.state ?? 'not read'}).`);
  else {
    if (!d.ssc?.some((x) => /Opal|Opalite|Ruby|Pyrite/.test(x))) b.push(`No Opal-family SSC (${d.ssc?.join(', ') || 'none listed'}).`);
    if (!d.locking?.lockingSupported) b.push('Locking is not supported.');
    if (action === 'genkey' && !d.locking?.mediaEncryption) b.push('The drive reports no media encryption: GenKey would not erase anything (Pyrite).');
    if (['take-ownership', 'activate'].includes(action) && d.blockSid?.sidAuthenticationBlocked) b.push('Block SID is active: the SID authority is blocked until the next power cycle.');
  }
  b.push(...controllerScopeBlockers(st, { root, what: 'TCG management' }));
  // controllerScopeBlockers looks at the other namespaces; this is the chosen one.
  if (st.device.system === true || st.device.boot === true) b.push(`${st.device.path} is the system or boot disk`);
  if (st.device.swap === true) b.push(`${st.device.path} has active swap`);
  b.push(...linuxInUse(st.device).blockers.map((x) => `${st.device.path}: ${x}`));
  if (st.exclusive?.exclusive !== true) b.push(`No exclusive open on every namespace of the controller${st.exclusive?.reason ? ` (${st.exclusive.reason})` : ''}.`);
  return [...new Set(b)];
}
async function defaultInspect(serial) {
  const { inspect, nvmeRunner } = await import('../src/erase/erase-exec.js'), { baseComId } = await import('../src/tcg/tcg-erase.js');
  const nvme = nvmeRunner(), st = await inspect(serial, { nvme });
  return { ...st, device: st.device.path, deviceEntry: st.device, comId: baseComId(st.tcg?.discovery), nvme };
}

export function parseArgs(argv) {
  const a = { serial: null, action: null, range: 0, execute: false, confirm: null, hash: 'sedutil', report: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--serial') a.serial = next();
    else if (k === '--action') a.action = next();
    else if (k === '--range') a.range = Number(next());
    else if (k === '--execute') a.execute = true;
    else if (k === '--confirm') a.confirm = next();
    else if (k === '--no-hash') a.hash = 'none';
    else if (k === '--report') a.report = next();
    else if (/^--(sid|admin1|new|password)/.test(k)) throw new Error('passwords are never taken from the command line; type them on stdin or use FLASH_ERASER_SID / FLASH_ERASER_ADMIN1 / FLASH_ERASER_NEW');
    else throw new Error(`unknown argument ${k}`);
  }
  if (!a.serial) throw new Error('--serial <serial>');
  if (!ACTIONS[a.action]) throw new Error(`--action ${Object.keys(ACTIONS).join(' | ')}`);
  if (!Number.isInteger(a.range) || a.range < 0 || a.range > 255) throw new Error('--range 0 (global) to 255');
  return a;
}

// secrets: what takeEnvSecrets took out of the environment at the start of main.
export async function readPasswords(needs, { secrets = takeEnvSecrets(), stdin = process.stdin, out: prompts = process.stderr } = {}) {
  const fromEnv = { sid: secrets.FLASH_ERASER_SID, admin1: secrets.FLASH_ERASER_ADMIN1, new: secrets.FLASH_ERASER_NEW }, out = {};
  const missing = needs.filter((k) => typeof fromEnv[k] !== 'string');
  for (const k of needs) if (typeof fromEnv[k] === 'string') out[k] = fromEnv[k];
  if (missing.length) {
    const r = secretReader(stdin, { out: prompts });
    try { for (const k of missing) { const v = await r.next(`${k} password: `); if (v == null) throw new Error(`no ${k} password on stdin`); out[k] = v; } }
    finally { r.close(); }
  }
  return out;
}

// deps: inspect(serial) -> { device, controller, id: { model, serial }, comId, tcg, blockers } and transport(controller).
export const failed = (r) => !r.dryRun && (Boolean(r.refused?.length) || r.ok !== true);

export async function main(argv, { platform = process.platform, out = console.log, note = console.error, env = process.env, deps = {} } = {}) {
  const secrets = takeEnvSecrets(env); // before inspect starts nvme-cli
  const a = parseArgs(argv), spec = ACTIONS[a.action];
  if (platform !== 'linux') throw new Error('Linux only for now (see the header of tools/tcg-manage.mjs)');
  // A query or a preview reads the drive: not while another job is at work on it.
  if (!a.execute) { const simulated = Object.keys(deps).length > 0; await refuseAtWork({ serial: a.serial }, { find: simulated ? null : discover, check: deps.atWork ?? (simulated ? () => null : atWorkRefusal) }); }
  const st = await (deps.inspect ?? defaultInspect)(a.serial);
  const root = deps.root ?? process.getuid?.() === 0;
  const state = { ...st, device: st.deviceEntry ?? { path: st.device } };
  const preview = { experimental: experimentalNotice('nvme'), device: st.device, controller: st.controller, model: st.id.model.trim(), serial: st.id.serial.trim(), action: a.action, range: a.range, steps: spec.steps, risk: spec.risk, passwordsNeeded: spec.needs, tcg: st.tcg?.summary ?? st.tcg?.state ?? null,
    hash: a.hash === 'sedutil' ? 'sedutil (PBKDF2-HMAC-SHA1, Identify serial as salt): compatible with sedutil and its PBA' : 'none (sent as typed, like sedutil -n)', blockers: blockersFor(state, a.action, { root }), confirmWith: spec.destructive ? CONFIRM_WORD : null };
  if (st.comId == null && !preview.blockers.length) preview.blockers.push('No TCG base ComID in Level 0 Discovery.');
  const notice = a.action === 'genkey' ? noticeText(state.device) : null;
  if (notice) note(notice);
  let r;
  if (preview.blockers.length) r = { ...preview, sent: false, refused: preview.blockers };
  else if (!a.execute) r = { ...preview, dryRun: true };
  else {
    requireNamed({ serial: a.serial, confirm: spec.destructive ? a.confirm : CONFIRM_WORD }, driveIdentity(st.deviceEntry, st.id.serial));
    const passwords = await (deps.readPasswords ?? readPasswords)(spec.needs, { secrets });
    // Held from here to the end of the action; the drive is read again inside the hold, after the password prompt.
    const hold = await holdExclusive((st.peers ?? []).map((p) => p.path), { openFile: deps.openFile });
    if (!hold.ok) r = { ...preview, sent: false, refused: [`exclusive open of ${hold.path} failed: ${hold.reason}`] };
    else try {
      const changed = await nvmeChange(state, st.nvme, { discoverDevices: deps.discover ?? discover, link: deps.link });
      if (changed) r = { ...preview, sent: false, refused: [changed] };
      else {
        const t = deps.transport ? deps.transport(st.controller) : (await import('../src/linux/linux-tcg.js')).linuxTcgTransport(st.controller, st.nvme);
        try { r = { ...preview, sent: true, ...(await opalAction({ transport: t, comId: st.comId, action: a.action, range: a.range, passwords, serial: st.id.serial, hash: a.hash })) }; }
        catch (e) { r = { ...preview, sent: null, ok: false, error: e.message, note: 'Read the drive again (TCG state) to learn what changed.' }; }
      }
    } finally { await hold.release(); }
  }
  out(JSON.stringify(r, null, 2));
  if (a.report) await writeFile(a.report, JSON.stringify({ tool: TOOL, ...r }, null, 2));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).then((r) => { if (failed(r)) process.exitCode = 1; }).catch((e) => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
