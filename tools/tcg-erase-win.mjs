#!/usr/bin/env node
// TCG Revert erase on Windows (CLI): self-encrypting drives where a Revert removes data (Opal,
// Opalite, Ruby; Pyrite 2.0 with a declared data removal mechanism). Administrator. Not run on a real drive (experimental.js).
// Preview by default; the erase needs --execute, --serial <the drive's serial> and --confirm ERASE.
//   node tools/tcg-erase-win.mjs --disk 3 --flow msid
//   node tools/tcg-erase-win.mjs --disk 3 --flow psid --psid - --serial <serial> --execute --confirm ERASE   (then type the PSID; or set FLASH_ERASER_PSID)
// The PSID is never printed or written to the report. Before the Revert the helper saves the 3 blocks
// it marks to data\jobs\<job>.markers.json; after an unknown result see tools/erase-win.mjs --status
// and --restore-markers.
import { writeFile } from 'node:fs/promises';
import { discover } from '../src/drives/devices.js';
import { CONFIRM_WORD, driveIdentity, requireNamed, noticeText } from '../src/erase/erase-confirm.js';
import { queryNvme } from '../src/drives/nvme-query.js';
import { planErase } from '../src/erase/erase-plan.js';
import { baseComId, FLOWS, resolvePsid, takeEnvSecrets } from '../src/tcg/tcg-erase.js';
import { runWindowsTcgRevert } from '../src/windows/win-tcg.js';
import { cliTemp } from '../src/server/app-data.js';
import { withKeepPowered } from '../src/erase/erase-notes.js';
import { windowsIdentityAmbiguous } from '../src/drives/identifiers.js';
import { TOOL } from '../src/server/version.js';

export function parseArgs(argv) {
  const a = { disk: null, flow: null, psid: null, execute: false, confirm: null, serial: null, report: null };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => argv[++i];
    if (k === '--disk') a.disk = Number(next());
    else if (k === '--flow') a.flow = next();
    else if (k === '--psid') a.psid = next();
    else if (k === '--execute') a.execute = true;
    else if (k === '--confirm') a.confirm = next();
    else if (k === '--serial') a.serial = next();
    else if (k === '--report') a.report = next();
    else throw new Error(`unknown argument ${k}`);
  }
  if (!Number.isSafeInteger(a.disk) || a.disk < 0) throw new Error('--disk <number>');
  if (!FLOWS.includes(a.flow)) throw new Error('--flow psid | msid');
  return a;
}

// Anything but a preview without blockers or a passed run ends with 1.
export const failed = (r) => !r.dryRun && r.ok !== true;

export async function main(argv, { platform = process.platform, out = console.log, env = process.env, note = console.error, deps = {} } = {}) {
  if (platform !== 'win32') throw new Error('Windows only');
  const a = parseArgs(argv);
  a.psid = a.flow === 'psid' ? await (deps.resolvePsid ?? resolvePsid)(a.psid, { env }) : null;
  takeEnvSecrets(env); // resolvePsid already did for psid; no PSID or SID reaches discover, query or the helper
  if (a.flow === 'psid' && a.execute && !a.psid) throw new Error('PSID needed: --psid - (read from stdin) or FLASH_ERASER_PSID');
  const path = `\\\\.\\PhysicalDrive${a.disk}`;
  const devices = await (deps.discover ?? discover)();
  const matches = devices.filter((d) => d.path === path);
  if (matches.length !== 1) throw new Error(`target ${path} not found exactly once`);
  const device = matches[0];
  const notice = noticeText(device);
  if (notice) note(notice);
  if (windowsIdentityAmbiguous(device, devices)) throw new Error('refusing: serial or UniqueId is reported by more than one disk');
  const info = await (deps.query ?? queryNvme)(device, { platform: 'win32' });
  const id = info.identifyController ?? null;
  const plan = planErase({ platform: 'win32', osBuild: info.osBuild ?? null, device, identifyController: id, identifyNamespace: info.identifyNamespace ?? null, sanitizeLog: info.logs?.sanitize ?? null, selfTestLog: info.logs?.selfTest ?? null, identity: info.identity ?? null, tcg: info.tcg ?? null });
  const m = plan.methods.find((x) => x.method === (a.flow === 'psid' ? 'tcg-psid-revert' : 'tcg-revert-msid'));
  const blockers = [...m.blockers];
  if (m.deviceSupport !== true && !blockers.length) blockers.push(`TCG support not established${m.supportUnknown ? `: not known: ${m.supportUnknown}` : ''}`);
  const diskSerial = device.serial || device.reportedUniqueId;
  const confirmWith = id ? CONFIRM_WORD : null;
  const comId = baseComId(info.tcg?.discovery);
  const preview = { action: a.execute ? 'erase' : 'preview', disk: a.disk, listed: { model: device.model ?? null, sizeBytes: device.size ?? null }, model: id?.model?.trim() ?? device.model, serial: id?.serial?.trim() ?? null, method: m.method, label: m.label, assurance: m.assurance,
    tcg: info.tcg ? { state: info.tcg.state, summary: info.tcg.summary, ssc: info.tcg.discovery?.ssc ?? null, comId } : null, blockers: [...new Set(blockers)], warnings: m.warnings, confirmWith };
  let r;
  if (!id?.serial?.trim()) preview.blockers.push('Identify Controller serial not read');
  if (preview.blockers.length) r = { ...preview, sent: false, refused: preview.blockers };
  else if (!a.execute) r = { ...preview, ...(await (deps.run ?? runWindowsTcgRevert)(a.disk, { diskSerial, identifySerial: id.serial.trim(), comId, flow: a.flow }, { dryRun: true })) };
  else {
    requireNamed(a, driveIdentity(device, id.serial));
    r = { ...preview, ...(await (deps.run ?? runWindowsTcgRevert)(a.disk, { diskSerial, identifySerial: id.serial.trim(), comId, flow: a.flow, psid: a.psid }, { dryRun: false, expected: driveIdentity(device) })) };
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
