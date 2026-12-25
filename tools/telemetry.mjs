#!/usr/bin/env node
// NVMe telemetry and Persistent Event Log (CLI). Reads only; nothing on the drive's
// user data changes. Opt-in steps that change controller state are named below.
//   node tools/telemetry.mjs --disk 1                       host telemetry header (no new snapshot)
//   node tools/telemetry.mjs --disk 1 --area 3 --out t.bin  existing host snapshot through data area 3
//   node tools/telemetry.mjs --disk 1 --log controller      controller-initiated telemetry header
//   node tools/telemetry.mjs --disk 1 --create --execute    capture a NEW host snapshot (replaces the drive's previous one)
//   node tools/telemetry.mjs --disk 1 --events              Persistent Event Log (establishes and then releases a reporting context)
//   sudo node tools/telemetry.mjs --device /dev/nvme0n1 --events --json
import { writeFile } from 'node:fs/promises';
import { discover } from '../src/drives/devices.js';
import { queryNvme, resolveLinuxController } from '../src/drives/nvme-query.js';
import { telemetrySupport, readTelemetry, readPersistentEvents, DEFAULT_MAX_BYTES } from '../src/drives/telemetry.js';
import { cliTemp } from '../src/server/app-data.js';
import { atWorkRefusal, refuseAtWork, typedDisk } from '../src/linux/linux-at-work.js';

export function parseArgs(argv) {
  const a = { disk: null, device: null, log: 'host', area: 0, create: false, execute: false, events: false, out: null, json: false, maxBytes: DEFAULT_MAX_BYTES };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i], next = () => { const v = argv[++i]; if (v === undefined) throw new Error(`${k} needs a value`); return v; };
    if (k === '--disk') a.disk = Number(next());
    else if (k === '--device') a.device = next();
    else if (k === '--log') a.log = next();
    else if (k === '--area') a.area = Number(next());
    else if (k === '--create') a.create = true;
    else if (k === '--execute') a.execute = true;
    else if (k === '--events') a.events = true;
    else if (k === '--out') a.out = next();
    else if (k === '--json') a.json = true;
    else if (k === '--max-mb') a.maxBytes = Number(next()) * 1024 * 1024;
    else throw new Error(`unknown argument ${k}`);
  }
  if (!['host', 'controller'].includes(a.log)) throw new Error('--log host | controller');
  if (!Number.isInteger(a.area) || a.area < 0 || a.area > 4) throw new Error('--area 0-4');
  if (!Number.isSafeInteger(a.maxBytes) || a.maxBytes < 512) throw new Error('--max-mb must be a positive number');
  if (a.create && a.log !== 'host') throw new Error('--create applies to the host log only');
  if (a.events && (a.create || a.area || a.log !== 'host')) throw new Error('--events cannot be combined with telemetry options');
  return a;
}

const show = (label, v) => `  ${label.padEnd(26)} ${v}`;

export async function main(argv, { platform = process.platform, out = console.log, deps = {} } = {}) {
  const a = parseArgs(argv);
  const path = platform === 'win32' ? `\\\\.\\PhysicalDrive${a.disk}` : typedDisk(a.device, { platform, realpath: deps.realpath });
  const listed = await (deps.discover ?? discover)();
  const matches = listed.filter(d => d.path === path);
  if (matches.length !== 1) throw new Error(`target ${path} not found exactly once`);
  const device = matches[0];
  // Nothing is sent to a disk another job is at work on.
  if (platform === 'linux') await refuseAtWork(device, { listed, check: deps.atWork ?? (deps.discover ? () => null : atWorkRefusal) });
  const info = await (deps.queryNvme ?? queryNvme)(device, { platform, tcg: false });
  if (info.status !== 'reported') throw new Error(`drive data unavailable: ${info.reason}`);
  if (info.identity?.result === 'mismatch') throw new Error('drive identity does not match the inventory entry');
  const support = telemetrySupport(info.rawHex?.identifyController ? Buffer.from(info.rawHex.identifyController, 'hex') : null);
  const target = platform === 'win32' ? { platform, diskNumber: a.disk } : { platform, controller: await (deps.resolve ?? resolveLinuxController)(device.path) };
  if (platform !== 'win32' && !target.controller) throw new Error('controller not resolved through sysfs');
  const lines = [`Target: ${device.model} ${device.serial} (${path})`];

  if (a.events) {
    if (support.persistentEvent !== true) throw new Error(support.persistentEvent === null ? 'Identify Controller not read; Persistent Event Log support unknown' : 'drive does not report Persistent Event Log support (Identify LPA bit 4)');
    const r = await (deps.readPersistentEvents ?? readPersistentEvents)(target, { maxBytes: a.maxBytes, extendedData: support.extendedData });
    if (a.out && r.data) await (deps.writeFile ?? writeFile)(a.out, r.data);
    if (a.json) { out(JSON.stringify({ ...r, data: undefined }, null, 2)); return r; }
    if (r.status === 'unavailable') { lines.push(`Persistent Event Log unavailable: ${r.reason}`); out(lines.join('\n')); return r; }
    const h = r.header;
    lines.push(show('Events', `${h.totalEvents} (${h.totalLength} bytes, revision ${h.revision}, generation ${h.generation})`),
      show('Drive clock', h.timestamp?.iso ?? h.timestamp?.origin), show('Power cycles', h.powerCycles), show('Power-on hours', parseInt(h.powerOnHours, 16)),
      show('Context released', r.released ? 'yes' : `NO (${r.releaseError})`));
    lines.push('Erase and firmware history:');
    if (!r.history.length) lines.push('  none recorded in this log');
    for (const e of r.history) lines.push(`  ${e.when}  ${e.what}${e.action ? `: ${e.action}` : ''}${e.result ? `: ${e.result}` : ''}${e.status ? `: ${e.status}` : ''}${e.newFirmware ? `: ${e.oldFirmware} -> ${e.newFirmware}` : ''}`);
    const counts = {};
    for (const e of r.events) counts[e.typeName] = (counts[e.typeName] ?? 0) + 1;
    lines.push('All events by type:', ...Object.entries(counts).map(([k, v]) => `  ${String(v).padStart(5)}  ${k}`));
    for (const p of r.problems) lines.push(`Note: ${p}`);
    if (a.out) lines.push(`Raw log written to ${a.out}`);
    out(lines.join('\n'));
    return r;
  }

  if (support.telemetry !== true) throw new Error(support.telemetry === null ? 'Identify Controller not read; telemetry support unknown' : 'drive does not report telemetry support (Identify LPA bit 3)');
  if (a.create && !a.execute) {
    lines.push('[dry run] would capture a new host-initiated telemetry snapshot (Get Log Page 07h, LSP 1).',
      '  This replaces the snapshot the drive currently holds. Add --execute to send.');
    out(lines.join('\n'));
    return { dryRun: true };
  }
  const r = await (deps.readTelemetry ?? readTelemetry)(target, { log: a.log, create: a.create, area: a.area, dataArea4: !!support.dataArea4, extendedData: support.extendedData, maxBytes: a.maxBytes });
  if (a.out && r.data) await (deps.writeFile ?? writeFile)(a.out, r.data);
  if (a.json) { out(JSON.stringify({ ...r, data: undefined, bytes: r.data?.length ?? 0 }, null, 2)); return r; }
  if (r.status === 'unavailable') { lines.push(`Telemetry log unavailable: ${r.reason}`); out(lines.join('\n')); return r; }
  const h = r.header, last = Object.values(h.lastBlock), kb = i => last[i] === 0 ? 'none' : `${(h.bytesThrough[i] / 1024).toFixed(1)} KiB`;
  lines.push(show('Log', a.log === 'host' ? 'host-initiated (07h)' : 'controller-initiated (08h)'), show('Vendor OUI', h.ieeeOui),
    show('Log identifier', `0x${h.logId.toString(16)} (Identify LPA 0x${support.lpa.toString(16)})`),
    show('Data area 1 / 2 / 3', `${kb(0)} / ${kb(1)} / ${kb(2)} (cumulative end)`),
    ...(support.dataArea4 ? [show('Data area 4', kb(3))] : []),
    show('Host snapshot generation', h.hostGeneration), show('Controller data waiting', h.controllerDataAvailable ? `yes (generation ${h.controllerGeneration})` : 'no'),
    show('Reason identifier', h.reasonId ?? 'none'), show('Read', `${r.data.length} bytes${r.created ? ' (new snapshot)' : ''}`));
  if (r.consistent === false) lines.push('Warning: the snapshot changed during the read (generation number moved); read again.');
  if (r.status === 'partial') lines.push(`Warning: data read failed: ${r.reason}`);
  if (a.out) lines.push(`Raw log written to ${a.out}`);
  out(lines.join('\n'));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).catch(e => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
