#!/usr/bin/env node
// Read the NVMe drive inside a USB enclosure through its bridge chip (read-only).
//   node tools/bridge.mjs --disk 4                 (administrator PowerShell)
//   sudo node tools/bridge.mjs --device /dev/sdb   (needs sg3-utils)
import { discover } from '../src/drives/devices.js';
import { findUsbBridge, queryBridgeRaw } from '../src/drives/bridges.js';
import { decodeAll } from '../src/drives/nvme-decode.js';
import { checkIdentity } from '../src/drives/nvme-query.js';
import { cliTemp } from '../src/server/app-data.js';
import { atWorkRefusal, refuseAtWork, typedDisk } from '../src/linux/linux-at-work.js';

export async function main(argv, { platform = process.platform, out = console.log, deps = {} } = {}) {
  const i = argv.indexOf(platform === 'win32' ? '--disk' : '--device');
  if (i < 0 || !argv[i + 1]) throw new Error(platform === 'win32' ? '--disk N' : '--device /dev/sdX');
  const path = platform === 'win32' ? `\\\\.\\PhysicalDrive${Number(argv[i + 1])}` : typedDisk(argv[i + 1], { platform, realpath: deps.realpath });
  const listed = await (deps.discover ?? discover)();
  const matches = listed.filter(d => d.path === path);
  if (matches.length !== 1) throw new Error(`target ${path} not found exactly once`);
  const device = matches[0];
  // Nothing is sent to a disk another job is at work on.
  if (platform === 'linux') await refuseAtWork(device, { listed, check: deps.atWork ?? (deps.discover ? () => null : atWorkRefusal) });
  const bridge = await (deps.findBridge ?? findUsbBridge)(device, { platform });
  if (!bridge) throw new Error('no USB bridge found behind this disk');
  out(`Target: ${device.model} (${path}) via ${bridge.name} [${bridge.usbId}]${bridge.driver ? `, driver ${bridge.driver}` : ''}`);
  if (!bridge.protocol || bridge.protocol === 'jmicron') throw new Error(`${bridge.name}: NVMe pass-through for this bridge is not supported yet`);
  const raw = await (deps.queryRaw ?? queryBridgeRaw)(device, bridge, { platform });
  const d = decodeAll(raw);
  if (raw.errors.open) throw new Error(`cannot open the disk: ${raw.errors.open} (run as administrator / root)`);
  const id = d.identifyController, s = d.logs.smart;
  if (id) out(`Inside: ${id.model}, firmware ${id.firmware}, serial ${id.serial}, NVMe ${id.version ?? '?'}, PCI vendor 0x${id.vendorId.toString(16)}`);
  out('Health: not read through USB bridges (their log reads cannot keep pending drive events); connect the drive directly for SMART, error and firmware logs');
  if (s) out(`Health: ${s.temperature?.celsius ?? '?'} °C, ${s.percentageUsed}% life used, spare ${s.availableSparePercent}%, ${s.powerOnHours} h on, ${s.mediaErrors} media errors, ${s.unsafeShutdowns} unsafe shutdowns`);
  out(`Identity vs enclosure: ${checkIdentity(device, id, d.identifyNamespace).result} (enclosures often report their own serial)`);
  for (const [k, v] of Object.entries(d.errors)) out(`  not read: ${k} (${v})`);
  return { bridge, ...d };
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  try { cliTemp(); } catch (e) { console.error(`Error: ${e.message}`); process.exit(1); }
  main(process.argv.slice(2)).catch(e => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
