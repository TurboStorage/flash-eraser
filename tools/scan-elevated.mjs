#!/usr/bin/env node
// Media scan of one disk, started by the server through a UAC prompt (raw disk reads need
// administrator). Read only. Live map data and the result go to this run's admin-owned folder
// (elevated-paths.js: <app>\data\runs\FlashEraser-run-<id>); the only thing read from the scans folder
// (data\scans) is whether the stop flag file exists.
// Before reading, the helper re-discovers the disk and refuses unless the disk at that number reports
// exactly the serial the server saw and no other disk reports it (disk numbers can move
// while the UAC prompt is open, and a verify scan is erase evidence). result.json echoes the server's
// One-time --token and the serial the helper saw.
//   node tools/scan-elevated.mjs --disk 1 --id <uuid> --stop-dir <app>\data\scans --opts <base64 JSON> --serial <OS serial> --token <32 hex>
import path from 'node:path';
import { runScan } from '../src/scan/media-scan.js';
import { listForHelper, KNOWN_RE } from '../src/drives/helper-disks.js';
import { makeRunDir, runDirPath, writeNew, lockElevatedEnv, checkCleanNode, SERIAL_RE, TOKEN_RE, SERVER_RE, UNTIL_RE, staleLaunch } from '../src/server/elevated-paths.js';

// Elevated runs: progress and result in the run folder. Dev and test runs (not elevated): all in dir.
export const scanPaths = (dir, id) => ({ out: path.join(dir, `flash-eraser-scan-${id}.json`), progress: path.join(dir, `flash-eraser-scan-${id}.progress.json`), stop: path.join(dir, `flash-eraser-scan-${id}.stop`) });
export const elevatedScanPaths = (stopDir, id, base) => { const run = base === undefined ? runDirPath(id) : runDirPath(id, base); return { out: path.join(run, 'result.json'), progress: path.join(run, 'progress.json'), stop: path.join(stopDir, `flash-eraser-scan-${id}.stop`) }; };

export function parseArgs(argv) {
  const get = (k) => { const i = argv.indexOf(k); return i >= 0 ? argv[i + 1] : undefined; };
  const disk = Number(get('--disk')), id = get('--id'), stopDir = get('--stop-dir'), optsB64 = get('--opts') ?? '', serial = get('--serial'), token = get('--token');
  if (!Number.isSafeInteger(disk) || disk < 0) throw new Error('--disk N');
  if (!/^[0-9a-f-]{36}$/i.test(id ?? '')) throw new Error('--id <uuid>');
  if (!stopDir || !/^[A-Za-z]:\\[^\0"'`$]*$/.test(stopDir)) throw new Error('--stop-dir <temp folder>');
  if (!SERIAL_RE.test(serial ?? '')) throw new Error('--serial: 1 to 64 letters, digits, spaces and . _ : / -');
  if (!TOKEN_RE.test(token ?? '')) throw new Error('--token <32 hex>');
  const server = get('--server'), until = get('--until');
  if (!SERVER_RE.test(server ?? '')) throw new Error('--server <pid:start time>');
  if (!UNTIL_RE.test(until ?? '')) throw new Error('--until <time>');
  const known = get('--known') ?? '';
  if (!KNOWN_RE.test(known)) throw new Error('--known <drives>');
  const o = optsB64 ? JSON.parse(Buffer.from(optsB64, 'base64').toString('utf8')) : {};
  const opts = { expect: o.expect ?? 'none', hash: o.hash !== false, regionGiB: 1, threads: Number.isInteger(o.threads) ? o.threads : 8, samples: Number.isInteger(o.samples) ? o.samples : 0, reread: o.reread === true, chunkMiB: [1, 4, 16].includes(o.chunkMiB) ? o.chunkMiB : 4 };
  if (o.expect === 'pattern') opts.pattern = o.pattern;
  if (o.expect === 'seed') opts.seed = BigInt(o.seed);
  return { disk, id, stopDir, opts, serial, token, server, until, known };
}

// The argv the server passes to node for this helper (validated by the same parser).
export function helperArgs({ script, disk, id, stopDir, opts, serial, token, server, until, known = '' }) {
  if (typeof serial !== 'string') throw new Error('--serial: the disk reports no serial');
  const a =['--disk', String(disk), '--id', String(id), '--stop-dir', String(stopDir), '--opts', Buffer.from(JSON.stringify(opts ?? {}, (k, v) => (typeof v === 'bigint' ? v.toString() : v))).toString('base64'), '--serial', String(serial), '--token', String(token), '--server', String(server), '--until', String(until), ...(known ? ['--known', known] : [])];
  parseArgs(a);
  return [script, ...a];
}

export async function main(argv, { deps = {} } = {}) {
  const a = parseArgs(argv);
  const dir = (deps.makeRunDir ?? makeRunDir)(a.id);
  (deps.lockEnv ?? lockElevatedEnv)(dir);
  const p = elevatedScanPaths(a.stopDir, a.id);
  let r, seen = null;
  try {
    const stale = (deps.stale ?? staleLaunch)(a);
    if (stale) throw new Error(stale);
    const devices = await listForHelper(a, { find: deps.discover, held: deps.held });
    const at = devices.filter((d) => d.path === `\\\\.\\PhysicalDrive${a.disk}`);
    if (at.length !== 1) throw new Error(`refusing: disk ${a.disk} not found exactly once`);
    seen = at[0].serial ?? null;
    if (seen !== a.serial) throw new Error(`refusing: disk ${a.disk} reports serial ${JSON.stringify(seen)}, expected ${JSON.stringify(a.serial)}`);
    if (devices.filter((d) => d.serial === a.serial).length !== 1) throw new Error('refusing: this serial is reported by more than one disk');
    r = (await (deps.scan ?? runScan)({ disk: a.disk }, { ...a.opts, progressPath: p.progress, stopPath: p.stop })).raw;
  } catch (e) { r = { ok: false, error: e.message }; }
  const out = { ...r, serial: seen, token: a.token };
  (deps.write ?? writeNew)(p.out, JSON.stringify(out));
  return out;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  checkCleanNode();
  main(process.argv.slice(2)).catch((e) => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
