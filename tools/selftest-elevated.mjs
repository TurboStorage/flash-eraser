#!/usr/bin/env node
// NVMe Device Self-test (admin 14h: short, extended or abort) for one disk, started by the server
// through a UAC prompt. A self-test changes no user data. The helper re-discovers the disk, refuses
// unless the OS serial matches exactly, the serial is on no other disk, the bus is NVMe and the
// Identify data does not contradict it; for short/extended it also refuses unless selfTestReadiness
// says a test may start. Then it sends the one command (IOCTL_STORAGE_PROTOCOL_COMMAND via
// passthru.js), re-reads log 06h and writes result.json to its admin-only run folder.
//   node tools/selftest-elevated.mjs --disk 1 --id <uuid> --kind short|extended|abort --serial <OS serial> --token <32 hex>
// The token is the server's one-time value for this launch; it is echoed in result.json.
import path from 'node:path';
import { makeRunDir, writeNew, ID_RE, TOKEN_RE, SERIAL_RE, SERVER_RE, UNTIL_RE, staleLaunch, lockElevatedEnv, checkCleanNode } from '../src/server/elevated-paths.js';
import { listForHelper, KNOWN_RE } from '../src/drives/helper-disks.js';
import { queryNvme } from '../src/drives/nvme-query.js';
import { sendAdmin } from '../src/drives/passthru.js';
import { selfTestCommand, selfTestReadiness, SELF_TEST_CODES } from '../src/drives/selftest.js';

export const KINDS = Object.freeze(Object.keys(SELF_TEST_CODES));
// Serial check shared with the scan helper (elevated-paths.js).
export { SERIAL_RE };
const FLAGS = Object.freeze({
  '--disk': (v) => { if (!/^\d{1,4}$/.test(v)) throw new Error('--disk N'); return ['disk', Number(v)]; },
  '--id': (v) => { if (!ID_RE.test(v)) throw new Error('--id <uuid>'); return ['id', v]; },
  '--kind': (v) => { if (!KINDS.includes(v)) throw new Error('--kind short | extended | abort'); return ['kind', v]; },
  '--serial': (v) => { if (!SERIAL_RE.test(v)) throw new Error('--serial: 1 to 64 letters, digits, spaces and . _ : / -'); return ['serial', v]; },
  '--token': (v) => { if (!TOKEN_RE.test(v)) throw new Error('--token: 32 hex digits'); return ['token', v]; },
  '--server': (v) => { if (!SERVER_RE.test(v)) throw new Error('--server <pid:start time>'); return ['server', v]; },
  '--until': (v) => { if (!UNTIL_RE.test(v)) throw new Error('--until <time>'); return ['until', v]; },
  '--known': (v) => { if (!KNOWN_RE.test(v)) throw new Error('--known <drives>'); return ['known', v]; },
});

export function parseArgs(argv) {
  const a = {};
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i], set = Object.hasOwn(FLAGS, flag) ? FLAGS[flag] : null;
    if (!set) throw new Error(`unknown argument ${flag}`);
    if (i + 1 >= argv.length) throw new Error(`${flag} needs a value`);
    const [k, v] = set(String(argv[i + 1]));
    if (k in a) throw new Error(`${flag} given twice; each flag once`);
    a[k] = v;
  }
  for (const k of ['disk', 'id', 'kind', 'serial', 'token', 'server', 'until']) if (!(k in a)) throw new Error(`--${k} is required`);
  return { disk: a.disk, id: a.id, kind: a.kind, serial: a.serial, token: a.token, server: a.server, until: a.until, ...(a.known ? { known: a.known } : {}) };
}

// The argv the server passes to node for this helper (validated by the same parser).
export function helperArgs({ script, disk, id, kind, serial, token, server, until, known = '' }) {
  const a = ['--disk', String(disk), '--id', String(id), '--kind', String(kind), '--serial', String(serial), '--token', String(token), '--server', String(server), '--until', String(until), ...(known ? ['--known', known] : [])];
  parseArgs(a);
  return [script, ...a];
}

export async function main(argv, { deps = {} } = {}) {
  (deps.checkClean ?? checkCleanNode)();
  const a = parseArgs(argv);
  const dir = (deps.makeRunDir ?? makeRunDir)(a.id);
  (deps.lockEnv ?? lockElevatedEnv)(dir);
  const query = deps.query ?? queryNvme, send = deps.send ?? sendAdmin;
  const r = { ok: false, kind: a.kind, disk: a.disk, serial: null, at: new Date().toISOString(), error: null, returnStatus: null, command: null, log: null, token: a.token };
  try {
    const stale = (deps.stale ?? staleLaunch)(a);
    if (stale) throw new Error(stale);
    const devices = await listForHelper(a, { find: deps.discover, held: deps.held });
    const at = devices.filter((d) => d.path === `\\\\.\\PhysicalDrive${a.disk}`);
    if (at.length !== 1) throw new Error(`disk ${a.disk} not found exactly once`);
    const dev = at[0];
    r.serial = dev.serial ?? null;
    if (dev.serial !== a.serial) throw new Error(`refusing: disk ${a.disk} reports serial ${JSON.stringify(dev.serial ?? null)}, expected ${JSON.stringify(a.serial)}`);
    if (devices.filter((d) => d.serial === a.serial).length !== 1) throw new Error('refusing: this serial is reported by more than one disk');
    if (String(dev.bus).toLowerCase() !== 'nvme') throw new Error('refusing: not an NVMe drive');
    const info = await query(dev, { platform: 'win32', tcg: false });
    if (info?.status !== 'reported') throw new Error(`drive data unavailable: ${info?.reason ?? 'no answer'}`);
    if (info.identity?.result === 'mismatch') throw new Error('refusing: the drive\'s Identify serial does not match the disk Windows reports');
    if (a.kind !== 'abort') {
      const ready = selfTestReadiness({ identifyController: info.identifyController, selfTestLog: info.logs?.selfTest, sanitizeLog: info.logs?.sanitize });
      if (!ready.canStart) throw new Error(`refusing: cannot start: ${ready.reasons.join('; ')}`);
    }
    const s = await send({ platform: 'win32', diskNumber: a.disk }, selfTestCommand(a.kind), { dryRun: false });
    r.ok = s?.ok === true; r.error = r.ok ? null : (s?.error || 'the command failed'); r.returnStatus = s?.returnStatus ?? null; r.command = s?.command ?? null;
    try { r.log = (await query(dev, { platform: 'win32', tcg: false }))?.logs?.selfTest ?? null; } catch { r.log = null; }
  } catch (e) { r.error = e.message; }
  // The run folder is a Windows path (C:\ProgramData\...), so join it with the Windows separator on every host.
  (deps.write ?? writeNew)(path.win32.join(dir, 'result.json'), JSON.stringify(r));
  return r;
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  main(process.argv.slice(2)).catch((e) => { console.error(`Error: ${e.message}`); process.exitCode = 1; });
}
