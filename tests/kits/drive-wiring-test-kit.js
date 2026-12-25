// The real server, job runner, SATA and SAS flows and system layers over simulated drives: only the lowest calls are
// replaced, and every other reader of the server throws, so that no test can reach a disk of this PC.
import { mkdtempSync, rmSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createServer } from '../../src/server/server.js';
import { createSession, SESSION_HEADER } from '../../src/server/session.js';
import { fileJobStore } from '../../src/erase/erase-jobs.js';
import { createSecretDesk } from '../../src/server/secret-desk.js';
import { decodeAtaErase, decodeAtaIdentify } from '../../src/ata/ata.js';
import { runAta as runAtaLinux } from '../../src/linux/linux-ata-run.js';
import { runScsi as runScsiLinux } from '../../src/linux/linux-scsi-io.js';
import { runScsi as runScsiWindows } from '../../src/windows/win-scsi-io.js';
import { readSasDrive } from '../../src/drives/drive-read.js';
import { runAta as runAtaWindows } from '../../src/windows/win-ata-run.js';
import { openWindowsAtaHelper } from '../../src/windows/win-ata-io.js';
import { bench as simBench, SECTORS, SERIAL as SATA_SERIAL } from './ata-erase-test-kit.js';
import { rig, DISK, MODEL as SATA_MODEL } from './win-ata-test-kit.js';
import { linuxBench as ataBench, confirmedDevice } from './linux-ata-test-kit.js';
import { linuxBench as sasBench, winBench as sasWinBench, MODEL, SERIAL, WIN_PATH } from './scsi-layer-test-kit.js';

export const KEY = 'cd34'.repeat(16);
const never = (name) => () => { throw new Error(`the test reached the real ${name}`); };

function observation(sim) {
  const data = sim.execute({ command: 0xec, feature: 0, count: 1, lba: 0n, lba48: false }).data;
  const words = new Uint16Array(256);
  for (let i = 0; i < 256; i++) words[i] = data.readUInt16LE(i * 2);
  return { status: 'reported', sections: { identify: { status: 'reported', identify: decodeAtaIdentify(data) } }, errors: {}, hiddenArea: { checked: true, sectors: 0, reason: null }, ataErase: decodeAtaErase(words) };
}

// The Windows SATA layer as it runs: its helper script under Windows PowerShell, every system call replaced by the
// simulated drive. setup.fault(call) may spoil one; setup.device changes what the system lists.
function windowsSata(t, options, setup) {
  const sim = simBench(options).sim, spoil = { fault: setup.fault ?? null };
  const r = rig({ sim, fault: (e) => spoil.fault?.(e) });
  const device = { id: `disk-${DISK}`, path: `\\\\.\\PhysicalDrive${DISK}`, model: SATA_MODEL, serial: SATA_SERIAL, reportedUniqueId: '5000000000000001', size: SECTORS * 512, bus: 'SATA', system: false, boot: false, firmware: 'SIM1', volumes: [], ...setup.device };
  const bench = { sim, device, spoil, rig: r, root: r.dir, store: r.store };
  bench.deps = { openHelper: (s) => openWindowsAtaHelper(s, r.helperDeps), ensureFolder: () => r.jobs, helperScript: (o) => r.script({ serial: o.serial }), store: r.store, io: { wait: async () => sim.sanitizeTick(1) } };
  bench.changes = () => r.drive.log.filter((c) => c.write !== undefined || (c.regs && ([0xf1, 0xf2, 0xf3, 0xf4, 0xf6].includes(c.regs.command) || (c.regs.command === 0xb4 && c.regs.feature !== 0))));
  // The helper processes of a server that is gone end with it.
  bench.kill = () => { for (const child of r.children) child.kill(); };
  t.after(() => { bench.kill(); r.done(); });
  return bench;
}

// The commands a SAS bench saw that change the drive: SANITIZE, the writes and MODE SELECT.
const sasChanges = (log) => log.filter((c) => [0x48, 0x8a, 0x2a, 0x15, 0x55].includes(parseInt(c.cdb.slice(0, 2), 16)));

// kind: 'ata' (Linux), 'ata-win', 'sas' (Linux) or 'sas-win'.
export function wiringBench(t, kind, options = {}, setup = {}) {
  const root = mkdtempSync(path.join(tmpdir(), 'fe-wiring-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const calls = { discover: 0, monitor: 0, reads: 0, listings: [] };
  const platform = kind.endsWith('-win') ? 'win32' : 'linux';
  let bench, device, executors, extra = { savedPasswordOf: async () => [] };
  if (kind === 'ata') {
    bench = ataBench(options, setup);
    t.after(() => bench.done());
    device = bench.device;
    executors = { ata: (r) => runAtaLinux({ ...r, deps: bench.deps }) };
    extra.ataRead = async () => { calls.reads++; return observation(bench.sim); };
    extra.savedPasswordOf = (serial) => bench.store.findPasswords(serial);
  } else if (kind === 'ata-win') {
    bench = windowsSata(t, options, setup);
    device = bench.device;
    executors = { ata: (r) => runAtaWindows({ ...r, deps: { ...bench.deps, discover: async () => [state.device, ...state.others].map((d) => ({ ...d })) } }) };
    extra.ataRead = async () => { calls.reads++; return observation(bench.sim); };
    extra.savedPasswordOf = (serial) => bench.store.findPasswords(serial);
  } else {
    bench = (kind === 'sas' ? sasBench : sasWinBench)(t, { options, ...setup });
    const size = bench.sim.blocks * bench.sim.blockLength;
    device = kind === 'sas'
      ? { id: '/dev/sdb', path: '/dev/sdb', model: MODEL, serial: SERIAL, reportedUniqueId: `0x${bench.sim.designator}`, size, bus: 'sas', volumes: [], system: null, boot: null }
      : { id: 'disk-3', path: WIN_PATH, model: MODEL, serial: SERIAL, reportedUniqueId: bench.sim.designator.toUpperCase(), size, bus: 'SAS', volumes: [], system: false, boot: false };
    const run = kind === 'sas' ? runScsiLinux : runScsiWindows;
    executors = { scsi: (r) => run({ ...r, deps: bench.deps }) };
    bench.changes = () => sasChanges(bench.log);
    extra.sasRead = (d, o) => { calls.reads++; return readSasDrive(d, { ...o, deps: bench.deps }); };
  }
  const state = { device, others: [] };
  const desk = createSecretDesk(setup.desk ?? {});
  const store = fileJobStore(path.join(root, 'jobs'));
  const monitorStops = [];
  // cut(): the server made last is gone, so nothing it still does reaches the job records.
  let gone = () => {};
  const cut = () => gone();
  const serverStore = () => { let dead = false; gone = () => { dead = true; }; return { ...store, save: async (rec) => { if (!dead) await store.save(rec); } }; };
  const make = () => createServer({
    platform, allowErase: true, session: createSession({ key: KEY }), jobStore: serverStore(), secretDesk: desk, adminCheck: async () => true,
    discoverDevices: async (options) => { calls.discover++; calls.listings.push(options ?? null); return [state.device, ...state.others].map((d) => ({ ...d })); },
    eraseExecutors: setup.ownExecutors ? undefined : executors, passwordFileOf: setup.passwordFileOf ?? (kind === 'ata-win' ? (id) => bench.store.passwordFile(id) : (id) => path.join(root, 'ata', 'passwords', `${id}.pw`)),
    monitor: (d, { onEvent }) => { calls.monitor++; onEvent({ kind: 'start' }); const m = { stop() { monitorStops.push(d.id); } }; return m; },
    nvmeQuery: never('NVMe query'), osInfo: never('system reader'), linuxHealth: never('health reader'), windowsHealth: never('health reader'), windowsTemp: never('temperature reader'),
    linuxCapabilities: never('capability reader'), trimQuery: never('TRIM reader'), exclusiveCheck: never('exclusive open'), ataLinuxRead: never('ATA reader'), ataWindowsOpen: never('ATA reader'),
    usbAtaRead: never('USB reader'), selfTestPoll: never('self-test poll'), selfTestSend: never('self-test'), selfTestRunner: never('self-test'), elevatedRead: never('elevated read'),
    driveTools: { holders: never('holders'), prep: never('prep'), eject: never('eject'), prepare: never('prepare') },
    linuxTools: { holders: never('holders'), unmount: never('unmount'), powerOff: never('power off'), prepare: never('prepare') },
    ...extra,
    ...(setup.server?.({ executors, extra }) ?? {}),
  });
  return { root, bench, calls, state, desk, store, monitorStops, platform, make, cut };
}

// A window: the requests the page makes, with every answer kept for the password search.
export async function openWindow(t, server) {
  const seen = [];
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  t.after(() => new Promise((resolve) => { server.closeAllConnections(); server.close(resolve); }));
  const base = `http://127.0.0.1:${server.address().port}`;
  const send = async (url, header, { body = null, key = KEY } = {}) => {
    const r = await fetch(base + url, { method: body ? 'POST' : 'GET', headers: { 'X-Flash-Eraser-Request': header, ...(key ? { [SESSION_HEADER]: key } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) }, ...(body ? { body: typeof body === 'string' ? body : JSON.stringify(body) } : {}) });
    const text = await r.text();
    if (url !== '/api/erase/secret') seen.push(text);
    let json = null; try { json = JSON.parse(text); } catch { /* a page or a stream */ }
    return { status: r.status, json, text, headers: r.headers };
  };
  const w = { seen, send, base };
  w.list = async () => (await send('/api/devices', 'devices')).json;
  w.read = async (device, snapshot) => (await send(`/api/ata?device=${encodeURIComponent(device)}&snapshot=${snapshot}`, 'ata')).json;
  // What the page sends as shown: the listed fields and the serial the drive answered with.
  w.look = async () => {
    const list = await w.list(), d = list.devices[0];
    const data = await w.read(d.id, list.snapshotId);
    if (!data.ata) throw new Error(`the drive read failed: ${JSON.stringify(data)}`);
    const identifySerial = data.ata.scsi?.identifySerial ?? data.ata.sections?.identify?.identify?.strings?.serial?.text?.trim() ?? null;
    return { snapshot: list.snapshotId, device: d.id, plan: data.ata.erasePlan, expected: { model: d.model, serial: d.serial, uniqueId: d.reportedUniqueId, identifySerial, size: d.size, path: d.path } };
  };
  w.erase = async (method, over = {}) => {
    const { plan, ...seenDrive } = await w.look();
    return send('/api/erase', 'erase', { body: { ...seenDrive, method, confirm: 'ERASE', ...over } });
  };
  w.recover = async (action, over = {}) => {
    const { plan, ...seenDrive } = await w.look();
    return send('/api/erase/recover', 'erase', { body: { ...seenDrive, action, ...over } });
  };
  w.job = async (id) => (await send(`/api/erase/job?id=${id}`, 'erase')).json;
  w.password = async (id) => (await send('/api/erase/secret', 'erase', { body: { id } })).json;
  // Polls until the job ends. onPassword answers a waiting password; 'show' fetches it and says it was shown.
  w.finish = async (id, { onPassword = 'show' } = {}) => {
    const passwords = [];
    for (let i = 0; i < 2000; i++) {
      const st = await w.job(id);
      if (st.passwordWaiting && onPassword === 'show') {
        const s = await w.password(id);
        passwords.push(s);
        await send('/api/erase/secret', 'erase', { body: { id, shown: true, showing: s.showing } });
      }
      if (st.state !== 'running') return { st, passwords };
      await new Promise((r) => { setTimeout(r, 5); });
    }
    throw new Error('the job did not end');
  };
  return w;
}

// Every text the job left on disk outside the password files. where: a folder, or a layer's bench, whose files are in
// its folder or, on Linux SATA, in its file system in memory.
export function filesText(where) {
  if (where?.fs) return where.fs.tree('/').filter(([at, , type]) => type === 'file' && !at.endsWith('.ata-password')).map((e) => e.at(-1)).join('\n');
  const dir = typeof where === 'string' ? where : where.root;
  const out = [];
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) { if (e.name !== 'passwords') walk(p); } else if (!e.name.endsWith('.ata-password')) out.push(readFileSync(p).toString('latin1'));
    }
  };
  walk(dir);
  return out.join('\n');
}

export { confirmedDevice };
