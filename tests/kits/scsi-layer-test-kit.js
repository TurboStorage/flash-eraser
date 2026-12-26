// Test helpers for the SAS system layers: a simulated drive with data on it, and a Linux system in which only the
// ioctl, the file system calls and lsblk are stood in for. No device is opened.
import { EventEmitter } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { ScsiSim } from '../../simulator/scsi-sim.js';
import { linuxSystem } from '../../src/linux/linux-scsi-io.js';
import { fileRecords } from '../../src/scsi/scsi-records.js';

export const SERIAL = 'SIMSAS0001';
export const MODEL = 'SIM SAS DISK';

export function recordFolder(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'sas-records-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

export const expectedFor = (sim, devicePath = '/dev/sdb', uniqueId = `0x${sim.designator}`) => ({
  model: MODEL, serial: SERIAL, identifySerial: SERIAL, uniqueId, size: sim.blocks * sim.blockLength, path: devicePath,
});

// The sg_io_hdr call, answered by the simulated drive. edit(reply, cdb) may spoil the answer.
export function simIoctl(sim, { log = [], fault = null } = {}) {
  return (fd, request, hdr) => {
    const cdb = Buffer.from(hdr.cmdp);
    log.push({ fd, cdb: cdb.toString('hex'), direction: hdr.dxfer_direction, length: hdr.dxfer_len, timeout: hdr.timeout });
    const plan = fault?.(cdb, log.length) ?? {};
    if (plan.errno !== undefined) return { ret: -1, errno: plan.errno };
    const r = plan.notDelivered ? null : sim.execute(cdb, hdr.dxfer_direction === -2 ? Buffer.from(hdr.dxferp) : null);
    hdr.host_status = plan.hostStatus ?? 0;
    hdr.driver_status = plan.driverStatus ?? (r?.status === 2 ? 0x08 : 0);
    hdr.status = r?.status ?? 0;
    hdr.sb_len_wr = r?.sense?.length ?? 0;
    r?.sense?.copy(hdr.sbp);
    const data = r?.data?.subarray(0, hdr.dxfer_len);
    if (hdr.dxfer_direction === -3) { data?.copy(hdr.dxferp); hdr.resid = hdr.dxfer_len - (data?.length ?? 0) + (plan.short ?? 0); }
    else hdr.resid = 0;
    return { ret: 0, errno: 0 };
  };
}

// disks: what lsblk lists. The first is the drive under test; others are { name, serial, designator, ... }.
export function linuxBench(t, { options = {}, others = [], me = {}, fault = null, records = null, unit = '0:0:0:0' } = {}) {
  const sim = new ScsiSim(options);
  const log = [];
  const state = { open: new Map(), next: 10, clock: 0, awake: 0, busy: new Set(), records: records ?? recordFolder(t), me: { ...me }, others: structuredClone(others), holders: {}, gone: false };
  const node = (d) => ({ name: d.name, path: `/dev/${d.name}`, type: 'disk', size: d.size, model: d.model, serial: d.serial, wwn: d.wwn ?? null, fstype: null, mountpoints: [], children: d.children ?? [] });
  const list = () => [
    ...(state.gone ? [] : [node({ name: 'sdb', size: sim.blocks * sim.blockLength, model: MODEL, serial: sim.serial, wwn: `0x${sim.designator}`, ...state.me })]),
    ...state.others.map((o) => node({ size: 1000, model: 'OTHER', serial: 'OTHER', ...o })),
  ];
  const vpd = (name, page) => {
    if (name === 'sdb') return (page === 'vpd_pg80' ? sim.vpdSerial() : sim.vpdDeviceId()).data;
    const o = state.others.find((x) => x.name === name);
    const like = new ScsiSim({ serial: o.serial ?? 'OTHER', designator: o.designator ?? '5000000000000001' });
    return (page === 'vpd_pg80' ? like.vpdSerial() : like.vpdDeviceId()).data;
  };
  const deps = {
    ioctl: simIoctl(sim, { log, fault }),
    exec: async () => ({ stdout: JSON.stringify({ blockdevices: list() }) }),
    // A system that names no partition beyond what is mounted.
    systemFacts: async () => ({ fstab: { state: 'read', value: '' }, cmdline: { state: 'read', value: '' }, efi: { state: 'bios' }, sector: async () => Buffer.alloc(512), zfsPools: [], btrfs: [] }),
    open(p, flags) {
      if (state.busy.has(p)) throw Object.assign(new Error('busy'), { code: 'EBUSY' });
      const fd = state.next++;
      state.open.set(fd, { path: p, flags });
      return fd;
    },
    close(fd) { state.open.delete(fd); },
    read(file) { const [, name, page] = /^\/sys\/block\/(\w+)\/device\/(vpd_pg8\d)$/.exec(file); return vpd(name, page); },
    readdir(dir) { const name = dir.split('/')[4]; if (state.holders[name] === null) throw new Error('unreadable'); return state.holders[name] ?? []; },
    realpath(dir) { const name = dir.split('/')[3]; return `/sys/devices/host0/${name === 'sdb' ? unit : state.others.find((o) => o.name === name)?.unit ?? '9:0:0:0'}`; },
    records: fileRecords({ dir: state.records }),
    awake() { state.awake++; return () => { state.awake--; }; },
    wait: async (ms) => { state.clock += ms; sim.tick(); },
    now: () => state.clock,
  };
  return { sim, log, state, deps, system: () => linuxSystem(deps), expected: expectedFor(sim) };
}

export const WIN_PATH = '\\\\.\\PhysicalDrive3';
const HELPER_DIR = { 0: 'none', 1: 'from-dev', 2: 'to-dev' };

// A stand-in for the PowerShell helper: it reads the request lines and answers from the simulated drive, so that only
// DeviceIoControl and the Windows storage cmdlets are replaced. fault(cdb, n) may spoil an answer to a command.
export function winBench(t, { options = {}, me = {}, others = [], fault = null, refusal = '' } = {}) {
  const sim = new ScsiSim(options);
  const log = [];
  const state = { clock: 0, helperDisk: 3, offline: new Set(), took: new Set(), lines: [], spawned: 0, records: recordFolder(t), me: { ...me }, others: structuredClone(others), refusal, ready: null };
  const disk = (d) => ({ model: MODEL, serial: SERIAL, uniqueId: sim.designator.toUpperCase(), size: sim.blocks * sim.blockLength, system: false, mounted: [], unit: { target: '0:0:1', lun: 0 }, ...d });
  const disks = () => [disk({ number: 3, serial: sim.serial, ...state.me }), ...state.others.map((o) => disk({ serial: 'OTHER', uniqueId: '5000000000000009', unit: { target: '0:0:9', lun: 0 }, ...o }))];
  function scsi(p) {
    const cdb = Buffer.from(p[1], 'hex');
    const data = p[5] === '-' ? null : Buffer.from(p[5], 'base64');
    log.push({ cdb: p[1], direction: HELPER_DIR[p[2]], length: Number(p[3]), timeout: Number(p[4]) });
    const plan = fault?.(cdb, log.length) ?? {};
    if (plan.die) return null;
    const base = { ok: true, issued: true, ioctlOk: true, win32: 0, status: 0, reason: '', sense: '', data: '' };
    if (plan.refused) return { ...base, issued: false, ioctlOk: false, reason: 'not a defined SCSI command' };
    const r = plan.notDelivered ? null : sim.execute(cdb, data);
    if (plan.win32 !== undefined) return { ...base, ioctlOk: false, win32: plan.win32 };
    const bytes = r?.data?.subarray(0, Math.max(0, Number(p[3]) - (plan.short ?? 0)));
    return { ...base, status: r?.status ?? 0, sense: r?.sense?.toString('base64') ?? '', data: bytes?.toString('base64') ?? '' };
  }
  function answer(line) {
    const p = line.split(' ');
    state.lines.push(p[0]);
    if (p[0] === 'scsi') return scsi(p);
    if (p[0] === 'me') return state.disksError ? { ok: false, error: state.disksError } : { ok: true, disk: disks().find((d) => d.number === state.helperDisk) ?? null };
    if (p[0] === 'state') return { ok: true, disks: p[1].split(',').map(Number).filter((n) => !state.unreadState?.has(n)).flatMap((n) => disks().filter((d) => d.number === n).map((d) => ({ number: n, offline: state.offline.has(n), uniqueId: d.uniqueId }))) };
    // A disk without a serial number that another job holds (state.atWork) is left out and reported.
    const busy = (d) => !d.serial && state.atWork?.has(d.number);
    if (p[0] === 'disks') return state.disksError ? { ok: false, error: state.disksError } : { ok: true, disks: disks().filter((d) => !busy(d)), busy: disks().some(busy), held: disks().filter(busy).map((d) => d.number), partial: state.partial === true, refusal: state.refusal };
    if (p[0] === 'offline') {
      const excused = p[3] === '-' ? [] : p[3].split(',').map(Number);
      if (state.refusal && !(excused.includes(3) && /partitions/.test(state.refusal))) return { ok: false, error: state.refusal };
      const numbers = [3, ...[p[1], p[2]].flatMap((l) => (l === '-' ? [] : l.split(',').map(Number)))];
      // A disk that was offline before this helper stays offline.
      for (const n of numbers) { if (!state.offline.has(n)) state.took.add(n); state.offline.add(n); }
      return { ok: true, took: [...state.took].sort() };
    }
    if (p[0] === 'online') {
      for (const n of [...state.took, ...(p[1] === '-' ? [] : p[1].split(',').map(Number))]) state.offline.delete(n);
      state.took.clear();
      return { ok: true };
    }
    // Another unit: a simulated drive of its own, in the state its entry names.
    if (p[0] === 'probe') {
      const other = state.others.find((o) => o.number === Number(p[1]));
      const unit = new ScsiSim();
      unit.state = other?.sanitize ?? 'idle';
      if (unit.state === 'running') unit.running = { kind: 'blockErase', done: 1 };
      const replies = [[0x03, 0, 0, 0, 252, 0], [0, 0, 0, 0, 0, 0]].map((cdb) => {
        const r = unit.execute(Buffer.from(cdb), null);
        return { ok: true, issued: true, ioctlOk: true, win32: 0, status: r.status, reason: '', sense: r.sense?.toString('base64') ?? '', data: r.data?.toString('base64') ?? '' };
      });
      return { ok: true, replies };
    }
    return { ok: true };
  }
  const spawnFn = () => {
    state.spawned++;
    state.took = new Set();
    const child = new EventEmitter();
    child.stdout = Object.assign(new EventEmitter(), { setEncoding() {} });
    child.stderr = new EventEmitter();
    const say = (value) => setImmediate(() => child.stdout.emit('data', `${JSON.stringify(value)}\n`));
    child.stdin = Object.assign(new EventEmitter(), {
      write(text) {
        const reply = answer(text.trim());
        if (reply === null) setImmediate(() => child.emit('exit', 1));
        else say(reply);
      },
      end() {},
    });
    say(state.ready ?? { ready: true });
    return child;
  };
  const deps = {
    spawnFn, writeScript: (script) => { state.helperDisk = Number(/FlashEraserSas\]::Open\((\d+)\)/.exec(script)[1]); return { file: 'script' }; }, removeScript: () => {}, launchArgs: () => [],
    records: fileRecords({ dir: state.records }),
    wait: async (ms) => { state.clock += ms; sim.tick(); },
    now: () => state.clock,
  };
  return { sim, log, state, deps, expected: expectedFor(sim, WIN_PATH, sim.designator.toUpperCase()) };
}
