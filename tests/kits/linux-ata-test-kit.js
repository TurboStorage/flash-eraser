// Test helpers for the Linux SATA erase layer: a fake kernel (the ioctl answered by the simulated drive, with sense
// data built the way libata builds it), a fake block device with a page cache, and a job folder in a temporary
// directory. No device is opened.
import { constants } from 'node:fs';
import { AtaSim } from '../../simulator/ata-sim.js';
import { userData, SECTORS, SERIAL } from './ata-erase-test-kit.js';
import { runAtaCalls } from '../../src/linux/linux-ata-send.js';
import { createLinuxAtaStore } from '../../src/linux/linux-ata-store.js';
import { runAta } from '../../src/linux/linux-ata-run.js';
import { memFs } from './linux-memfs-test-kit.js';

export { SERIAL };

export function ataRegisters(cdb) {
  const extend = (cdb[1] & 1) === 1;
  const hi = (i) => (extend ? cdb[i] : 0);
  const lba = BigInt(cdb[8]) | (BigInt(cdb[10]) << 8n) | (BigInt(cdb[12]) << 16n) | (BigInt(hi(7)) << 24n) | (BigInt(hi(9)) << 32n) | (BigInt(hi(11)) << 40n);
  return { command: cdb[14], feature: (hi(3) << 8) | cdb[4], count: (hi(5) << 8) | cdb[6], lba, lba48: extend };
}

// kernel: 'current' | 'old' (v6.1: fixed-format registers at other offsets, VALID clear).
export function buildSense({ status, error, count = 0, lba = 0n, lba48, dSense = false, kernel = 'current' }) {
  const b = Buffer.alloc(64);
  const l = (shift) => Number((lba >> BigInt(shift)) & 0xffn);
  if ((status & 0x01) === 0 || dSense) {
    b.set([0x72, 0x01, 0x00, 0x1d, 0, 0, 0, 14, 0x09, 0x0c, lba48 ? 1 : 0, error, lba48 ? count >> 8 : 0, count & 0xff,
      lba48 ? l(24) : 0, l(0), lba48 ? l(32) : 0, l(8), lba48 ? l(40) : 0, l(16), 0x40, status]);
    return b.subarray(0, 22);
  }
  const flags = (lba48 ? 0x80 : 0) | (lba48 && count >> 8 ? 0x40 : 0) | (lba48 && lba >> 24n ? 0x20 : 0);
  if (kernel === 'old') {
    b.set([0x70, 0, 0x0b, 0, 0, 0, 0, 10, error, status, 0x40, count & 0xff, 0, 0, 0, 0, flags, l(0)]);
  } else {
    b.set([0xf0, 0, 0x0b, error, status, 0x40, count & 0xff, 10, flags, l(0), l(8), l(16)]);
  }
  return b.subarray(0, 18);
}

// What the fake kernel answers. fault(call) may return { throw, errno, host, noSense, resid, sense, skip } for a call.
export function fakeKernel(sim, { kernel = 'current', fault = () => null } = {}) {
  const state = { dSense: false, calls: [], ioctl: null };
  state.ioctl = (fd, request, hdr) => {
    const cdb = Buffer.from(hdr.cmdp);
    const ata = cdb[0] === 0x85;
    const regs = ata ? ataRegisters(cdb) : null;
    const call = { cdb: cdb.toString('hex'), regs, fd, request, direction: hdr.dxfer_direction, length: hdr.dxfer_len, timeout: hdr.timeout, data: hdr.dxfer_direction === -2 ? Buffer.from(hdr.dxferp) : null };
    state.calls.push(call);
    const f = fault(call) ?? {};
    if (f.throw) return { ret: -1, errno: f.errno ?? 5 };
    Object.assign(hdr, { status: 0, host_status: 0, driver_status: 0, resid: 0, sb_len_wr: 0 });
    if (!ata) {
      if (cdb[0] === 0x1a) hdr.dxferp.set([15, 0, 0, 0, 0x0a, 0x0a, state.dSense ? 4 : 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
      else state.dSense = (hdr.dxferp[6] & 4) !== 0;
      return { ret: 0, errno: 0 };
    }
    let r = null;
    if (!f.skip) r = regs.command === 0xb0 ? sim.smartData() : sim.execute(regs, call.data ? Buffer.from(call.data) : null);
    if (f.host !== undefined || !r || r.ok === false) {
      hdr.host_status = f.host ?? 3;
      return { ret: 0, errno: 0 };
    }
    if (r.data && hdr.dxferp) r.data.copy(hdr.dxferp);
    hdr.resid = f.resid ?? 0;
    if (!f.noSense) {
      const sense = f.sense ?? buildSense({ status: r.status, error: r.error, count: r.returned?.count, lba: r.returned?.lba, lba48: regs.lba48, dSense: state.dSense, kernel });
      sense.copy(hdr.sbp);
      Object.assign(hdr, { sb_len_wr: sense.length, status: 2, driver_status: 8 });
    }
    return { ret: 0, errno: 0 };
  };
  return state;
}

// The block device: reads are cached until flush(), writes reach the drive at sync().
export function fakeDisk(sim) {
  const cache = new Map();
  const disk = { exclusive: false, opens: [], flushes: 0 };
  disk.flush = async () => { disk.flushes++; cache.clear(); };
  disk.openFile = async (p, flags) => {
    const excl = (flags & constants.O_EXCL) !== 0;
    if (excl && disk.exclusive) throw Object.assign(new Error('busy'), { code: 'EBUSY' });
    if (excl) disk.exclusive = true;
    const pending = [];
    const handle = {
      fd: 100 + disk.opens.length,
      async stat() { return { rdev: 2064 }; },
      async read(buffer, offset, length, position) {
        let block = cache.get(`${position}:${length}`);
        if (!block) {
          const r = sim.read(position / 512, length / 512);
          if (!r.ok) throw Object.assign(new Error('EIO: i/o error, read'), { code: 'EIO' });
          block = r.data;
          cache.set(`${position}:${length}`, block);
        }
        block.copy(buffer, offset);
        return { bytesRead: length };
      },
      async write(buffer, offset, length, position) {
        const data = Buffer.from(buffer.subarray(offset, offset + length));
        pending.push([position, data]);
        cache.set(`${position}:${length}`, data);
        return { bytesWritten: length };
      },
      async sync() {
        for (const [position, data] of pending.splice(0)) if (!sim.write(position / 512, data).ok) throw Object.assign(new Error('EIO: i/o error, fsync'), { code: 'EIO' });
      },
      async close() { if (excl) disk.exclusive = false; },
    };
    disk.opens.push({ path: p, flags, excl });
    return handle;
  };
  return disk;
}

export const confirmedDevice = (over = {}) => ({
  id: '/dev/sdb', path: '/dev/sdb', model: 'Simulated SATA SSD', serial: SERIAL, size: SECTORS * 512, bus: 'sata',
  reportedUniqueId: '0x5000000000000001', system: null, boot: null, swap: null, firmware: 'SIM1',
  volumes: [], topology: { holders: [], slaves: [] }, ...over,
});

export const shownDevice = ({ model, serial, size, path, reportedUniqueId }, identifySerial = SERIAL) => ({ model, serial, identifySerial, uniqueId: reportedUniqueId, size, path });

export function linuxBench(options = {}, { kernel = 'current', fault, device = confirmedDevice(), others = [] } = {}) {
  const sim = new AtaSim({ sectors: SECTORS, sanitizeSteps: 2, ...options });
  const data = userData();
  if (sim.write(0, data).ok !== true) throw new Error('fixture: the drive must start readable');
  const fs = memFs();
  const root = '/app/data/ata-protected';
  fs.mkdirs('/app/data');
  const store = createLinuxAtaStore({ root, top: '/app', fs, makeParent: () => {} });
  const k = fakeKernel(sim, { kernel, fault });
  const disk = fakeDisk(sim);
  const clock = { ms: 0 };
  const b = { sim, data, store, fs, kernel: k, disk, clock, device, root, live: [], shown: [], reread: [], awake: { held: 0, released: 0 } };
  b.deps = {
    platform: 'linux', uid: 0, store,
    discover: async () => [b.device, ...others].map((d) => ({ ...d })),
    send: async ({ fd, calls }) => runAtaCalls({ fd, calls, ioctl: k.ioctl }),
    openFile: disk.openFile, flush: disk.flush,
    isLibata: async () => device.bus !== 'usb',
    rereadTable: async (p) => { b.reread.push({ path: p, held: disk.exclusive }); },
    keepAwake: async () => { b.awake.held++; return { held: true, warning: null, release: () => { b.awake.released++; } }; },
    now: () => clock.ms,
    wait: async (ms) => { clock.ms += ms; sim.sanitizeTick(1); },
  };
  b.run = (action = 'erase', over = {}) => runAta({
    action, expected: shownDevice(b.device, options.serial ?? SERIAL), method: 'ata-security-erase',
    onSecret: (jobId, text) => { b.shown.push({ jobId, password: text }); return true; },
    onLive: (e) => b.live.push(e), deps: b.deps, ...over,
  });
  // ATA commands that change the drive, as the fake kernel saw them.
  b.changes = () => k.calls.filter((c) => c.regs && [0xf1, 0xf2, 0xf3, 0xf4, 0xf6].includes(c.regs.command) || (c.regs?.command === 0xb4 && c.regs.feature !== 0));
  b.done = () => store.close();
  // Puts an empty folder where the job folder stands, as a user who owns data could.
  b.swapFolder = () => {
    fs.raw.renameSync(root, `${root}.moved`);
    fs.mkdirs(root, 0o700, 1000);
  };
  // Every file of the job folder that is not a password file.
  b.openFiles = () => ['records', 'originals'].flatMap((f) => { try { return fs.raw.readdirSync(`${root}/${f}`).map((n) => fs.raw.readFileSync(`${root}/${f}/${n}`, 'utf8')); } catch { return []; } });
  return b;
}
