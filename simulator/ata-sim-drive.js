// The drive interface of ata-erase-flow.js over the simulated drive: what is read from it, sent to it and written to
// it. The storage calls of the same interface come from ata-sim-storage.js.
import { buildAtaWrite } from '../src/ata/ata-erase-commands.js';
import { storageCalls } from './ata-sim-storage.js';

const SECTOR = 512;
const LIMITS = { maxSeconds: 108000, unknownSeconds: 108000 };

function observation(reply) {
  if (reply.ok === false) {
    return { issued: true, ioctlOk: false, returnComplete: false, status: null, error: null };
  }
  return { issued: true, ioctlOk: true, returnComplete: true, status: reply.status, error: reply.error };
}

function taskFiles(returned) {
  if (!returned) return { cur: [0, 0, 0, 0, 0, 0x40, 0, 0], prev: [0, 0, 0, 0, 0, 0, 0, 0] };
  const count = returned.count ?? 0;
  const lba = Number(returned.lba ?? 0n);
  return {
    cur: [0, count & 0xff, lba & 0xff, (lba >> 8) & 0xff, 0, 0x40, 0, 0],
    prev: [0, count >> 8, 0, 0, 0, 0, 0, 0],
  };
}

function mustWork(reply) {
  if (!reply.ok) throw new Error(`the drive refused: ${reply.reason}`);
  return reply;
}

// host.offline is the operating system's state for the disk. clock.ms advances only through wait().
export function createSimIo({ sim, storage, host = { offline: false }, clock = { ms: 0 }, limits = LIMITS }) {
  const run = (name, block) => sim.execute(buildAtaWrite(name), block);
  return {
    ...storageCalls(storage),
    async identify() {
      const reply = sim.execute({ command: 0xec });
      return { ...observation(reply), data: reply.data ?? null };
    },
    async smartData() {
      const reply = sim.smartData();
      return { ...observation(reply), data: reply.data ?? null };
    },
    async sanitizeStatus() {
      const reply = sim.execute({ command: 0xb4, feature: 0, count: 0, lba: 0n, lba48: true });
      return { ...observation(reply), ...taskFiles(reply.returned) };
    },
    async send(name, block) { return observation(run(name, block)); },
    async prepareThenErase(name, block) {
      const prepare = run('security-erase-prepare', null);
      const clean = prepare.ok && !prepare.abort && prepare.status === 0x50 && prepare.error === 0;
      return { prepare: observation(prepare), unit: clean ? observation(run(name, block)) : null };
    },
    async readBlocks(offset, length) { return mustWork(sim.read(offset / SECTOR, length / SECTOR)).data; },
    async writeBlocks(offset, buffer) { mustWork(sim.write(offset / SECTOR, buffer)); },
    async takeOffline() { host.offline = true; },
    async bringOnline() { host.offline = false; },
    async diskOffline() { return host.offline; },
    limits: () => limits,
    now: () => clock.ms,
    async wait(ms) {
      clock.ms += ms;
      sim.sanitizeTick(1);
    },
  };
}
