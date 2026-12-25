// Test helpers for the SATA erase flow: a simulated drive with data on it, its drive interface and checks.
import { AtaSim } from '../../simulator/ata-sim.js';
import { createSimIo } from '../../simulator/ata-sim-drive.js';
import { simStorage } from '../../simulator/ata-sim-storage.js';
import { buildAtaWrite, buildAtaWriteBlock } from '../../src/ata/ata-erase-commands.js';

export const SERIAL = 'SIMSATA0001';
export const SECTORS = 8192; // 4 MiB, the smallest drive the flow places test blocks on
export const METHOD_IDS = Object.freeze(['ata-security-erase', 'ata-security-erase-enhanced', 'ata-sanitize-block', 'ata-sanitize-crypto', 'ata-sanitize-overwrite']);

let DATA = null;
export function userData() {
  if (DATA) return Buffer.from(DATA);
  const b = Buffer.alloc(SECTORS * 512);
  for (let i = 0; i < b.length; i += 4) b.writeUInt32LE((Math.imul(i, 2654435761) ^ 0x5bd1e995) >>> 0, i);
  DATA = b;
  return Buffer.from(b);
}

export function bench(options = {}, storage = simStorage()) {
  const sim = new AtaSim({ sectors: SECTORS, sanitizeSteps: 2, ...options });
  const data = userData();
  // A locked or failed drive refuses writes, so the data goes in by way of an unlocked twin state.
  if (sim.write(0, data).ok !== true) throw new Error('fixture: the drive must start readable');
  const host = { offline: false };
  const clock = { ms: 0 };
  const io = createSimIo({ sim, storage, host, clock });
  return { sim, storage, host, clock, io, data };
}

// Gives the drive a password this app does not know about, as another system would.
export function setForeignPassword(sim, password = 'their pass', { level = 'high', master = null } = {}) {
  const run = (name, block) => sim.execute(buildAtaWrite(name), block);
  if (master) run('security-set-password', buildAtaWriteBlock('security-set-password', master, { identifier: 'master', entered: true }));
  run('security-set-password', buildAtaWriteBlock('security-set-password', password, { level, entered: true }));
}

// Replaces some calls of a drive interface. Each override gets the real call first.
export function wrap(io, overrides) {
  const out = { ...io };
  for (const [name, fn] of Object.entries(overrides)) out[name] = (...args) => fn(io[name].bind(io), ...args);
  return out;
}

// Records every call of the interface as "name" or "send:definition".
export function record(io, log = []) {
  const out = {};
  for (const [key, fn] of Object.entries(io)) {
    out[key] = ['limits', 'now', 'passwordFile'].includes(key) ? fn : (...args) => { log.push(key === 'send' ? `send:${args[0]}` : key); return fn(...args); };
  }
  return { io: out, log };
}

export const sent = (log, name) => log.filter((c) => c === `send:${name}`).length;

export const OK = Object.freeze({ issued: true, ioctlOk: true, returnComplete: true, status: 0x50, error: 0 });
export const ABORT = Object.freeze({ issued: true, ioctlOk: true, returnComplete: true, status: 0x51, error: 0x04 });
export const NOT_SENT = Object.freeze({ issued: false, ioctlOk: false, returnComplete: false, status: null, error: null });
export const LOST = Object.freeze({ issued: true, ioctlOk: false, returnComplete: false, status: null, error: null });

export const allPasswords = (storage) => [...new Set([...storage.shown.map((s) => s.password), ...[...storage.passwords.values()].filter((p) => !p.torn).map((p) => p.password)])];
