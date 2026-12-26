// The drive interface of ata-erase-flow.js on Linux: SG_IO ATA PASS-THROUGH (16) for the commands, the block device
// for the test blocks, and the job folder (linux-ata-store.js). It makes no decision about an erase.
//
// The hold is O_EXCL on the whole disk (erase-exec.js holdExclusive): the kernel refuses a mount, md, dm or pool claim
// while it is open. Commands go through a second, non-exclusive descriptor, which does not break it.
import { open as fsOpen } from 'node:fs/promises';
import { constants } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { holdExclusive } from '../erase/erase-exec.js';
import { otherUsers } from './linux-other-users.js';
import { LOST, NOT_SENT, MODE_PAGE_BYTES } from './linux-ata-send.js';
import { sendInWorker } from './linux-ata-spawn.js';
import { decodeSanitizeStatus } from '../ata/ata-sanitize-status.js';

const run = promisify(execFile);
// A drive that states no erase time, or only "more than 508 minutes", gets the longest limit SG_IO takes (49 days; the
// kernel holds it to weeks at least), so that the kernel does not cut off an erase that is still running.
export const LIMITS = Object.freeze({ maxSeconds: 4_294_967, unknownSeconds: 4_294_967 });
const SHORT_MS = 30_000;
const SANITIZE_START_MS = 60_000;
const MARKER = Buffer.from('FLASH-ERASER-MARKER ');

// sg_io_hdr.timeout is an unsigned 32-bit count of milliseconds.
export function timeoutMs(seconds) {
  const ms = seconds * 1000;
  if (!Number.isInteger(ms) || ms < 1 || ms > 0xffff_ffff) throw new RangeError('the time limit does not fit SG_IO');
  return ms;
}

const flushCache = (devicePath) => run('blockdev', ['--flushbufs', devicePath], { timeout: 60_000 });

export function createLinuxAtaIo({
  devicePath, store, showPassword, onStage = () => {},
  send = sendInWorker, openFile = fsOpen, others = openFile === fsOpen ? otherUsers : () => [], flush = flushCache,
  now = () => Date.now(), wait = (ms) => new Promise((r) => setTimeout(r, ms)),
}) {
  let drive = null;       // non-exclusive descriptor the commands go through
  let held = null;        // the O_EXCL handle
  let hold = null;
  let stale = true;       // the page cache may not be what the drive holds
  let erasing = false;
  let senseBefore = null; // the mode page to put back
  let changed = false;    // a command that changes the drive was handed to send

  const call = async (calls) => send({ fd: drive.fd, calls });
  const single = async (name, ms, block = null) => (await call([{ name, block, timeoutMs: ms }]))[0];
  const bytes = () => held ?? drive;

  const io = {
    async open({ readOnly = false } = {}) { drive = await openFile(devicePath, readOnly ? constants.O_RDONLY : constants.O_RDWR); },

    // Takes the hold. Idempotent. Throws when anything has the disk.
    async takeOffline() {
      if (held) return;
      let handle = null;
      const got = await holdExclusive([devicePath], { openFile: async (p, flags) => (handle = await openFile(p, flags | constants.O_RDWR)), others });
      if (!got.ok) throw new Error(`${devicePath} cannot be held exclusively: ${got.reason}`);
      const [a, b] = [await handle.stat(), await drive.stat()];
      if (a.rdev !== b.rdev) { await got.release(); throw new Error(`${devicePath} is not the same device any more`); }
      held = handle;
      hold = got;
      stale = true;
      onStage('lock');
    },
    async bringOnline() {
      if (!hold) return;
      await hold.release();
      held = null;
      hold = null;
    },
    held: () => held !== null,
    // The hold lasts no longer than this process, so no disk is left offline for a later run to find.
    diskOffline: async () => false,
    mayHaveChanged: () => changed,

    // Failed commands in descriptor format on every kernel: without it v6.1 and v6.8 give no readable registers after
    // an abort. A device that refuses the mode page stays as it is.
    async useDescriptorSense() {
      const r = await single('sense-format-read', SHORT_MS);
      if (!r?.good || r.data.length !== 4 + MODE_PAGE_BYTES || r.data[3] !== 0) return false;
      const page = r.data.subarray(4);
      if ((page[0] & 0x3f) !== 0x0a || page[1] !== 0x0a || (page[2] & 0x04) !== 0) return false;
      // Own memory, not a slice of Node's shared pool: the whole pool would go to the worker with it.
      const block = Buffer.alloc(4 + MODE_PAGE_BYTES);
      page.copy(block, 4);
      block[4] &= 0x3f;
      const before = Buffer.alloc(block.length);
      block.copy(before);
      block[6] |= 0x04;
      const w = await single('sense-format-write', SHORT_MS, block);
      if (w?.good) senseBefore = before;
      return w?.good === true;
    },

    async close() {
      try { if (senseBefore && drive) await single('sense-format-write', SHORT_MS, senseBefore); } finally {
        senseBefore = null;
        try { await io.bringOnline(); } finally {
          await drive?.close();
          drive = null;
        }
      }
    },

    async identify() { return single('identify', SHORT_MS); },
    async smartData() { return single('smart-data', SHORT_MS); },
    // A sanitize goes on inside the drive, so what was cached before this reading may no longer hold.
    async sanitizeStatus() {
      stale = true;
      const r = await single('sanitize-status', SHORT_MS);
      if (erasing && r.cur && r.prev) {
        const state = decodeSanitizeStatus({ cur: r.cur, prev: r.prev });
        if (state.readable && state.inProgress && state.progress !== null) onStage('erase', { percent: Math.floor((state.progress * 100) / 0x10000) });
      }
      return { ...r, cur: r.cur ?? null, prev: r.prev ?? null };
    },
    async send(name, block, limitSeconds) {
      if (!held) return NOT_SENT;
      const sanitize = name.startsWith('sanitize-');
      if (sanitize) { erasing = true; onStage('erase'); } else onStage('password');
      stale = true;
      let ms;
      try { ms = sanitize ? SANITIZE_START_MS : timeoutMs(limitSeconds); } catch { return NOT_SENT; }
      // No password is set whose file the user could not find after a restart. Once one is set, the commands that
      // use or remove it are never held back for this.
      if (name === 'security-set-password' && store.movedAway()) return NOT_SENT;
      changed = true;
      return (await single(name, ms, block)) ?? LOST;
    },
    async prepareThenErase(name, block, limitSeconds) {
      let ms;
      try { ms = timeoutMs(limitSeconds); } catch { return { prepare: NOT_SENT, unit: null }; }
      if (!held) return { prepare: NOT_SENT, unit: null };
      erasing = true;
      stale = true;
      onStage('erase');
      changed = true;
      const [prepare, unit] = await call([
        { name: 'security-erase-prepare', timeoutMs: SHORT_MS },
        { name, block, timeoutMs: ms, afterClean: true },
      ]);
      return { prepare, unit: unit ?? null };
    },

    // Always from the drive: the kernel's cached copy of a block is dropped first whenever it may be old.
    async readBlocks(offset, length) {
      const h = bytes();
      if (erasing) onStage('verify');
      if (stale) { await flush(devicePath); stale = false; }
      const out = Buffer.alloc(length);
      let at = 0;
      while (at < length) {
        const { bytesRead } = await h.read(out, at, length - at, offset + at);
        if (bytesRead === 0) throw new Error(`short read at ${offset}`);
        at += bytesRead;
      }
      return out;
    },
    async writeBlocks(offset, buffer) {
      if (!held) throw new Error('the disk is not held');
      onStage(buffer.subarray(0, MARKER.length).equals(MARKER) ? 'mark' : 'restore');
      stale = true;
      let at = 0;
      while (at < buffer.length) {
        const { bytesWritten } = await held.write(buffer, at, buffer.length - at, offset + at);
        if (bytesWritten === 0) throw new Error(`short write at ${offset}`);
        at += bytesWritten;
      }
      await held.sync();
    },

    async savePassword(entry, secret) { onStage('password'); await store.savePassword(entry, secret); },
    findPasswords: (serial) => store.findPasswords(serial),
    deletePassword: (jobId) => store.deletePassword(jobId),
    passwordFile: (jobId) => store.passwordFile(jobId),
    showPassword,
    saveOriginals: (key, blocks) => store.saveOriginals(key, blocks),
    readOriginals: (key) => store.readOriginals(key),
    deleteOriginals: (key) => store.deleteOriginals(key),
    writeRecord: (record) => store.writeRecord(record),
    listRecords: (serial) => store.listRecords(serial),
    limits: () => ({ ...LIMITS, holdEndsWithRun: true }),
    now,
    wait,
  };
  return io;
}
