// SANITIZE STATUS EXT (B4h, feature 0000h, count bit 0 clear, 48-bit, non-data) and the strict decode of the
// registers it returns. Pure: builds bytes and parses bytes. Only the Windows and Linux executors and the status
// command import this file; the read modules and the write definitions do not (ata-erase-isolation.test.js).
//
// Reading the registers: Current holds the low bytes (Count 7:0 at [1], LBA 15:0 at [2] and [3]); Previous holds
// the high-order bytes (Count 15:8 at [1]). Count bits 15 (completed without error), 14 (in progress), 13
// (frozen), 12 (antifreeze) are in the high-order count byte, so a return without Previous is not readable.
// Sources: ACS-4 r14 draft 7.32.7 (Table 93 inputs, Table 323 outputs, 7.32.7.5 abort), 4.19.7 and 4.19.10.6.
import { buildAtaPassThrough16, PROTOCOL } from './sat-ata16.js';

export const SANITIZE_STATUS = Object.freeze({ command: 0xb4, feature: 0x0000, count: 0, lba: 0n, lba48: true, device: 0x40 });
const DEVICE_LBA = 0x40;

const isByte = (v) => Number.isInteger(v) && v >= 0 && v <= 255;
const byteArray = (a, n) => Array.isArray(a) || ArrayBuffer.isView(a) ? a.length === n && Array.from(a).every(isByte) : false;

// The 8-byte Current and Previous task files for the status read. Both are zero except the command and device.
export function sanitizeStatusRegs() {
  return Object.freeze({
    cur: Object.freeze([0x00, 0x00, 0x00, 0x00, 0x00, DEVICE_LBA, SANITIZE_STATUS.command, 0x00]),
    prev: Object.freeze([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
  });
}

// The SAT ATA PASS-THROUGH (16) CDB with CK_COND set, so the registers come back in the status return.
export function sanitizeStatusCdb() {
  return buildAtaPassThrough16({ ...SANITIZE_STATUS, protocol: PROTOCOL.NON_DATA, ckCond: true });
}

// Decodes the returned registers. Returns { readable: true, completedOk, inProgress, frozen, antifreeze, progress }
// or { readable: false, reason }. A missing high-order count byte or a count bit 0 set is "not readable". progress
// is null when it does not fit the in-progress bit (idle reads FFFFh, a running sanitize reads less).
export function decodeSanitizeStatus(regs) {
  const no = (reason) => Object.freeze({ readable: false, reason });
  if (!regs || typeof regs !== 'object') return no('no registers returned');
  if (!byteArray(regs.cur, 8)) return no('the low (Current) registers are missing or incomplete');
  if (!byteArray(regs.prev, 8)) return no('the high-order (Previous) registers are missing: the count bits 15:12 cannot be read');
  const countLow = regs.cur[1], countHigh = regs.prev[1];
  const count = (countHigh << 8) | countLow;
  if (count & 0x0001) return no('count bit 0 is set: the CLEAR SANITIZE OPERATION FAILED bit is never sent');
  const lba = regs.cur[2] | (regs.cur[3] << 8);
  const inProgress = (count & 0x4000) !== 0;
  // The bit decides whether a sanitize runs. A progress value that does not fit the bit is an unknown progress.
  const progress = inProgress === (lba !== 0xffff) ? lba : null;
  return Object.freeze({
    readable: true,
    completedOk: (count & 0x8000) !== 0,
    inProgress,
    frozen: (count & 0x2000) !== 0,
    antifreeze: (count & 0x1000) !== 0,
    progress,
  });
}
