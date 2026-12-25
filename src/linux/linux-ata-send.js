// The only SATA erase commands Flash Eraser can send on Linux, and the call that sends them. Every CDB is SAT ATA
// PASS-THROUGH (16) with CK_COND set. The list is checked on the finished SG_IO header, right before the ioctl;
// anything else is refused there. Opens nothing: the caller owns the descriptor and gives the ioctl function.
import { ATA_WRITE_NAMES, buildAtaWrite, ataWriteCdb } from '../ata/ata-erase-commands.js';
import { sanitizeStatusCdb } from '../ata/ata-sanitize-status.js';
import { classifyAtaResult, observationFromSgIo } from '../ata/ata-status.js';
import { sgIo, SG_DXFER } from './linux-sgio.js';
import { buildAtaPassThrough16, PROTOCOL } from '../ata/sat-ata16.js';
import { decodeLinuxAtaSense } from './linux-ata-sense.js';

const row = (cdb, direction, dataLength, lba48 = false) => Object.freeze({ cdb, direction, dataLength, lba48 });
const dataIn = (command, feature, lba) => buildAtaPassThrough16({ command, feature, count: 1, lba, lba48: false, device: 0x40, protocol: PROTOCOL.PIO_IN, ckCond: true });

// The control mode page's D_SENSE bit makes the kernel's SCSI layer report failed commands in descriptor format
// too (libata ata_mselect_control_spg0). It is a setting of the kernel's device, not of the drive.
export const MODE_PAGE_BYTES = 12;
const MODE_SENSE_BYTES = 4 + MODE_PAGE_BYTES;

export const ATA_CALLS = Object.freeze({
  ...Object.fromEntries(ATA_WRITE_NAMES.map((name) => {
    const d = buildAtaWrite(name);
    return [name, row(ataWriteCdb(name), d.dataLength ? 'to-dev' : 'none', d.dataLength, d.lba48)];
  })),
  identify: row(dataIn(0xec, 0, 0n), 'from-dev', 512),
  'smart-data': row(dataIn(0xb0, 0xd0, 0xc24f00n), 'from-dev', 512),
  'sanitize-status': row(sanitizeStatusCdb(), 'none', 0, true),
  'sense-format-read': row(Buffer.from([0x1a, 0x08, 0x0a, 0x00, MODE_SENSE_BYTES, 0x00]), 'from-dev', MODE_SENSE_BYTES),
  'sense-format-write': row(Buffer.from([0x15, 0x10, 0x00, 0x00, MODE_SENSE_BYTES, 0x00]), 'to-dev', MODE_SENSE_BYTES),
});

const ALLOWED = new Map(Object.values(ATA_CALLS).map((c) => [c.cdb.toString('hex'), c]));

// Throws unless the header about to reach the kernel is one of the rows above, with its direction and length.
export function assertAllowed(hdr) {
  const cdb = Buffer.from(hdr.cmdp ?? []);
  const c = ALLOWED.get(cdb.toString('hex'));
  if (!c || hdr.cmd_len !== cdb.length || hdr.dxfer_direction !== SG_DXFER[c.direction] || hdr.dxfer_len !== c.dataLength) {
    throw new RangeError('refused: not an allowed command');
  }
  // MODE SELECT writes only the control mode page.
  if (cdb[0] === 0x15 && !(hdr.dxferp.subarray(0, 4).every((x) => x === 0) && hdr.dxferp[4] === 0x0a && hdr.dxferp[5] === 0x0a)) {
    throw new RangeError('refused: not the control mode page');
  }
}

export const NOT_SENT = Object.freeze({ issued: false, ioctlOk: false, returnComplete: false, status: null, error: null });
export const LOST = Object.freeze({ issued: true, ioctlOk: false, returnComplete: false, status: null, error: null });

function one({ fd, call, ioctl, mark }) {
  const spec = ATA_CALLS[call.name];
  if (!spec) return NOT_SENT;
  let issued = false, sentData = null, r;
  const guarded = (f, request, hdr) => {
    assertAllowed(hdr);
    sentData = spec.direction === 'to-dev' ? hdr.dxferp : null;
    issued = true;
    mark();
    return ioctl(f, request, hdr);
  };
  try {
    r = sgIo({ fd, cdb: spec.cdb, direction: spec.direction, dataLength: spec.dataLength, dataOut: call.block ?? null, timeoutMs: call.timeoutMs, ioctl: guarded });
  } catch (e) {
    // errno only: the text of a failure is never built from what was sent.
    return { ...(issued ? LOST : NOT_SENT), errno: e?.errno ?? null };
  } finally {
    sentData?.fill(0);
  }
  const complete = spec.direction === 'from-dev' ? r.residValid && r.data.length === spec.dataLength : r.resid === 0;
  // The mode page calls are SCSI commands: there are no ATA registers to read.
  if (spec.cdb[0] !== 0x85) return { good: r.hostStatus === 0 && r.status === 0 && complete, data: r.data };
  const regs = r.status === 0x02 || r.status === 0x00 ? decodeLinuxAtaSense(r.senseBytes, { lba48: spec.lba48 }) : null;
  const o = observationFromSgIo({ issued: true, hostStatus: r.hostStatus, driverStatus: r.driverStatus, registers: regs });
  return {
    ...o, returnComplete: o.returnComplete && complete,
    ...(spec.direction === 'from-dev' ? { data: r.data } : {}),
    ...(call.name === 'sanitize-status' ? { cur: regs?.cur ?? null, prev: regs?.prev ?? null } : {}),
  };
}

// Sends the calls in order on one descriptor with nothing between them. A call marked afterClean goes out only when
// the one before it ended cleanly; its place is null otherwise. mark(n) is told right before the n-th ioctl.
// call: { name, block?, timeoutMs, afterClean? }. The blocks are overwritten with zeros afterwards.
export function runAtaCalls({ fd, calls, ioctl, mark = () => {} }) {
  const out = [];
  try {
    for (let i = 0; i < calls.length; i++) {
      if (calls[i].afterClean && classifyAtaResult(out[i - 1]).state !== 'sent') { out.push(null); continue; }
      out.push(one({ fd, call: calls[i], ioctl, mark: () => mark(i + 1) }));
    }
  } finally {
    for (const c of calls) c.block?.fill(0);
  }
  return out;
}
