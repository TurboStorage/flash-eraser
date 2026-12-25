// SAT ATA PASS-THROUGH (16) CDB builder and the ATA Status Return parser for Linux SG_IO.
// Pure JS: builds bytes and parses bytes, opens nothing.
//
// Facts used (no text copied): the 16-byte CDB map and the protocol values 3 non-data, 4 PIO data-in,
// 5 PIO data-out, and the ATA Status Return descriptor 09h, from smartmontools scsiata.cpp (GPL-2.0-or-later,
// facts only). Sense format: SPC descriptor format (response code 72h/73h), header 8 bytes.
// ATA register clauses (SMART RETURN STATUS 7.44.3, CHECK POWER MODE E5h) are ACS-4 r14 draft clause numbers
// from design section 1.2; the clause numbers are not re-checked against ACS-5 in this file.
//
// Trust rules: the STATUS byte decides, never the sense key alone. Unknown is kept raw.

export const SAT_ATA_PASS_THROUGH_16 = 0x85;
export const PROTOCOL = Object.freeze({ NON_DATA: 3, PIO_IN: 4, PIO_OUT: 5 });

// Builds the 16-byte CDB. CK_COND (byte 2 bit 5) asks the translator for the ATA Status Return in sense.
// Data protocols use COUNT as the transfer length in 512-byte blocks (T_LENGTH 2, BYTE_BLOCK 1).
export function buildAtaPassThrough16(opts) {
  if (!opts || typeof opts !== 'object') throw new RangeError('ATA PASS-THROUGH options must be an object');
  const { command, feature = 0, count = 0, lba = 0n, lba48 = false, device = 0x40, protocol, ckCond = false } = opts;
  if (!Number.isInteger(command) || command < 0 || command > 0xff) throw new RangeError('ATA command must be a byte');
  if (![PROTOCOL.NON_DATA, PROTOCOL.PIO_IN, PROTOCOL.PIO_OUT].includes(protocol)) throw new RangeError(`Unsupported SAT protocol ${String(protocol)}`);
  if (!Number.isInteger(feature) || feature < 0 || feature > 0xffff) throw new RangeError('feature is 16-bit');
  if (!Number.isInteger(count) || count < 0 || count > 0xffff) throw new RangeError('count is 16-bit');
  const lbaBig = BigInt(lba);
  if (lbaBig < 0n || lbaBig >= 1n << 48n) throw new RangeError('LBA is 48-bit');
  const dataProtocol = protocol !== PROTOCOL.NON_DATA;
  const tDir = protocol === PROTOCOL.PIO_IN ? 1 : 0;
  const byteBlock = dataProtocol ? 1 : 0;
  const tLength = dataProtocol ? 2 : 0;

  const cdb = Buffer.alloc(16, 0);
  cdb[0] = SAT_ATA_PASS_THROUGH_16;
  cdb[1] = ((protocol & 0x0f) << 1) | (lba48 ? 1 : 0);          // MULTIPLE_COUNT 7:5 = 0, PROTOCOL 4:1, EXTEND 0
  cdb[2] = ((ckCond ? 1 : 0) << 5) | (tDir << 3) | (byteBlock << 2) | tLength; // OFF_LINE 0, CK_COND 5, T_TYPE 0, T_DIR 3, BYTE_BLOCK 2, T_LENGTH 1:0
  cdb[3] = (feature >>> 8) & 0xff;
  cdb[4] = feature & 0xff;
  cdb[5] = (count >>> 8) & 0xff;
  cdb[6] = count & 0xff;
  cdb[7] = Number((lbaBig >> 24n) & 0xffn);
  cdb[8] = Number(lbaBig & 0xffn);
  cdb[9] = Number((lbaBig >> 32n) & 0xffn);
  cdb[10] = Number((lbaBig >> 8n) & 0xffn);
  cdb[11] = Number((lbaBig >> 40n) & 0xffn);
  cdb[12] = Number((lbaBig >> 16n) & 0xffn);
  cdb[13] = device & 0xff;
  cdb[14] = command;
  cdb[15] = 0;
  return cdb;
}

// Status reads only: each one is non-data and asks for the registers back (CK_COND). No data-out, no
// security, sanitize or erase name is here, and the allowlist is frozen. SMART return signature LBA 23:8 = C24Fh.
export const STATUS_READS = Object.freeze({
  'smart-return-status': Object.freeze({ command: 0xb0, feature: 0xda, count: 0, lba: 0xc24f00n, lba48: false, device: 0x40, protocol: PROTOCOL.NON_DATA, ckCond: true }),
  'check-power-mode': Object.freeze({ command: 0xe5, feature: 0, count: 0, lba: 0n, lba48: false, device: 0x40, protocol: PROTOCOL.NON_DATA, ckCond: true }),
});
Object.freeze(STATUS_READS);
export const STATUS_READ_NAMES = Object.freeze(Object.keys(STATUS_READS));

export function buildStatusReadCdb(name) {
  if (typeof name !== 'string' || !Object.hasOwn(STATUS_READS, name)) throw new RangeError(`Unknown or disallowed ATA status read: ${String(name)}`);
  return buildAtaPassThrough16(STATUS_READS[name]);
}

// ---- Status Return parser --------------------------------------------------------------------------

const DESCRIPTOR_ATA_STATUS = 0x09;
const DESCRIPTOR_MIN_ADDITIONAL = 0x0c;   // ATA Status Return descriptor additional length
const SENSE_HEADER = 8;

function fail(reason, extra = {}) {
  return { ok: false, reason, senseKey: null, asc: null, ascq: null, registers: null, descriptorHex: null, ...extra };
}

function bytesOf(sense) {
  if (Buffer.isBuffer(sense)) return sense;
  if (sense instanceof Uint8Array) return Buffer.from(sense.buffer, sense.byteOffset, sense.byteLength);
  return null;
}

// Parses descriptor-format sense and returns the ATA registers from descriptor 09h. Never throws.
// ok:false always comes with a reason; registers are null unless the 09h descriptor was complete.
export function parseAtaStatusReturn(sense) {
  try {
    const b = bytesOf(sense);
    if (!b) return fail('no-sense');
    if (b.length < SENSE_HEADER) return fail('short-sense');
    const code = b[0] & 0x7f;
    if (code === 0x70 || code === 0x71) return fail('fixed-format-sense');
    if (code !== 0x72 && code !== 0x73) return fail('unknown-sense-format');
    const head = { senseKey: b[1] & 0x0f, asc: b[2], ascq: b[3] };
    const addLen = b[7];
    const end = Math.min(SENSE_HEADER + addLen, b.length);
    let pos = SENSE_HEADER;
    while (pos + 2 <= end) {
      const type = b[pos];
      const len = b[pos + 1];
      const next = pos + 2 + len;
      if (next > end) return fail('descriptor-overrun', head);
      if (type === DESCRIPTOR_ATA_STATUS) {
        if (len < DESCRIPTOR_MIN_ADDITIONAL) return fail('descriptor-too-short', { ...head, descriptorHex: b.subarray(pos, next).toString('hex') });
        return ok09(b.subarray(pos, next), head);
      }
      pos = next;
    }
    return fail('no-ata-status-descriptor', head);
  } catch {
    return fail('internal-parse-error');
  }
}

// Descriptor bytes (offsets from the descriptor's first byte): 2 EXTEND, 3 ERROR, 4/5 COUNT 15:8/7:0,
// 6/7 LBA 31:24/7:0, 8/9 LBA 39:32/15:8, 10/11 LBA 47:40/23:16, 12 DEVICE, 13 STATUS.
function ok09(d, head) {
  const extend = (d[2] & 0x01) === 1;
  const error = d[3];
  const device = d[12];
  const status = d[13];
  let count; let lba;
  if (extend) {
    count = (d[4] << 8) | d[5];
    lba = (BigInt(d[10]) << 40n) | (BigInt(d[8]) << 32n) | (BigInt(d[6]) << 24n) | (BigInt(d[11]) << 16n) | (BigInt(d[9]) << 8n) | BigInt(d[7]);
  } else {
    count = d[5];
    lba = (BigInt(d[11]) << 16n) | (BigInt(d[9]) << 8n) | BigInt(d[7]);
  }
  return {
    ok: true, reason: null, ...head,
    registers: Object.freeze({ error, status, device, count, lba, extend }),
    descriptorHex: d.toString('hex'),
  };
}

// STATUS byte bits (ATA): ERR 0, DRQ 3, DF 5, DRDY 6, BSY 7.
export function ataStatusFlags(status) {
  const s = status & 0xff;
  return { bsy: (s & 0x80) !== 0, drdy: (s & 0x40) !== 0, df: (s & 0x20) !== 0, drq: (s & 0x08) !== 0, err: (s & 0x01) !== 0 };
}
