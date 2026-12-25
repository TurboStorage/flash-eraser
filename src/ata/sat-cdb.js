// SAT ATA PASS-THROUGH (16) CDB builder (opcode 85h), cut down:
// The status-return parser is left out because the read side never asks for register returns.
// Byte map as in SAT-5 ATA PASS-THROUGH (16). Pure JS: builds bytes, opens nothing.
// The CK_COND builder, protocols 3/4/5 and the ATA Status Return parser are in sat-ata16.js.
import { buildAtaRead } from './ata-commands.js';

export const SAT_ATA_PASS_THROUGH_16 = 0x85;

// cmd: an object from buildAtaRead() (or a test fixture with the same fields).
// Protocol 4 = PIO data-in, 3 = non-data. EXTEND = 48-bit command. T_LENGTH 2 = length in COUNT.
export function buildSatAta16Cdb(cmd) {
  if (!cmd || typeof cmd !== 'object' || !Number.isInteger(cmd.command)) throw new RangeError('ATA command required');
  if (cmd.direction !== 'in' && cmd.direction !== 'none') throw new RangeError('only data-in or non-data reads are built here');
  const cdb = Buffer.alloc(16, 0);
  const dataIn = cmd.direction === 'in';
  const protocol = dataIn ? 4 : 3;
  const extend = cmd.lba48 ? 1 : 0;
  const tDir = dataIn ? 1 : 0;
  const byteBlock = dataIn ? 1 : 0;
  const tLength = dataIn ? 2 : 0;
  const feature = (cmd.feature ?? 0) >>> 0;
  const count = (cmd.count ?? 0) >>> 0;
  const lba = BigInt(cmd.lba ?? 0n);
  if (feature > 0xffff || count > 0xffff) throw new RangeError('feature and count are 16-bit');
  if (lba < 0n || lba >= 1n << 48n) throw new RangeError('LBA is 48-bit');

  cdb[0] = SAT_ATA_PASS_THROUGH_16;                          // OPERATION CODE
  cdb[1] = ((protocol & 0x0f) << 1) | extend;               // MULTIPLE_COUNT 7:5 = 0, PROTOCOL 4:1, EXTEND 0
  cdb[2] = (0 << 6) | (0 << 5) | (tDir << 3) | (byteBlock << 2) | tLength; // OFF_LINE, CK_COND 0, T_TYPE 0, T_DIR, BYTE_BLOCK, T_LENGTH
  cdb[3] = (feature >>> 8) & 0xff;                          // FEATURES 15:8
  cdb[4] = feature & 0xff;                                  // FEATURES 7:0
  cdb[5] = (count >>> 8) & 0xff;                            // COUNT 15:8
  cdb[6] = count & 0xff;                                    // COUNT 7:0
  cdb[7] = Number((lba >> 24n) & 0xffn);                    // LBA 31:24
  cdb[8] = Number(lba & 0xffn);                             // LBA 7:0
  cdb[9] = Number((lba >> 32n) & 0xffn);                    // LBA 39:32
  cdb[10] = Number((lba >> 8n) & 0xffn);                    // LBA 15:8
  cdb[11] = Number((lba >> 40n) & 0xffn);                   // LBA 47:40
  cdb[12] = Number((lba >> 16n) & 0xffn);                   // LBA 23:16
  cdb[13] = (cmd.device ?? 0x40) & 0xff;                    // DEVICE (40h = LBA mode)
  cdb[14] = cmd.command & 0xff;                             // COMMAND
  cdb[15] = 0;                                              // CONTROL
  return cdb;
}

// Convenience for the reader: a named, allowlisted read to its CDB. Throws for anything else.
export function satReadCdb(name, options) {
  const command = buildAtaRead(name, options);
  return { command, cdb: buildSatAta16Cdb(command) };
}
