// The ATA registers of one SG_IO ATA PASS-THROUGH (16) answer, from its sense data: descriptor format (the ATA Status
// Return descriptor 09h) or fixed format. Pure. Anything missing, cut short or belonging to another command is null.
//
// libata (drivers/ata/libata-scsi.c, ata_scsi_set_passthru_sense_fields, v6.12 and later) writes fixed format as
// SAT does: VALID bit, bytes 3..6 ERROR, STATUS, DEVICE, COUNT 7:0; byte 8 EXTEND (80h), "COUNT 15:8 not zero"
// (40h), "LBA upper not zero" (20h); bytes 9..11 LBA 7:0, 15:8, 23:16. v6.1 and v6.8 write them at other offsets
// and leave VALID clear, so their fixed format is null here.
import { parseAtaStatusReturn } from '../ata/sat-ata16.js';

const byte = (v) => Number(v & 0xffn);

// Returns { status, error, cur, prev } with the task file layout of the Windows calls, or null. prev is null when
// the high-order bytes cannot be known. lba48 is the command's own: an answer with another EXTEND bit is not its.
export function decodeLinuxAtaSense(sense, { lba48 }) {
  if (!Buffer.isBuffer(sense) || sense.length < 8) return null;
  const code = sense[0] & 0x7f;
  if (code === 0x72 || code === 0x73) {
    const r = parseAtaStatusReturn(sense);
    if (!r.ok || r.registers.extend !== lba48) return null;
    const { error, status, device, count, lba } = r.registers;
    const cur = [error, count & 0xff, byte(lba), byte(lba >> 8n), byte(lba >> 16n), device, status, 0];
    const prev = [0, count >> 8, byte(lba >> 24n), byte(lba >> 32n), byte(lba >> 40n), 0, 0, 0];
    return { status, error, cur, prev };
  }
  if (code !== 0x70 || (sense[0] & 0x80) === 0 || sense.length < 12 || sense[7] < 4) return null;
  const flags = sense[8];
  if (((flags & 0x80) !== 0) !== lba48) return null;
  const [error, status, device, count] = sense.subarray(3, 7);
  const cur = [error, count, sense[9], sense[10], sense[11], device, status, 0];
  // The count bits 15:12 carry the sanitize flags; the upper LBA bytes are not read from a status answer.
  const prev = (flags & 0x40) !== 0 ? null : [0, 0, 0, 0, 0, 0, 0, 0];
  return { status, error, cur, prev };
}
