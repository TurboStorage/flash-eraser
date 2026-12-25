// Hidden-area reads that feed hiddenAreaOf (ata.js): native max (accessible max configuration, or
// the legacy host protected area read) and the DCO factory max. Read only. Pure decoders plus one orchestrator that
// takes injected readers, so no device is opened here.
//
// Rules: every gate is a drive-reported bit that must be valid (null = not reported = not checked, never "none");
// a failed or refused reply is "not checked" with its reason; "checked: 0" is only returned when every side was
// settled. Native and DCO values are LBA maxima (inclusive); counts are max LBA + 1, which is what hiddenAreaOf takes.
//
// Spec facts: GET NATIVE MAX ADDRESS EXT 78h/0000h (ACS-4 r14 7.2.2, Tables 28 and 322: LBA = maximum LBA).
// READ NATIVE MAX ADDRESS EXT 27h and READ NATIVE MAX ADDRESS F8h and DCO IDENTIFY B1h/C2h are not defined by
// clause in ACS-4 r14; their output layout is from hdparm 9.65 (hdparm.c do_get_native_max_sectors; identify.c
// dco_identify_print; hdparm.c dco_verify_checksum). Design open items 1.2 and 8.
import { buildAtaRead } from './ata-commands.js';
import { hiddenAreaOf } from './ata.js';

const REG_ERR = 0x01, REG_DF = 0x20, REG_DRQ = 0x08;
const TWO24 = 1n << 24n;
const hex = (b) => Buffer.from(b).toString('hex');

// Output task files of a register-return read. cur = CurrentTaskFile (error, count, LBA 7:0, 15:8, 23:16, device,
// status). prev = PreviousTaskFile, which carries the HOB bytes for 48-bit commands (LBA 31:24, 39:32, 47:40 in its
// LBA-low/mid/high positions). Returns the maximum LBA (BigInt) and keeps the raw bytes.
export function decodeNativeMaxRegs(name, regs) {
  const spec = buildAtaRead(name); // refuses any name outside the allowlist
  if (!spec.regs) throw new RangeError(`${name} is not a register-return read`);
  const cur = regs?.cur, prev = regs?.prev;
  if (!Buffer.isBuffer(cur) || cur.length !== 8 || !Buffer.isBuffer(prev) || prev.length !== 8) throw new RangeError('register block must be 8 + 8 bytes');
  const status = cur[6], err = cur[0];
  if (status & (REG_ERR | REG_DF | REG_DRQ)) throw new Error(`ATA status 0x${status.toString(16).padStart(2, '0')} error 0x${err.toString(16).padStart(2, '0')}`);
  const lo = BigInt(cur[2]) | (BigInt(cur[3]) << 8n) | (BigInt(cur[4]) << 16n);
  const raw = { cur: hex(cur), prev: hex(prev) };
  if (spec.lba48) {
    const hob = BigInt(prev[2]) | (BigInt(prev[3]) << 8n) | (BigInt(prev[4]) << 16n);
    return { maxLba: lo | (hob << 24n), hob24: hob, raw };
  }
  // 28-bit F8h: bits 27:24 come from the DEVICE register bits 3:0 of the current task file, as hdparm 9.65
  // do_get_native_max_sectors does ((r.lob.dev & 0x0f) << 24). The HOB LBA-low register is not read (there is no
  // HOB for a 28-bit command). Bit 6 (LBA mode) and the other device bits are masked out.
  const top = BigInt(cur[5] & 0x0f);
  return { maxLba: lo | (top << 24n), hob24: top, raw };
}

// DCO IDENTIFY (512 bytes, data-in). hdparm dco_verify_checksum: the 8-bit sum of bytes 0-309, the Intel word-208
// addition when word 208 is non-zero, byte 510, and byte 511 is 0 mod 256. Revision (word 0) must be 1 or 2; other
// values are refused (hdparm prints them as unknown). Max LBA = words 3-5 (hdparm dco_identify_print: "Real max sectors" = +1).
export function decodeDcoIdentify(raw) {
  if (!Buffer.isBuffer(raw) || raw.length !== 512) throw new RangeError('DCO IDENTIFY must be 512 bytes');
  let sum = 0;
  for (let i = 0; i < 310; i++) sum += raw[i];
  if (raw.readUInt16LE(416) !== 0) sum += raw[416] + raw[417];
  sum += raw[510] + raw[511];
  if ((sum & 0xff) !== 0) throw new Error('DCO IDENTIFY checksum bad');
  const revision = raw.readUInt16LE(0);
  if (revision !== 1 && revision !== 2) throw new Error(`DCO revision 0x${revision.toString(16).padStart(4, '0')} not known`);
  const maxLba = BigInt(raw.readUInt32LE(6)) + (BigInt(raw.readUInt16LE(10)) << 32n);
  return { revision, maxLba };
}

// Which native read to send, from the gates (AMA first, then HPA). Null gates are "not checked".
export function nativeReadFor({ amac, hpa, lba48 }) {
  if (amac === true) return { name: 'get-native-max', lba48: true };
  if (amac !== false) return { notChecked: true, reason: 'Accessible Max Address support not reported (IDENTIFY word 119 not valid)' };
  if (hpa === true) {
    if (lba48 === true) return { name: 'read-native-max-ext', lba48: true };
    if (lba48 === false) return { name: 'read-native-max', lba48: false };
    return { notChecked: true, reason: '48-bit feature set not reported (IDENTIFY word 83 not valid)' };
  }
  if (hpa === false) return { name: null };
  return { notChecked: true, reason: 'Host Protected Area support not reported (IDENTIFY word 82 not valid)' };
}

const failText = (e) => String(e?.message ?? e ?? 'unknown error').split('\n')[0].slice(0, 200);

// accessibleSectors: the IDENTIFY accessible count (words 100-103 or 230-233, or 60-61 at 28-bit). gates: { amac, hpa,
// lba48, dco } from decodeAtaIdentify. readRegs(name) -> { cur, prev } (register-return reads). readData(name) -> { raw }.
// Returns { planner, reads, native, dco }: planner is the object erase-plan takes as hiddenArea.
// max48Sectors: IDENTIFY words 100-103 (48-bit max), null when not valid. It is an input of its own: the accessible
// count may come from words 230-233 or 60-61, and the HOB-zero guard must still see a drive of 2^24 sectors or more.
export async function readHiddenArea({ accessibleSectors, max48Sectors = null, gates, readRegs, readData, sectorBytes = 512 }) {
  const reads = [];
  const notChecked = (reason, extra = {}) => ({ planner: { checked: false, sectors: null, reason }, reads, native: null, dco: null, ...extra });
  if (accessibleSectors === null || accessibleSectors === undefined) return notChecked('accessible capacity not read');
  const acc = BigInt(accessibleSectors);
  const big = acc > TWO24 || (max48Sectors !== null && max48Sectors !== undefined && BigInt(max48Sectors) >= TWO24);
  const plan = nativeReadFor(gates);
  if (plan.notChecked) return notChecked(plan.reason);

  let nativeCount = acc, native = null;
  if (plan.name) {
    reads.push(plan.name);
    let regs, d;
    try { regs = await readRegs(plan.name); } catch (e) { return notChecked(`${plan.name} failed: ${failText(e)}`); }
    try { d = decodeNativeMaxRegs(plan.name, regs); } catch (e) { return notChecked(`${plan.name} reply refused: ${failText(e)}`); }
    native = { name: plan.name, maxLba: d.maxLba.toString(), raw: d.raw };
    nativeCount = d.maxLba + 1n;
    if (nativeCount < acc) return notChecked(`native max LBA ${d.maxLba} is below the accessible max LBA ${acc - 1n} (HOB registers not returned?)`, { native });
    if (plan.lba48 && big && d.hob24 === 0n) return notChecked('48-bit native max with zero HOB registers on a drive above 2^24 sectors (HOB registers not returned?)', { native });
  }

  if (gates.dco === null || gates.dco === undefined) return notChecked('DCO support not reported (IDENTIFY word 83 not valid)', { native });
  let dcoCount = nativeCount, dco = null;
  if (gates.dco === true) {
    reads.push('dco-identify');
    let r;
    try { r = await readData('dco-identify'); } catch (e) { return notChecked(`dco-identify failed: ${failText(e)}`, { native }); }
    try {
      const dd = decodeDcoIdentify(r.raw);
      dco = { maxLba: dd.maxLba.toString(), revision: dd.revision, raw: hex(r.raw) };
      dcoCount = dd.maxLba + 1n;
    } catch (e) { return notChecked(`dco-identify reply refused: ${failText(e)}`, { native }); }
    if (dcoCount < acc) return notChecked('accessible max above the DCO max (inconsistent)', { native, dco });
    if (dcoCount < nativeCount) return notChecked('DCO max below native max', { native, dco });
  }
  const planner = hiddenAreaOf({ accessible: acc, native: nativeCount, dco: dcoCount, sectorBytes });
  return { planner, reads, native, dco };
}
