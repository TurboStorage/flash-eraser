// Read-only ATA command allowlist and builder (cut down to the
// reads the SATA read side needs). Every command is keyed by a name with fixed command, feature,
// count and LBA constraints. There is no generic builder and no opcode or feature from callers.
//
// Sources (facts only; nothing copied):
//   IDENTIFY DEVICE ECh, READ LOG EXT 2Fh for the General Purpose Log Directory (log 00h): ACS-4 rev 14
//     (T13/BSR INCITS 529), clauses 7.12 (IDENTIFY) and 9.2.
//   GET NATIVE MAX ADDRESS EXT 78h/0000h, non-data, 48-bit: ACS-4 r14 clause 7.2.2, Tables 27, 28, 322
//     (the native max LBA is returned in the LBA registers).
//   READ NATIVE MAX ADDRESS EXT 27h and READ NATIVE MAX ADDRESS F8h, DEVICE CONFIGURATION IDENTIFY B1h/C2h:
//     NOT defined by clause in ACS-4 r14 (only Table A.1 lists them, as obsolete in the ACS-4 columns).
//     Opcodes and output layout as in hdparm 9.65 (hdparm.c do_get_native_max_sectors; identify.c
//     dco_identify_print and dco_verify_checksum). Facts only. Design open items 1.2 and 8.
// Device Statistics (log 04h) is refused on purpose: ACS-4 r14 9.5 says the device saves changed statistics
//     to non-volatile storage when that log is read, which is a state change; the read-only rule forbids it.
//   SMART READ DATA B0h/D0h and SMART READ THRESHOLDS B0h/D1h are not in ACS-4 (obsolete there);
//     layout and opcodes as recorded in smartmontools atacmds.h, see ata-smart.js.
// Excluded on purpose: SANITIZE STATUS (B4h, moves SD4 to SD0), SMART RETURN STATUS (B0h/DAh, register return),
// SET MAX ADDRESS, SET ACCESSIBLE MAX ADDRESS (78h/0001h), FREEZE ACCESSIBLE MAX ADDRESS (78h/0002h),
// DCO RESTORE (B1h/C0h), DCO FREEZE (B1h/C1h), DCO SET (B1h/C3h), and every write.
// Register-return reads (regs: true) carry no data: their answer is in the output task file, read by the
// platform reader (win-ata.js readWindowsAtaRegs). Linux refuses them until the SG_IO status path exists.

const SMART_LBA = 0xc24f00n; // LBA mid 4Fh, LBA high C2h (SMART signature, 28-bit form)

const ATA_READ_SPECS = Object.freeze({
  identify: Object.freeze({ command: 0xec, feature: 0, count: 1, lba: 0n, lba48: false, dataLength: 512 }),
  'smart-read-data': Object.freeze({ command: 0xb0, feature: 0xd0, count: 1, lba: SMART_LBA, lba48: false, dataLength: 512 }),
  'smart-read-thresh': Object.freeze({ command: 0xb0, feature: 0xd1, count: 1, lba: SMART_LBA, lba48: false, dataLength: 512 }),
  'get-native-max': Object.freeze({ command: 0x78, feature: 0x0000, count: 0, lba48: true, dataLength: 0, direction: 'none', regs: true }),
  'read-native-max-ext': Object.freeze({ command: 0x27, feature: 0x0000, count: 0, lba48: true, dataLength: 0, direction: 'none', regs: true }),
  'read-native-max': Object.freeze({ command: 0xf8, feature: 0x0000, count: 0, lba48: false, dataLength: 0, direction: 'none', regs: true }),
  'dco-identify': Object.freeze({ command: 0xb1, feature: 0xc2, count: 1, lba: 0n, lba48: false, dataLength: 512, direction: 'in', regs: false }),
  'read-log-ext': Object.freeze({
    command: 0x2f, feature: 0, count: 1, lba48: true, dataLength: 512,
    allowedLogs: Object.freeze({ 0x00: Object.freeze([0x00]) }), // log 04h is not allowed (see header)
  }),
});

export const ATA_READ_NAMES = Object.freeze(Object.keys(ATA_READ_SPECS));

function validateOptions(name, options) {
  if (options === undefined) return;
  if (!options || typeof options !== 'object' || Array.isArray(options)) throw new RangeError(`Invalid options for ATA read ${name}`);
  const allowed = name === 'read-log-ext' ? new Set(['log', 'page', 'count']) : new Set();
  for (const key of Object.keys(options)) if (!allowed.has(key)) throw new RangeError(`Disallowed option ${key} for ATA read ${name}`);
}

// Returns the frozen register file for one allowlisted read. Throws RangeError for anything else.
export function buildAtaRead(name, options) {
  if (typeof name !== 'string' || !Object.hasOwn(ATA_READ_SPECS, name)) throw new RangeError(`Unknown or disallowed ATA read command: ${String(name)}`);
  const spec = ATA_READ_SPECS[name];
  validateOptions(name, options);
  let lba = spec.lba ?? 0n;
  if (name === 'read-log-ext') {
    const log = options?.log, page = options?.page ?? 0, count = options?.count ?? 1;
    if (!Number.isInteger(log) || !Object.hasOwn(spec.allowedLogs, log)) throw new RangeError(`Disallowed ATA log address: ${String(log)}`);
    if (!Number.isInteger(page) || !spec.allowedLogs[log].includes(page)) throw new RangeError(`Disallowed ATA log page ${String(page)} for log 0x${log.toString(16)}`);
    if (count !== 1) throw new RangeError(`ATA read-log-ext count must be 1, got ${String(count)}`);
    lba = (BigInt(page) << 8n) | BigInt(log);
  }
  return Object.freeze({
    name, command: spec.command, feature: spec.feature, count: spec.count, lba, device: 0x40,
    lba48: spec.lba48, direction: spec.direction ?? 'in', dataLength: spec.dataLength, regs: spec.regs === true,
  });
}
