// The SCSI commands of the SAS erase, as fixed named definitions, and the decoders for what they return. Pure:
// nothing here opens or sends. A caller picks a name; it cannot change an operation code, service action, length or
// flag. The block commands take an LBA, a count and the drive's logical block length, each checked, and nothing else.
//
// READ (16) and WRITE (16) send RDPROTECT and WRPROTECT 000b. On a drive formatted with protection information the
// drive then checks its own protection information on a read and makes it on a write, and none crosses the
// interface, so a transfer is always count x logical block length. WRITE (16) sets FUA, and SYNCHRONIZE CACHE (16)
// with IMMED=0 follows the writes.
//
// SANITIZE (48h): IMMED=1 so the command returns once the drive has checked it and the progress is read with REQUEST
// SENSE. ZNR=0. AUSE=0: if the sanitize fails, the drive stays in sanitize failure mode until a later sanitize
// succeeds. EXIT FAILURE MODE, which AUSE=1 would allow and which would return a partly sanitized drive to service
// as if it had succeeded, is refused by the drive and is not defined here.
// Overwrite: one pass, TEST 0, INVERT 0, a 4-byte initialization pattern of zeros. The drive repeats the pattern to
// fill each logical block, so the same parameter list is valid for every logical block length of 4 bytes or more.
//
// Sources: SBC-4 / SPC-5 as reproduced in Seagate SCSI Commands Reference Manual 100293068 Rev. K (3.6 INQUIRY,
// 3.18 READ (16) with table 98, 3.23 READ CAPACITY (16), 3.34 REPORT SUPPORTED OPERATION CODES, 3.37 REQUEST SENSE,
// 3.41 SANITIZE, 3.52 SYNCHRONIZE CACHE (16), 3.62 WRITE (16) with table 217, 5.4.11 and 5.4.19 VPD pages 83h and
// 80h); sg3_utils sg_sanitize.c, sg_opcodes.c.

export const SANITIZE_ACTIONS = Object.freeze({ overwrite: 0x01, blockErase: 0x02, cryptoErase: 0x03 });

const none = (cdb, timeoutSeconds) => ({ cdb, direction: 'none', dataLength: 0, dataOut: null, timeoutSeconds });
const input = (cdb, dataLength) => ({ cdb, direction: 'from-dev', dataLength, dataOut: null, timeoutSeconds: 20 });

const inquiry = (page, length) => input([0x12, page === null ? 0 : 0x01, page ?? 0, length >> 8, length & 0xff, 0], length);
// REPORTING OPTIONS 011b: one command and service action; an unsupported one is answered, not rejected.
const support = (action) => input([0xa3, 0x0c, 0x03, 0x48, 0x00, action, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00], 64);
const sanitize = (action, parameters = null) => ({
  cdb: [0x48, 0x80 | action, 0, 0, 0, 0, 0, 0x00, parameters?.length ?? 0, 0],
  direction: parameters ? 'to-dev' : 'none', dataLength: parameters?.length ?? 0, dataOut: parameters, timeoutSeconds: 60,
});

const DEFINITIONS = Object.freeze({
  'inquiry': () => inquiry(null, 96),
  'vpd-serial': () => inquiry(0x80, 252),
  'vpd-device-id': () => inquiry(0x83, 1024),
  'vpd-block-characteristics': () => inquiry(0xb1, 64),
  'support-overwrite': () => support(SANITIZE_ACTIONS.overwrite),
  'support-block-erase': () => support(SANITIZE_ACTIONS.blockErase),
  'support-crypto-erase': () => support(SANITIZE_ACTIONS.cryptoErase),
  'read-capacity-16': () => input([0x9e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0], 32),
  'request-sense': () => input([0x03, 0, 0, 0, 252, 0], 252),
  'test-unit-ready': () => none([0x00, 0, 0, 0, 0, 0], 20),
  'sanitize-overwrite': () => sanitize(SANITIZE_ACTIONS.overwrite, [0x01, 0x00, 0x00, 0x04, 0, 0, 0, 0]),
  'sanitize-block-erase': () => sanitize(SANITIZE_ACTIONS.blockErase),
  'sanitize-crypto-erase': () => sanitize(SANITIZE_ACTIONS.cryptoErase),
});
export const SCSI_COMMAND_NAMES = Object.freeze(Object.keys(DEFINITIONS));

export const MAX_TRANSFER = 1 << 20;
export const BLOCK_COMMAND_NAMES = Object.freeze(['read-16', 'write-16', 'synchronize-cache-16']);
const BLOCK_TIMEOUT = 60;

const whole = (v, min, max, what) => {
  if (!Number.isSafeInteger(v) || v < min || v > max) throw new RangeError(`${what} must be a whole number from ${min} to ${max}`);
  return v;
};

function blockCdb(op, flags, lba, count) {
  const c = Buffer.alloc(16);
  c[0] = op; c[1] = flags;
  c.writeBigUInt64BE(BigInt(lba), 2);
  c.writeUInt32BE(count, 10);
  return c;
}

function blockCommand(name, { lba, count, blockLength, data = null } = {}) {
  whole(lba, 0, Number.MAX_SAFE_INTEGER, 'lba');
  if (name === 'synchronize-cache-16') {
    whole(count, 1, 0xffffffff, 'count');
    return { cdb: blockCdb(0x91, 0x00, lba, count), direction: 'none', dataLength: 0, dataOut: null, timeoutSeconds: BLOCK_TIMEOUT };
  }
  whole(blockLength, 256, 65536, 'blockLength');
  whole(count, 1, Math.floor(MAX_TRANSFER / blockLength), 'count');
  const dataLength = count * blockLength;
  if (name === 'read-16') return { cdb: blockCdb(0x88, 0x00, lba, count), direction: 'from-dev', dataLength, dataOut: null, timeoutSeconds: BLOCK_TIMEOUT };
  if (!Buffer.isBuffer(data) || data.length !== dataLength) throw new RangeError('write-16 needs exactly count x blockLength bytes');
  return { cdb: blockCdb(0x8a, 0x08, lba, count), direction: 'to-dev', dataLength, dataOut: data, timeoutSeconds: BLOCK_TIMEOUT };
}

// A fresh copy each time: { name, cdb, direction, dataLength, dataOut, timeoutSeconds }. values is for the three
// block commands only: { lba, count, blockLength, data }.
export function scsiCommand(name, values) {
  let d;
  if (BLOCK_COMMAND_NAMES.includes(name)) d = blockCommand(name, values);
  else if (Object.hasOwn(DEFINITIONS, name)) d = DEFINITIONS[name]();
  else throw new RangeError(`unknown SCSI command: ${name}`);
  return { name, ...d, cdb: Buffer.from(d.cdb), dataOut: d.dataOut ? Buffer.from(d.dataOut) : null };
}

// The name of the definition these bytes are, or null. A system layer asks this right before it sends.
export function definedCommand({ cdb, direction, dataLength, dataOut = null } = {}) {
  if (!Buffer.isBuffer(cdb) || cdb.length < 6) return null;
  const same = (c) => c.cdb.equals(cdb) && c.direction === direction && c.dataLength === dataLength
    && (c.direction !== 'to-dev' || (Buffer.isBuffer(dataOut) && c.dataOut.equals(dataOut)));
  const block = { 0x88: 'read-16', 0x8a: 'write-16', 0x91: 'synchronize-cache-16' }[cdb[0]];
  if (!block) return SCSI_COMMAND_NAMES.find((n) => same(scsiCommand(n))) ?? null;
  if (cdb.length !== 16) return null;
  const count = cdb.readUInt32BE(10);
  try {
    return same(scsiCommand(block, { lba: Number(cdb.readBigUInt64BE(2)), count, blockLength: count ? dataLength / count : 0, data: dataOut })) ? block : null;
  } catch { return null; }
}

// ---- decoders: null means the bytes are not a readable answer -----------------------------------

const ascii = (buf) => {
  const text = buf.toString('latin1').replace(/^[ \0]+|[ \0]+$/g, '');
  return /^[\x20-\x7e]*$/.test(text) ? text : null;
};

export function decodeInquiry(data) {
  if (!Buffer.isBuffer(data) || data.length < 36) return null;
  return {
    qualifier: data[0] >> 5, deviceType: data[0] & 0x1f,
    vendor: ascii(data.subarray(8, 16)), product: ascii(data.subarray(16, 32)), revision: ascii(data.subarray(32, 36)),
  };
}

export function decodeVpdSerial(data) {
  if (!Buffer.isBuffer(data) || data.length < 4 || data[1] !== 0x80) return null;
  const length = data.readUInt16BE(2);
  if (length === 0 || data.length < 4 + length) return null;
  return ascii(data.subarray(4, 4 + length)) || null;
}

// The designator of the logical unit (association 0), which is the same on every path to it: NAA first, then
// EUI-64, SCSI name string, T10 vendor identification. Returns "naa.<hex>" and the like, or null.
export function decodeVpdDeviceId(data) {
  if (!Buffer.isBuffer(data) || data.length < 4 || data[1] !== 0x83) return null;
  const end = Math.min(data.length, 4 + data.readUInt16BE(2));
  const found = new Map();
  for (let at = 4; at + 4 <= end;) {
    const length = data[at + 3];
    if (at + 4 + length > end) break;
    const association = (data[at + 1] >> 4) & 0x03;
    const type = data[at + 1] & 0x0f;
    const body = data.subarray(at + 4, at + 4 + length);
    if (association === 0 && length > 0 && !body.every((x) => x === 0) && !found.has(type)) found.set(type, body);
    at += 4 + length;
  }
  if (found.has(3)) return `naa.${found.get(3).toString('hex')}`;
  if (found.has(2)) return `eui.${found.get(2).toString('hex')}`;
  if (found.has(8)) return `name.${found.get(8).toString('utf8').replace(/\0+$/, '')}`;
  if (found.has(1)) return `t10.${found.get(1).toString('latin1').trim()}`;
  return null;
}

// One_command parameter data. support: 'yes' | 'no' | 'unknown'. otherUnits: what MLU says about other logical
// units being affected too: true, false, or null when the drive does not say.
// VPD page B1h (SBC Block Device Characteristics), MEDIUM ROTATION RATE: 0001h does not rotate; 0401h to FFFEh is a
// rate in rpm. 'ssd', 'hdd' or undefined (not reported or reserved).
export function decodeMedia(data) {
  if (!Buffer.isBuffer(data) || data.length < 6 || data[1] !== 0xb1) return undefined;
  const rate = data.readUInt16BE(4);
  return rate === 1 ? 'ssd' : rate >= 0x0401 && rate <= 0xfffe ? 'hdd' : undefined;
}

export function decodeSupport(data, action) {
  const unknown = { support: 'unknown', otherUnits: null };
  if (!Buffer.isBuffer(data) || data.length < 4) return unknown;
  const code = data[1] & 0x07;
  if (code === 0x01) return { support: 'no', otherUnits: false };
  if (code !== 0x03 && code !== 0x05) return unknown;
  // The usage data must name the command that was asked about.
  if (data.readUInt16BE(2) < 2 || data.length < 6 || data[4] !== 0x48 || (data[5] & 0x1f) !== action) return unknown;
  const mlu = (data[1] >> 5) & 0x03;
  // MLU: 0 not said, 1 this unit only, 2 more than one unit but not all, 3 all units.
  return { support: 'yes', otherUnits: mlu === 0 ? null : mlu >= 2, ...(mlu === 3 ? { allUnits: true } : {}) };
}

export function decodeReadCapacity16(data) {
  if (!Buffer.isBuffer(data) || data.length < 12) return null;
  const last = data.readBigUInt64BE(0);
  const blockLength = data.readUInt32BE(8);
  if (last === 0n || last >= BigInt(Number.MAX_SAFE_INTEGER) || blockLength === 0) return null;
  const protection = data.length > 12 && (data[12] & 0x01) ? ((data[12] >> 1) & 0x07) + 1 : 0;
  return { blocks: Number(last) + 1, blockLength, protection };
}
