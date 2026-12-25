// Named ATA write definitions for the erase routes: SANITIZE (B4h) for block erase, crypto scramble and
// overwrite, and the SECURITY commands (F1h, F2h, F3h, F4h, F6h) for Security Erase and its recovery.
// Pure: builds register bytes, CDBs and 512-byte security blocks, and opens nothing.
//
// Keying: every definition is keyed on command, feature, and its fixed count and LBA. Nothing is keyed on the
// opcode alone, and no caller can change a count, feature or LBA. The read modules never import this file
// (ata-erase-isolation.test.js walks the import graph).
//
// Not defined here, on purpose: SANITIZE FREEZE LOCK (B4h/0020h), SANITIZE ANTIFREEZE LOCK (B4h/0040h),
// CLEAR SANITIZE OPERATION FAILED, SECURITY FREEZE LOCK (F5h), SET MAX ADDRESS (F9h, 37h), SET ACCESSIBLE MAX
// and FREEZE ACCESSIBLE MAX (78h), and every DCO change (B1h).
//
// Sources (facts only): ACS-4 r14 draft (T13/BSR INCITS 529): 7.32.2.2 c (BLOCK ERASE EXT LBA 426B_4572h),
// 7.32.3.2 c (CRYPTO SCRAMBLE EXT LBA 4372_7970h), 7.32.4.2 c and 7.32.4.3.4 (OVERWRITE EXT LBA 47:32 4F57h,
// pass count, 0 means 16 passes), 7.34 (ERASE PREPARE immediately before ERASE UNIT), 7.35.6 and Table 99
// (ERASE UNIT control word: bit 1 ERASE MODE, bit 0 IDENTIFIER), Table 95 (DISABLE PASSWORD), Table 102
// (SET PASSWORD), Table 104 (UNLOCK). Passwords are copied raw into bytes 2-33.
import { randomInt } from 'node:crypto';
import { buildAtaPassThrough16, PROTOCOL } from './sat-ata16.js';

export const PASSWORD_MAX = 32;
const DEVICE_LBA = 0x40;
const BLOCK_BYTES = 512;
const GENERATED_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';

// block: the 512-byte data-out kind, or null for commands with no data.
const DEFS = Object.freeze({
  'sanitize-block': Object.freeze({ command: 0xb4, feature: 0x0012, count: 0, lba: 0x426b4572n, lba48: true, protocol: PROTOCOL.NON_DATA, block: null }),
  'sanitize-crypto': Object.freeze({ command: 0xb4, feature: 0x0011, count: 0, lba: 0x43727970n, lba48: true, protocol: PROTOCOL.NON_DATA, block: null }),
  // LBA 47:32 = 4F57h; LBA 31:0 is the overwrite pattern (0 here); count 1 is one pass.
  'sanitize-overwrite': Object.freeze({ command: 0xb4, feature: 0x0014, count: 1, lba: 0x4f5700000000n, lba48: true, protocol: PROTOCOL.NON_DATA, block: null }),
  'security-set-password': Object.freeze({ command: 0xf1, feature: 0, count: 1, lba: 0n, lba48: false, protocol: PROTOCOL.PIO_OUT, block: Object.freeze({ kind: 'set-password', enhanced: false }) }),
  'security-unlock': Object.freeze({ command: 0xf2, feature: 0, count: 1, lba: 0n, lba48: false, protocol: PROTOCOL.PIO_OUT, block: Object.freeze({ kind: 'unlock', enhanced: false }) }),
  'security-erase-prepare': Object.freeze({ command: 0xf3, feature: 0, count: 0, lba: 0n, lba48: false, protocol: PROTOCOL.NON_DATA, block: null }),
  'security-erase-unit-normal': Object.freeze({ command: 0xf4, feature: 0, count: 1, lba: 0n, lba48: false, protocol: PROTOCOL.PIO_OUT, block: Object.freeze({ kind: 'erase-unit', enhanced: false }) }),
  'security-erase-unit-enhanced': Object.freeze({ command: 0xf4, feature: 0, count: 1, lba: 0n, lba48: false, protocol: PROTOCOL.PIO_OUT, block: Object.freeze({ kind: 'erase-unit', enhanced: true }) }),
  'security-disable-password': Object.freeze({ command: 0xf6, feature: 0, count: 1, lba: 0n, lba48: false, protocol: PROTOCOL.PIO_OUT, block: Object.freeze({ kind: 'disable-password', enhanced: false }) }),
});

export const ATA_WRITE_NAMES = Object.freeze(Object.keys(DEFS));

function def(name) {
  if (typeof name !== 'string' || !Object.hasOwn(DEFS, name)) throw new RangeError(`Unknown or disallowed ATA write: ${String(name)}`);
  return DEFS[name];
}

// Register bytes for the Windows task files (8 bytes each). Current holds the low bytes of each field, previous
// holds the high-order bytes (feature, count, LBA 31:24, 39:32, 47:40), as ATA_PASS_THROUGH_EX takes them.
function registerBytes(d) {
  const lba = d.lba;
  const cur = [d.feature & 0xff, d.count & 0xff, Number(lba & 0xffn), Number((lba >> 8n) & 0xffn), Number((lba >> 16n) & 0xffn), DEVICE_LBA, d.command, 0];
  const prev = [(d.feature >> 8) & 0xff, (d.count >> 8) & 0xff, Number((lba >> 24n) & 0xffn), Number((lba >> 32n) & 0xffn), Number((lba >> 40n) & 0xffn), 0, 0, 0];
  return { cur: Object.freeze(cur), prev: Object.freeze(prev) };
}

// The frozen register file for one named write. Any second argument is refused: there are no options.
export function buildAtaWrite(name, options) {
  const d = def(name);
  if (options !== undefined) throw new RangeError(`ATA write ${name} takes no options`);
  return Object.freeze({
    name, command: d.command, feature: d.feature, count: d.count, lba: d.lba, lba48: d.lba48, device: DEVICE_LBA,
    protocol: d.protocol, dataLength: d.block ? BLOCK_BYTES : 0, regs: registerBytes(d),
  });
}

// The SAT ATA PASS-THROUGH (16) CDB with CK_COND set: the executor reads the registers back from the status return.
export function ataWriteCdb(name) {
  const r = buildAtaWrite(name);
  return buildAtaPassThrough16({
    command: r.command, feature: r.feature, count: r.count, lba: r.lba, lba48: r.lba48, device: r.device,
    protocol: r.protocol, ckCond: true,
  });
}

// entered: a password typed by the operator for a drive that already has one, so spaces are allowed.
// raw: the bytes of a typed password given in hex, which a BIOS may have set and no keyboard can type: any 1 to 32
// bytes, held one byte to a character.
function checkPassword(password, entered, raw) {
  if (raw) {
    if (typeof password !== 'string' || password.length < 1 || password.length > PASSWORD_MAX || [...password].some((c) => c.charCodeAt(0) > 0xff)) {
      throw new RangeError(`Password must be 1 to ${PASSWORD_MAX} bytes`);
    }
    return;
  }
  if (typeof password !== 'string' || password.length < 1 || password.length > PASSWORD_MAX) {
    throw new RangeError(`Password must be 1 to ${PASSWORD_MAX} printable ASCII characters`);
  }
  for (let i = 0; i < password.length; i++) {
    const c = password.charCodeAt(i);
    if (c < (entered ? 0x20 : 0x21) || c > 0x7e) throw new RangeError(`Password must be 1 to ${PASSWORD_MAX} printable ASCII characters${entered ? '' : ' with no space'}`);
  }
}

// The 512-byte data-out block for a PIO data-out definition. Word 0: bit 0 identifier (0 = user), bit 1 erase
// mode (ERASE UNIT enhanced only), bit 8 master password capability (0 = High). Bytes 2 to 33: the password
// raw, NUL padded. Word 17 (bytes 34-35) is zero: SET PASSWORD keeps the master password identifier.
// identifier 'master' sets word 0 bit 0; level 'maximum' (SET PASSWORD only) sets word 0 bit 8.
export function buildAtaWriteBlock(name, password, { identifier = 'user', level = 'high', entered = false, raw = false } = {}) {
  const d = def(name);
  if (!d.block) throw new RangeError(`ATA write ${name} has no data block`);
  if (identifier !== 'user' && identifier !== 'master') throw new RangeError('identifier is user or master');
  if (level !== 'high' && !(level === 'maximum' && d.block.kind === 'set-password')) throw new RangeError('level is high, or maximum for SET PASSWORD');
  checkPassword(password, entered, raw);
  const b = Buffer.alloc(BLOCK_BYTES, 0);
  if (d.block.enhanced) b[0] |= 0x02;
  if (identifier === 'master') b[0] |= 0x01;
  if (level === 'maximum') b[1] |= 0x01;
  b.write(password, 2, 'latin1');
  return b;
}

// A random password from a cryptographic source. Look-alike characters (0, O, 1, I, l, i, o) are left out.
export function generatePassword(length = 24) {
  if (!Number.isInteger(length) || length < 1 || length > PASSWORD_MAX) throw new RangeError(`Password length must be 1 to ${PASSWORD_MAX}`);
  let out = '';
  for (let i = 0; i < length; i++) out += GENERATED_ALPHABET[randomInt(GENERATED_ALPHABET.length)];
  return out;
}
