// ATA (SATA) and SCSI (SAS) erase facts for the planner. Facts only, checked 2026-11-22 against
// smartmontools ataidentify.cpp (IDENTIFY DEVICE word meanings), Seagate opensea-transport
// ata_helper.h (SANITIZE DEVICE feature codes) and Linux include/linux/ata.h (opcodes); no code taken.
//
// ATA SANITIZE DEVICE = B4h, feature: 0000h status, 0011h CRYPTO SCRAMBLE EXT, 0012h BLOCK ERASE EXT,
//   0014h OVERWRITE EXT, 0020h FREEZE LOCK EXT, 0040h ANTIFREEZE LOCK EXT.
// ATA Security: F1h SET PASSWORD, F3h SECURITY ERASE PREPARE, F4h SECURITY ERASE UNIT, F5h FREEZE LOCK.
// IDENTIFY DEVICE word 59: bit 12 Sanitize feature set, 13 CRYPTO SCRAMBLE EXT, 14 OVERWRITE EXT,
//   15 BLOCK ERASE EXT. Word 128: bit 0 security supported, 1 enabled, 2 locked, 3 frozen,
//   4 count expired, 5 enhanced erase supported. Words 89/90: (normal/enhanced) erase time; bit 15 is the
//   format bit (ACS-4 9.11.8.4/9.11.8.5, Tables 257-260), see decodeEraseTime.
// SCSI SANITIZE = 48h, service action 01h overwrite, 02h block erase, 03h cryptographic erase.

export const ATA = Object.freeze({ SANITIZE_DEVICE: 0xb4, SANITIZE: { status: 0x0000, crypto: 0x0011, block: 0x0012, overwrite: 0x0014, freezeLock: 0x0020 },
  SECURITY: { setPassword: 0xf1, erasePrepare: 0xf3, eraseUnit: 0xf4, freezeLock: 0xf5 } });
export const SCSI_SANITIZE = Object.freeze({ opcode: 0x48, overwrite: 0x01, block: 0x02, crypto: 0x03 });

// Erase time from IDENTIFY words 89 (normal) and 90 (enhanced). ACS-4 9.11.8.4/9.11.8.5 (Tables 257-260), design
// 1.1: bit 15 selects the format. Short (bit 15 = 0): value in bits 7:0; 1..254 = value x 2 minutes; 255 = more
// than 508 minutes. Extended (bit 15 = 1): value in bits 14:0; 1..32766 = value x 2 minutes; 32767 = more than
// 65,532 minutes. 0 = not reported. Returns { minutes, atLeast, format, raw }: minutes is the figure the drive
// gave (the floor when atLeast), null when not reported. Bits outside the value field are never read as time.
export function decodeEraseTime(word) {
  const raw = word & 0xffff, format = raw & 0x8000 ? 'extended' : 'short';
  const value = format === 'extended' ? raw & 0x7fff : raw & 0xff;
  const top = format === 'extended' ? 32767 : 255;
  if (value === 0) return { minutes: null, atLeast: false, format, raw };
  if (value === top) return { minutes: format === 'extended' ? 65532 : 508, atLeast: true, format, raw };
  return { minutes: value * 2, atLeast: false, format, raw };
}

// Media kind from IDENTIFY word 217 (nominal media rotation rate): 0001h non-rotating (SSD), 0401h-FFFEh (HDD).
export function mediaKindOf(rotationWord) {
  return rotationWord === 0x0001 ? 'ssd' : rotationWord >= 0x0401 && rotationWord <= 0xfffe ? 'hdd' : null;
}

// words: array/Uint16Array of the 256 IDENTIFY DEVICE words (little-endian words as read).
export function decodeAtaErase(words) {
  if (!words || words.length < 256) return null;
  const w = (i) => words[i] & 0xffff, bit = (i, b) => Boolean(w(i) & (1 << b));
  return {
    sanitize: { supported: bit(59, 12), cryptoScramble: bit(59, 12) && bit(59, 13), overwrite: bit(59, 12) && bit(59, 14), blockErase: bit(59, 12) && bit(59, 15) },
    media: { kind: mediaKindOf(w(217)), rotationWord: w(217) },
    security: { supported: bit(128, 0), enabled: bit(128, 1), locked: bit(128, 2), frozen: bit(128, 3), countExpired: bit(128, 4), enhancedErase: bit(128, 5),
      eraseTime: decodeEraseTime(w(89)), enhancedEraseTime: decodeEraseTime(w(90)) },
  };
}

// Planner wording for an erase time: "about N minutes", "more than N minutes", "not reported".
// A missing decode (IDENTIFY not read) is "not read", never a number.
export function eraseTimeText(t) {
  if (t == null) return 'not read';
  if (t.minutes == null) return 'not reported';
  return t.atLeast ? `more than ${t.minutes.toLocaleString('en-US')} minutes` : `about ${t.minutes} minutes`;
}

// Hidden area: hidden = native max - accessible max (HPA), plus the DCO part when the DCO max is above
// the native max. Sectors are counted from the accessible max, all inputs are sector numbers (BigInt accepted).
// A missing input is "not read" (checked false, sectors null), never zero.
export function hiddenAreaOf({ accessible, native, dco, sectorBytes = 512 }) {
  const n = (x) => (typeof x === 'bigint' ? Number(x) : x);
  const [a, nat, d] = [n(accessible), n(native), n(dco)];
  if (![a, nat, d].every((x) => Number.isSafeInteger(x) && x >= 0)) return { checked: false, sectors: null, reason: 'native max or DCO max not read' };
  const hpa = Math.max(0, nat - a), dcoHidden = Math.max(0, d - nat), sectors = hpa + dcoHidden;
  return { checked: true, sectors, hpa, dcoHidden, bytes: sectors * sectorBytes };
}

// Planner text for the hidden area. Sectors > 0 is a warning on every route; not checked withholds Clear.
export function hiddenAreaWarning(h) {
  if (h?.checked !== true) return 'Hidden-area check not run (the native max and DCO max are not read): the Clear class is withheld for overwrite.';
  const gb = (h.bytes / 1e9).toFixed(1);
  return `${h.sectors} sectors (${gb} GB) are hidden from the operating system (Host Protected Area or Accessible Max Address). Sanitize covers all user data (ACS-4 4.19.2) and normal Security Erase covers up to the native max address (Table 97), but the read-back cannot check the hidden area. NIST SP 800-88 Rev. 1 recommends removing such limits before sanitizing; Flash Eraser does not change them. An OEM recovery image may live there.`;
}

// Intended NIST SP 800-88 Rev. 1 class for one ATA method (Table A-8 ATA SSD and ATA HDD rows).
// A row with assuranceByMedia takes its class from the drive's media kind; unknown media gives null.
export function ataAssurance(fm, mediaKind) {
  if (fm.assuranceByMedia) return fm.assuranceByMedia[mediaKind] ?? null;
  return fm.assurance ?? null;
}

const isAta = (bus) => ['sata', 'ata', 'ide'].includes(String(bus ?? '').toLowerCase());
const isScsi = (bus) => ['sas', 'scsi', 'fibre channel', 'iscsi'].includes(String(bus ?? '').toLowerCase());
export const busFamily = (bus) => (isAta(bus) ? 'ata' : isScsi(bus) ? 'scsi' : String(bus ?? '').toLowerCase() === 'nvme' ? 'nvme' : 'other');

export const ATA_METHODS = Object.freeze([
  { id: 'ata-sanitize-crypto', family: 'ata', label: 'ATA Sanitize: crypto scramble', assuranceByMedia: { ssd: 'purge', hdd: 'purge' }, key: 'cryptoScramble', ata: 'SANITIZE DEVICE B4h, feature 0011h (CRYPTO SCRAMBLE EXT)', linux: 'hdparm --sanitize-crypto-scramble' },
  { id: 'ata-sanitize-block', family: 'ata', label: 'ATA Sanitize: block erase', assuranceByMedia: { ssd: 'purge' }, key: 'blockErase', ata: 'SANITIZE DEVICE B4h, feature 0012h (BLOCK ERASE EXT)', linux: 'hdparm --sanitize-block-erase' },
  { id: 'ata-security-erase-enhanced', family: 'ata', label: 'ATA Enhanced Security Erase', assuranceByMedia: { ssd: 'clear', hdd: 'purge' }, key: 'enhanced', ata: 'SECURITY SET PASSWORD F1h, SECURITY ERASE PREPARE F3h, SECURITY ERASE UNIT F4h (enhanced)', linux: 'hdparm --security-set-pass p, then --security-erase-enhanced p' },
  { id: 'ata-security-erase', family: 'ata', label: 'ATA Security Erase (normal)', assuranceByMedia: { ssd: 'clear' }, key: 'normal', ata: 'SECURITY SET PASSWORD F1h, SECURITY ERASE PREPARE F3h, SECURITY ERASE UNIT F4h (normal)', linux: 'hdparm --security-set-pass p, then --security-erase p' },
  { id: 'ata-sanitize-overwrite', family: 'ata', label: 'ATA Sanitize: overwrite', assuranceByMedia: { hdd: 'purge' }, key: 'overwrite', ata: 'SANITIZE DEVICE B4h, feature 0014h (OVERWRITE EXT)', linux: 'hdparm --sanitize-overwrite <pattern>' },
]);
export const SCSI_METHODS = Object.freeze([
  { id: 'scsi-sanitize-crypto', family: 'scsi', label: 'SCSI Sanitize: cryptographic erase', assurance: 'purge', scsi: 'SANITIZE 48h, service action 03h', linux: 'sg_sanitize --crypto' },
  { id: 'scsi-sanitize-block', family: 'scsi', label: 'SCSI Sanitize: block erase', assurance: 'purge', scsi: 'SANITIZE 48h, service action 02h', linux: 'sg_sanitize --block' },
  { id: 'scsi-sanitize-overwrite', family: 'scsi', label: 'SCSI Sanitize: overwrite', assurance: null, assuranceByMedia: { hdd: 'purge' }, scsi: 'SANITIZE 48h, service action 01h (parameter list with pattern)', linux: 'sg_sanitize --overwrite' },
]);

// The security state of an ATA drive in words, with what the operator can do next (the action names are those of
// ata-erase-flow.js). Null when IDENTIFY was not read or the drive has no Security feature set.
// On Windows the clearing steps may not last: Microsoft documents that its AHCI driver sends no SECURITY FREEZE LOCK
// in Windows PE, so a normal Windows system sends it.
export const WINDOWS_FROZEN_NOTE = "The PC's firmware or Windows itself freezes the drive at start-up and probably after sleep, so clearing it may not last. The route that works is Linux.";

// What Microsoft documents for each SATA erase method on Windows, to show where the method is chosen.
const PE_ONLY = 'Microsoft documents this as allowed only in Windows PE, so a refusal is expected here. Linux can run it.';
const NOT_SAID = "Microsoft's documents do not say whether Windows allows this. If Windows refuses it, Linux can run it.";
export const WINDOWS_METHOD_NOTES = Object.freeze({
  'ata-security-erase': `ATA Security Erase: ${PE_ONLY}`,
  'ata-security-erase-enhanced': `ATA Enhanced Security Erase: ${PE_ONLY}`,
  'ata-sanitize-crypto': `Sanitize crypto scramble: ${PE_ONLY}`,
  'ata-sanitize-block': `Sanitize block erase: ${NOT_SAID}`,
  'ata-sanitize-overwrite': `Sanitize overwrite: ${NOT_SAID}`,
});

// platform: 'win32' gives the texts for a frozen drive on Windows; anything else the general ones.
export function ataSecurityState(d, { platform = null } = {}) {
  const s = d?.security;
  if (!s?.supported) return null;
  if (s.locked) return { state: 'locked', text: 'The drive is locked with a password. It can be unlocked, or erased with that password.', actions: s.countExpired ? ['power-cycle', 'read-again'] : ['unlock-disable', 'erase-again'] };
  const windows = platform === 'win32', note = windows ? ` ${WINDOWS_FROZEN_NOTE}` : '';
  if (s.enabled && s.frozen) return { state: 'password-frozen', text: `The drive has a password and is frozen. It reads normally now and locks again at the next power-on. Cut and restore the drive's power, then read it again.${note}`, actions: ['power-cycle', 'read-again'] };
  if (s.enabled) return { state: 'password-set', text: 'The drive has a password set. Remove it, or erase the drive with it.', actions: ['unlock-disable', 'erase-again'] };
  if (s.frozen && windows) return { state: 'frozen', text: `The drive's security is frozen. ${WINDOWS_FROZEN_NOTE}`, actions: ['read-again'] };
  if (s.frozen) return { state: 'frozen', text: "The drive's security is frozen: the PC sent SECURITY FREEZE LOCK at start-up, and a restart freezes it again. Put the PC to sleep and wake it, or cut and restore the drive's power, then read the drive again.", actions: ['unfreeze', 'read-again'] };
  if (s.countExpired) return { state: 'count-expired', text: "All password tries are used. Cut and restore the drive's power, then read it again.", actions: ['power-cycle', 'read-again'] };
  return { state: 'ready', text: 'No password is set.', actions: [] };
}

// Support for one ATA method from decoded IDENTIFY data (null = not read).
export function ataSupport(m, d, { platform = null } = {}) {
  if (!d) return { supported: null, reason: 'IDENTIFY DEVICE not read' };
  if (m.key === 'enhanced' || m.key === 'normal') {
    const s = d.security;
    if (!s.supported) return { supported: false, reason: 'drive does not report the ATA Security feature set (word 128 bit 0)' };
    if (m.key === 'enhanced' && !s.enhancedErase) return { supported: false, reason: 'drive does not report enhanced security erase (word 128 bit 5)' };
    const now = ataSecurityState(d, { platform });
    if (now.state !== 'ready') return { supported: false, reason: now.text };
    return { supported: true };
  }
  return d.sanitize[m.key] ? { supported: true } : { supported: false, reason: `drive does not report ${m.label.replace('ATA Sanitize: ', '')} (IDENTIFY word 59)` };
}

// Full IDENTIFY DEVICE decode (ACS-4 rev 14, clause 7.12.6; word numbers as in that table). The one
// identify decoder for the read side: decodeAtaErase above stays as it is for erase-plan callers.
// Every field keeps its raw word; a field gated by a validity bit that fails is null, never false.
// Read-only: this function opens nothing and takes a 512-byte buffer.
// An all-zero or all-FFh block is no data (a dead or mangled transfer), never a drive's IDENTIFY or log page.
export function blankBlock(buf) {
  if (buf.every((x) => x === 0)) return 'zero';
  if (buf.every((x) => x === 0xff)) return 'ff';
  return null;
}

export function decodeAtaIdentify(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length !== 512) throw new RangeError('ATA IDENTIFY must be exactly 512 bytes');
  const blank = blankBlock(buffer);
  const words = Uint16Array.from({ length: 256 }, (_, i) => buffer.readUInt16LE(i * 2));
  const w = (i) => words[i], bit = (i, b) => Boolean(words[i] & (1 << b));
  // ACS-4 word validity: bit 15 = 0 and bit 14 = 1 (the gate used by words 83, 84, 87, 106, 119, 209).
  const validWord = (i) => (words[i] & 0xc000) === 0x4000;
  // Strings: bytes swapped per word, then only trailing spaces and NULs removed. A string with a byte outside
  // 20h-7Eh gets text null, and rawHex is the value to show; a '?' in the data is never trimmed or replaced.
  const text = (start, count) => {
    const raw = Buffer.alloc(count * 2);
    for (let i = 0; i < count; i++) { raw[2 * i] = buffer[2 * (start + i) + 1]; raw[2 * i + 1] = buffer[2 * (start + i)]; }
    let end = raw.length;
    while (end > 0 && (raw[end - 1] === 0x20 || raw[end - 1] === 0x00)) end--;
    const body = raw.subarray(0, end);
    const printable = [...body].every((c) => c >= 0x20 && c <= 0x7e);
    return { text: printable ? body.toString('latin1') : null, rawHex: buffer.subarray(2 * start, 2 * (start + count)).toString('hex') };
  };
  const checksum = buffer[510] !== 0xa5 ? 'not-used' : buffer.reduce((s, x) => (s + x) & 0xff, 0) === 0 ? 'ok' : 'bad'; // word 255
  const packetDevice = bit(0, 15);
  const incomplete = bit(0, 2) || [0x37c8, 0x8c73].includes(w(2));
  const facts = decodeAtaErase(words);
  const security = { ...facts.security };
  const lba48Supported = validWord(83) ? bit(83, 10) : null;
  const lba28 = buffer.readUInt32LE(60 * 2);
  const raw48 = buffer.readBigUInt64LE(100 * 2);
  const extendedValid = bit(69, 3);
  const extended = buffer.readBigUInt64LE(230 * 2);
  const accessible = extendedValid && extended > 0n ? extended : lba48Supported === true && raw48 > 0n ? raw48 : lba28 > 0 ? BigInt(lba28) : null;
  const sectorValid = validWord(106), longLogical = sectorValid && bit(106, 12);
  const logicalBytes = !sectorValid ? null : longLogical ? (validWord(106) && buffer.readUInt32LE(117 * 2) >= 256 ? buffer.readUInt32LE(117 * 2) * 2 : null) : 512;
  const physicalBytes = logicalBytes == null ? null : logicalBytes * (bit(106, 13) ? 2 ** (w(106) & 0x0f) : 1);
  const smartSupported = validWord(83) ? bit(82, 0) : null;
  const smartEnabled = validWord(87) ? bit(85, 0) : null;
  const inconsistent = (security.locked && (!security.enabled || security.frozen))
    || (!security.supported && (security.enabled || security.locked || security.frozen))
    || (validWord(83) && bit(82, 1) !== security.supported)
    || (validWord(87) && bit(85, 1) !== security.enabled);
  let secState = null;
  if (security.supported && !inconsistent) {
    const key = `${security.enabled ? 1 : 0}${security.locked ? 1 : 0}`;
    secState = key === '01' ? null : security.enabled && security.locked ? 'SEC4' : security.enabled ? (security.frozen ? 'SEC6' : 'SEC5') : (security.frozen ? 'SEC2' : 'SEC1');
  } else if (inconsistent) secState = 'inconsistent';
  const rotation = w(217);
  const transportValid = ![0x0000, 0xffff, 0xe000].includes(w(222));
  return {
    raw: buffer.toString('hex'), blank, valid: !blank && (w(0) !== 0 || validWord(83)) && checksum !== 'bad' && !packetDevice && !incomplete && !inconsistent,
    checksum, packetDevice, incomplete,
    strings: { serial: text(10, 10), firmware: text(23, 4), model: text(27, 20) },
    capacity: { lba28: lba28 || null, lba48: raw48 > 0n ? raw48 : null, extendedValid: extendedValid, extended: extendedValid && extended > 0n ? extended : null, accessibleSectors: accessible },
    sector: { rawWord106: sectorValid ? w(106) : null, logicalBytes, physicalBytes },
    security: { ...security, secState, inconsistent },
    sanitize: facts.sanitize,
    features: { lba48: lba48Supported, gpl: validWord(84) ? bit(84, 5) : null, smart: smartSupported, smartEnabled, drat: bit(69, 14), rzat: bit(69, 5), trim: bit(169, 0), sctWord: w(206) },
    wwn: validWord(84) && bit(84, 8) ? [108, 109, 110, 111].map((i) => w(i).toString(16).padStart(4, '0')).join('') : null,
    // Gates for the native max reads. Null = not reported (word not valid), never false.
    hiddenArea: { amacSupported: bit(86, 15) && validWord(119) ? bit(119, 8) : null, hpaSupported: validWord(82) ? bit(82, 10) : null, dcoSupported: validWord(83) ? bit(83, 11) : null },
    media: { kind: mediaKindOf(rotation), rotationWord: rotation },
    transport: { word: w(222), valid: transportValid, type: transportValid ? (w(222) >> 12) & 0x0f : null, majorBits: transportValid ? w(222) & 0x0fff : null },
  };
}
