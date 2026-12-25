// NAND flash ID decoder (the 6-8 bytes a NAND die returns to READ ID 90h).
// Byte 0 = JEDEC JEP106 maker code. For Kioxia/Toshiba, SanDisk, Samsung and SK hynix
// parts the legacy layout still holds for the fields below:
//   byte 2 bits 1:0  dies (chip enables share) per CE: 1, 2, 4, 8
//   byte 2 bits 3:2  cell levels: 2 (SLC), 4 (MLC), 8 (TLC), 16 (QLC)
//   byte 3 bits 1:0  page size: 2 KiB << n  (Kioxia BiCS, Samsung V-NAND)
// Micron/Intel use their own encoding, so only the maker is decoded generically.
// Generation names (layers, BiCS/V-NAND/B58R...) come only from exact ID matches that
// were seen on real hardware, listed in KNOWN_IDS with where they were seen.

export const MAKERS = Object.freeze({ 0x01: 'Spansion', 0x04: 'Fujitsu', 0x07: 'Renesas', 0x20: 'STMicro', 0x2c: 'Micron', 0x45: 'SanDisk / WD', 0x4a: 'SMIC', 0x51: 'Qimonda', 0x89: 'Intel / Solidigm', 0x92: 'ESMT', 0x98: 'Kioxia / Toshiba', 0x9b: 'YMTC', 0xad: 'SK hynix', 0xb5: 'SpecTek', 0xc2: 'Macronix', 0xc8: 'ESMT / GigaDevice', 0xec: 'Samsung', 0xef: 'Winbond' });
const LEGACY = new Set([0x98, 0x45, 0xec, 0xad]);
const CELL = ['SLC', 'MLC', 'TLC', 'QLC'];

// Exact IDs observed on real drives. source = where the decode was seen.
export const KNOWN_IDS = Object.freeze({
  '98 49 a9 03 7e e5 08 16': { name: 'Kioxia BiCS6 162-layer TLC, 1 Tb die', source: 'flash ID read from an 8 TB drive' },
});

import { ARCHIVE_IDS } from './nand-known-ids.js';
const lookupKnown = key => KNOWN_IDS[key] ?? (ARCHIVE_IDS[key] ? { name: ARCHIVE_IDS[key].name, source: `VLO decode, own archive (seen ${ARCHIVE_IDS[key].seen}x)` } : null);

export function parseIdBytes(input) {
  const bytes = Array.isArray(input) ? input : String(input ?? '').trim().split(/[\s,]+/).filter(Boolean).map(x => parseInt(x.replace(/^0x/i, ''), 16));
  if (!bytes.length || bytes.some(b => !Number.isInteger(b) || b < 0 || b > 255)) throw new RangeError('flash ID must be bytes');
  return bytes;
}
const hex = bytes => bytes.map(b => b.toString(16).padStart(2, '0')).join(' ');

export function decodeFlashId(input) {
  const id = parseIdBytes(input);
  const key = hex(id.slice(0, 8));
  const maker = MAKERS[id[0]] ?? null;
  const out = { idHex: key, makerCode: `0x${id[0].toString(16).padStart(2, '0')}`, maker, known: lookupKnown(key.split(' ').concat(Array(8).fill('00')).slice(0, 8).join(' ')) };
  if (LEGACY.has(id[0]) && id.length >= 4) {
    out.diesPerCe = 1 << (id[2] & 3);
    out.cellType = CELL[(id[2] >> 2) & 3];
    out.pageKiB = 2 << (id[3] & 3);
    out.basis = 'legacy READ ID layout (bytes 2-3)';
  } else out.basis = maker ? 'maker only; this maker uses its own ID layout' : 'unknown maker code';
  return out;
}

// Summary across banks (one entry per chip enable): totals for the hardware view.
export function summarizeBanks(ids) {
  const decoded = ids.map(decodeFlashId);
  const distinct = [...new Set(decoded.map(d => d.idHex))];
  const dies = decoded.every(d => d.diesPerCe) ? decoded.reduce((n, d) => n + d.diesPerCe, 0) : null;
  return { chipEnables: decoded.length, distinctIds: distinct.length, mixed: distinct.length > 1, dies, parts: distinct.map(h => decoded.find(d => d.idHex === h)) };
}
