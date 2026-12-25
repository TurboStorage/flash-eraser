// Controller and flash information add-on, stage 1 (standard commands only).
// Identifies the controller family from Identify Controller (PCI vendor ID, model,
// firmware) and reads which vendor-specific admin opcodes and log pages the drive
// itself advertises. It never sends a vendor command and never probes.
//
// Stage 2 (flash ID via vendor commands, as in VLO's tools and ssd-flash-id) is
// described per family below as a plan only. Those commands are undocumented, need
// pass-through (admin/root), some write a request buffer first, and blind probing
// has hung controllers (ssd-flash-id issue #1, Realtek V2 commit). They stay off
// until a family is validated on a sacrificial drive.

const u32 = (b, o) => b.readUInt32LE(o);

// PCI vendor IDs as reported in Identify Controller VID. Brand VIDs say who made the
// drive, not which controller is inside.
export const PCI_VENDORS = Object.freeze({
  0x1987: { name: 'Vendor-P', kind: 'controller' }, 0x126f: { name: 'Silicon Motion', kind: 'controller' },
  0x10ec: { name: 'Realtek', kind: 'controller' }, 0x1e4b: { name: 'Maxio', kind: 'controller' },
  0x1dbe: { name: 'InnoGrit', kind: 'controller' }, 0x1b4b: { name: 'Marvell', kind: 'controller' },
  0x144d: { name: 'Samsung', kind: 'brand+controller' }, 0x15b7: { name: 'Western Digital / SanDisk', kind: 'brand+controller' },
  0x1c5c: { name: 'SK hynix', kind: 'brand+controller' }, 0x1344: { name: 'Micron', kind: 'brand+controller' },
  0x1e0f: { name: 'Kioxia', kind: 'brand+controller' }, 0x1179: { name: 'Toshiba', kind: 'brand+controller' },
  0x8086: { name: 'Intel', kind: 'brand+controller' }, 0x025e: { name: 'Solidigm', kind: 'brand+controller' },
  0x1e49: { name: 'YMTC', kind: 'brand+controller' }, 0x2646: { name: 'Kingston', kind: 'brand' },
  0x14a4: { name: 'Lite-On', kind: 'brand' }, 0x1c44: { name: 'Enmotus', kind: 'brand' }, 0x1cc1: { name: 'ADATA', kind: 'brand' }, 0x1bb1: { name: 'Seagate', kind: 'brand' },
});

// Stage-2 plans. "opcodes" are the vendor admin opcodes the public research uses; a
// family is only reachable when the drive advertises them (CSUPP) — required on Windows.
export const FLASH_ID_PLANS = Object.freeze({
  'vendor-p': { opcodes: [0xd2], writesRequestBuffer: false, confidence: 'low', note: 'Read 4 KB with a CRC16 in CDW15; response parsing is heuristic.' },
  smi: { opcodes: [0xc2], writesRequestBuffer: false, confidence: 'medium', note: 'Single read; offsets differ on SM2508.' },
  realtek: { opcodes: [0xfc, 0xfa], writesRequestBuffer: false, confidence: 'medium', note: 'Unlock then read; V2 commands have hung some RTS5772 drives, V1 must go first.' },
  maxio: { opcodes: [0xc1, 0xc2], writesRequestBuffer: true, confidence: 'low', note: 'Writes a request buffer per channel/CE before each read.' },
  marvell: { opcodes: [0xfe, 0xfd], writesRequestBuffer: true, confidence: 'medium', note: 'Writes a request buffer, then reads.' },
  innogrit: { opcodes: [0xf2], writesRequestBuffer: false, confidence: 'medium', note: 'Single read with a signature in CDW14/15.' },
  tenafe: { opcodes: [0xc1, 0xc2], writesRequestBuffer: true, confidence: 'low', note: 'Config write then read; ROM-state drives use another protocol.' },
});

export function identifyControllerFamily(id) {
  if (!id) return { family: null, vendor: null, basis: 'Identify Controller not read' };
  const vendor = PCI_VENDORS[id.vendorId] ?? null;
  const fw = id.firmware || '', model = id.model || '';
  const rules = [
    ['realtek', /^REALTEK_RL/i.test(fw) || id.vendorId === 0x10ec, 'firmware prefix REALTEK_RL or VID 10EC'],
    ['smi', /^(22\d\d|25\d\d|83\d\d)[A-Z0-9]*ROM:/i.test(fw) || /\bSM2[2-5]\d\d/i.test(model) || id.vendorId === 0x126f, 'SMI firmware/model pattern or VID 126F'],
    ['tenafe', model === 'Merak Nvme Ssd Controller', 'Tenafe ROM-state model string'],
    ['vendor-p', id.vendorId === 0x1987, 'VID 1987'],
    ['maxio', id.vendorId === 0x1e4b, 'VID 1E4B'],
    ['innogrit', id.vendorId === 0x1dbe, 'VID 1DBE'],
    ['marvell', id.vendorId === 0x1b4b, 'VID 1B4B'],
  ];
  const hit = rules.find(([, ok]) => ok);
  return { family: hit?.[0] ?? null, vendor: vendor?.name ?? `unknown (0x${id.vendorId.toString(16).padStart(4, '0')})`, vendorKind: vendor?.kind ?? null,
    boardVendor: PCI_VENDORS[id.subsystemVendorId]?.kind === 'controller' ? PCI_VENDORS[id.subsystemVendorId].name : null,
    basis: hit ? hit[2] : vendor?.kind === 'brand' ? 'brand vendor ID; controller not identifiable from Identify alone' : 'no rule matched' };
}

// Log 05h. Each 4-byte entry: bit0 CSUPP, bit1 LBCC, bit2 NCC, bit3 NIC, bit4 CCC,
// bits 18:16 CSE, bit19 UUID selection.
export function decodeCommandEffectsLog(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 2048) throw new RangeError('Commands Supported and Effects log: need 2048 bytes');
  const entry = (base, op) => {
    const v = u32(buf, base + op * 4);
    return { opcode: op, raw: v, changesData: Boolean(v & 2), changesNamespace: Boolean(v & 4), changesInventory: Boolean(v & 8), changesCapabilities: Boolean(v & 0x10), submission: ['none', 'one namespace', 'all namespaces'][(v >> 16) & 7] ?? 'reserved' };
  };
  const list = base => [...Array(256).keys()].filter(op => u32(buf, base + op * 4) & 1).map(op => entry(base, op));
  const admin = list(0), io = list(1024);
  return { adminSupported: admin.map(e => e.opcode), ioSupported: io.map(e => e.opcode),
    vendorAdmin: admin.filter(e => e.opcode >= 0xc0), vendorIo: io.filter(e => e.opcode >= 0x80) };
}

// Log 00h (NVMe 2.0). Bit0 LSUPP per log ID.
export function decodeSupportedLogPages(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 1024) throw new RangeError('Supported Log Pages: need 1024 bytes');
  const ids = [...Array(256).keys()].filter(i => u32(buf, i * 4) & 1);
  return { supported: ids, vendor: ids.filter(i => i >= 0xc0) };
}

// JEDEC manufacturer byte (first NAND ID byte) -> maker. Public JEDEC JEP106 bank-1 codes.
export const NAND_MAKERS = Object.freeze({ 0x2c: 'Micron', 0x89: 'Intel', 0x98: 'Kioxia / Toshiba', 0x45: 'SanDisk / WD', 0xad: 'SK hynix', 0xec: 'Samsung', 0x9b: 'YMTC', 0xb5: 'SpecTek', 0xc2: 'Macronix', 0xef: 'Winbond', 0x01: 'Spansion', 0x92: 'ESMT', 0xc8: 'ESMT / GigaDevice' });
export function nandMaker(idBytes) { return Array.isArray(idBytes) && idBytes.length ? NAND_MAKERS[idBytes[0]] ?? null : null; }

export function controllerReport({ identifyController, commandEffects = null, supportedLogs = null }) {
  const ident = identifyControllerFamily(identifyController);
  const plan = ident.family ? FLASH_ID_PLANS[ident.family] : null;
  let advertised = null;
  if (plan && commandEffects) advertised = plan.opcodes.every(op => commandEffects.adminSupported.includes(op));
  return { ...ident, firmware: identifyController?.firmware ?? null, model: identifyController?.model ?? null,
    vendorAdminOpcodes: commandEffects ? commandEffects.vendorAdmin.map(e => `0x${e.opcode.toString(16)}`) : null,
    vendorLogPages: supportedLogs ? supportedLogs.vendor.map(i => `0x${i.toString(16)}`) : null,
    flashId: plan ? { status: 'not run', ...plan, opcodes: plan.opcodes.map(o => `0x${o.toString(16)}`),
      advertisedByDrive: advertised, windowsReachable: advertised === true ? 'only if the drive advertises the opcodes (yes) and run as administrator' : advertised === false ? 'no: the drive does not advertise these opcodes, StorNVMe will refuse them' : 'unknown: Commands Supported and Effects log not read' } : null };
}

// Controller model from the PCI device ID the OS reports (Windows PnP / Linux sysfs).
// Only IDs confirmed on real drives or widely published are listed.
export const PCI_CONTROLLERS = Object.freeze({ '0x1987:0x5012': 'Vendor-P E12', '0x1987:0x5016': 'Vendor-P E16', '0x1987:0x5018': 'Vendor-P E18', '0x1987:0x5026': 'Vendor-P E26', '0x1987:0x5027': 'Vendor-P E27T', '0x1b4b:0x1092': 'Marvell 88SS1092', '0x144d:0xa80a': 'Samsung Elpis', '0x1c44:0x1100': 'Vendor-P E12S (Enmotus FuzeDrive)' });
export function controllerModelFromPci(pci) {
  if (!pci?.vendorId || !pci?.deviceId) return null;
  const key = `${pci.vendorId.toLowerCase()}:${pci.deviceId.toLowerCase()}`;
  // A brand can build on the controller maker's own board: the subsystem ID (device, then vendor) then names the chip.
  const board = /^0x([0-9a-f]{4})([0-9a-f]{4})$/i.exec(pci.subsystem ?? '');
  return { pciId: key, model: PCI_CONTROLLERS[key] ?? (board ? PCI_CONTROLLERS[`0x${board[2]}:0x${board[1]}`.toLowerCase()] : null) ?? null };
}
