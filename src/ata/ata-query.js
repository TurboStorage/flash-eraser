// SATA drive data for the device view: IDENTIFY DEVICE, and on SSDs SMART values and thresholds and the GPL
// log directory (log 00h). Read only: the tool sends only the allowlisted read commands (ata-commands.js), including the native max and DCO reads for the hidden-area check (ata-hidden.js). Every read goes through the
// allowlist in ata-commands.js (via the platform reader), every gate reads a drive-reported bit, and no SMART
// ENABLE is ever sent. Device Statistics (log 04h) is never read (ACS-4 r14 9.5 saves statistics on read).
// A failed read is kept as a reason on its own section; nothing is thrown to the caller.
import { busFamily, decodeAtaIdentify, decodeAtaErase } from './ata.js';
import { decodeSmartValues, decodeSmartThresholds, decodeGplDirectory } from './ata-smart.js';
import { linuxSataGate, readLinuxAtaRegs } from '../linux/linux-ata-read.js';
import { readHiddenArea } from './ata-hidden.js';
import { readFile as fsReadFile } from 'node:fs/promises';

const SPIN_WHY = 'reading could spin up a sleeping hard drive';

function failure(error) {
  const text = String(error?.stderr || error?.message || error || '').trim().split('\n')[0];
  if (error?.code === 'ENOENT') return { reason: 'sg_raw not installed (apt install sg3-utils)' };
  if (/access is denied|administrator|permission|not permitted|operation not permitted/i.test(text)) return { reason: 'needs administrator (unknown, not unsupported)', detail: text.slice(0, 200) };
  return { reason: 'read failed', detail: text.slice(0, 200) };
}

async function section(name, read, decode) {
  try { return { status: 'reported', ...decode(await read(name)) }; }
  catch (e) { return { status: 'unavailable', ...failure(e) }; }
}

// Serial and model compare with spaces removed and case folded; an empty or missing value never matches.
function normalizeId(s) {
  if (typeof s !== 'string') return null;
  const n = s.replace(/\s+/g, '').toUpperCase();
  return n === '' ? null : n;
}

// device: the disk record from discovery (bus, path, serial, model). deps: readAta(name, options) -> {raw},
// driverService (Windows PnP service, e.g. storahci), sysfsGate() (Linux), close() (optional: ends the reader's
// session; bindAtaReader supplies it). Returns the observation under `ata`.
// The close runs in a finally, so every early return (identity, partial, not SSD) ends the session too.
export async function queryAtaDrive(device, deps) {
  try { return await queryAtaDriveBody(device, deps); }
  finally { if (typeof deps?.close === 'function') await deps.close().catch(() => {}); }
}

async function queryAtaDriveBody(device, deps) {
  const { platform, readAta, readAtaRegs = null, driverService = null, sysfsGate = null } = deps;
  const base = { source: platform === 'win32' ? 'Windows IOCTL_ATA_PASS_THROUGH (0x4D02C, buffer ATA_PASS_THROUGH_EX), read only' : 'sg_raw SAT ATA PASS-THROUGH (16), read only',
    notice: 'The tool sends only these read commands: IDENTIFY DEVICE, SMART READ DATA, SMART READ THRESHOLDS and READ LOG EXT (log 00h); on SSDs also GET NATIVE MAX ADDRESS EXT (or READ NATIVE MAX ADDRESS EXT / READ NATIVE MAX ADDRESS when the drive reports no Accessible Max Address) and DEVICE CONFIGURATION IDENTIFY when the drive reports DCO. It enables no SMART, never sends SET MAX, SET ACCESSIBLE MAX, FREEZE, or DCO SET, RESTORE or FREEZE, sends no security or sanitize command, and changes no drive state.' };
  if (busFamily(device?.bus) !== 'ata') return { status: 'unavailable', reason: 'not a SATA or ATA disk', ...base };
  if (typeof readAta !== 'function') return { status: 'unavailable', reason: 'not a PhysicalDrive path', ...base };
  if (platform === 'win32') {
    if (driverService == null) return { status: 'unavailable', reason: 'controller driver not reported', ...base };
    if (driverService !== 'storahci') return { status: 'unavailable', reason: `driver ${driverService}: ATA reads are not supported through it yet`, ...base };
  } else {
    const gate = sysfsGate ? await sysfsGate() : { ok: false, reason: 'no sysfs gate' };
    if (!gate.ok) return { status: 'unavailable', reason: gate.reason, ...base };
  }

  const errors = {};
  let identifyRaw = null;
  const idSection = await section('identify', (n) => readAta(n), (r) => { identifyRaw = r.raw; return { raw: r.raw.toString('hex'), identify: decodeAtaIdentify(r.raw) }; });
  if (idSection.status !== 'reported') return { ...base, status: 'unavailable', reason: idSection.reason, detail: idSection.detail ?? null, sections: { identify: idSection } };
  const id = idSection.identify;
  if (id.blank || id.packetDevice || id.incomplete || id.checksum === 'bad') {
    const reason = id.blank ? `IDENTIFY block is all ${id.blank === 'zero' ? 'zero' : 'FF'} (no data)` : id.packetDevice ? 'packet device (ATAPI)' : id.incomplete ? 'IDENTIFY incomplete (power-up in standby)' : 'IDENTIFY checksum bad';
    return { ...base, status: 'partial', reason, sections: { identify: idSection } };
  }

  // Identity: the IDENTIFY serial and model must match the discovery record before any other read is sent.
  const mismatched = [];
  if (normalizeId(device.serial) === null || normalizeId(device.serial) !== normalizeId(id.strings.serial.text)) mismatched.push('serial');
  if (normalizeId(device.model) === null || normalizeId(device.model) !== normalizeId(id.strings.model.text)) mismatched.push('model');
  if (mismatched.length) {
    return { ...base, status: 'identity-mismatch', reason: `IDENTIFY ${mismatched.join(' and ')} does not match the inventory record; no SMART or log reads were sent`, sections: { identify: idSection } };
  }

  const sections = { identify: idSection };
  // Rotating drives (word 217 not 0001h, or unknown): SMART and log reads could spin up a sleeping drive, so
  // only IDENTIFY is read. SSDs (word 217 = 0001h, non-rotating) read SMART and the log directory.
  if (id.media.kind !== 'ssd') {
    sections.smart = { status: 'not-read', reason: `SMART not read: ${SPIN_WHY}` };
    sections.gplDirectory = { status: 'not-read', reason: `GPL log directory not read: ${SPIN_WHY}` };
  } else {
    // SMART: only when the drive reports it enabled (word 85 bit 0). Never SMART ENABLE.
    if (id.features.smartEnabled === true) {
      sections.smart = await section('smart-read-data', (n) => readAta(n), (r) => decodeSmartValues(r.raw));
      sections.thresholds = await section('smart-read-thresh', (n) => readAta(n), (r) => decodeSmartThresholds(r.raw));
    } else sections.smart = { status: 'not-enabled', reason: id.features.smartEnabled === false ? 'SMART is disabled on the drive (word 85 bit 0 = 0); this tool does not enable it' : 'SMART enabled bit unknown' };
    // GPL: READ LOG EXT needs word 84 bit 5. Only the log directory (00h) is read.
    if (id.features.gpl === true) sections.gplDirectory = await section('read-log-ext', (n) => readAta(n, { log: 0x00 }), (r) => decodeGplDirectory(r.raw));
    else sections.gplDirectory = { status: 'not-supported', reason: 'GPL (word 84 bit 5) not reported' };
  }

  // Hidden area: native max, then DCO. The same spin-up rule as SMART: rotating drives are not asked.
  // observation.hiddenArea is the planner input (erase-plan hiddenArea); anything not settled is checked: false.
  let hiddenArea;
  if (id.media.kind !== 'ssd') {
    hiddenArea = { checked: false, sectors: null, reason: `hidden area not read: ${SPIN_WHY}` };
    sections.hiddenArea = { status: 'not-read', reason: hiddenArea.reason };
  } else if (typeof readAtaRegs !== 'function') {
    hiddenArea = { checked: false, sectors: null, reason: 'register-return reads not bound' };
    sections.hiddenArea = { status: 'not-checked', reason: hiddenArea.reason };
  } else {
    const h = await readHiddenArea({
      accessibleSectors: id.capacity.accessibleSectors,
      // IDENTIFY words 100-103 (48-bit max), only when the 48-bit feature set is reported (word 83 bit 10).
      max48Sectors: id.features.lba48 === true ? id.capacity.lba48 : null,
      gates: { amac: id.hiddenArea.amacSupported, hpa: id.hiddenArea.hpaSupported, lba48: id.features.lba48, dco: id.hiddenArea.dcoSupported },
      readRegs: readAtaRegs, readData: readAta,
    });
    hiddenArea = h.planner;
    sections.hiddenArea = { status: h.planner.checked ? 'reported' : 'not-checked', ...(h.planner.checked ? {} : { reason: h.planner.reason }), reads: h.reads, native: h.native, dco: h.dco };
  }
  for (const [k, v] of Object.entries(sections)) if (v.status === 'unavailable') errors[k] = v.reason;
  // ataErase: the erase-plan facts from the same IDENTIFY block (erase-plan takes it as ataErase).
  const words = new Uint16Array(256);
  for (let i = 0; i < 256; i++) words[i] = identifyRaw.readUInt16LE(i * 2);
  return { ...base, status: 'reported', sections, errors, hiddenArea, ataErase: decodeAtaErase(words) };
}

// Thin wrapper the server uses: picks the platform reader for the disk, then queryAtaDrive.
// Planner inputs an ATA observation carries (erase-plan planErase: ataErase, hiddenArea). Used at every server plan site.
export function ataPlanInputs(info) {
  return { ataErase: info?.ataErase ?? null, hiddenArea: info?.hiddenArea ?? null };
}

export function bindAtaReader(device, { platform, windowsOpen = null, windowsRead, windowsRegs, linuxRead, linuxRegs = readLinuxAtaRegs, driverService, readFile }) {
  if (platform === 'win32') {
    const m = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device.path || '');
    if (!m) return { readAta: null, reason: 'not a PhysicalDrive path' };
    const disk = Number(m[1]);
    if (windowsOpen) {
      // One PowerShell session per query. It opens at the first read, so a query that stops before any
      // read starts no process; queryAtaDrive closes it.
      let session = null;
      const get = () => { session ??= windowsOpen(disk); return session; };
      return { readAta: (name, options) => get().read(name, options), readAtaRegs: (name) => get().regs(name), driverService, close: async () => { if (session) await session.close(); } };
    }
    return { readAta: (name, options) => windowsRead(disk, name, options), readAtaRegs: windowsRegs ? (name) => windowsRegs(disk, name) : null, driverService };
  }
  const read = readFile ?? fsReadFile;
  return { readAta: (name, options) => linuxRead(device.path, name, options), readAtaRegs: (name) => linuxRegs(device.path, name), sysfsGate: () => linuxSataGate(device.path, { readFile: read }) };
}
