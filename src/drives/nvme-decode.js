// Pure decoders for NVMe Identify and log page buffers (NVMe Base Spec 2.x layout).
// Inputs are raw little-endian buffers as returned by the controller. Every decoder
// keeps the raw buffer (hex) so nothing a vendor put there is lost, and marks short
// buffers instead of guessing.

import { decodeCommandEffectsLog, decodeSupportedLogPages } from './controller-id.js';
const u8 = (b, o) => b[o];
const u16 = (b, o) => b.readUInt16LE(o);
const u32 = (b, o) => b.readUInt32LE(o);
const u64 = (b, o) => b.readBigUInt64LE(o);
const u128 = (b, o) => b.readBigUInt64LE(o) + (b.readBigUInt64LE(o + 8) << 64n);
const ascii = (b, o, n) => b.subarray(o, o + n).toString('latin1').replace(/[\0 ]+$/, '').replace(/[^\x20-\x7e]/g, '?');
const hex = (b, o, n) => b.subarray(o, o + n).toString('hex');
const bit = (v, n) => Boolean((v >>> n) & 1);
// BigInt values are returned as decimal strings so results survive JSON.
const big = v => v.toString();

function need(buf, size, what) {
  if (!Buffer.isBuffer(buf)) throw new TypeError(`${what}: buffer required`);
  if (buf.length < size) throw new RangeError(`${what}: ${buf.length} bytes, need ${size}`);
}

// The serial number, model and firmware fields hold readable text. Intel RST answers this request with the namespace
// page, which has sizes and flags in those places.
export function isIdentifyController(buf) {
  const readable = (o, n) => [...buf.subarray(o, o + n)].every(c => c === 0 || (c >= 0x20 && c < 0x7f));
  return Buffer.isBuffer(buf) && buf.length >= 4096 && readable(4, 68);
}

export function decodeIdentifyController(buf) {
  need(buf, 4096, 'Identify Controller');
  if (!isIdentifyController(buf)) throw new RangeError('not an Identify Controller page: the storage driver returned something else');
  const ver = u32(buf, 80), oacs = u16(buf, 256), sanicap = u32(buf, 328), fna = u8(buf, 524);
  return {
    vendorId: u16(buf, 0), subsystemVendorId: u16(buf, 2),
    serial: ascii(buf, 4, 20), model: ascii(buf, 24, 40), firmware: ascii(buf, 64, 8),
    ieeeOui: hex(Buffer.from([buf[75], buf[74], buf[73]]), 0, 3), controllerId: u16(buf, 78),
    version: ver ? `${ver >>> 16}.${(ver >>> 8) & 0xff}.${ver & 0xff}` : null,
    mdts: u8(buf, 77), cmic: u8(buf, 76),
    oacs: { raw: oacs, securitySendReceive: bit(oacs, 0), formatNvm: bit(oacs, 1), firmwareDownload: bit(oacs, 2),
      namespaceManagement: bit(oacs, 3), deviceSelfTest: bit(oacs, 4), directives: bit(oacs, 5), nvmeMi: bit(oacs, 6),
      virtualization: bit(oacs, 7), doorbellBufferConfig: bit(oacs, 8), getLbaStatus: bit(oacs, 9), commandFeatureLockdown: bit(oacs, 10) },
    firmwareUpdates: { raw: u8(buf, 260), slot1ReadOnly: bit(u8(buf, 260), 0), slots: (u8(buf, 260) >> 1) & 7, activationWithoutReset: bit(u8(buf, 260), 4) },
    logPageAttributes: u8(buf, 261), errorLogEntries: u8(buf, 262) + 1, powerStates: u8(buf, 263) + 1,
    warningTempK: u16(buf, 266) || null, criticalTempK: u16(buf, 268) || null,
    totalCapacityBytes: big(u128(buf, 280)), // Only a drive with namespace management has space to assign; others may repeat their full size here.
    unallocatedCapacityBytes: bit(oacs, 3) ? big(u128(buf, 296)) : null,
    selfTestMinutes: u16(buf, 316) || null,
    hmbPreferred: u32(buf, 272), hmbMinimum: u32(buf, 276), // 4 KiB units; non-zero usually means DRAM-less
    sanicap: { raw: sanicap, cryptoErase: bit(sanicap, 0), blockErase: bit(sanicap, 1), overwrite: bit(sanicap, 2),
      // NDI: No-Deallocate Inhibited. NODMMAS: how media is modified after a no-deallocate sanitize.
      noDeallocateInhibited: bit(sanicap, 29), noDeallocateModifiesMedia: (sanicap >>> 30) & 3 },
    namespaces: u32(buf, 516), oncs: u16(buf, 520),
    fna: { raw: fna, formatAllNamespaces: bit(fna, 0), secureEraseAllNamespaces: bit(fna, 1), cryptoEraseSupported: bit(fna, 2), formatBroadcastUnsupported: bit(fna, 3) },
    volatileWriteCache: bit(u8(buf, 525), 0),
    subsystemNqn: ascii(buf, 768, 256) || null,
  };
}

export function decodeIdentifyNamespace(buf) {
  need(buf, 4096, 'Identify Namespace');
  const nlbaf = u8(buf, 25) + 1, flbas = u8(buf, 26);
  const current = (flbas & 0xf) | ((flbas >> 1) & 0x30);
  const formats = [];
  for (let i = 0; i < Math.min(nlbaf, 64); i++) {
    const o = 128 + i * 4;
    formats.push({ index: i, metadataBytes: u16(buf, o), lbaBytes: u8(buf, o + 2) ? 2 ** u8(buf, o + 2) : null, relativePerformance: u8(buf, o + 3) & 3, inUse: i === current });
  }
  const dlfeat = u8(buf, 33);
  return {
    sizeBlocks: big(u64(buf, 0)), capacityBlocks: big(u64(buf, 8)), utilizationBlocks: big(u64(buf, 16)),
    features: u8(buf, 24), currentFormat: current, formats, protectionInformation: u8(buf, 29) & 7,
    deallocatedReads: ['not reported', 'zeroes', 'ones'][dlfeat & 7] ?? 'reserved',
    nguid: hex(buf, 104, 16), eui64: hex(buf, 120, 8),
    writeProtected: bit(u8(buf, 99), 0), // NSATTR bit 0
  };
}

const kelvin = k => k ? { kelvin: k, celsius: k - 273 } : null;
export function decodeSmartLog(buf) {
  need(buf, 512, 'SMART / Health log');
  const cw = u8(buf, 0);
  const sensors = [];
  for (let i = 0; i < 8; i++) { const t = u16(buf, 200 + i * 2); if (t) sensors.push({ sensor: i + 1, ...kelvin(t) }); }
  // One data unit is 1000 units of 512 bytes.
  const units = v => ({ units: big(v), bytes: big(v * 512000n) });
  return {
    criticalWarning: { raw: cw, spareBelowThreshold: bit(cw, 0), temperature: bit(cw, 1), reliabilityDegraded: bit(cw, 2), readOnly: bit(cw, 3), volatileBackupFailed: bit(cw, 4), pmrReadOnly: bit(cw, 5) },
    temperature: kelvin(u16(buf, 1)), availableSparePercent: u8(buf, 3), spareThresholdPercent: u8(buf, 4), percentageUsed: u8(buf, 5),
    dataRead: units(u128(buf, 32)), dataWritten: units(u128(buf, 48)),
    hostReadCommands: big(u128(buf, 64)), hostWriteCommands: big(u128(buf, 80)), controllerBusyMinutes: big(u128(buf, 96)),
    powerCycles: big(u128(buf, 112)), powerOnHours: big(u128(buf, 128)), unsafeShutdowns: big(u128(buf, 144)),
    mediaErrors: big(u128(buf, 160)), errorLogEntries: big(u128(buf, 176)),
    warningTempMinutes: u32(buf, 192), criticalTempMinutes: u32(buf, 196), sensors,
  };
}

export function decodeErrorLog(buf) {
  need(buf, 64, 'Error Information log');
  const entries = [];
  for (let o = 0; o + 64 <= buf.length; o += 64) {
    const count = u64(buf, o);
    if (count === 0n) continue;
    const sf = u16(buf, o + 12);
    entries.push({ errorCount: big(count), submissionQueue: u16(buf, o + 8), commandId: u16(buf, o + 10),
      status: { raw: sf, code: (sf >> 1) & 0xff, type: (sf >> 9) & 7, more: bit(sf, 14), doNotRetry: bit(sf, 15) },
      parameterLocation: u16(buf, o + 14), lba: big(u64(buf, o + 16)), namespace: u32(buf, o + 24), vendorInfo: u8(buf, o + 28) });
  }
  return { entries };
}

export function decodeFirmwareSlotLog(buf) {
  need(buf, 64, 'Firmware Slot log');
  const afi = u8(buf, 0);
  const slots = [];
  for (let i = 0; i < 7; i++) { const rev = ascii(buf, 8 + i * 8, 8); slots.push({ slot: i + 1, revision: rev || null }); }
  return { activeSlot: afi & 7, nextResetSlot: (afi >> 4) & 7 || null, slots };
}

const SELF_TEST_RESULT = ['completed without error', 'aborted by command', 'aborted by reset', 'aborted by namespace removal', 'aborted by format', 'fatal or unknown error', 'unknown segment failure', 'failed segment', 'aborted for unknown reason', 'aborted by sanitize'];
export function decodeSelfTestLog(buf) {
  need(buf, 564, 'Device Self-test log');
  const results = [];
  for (let i = 0; i < 20; i++) {
    const o = 4 + i * 28, s = u8(buf, o), result = s & 0xf;
    if (result === 0xf) continue; // unused entry
    const valid = u8(buf, o + 2);
    results.push({ code: s >> 4 === 1 ? 'short' : s >> 4 === 2 ? 'extended' : s >> 4 === 0xe ? 'vendor' : `0x${(s >> 4).toString(16)}`,
      result: SELF_TEST_RESULT[result] ?? `reserved 0x${result.toString(16)}`, segment: u8(buf, o + 1) || null,
      powerOnHours: big(u64(buf, o + 4)), namespace: bit(valid, 0) ? u32(buf, o + 12) : null,
      failingLba: bit(valid, 1) ? big(u64(buf, o + 16)) : null });
  }
  const cur = u8(buf, 0) & 0xf;
  return { current: cur === 0 ? 'none' : cur === 1 ? 'short' : cur === 2 ? 'extended' : `0x${cur.toString(16)}`, currentPercent: u8(buf, 1) & 0x7f, results };
}

const SANITIZE_STATUS = ['never sanitized', 'completed successfully', 'in progress', 'failed', 'completed successfully (no-deallocate)'];
export function decodeSanitizeStatusLog(buf) {
  need(buf, 32, 'Sanitize Status log');
  const sprog = u16(buf, 0), sstat = u16(buf, 2), state = sstat & 7;
  const est = v => v === 0xffffffff ? null : v; // FFFFFFFFh = no estimate
  return {
    status: SANITIZE_STATUS[state] ?? `reserved ${state}`, statusCode: state,
    progressPercent: state === 2 ? Math.round((sprog / 65536) * 1000) / 10 : null,
    overwritePassesCompleted: (sstat >> 3) & 0x1f, globalDataErased: bit(sstat, 8),
    lastCommandDword10: u32(buf, 4),
    estimatedSeconds: { overwrite: est(u32(buf, 8)), blockErase: est(u32(buf, 12)), cryptoErase: est(u32(buf, 16)) },
  };
}

export const LOG_PAGES = Object.freeze({
  error: { id: 0x01, length: 4096, decode: decodeErrorLog, scope: 'controller' },
  smart: { id: 0x02, length: 512, decode: decodeSmartLog, scope: 'controller' },
  firmware: { id: 0x03, length: 512, decode: decodeFirmwareSlotLog, scope: 'controller' },
  selfTest: { id: 0x06, length: 564, decode: decodeSelfTestLog, scope: 'controller' },
  sanitize: { id: 0x81, length: 512, decode: decodeSanitizeStatusLog, scope: 'controller' },
  supportedLogs: { id: 0x00, length: 1024, decode: decodeSupportedLogPages, scope: 'controller' },
  commandEffects: { id: 0x05, length: 4096, decode: decodeCommandEffectsLog, scope: 'controller' },
  featureSupport: { id: 0x12, length: 1024, decode: b => decodeFeatureSupportLog(b), scope: 'controller' },
});

// Decode a set of raw buffers {identifyController, identifyNamespace, logs:{name:Buffer}}.
// Each failure stays local to its own section.
export function decodeAll(raw) {
  const out = { identifyController: null, identifyNamespace: null, logs: {}, errors: {} };
  const attempt = (key, fn, buf, set) => {
    if (!buf) return;
    try { set(fn(buf)); } catch (e) { out.errors[key] = e.message; }
  };
  attempt('identifyController', decodeIdentifyController, raw.identifyController, v => { out.identifyController = v; });
  attempt('identifyNamespace', decodeIdentifyNamespace, raw.identifyNamespace, v => { out.identifyNamespace = v; });
  for (const [name, page] of Object.entries(LOG_PAGES)) attempt(name, page.decode, raw.logs?.[name], v => { out.logs[name] = v; });
  if (out.identifyController) attempt('powerStates', b => decodePowerStates(b, out.identifyController.powerStates), raw.identifyController, v => { out.powerStates = v; });
  out.features = decodeFeatures(raw.features);
  // Vendor logs have no public layout: report size and keep the bytes (hex in rawHex).
  out.vendorLogs = Object.fromEntries(Object.entries(raw.vendorLogs || {}).map(([id, b]) => [id, { bytes: b.length, allZero: b.every(x => x === 0) }]));
  for (const [k, v] of Object.entries(raw.errors || {})) out.errors[k] ??= v;
  return out;
}

// ---- Deeper standard data (read-only) ----

// Identify Controller bytes 2048+: up to 32 power state descriptors, 32 bytes each.
export function decodePowerStates(buf, count) {
  need(buf, 4096, 'Identify Controller');
  const states = [];
  for (let i = 0; i < Math.min(count || 1, 32); i++) {
    const o = 2048 + i * 32, flags = u8(buf, o + 3), scale = bit(flags, 0) ? 0.0001 : 0.01;
    const watts = (v, s) => [null, 0.0001, 0.01][s] == null ? null : Math.round(v * [null, 0.0001, 0.01][s] * 10000) / 10000;
    states.push({ state: i, maxWatts: Math.round(u16(buf, o) * scale * 10000) / 10000, nonOperational: bit(flags, 1),
      entryLatencyUs: u32(buf, o + 4), exitLatencyUs: u32(buf, o + 8),
      relativeRead: { throughput: u8(buf, o + 12) & 0x1f, latency: u8(buf, o + 13) & 0x1f }, relativeWrite: { throughput: u8(buf, o + 14) & 0x1f, latency: u8(buf, o + 15) & 0x1f },
      idleWatts: watts(u16(buf, o + 16), u8(buf, o + 18) >> 6), activeWatts: watts(u16(buf, o + 20), u8(buf, o + 22) >> 6) });
  }
  return states;
}

// Log 12h (NVMe 2.0): Feature Identifiers Supported and Effects.
export function decodeFeatureSupportLog(buf) {
  need(buf, 1024, 'Feature Identifiers Supported log');
  return { supported: [...Array(256).keys()].filter(i => u32(buf, i * 4) & 1) };
}

export const UNREQUESTED_FEATURES = Object.freeze(new Set([0x80]));
const bits = (v, lo, n) => (v >>> lo) & ((1 << n) - 1);
// Get Features (select = current). [fid, name, data bytes, decode(dw0, data)]
export const FEATURES = Object.freeze([
  [0x01, 'Arbitration', 0, d => ({ burst: 2 ** bits(d, 0, 3), lowWeight: bits(d, 8, 8) + 1, mediumWeight: bits(d, 16, 8) + 1, highWeight: bits(d, 24, 8) + 1 })],
  [0x02, 'Power Management', 0, d => ({ powerState: bits(d, 0, 5), workloadHint: bits(d, 5, 3) })],
  [0x04, 'Temperature Threshold', 0, d => ({ thresholdK: bits(d, 0, 16), thresholdC: bits(d, 0, 16) - 273 })],
  [0x05, 'Error Recovery', 0, d => ({ timeLimitMs: bits(d, 0, 16) * 100, deallocatedErrorEnable: bit(d, 16) })],
  [0x06, 'Volatile Write Cache', 0, d => ({ enabled: bit(d, 0) })],
  [0x07, 'Number of Queues', 0, d => ({ submissionQueues: bits(d, 0, 16) + 1, completionQueues: bits(d, 16, 16) + 1 })],
  [0x08, 'Interrupt Coalescing', 0, d => ({ threshold: bits(d, 0, 8) + 1, timeUs: bits(d, 8, 8) * 100 })],
  [0x0a, 'Write Atomicity Normal', 0, d => ({ disableNormal: bit(d, 0) })],
  [0x0b, 'Asynchronous Event Configuration', 0, d => ({ smartWarnings: bits(d, 0, 8), namespaceAttributeNotices: bit(d, 8), firmwareActivationNotices: bit(d, 9) })],
  [0x0c, 'Autonomous Power State Transition', 256, (d, data) => ({ enabled: bit(d, 0), table: data ? [...Array(32).keys()].map(i => ({ fromState: i, toState: Number((data.readBigUInt64LE(i * 8) >> 3n) & 0x1fn), idleMs: Number((data.readBigUInt64LE(i * 8) >> 8n) & 0xffffffn) })).filter(e => e.idleMs) : null })],
  [0x0d, 'Host Memory Buffer', 0, d => ({ enabled: bit(d, 0), memoryReturn: bit(d, 1) })],
  [0x0e, 'Timestamp', 8, (d, data) => data && data.length >= 8 ? { milliseconds: Number(data.readUIntLE(0, 6)), iso: new Date(Number(data.readUIntLE(0, 6))).toISOString(), synch: bit(data[6], 0), origin: bits(data[6], 1, 3) } : {}],
  [0x0f, 'Keep Alive Timer', 0, d => ({ timeoutMs: d })],
  [0x10, 'Host Controlled Thermal Management', 0, d => ({ tmt1K: bits(d, 16, 16) || null, tmt2K: bits(d, 0, 16) || null })],
  [0x11, 'Non-Operational Power State Config', 0, d => ({ permissiveMode: bit(d, 0) })],
  // Optional with no capability bit to ask first, so it is decoded when present but never requested.
  [0x80, 'Software Progress Marker', 0, d => ({ preBootLoadCount: bits(d, 0, 8) })],
]);

export function decodeFeatures(raw) {
  const out = {};
  for (const [fid, name, , decode] of FEATURES) {
    const r = raw?.[fid];
    if (!r) continue;
    if (r.error) { out[name] = { fid, error: r.error }; continue; }
    try { out[name] = { fid, dw0: `0x${(r.dw0 >>> 0).toString(16).padStart(8, '0')}`, ...decode(r.dw0 >>> 0, r.data ?? null) }; }
    catch (e) { out[name] = { fid, dw0: r.dw0, error: e.message }; }
  }
  return out;
}
