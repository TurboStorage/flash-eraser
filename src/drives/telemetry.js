// NVMe telemetry (log 07h host-initiated, 08h controller-initiated) and Persistent
// Event Log (0Dh). Read only for user data. Two steps change controller state and are
// opt-in: Telemetry "create" (LSP 1 on 07h) replaces the drive's previous host
// snapshot, and the Persistent Event Log needs a reporting context (LSP 1 establishes
// it, LSP 2 releases it; we always release).
// Layouts: NVMe Base spec; field offsets checked against libnvme types.h
// (struct nvme_telemetry_log, nvme_persistent_event_log, nvme_persistent_event_entry)
// and the event walk in nvme-cli plugins/cmds-log/log-print-stdout.c (facts only).
// Windows: IOCTL_STORAGE_QUERY_PROPERTY Get Log Page; SubValue = offset low,
//   SubValue2 = offset high, SubValue3 = LSI, SubValue4 = RAE (bit 0) | LSP << 1
//   (Microsoft Learn "Working with NVMe drives").
// Linux: nvme-cli get-log with --lsp, --lpo and --xfer-len (root).
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { windowsPowershellPath } from './devices.js';
const run = promisify(execFile);

export const LOG = Object.freeze({ telemetryHost: 0x07, telemetryController: 0x08, persistentEvent: 0x0d });
export const BLOCK = 512;
export const DEFAULT_MAX_BYTES = 64 * 1024 * 1024;

// Identify Controller byte 261 (LPA): bit 2 extended Get Log Page data (needed for any
// read at a non-zero offset), bit 3 telemetry 07h/08h, bit 4 persistent event log,
// bit 6 telemetry data area 4.
export function telemetrySupport(idBuf) {
  if (!Buffer.isBuffer(idBuf) || idBuf.length < 4096) return { telemetry: null, persistentEvent: null, dataArea4: null, extendedData: null, lpa: null, mdtsUnits: null };
  const lpa = idBuf[261];
  return { telemetry: !!(lpa & 0x08), persistentEvent: !!(lpa & 0x10), dataArea4: !!(lpa & 0x40), extendedData: !!(lpa & 0x04), lpa, mdtsUnits: idBuf[77] };
}

// NVMe timestamp: bits 47:0 milliseconds since 1970, bit 48 synch, bits 51:49 origin.
export function decodeTimestamp(buf, off) {
  if (buf.length < off + 8) return null;
  const lo = buf.readUInt32LE(off), hi = buf.readUInt16LE(off + 4), attr = buf[off + 6];
  const ms = hi * 2 ** 32 + lo;
  const origin = (attr >> 1) & 0x7;
  return { ms, iso: origin === 0 ? null : new Date(ms).toISOString(), synch: !!(attr & 1),
    origin: ({ 0: 'not set since reset (time since power-on)', 1: 'set by host', 2: 'set by host, then advanced by controller' })[origin] ?? `origin ${origin}` };
}

const hex = b => Buffer.from(b).toString('hex');
const ascii = (b, o, n) => b.subarray(o, o + n).toString('latin1').replace(/\0/g, '').trim();
const u64 = (b, o) => b.readBigUInt64LE(o).toString();

export function decodeTelemetryHeader(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < BLOCK) throw new RangeError('telemetry header needs 512 bytes');
  const area = [buf.readUInt16LE(8), buf.readUInt16LE(10), buf.readUInt16LE(12), buf.readUInt32LE(16)];
  return {
    logId: buf[0], ieeeOui: hex(Buffer.from([buf[7], buf[6], buf[5]])),
    lastBlock: { area1: area[0], area2: area[1], area3: area[2], area4: area[3] },
    // Area N ends at block lastBlock[N]; block 0 is this header, so bytes = (last + 1) * 512.
    bytesThrough: area.map(b => (b + 1) * BLOCK),
    scope: buf[380], hostGeneration: buf[381], controllerDataAvailable: buf[382] === 1, controllerGeneration: buf[383],
    reasonId: buf.subarray(384, 512).every(x => x === 0) ? null : hex(buf.subarray(384, 512)),
  };
}

// Bytes to read to include data area `area` (1-4); 0 means header only.
export function telemetryLength(header, area, { dataArea4 = false, maxBytes = DEFAULT_MAX_BYTES } = {}) {
  if (!Number.isInteger(area) || area < 0 || area > 4) throw new RangeError('area must be 0-4');
  if (area === 4 && !dataArea4) throw new RangeError('drive does not report data area 4 support');
  if (area === 0) return BLOCK;
  const last = Object.values(header.lastBlock).slice(0, area).reduce((a, b) => Math.max(a, b), 0);
  const bytes = (last + 1) * BLOCK;
  if (bytes > maxBytes) throw new RangeError(`data through area ${area} is ${bytes} bytes, over the ${maxBytes}-byte limit (raise --max-mb)`);
  return bytes;
}

export function decodePelHeader(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < BLOCK) throw new RangeError('persistent event log header needs 512 bytes');
  const rci = buf.readUInt32LE(374);
  return {
    logId: buf[0], totalEvents: buf.readUInt32LE(4), totalLength: Number(buf.readBigUInt64LE(8)), revision: buf[16], headerLength: buf.readUInt16LE(18),
    timestamp: decodeTimestamp(buf, 20), powerOnHours: hex(Buffer.from(buf.subarray(28, 44)).reverse()).replace(/^0+(?=.)/, ''),
    powerCycles: u64(buf, 44), pciVendor: buf.readUInt16LE(52).toString(16).padStart(4, '0'), pciSubsystemVendor: buf.readUInt16LE(54).toString(16).padStart(4, '0'),
    serial: ascii(buf, 56, 20), model: ascii(buf, 76, 40), subsystemNqn: ascii(buf, 116, 256), generation: buf.readUInt16LE(372),
    reportingContext: { exists: !!((rci >> 18) & 1), portIdType: (rci >> 16) & 3, portId: rci & 0xffff },
    supportedEvents: [...Array(256).keys()].filter(i => buf[480 + (i >> 3)] & (1 << (i & 7))),
  };
}

export const EVENT_TYPES = Object.freeze({
  0x01: 'SMART / health log snapshot', 0x02: 'firmware commit', 0x03: 'timestamp change', 0x04: 'power-on or reset', 0x05: 'NVM subsystem hardware error',
  0x06: 'namespace change', 0x07: 'Format NVM start', 0x08: 'Format NVM completion', 0x09: 'sanitize start', 0x0a: 'sanitize completion',
  0x0b: 'set feature', 0x0c: 'telemetry log create', 0x0d: 'thermal excursion', 0x0e: 'sanitize media verification', 0xde: 'vendor specific', 0xdf: 'TCG defined',
});
const fw = b => ascii(b, 0, 8) || hex(b);

function decodeEventData(type, d) {
  try {
    switch (type) {
      case 0x02: return { oldFirmware: fw(d.subarray(0, 8)), newFirmware: fw(d.subarray(8, 16)), commitAction: d[16], slot: d[17], statusCodeType: d[18], statusCode: d[19] };
      case 0x03: return { previous: decodeTimestamp(d, 0), msSinceReset: u64(d, 8) };
      case 0x04: {
        const list = [];
        for (let o = 8; o + 36 <= d.length; o += 36) list.push({ controller: d.readUInt16LE(o), firmwareActivated: !!d[o + 2], operationInProgress: !!d[o + 3], powerCycles: d.readUInt32LE(o + 16), powerOnMs: u64(d, o + 20), controllerTimestamp: decodeTimestamp(d, o + 28) });
        return { firmware: fw(d.subarray(0, 8)), controllers: list };
      }
      case 0x07: return { nsid: d.readUInt32LE(0), attributes: d[4], cdw10: `0x${d.readUInt32LE(8).toString(16)}` };
      case 0x08: return { nsid: d.readUInt32LE(0), smallestPercent: d[4], status: d[5] === 0 ? 'success' : d[5] === 1 ? 'failed' : `0x${d[5].toString(16)}`, completionInfo: d.readUInt16LE(6), statusField: `0x${d.readUInt32LE(8).toString(16)}` };
      case 0x09: return { sanitizeCapabilities: `0x${d.readUInt32LE(0).toString(16)}`, cdw10: `0x${d.readUInt32LE(4).toString(16)}`, cdw11: `0x${d.readUInt32LE(8).toString(16)}`,
        action: ({ 1: 'exit failure mode', 2: 'block erase', 3: 'overwrite', 4: 'crypto erase', 5: 'exit media verification' })[d.readUInt32LE(4) & 7] ?? 'other' };
      case 0x0a: return { progress: d.readUInt16LE(0), status: d.readUInt16LE(2), completionInfo: d.readUInt16LE(4),
        result: ({ 0: 'never sanitized', 1: 'completed successfully', 2: 'in progress', 3: 'failed', 4: 'completed (no-deallocate ignored)' })[d.readUInt16LE(2) & 7] ?? 'other' };
      case 0x0d: return { overTemperatureC: d[0], thresholdC: d[1] };
      default: return null;
    }
  } catch { return null; }
}

// Walk the events after the 512-byte header. Each entry: header of (ehl + 3) bytes,
// then vsil bytes of vendor information, then (el - vsil) bytes of event data.
export function decodePelEvents(buf, header = decodePelHeader(buf), { limit = 10000 } = {}) {
  const events = [], problems = [];
  let off = BLOCK;
  const end = Math.min(buf.length, header.totalLength || buf.length);
  for (let i = 0; i < Math.min(header.totalEvents, limit); i++) {
    if (off + 24 > end) { problems.push(`event ${i}: truncated header at byte ${off}`); break; }
    const type = buf[off], ehl = buf[off + 2], vsil = buf.readUInt16LE(off + 20), el = buf.readUInt16LE(off + 22);
    const start = off + ehl + 3, dataStart = start + vsil, next = start + el;
    if (ehl + 3 < 24 || el < vsil || next > end) { problems.push(`event ${i}: lengths out of range (ehl ${ehl}, vsil ${vsil}, el ${el}) at byte ${off}`); break; }
    const data = buf.subarray(dataStart, next);
    events.push({ index: i, type, typeName: EVENT_TYPES[type] ?? `reserved 0x${type.toString(16)}`, revision: buf[off + 1], controller: buf.readUInt16LE(off + 4),
      timestamp: decodeTimestamp(buf, off + 6), portId: buf.readUInt16LE(off + 14), vendorInfo: vsil ? hex(buf.subarray(start, dataStart)) : null,
      decoded: decodeEventData(type, data), dataHex: type === 0x01 ? null : hex(data) });
    off = next;
  }
  if (header.totalEvents > limit) problems.push(`only the first ${limit} of ${header.totalEvents} events decoded`);
  return { events, problems };
}

// Erase-related history: Format and Sanitize events plus firmware changes.
export function eraseHistory(events) {
  return events.filter(e => [0x02, 0x07, 0x08, 0x09, 0x0a, 0x0e].includes(e.type))
    .map(e => ({ when: e.timestamp?.iso ?? `${e.timestamp?.ms ?? '?'} ms (${e.timestamp?.origin ?? 'unknown'})`, what: e.typeName, ...e.decoded }));
}

// ---- transport ---------------------------------------------------------------------
// A read op: { name, logId, lsp, offset, length, chunk }. Lengths and offsets are dword multiples.
export function validateOp(op) {
  const ok = op && /^[a-z0-9:-]+$/i.test(op.name) && [0x07, 0x08, 0x0d].includes(op.logId) && [0, 1, 2].includes(op.lsp)
    && Number.isSafeInteger(op.offset) && op.offset >= 0 && op.offset % 4 === 0 && Number.isSafeInteger(op.length) && op.length > 0 && op.length % 4 === 0 && op.length <= DEFAULT_MAX_BYTES * 16;
  if (!ok) throw new RangeError(`invalid log read ${JSON.stringify(op)}`);
  if (op.lsp === 1 && op.logId === 0x08) throw new RangeError('LSP 1 is not defined for log 08h');
  return op;
}

const CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserTelemetry {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);
  public static SafeFileHandle Open(int disk) {
    string p = "\\\\.\\PhysicalDrive" + disk; uint[] modes = { 0x80000000u, 0u }; int err = 0;
    foreach (uint m in modes) { SafeFileHandle h = CreateFileW(p, m, 3, IntPtr.Zero, 3, 0, IntPtr.Zero); if (!h.IsInvalid) return h; err = Marshal.GetLastWin32Error(); }
    throw new Win32Exception(err);
  }
  static void W(byte[] b, int o, int v) { BitConverter.GetBytes(v).CopyTo(b, o); }
  // One Get Log Page through StorNVMe. propertyId 49 adapter / 50 device; dataType 2 = log page.
  public static byte[] Read(SafeFileHandle h, int propertyId, int logId, long offset, int lsp, int length) {
    const int head = 8, psd = 40; byte[] buf = new byte[head + psd + length];
    W(buf, 0, propertyId); W(buf, 4, 0);
    W(buf, head + 0, 3); W(buf, head + 4, 2); W(buf, head + 8, logId); W(buf, head + 12, (int)(offset & 0xffffffff));
    W(buf, head + 16, psd); W(buf, head + 20, length);
    W(buf, head + 28, (int)(offset >> 32)); W(buf, head + 32, 0); W(buf, head + 36, 1 | (lsp << 1));
    int ret;
    if (!DeviceIoControl(h, 0x2D1400, buf, buf.Length, buf, buf.Length, out ret, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
    int off = BitConverter.ToInt32(buf, 8 + 16), len = BitConverter.ToInt32(buf, 8 + 20);
    if (len <= 0) return new byte[0]; // e.g. a context release that returns no data
    if (off < psd || 8 + off + len > buf.Length) throw new Exception("malformed protocol data descriptor");
    byte[] data = new byte[len]; Array.Copy(buf, 8 + off, data, 0, len); return data;
  }
  public static byte[] Range(SafeFileHandle h, int logId, long offset, int lsp, int length, int chunk) {
    byte[] all = new byte[length]; int done = 0;
    while (done < length) {
      int n = Math.Min(chunk, length - done); byte[] part = null; Exception last = null;
      foreach (int prop in new int[] { 49, 50 }) { try { part = Read(h, prop, logId, offset + done, done == 0 ? lsp : 0, n); break; } catch (Exception e) { last = e; } }
      if (part == null) throw new Exception("at offset " + (offset + done) + ": " + last.Message);
      if (part.Length < n && lsp != 2) throw new Exception("short read at offset " + (offset + done) + ": " + part.Length + " of " + n + " bytes");
      Array.Copy(part, 0, all, done, Math.Min(n, part.Length)); done += n;
    }
    return all;
  }
}`;

export function windowsScript(diskNumber, ops) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('invalid disk number');
  ops.forEach(validateOp);
  // One Add per op: a single nested array literal would be flattened by PowerShell.
  const list = ops.map(o => `[void]$ops.Add(@('${o.name}',${o.logId},${o.offset},${o.lsp},${o.length},${o.chunk ?? 4096}))`).join('\n');
  return `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${CSHARP}
'@
$out = [ordered]@{ results = [ordered]@{} }
$ops = New-Object System.Collections.ArrayList
${list}
try { $h = [FlashEraserTelemetry]::Open(${diskNumber}) } catch { $out.openError = $_.Exception.Message; ConvertTo-Json $out -Depth 4 -Compress; exit }
try {
  foreach ($q in $ops) {
    try { $out.results[$q[0]] = @{ data = [Convert]::ToBase64String([FlashEraserTelemetry]::Range($h, $q[1], [long]$q[2], $q[3], $q[4], $q[5])) } }
    catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $out.results[$q[0]] = @{ error = $m } }
  }
} finally { $h.Dispose() }
ConvertTo-Json $out -Depth 4 -Compress`;
}

export function linuxArgs(controller, op) {
  validateOp(op);
  if (!/^\/dev\/nvme\d+$/.test(controller || '')) throw new RangeError('controller must be /dev/nvmeN');
  return ['get-log', controller, `--log-id=${op.logId}`, `--log-len=${op.length}`, `--lpo=${op.offset}`, `--lsp=${op.lsp}`, `--xfer-len=${op.chunk ?? 4096}`, '--rae', '-b'];
}

// Runs ops in order; returns { name: Buffer | { error } }.
export async function readLogs(target, ops, { execute = run } = {}) {
  const res = {};
  if (target.platform === 'win32') {
    const { stdout } = await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', windowsScript(target.diskNumber, ops)], { timeout: 600000, windowsHide: true, maxBuffer: 512 * 1024 * 1024 });
    const json = JSON.parse(stdout);
    if (json.openError) throw new Error(`open failed: ${json.openError}`);
    for (const op of ops) { const r = json.results?.[op.name]; res[op.name] = !r ? { error: 'no result' } : r.error ? { error: r.error } : Buffer.from(r.data, 'base64'); }
    return res;
  }
  if (target.platform === 'linux') {
    for (const op of ops) {
      try { const { stdout } = await execute(target.nvme ?? '/usr/sbin/nvme', linuxArgs(target.controller, op), { timeout: 600000, encoding: 'buffer', maxBuffer: 512 * 1024 * 1024 }); res[op.name] = Buffer.from(stdout); }
      catch (e) { res[op.name] = { error: String(e.stderr || e.message).trim().split('\n')[0].slice(0, 300) }; }
    }
    return res;
  }
  throw new Error('unsupported platform');
}

const isBuf = Buffer.isBuffer;

// Telemetry: header (no create unless asked), data through `area`, then the header again
// so a snapshot replaced mid-read is caught by its generation number.
// The returned buffer must start with the requested log identifier; anything else (an
// all-zero or short buffer) is not trusted as the log.
const wrongLog = (buf, logId) => !isBuf(buf) || buf.length < BLOCK ? `short reply (${buf?.length ?? 0} bytes)` : buf[0] !== logId ? `reply is not log 0x${logId.toString(16)} (byte 0 is 0x${buf[0].toString(16)})` : null;
const NO_OFFSET = 'the drive does not report extended Get Log Page data (Identify LPA bit 2), so reads past the first 512 bytes cannot be addressed';

export async function readTelemetry(target, { log = 'host', create = false, area = 0, dataArea4 = false, extendedData = null, maxBytes = DEFAULT_MAX_BYTES, execute } = {}) {
  const logId = log === 'controller' ? LOG.telemetryController : LOG.telemetryHost;
  if (create && logId !== LOG.telemetryHost) throw new RangeError('create applies to the host-initiated log only');
  const first = await readLogs(target, [{ name: 'header', logId, lsp: create ? 1 : 0, offset: 0, length: BLOCK }], { execute });
  if (!isBuf(first.header)) return { status: 'unavailable', reason: first.header.error, logId };
  const bad = wrongLog(first.header, logId);
  if (bad) return { status: 'unavailable', reason: bad, logId, created: create };
  const header = decodeTelemetryHeader(first.header);
  const length = telemetryLength(header, area, { dataArea4, maxBytes });
  if (length === BLOCK) return { status: 'reported', logId, created: create, header, data: first.header, consistent: true };
  if (extendedData !== true) return { status: 'partial', reason: NO_OFFSET, logId, created: create, header, data: first.header };
  const rest = await readLogs(target, [
    { name: 'data', logId, lsp: 0, offset: BLOCK, length: length - BLOCK, chunk: 4096 },
    { name: 'again', logId, lsp: 0, offset: 0, length: BLOCK },
  ], { execute });
  if (!isBuf(rest.data)) return { status: 'partial', reason: rest.data.error, logId, created: create, header, data: first.header };
  const again = isBuf(rest.again) ? decodeTelemetryHeader(rest.again) : null;
  const gen = logId === LOG.telemetryHost ? 'hostGeneration' : 'controllerGeneration';
  return { status: 'reported', logId, created: create, header, data: Buffer.concat([first.header, rest.data]),
    consistent: again ? again[gen] === header[gen] : null };
}

// Persistent Event Log: establish context and read the header, read the rest, release.
// The release is sent even when a read fails.
export async function readPersistentEvents(target, { maxBytes = DEFAULT_MAX_BYTES, extendedData = null, execute } = {}) {
  const first = await readLogs(target, [{ name: 'header', logId: LOG.persistentEvent, lsp: 1, offset: 0, length: BLOCK }], { execute });
  const bad = isBuf(first.header) ? wrongLog(first.header, LOG.persistentEvent) : first.header.error;
  if (bad) {
    const rel = await readLogs(target, [{ name: 'release', logId: LOG.persistentEvent, lsp: 2, offset: 0, length: BLOCK }], { execute });
    return { status: 'unavailable', reason: bad, released: isBuf(rel.release), releaseError: isBuf(rel.release) ? null : rel.release.error };
  }
  const header = decodePelHeader(first.header);
  const cap = Math.min(header.totalLength, maxBytes), total = cap - (cap % 4);
  const ops = [], problems = [];
  if (total > BLOCK && extendedData !== true) problems.push(NO_OFFSET);
  else if (total > BLOCK) ops.push({ name: 'body', logId: LOG.persistentEvent, lsp: 0, offset: BLOCK, length: total - BLOCK, chunk: 4096 });
  ops.push({ name: 'release', logId: LOG.persistentEvent, lsp: 2, offset: 0, length: BLOCK });
  const rest = await readLogs(target, ops, { execute });
  const body = rest.body;
  const data = isBuf(body) ? Buffer.concat([first.header, body]) : first.header;
  const walked = decodePelEvents(data, header), events = walked.events;
  problems.push(...walked.problems);
  if (header.totalLength > maxBytes) problems.push(`log is ${header.totalLength} bytes; only ${maxBytes} read (raise --max-mb)`);
  if (body && !isBuf(body)) problems.push(`body read failed: ${body.error}`);
  return { status: (body && !isBuf(body)) || (!body && total > BLOCK) ? 'partial' : 'reported', header, events, problems, history: eraseHistory(events), released: isBuf(rest.release), releaseError: isBuf(rest.release) ? null : rest.release.error, data };
}
