// TCG Storage (Opal / Pyrite / Opalite / Ruby / Enterprise) Level 0 Discovery, read only.
// It answers one question before an erase: is the drive's locking on, and is any of it
// locked right now? A locked range can make Format/Sanitize fail or be refused; the
// documented recovery is a PSID revert with the PSID printed on the drive label.
//
// Sent only when Identify Controller reports Security Send/Receive (OACS bit 0):
//   1. Security Receive, protocol 00h, SPSP 0000h: list of supported security protocols.
//   2. Security Receive, protocol 01h, SPSP 0001h: Level 0 Discovery (only if 01h is listed).
// An enabled Pyrite 2 drive also gets an anonymous read-only Admin SP session to read the active
// removal mechanism. The session uses Security Send for StartSession/Get/EndSession; no Set or
// Revert is issued by this query.
//
// Routes:
//   Windows: IOCTL_SCSI_PASS_THROUGH with SCSIOP_SECURITY_PROTOCOL_IN (A2h); StorNVMe
//            translates it to NVMe Security Receive (Microsoft Learn, "StorNVMe command set
//            support" and "StorNVMe SCSI translation support", checked 2026-11-21). The
//            handle needs read/write access, so this needs an administrator.
//   Linux:   nvme-cli security-recv (root). nvme-cli 2.16 prints a text banner on stdout
//            ahead of the binary data even with -b; only the trailing data bytes are kept.
//
// Sources for codes and bit layouts (checked 2026-11-21):
//   Linux kernel block/opal_proto.h (FC_* codes, Locking feature bits 0-5, Opal 2.0 feature),
//   sedutil Common/DtaStructures.h (Block SID Authentication 0402h),
//   go-tcg-storage pkg/core/feature/feature.go (codes 0004h, 0301h-0304h, 0401h-0407h,
//   Locking bit 6 "MBR shadowing not supported"),
//   TCG Opal SSC 2.02 r1.0 section 3.1.1.5 (Opal 2.0 bytes 13-14: initial C_PIN_SID indicator,
//   C_PIN_SID behavior on revert; both are fixed device properties, not current state),
//   TCG Block SID Authentication Feature Set 1.01 r1.00 Table 2 (byte 4 bits 0-3, byte 5 bit 0).

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { windowsPowershellPath } from '../drives/devices.js';
import { baseComId, readActiveRemoval } from './tcg-erase.js';
const run = promisify(execFile);

export const FEATURE_NAMES = Object.freeze({
  0x0001: 'TPer', 0x0002: 'Locking', 0x0003: 'Geometry', 0x0004: 'Secure Messaging',
  0x0100: 'Enterprise SSC', 0x0200: 'Opal SSC 1.0', 0x0201: 'Single User Mode', 0x0202: 'Additional DataStore Tables', 0x0203: 'Opal SSC 2.0',
  0x0301: 'Opalite SSC', 0x0302: 'Pyrite SSC 1.0', 0x0303: 'Pyrite SSC 2.0', 0x0304: 'Ruby SSC',
  0x0401: 'Locking LBA Ranges Control', 0x0402: 'Block SID Authentication', 0x0403: 'Configurable Namespace Locking',
  0x0404: 'Data Removal Mechanism', 0x0405: 'Namespace Geometry', 0x0407: 'Shadow MBR for Multiple Namespaces',
});
// Security Subsystem Classes: the "kind" of TCG drive.
const SSC = new Set([0x0100, 0x0200, 0x0203, 0x0301, 0x0302, 0x0303, 0x0304]);
const hex = n => `0x${n.toString(16).padStart(4, '0')}`;
const bit = (v, n) => ((v >>> n) & 1) === 1;
const pinIndicator = v => v === 0 ? 'equals MSID' : v === 0xff ? 'vendor-specific (may differ from MSID)' : `reserved (${hex(v)})`;

// nvme-cli -b writes exactly `size` data bytes; anything in front of them is a text banner
// (wording varies by version), so keep the trailing `size` bytes.
export function stripNvmeCliBanner(buf, size = null) {
  if (!Buffer.isBuffer(buf)) return buf;
  return Number.isInteger(size) && buf.length > size ? buf.subarray(buf.length - size) : buf;
}

// Protocol 00h response: 6 reserved bytes, list length (BE16), then one byte per protocol.
export function decodeSupportedProtocols(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) return null;
  const n = buf.readUInt16BE(6);
  if (8 + n > buf.length) return null;
  return [...buf.subarray(8, 8 + n)];
}

function decodeFeature(code, body) {
  const b = i => (i < body.length ? body[i] : 0);
  const be16 = i => (i + 1 < body.length ? body.readUInt16BE(i) : null);
  switch (code) {
    case 0x0001: return { syncSupported: bit(b(0), 0), asyncSupported: bit(b(0), 1), ackNakSupported: bit(b(0), 2), bufferManagementSupported: bit(b(0), 3), streamingSupported: bit(b(0), 4), comIdManagementSupported: bit(b(0), 6) };
    case 0x0002: return { lockingSupported: bit(b(0), 0), lockingEnabled: bit(b(0), 1), locked: bit(b(0), 2), mediaEncryption: bit(b(0), 3), mbrEnabled: bit(b(0), 4), mbrDone: bit(b(0), 5), mbrShadowingNotSupported: bit(b(0), 6) };
    case 0x0203: return { baseComId: be16(0), numComIds: be16(2), rangeCrossing: bit(b(4), 0), lockingAdminAuthorities: be16(5), lockingUserAuthorities: be16(7),
      // Fixed properties (Opal SSC 2.02 3.1.1.5): 00h = equals MSID; FFh = vendor-specific, may differ.
      factorySidPin: pinIndicator(b(9)), sidPinAfterRevert: pinIndicator(b(10)) };
    case 0x0100: case 0x0200: case 0x0301: case 0x0302: case 0x0303: case 0x0304: return { baseComId: be16(0), numComIds: be16(2) };
    // Current state (Block SID Feature Set 1.01 Table 2). SID Value State 0 = SID PIN equals MSID now.
    case 0x0402: return { sidValueEqualsMsid: !bit(b(0), 0), sidAuthenticationBlocked: bit(b(0), 1), freezeLockSupported: bit(b(0), 2), freezeLocked: bit(b(0), 3), blockClearedOnHardwareReset: bit(b(1), 0) };
    // Pyrite SSC 2.01 r1.00 Tables 7-10: what a Revert/RevertSP does to user data, and how long it takes.
    case 0x0404: {
      const names = ['overwrite', 'blockErase', 'cryptoErase', 'unmap', 'resetWritePointers', 'vendorSpecific'];
      const mech = b(2), fmt = b(3), mechanisms = {}, seconds = {};
      names.forEach((n, i) => {
        mechanisms[n] = bit(mech, i);
        const v = be16(4 + i * 2);
        if (v) seconds[n] = (v === 0xffff ? null : v * 2 * (bit(fmt, i) ? 60 : 1));
      });
      // Overwrite, block erase or crypto erase remove data; unmap and reset-write-pointers only drop mappings.
      // The active mechanism is an Admin SP table value, not part of this Discovery descriptor.
      return { removalInProgress: bit(b(1), 0), mechanisms, activeMechanism: null, supportsDataRemoval: mechanisms.overwrite || mechanisms.blockErase || mechanisms.cryptoErase, estimateSeconds: seconds };
    }
    default: return null;
  }
}

// Level 0 Discovery: 48-byte header (length of the rest, BE32; version), then feature
// descriptors { code BE16, version (high nibble), length, data[length] }.
export function decodeLevel0(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 48) return { error: 'response shorter than the 48-byte header' };
  const declared = buf.readUInt32BE(0);
  const end = Math.min(buf.length, 4 + declared);
  if (declared < 44) return { error: `header length ${declared} too small` };
  const features = [];
  let o = 48;
  while (o + 4 <= end) {
    const code = buf.readUInt16BE(o), version = buf[o + 2] >> 4, len = buf[o + 3];
    if (code === 0) break; // 0000h is reserved: some drives pad the declared length with zeros
    if (o + 4 + len > end) { features.push({ code: hex(code), name: FEATURE_NAMES[code] ?? null, error: 'descriptor runs past the end of the data' }); break; }
    const body = buf.subarray(o + 4, o + 4 + len);
    features.push({ code: hex(code), name: FEATURE_NAMES[code] ?? (code >= 0xc000 ? 'vendor specific' : 'unknown'), version, length: len, decoded: decodeFeature(code, body), rawHex: body.toString('hex') });
    o += 4 + len;
  }
  const by = code => features.find(f => f.code === hex(code));
  const ssc = features.filter(f => SSC.has(parseInt(f.code, 16))).map(f => f.name);
  return { length: declared, version: buf.readUInt32BE(4), features, ssc, locking: by(0x0002)?.decoded ?? null, blockSid: by(0x0402)?.decoded ?? null, dataRemoval: by(0x0404)?.decoded ?? null };
}

// What an erase needs to know. Fail closed: anything not read is "unknown", never "unlocked".
export function assessTcg({ securityCommands, protocols = null, discovery = null, error = null }) {
  if (securityCommands === false) return { state: 'no-security-commands', summary: 'Drive does not support Security Send/Receive, so it has no TCG locking.' };
  if (error) return { state: 'unknown', summary: `Locking state not read: ${error}` };
  if (securityCommands == null) return { state: 'unknown', summary: 'Identify Controller not read; TCG support unknown.' };
  if (!protocols) return { state: 'unknown', summary: 'Supported security protocol list not read.' };
  if (!protocols.includes(1)) return { state: 'no-tcg', summary: 'Drive does not list TCG (security protocol 01h).' };
  if (!discovery || discovery.error) return { state: 'unknown', summary: `Level 0 Discovery not decoded${discovery?.error ? `: ${discovery.error}` : ''}.` };
  const l = discovery.locking, kind = discovery.ssc.join(', ') || 'no SSC listed';
  if (!l) return { state: 'unknown', summary: `${kind}: no Locking feature in Discovery.` };
  if (!l.lockingSupported) return { state: 'not-supported', summary: `${kind}: locking not supported.` };
  if (!l.lockingEnabled) return { state: 'not-enabled', summary: `${kind}: locking supported but not enabled (never set up).` };
  if (l.locked) return { state: 'locked', summary: `${kind}: locking enabled and at least one range is locked.` };
  return { state: 'enabled-unlocked', summary: `${kind}: locking enabled, no range locked right now${l.mbrEnabled && !l.mbrDone ? '; shadow MBR active (pre-boot authentication)' : ''}.` };
}

// SCSI SECURITY PROTOCOL IN, 12-byte CDB: A2h, protocol, SPSP (BE16), INC_512=0, allocation length (BE32).
export function securityProtocolInCdb(protocol, spsp, length) {
  if (![0, 1].includes(protocol) || !Number.isInteger(spsp) || spsp < 0 || spsp > 0xffff || !Number.isInteger(length) || length < 8 || length > 65536) throw new RangeError('cdb');
  const c = Buffer.alloc(12); c[0] = 0xa2; c[1] = protocol; c.writeUInt16BE(spsp, 2); c.writeUInt32BE(length, 6); return c;
}

const CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserTcg {
  [StructLayout(LayoutKind.Sequential)]
  public struct SPT { public ushort Length; public byte ScsiStatus, PathId, TargetId, Lun, CdbLength, SenseInfoLength, DataIn;
    public uint DataTransferLength, TimeOutValue; public UIntPtr DataBufferOffset; public uint SenseInfoOffset;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst=16)] public byte[] Cdb; }
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr inBuf, int inLen, IntPtr outBuf, int outLen, out int ret, IntPtr ov);
  public static SafeFileHandle Open(int disk) {
    SafeFileHandle h = CreateFileW("\\\\.\\PhysicalDrive" + disk, 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
    return h;
  }
  public static byte Status; public static string Sense = "";
  public static byte[] SecurityIn(SafeFileHandle h, byte[] cdb, int length) {
    int sptSize = Marshal.SizeOf(typeof(SPT)), senseOff = sptSize, dataOff = (sptSize + 32 + 7) & ~7, total = dataOff + length;
    SPT s = new SPT(); s.Length = (ushort)sptSize; s.CdbLength = (byte)cdb.Length; s.SenseInfoLength = 32; s.DataIn = 1;
    s.DataTransferLength = (uint)length; s.TimeOutValue = 10; s.DataBufferOffset = new UIntPtr((uint)dataOff); s.SenseInfoOffset = (uint)senseOff;
    s.Cdb = new byte[16]; Array.Copy(cdb, s.Cdb, cdb.Length);
    IntPtr p = Marshal.AllocHGlobal(total);
    try {
      for (int i = 0; i < total; i++) Marshal.WriteByte(p, i, 0);
      Marshal.StructureToPtr(s, p, false);
      int ret;
      if (!DeviceIoControl(h, 0x4D004, p, total, p, total, out ret, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error()); // IOCTL_SCSI_PASS_THROUGH
      SPT r = (SPT)Marshal.PtrToStructure(p, typeof(SPT));
      Status = r.ScsiStatus;
      byte[] sense = new byte[32]; Marshal.Copy(new IntPtr(p.ToInt64() + senseOff), sense, 0, 32); Sense = BitConverter.ToString(sense).Replace("-", "");
      if (r.ScsiStatus != 0) throw new Exception("SCSI status 0x" + r.ScsiStatus.ToString("x2"));
      int n = (int)Math.Min(r.DataTransferLength, (uint)length);
      byte[] data = new byte[n]; Marshal.Copy(new IntPtr(p.ToInt64() + dataOff), data, 0, n); return data;
    } finally { Marshal.FreeHGlobal(p); }
  }
}`;

export function windowsTcgScript(diskNumber) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  const b64 = c => c.toString('base64');
  return `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${CSHARP}
'@
$o = [ordered]@{}
try {
  $h = [FlashEraserTcg]::Open(${diskNumber})
  try {
    $o.protocols = [Convert]::ToBase64String([FlashEraserTcg]::SecurityIn($h, [Convert]::FromBase64String('${b64(securityProtocolInCdb(0, 0, 512))}'), 512))
    $list = [Convert]::FromBase64String($o.protocols); $n = $list[6] * 256 + $list[7]; $has1 = $false
    for ($i = 0; $i -lt $n -and (8 + $i) -lt $list.Length; $i++) { if ($list[8 + $i] -eq 1) { $has1 = $true } }
    if ($has1) { $o.discovery = [Convert]::ToBase64String([FlashEraserTcg]::SecurityIn($h, [Convert]::FromBase64String('${b64(securityProtocolInCdb(1, 1, 2048))}'), 2048)) }
  } finally { $h.Dispose() }
} catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $o.error = $m; $o.sense = [FlashEraserTcg]::Sense }
ConvertTo-Json $o -Compress`;
}

async function linuxRead(controller, execute) {
  if (!/^\/dev\/nvme\d+$/.test(controller || '')) throw new Error('controller not resolved');
  let nvme = null;
  const recv = async (secp, spsp, size) => {
    const args = ['security-recv', controller, `--secp=${secp}`, `--spsp=${spsp}`, `--size=${size}`, `--al=${size}`, '-b'];
    for (const exe of nvme ? [nvme] : ['/usr/sbin/nvme', '/usr/bin/nvme']) {
      try { const { stdout } = await execute(exe, args, { timeout: 30000, encoding: 'buffer', maxBuffer: 1024 * 1024 }); nvme = exe; return stripNvmeCliBanner(Buffer.from(stdout), size); }
      catch (e) { if (e.code === 'ENOENT' && !nvme) continue; throw new Error(e.killed ? 'timeout' : String(e.stderr || e.message).trim().split('\n')[0].slice(0, 300)); }
    }
    throw new Error('nvme-cli not installed (apt install nvme-cli)');
  };
  const protocols = await recv(0, 0, 512);
  const list = decodeSupportedProtocols(protocols);
  return { protocols, discovery: list?.includes(1) ? await recv(1, 1, 2048) : null };
}

// device: inventory entry; identifyController: decoded Identify; controller: Linux /dev/nvmeX.
export async function queryTcg(device, { platform = process.platform, identifyController = null, controller = null, execute = run, activeTransport = null } = {}) {
  const securityCommands = identifyController ? identifyController.oacs?.securitySendReceive === true : null;
  const source = platform === 'win32' ? 'Windows IOCTL_SCSI_PASS_THROUGH, SECURITY PROTOCOL IN (StorNVMe translation)' : 'nvme-cli security-recv';
  if (securityCommands !== true) return { source, ...assessTcg({ securityCommands }), protocols: null, discovery: null, rawHex: {} };
  let raw = {}, error = null;
  try {
    if (platform === 'win32') {
      const m = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device?.path || '');
      if (!m) throw new Error('Windows disk number not reported');
      const { stdout } = await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', windowsTcgScript(Number(m[1]))], { timeout: 60000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 });
      const j = JSON.parse(stdout);
      if (j.protocols) raw.protocols = Buffer.from(j.protocols, 'base64');
      if (j.discovery) raw.discovery = Buffer.from(j.discovery, 'base64');
      if (j.error) error = /access is denied/i.test(j.error) ? 'needs administrator (Windows opens the disk read/write for SCSI pass-through)' : j.error;
    } else if (platform === 'linux') raw = await linuxRead(controller, execute);
    else throw new Error('unsupported platform');
  } catch (e) { error = /permission denied|operation not permitted/i.test(e.message) ? 'needs root' : e.message; }
  const protocols = raw.protocols ? decodeSupportedProtocols(raw.protocols) : null;
  const discovery = raw.discovery ? decodeLevel0(raw.discovery) : protocols?.includes(1) && error ? { error } : null;
  let activeRemovalError = null;
  if (discovery?.ssc?.includes('Pyrite SSC 2.0') && discovery.locking?.lockingEnabled === true && discovery.dataRemoval) {
    try {
      const comId = baseComId(discovery); if (comId == null) throw new Error('base ComID unavailable');
      let transport;
      if (activeTransport) transport = await activeTransport({ platform, device, controller, execute });
      else if (platform === 'win32') {
        const m = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device?.path || ''); if (!m) throw new Error('Windows disk number not reported');
        const { windowsTcgReadTransport } = await import('../windows/win-tcg.js'); transport = windowsTcgReadTransport(Number(m[1]), execute);
      } else if (platform === 'linux') {
        const { linuxTcgTransport } = await import('../linux/linux-tcg.js');
        const nvme = async (args, options = {}) => Buffer.from((await execute('/usr/sbin/nvme', args, { timeout: 30000, encoding: 'buffer', maxBuffer: 1024 * 1024, ...options })).stdout);
        transport = linuxTcgTransport(controller, nvme, { forceFile: true });
      } else throw new Error('unsupported platform');
      discovery.dataRemoval.activeMechanism = await readActiveRemoval({ transport, comId });
    } catch (e) { activeRemovalError = e.message; }
  }
  return { source, ...assessTcg({ securityCommands, protocols, discovery, error: protocols ? null : error }), error, protocols: protocols?.map(p => `0x${p.toString(16).padStart(2, '0')}`) ?? null, discovery,
    ...(discovery?.dataRemoval?.activeMechanism != null ? { activeRemovalSource: 'anonymous read-only TCG Admin SP session' } : {}),
    ...(activeRemovalError ? { activeRemovalError } : {}),
    rawHex: Object.fromEntries(Object.entries(raw).filter(([, v]) => v).map(([k, v]) => [k, v.toString('hex')])) };
}
