// USB/Thunderbolt NVMe bridges: read NVMe Identify and log pages through the bridge's
// vendor SCSI command (read-only, data-in only). CDB layouts from smartmontools
// (scsinvme.cpp, sntrealtek / sntasmedia). JMicron needs a write-then-read exchange and
// is not supported here.
//   Windows: IOCTL_SCSI_PASS_THROUGH on \\.\PhysicalDriveN (administrator).
//   Linux:   sg_raw from sg3_utils on /dev/sdX (root).
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { windowsPowershellPath } from './devices.js';
import { diskNumberFromPath, runNativeProbe } from './native-probe.js';
const run = promisify(execFile);

// USB VID:PID -> bridge. Only parts whose IDs we have seen or that smartmontools lists.
export const BRIDGES = Object.freeze({
  '0bda:9210': { name: 'Realtek RTL9210', protocol: 'realtek' }, '0bda:9211': { name: 'Realtek RTL9211', protocol: 'realtek' }, '0bda:9220': { name: 'Realtek RTL9220', protocol: 'realtek' },
  '174c:2362': { name: 'ASMedia ASM2362', protocol: 'asmedia' }, '174c:2364': { name: 'ASMedia ASM2364', protocol: 'asmedia' },
  '152d:0583': { name: 'JMicron JMS583', protocol: 'jmicron' }, '152d:0562': { name: 'JMicron JMS562', protocol: 'jmicron' },
});

export function bridgeFor(usbId) {
  const key = String(usbId || '').toLowerCase();
  return BRIDGES[key] ? { usbId: key, ...BRIDGES[key] } : null;
}

// Allowed reads only: Identify Controller and Identify Namespace 1. Get Log Page is refused:
// the Realtek E4h and ASMedia E6h CDBs carry only part of CDW10 and cannot set RAE (bit 15),
// so a log read through them could clear a pending asynchronous event. Read-only means no
// state change, so bridged drives get Identify and nothing else.
function checkRead({ opcode, cdw10, nsid }) {
  if (opcode === 0x06 && (cdw10 === 1 || (cdw10 === 0 && nsid === 1))) return;
  throw new RangeError('only Identify is allowed through a bridge (log reads cannot carry RAE)');
}

export function realtekCdb(cmd, size) {
  checkRead(cmd);
  const c = Buffer.alloc(16); c[0] = 0xe4; c.writeUInt16LE(size, 1); c[3] = cmd.opcode; c[4] = cmd.cdw10 & 0xff; return c;
}

export function asmediaCdb(cmd) {
  checkRead(cmd);
  const c = Buffer.alloc(16), hi = (cmd.cdw10 >>> 16) & 0xffff, cdw12 = cmd.cdw12 >>> 0, cdw13 = cmd.cdw13 >>> 0;
  c[0] = 0xe6; c[1] = cmd.opcode; c[3] = cmd.cdw10 & 0xff; c[6] = hi >> 8; c[7] = hi & 0xff;
  c.writeUInt32BE(cdw13, 8); c.writeUInt32BE(cdw12, 12); return c;
}

export function bridgeReads(protocol) {
  const reads = [
    ['identifyController', { opcode: 0x06, cdw10: 1, nsid: 0 }, 4096],
    ['identifyNamespace', { opcode: 0x06, cdw10: 0, nsid: 1 }, 4096],
  ];
  if (protocol === 'realtek') return reads.map(([n, c, s]) => [n, realtekCdb(c, s), s]);
  if (protocol === 'asmedia') return reads.map(([n, c, s]) => [n, asmediaCdb({ cdw12: 0, cdw13: 0, ...c }), s]);
  throw new Error(`bridge protocol ${protocol} not supported`);
}

const CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserBridge {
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
  public static byte[] ReadIn(SafeFileHandle h, byte[] cdb, int length) {
    int sptSize = Marshal.SizeOf(typeof(SPT)), senseOff = sptSize, dataOff = (sptSize + 32 + 7) & ~7, total = dataOff + length;
    SPT s = new SPT(); s.Length = (ushort)sptSize; s.CdbLength = (byte)cdb.Length; s.SenseInfoLength = 32; s.DataIn = 1;
    s.DataTransferLength = (uint)length; s.TimeOutValue = 10; s.DataBufferOffset = new UIntPtr((uint)dataOff); s.SenseInfoOffset = (uint)senseOff;
    s.Cdb = new byte[16]; Array.Copy(cdb, s.Cdb, cdb.Length);
    IntPtr p = Marshal.AllocHGlobal(total);
    try {
      for (int i = 0; i < total; i++) Marshal.WriteByte(p, i, 0);
      Marshal.StructureToPtr(s, p, false);
      int ret;
      if (!DeviceIoControl(h, 0x4D004, p, total, p, total, out ret, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
      SPT r = (SPT)Marshal.PtrToStructure(p, typeof(SPT));
      if (r.ScsiStatus != 0) throw new Exception("SCSI status 0x" + r.ScsiStatus.ToString("x2"));
      byte[] data = new byte[length]; Marshal.Copy(new IntPtr(p.ToInt64() + dataOff), data, 0, length); return data;
    } finally { Marshal.FreeHGlobal(p); }
  }
}`;

export function windowsBridgeScript(diskNumber, reads) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  const list = reads.map(([n, cdb, s]) => {
    if (!/^[a-zA-Z:]+$/.test(n) || !Buffer.isBuffer(cdb) || cdb.length !== 16 || !Number.isInteger(s)) throw new RangeError('read list');
    return `@('${n}','${cdb.toString('base64')}',${s})`;
  }).join(',');
  return `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${CSHARP}
'@
$o = [ordered]@{ sections = [ordered]@{} }
try {
  $h = [FlashEraserBridge]::Open(${diskNumber})
  try {
    foreach ($q in @(${list})) {
      try { $o.sections[$q[0]] = @{ data = [Convert]::ToBase64String([FlashEraserBridge]::ReadIn($h, [Convert]::FromBase64String($q[1]), $q[2])) } }
      catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $o.sections[$q[0]] = @{ error = $m } }
    }
  } finally { $h.Dispose() }
} catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $o.openError = $m }
ConvertTo-Json $o -Depth 4 -Compress`;
}

export function linuxSgRawArgs(device, cdb, size) {
  if (!/^\/dev\/sd[a-z]{1,3}$/.test(device)) throw new RangeError('device');
  return ['-r', String(size), '-o', '-', device, ...[...cdb].map(b => b.toString(16).padStart(2, '0'))];
}

// Find the USB VID:PID of the bridge behind a disk (walks PnP parents; no device I/O).
export function windowsUsbIdScript(diskNumber) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  return String.raw`$ErrorActionPreference='Stop'
$d = Get-Disk -Number ` + diskNumber + String.raw`
$p = ($d.Path -replace '^\\\\\?\\','' -replace '#\{[^}]+\}$','') -replace '#','\'
$o = [ordered]@{ usb = $null; service = $null }
for ($i = 0; $i -lt 6 -and $p; $i++) {
  if ($p -match '^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})') { $o.usb = ($matches[1] + ':' + $matches[2]).ToLower(); $o.service = (Get-PnpDeviceProperty -InstanceId $p -KeyName DEVPKEY_Device_Service).Data; break }
  $p = (Get-PnpDeviceProperty -InstanceId $p -KeyName DEVPKEY_Device_Parent).Data
}
ConvertTo-Json $o -Compress`;
}

export async function findUsbBridge(device, { platform = process.platform, execute = run, read, resolve, nativeProbe } = {}) {
  if (platform === 'win32') {
    const diskNum = diskNumberFromPath(device?.path);
    if (diskNum === null) return null;
    if (execute === run || nativeProbe) {
      const res = await (nativeProbe ?? runNativeProbe)('links', ['--disk', String(diskNum)]);
      if (res?.used && res.ok) {
        const usb = res.data?.disks?.[String(diskNum)]?.usb;
        if (usb?.usbId) return { ...(bridgeFor(usb.usbId) ?? { usbId: usb.usbId, name: 'unknown bridge', protocol: null }), driver: usb.driver ?? null };
        if (res.data?.disks?.[String(diskNum)]) return null;
      }
    }
    const j = JSON.parse((await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', windowsUsbIdScript(diskNum)], { timeout: 30000, windowsHide: true })).stdout);
    return j.usb ? { ...(bridgeFor(j.usb) ?? { usbId: j.usb, name: 'unknown bridge', protocol: null }), driver: j.service ?? null } : null;
  }
  if (platform === 'linux') {
    const m = /^\/dev\/(sd[a-z]{1,3})$/.exec(device?.path || '');
    if (!m) return null;
    const fs = await import('node:fs/promises');
    const get = read ?? (p => fs.readFile(p, 'utf8'));
    let dir = await (resolve ?? fs.realpath)(`/sys/block/${m[1]}/device`).catch(() => null);
    for (let i = 0; dir && i < 8; i++, dir = dir.replace(/\/[^/]+$/, '')) {
      const v = await get(`${dir}/idVendor`).catch(() => null), pr = await get(`${dir}/idProduct`).catch(() => null);
      if (v && pr) { const id = `${v.trim()}:${pr.trim()}`.toLowerCase(); return bridgeFor(id) ?? { usbId: id, name: 'unknown bridge', protocol: null }; }
    }
    return null;
  }
  return null;
}

// Read Identify through the bridge (no log pages, see checkRead). Returns the raw shape nvme-decode.js uses.
export async function queryBridgeRaw(device, bridge, { platform = process.platform, execute = run, nativeProbe } = {}) {
  const raw = { identifyController: null, identifyNamespace: null, logs: {}, features: {}, vendorLogs: {}, errors: {} };
  const reads = bridgeReads(bridge.protocol);
  const put = (name, buf) => { if (name.startsWith('log:')) raw.logs[name.slice(4)] = buf; else raw[name] = buf; };
  if (platform === 'win32') {
    const diskNum = diskNumberFromPath(device.path);
    let j = null;
    if (diskNum !== null && (execute === run || nativeProbe)) {
      const res = await (nativeProbe ?? runNativeProbe)('usb-bridge', ['--disk', String(diskNum), '--protocol', bridge.protocol], { timeoutMs: 30000 });
      if (res?.used && res.ok && res.data) j = res.data;
    }
    if (!j) {
      const m = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device.path || '');
      j = JSON.parse((await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', windowsBridgeScript(Number(m[1]), reads)], { timeout: 60000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 })).stdout);
    }
    if (j.openError) raw.errors.open = j.openError;
    for (const [n, s] of Object.entries(j.sections || {})) { if (s.error) raw.errors[n.replace('log:', '')] = s.error; else put(n, Buffer.from(s.data, 'base64')); }
  } else {
    for (const [n, cdb, size] of reads) {
      try { const { stdout } = await execute('/usr/bin/sg_raw', linuxSgRawArgs(device.path, cdb, size), { encoding: 'buffer', timeout: 20000, maxBuffer: 1 << 20 }); put(n, Buffer.from(stdout)); }
      catch (e) { raw.errors[n.replace('log:', '')] = e.code === 'ENOENT' ? 'sg_raw not installed (apt install sg3-utils)' : String(e.stderr || e.message).trim().split('\n')[0]; }
    }
  }
  return raw;
}
