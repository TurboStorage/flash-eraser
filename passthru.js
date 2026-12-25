// NVMe admin pass-through: the path vendor tools use to reach controller internals.
//   Windows: IOCTL_STORAGE_PROTOCOL_COMMAND (StorNVMe), needs an administrator handle.
//            StorNVMe forwards a vendor opcode only when the drive allows it (CSUPP in the
//            Commands Supported and Effects log); a drive without that log is untested.
//   Linux:   nvme-cli admin-passthru (NVME_IOCTL_ADMIN_CMD), needs root.
// Commands are built only from named, typed definitions (vendor modules); there is no
// free-form opcode entry from the UI or network. Default is dry run.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { windowsPowershellPath } from './devices.js';
const run = promisify(execFile);

const u32 = n => Number.isSafeInteger(n) && n >= 0 && n <= 0xffffffff;
// A command definition: { name, opcode, nsid, cdw10..cdw15, direction: 'read'|'write'|'none', dataLength, data? }
export function validateCommand(c) {
  if (!c || typeof c.name !== 'string' || !/^[a-z0-9.\-]+$/i.test(c.name)) throw new TypeError('command needs a name');
  if (!Number.isInteger(c.opcode) || c.opcode < 0 || c.opcode > 0xff) throw new RangeError('opcode');
  for (const k of ['nsid', 'cdw10', 'cdw11', 'cdw12', 'cdw13', 'cdw14', 'cdw15']) if (c[k] != null && !u32(c[k])) throw new RangeError(k);
  if (!['read', 'write', 'none'].includes(c.direction)) throw new RangeError('direction');
  if (c.direction === 'none' ? c.dataLength : !(Number.isInteger(c.dataLength) && c.dataLength > 0 && c.dataLength <= 1 << 20 && c.dataLength % 4 === 0)) throw new RangeError('dataLength');
  if (c.direction === 'write' && (!Buffer.isBuffer(c.data) || c.data.length !== c.dataLength)) throw new RangeError('write data');
  return { nsid: 0, cdw10: 0, cdw11: 0, cdw12: 0, cdw13: 0, cdw14: 0, cdw15: 0, dataLength: 0, ...c };
}

// 64-byte NVMe submission queue entry (what both OS paths carry).
export function submissionEntry(c) {
  const b = Buffer.alloc(64);
  b[0] = c.opcode; b.writeUInt32LE(c.nsid >>> 0, 4);
  ['cdw10', 'cdw11', 'cdw12', 'cdw13', 'cdw14', 'cdw15'].forEach((k, i) => b.writeUInt32LE(c[k] >>> 0, 40 + i * 4));
  return b;
}

export const describe = c => `${c.name}: admin 0x${c.opcode.toString(16)} nsid=${c.nsid} cdw10=0x${(c.cdw10 >>> 0).toString(16)} cdw12=0x${(c.cdw12 >>> 0).toString(16)} cdw13=0x${(c.cdw13 >>> 0).toString(16)} cdw14=0x${(c.cdw14 >>> 0).toString(16)} cdw15=0x${(c.cdw15 >>> 0).toString(16)} ${c.direction} ${c.dataLength} bytes`;

export function linuxArgs(controller, c) {
  if (!/^\/dev\/nvme\d+$/.test(controller)) throw new RangeError('controller path');
  const a = ['admin-passthru', controller, `--opcode=0x${c.opcode.toString(16)}`, `--namespace-id=${c.nsid}`];
  for (const k of ['cdw10', 'cdw11', 'cdw12', 'cdw13', 'cdw14', 'cdw15']) a.push(`--${k}=0x${(c[k] >>> 0).toString(16)}`);
  if (c.direction !== 'none') a.push(`--data-len=${c.dataLength}`, c.direction === 'read' ? '--read' : '--write');
  if (c.direction === 'read') a.push('--raw-binary');
  a.push('--timeout=10000');
  return a;
}

// STORAGE_PROTOCOL_COMMAND layout: the command starts at FIELD_OFFSET(Command) = 80, then a
// 64-byte error-info area, then the data buffer. The Length field is
// sizeof(STORAGE_PROTOCOL_COMMAND) = 84, not 80: 20 DWORDs plus BYTE Command[ANYSIZE_ARRAY],
// padded to DWORD alignment (Windows SDK 10.0.26100 winioctl.h, checked 2026-11-21; earlier
// code wrote 80, never sent to hardware). Built in C# from the base64 SQE we pass in.
export const STORAGE_PROTOCOL_COMMAND_SIZE = 84, COMMAND_OFFSET = 80;
// Fields written or read (byte offsets in STORAGE_PROTOCOL_COMMAND, same SDK header): Version 0,
// Length 4, ProtocolType 8, Flags 12, ReturnStatus 16, ErrorCode 20, CommandLength 24,
// ErrorInfoLength 28, DataToDeviceTransferLength 32, DataFromDeviceTransferLength 36, TimeOutValue 40,
// ErrorInfoOffset 44, DataToDeviceBufferOffset 48, DataFromDeviceBufferOffset 52,
// CommandSpecific 56, Command 80. ErrorInfoOffset 144 is 8-aligned (Microsoft Learn: "must be
// pointer-aligned"). The NVMe completion dword 0 comes back in FixedProtocolReturnData (offset 64).
export const PROTOCOL_LAYOUT = Object.freeze({ returnStatus: 16, errorCode: 20, dw0: 64, errorInfoOffset: 144, errorInfoLength: 64, dataOffset: 208 });
//
// Send never throws on the IOCTL result: it records IoctlOk, Win32Error, ReturnStatus, ErrorCode, Dw0
// and the 64-byte error-info area, and the caller classifies them (classifyProtocolResult). It throws
// only before the IOCTL is issued (bad arguments, device open failed): Issued stays false then.
// Status keeps the sentinel FFFFFFFFh until an IOCTL has been issued; after the IOCTL it is the
// buffer's ReturnStatus field (0 if the driver did not write it: the input buffer is zeroed).
export const PASSTHRU_CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserPassthru {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);
  static void W(byte[] b, int o, int v) { BitConverter.GetBytes(v).CopyTo(b, o); }
  public static SafeFileHandle Held;
  public static void Hold(int disk) { Release(); Held = Open(disk); }
  public static void Release() { if (Held != null) Held.Dispose(); Held = null; }
  static SafeFileHandle Open(int disk) {
    SafeFileHandle h = CreateFileW("\\\\.\\PhysicalDrive" + disk, 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
    return h;
  }
  public static uint Status = 0xFFFFFFFFu, Dw0, ErrorCode; public static int Win32Error; public static bool IoctlOk, Issued; public static string ErrorInfo = "";
  public static byte[] Send(int disk, byte[] sqe, int dir, byte[] dataOut, int dataLen) {
    Status = 0xFFFFFFFFu; Dw0 = 0; ErrorCode = 0; Win32Error = 0; IoctlOk = false; Issued = false; ErrorInfo = "";
    if (sqe == null || sqe.Length != 64 || dataLen < 0 || dataLen > (1 << 20) || (dir == 2 && (dataOut == null || dataOut.Length < dataLen))) throw new ArgumentException("command buffer");
    SafeFileHandle h = Held ?? Open(disk);
    try {
      const int head = 80, size = 84, cmd = 64, err = 64; // head = FIELD_OFFSET(Command), size = sizeof(STORAGE_PROTOCOL_COMMAND)
      int dataOff = head + cmd + err;
      byte[] buf = new byte[dataOff + Math.Max(dataLen, 0)];
      W(buf, 0, 1); W(buf, 4, size); W(buf, 8, 3); W(buf, 12, unchecked((int)0x80000000)); // version, length, NVMe, adapter request
      W(buf, 24, cmd); W(buf, 28, err); W(buf, 40, 10); W(buf, 44, head + cmd);              // command length, error info length, timeout s, error offset
      if (dir == 2) { W(buf, 32, dataLen); W(buf, 48, dataOff); Array.Copy(dataOut, 0, buf, dataOff, dataLen); }
      if (dir == 1) { W(buf, 36, dataLen); W(buf, 52, dataOff); }
      W(buf, 56, 1); // STORAGE_PROTOCOL_SPECIFIC_NVME_ADMIN_COMMAND
      Array.Copy(sqe, 0, buf, head, 64);
      int ret;
      Issued = true;
      bool ok = DeviceIoControl(h, 0x2DD3C0, buf, buf.Length, buf, buf.Length, out ret, IntPtr.Zero);
      Win32Error = ok ? 0 : Marshal.GetLastWin32Error(); IoctlOk = ok;
      Status = BitConverter.ToUInt32(buf, 16); ErrorCode = BitConverter.ToUInt32(buf, 20); Dw0 = BitConverter.ToUInt32(buf, 64);
      ErrorInfo = BitConverter.ToString(buf, head + cmd, err).Replace("-", "");
      if (!ok || dir != 1) return new byte[0];
      byte[] data = new byte[dataLen]; Array.Copy(buf, dataOff, data, 0, dataLen); return data;
    } finally { if (h != Held) h.Dispose(); }
  }
}`;

// STORAGE_PROTOCOL_STATUS_* (Windows SDK winioctl.h).
export const PROTOCOL_STATUS = Object.freeze({ 0: 'pending (status 0)', 1: 'success', 2: 'error reported by the drive (status 2)', 3: 'invalid request (status 3)', 4: 'no device (status 4)', 5: 'busy (status 5)', 6: 'data overrun (status 6)', 7: 'insufficient resources (status 7)', 8: 'throttled by Windows (status 8); try again later', 255: 'not supported (status FFh)' });

// The one place that decides what an issued protocol command's result means (narrow
// Rule):
//   success   - DeviceIoControl TRUE and ReturnStatus 1 (STORAGE_PROTOCOL_STATUS_SUCCESS).
//   rejected  - DeviceIoControl TRUE and ReturnStatus 3 (INVALID_REQUEST) or FFh (NOT_SUPPORTED):
//               Windows completed the request and said it would not pass it. A destructive caller may
//               call this "refused" only with its own nothing-changed evidence.
//   transport - everything else: Win32 317 with ReturnStatus 0, statuses 0, 2, 4-8,
//               reserved values, any other Win32 error, a missing status. The outcome is not known.
export function classifyProtocolResult({ ioctlOk, win32Error = 0, returnStatus } = {}) {
  const rs = Number.isInteger(returnStatus) ? returnStatus : null;
  const name = rs == null ? 'no ReturnStatus' : PROTOCOL_STATUS[rs] ?? `reserved ReturnStatus ${rs}`;
  if (ioctlOk === true && rs === 1) return { form: 'success', text: name };
  if (ioctlOk === true && (rs === 3 || rs === 0xff)) return { form: 'rejected', text: `Windows did not pass the command: ${name}` };
  return { form: 'transport', text: ioctlOk === true ? `outcome not known: ${name}` : `outcome not known: DeviceIoControl failed (Win32 error ${win32Error}), ${name}` };
}
// The same rule in PowerShell, for scripts that send inside one process. passthru.test.js runs both
// over the same rows.
export const PROTOCOL_FORM_PS = `function Get-ProtocolForm([bool]$ioctlOk, [uint32]$returnStatus) { if ($ioctlOk -and $returnStatus -eq 1) { 'success' } elseif ($ioctlOk -and ($returnStatus -eq 3 -or $returnStatus -eq 255)) { 'rejected' } else { 'transport' } }`;
export function windowsScript(diskNumber, c) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  const sqe = submissionEntry(c).toString('base64');
  const dir = c.direction === 'read' ? 1 : c.direction === 'write' ? 2 : 0;
  const out = c.direction === 'write' ? c.data.toString('base64') : '';
  return `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${PASSTHRU_CSHARP}
'@
$o = [ordered]@{}
try {
  $d = [FlashEraserPassthru]::Send(${diskNumber}, [Convert]::FromBase64String('${sqe}'), ${dir}, [Convert]::FromBase64String('${out}'), ${c.dataLength})
  if ([FlashEraserPassthru]::IoctlOk) { $o.data = [Convert]::ToBase64String($d) } else { $o.error = (New-Object ComponentModel.Win32Exception ([int][FlashEraserPassthru]::Win32Error)).Message }
} catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $o.error = $m }
$o.issued = [FlashEraserPassthru]::Issued; $o.ioctlOk = [FlashEraserPassthru]::IoctlOk; $o.win32Error = [FlashEraserPassthru]::Win32Error
$o.returnStatus = [FlashEraserPassthru]::Status; $o.dw0 = [FlashEraserPassthru]::Dw0
ConvertTo-Json $o -Compress`;
}

// Send one command. target: { platform, diskNumber (win) | controller (linux) }.
export async function sendAdmin(target, command, { execute = run, dryRun = true } = {}) {
  const c = validateCommand(command);
  const plan = { command: describe(c), platform: target.platform };
  if (target.platform === 'linux') plan.argv = ['nvme', ...linuxArgs(target.controller, c)];
  else if (target.platform === 'win32') plan.ioctl = `IOCTL_STORAGE_PROTOCOL_COMMAND on \\\\.\\PhysicalDrive${target.diskNumber}`;
  else throw new Error('unsupported platform');
  if (dryRun) return { dryRun: true, ...plan };
  if (target.platform === 'linux') {
    try {
      const { stdout } = await execute('/usr/sbin/nvme', linuxArgs(target.controller, c), { timeout: 30000, encoding: 'buffer', maxBuffer: 2 * 1024 * 1024 });
      return { dryRun: false, ...plan, ok: true, data: c.direction === 'read' ? Buffer.from(stdout) : null };
    } catch (e) { return { dryRun: false, ...plan, ok: false, error: String(e.stderr || e.message).trim().split('\n')[0] }; }
  }
  const { stdout } = await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', windowsScript(target.diskNumber, c)], { timeout: 60000, windowsHide: true, maxBuffer: 8 * 1024 * 1024 });
  const j = JSON.parse(stdout);
  // DeviceIoControl can succeed while Windows did not run the command: only ReturnStatus 1 is success
  // (STORAGE_PROTOCOL_STATUS_* in winioctl.h). Seen on hardware: a second self-test start came back 8.
  const rs = j.returnStatus, sent = !j.error && classifyProtocolResult({ ioctlOk: j.ioctlOk ?? !j.error, win32Error: j.win32Error, returnStatus: rs }).form === 'success';
  const error = j.error ?? (sent ? null : `Windows did not run the command: ${PROTOCOL_STATUS[rs] ?? `protocol status ${rs}`}`);
  return { dryRun: false, ...plan, ok: sent, error, returnStatus: j.returnStatus, dw0: j.dw0, data: j.data ? Buffer.from(j.data, 'base64') : null };
}
