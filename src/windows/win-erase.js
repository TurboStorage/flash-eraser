// Windows NVMe erase executor: Sanitize (block or crypto erase) in full Windows 11.
// Block and crypto erase ran on hardware on routes scsi and reinitialize with the classic driver; route nvme and the
// native driver have not (docs/HARDWARE-VALIDATION.md). Needs an administrator. Two callers: tools/erase-win.mjs (dry run by
// default) and the guided job behind POST /api/erase (server.js, erase-jobs.js; only with
// --allow-erase, the session key and the per-disk lease). The guided job uses the default route.
// After a result of "unknown": tools/erase-win.mjs --status (read only), then --restore-markers.
//
// Route scsi (default for block and crypto erase): SCSI SANITIZE (48h; service action 02h block erase,
// 03h crypto erase; IMMED=0, the only value StorNVMe accepts) through IOCTL_SCSI_PASS_THROUGH, which
// StorNVMe translates to NVMe Sanitize (Microsoft Learn, "StorNVMe SCSI translation support", 2024-12-20;
// stornvme.sys 10.0.26100.10248 ScsiSanitizeRequest builds admin 84h with CDW10 2 or 4). The call returns
// when the drive raises its sanitize-completed event, so it has its own timeout (sendTimeoutPs). After a
// timeout Windows may reset the controller; the sanitize goes on inside the drive and the log is polled.
// Route nvme (WinPE only): NVMe Sanitize (admin 84h) through IOCTL_STORAGE_PROTOCOL_COMMAND. Microsoft
// Learn ("StorNVMe command set support", row 84h, ms.date 2024-12-20) lists it for full Windows 11, but
// storport.sys 10.0.26100.10248 (RaValidateProtocolCommandIoctl) passes only Get Log Page, Device
// Self-test and vendor opcodes C0h-FFh outside WinPE. It returns STATUS C1000006h (Win32 317) for the
// rest. The script refuses this route in full Windows before it locks or writes anything.
// Sanitize overwrite has no SCSI translation, so it needs WinPE too.
// Each run sends one command on one route; a refused command is never retried through another path in the same run.
// Route reinitialize: IOCTL_STORAGE_REINITIALIZE_MEDIA (0x2D9640, ntddstor.h). The default on the native NVMe stack
// (nvmedisk.sys), which refuses SCSI SANITIZE; storport.sys builds the NVMe Sanitize there (win-stack.js). On the
// classic stack classpnp.sys turns it into the same SCSI SANITIZE, so there it is only an explicit choice.
//
// Everything runs in ONE PowerShell process, because volume locks end when the process exits:
//   1. Windows build >= 20348 (Windows Server 2022; Windows 11 builds are 22000 and later).
//   2. Re-read the disk (same checks as win-prep.js): Get-Disk serial/UniqueId must match, no
//      duplicate identity, refuse system/boot, clustered, pool member, page file.
//   3. Read Identify Controller through StorNVMe (read only): Identify serial must match; SANICAP
//      must report the action; CMIC bit 1 (shared controller) refuses; NN > 1 needs exactly one
//      active namespace and, with Namespace Management (OACS bit 3), an allocated list equal to it
//      (Sanitize erases every namespace in the NVM subsystem, attached or not: NVMe Base 2.4 8.1.27).
//      Read the Sanitize Status log ("before"): refuse if a sanitize is already running.
//   4. Lock every volume (all or nothing), dismount, take the disk offline (Persist = FALSE).
//   5. Save the 3 marker blocks to data\jobs\<job>.markers.json, then write and read back markers.
//   6. Read the Sanitize Status log again ("armed"): GDE must now be 0 (we just wrote user data);
//      saved to <job>.armed.json. Unreadable or in progress: nothing is sent.
//   7. Send the command once. Command state: not-sent until the IOCTL is issued, then unknown until
//      the result is classified (passthru.js classifyProtocolResult):
//        success                        -> sent; poll
//        ReturnStatus 3 / FFh            -> refused only if nothing changed (log equal to armed,
//                                           markers intact); else unknown
//        anything else (incl. 317/0, 2, 5, 8, Win32 errors)
//                                        -> sent if the log shows this sanitize; else unknown
//   8. Poll the Sanitize Status log (first poll at 1 s) until it leaves "in progress" (time limit from
//      the drive's own estimate: 3x + 10 min, capped at 48 h; 24 h without an estimate). Confirmed
//      against the armed reading (a GDE or NDE 0 -> 1 change shows a fast sanitize).
//   9. Read back markers, partition signatures and samples whenever the sanitize ended.
//  10. Restore the saved blocks only when nothing was sent or the refusal was shown to change nothing.
//      After a confirmed erase with a passing read-back the saved blocks are deleted (win-manifest.js discardSavedBlocks).
//  11. Unlock; bring the disk back online unless the sanitize is still running or its state unknown.
// Seen on hardware (route scsi, block erase): StorNVMe passes the Sanitize and the log reads on an offline disk, the call
// returns on the drive's sanitize-completed event, and the disk comes back online right after.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { existsSync } from 'node:fs';
import { windowsPowershellPath } from '../drives/devices.js';
import { PREP_CSHARP, identityPs, refusalPs, heldDiskPs, bindDiskPs, SERIAL_RE } from './win-prep.js';
import { workMarkPs } from './win-erase-mutex.js';
import { NVME_QUERY_CSHARP } from '../drives/nvme-query.js';
import { PASSTHRU_CSHARP, PROTOCOL_FORM_PS, PROTOCOL_STATUS, validateCommand, submissionEntry, describe } from '../drives/passthru.js';
import { randomUUID } from 'node:crypto';
import { NVME_DRIVER_PS } from './win-stack.js';
import { VERIFY_CSHARP, SANITIZE_LOG_PS, selfTestGatePs, markPs, restoreMarkersPs, checkPs, dlfeatPs, nothingChangedPs, withVerify } from './win-verify.js';
import { dataDir, dataPath } from '../server/app-data.js';
import { manifestPathFor, ensureManifestDir, removeManifestDir, discardSavedBlocks } from './win-manifest.js';
import { scriptLaunchArgs, writeScriptFile, removeScriptFile } from './win-script-file.js';
import { LIVE_PS, runLive } from './win-live.js';
import path from 'node:path';
import { toolCommand } from '../server/tool-command.js';

export const ROUTES = Object.freeze(['nvme', 'scsi', 'reinitialize']);
// stack: win-stack.js. Anything but native, not read included, keeps the SCSI route; its script refuses on the native stack.
export const defaultRoute = (method, stack = null) => (method === 'sanitize-overwrite' ? 'nvme' : stack === 'native' ? 'reinitialize' : 'scsi');
// The SCSI and reinitialize calls block until the drive reports completion. 1800 s is the block erase
// default in classpnp.sys (ClasspDeviceSanitize). A drive's own estimate can raise it, up to 30 hours.
export const SEND_TIMEOUT_SEC = 1800, SEND_TIMEOUT_MAX_SEC = 108000;
// After the call returns, the log is polled for at least this long, so a timeout is never the last word.
export const POLL_GRACE_SEC = 600;
// NVMe Base 2.4 8.1.27: limit polling ("at most once every several minutes") so it does not slow the
// sanitize. Short polls catch a quick erase; after this many seconds of polling the wait is this long.
export const SLOW_POLL_AFTER_SEC = 120, SLOW_POLL_SEC = 120;
export const NVME_ROUTE_BLOCKED = 'full Windows blocks NVMe Sanitize through IOCTL_STORAGE_PROTOCOL_COMMAND (WinPE only)';

// Quoted from the Windows SDK 10.0.26100.0 header shared\ntddstor.h (read 2026-12-15):
//   line 5901  typedef struct _STORAGE_REINITIALIZE_MEDIA { ULONG Version; ULONG Size; ULONG TimeoutInSeconds;
//              struct { ULONG SanitizeMethod : 4; ULONG DisallowUnrestrictedSanitizeExit : 1; ULONG Reserved : 27; } SanitizeOption; }
//   line 5892  enum _STORAGE_SANITIZE_METHOD { StorageSanitizeMethodDefault = 0, StorageSanitizeMethodBlockErase, StorageSanitizeMethodCryptoErase }
//   line 5920  "This field specifies if unrestricted sanitize exit is allowed or not. By default unrestricted sanitize exit is allowed."
//   line 267   #define IOCTL_STORAGE_REINITIALIZE_MEDIA CTL_CODE(IOCTL_STORAGE_BASE, 0x0590, METHOD_BUFFERED, FILE_WRITE_ACCESS)  (= 0x2D9640)
// So bit 4 (0x10) set means unrestricted sanitize exit is NOT allowed, and the code always sets it. The header does
// not give a value for Version; the code sends 16 (the struct's size), unverified against any other source.
const REINIT_METHOD = Object.freeze({ 'sanitize-block': 1, 'sanitize-crypto': 2 });
export function reinitializeMediaBuffer(method, timeoutSec = 0) {
  const sm = REINIT_METHOD[method];
  if (!sm) throw new RangeError('reinitialize sanitize method');
  const b = Buffer.alloc(16);
  b.writeUInt32LE(16, 0); b.writeUInt32LE(16, 4);
  b.writeUInt32LE(Math.max(0, timeoutSec >>> 0), 8);
  b.writeUInt32LE((sm | 0x10) >>> 0, 12);
  return b;
}
export const REINIT_CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserReinit {
  public static SafeFileHandle Held;
  public static void Hold(int disk) { Release(); Held = Open(disk); }
  public static void Release() { if (Held != null) Held.Dispose(); Held = null; }
  static SafeFileHandle Open(int disk) {
    var h = CreateFileW("\\\\.\\PhysicalDrive" + disk, 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
    return h;
  }
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool DeviceIoControl(SafeFileHandle h, uint c, byte[] i, int il, IntPtr o, int ol, out int r, IntPtr ov);
  public static bool Issued, IoctlOk; public static int Win32Error;
  public static void Send(int disk, byte[] inputBuf) {
    Issued = false; IoctlOk = false; Win32Error = 0;
    if (inputBuf == null || inputBuf.Length != 16) throw new ArgumentException("reinit buffer");
    var h = Held ?? Open(disk);
    try {
      int r; Issued = true;
      bool ok = DeviceIoControl(h, 0x2D9640, inputBuf, 16, IntPtr.Zero, 0, out r, IntPtr.Zero);
      Win32Error = ok ? 0 : Marshal.GetLastWin32Error(); IoctlOk = ok;
    } finally { if (h != Held) h.Dispose(); }
  }
}`;

// SCSI SANITIZE CDB (SBC-4 5.29): byte 1 = IMMED (bit 7) | AUSE (bit 5) | service action.
export function scsiSanitizeCdb(method) {
  const sa = { 'sanitize-block': 0x02, 'sanitize-crypto': 0x03 }[method];
  if (!sa) throw new RangeError('scsi sanitize method');
  const c = Buffer.alloc(10); c[0] = 0x48; c[1] = sa; return c;
}
// SCSI_PASS_THROUGH (ntddscsi.h): DataBufferOffset is ULONG_PTR, so the layout differs by bitness
// (x64: size 56, DataBufferOffset 24, SenseInfoOffset 32, Cdb 36; x86: 44, 20, 24, 28); the code uses
// Marshal.SizeOf and win-erase.test.js asserts both tables. NoData never throws on the IOCTL result: it
// records Issued, IoctlOk, Win32Error, ScsiStatus and the sense data (fixed format 70h/71h: key byte 2
// bits 3:0, ASC byte 12, ASCQ byte 13; descriptor format 72h/73h: key byte 1, ASC byte 2, ASCQ byte 3)
// and the script decides. It throws only before the IOCTL (bad CDB, device open failed).
export const SCSI_CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserScsi {
  [StructLayout(LayoutKind.Sequential)]
  public struct SPT { public ushort Length; public byte ScsiStatus, PathId, TargetId, Lun, CdbLength, SenseInfoLength, DataIn;
    public uint DataTransferLength, TimeOutValue; public UIntPtr DataBufferOffset; public uint SenseInfoOffset;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst=16)] public byte[] Cdb; }
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool DeviceIoControl(SafeFileHandle h, uint c, IntPtr i, int il, IntPtr o, int ol, out int r, IntPtr ov);
  public static string Sense = ""; public static byte ScsiStatus; public static bool Issued, IoctlOk; public static int Win32Error, SenseKey = -1, Asc = -1, Ascq = -1;
  public static SafeFileHandle Held;
  public static void Hold(int disk) { Release(); Held = Open(disk); }
  public static void Release() { if (Held != null) Held.Dispose(); Held = null; }
  static SafeFileHandle Open(int disk) {
    var h = CreateFileW("\\\\.\\PhysicalDrive" + disk, 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
    return h;
  }
  // No-data SCSI command; returns when the device completes it (or the timeout passes).
  public static void NoData(int disk, byte[] cdb, uint timeoutSec) {
    Sense = ""; ScsiStatus = 0; Issued = false; IoctlOk = false; Win32Error = 0; SenseKey = -1; Asc = -1; Ascq = -1;
    if (cdb == null || cdb.Length < 6 || cdb.Length > 16) throw new ArgumentException("cdb");
    var h = Held ?? Open(disk);
    try {
      int sz = Marshal.SizeOf(typeof(SPT)), total = sz + 32;
      SPT s = new SPT(); s.Length = (ushort)sz; s.CdbLength = (byte)cdb.Length; s.SenseInfoLength = 32; s.DataIn = 2; s.TimeOutValue = timeoutSec; s.SenseInfoOffset = (uint)sz;
      s.Cdb = new byte[16]; Array.Copy(cdb, s.Cdb, cdb.Length);
      IntPtr p = Marshal.AllocHGlobal(total);
      try {
        for (int i = 0; i < total; i++) Marshal.WriteByte(p, i, 0);
        Marshal.StructureToPtr(s, p, false);
        int r; Issued = true;
        bool ok = DeviceIoControl(h, 0x4D004, p, total, p, total, out r, IntPtr.Zero);
        Win32Error = ok ? 0 : Marshal.GetLastWin32Error(); IoctlOk = ok;
        if (!ok) return;
        SPT x = (SPT)Marshal.PtrToStructure(p, typeof(SPT)); ScsiStatus = x.ScsiStatus;
        byte[] sense = new byte[32]; Marshal.Copy(new IntPtr(p.ToInt64() + sz), sense, 0, 32); Sense = BitConverter.ToString(sense).Replace("-", "");
        int rc = sense[0] & 0x7F;
        if (rc == 0x70 || rc == 0x71) { SenseKey = sense[2] & 0x0F; Asc = sense[12]; Ascq = sense[13]; }
        else if (rc == 0x72 || rc == 0x73) { SenseKey = sense[1] & 0x0F; Asc = sense[2]; Ascq = sense[3]; }
      } finally { Marshal.FreeHGlobal(p); }
    } finally { if (h != Held) h.Dispose(); }
  }
}`;
const run = promisify(execFile);

// cdw10: SANACT (2:0) | OWPASS (7:4); estOffset: Sanitize Status log field with the drive's time estimate
// (bytes 8-11 overwrite, 12-15 block erase, 16-19 crypto erase).
export const WIN_METHODS = Object.freeze({ 'sanitize-block': { sanact: 2, sanicapBit: 2, cdw10: 0x2, estOffset: 12 }, 'sanitize-crypto': { sanact: 4, sanicapBit: 1, cdw10: 0x4, estOffset: 16 },
  'sanitize-overwrite': { sanact: 3, sanicapBit: 4, cdw10: 0x13, estOffset: 8 } });
// Sanitize gate (route nvme and scsi): Windows 11 and Windows Server 2022 and later. Server 2022 is build 20348.
export const WIN_SANITIZE_BUILD = 20348;
// Build gate for the reinitialize route. ntddstor.h (line 5901) has no NTDDI_VERSION guard around
// STORAGE_REINITIALIZE_MEDIA, so the gate is Windows Server 2022 (build 20348). Windows 11 builds start at 22000.
export const WIN_REINIT_BUILD = 20348;

// The steps a run takes, for the preview. Only the chosen route's send step is listed.
export function stepsFor(method, route = defaultRoute(method)) {
  if (!WIN_METHODS[method]) throw new RangeError('method');
  if (!ROUTES.includes(route) || ((route === 'scsi' || route === 'reinitialize') && !['sanitize-block', 'sanitize-crypto'].includes(method))) throw new RangeError('route');
  return Object.freeze([
    route === 'reinitialize' ? 'Check the Windows build (Windows 11 or Windows Server 2022 and later, build 20348 or later)' : 'Check the Windows build (Windows 11 or Windows Server 2022 and later, build 20348 or later)',
    'Re-read the disk: serial, system/boot/page file, cluster, pool, duplicate identity',
    'Read Identify Controller (serial, SANICAP, CMIC, namespaces: active and allocated) and the Sanitize Status log',
    'Lock every volume (all or nothing), dismount, take the disk offline until reboot',
    'Save the 3 blocks at 1 MiB, the middle and 1 MiB before the end to data\\jobs\\<job>.markers.json, then write marker blocks there and read them back',
    'Read the Sanitize Status log again (Global Data Erased must now be 0)',
    route === 'scsi' ? 'Send SCSI SANITIZE 48h (IMMED=0) through IOCTL_SCSI_PASS_THROUGH; StorNVMe translates it to NVMe Sanitize'
      : route === 'reinitialize' ? 'Send IOCTL_STORAGE_REINITIALIZE_MEDIA (0x2D9640); the Windows driver builds the NVMe Sanitize (driver analysis, not documented)'
      : 'Send NVMe Sanitize through IOCTL_STORAGE_PROTOCOL_COMMAND',
    'If it is refused: check that nothing changed (log unchanged, markers intact); no other command is sent in this run',
    'Poll the Sanitize Status log until it ends; read back markers, partition signatures and 64 samples',
    'If nothing was sent, or the command was refused and nothing changed: write the 3 saved blocks back and read them back. After a passing read-back: delete the saved blocks',
    'Unlock; bring the disk online (left offline if the sanitize is still running or its state is unknown)',
  ]);
}
export const STEPS = stepsFor('sanitize-block');

export function sanitizeCommand(method) {
  const m = WIN_METHODS[method];
  if (!m) throw new RangeError(`method: ${Object.keys(WIN_METHODS).join(' | ')}`);
  return validateCommand({ name: method, opcode: 0x84, nsid: 0, cdw10: m.cdw10, cdw11: 0, direction: 'none', dataLength: 0 });
}

const b64 = s => Buffer.from(s, 'utf8').toString('base64');
// C# for Add-Type without leading indentation (C# ignores it); keeps the scripts inside the Windows
// command-line limit.
export const compactCs = (cs) => cs.replace(/^[ \t]+/gm, '');
// compactCs without the comment lines; a line that begins with "try" keeps one space, so only the script's own try starts a line.
export const leanCs = (cs) => compactCs(cs).replace(/^\/\/.*\r?\n/gm, '').replace(/^(?=try\b)/gm, ' ');
// Length of the command line Windows gets for powershell.exe -NoProfile -NonInteractive -Command <script>
// (libuv quoting: the script is wrapped in quotes, each " becomes \", backslashes before a quote double).
// CreateProcess allows 32767 characters; the executors refuse a longer script before starting anything,
// so a spawn failure is never mistaken for a lost helper.
export const COMMAND_LINE_LIMIT = 32767;
// Inline scripts only (win-prep, win-tcg, win-restore and the read queries). Route scripts go by file (win-script-file.js).
export function argvLength(argv) {
  const quoted = (arg) => {
    if (arg.length && !/[ \t"]/.test(arg)) return arg.length;
    let n = 2, bs = 0;
    for (const ch of arg) { if (ch === '\\') { bs++; continue; } n += ch === '"' ? bs * 2 + 2 : bs + 1; bs = 0; }
    return n + bs * 2;
  };
  return argv.map(quoted).reduce((a, b) => a + b + 1, 0);
}
export function commandLineLength(script, exe = String.raw`C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe`) {
  return argvLength([exe, '-NoProfile', '-NonInteractive', '-Command', script]);
}
export function assertCommandLine(script, exe) {
  const n = commandLineLength(script, exe);
  if (n >= COMMAND_LINE_LIMIT) throw new RangeError(`script too long for the Windows command line (${n} characters); nothing was started`);
}
const armedPathFor = (backupPath) => backupPath.endsWith('.markers.json') ? backupPath.slice(0, -'.markers.json'.length) + '.armed.json' : `${backupPath}.armed.json`;

// PowerShell: CMIC and namespace scope checks (NVMe Base 2.4 8.1.27 Figure 770 for Sanitize; Opal 2.30
// 5.1.2.2 for TCG Revert: both act on the whole NVM subsystem). Expects $id (Identify Controller) and
// $h (FlashEraserNvme handle). Refuses: CMIC bit 1; NN > 1 with an unreadable active list (CNS 02h) or
// not exactly one active namespace; with Namespace Management (OACS bit 3), an unreadable allocated
// list (CNS 10h) or one that differs from the active list. StorNVMe support for CNS 10h through the
// protocol-specific query is unproven: if it refuses, the route refuses.
export function namespaceScopePs(what) {
  if (!/^[A-Za-z ]{1,30}$/.test(what)) throw new RangeError('what');
  return `    $nn = [BitConverter]::ToUInt32($id, 516); $cmic = $id[76]; $oacs = [BitConverter]::ToUInt16($id, 256)
    $o.nn = $nn; $o.cmic = $cmic; $o.oacs = $oacs
    if ($cmic -band 2) { throw 'refusing: controller is shared with other controllers (CMIC bit 1)' }
    if ($nn -gt 1) {
      $nsl = { param($cns) $b = $null; foreach ($prop in 49, 50) { try { $b = [FlashEraserNvme]::Query($h, $prop, 1, $cns, 0, 4096); break } catch { } }
        if (-not $b) { return $null }; $ids = @(); for ($i = 0; $i -lt 1024 -and $i * 4 + 4 -le $b.Length; $i++) { $v = [BitConverter]::ToUInt32($b, $i * 4); if ($v -eq 0) { break }; $ids += [long]$v }; ,$ids }
      $act = & $nsl 2
      if ($null -eq $act) { throw "refusing: controller supports $nn namespaces and the active namespace list could not be read" }
      $o.activeNamespaces = $act.Count; $o.activeNamespaceIds = $act
      if ($act.Count -ne 1) { throw "refusing: $($act.Count) active namespaces; ${what} erases all of them and only this disk is locked" }
      if ($oacs -band 8) {
        $alc = & $nsl 0x10
        if ($null -eq $alc) { throw 'refusing: allocated namespace list not read; ${what} erases namespaces not attached to this controller' }
        $o.allocatedNamespaceIds = $alc
        if (($alc -join ',') -ne ($act -join ',')) { throw "refusing: namespace(s) $(@($alc | Where-Object { $act -notcontains $_ }) -join ', ') exist but are not attached here; ${what} would erase them" }
      }
    }`;
}

// Identity re-read right before every destructive send (all routes). After lock, dismount, offline and the
// marker writes, the disk must still report the confirmed serial (or UniqueId) and Identify must still report
// the serial read at start. A change sends nothing and restores nothing: the disk may now be another drive.
// Expects $norm (identityPs) and $o.identifySerial (set by the Identify read at start).
// held: the handle the command goes out on, already in $th. Without it the checks open one and close it.
export const sendGuardPs = (diskNumber, serial, { held = false, disk = null } = {}) => {
  const checks = `${disk ?? heldDiskPs(diskNumber, serial)}
  $gb = $null; foreach ($p in 49, 50) { try { $gb = [FlashEraserNvme]::Query($th, $p, 1, 1, 0, 4096); break } catch { } }
  if (-not $gb) { throw 'refusing: Identify not re-read; nothing was sent' }
  if ((& $norm ([Text.Encoding]::ASCII.GetString($gb, 4, 20))).ToUpperInvariant() -ne (& $norm $o.identifySerial).ToUpperInvariant()) { $o.identityChanged = $true; throw 'refusing: Identify serial changed before the send; nothing was sent' }`;
  return held ? checks : `  $th = [FlashEraserPrep]::Hold(${diskNumber})
  try {
${checks}
  } finally { $th.Dispose() }`;
};
// PowerShell: opens the verify handle and checks the drive on it; markPs writes on it and then releases it.
export const holdVerifyPs = (diskNumber, check) => `  [FlashEraserVerify]::Hold(${diskNumber}); $th = [FlashEraserVerify]::Held
${check}`;
// PowerShell: opens the sender's handle, checks the drive on it and leaves it open for the send.
export const holdAndCheckPs = (type, diskNumber, serial) => `  [${type}]::Hold(${diskNumber}); $th = [${type}]::Held
${sendGuardPs(diskNumber, serial, { held: true })}`;

// StorNVMe setting ForceCryptoEraseToUseFormatNVM (REG_MULTI_SZ of "VEN_xxxx&DEV_xxxx&REV_xx value" under
// stornvme\Parameters\Device; stornvme.sys 10.0.26100.10248 GetRegistrySettings and ScsiSanitizeRequest): for the
// listed controllers a crypto SANITIZE goes out as Format NVM SES=2, so the Sanitize log can never confirm it.
// A run refuses when the list names this drive's PCI vendor; block erase does not read the setting.
const forceFormatPs = (method) => (method !== 'sanitize-crypto' ? '' : `    $ff = @((Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\stornvme\\Parameters\\Device' -ErrorAction SilentlyContinue).ForceCryptoEraseToUseFormatNVM) | Where-Object { $_ -and $_ -match ('VEN_{0:X4}' -f [BitConverter]::ToUInt16($id, 0)) }
    if ($ff) { throw 'refusing: the Windows setting ForceCryptoEraseToUseFormatNVM lists this controller vendor, so Windows would send an NVMe secure erase (Format NVM) instead of Sanitize; use block erase' }
`);

export const NATIVE_STACK_GATE_PS = "  if ($o.driver.disk -eq 'nvmedisk') { throw 'refusing: this disk runs on the native NVMe driver (nvmedisk), which does not accept SCSI SANITIZE; use --route reinitialize' }";

export function windowsEraseScript(diskNumber, method, { diskSerial, identifySerial, route = defaultRoute(method), pollSeconds = 10, settleSeconds = 5, nonce = 'verify-nonce-0000', backupPath = path.join(dataPath('jobs'), `${nonce}.markers.json`), manifestPath = null, expected = null } = {}) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  const m = WIN_METHODS[method];
  if (!m) throw new RangeError('method');
  if (!ROUTES.includes(route) || ((route === 'scsi' || route === 'reinitialize') && method === 'sanitize-overwrite')) throw new RangeError(`route: ${route} is for sanitize-block and sanitize-crypto only`);
  for (const s of [diskSerial, identifySerial]) if (typeof s !== 'string' || !SERIAL_RE.test(s)) throw new RangeError('serial');
  if (!Number.isInteger(pollSeconds) || pollSeconds < 1 || pollSeconds > 600) throw new RangeError('poll interval');
  const scsi = route === 'scsi', reinit = route === 'reinitialize';
  const sqe = submissionEntry(sanitizeCommand(method)).toString('base64');
  const otherRoute = !scsi && !reinit && method !== 'sanitize-overwrite' ? ` Use the default route instead: ${toolCommand('erase-win.mjs')} --disk ${diskNumber} --method ${method} --route scsi (its own preview and confirmation).` : '';
  return `$ErrorActionPreference='Stop'
${workMarkPs(diskNumber)}
Add-Type -TypeDefinition @'
${compactCs(PREP_CSHARP)}
'@
Add-Type -TypeDefinition @'
${compactCs(NVME_QUERY_CSHARP)}
'@
Add-Type -TypeDefinition @'
${compactCs(scsi ? SCSI_CSHARP : reinit ? REINIT_CSHARP : PASSTHRU_CSHARP)}
'@
Add-Type -TypeDefinition @'
${compactCs(VERIFY_CSHARP)}
'@
$o = [ordered]@{ disk = ${diskNumber}; method = '${method}'; route = '${route}'; steps = @(); sent = $false; commandState = 'not-sent'; markersWritten = $false; markersRestored = $false; polls = @() }
$offline = $false; $armed = $null; $pollGraceSeconds = ${POLL_GRACE_SEC}
${SANITIZE_LOG_PS}
${PROTOCOL_FORM_PS}
function Get-Msg($er) { $x = $er.Exception.InnerException.Message; if (-not $x) { $x = $er.Exception.Message }; $x }
${LIVE_PS}
Send-Live 'check'
try {
  $o.build = [Environment]::OSVersion.Version.Build
  if ($o.build -lt ${reinit ? WIN_REINIT_BUILD : WIN_SANITIZE_BUILD}) { throw "refusing: Windows build $($o.build); ${reinit ? 'IOCTL_STORAGE_REINITIALIZE_MEDIA needs Windows 11 or Windows Server 2022 and later (build 20348 or later)' : 'Sanitize needs Windows 11 or Windows Server 2022 and later (build 20348 or later)'}" }
${scsi || reinit ? '' : `  if (-not (Test-Path -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\MiniNT')) { throw 'refusing: ${NVME_ROUTE_BLOCKED}.${otherRoute}' }
`}${identityPs(diskNumber, b64(diskSerial), { expected })}
${refusalPs(diskNumber)}
${scsi ? `${NVME_DRIVER_PS}
  $o.driver = Get-NvmeDriver ${diskNumber}
${NATIVE_STACK_GATE_PS}
` : ''}  $o.volumes = $vols; $o.steps += 'disk re-read and checks passed'
${bindDiskPs(diskNumber, diskSerial)}
${selfTestGatePs(diskNumber)}
  $h = [FlashEraserNvme]::Open(${diskNumber})
  try {
    $id = $null; foreach ($prop in 49, 50) { try { $id = [FlashEraserNvme]::Query($h, $prop, 1, 1, 0, 4096); break } catch { } }
    if (-not $id) { throw 'refusing: Identify Controller not read' }
    $o.identifySerial = [Text.Encoding]::ASCII.GetString($id, 4, 20).Trim(); $o.identifyModel = [Text.Encoding]::ASCII.GetString($id, 24, 40).Trim()
    $wantId = (& $norm ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(identifySerial)}')))).ToUpperInvariant()
    if ((& $norm $o.identifySerial).ToUpperInvariant() -ne $wantId) { throw "identity mismatch: Identify reports serial '$($o.identifySerial)'" }
    $sanicap = [BitConverter]::ToUInt32($id, 328); $o.sanicap = $sanicap
    if (-not ($sanicap -band ${m.sanicapBit})) { throw 'refusing: drive does not report this Sanitize action (SANICAP)' }
${scsi || reinit ? forceFormatPs(method) : ''}${namespaceScopePs('Sanitize')}
    $log = Read-SanitizeLog $h
    $before = ConvertTo-SanitizeReading $log; $o.sanitizeBeforeReading = $before; $o.sanitizeBefore = $before.sos
    if ($before.sos -eq 2) { throw 'refusing: a sanitize is already in progress' }
    $est = [BitConverter]::ToUInt32($log, ${m.estOffset})
    if ($est -eq [uint32]::MaxValue -or $est -eq 0) { $limit = 86400; $sendLimit = ${SEND_TIMEOUT_SEC} } else { $limit = [Math]::Min($est * 3 + 600, 172800); $sendLimit = [Math]::Min([Math]::Max($limit, ${SEND_TIMEOUT_SEC}), ${SEND_TIMEOUT_MAX_SEC}) }
    $o.timeLimitSeconds = $limit
    $o.sendTimeoutSeconds = $sendLimit
    $nsv = $null; foreach ($prop in 49, 50) { try { $nsv = [FlashEraserNvme]::Query($h, $prop, 1, 0, 1, 4096); break } catch { } }
  } finally { $h.Dispose() }
  $o.steps += 'Identify and Sanitize Status read; checks passed'
  Send-Live 'lock'
  $err = [FlashEraserPrep]::LockAll([string[]]$vols, 20, ${diskNumber})
  if ($err) { $o.refused = $err; throw "lock failed: $err" }
  $o.steps += "locked $($vols.Count) volume(s)"
  [FlashEraserPrep]::DismountAll(); $o.steps += 'dismounted'
  [FlashEraserPrep]::SetOffline(${diskNumber}, $true); $offline = $true; [FlashEraserPrep]::SoleUse(${diskNumber}); $o.steps += 'disk offline until reboot'
  Send-Live 'mark'
  $size = [long]$d.Size
${dlfeatPs('$nsv')}
${markPs(diskNumber, nonce, backupPath, { method, manifestPath, guard: holdVerifyPs(diskNumber, sendGuardPs(diskNumber, diskSerial, { held: true })) })}
  # Armed reading: after our own writes, GDE must be 0; every later comparison uses this reading.
  try { $armed = Get-SanitizeReading ${diskNumber} } catch { throw "refusing: Sanitize Status log not read after the marker writes ($(Get-Msg $_)); nothing was sent" }
  $o.armed = $armed
  if ($armed.sos -eq 2) { throw 'refusing: a sanitize is in progress after the marker writes; nothing was sent' }
  $armedPath = if ($backupPath.EndsWith('.markers.json')) { $backupPath.Substring(0, $backupPath.Length - 13) + '.armed.json' } else { $backupPath + '.armed.json' } # same rule as armedPathFor
  $ab = [Text.Encoding]::UTF8.GetBytes(([ordered]@{ jobId = '${nonce}'; armed = $armed } | ConvertTo-Json -Compress -Depth 4))
  $af = [IO.File]::Open($armedPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
  try { $af.Write($ab, 0, $ab.Length); $af.Flush($true) } finally { $af.Dispose() }
  $o.armedFile = $armedPath; $o.steps += "Sanitize log read after the markers (GDE $($armed.gde))"
  $t0 = Get-Date; $undecided = $false
${holdAndCheckPs(scsi ? 'FlashEraserScsi' : reinit ? 'FlashEraserReinit' : 'FlashEraserPassthru', diskNumber, diskSerial)}
  Send-Live 'erase'
${scsi ? `  $o.routeName = 'SCSI SANITIZE (IOCTL_SCSI_PASS_THROUGH)'
  $o.commandState = 'unknown'
  try { [FlashEraserScsi]::NoData(${diskNumber}, [Convert]::FromBase64String('${scsiSanitizeCdb(method).toString('base64')}'), [uint32]$o.sendTimeoutSeconds) }
  catch { if (-not [FlashEraserScsi]::Issued) { $o.commandState = 'not-sent'; throw "SCSI SANITIZE not sent: $(Get-Msg $_)" }; throw }
  $o.scsi = [ordered]@{ issued = [FlashEraserScsi]::Issued; ioctlOk = [FlashEraserScsi]::IoctlOk; win32Error = [FlashEraserScsi]::Win32Error; scsiStatus = [int][FlashEraserScsi]::ScsiStatus; senseKey = [FlashEraserScsi]::SenseKey; asc = [FlashEraserScsi]::Asc; ascq = [FlashEraserScsi]::Ascq; sense = [FlashEraserScsi]::Sense }
  if ($o.scsi.ioctlOk -and $o.scsi.scsiStatus -eq 0) { $o.sent = $true; $o.commandState = 'sent'; $o.steps += 'SCSI SANITIZE completed (IMMED=0)' }
  elseif ($o.scsi.ioctlOk -and $o.scsi.scsiStatus -eq 2 -and $o.scsi.senseKey -eq 5) {
    $o.steps += "SCSI SANITIZE refused: ILLEGAL REQUEST (sense 5/$($o.scsi.asc)/$($o.scsi.ascq))"
${nothingChangedPs(diskNumber, nonce, { logCheck: true, waitSeconds: settleSeconds })}
    if ($nc.ok) { $o.commandState = 'refused'; $o.sent = $false; $o.fallbackRefused = "sense 5/$($o.scsi.asc)/$($o.scsi.ascq)"; throw "the drive refused SCSI SANITIZE (ILLEGAL REQUEST, sense 5/$($o.scsi.asc)/$($o.scsi.ascq)) and nothing changed" }
    throw "SCSI SANITIZE was refused, but the drive could not be shown unchanged: $($nc.reasons -join '; ')"
  } else { $undecided = $true; $o.steps += 'SCSI SANITIZE did not complete cleanly; polling the Sanitize log to see whether a sanitize started' }`
  : reinit ? `  $o.routeName = 'IOCTL_STORAGE_REINITIALIZE_MEDIA (0x2D9640)'
  $o.commandState = 'unknown'
  $rb = New-Object byte[] 16
  [BitConverter]::GetBytes([uint32]16).CopyTo($rb, 0); [BitConverter]::GetBytes([uint32]16).CopyTo($rb, 4)
  [BitConverter]::GetBytes([uint32]$o.sendTimeoutSeconds).CopyTo($rb, 8)
  [BitConverter]::GetBytes([uint32](${REINIT_METHOD[method]} -bor 0x10)).CopyTo($rb, 12)
  try { [FlashEraserReinit]::Send(${diskNumber}, $rb) }
  catch { if (-not [FlashEraserReinit]::Issued) { $o.commandState = 'not-sent'; throw "REINITIALIZE_MEDIA not sent: $(Get-Msg $_)" }; throw }
  $o.reinitialize = [ordered]@{ issued = [FlashEraserReinit]::Issued; ioctlOk = [FlashEraserReinit]::IoctlOk; win32Error = [FlashEraserReinit]::Win32Error }
  if ($o.reinitialize.ioctlOk) { $o.sent = $true; $o.commandState = 'sent'; $o.steps += 'IOCTL_STORAGE_REINITIALIZE_MEDIA completed' }
  else { $undecided = $true; $o.steps += "IOCTL_STORAGE_REINITIALIZE_MEDIA returned Win32 $($o.reinitialize.win32Error); polling the Sanitize log to see whether a sanitize started" }`
  : `  $o.routeName = 'NVMe Sanitize (IOCTL_STORAGE_PROTOCOL_COMMAND)'
  $o.commandState = 'unknown'
  try { [void][FlashEraserPassthru]::Send(${diskNumber}, [Convert]::FromBase64String('${sqe}'), 0, (New-Object byte[] 0), 0) }
  catch { if (-not [FlashEraserPassthru]::Issued) { $o.commandState = 'not-sent'; throw "Sanitize not sent: $(Get-Msg $_)" }; throw }
  $pf = Get-ProtocolForm ([FlashEraserPassthru]::IoctlOk) ([FlashEraserPassthru]::Status)
  $o.protocol = [ordered]@{ issued = [FlashEraserPassthru]::Issued; ioctlOk = [FlashEraserPassthru]::IoctlOk; win32Error = [FlashEraserPassthru]::Win32Error; returnStatus = [long][FlashEraserPassthru]::Status; errorCode = [long][FlashEraserPassthru]::ErrorCode; dw0 = [long][FlashEraserPassthru]::Dw0; errorInfo = [FlashEraserPassthru]::ErrorInfo; form = $pf }
  if ($pf -eq 'success') { $o.sent = $true; $o.commandState = 'sent'; $o.steps += 'Sanitize sent (NVMe pass-through, ReturnStatus 1)' }
  elseif ($pf -eq 'rejected') {
    $o.steps += "Windows did not pass NVMe Sanitize (ReturnStatus $($o.protocol.returnStatus))"
${nothingChangedPs(diskNumber, nonce, { logCheck: true, waitSeconds: settleSeconds })}
    if ($nc.ok) { $o.commandState = 'refused'; $o.sent = $false;${otherRoute ? ` $o.otherRoute = '${otherRoute.trim()}';` : ''} throw "Windows refused NVMe Sanitize (ReturnStatus $($o.protocol.returnStatus)) and nothing changed.${otherRoute}" }
    throw "Windows refused NVMe Sanitize (ReturnStatus $($o.protocol.returnStatus)), but the drive could not be shown unchanged: $($nc.reasons -join '; ')"
  } else {
    $after = $null; try { $after = Get-SanitizeReading ${diskNumber} } catch { $o.afterTransportError = Get-Msg $_ }
    $o.afterTransport = $after
    if ($after -and ($after.sos -eq 2 -or $after.sos -ne $armed.sos -or $after.scdw10 -ne $armed.scdw10 -or $after.gde -ne $armed.gde -or $after.nde -ne $armed.nde)) {
      $o.sent = $true; $o.commandState = 'sent'; $o.protocolNote = 'transport error, but the Sanitize log shows this sanitize'; $o.steps += $o.protocolNote
    } else { throw "Sanitize command state unknown: Win32 error $($o.protocol.win32Error), ReturnStatus $($o.protocol.returnStatus); the Sanitize log does not show a sanitize" }
  }`}
  $final = $null; $seen = $false; $last = $null; $wait = 1
  # The call may have used up the whole time limit. A sanitize that is seen running gets the full limit;
  # a call that failed with no sign of a sanitize in the log gets the grace period only.
  $sendSeconds = [int]((Get-Date) - $t0).TotalSeconds; $o.sendSeconds = $sendSeconds
  $grace = $sendSeconds + $pollGraceSeconds
  while ($true) {
    Start-Sleep -Seconds $wait; $wait = ${pollSeconds}
    $at = [int]((Get-Date) - $t0).TotalSeconds
    try {
      $r = Get-SanitizeReading ${diskNumber}; $last = $r; $final = $r.sos
      if ($final -eq 2) { $seen = $true }
      $p = [ordered]@{ at = $at; state = $final; sstatRaw = $r.sstatRaw; scdw10 = $r.scdw10 }
      if ($final -eq 2) { $p.percent = [Math]::Round($r.sprog / 655.36, 1) }
      $o.polls += $p
      if ($undecided -and ($r.sos -eq 2 -or $r.sos -ne $armed.sos -or $r.scdw10 -ne $armed.scdw10 -or $r.gde -ne $armed.gde -or $r.nde -ne $armed.nde)) {
        $undecided = $false; $o.sent = $true; $o.commandState = 'sent'; $o.protocolNote = 'the call did not complete cleanly, but the Sanitize log shows this sanitize'; $o.steps += $o.protocolNote }
      if (-not $undecided -and $final -ne 2) { break }
    } catch { $o.polls += [ordered]@{ at = $at; error = (Get-Msg $_) } }
    $stopAt = if ($undecided) { $grace } else { [Math]::Max($o.timeLimitSeconds, $grace) }
    if ($at -ge $stopAt) { $o.timedOut = $true; break }
    if ($at - $sendSeconds -ge ${SLOW_POLL_AFTER_SEC}) { $wait = [Math]::Max($wait, ${SLOW_POLL_SEC}) }
  }
  if ($o.polls.Count -gt 200) { $o.polls = @($o.polls[0..99]) + @($o.polls[-100..-1]) }
  $o.seconds = [int]((Get-Date) - $t0).TotalSeconds
  if ($undecided) { $o.timedOut = $null; throw 'Sanitize command state unknown: the call did not complete cleanly and the Sanitize log showed no change by the time limit' }
  $o.sanitizeFinal = $final; $o.seenInProgress = $seen
  if ($last) {
    $o.globalDataErased = [bool]$last.gde
    $o.sanitizeEvidence = [ordered]@{ seenInProgress = $seen; sosFinal = $last.sos; gdeArmed = $armed.gde; gdeFinal = $last.gde; ndeArmed = $armed.nde; ndeFinal = $last.nde; scdw10Armed = $armed.scdw10; scdw10Final = $last.scdw10 }
    # Never saw "in progress" and the log still equals the armed reading: not confirmed (it may be an
    # Earlier sanitize's result). A fast sanitize flips GDE or NDE 0 -> 1, so it is confirmed.
    $o.unconfirmed = ($last.sos -ne 2 -and -not $seen -and $last.sos -eq $armed.sos -and $last.scdw10 -eq $armed.scdw10 -and $last.gde -eq $armed.gde -and $last.nde -eq $armed.nde)
    if (($last.sos -eq 1 -or $last.sos -eq 4) -and $last.gde -eq 0 -and $last.nde -eq 0 -and $last.scdw10 -ne $armed.scdw10) { $o.gdeNotSet = $true }
  }
  $o.ok = (($final -eq 1 -or $final -eq 4) -and -not $o.unconfirmed)
  if ($null -ne $final -and $final -ne 2 -and -not $o.timedOut) {
    Send-Live 'verify' @{ state = $final }
${checkPs(diskNumber, nonce, method === 'sanitize-overwrite' ? 'zeros' : 'auto', { patternRequired: method !== 'sanitize-crypto', live: true })}
  }
} catch { $o.ok = $false; $o.error = Get-Msg $_ }
finally {
  if ($o.commandState -eq 'unknown') { $o.sent = $null }
  $mayRestore = ($o.commandState -in @('not-sent', 'refused')) -and -not $o.identityChanged
  if ($o.identityChanged) { $o.restoreError = 'not attempted: identity changed' }
  if ($offline -and $mayRestore -and $o.markersWritten) {
    Send-Live 'restore'
    try {
${restoreMarkersPs(diskNumber, nonce, heldDiskPs(diskNumber, diskSerial))}
    } catch { $o.restoreError = $_.Exception.Message }
  }
  Send-Live 'finish'
  [${scsi ? 'FlashEraserScsi' : reinit ? 'FlashEraserReinit' : 'FlashEraserPassthru'}]::Release()
  [FlashEraserPrep]::UnlockAll()
  if ($offline) {
    $finished = ($o.commandState -eq 'sent' -and -not $o.timedOut -and $o.sanitizeFinal -in @(1, 3, 4))
    if (($mayRestore -and (-not $o.markersWritten -or $o.markersRestored)) -or $finished) { try { [FlashEraserPrep]::SetOffline(${diskNumber}, $false); $o.steps += 'disk online' } catch { $o.onlineError = $_.Exception.Message } }
    else { $o.steps += 'disk left offline: sanitize not finished, state unknown, or test blocks not restored (reboot or prep-disk --action online brings it back)' }
  }
}
try { $o.nowOffline = (Get-Disk -Number ${diskNumber}).IsOffline } catch { }
ConvertTo-Json $o -Compress -Depth 6`;
}

const STATES = ['never sanitized', 'completed successfully', 'in progress', 'failed', 'completed successfully (no-deallocate)'];
// Result text. The words "not started" never appear for a run that wrote test blocks
// without saying what happened to them.
export function notStartedText(r, what = 'Erase') {
  const err = r.error ?? 'refused';
  if (r.markersWritten !== true) return `${what} not started: ${err}. ${r.markersWritten === false ? 'Nothing was written to the drive.' : 'Whether test blocks were written was not recorded.'}`;
  if (r.markersRestored === true) return `${what} not started: ${err}. Three 4 KiB test blocks were written, then written back and read back.`;
  return `${what} not started, but the drive WAS CHANGED: three 4 KiB test blocks (at 1 MiB, the middle and 1 MiB before the end) were overwritten and not restored (${r.restoreError ?? 'restore not confirmed'}). Saved originals: ${r.savedBlocks ?? 'unavailable'}. Disk left offline.`;
}
export function unknownText(r, what = 'Erase') {
  const saved = r.markersWritten === false ? '' : ` Saved originals of the three 4 KiB test blocks: ${r.savedBlocks ?? 'unavailable'} (user data in clear text).`;
  return `${what} state UNKNOWN: ${r.error ?? 'the result could not be classified'}. The command may have run. Nothing more was written; the disk was left offline.${saved} Next: ${toolCommand('erase-win.mjs')} --disk ${r.disk ?? 'N'} --status`;
}
export function summarize(r) {
  // An "in progress" from an earlier read says nothing about now when the last read failed.
  const running = Boolean(r.timedOut) && r.sanitizeFinal === 2 && !(Array.isArray(r.polls) && r.polls.at(-1)?.error);
  const state = r.sanitizeFinal == null ? null : STATES[r.sanitizeFinal] ?? `reserved ${r.sanitizeFinal}`;
  const cs = r.commandState ?? (r.sent === true ? 'sent' : r.sent === false ? 'not-sent' : 'unknown');
  const result = cs === 'unknown' ? unknownText(r)
    : cs === 'not-sent' || cs === 'refused' ? notStartedText(r)
    : r.timedOut && !running ? 'sanitize state unknown: the Sanitize Status log could not be read at the time limit; the disk was left offline'
    : r.timedOut ? 'sanitize still in progress at the time limit; the disk was left offline.'
    : r.unconfirmed ? `unconfirmed: the log still shows the state from after the test blocks were written (${state}) and "in progress" was never seen; it may be an earlier sanitize's result`
    : r.sanitizeFinal === 3 ? 'sanitize FAILED: the controller may stay in restricted mode until a sanitize completes'
    : r.ok ? `sanitize completed (${state}); globalDataErased=${r.globalDataErased}${r.gdeNotSet ? ' (warning: the drive did not set Global Data Erased; confirmed by the new SCDW10 and the read-back)' : ''}` : [1, 4].includes(r.sanitizeFinal) && r.error ? `sanitize completed (${state}), but it was not verified: ${r.error}`
    : `sanitize state unknown: ${r.error ?? state ?? 'log not read'}`;
  return withVerify({ ...r, sanitizeState: state, ...(running ? { stillRunning: true } : {}), result });
}

// Dry-run text for the chosen route only.
export function routeCommand(diskNumber, method, route = defaultRoute(method)) {
  if (route === 'scsi') { const c = scsiSanitizeCdb(method); return `IOCTL_SCSI_PASS_THROUGH on \\\\.\\PhysicalDrive${diskNumber}: SANITIZE 48h service action ${c[1].toString(16).padStart(2, '0')}h, IMMED=0 (CDB ${[...c].map((x) => x.toString(16).padStart(2, '0')).join(' ')})`; }
  if (route === 'reinitialize') { const sm = method === 'sanitize-crypto' ? 2 : 1; return `IOCTL_STORAGE_REINITIALIZE_MEDIA (0x2D9640) on \\\\.\\PhysicalDrive${diskNumber}: SanitizeMethod=${sm} (${method === 'sanitize-crypto' ? 'CryptoErase' : 'BlockErase'}), DisallowUnrestrictedSanitizeExit=1`; }
  return `IOCTL_STORAGE_PROTOCOL_COMMAND on \\\\.\\PhysicalDrive${diskNumber}: ${describe(sanitizeCommand(method))}`;
}

// A result for a helper that returned nothing: state unknown. The saved-blocks file is written and
// flushed before the first marker write, so its absence shows no marker was written.
export function lostHelperResult({ disk, command, savedBlocks, error, what = 'Erase' }) {
  const markersWritten = existsSync(savedBlocks);
  const r = { dryRun: false, command, disk, sent: null, commandState: 'unknown', markersWritten, markersRestored: false, savedBlocks, ok: false,
    error: `the helper did not return a result (${error})` };
  return { ...r, result: unknownText(r, what) + (markersWritten ? '' : ' No saved-blocks file exists, so no test block was written.') };
}

// A result for an error raised before the helper process started (bad serial or backup id, script over
// the command-line limit, data folder not creatable): nothing was sent and nothing written. A thrown
// error would reach the job runner as state unknown (erase-jobs.js), which overstates it.
export function notSentBeforeStart({ disk, method = null, command = null, error, what = 'Erase' }) {
  const r = { dryRun: false, disk, method, command, sent: false, commandState: 'not-sent', markersWritten: false, markersRestored: false, savedBlocks: null, ok: false,
    error: `refused before anything was sent (${error?.message ?? String(error)})` };
  return { ...r, result: notStartedText(r, what) };
}

export async function runWindowsErase(diskNumber, method, ids, { execute = run, dryRun = true, pollSeconds = 10, route = defaultRoute(method), expected = null, backupId = randomUUID(), jobsDir = null, checkJobs = () => dataDir('jobs'), scriptOpts = {}, manifestOpts = {}, onLive = null } = {}) {
  const manifestBase = manifestOpts.base ?? dataPath('manifests');
  const prepare = () => {
    if (!/^[0-9a-f-]{36}$/i.test(backupId)) throw new RangeError('backup id');
    const savedBlocks = path.join(jobsDir ?? dataPath('jobs'), `${backupId}.markers.json`);
    const manifestPath = manifestPathFor(backupId, manifestBase); // the folder is created before the start (below)
    const script = windowsEraseScript(diskNumber, method, { ...ids, route, pollSeconds, nonce: backupId, backupPath: savedBlocks, manifestPath, expected });
    return { savedBlocks, script, command: routeCommand(diskNumber, method, route) };
  };
  if (dryRun) { const { command } = prepare(); return { dryRun: true, disk: diskNumber, method, route, command, steps: stepsFor(method, route) }; }
  let savedBlocks, script, command, written = null, manifestFolder = null;
  try {
    ({ savedBlocks, script, command } = prepare());
    if (!jobsDir) checkJobs(); // before the script is written: a failure leaves nothing behind
    manifestFolder = ensureManifestDir(backupId, { ...manifestOpts, base: manifestBase }); // protected job folder
    written = writeScriptFile(script, scriptOpts); // the script is written to a file and loaded by handle (win-script-file.js)
  } catch (e) { removeScriptFile(written); removeManifestDir(manifestFolder); return notSentBeforeStart({ disk: diskNumber, method, command, error: e }); }
  // The process runs until the sanitize ends; allow the longest time limit plus margin.
  try {
    const raw = await runLive(execute, windowsPowershellPath(), scriptLaunchArgs(written), { timeout: (172800 + 900) * 1000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, onLive);
    const r = discardSavedBlocks(summarize(raw), manifestFolder);
    return { dryRun: false, command, ...r, ...(r.protocol ? { protocolText: PROTOCOL_STATUS[r.protocol.returnStatus] ?? null } : {}) };
  } catch (e) {
    return lostHelperResult({ disk: diskNumber, command, savedBlocks, error: e.message });
  } finally { removeScriptFile(written); }
}
