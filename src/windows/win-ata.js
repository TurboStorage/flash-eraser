// Windows SATA reads over IOCTL_ATA_PASS_THROUGH (0x4D02C), data-in only, from the allowlist in
// ata-commands.js. Read-only: the C# below has one entry point, Read, which refuses every (command, feature,
// LBA, count, length) outside the allowlist before it opens the disk (a second guard; the first is in JS). Register-return
// reads (78h, 27h, F8h) go through Regs, which has its own guard. Native max and DCO identify are the only additions.
// Never sends ATA Security, Sanitize, SMART ENABLE/DISABLE or any write.
import { execFile, spawn as nodeSpawn } from 'node:child_process';
import { promisify } from 'node:util';
import { windowsPowershellPath } from '../drives/devices.js';
import { decodeAtaErase, decodeAtaIdentify, blankBlock } from '../ata/ata.js';
import { buildAtaRead } from '../ata/ata-commands.js';
const run = promisify(execFile);

const SOURCE_DATA = 'Windows IOCTL_ATA_PASS_THROUGH (0x4D02C, buffer ATA_PASS_THROUGH_EX)';
const SOURCE_REGS = 'Windows IOCTL_ATA_PASS_THROUGH (0x4D02C, buffer ATA_PASS_THROUGH_EX), register return';

// The reply checks every Windows ATA read makes, one place for the one-shot calls and the session.
function checkDataBlock(name, raw, dataLength) {
  if (raw.length !== dataLength) throw new RangeError(`ATA read ${name} returned ${raw.length} bytes`);
  const blank = blankBlock(raw);
  if (blank) throw new Error('ATA read ' + name + ' returned an all-' + blank + ' block (no data)');
  return raw;
}
function checkRegsBlock(name, raw) {
  if (raw.length !== 16) throw new RangeError(`ATA register read ${name} returned ${raw.length} bytes`);
  return { name, prev: raw.subarray(0, 8), cur: raw.subarray(8, 16), source: SOURCE_REGS };
}

// The session script: one PowerShell process per query, with Add-Type compiled once. It reads one request
// per stdin line: "R disk cmd feat count lba l48 len" (Read) or "G disk cmd feat count lba l48" (Regs). Each goes through
// the same C# guards as the one-shot calls; the reply is one stdout line, "OK <base64>" or "ERR <message>". "Q" ends it.
// The request numbers come only from buildAtaRead, never from a caller.
// A function, not a constant: the script embeds ATA_PASS_THROUGH_CSHARP, which is defined further down this file.
function sessionScript() { return `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${ATA_PASS_THROUGH_CSHARP}
'@
while ($true) {
  $line = [Console]::In.ReadLine()
  if ($line -eq $null -or $line -eq 'Q') { break }
  $p = $line.Split(' ')
  try {
    if ($p[0] -eq 'R') { $b = [FlashEraserAta]::Read([int]$p[1], [int]$p[2], [int]$p[3], [int]$p[4], [long]$p[5], ($p[6] -eq '1'), [int]$p[7]) }
    elseif ($p[0] -eq 'G') { $b = [FlashEraserAta]::Regs([int]$p[1], [int]$p[2], [int]$p[3], [int]$p[4], [long]$p[5], ($p[6] -eq '1')) }
    else { throw 'unknown request' }
    [Console]::Out.WriteLine('OK ' + [Convert]::ToBase64String($b))
  } catch { [Console]::Out.WriteLine('ERR ' + (($_.Exception.Message) -replace '[\r\n]+', ' ')) }
  [Console]::Out.Flush()
}`; }

// Opens a session on one disk. The process starts on the first request, so a query that stops before any read starts
// none. Requests run one at a time. Each request has its own timer: on expiry the process is killed (the driver's own
// 10 s ATA timeout bounds the command before that). close() ends the process; queryAtaDrive calls it in a finally.
export function openWindowsAtaSession(diskNumber, { spawn = nodeSpawn, requestTimeoutMs = 20000 } = {}) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  const encoded = Buffer.from(sessionScript(), 'utf16le').toString('base64');
  let child = null, closed = false, broken = null, buf = '', chain = Promise.resolve();
  const pending = [];
  // A timeout, a child exit, a child 'error' or any stream 'error' ends the session for good.
  // Every waiting request is rejected with that reason, the process is killed, nothing more is written, and a reply that
  // arrives later is dropped: it belongs to a request that already failed, so it must not reach the next request.
  // No session is ever reused after this, and no new process is started for it.
  const markBroken = (reason) => {
    if (broken) return;
    broken = reason;
    for (const w of pending.splice(0)) w.reject(reason);
    if (child) { try { child.kill(); } catch { /* already gone */ } }
  };
  const stopped = () => new Error(`ATA session is stopped and is not reused (${broken.message})`);
  const streamError = (where) => (e) => markBroken(new Error(`ATA session ${where} failed: ${e?.message ?? e}`));
  const ensure = () => {
    if (child) return child;
    child = spawn(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (d) => {
      if (broken) return;
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).replace(/\r$/, ''); buf = buf.slice(i + 1);
        const w = pending.shift();
        if (!w) return markBroken(new Error('ATA session sent a reply nobody asked for'));
        w.resolve(line);
      }
    });
    // stderr is read and dropped: an undrained pipe could stall the process.
    child.stderr.on('data', () => {});
    child.stdin.on('error', streamError('input'));
    child.stdout.on('error', streamError('output'));
    child.stderr.on('error', streamError('error output'));
    child.on('error', (e) => markBroken(e));
    child.on('exit', () => markBroken(new Error('ATA session ended before it replied')));
    return child;
  };
  const send = (line) => {
    const run = () => new Promise((resolve, reject) => {
      if (closed) return reject(new Error('ATA session is closed'));
      if (broken) return reject(stopped());
      let c;
      try { c = ensure(); } catch (e) { markBroken(e); return reject(e); }
      if (c.stdin.destroyed || !c.stdin.writable) { markBroken(new Error('ATA session input is closed')); return reject(stopped()); }
      let timer = null;
      const entry = { resolve: (v) => { clearTimeout(timer); resolve(v); }, reject: (e) => { clearTimeout(timer); reject(e); } };
      timer = setTimeout(() => markBroken(new Error(`ATA request timed out after ${requestTimeoutMs} ms`)), requestTimeoutMs);
      pending.push(entry);
      try { c.stdin.write(line + '\n'); } catch (e) { markBroken(e); }
    });
    const p = chain.then(run);
    chain = p.catch(() => {});
    return p;
  };
  const parseReply = (reply) => {
    if (reply.startsWith('OK ')) return Buffer.from(reply.slice(3), 'base64');
    throw new Error(reply.slice(4) || 'ATA session reply was empty');
  };
  const numbers = (r) => [r.command, r.feature, r.count, r.lba].every((x) => /^\d+$/.test(String(x)));
  return {
    read: async (name, options) => {
      const r = buildAtaRead(name, options);
      if (r.regs) throw new RangeError(`${name} is a register-return read: use regs`);
      if (!numbers(r)) throw new RangeError(`${name}: request numbers must be unsigned integers`);
      const reply = await send(`R ${diskNumber} ${r.command} ${r.feature} ${r.count} ${r.lba} ${r.lba48 ? 1 : 0} ${r.dataLength}`);
      return { name, raw: checkDataBlock(name, parseReply(reply), r.dataLength), source: SOURCE_DATA };
    },
    regs: async (name) => {
      const r = buildAtaRead(name);
      if (!r.regs) throw new RangeError(`${name} is not a register-return read`);
      if (!numbers(r)) throw new RangeError(`${name}: request numbers must be unsigned integers`);
      const reply = await send(`G ${diskNumber} ${r.command} ${r.feature} ${r.count} ${r.lba} ${r.lba48 ? 1 : 0}`);
      return checkRegsBlock(name, parseReply(reply));
    },
    close: async () => {
      if (closed) return;
      closed = true;
      if (child && !broken) { try { child.stdin.write('Q\n'); child.stdin.end(); } catch { /* process already gone */ } }
      markBroken(new Error('ATA session was closed before it replied'));
    },
  };
}

// Header (SDK 10.0.26100.0, shared\ntddscsi.h line 89): #define IOCTL_ATA_PASS_THROUGH CTL_CODE(IOCTL_SCSI_BASE, 0x040b,
// METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS) = 0x4D02C. The _DIRECT form (0x040c) is not used. The
// buffer struct is ATA_PASS_THROUGH_EX (ntddscsi.h line 320).
// ATA_PASS_THROUGH_EX layout (SDK 10.0.26100 ntddscsi.h): x64 size 48, DataBufferOffset 24, CurrentTaskFile 40;
// x86 size 40, DataBufferOffset 20, CurrentTaskFile 32. Asserted in win-ata.test.js for both hosts.
// AtaFlags: DRDY_REQUIRED 01h, DATA_IN 02h, 48BIT_COMMAND 08h (ntddscsi.h). Data buffer after the header,
// filled with CFh first: an untouched buffer means the driver returned no data.
export const ATA_PASS_THROUGH_CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserAta {
  [StructLayout(LayoutKind.Sequential)]
  public struct ATA_EX {
    public ushort Length, AtaFlags; public byte PathId, TargetId, Lun, ReservedAsUchar;
    public uint DataTransferLength, TimeOutValue, ReservedAsUlong; public UIntPtr DataBufferOffset;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst=8)] public byte[] PreviousTaskFile;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst=8)] public byte[] CurrentTaskFile;
  }
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool DeviceIoControl(SafeFileHandle h, uint c, IntPtr i, int il, IntPtr o, int ol, out int r, IntPtr ov);
  const long SmartLba = 0xC24F00L;
  static void Guard(int cmd, int feat, int count, long lba, bool l48, int len) {
    bool ok = len == 512 && count == 1 && (
      (cmd == 0xEC && feat == 0 && !l48 && lba == 0L) ||
      (cmd == 0xB0 && (feat == 0xD0 || feat == 0xD1) && !l48 && lba == SmartLba) ||
      // READ LOG EXT log 00h only; log 04h (Device Statistics) is refused: ACS-4 r14 9.5 saves statistics on read.
      // DEVICE CONFIGURATION IDENTIFY B1h/C2h only; C0h RESTORE, C1h FREEZE and C3h SET are refused.
      (cmd == 0xB1 && feat == 0xC2 && !l48 && lba == 0L));
    if (!ok) throw new ArgumentException("refused: not an allowlisted read");
  }
  // Register-return reads (no data): GET NATIVE MAX ADDRESS EXT 78h/0000h, READ NATIVE MAX ADDRESS EXT 27h (48-bit),
  // READ NATIVE MAX ADDRESS F8h (28-bit). COUNT and LBA are reserved (ACS-4 Table 28), so they must be zero.
  static void GuardRegs(int cmd, int feat, int count, long lba, bool l48) {
    bool ok = count == 0 && lba == 0L && (
      (cmd == 0x78 && feat == 0 && l48) ||
      (cmd == 0x27 && feat == 0 && l48) ||
      (cmd == 0xF8 && feat == 0 && !l48));
    if (!ok) throw new ArgumentException("refused: not an allowlisted register read");
  }
  // Returns 16 bytes: PreviousTaskFile (8, HOB bytes) then CurrentTaskFile (8). Input HOB bytes are zero. No data
  // buffer, no DATA_IN or DATA_OUT flag. Status ERR, DRQ or DF makes the call fail.
  public static byte[] Regs(int disk, int command, int feature, int count, long lba, bool lba48) {
    GuardRegs(command, feature, count, lba, lba48);
    using (var h = CreateFileW("\\\\.\\PhysicalDrive" + disk, 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
      if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
      int sz = Marshal.SizeOf(typeof(ATA_EX));
      ATA_EX a = new ATA_EX();
      a.Length = (ushort)sz; a.AtaFlags = (ushort)(0x01 | (lba48 ? 0x08 : 0));
      a.DataTransferLength = 0; a.TimeOutValue = 10; a.DataBufferOffset = UIntPtr.Zero;
      a.PreviousTaskFile = new byte[8]; a.CurrentTaskFile = new byte[8];
      a.CurrentTaskFile[0] = (byte)feature; a.CurrentTaskFile[5] = 0x40; a.CurrentTaskFile[6] = (byte)command;
      IntPtr p = Marshal.AllocHGlobal(sz);
      try {
        for (int i = 0; i < sz; i++) Marshal.WriteByte(p, i, 0);
        Marshal.StructureToPtr(a, p, false);
        int r;
        if (!DeviceIoControl(h, 0x4D02C, p, sz, p, sz, out r, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
        // r is the bytes returned. A short return means the task file was not written by the driver.
        if (r < sz) throw new InvalidOperationException("short ATA return: " + r + " of " + sz + " bytes");
        int ptf = sz - 16, ctf = sz - 8; // PreviousTaskFile and CurrentTaskFile are the last two fields
        byte[] outBuf = new byte[16];
        Marshal.Copy(new IntPtr(p.ToInt64() + ptf), outBuf, 0, 16);
        byte err = outBuf[8], status = outBuf[14];
        if ((status & 0x01) != 0 || (status & 0x08) != 0 || (status & 0x20) != 0) throw new InvalidOperationException(String.Format("ATA status 0x{0:X2} error 0x{1:X2}", status, err));
        return outBuf;
      } finally { Marshal.FreeHGlobal(p); }
    }
  }
  public static byte[] Read(int disk, int command, int feature, int count, long lba, bool lba48, int dataLen) {
    Guard(command, feature, count, lba, lba48, dataLen);
    using (var h = CreateFileW("\\\\.\\PhysicalDrive" + disk, 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
      if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
      int sz = Marshal.SizeOf(typeof(ATA_EX)), dataOff = 64, total = dataOff + dataLen;
      ATA_EX a = new ATA_EX();
      a.Length = (ushort)sz; a.AtaFlags = (ushort)(0x01 | 0x02 | (lba48 ? 0x08 : 0));
      a.DataTransferLength = (uint)dataLen; a.TimeOutValue = 10; a.DataBufferOffset = (UIntPtr)dataOff;
      a.PreviousTaskFile = new byte[8]; a.CurrentTaskFile = new byte[8];
      if (lba48) {
        a.PreviousTaskFile[0] = (byte)(feature >> 8); a.PreviousTaskFile[1] = (byte)(count >> 8);
        a.PreviousTaskFile[2] = (byte)(lba >> 24); a.PreviousTaskFile[3] = (byte)(lba >> 32); a.PreviousTaskFile[4] = (byte)(lba >> 40);
      }
      a.CurrentTaskFile[0] = (byte)feature; a.CurrentTaskFile[1] = (byte)count;
      a.CurrentTaskFile[2] = (byte)lba; a.CurrentTaskFile[3] = (byte)(lba >> 8); a.CurrentTaskFile[4] = (byte)(lba >> 16);
      a.CurrentTaskFile[5] = 0x40; a.CurrentTaskFile[6] = (byte)command;
      IntPtr p = Marshal.AllocHGlobal(total);
      try {
        for (int i = 0; i < total; i++) Marshal.WriteByte(p, i, i < dataOff ? (byte)0 : (byte)0xCF);
        Marshal.StructureToPtr(a, p, false);
        int r;
        if (!DeviceIoControl(h, 0x4D02C, p, total, p, total, out r, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
        int ctf = sz - 8; // CurrentTaskFile is the last field of ATA_PASS_THROUGH_EX
        byte err = Marshal.ReadByte(p, ctf), status = Marshal.ReadByte(p, ctf + 6);
        // Status bits: ERR 01h, DRQ 08h, DF (device fault) 20h. Any of them means the command did not complete cleanly.
        if ((status & 0x01) != 0 || (status & 0x08) != 0 || (status & 0x20) != 0) throw new InvalidOperationException(String.Format("ATA status 0x{0:X2} error 0x{1:X2}", status, err));
        if (r < dataOff + dataLen) throw new InvalidOperationException("short ATA return");
        byte[] outBuf = new byte[dataLen]; Marshal.Copy(new IntPtr(p.ToInt64() + dataOff), outBuf, 0, dataLen);
        bool untouched = true; foreach (byte x in outBuf) if (x != 0xCF) { untouched = false; break; }
        if (untouched) throw new InvalidOperationException("no data returned");
        return outBuf;
      } finally { Marshal.FreeHGlobal(p); }
    }
  }
}`;

export function wordsFromIdentifyBytes(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 512) throw new RangeError('ATA IDENTIFY must be 512 bytes');
  const words = new Uint16Array(256);
  for (let i = 0; i < 256; i++) words[i] = buf.readUInt16LE(i * 2);
  return words;
}

// One allowlisted read on one disk, in one PowerShell process. The numbers come only from buildAtaRead.
export async function readWindowsAtaRead(diskNumber, name, options, { execute = run } = {}) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  const r = buildAtaRead(name, options);
  if (r.regs) throw new RangeError(`${name} is a register-return read: use readWindowsAtaRegs`);
  const call = `[FlashEraserAta]::Read(${diskNumber}, ${r.command}, ${r.feature}, ${r.count}, [long]${r.lba}, ${r.lba48 ? '$true' : '$false'}, ${r.dataLength})`; // PowerShell: [long] cast, not the C# L suffix
  const script = `$ErrorActionPreference='Stop'\nAdd-Type -TypeDefinition @'\n${ATA_PASS_THROUGH_CSHARP}\n'@\n[Convert]::ToBase64String(${call})`;
  // -EncodedCommand: the C# quotes survive any Windows command-line splitting (UTF-16LE base64).
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  const { stdout } = await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], { timeout: 20000, windowsHide: true, maxBuffer: 1024 * 1024 });
  const raw = Buffer.from(String(stdout).trim(), 'base64');
  return { name, raw: checkDataBlock(name, raw, r.dataLength), source: SOURCE_DATA };
}

// One register-return read (78h, 27h or F8h) on one disk. Returns the two output task files: prev = PreviousTaskFile
// (HOB bytes, 48-bit commands), cur = CurrentTaskFile. Decoding is in ata-hidden.js. HOB output on storahci is not
// yet proven (design open item 2, step R1); ata-hidden.js refuses values that a dropped HOB would produce.
export async function readWindowsAtaRegs(diskNumber, name, { execute = run } = {}) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  const r = buildAtaRead(name);
  if (!r.regs) throw new RangeError(`${name} is not a register-return read`);
  const call = `[FlashEraserAta]::Regs(${diskNumber}, ${r.command}, ${r.feature}, ${r.count}, [long]${r.lba}, ${r.lba48 ? '$true' : '$false'})`;
  const script = `$ErrorActionPreference='Stop'\nAdd-Type -TypeDefinition @'\n${ATA_PASS_THROUGH_CSHARP}\n'@\n[Convert]::ToBase64String(${call})`;
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  const { stdout } = await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], { timeout: 20000, windowsHide: true, maxBuffer: 1024 * 1024 });
  return checkRegsBlock(name, Buffer.from(String(stdout).trim(), 'base64'));
}

export async function readWindowsAtaIdentify(diskNumber, { execute = run } = {}) {
  const { raw } = await readWindowsAtaRead(diskNumber, 'identify', undefined, { execute });
  const words = wordsFromIdentifyBytes(raw);
  return { raw, words, decoded: decodeAtaErase(words), identify: decodeAtaIdentify(raw), source: 'Windows IOCTL_ATA_PASS_THROUGH (0x4D02C, buffer ATA_PASS_THROUGH_EX)' };
}
