// Windows ATA pass-through sender: sends only the named write and status definitions, plus IDENTIFY DEVICE and
// SMART READ DATA. It makes no decision about an erase. Read-only ATA reads stay in win-ata.js.
//
// A drive behind a USB adapter (Sat = true) is sent the same definitions as a SAT ATA PASS-THROUGH (16) CDB through
// IOCTL_SCSI_PASS_THROUGH 0x4D004, the CDB laid out as sat-ata16.js builds it. CK_COND is set on every command, data
// transfers included, so that the adapter returns the registers; hdparm sets it only for non-data commands. Without
// an ATA Status Return descriptor (09h) the return is not complete, so no register is ever assumed.
//
// Sources (facts only): IOCTL_ATA_PASS_THROUGH 0x4D02C and ATA_PASS_THROUGH_EX layout from the Windows SDK
// shared\ntddscsi.h (version 10.0.26100.0, lines 89, 320-333, 397-402; the same values as win-ata.js).
// Task file order: Current [0] Features, [1] Count, [2..4] LBA low/mid/high, [5] Device, [6] Command; Previous
// holds the high-order bytes of Features, Count and LBA 31:24, 39:32, 47:40 for 48-bit commands.
import { ATA_WRITE_NAMES, buildAtaWrite } from '../ata/ata-erase-commands.js';
import { SANITIZE_STATUS } from '../ata/ata-sanitize-status.js';

export const ATA_IOCTL = 0x4d02c;
export const ATA_FLAGS = Object.freeze({ DRDY_REQUIRED: 0x01, DATA_IN: 0x02, DATA_OUT: 0x04, BIT48: 0x08 });
export const ATA_TIMEOUT_MAX_SEC = 108000; // opensea-transport MAX_CMD_TIMEOUT_SECONDS for Windows
export const ATA_DATA_OFFSET = 64;         // data buffer after the structure, aligned
export const ATA_STRUCT_SIZE_X64 = 48;
export const ATA_STRUCT_SIZE_X86 = 40;
export const SPT_IOCTL = 0x4d004;
export const SPT_STRUCT_SIZE_X64 = 56;
export const SPT_STRUCT_SIZE_X86 = 44;
const SPT_SENSE_LENGTH = 32;

// Every definition the executor may send, as rows the C# checks again before DeviceIoControl:
// [command, feature, count, lba, lba48 (0/1), direction (0 none, 1 data-in, 2 data-out), data length].
const DIR = { none: 0, in: 1, out: 2 };
export function allowedRows() {
  const rows = ATA_WRITE_NAMES.map((n) => {
    const r = buildAtaWrite(n);
    return [r.command, r.feature, r.count, Number(r.lba), r.lba48 ? 1 : 0, r.dataLength ? DIR.out : DIR.none, r.dataLength];
  });
  rows.push([SANITIZE_STATUS.command, SANITIZE_STATUS.feature, 0, 0, 1, DIR.none, 0]);
  rows.push([0xec, 0, 1, 0, 0, DIR.in, 512]);            // IDENTIFY DEVICE (fresh, through pass-through)
  rows.push([0xb0, 0xd0, 1, 0xc24f00, 0, DIR.in, 512]);  // SMART READ DATA (self-test status, byte 363)
  return rows;
}

// C# table literal from allowedRows(); the sender loads it once.
export function allowedRowsCs() {
  return allowedRows().map((r) => `new long[] { ${r.join(', ')}L }`).join(',\n    ').replace(/(\d)L/g, '$1L');
}

// The sender. One static class; every field is a static the PowerShell reads after the call. Nothing throws out of
// Exec after the IOCTL: an outcome is always recorded. Refusal happens before the handle is opened, and again
// immediately before DeviceIoControl.
export const ATA_SEND_CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles; using System.Diagnostics;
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
  // Named definitions this sender may build: command, feature, count, LBA, 48-bit, direction, data length.
  static readonly long[][] Allowed = new long[][] {
    ${allowedRowsCs()}
  };
  [StructLayout(LayoutKind.Sequential)]
  public struct SPT {
    public ushort Length; public byte ScsiStatus, PathId, TargetId, Lun, CdbLength, SenseInfoLength, DataIn;
    public uint DataTransferLength, TimeOutValue; public UIntPtr DataBufferOffset; public uint SenseInfoOffset;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst=16)] public byte[] Cdb;
  }
  public static bool Sat = false;
  public static bool Issued, IoctlOk, Refused, ReturnComplete; public static int Win32Error, BytesReturned; public static long ElapsedMs;
  public static string RefusedReason = ""; public static byte[] Regs = new byte[16]; public static byte[] DataOut = new byte[0];
  public static int StructSize() { return Marshal.SizeOf(typeof(ATA_EX)); }
  public static int OffsetOfDataBuffer() { return (int)Marshal.OffsetOf(typeof(ATA_EX), "DataBufferOffset"); }
  public static int OffsetOfPrevious() { return (int)Marshal.OffsetOf(typeof(ATA_EX), "PreviousTaskFile"); }
  public static int OffsetOfCurrent() { return (int)Marshal.OffsetOf(typeof(ATA_EX), "CurrentTaskFile"); }
  static bool Allow(int cmd, int feat, int count, long lba, bool l48, int dir, int len) {
    foreach (long[] r in Allowed) {
      if (r[0] == cmd && r[1] == feat && r[2] == count && r[3] == lba && r[4] == (l48 ? 1 : 0) && r[5] == dir && r[6] == len) return true;
    }
    return false;
  }
  static void Reset() { ReturnComplete = false; Issued = false; IoctlOk = false; Refused = false; Win32Error = 0; BytesReturned = 0; ElapsedMs = 0; RefusedReason = ""; Regs = new byte[16]; DataOut = new byte[0]; }
  static void Refuse(string why) { Refused = true; RefusedReason = why; }
  // A data-out command needs its whole block. Returns why it cannot be sent, or "".
  public static string BlockProblem(int dir, byte[] dataIn, int len) {
    if (dir == 2 && (dataIn == null || dataIn.Length != len)) return "refused: the data block is missing or has the wrong length";
    return "";
  }
  // Whether the call returned enough bytes for its registers (and, for data-in, its whole data).
  public static bool ReturnWhole(int returned, int structSize, int dir, int len, int transferred) {
    if (dir == 1) return returned >= ATA_DATA_OFFSET + len && transferred == len;
    return returned >= structSize;
  }
  // Builds the structure for one command. dir: 0 none, 1 data-in, 2 data-out.
  static ATA_EX Build(int cmd, int feat, int count, long lba, bool l48, int dir, int len, int timeoutSec) {
    ATA_EX a = new ATA_EX();
    a.Length = (ushort)StructSize();
    a.AtaFlags = (ushort)(ATA_FLAGS_DRDY | (dir == 1 ? 0x02 : 0) | (dir == 2 ? 0x04 : 0) | (l48 ? 0x08 : 0));
    a.DataTransferLength = (uint)len; a.TimeOutValue = (uint)timeoutSec;
    a.DataBufferOffset = len > 0 ? (UIntPtr)ATA_DATA_OFFSET : UIntPtr.Zero;
    a.PreviousTaskFile = new byte[8]; a.CurrentTaskFile = new byte[8];
    if (l48) {
      a.PreviousTaskFile[0] = (byte)(feat >> 8); a.PreviousTaskFile[1] = (byte)(count >> 8);
      a.PreviousTaskFile[2] = (byte)(lba >> 24); a.PreviousTaskFile[3] = (byte)(lba >> 32); a.PreviousTaskFile[4] = (byte)(lba >> 40);
    }
    a.CurrentTaskFile[0] = (byte)feat; a.CurrentTaskFile[1] = (byte)count;
    a.CurrentTaskFile[2] = (byte)lba; a.CurrentTaskFile[3] = (byte)(lba >> 8); a.CurrentTaskFile[4] = (byte)(lba >> 16);
    a.CurrentTaskFile[5] = 0x40; a.CurrentTaskFile[6] = (byte)cmd;
    return a;
  }
  const int ATA_FLAGS_DRDY = 0x01; const int ATA_DATA_OFFSET = 64;
  // SAT ATA PASS-THROUGH (16): protocol 3 non-data, 4 PIO data-in, 5 PIO data-out; CK_COND; a data transfer takes
  // its length in sectors from COUNT (BYTE_BLOCK, T_LENGTH 2).
  public static byte[] SatCdb(int cmd, int feat, int count, long lba, bool l48, int dir) {
    byte[] c = new byte[16];
    c[0] = 0x85;
    c[1] = (byte)(((dir == 1 ? 4 : dir == 2 ? 5 : 3) << 1) | (l48 ? 1 : 0));
    c[2] = (byte)(0x20 | (dir == 1 ? 0x08 : 0) | (dir != 0 ? 0x06 : 0));
    c[4] = (byte)feat; c[6] = (byte)count; c[8] = (byte)lba; c[10] = (byte)(lba >> 8); c[12] = (byte)(lba >> 16);
    if (l48) { c[3] = (byte)(feat >> 8); c[5] = (byte)(count >> 8); c[7] = (byte)(lba >> 24); c[9] = (byte)(lba >> 32); c[11] = (byte)(lba >> 40); }
    c[13] = 0x40; c[14] = (byte)cmd;
    return c;
  }
  // The registers from descriptor format sense (72h/73h), ATA Status Return descriptor 09h, into Regs.
  // l48 is the command's own: without the same EXTEND bit the high bytes are not known, so there are no registers.
  static bool SatRegisters(byte[] s, bool l48) {
    if (s.Length < 8 || ((s[0] & 0x7f) != 0x72 && (s[0] & 0x7f) != 0x73)) return false;
    int end = Math.Min(8 + s[7], s.Length);
    for (int at = 8; at + 2 <= end; at += 2 + s[at + 1]) {
      if (s[at] != 0x09) continue;
      if (s[at + 1] < 0x0c || at + 14 > end) return false;
      if (((s[at + 2] & 1) != 0) != l48) return false;
      byte[] r = new byte[16];
      if (l48) { r[1] = s[at + 4]; r[2] = s[at + 6]; r[3] = s[at + 8]; r[4] = s[at + 10]; }
      r[8] = s[at + 3]; r[9] = s[at + 5]; r[10] = s[at + 7]; r[11] = s[at + 9]; r[12] = s[at + 11]; r[13] = s[at + 12]; r[14] = s[at + 13];
      Regs = r;
      return true;
    }
    return false;
  }
  static void ExecSat(SafeFileHandle h, int cmd, int feat, int count, long lba, bool l48, int dir, byte[] dataIn, int len, int timeoutSec) {
    int size = Marshal.SizeOf(typeof(SPT));
    int senseAt = (size + 7) / 8 * 8, dataAt = senseAt + ${SPT_SENSE_LENGTH}, total = dataAt + len;
    SPT s = new SPT(); s.Length = (ushort)size; s.CdbLength = 16; s.SenseInfoLength = ${SPT_SENSE_LENGTH};
    s.DataIn = (byte)(dir == 1 ? 1 : dir == 2 ? 0 : 2); s.DataTransferLength = (uint)len; s.TimeOutValue = (uint)timeoutSec;
    s.DataBufferOffset = len > 0 ? (UIntPtr)(uint)dataAt : UIntPtr.Zero; s.SenseInfoOffset = (uint)senseAt;
    s.Cdb = SatCdb(cmd, feat, count, lba, l48, dir);
    IntPtr p = Marshal.AllocHGlobal(total);
    try {
      for (int i = 0; i < total; i++) Marshal.WriteByte(p, i, 0);
      if (dir == 2) Marshal.Copy(dataIn, 0, new IntPtr(p.ToInt64() + dataAt), len);
      Marshal.StructureToPtr(s, p, false);
      if (!Allow(cmd, feat, count, lba, l48, dir, len) || size != (IntPtr.Size == 8 ? ${SPT_STRUCT_SIZE_X64} : ${SPT_STRUCT_SIZE_X86})) { Refuse("refused: definition or structure size changed before the call"); return; }
      int r = 0;
      SafeFileHandle hs = h;
      Issued = true;
      bool ok = DeviceIoControl(hs, ${SPT_IOCTL}, p, total, p, total, out r, IntPtr.Zero);
      int err = ok ? 0 : Marshal.GetLastWin32Error();
      IoctlOk = ok; Win32Error = err; BytesReturned = r;
      if (!ok) return;
      byte[] sense = new byte[${SPT_SENSE_LENGTH}]; Marshal.Copy(new IntPtr(p.ToInt64() + senseAt), sense, 0, sense.Length);
      if (dir == 1 && (Marshal.ReadInt32(p, 12) != len || r < dataAt + len)) return;
      if (!SatRegisters(sense, l48)) return;
      ReturnComplete = true;
      if (dir == 1 && len > 0) { byte[] d = new byte[len]; Marshal.Copy(new IntPtr(p.ToInt64() + dataAt), d, 0, len); DataOut = d; }
    } finally {
      for (int i = 0; i < total; i++) Marshal.WriteByte(p, i, 0);
      Marshal.FreeHGlobal(p);
    }
  }
  // One command on an open handle. Sets the statics. Never throws after DeviceIoControl was called.
  static void Exec(SafeFileHandle h, int cmd, int feat, int count, long lba, bool l48, int dir, byte[] dataIn, int len, int timeoutSec) {
    Reset();
    Stopwatch sw = Stopwatch.StartNew();
    if (!Allow(cmd, feat, count, lba, l48, dir, len)) { Refuse("refused: not a named ATA definition"); ElapsedMs = sw.ElapsedMilliseconds; return; }
    if (timeoutSec < 1 || timeoutSec > ${ATA_TIMEOUT_MAX_SEC}) { Refuse("refused: timeout out of range"); ElapsedMs = sw.ElapsedMilliseconds; return; }
    if (Sat) { try { ExecSat(h, cmd, feat, count, lba, l48, dir, dataIn, len, timeoutSec); } finally { ElapsedMs = sw.ElapsedMilliseconds; } return; }
    int total = ATA_DATA_OFFSET + len;
    ATA_EX a = Build(cmd, feat, count, lba, l48, dir, len, timeoutSec);
    IntPtr p = Marshal.AllocHGlobal(total);
    try {
      for (int i = 0; i < total; i++) Marshal.WriteByte(p, i, (byte)(i < ATA_DATA_OFFSET || dir != 1 ? 0 : 0xCF));
      if (dir == 2) Marshal.Copy(dataIn, 0, new IntPtr(p.ToInt64() + ATA_DATA_OFFSET), len);
      Marshal.StructureToPtr(a, p, false);
      // Re-check the definition right before the call, and confirm the structure is the expected size.
      if (!Allow(cmd, feat, count, lba, l48, dir, len) || StructSize() != (IntPtr.Size == 8 ? ${ATA_STRUCT_SIZE_X64} : ${ATA_STRUCT_SIZE_X86})) { Refuse("refused: definition or structure size changed before the call"); return; }
      int r = 0;
      SafeFileHandle hh = h;
      Issued = true;
      bool ok = DeviceIoControl(hh, ${ATA_IOCTL}, p, total, p, total, out r, IntPtr.Zero);
      int err = ok ? 0 : Marshal.GetLastWin32Error();
      IoctlOk = ok; Win32Error = err; BytesReturned = r;
      int ptf = OffsetOfPrevious(), ctf = OffsetOfCurrent();
      // A short return leaves the input registers in the buffer: nothing is copied and the registers stay zero.
      ReturnComplete = ok && ReturnWhole(r, StructSize(), dir, len, Marshal.ReadInt32(p, 8));
      if (!ReturnComplete) return;
      Marshal.Copy(new IntPtr(p.ToInt64() + ptf), Regs, 0, 8);
      Marshal.Copy(new IntPtr(p.ToInt64() + ctf), Regs, 8, 8);
      if (dir == 1 && len > 0) { byte[] d = new byte[len]; Marshal.Copy(new IntPtr(p.ToInt64() + ATA_DATA_OFFSET), d, 0, len); DataOut = d; }
    } finally { for (int i = 0; i < total; i++) Marshal.WriteByte(p, i, 0); Marshal.FreeHGlobal(p); ElapsedMs = sw.ElapsedMilliseconds; }
  }
  static SafeFileHandle Open(int disk) {
    SafeFileHandle h = CreateFileW("\\\\.\\PhysicalDrive" + disk, 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
    return h;
  }
  // A handle kept for a whole job. While it is held, commands for that disk use it instead of opening their own.
  public static SafeFileHandle Held = null; static int HeldDisk = -1;
  public static void Hold(int disk) { Release(); Held = Open(disk); HeldDisk = disk; }
  public static void Release() { if (Held != null) Held.Dispose(); Held = null; HeldDisk = -1; }
  static bool Holding(int disk) { return Held != null && HeldDisk == disk; }
  // One command (IDENTIFY, SMART, the status read, the sanitize operations, the security password commands).
  public static void Send(int disk, int cmd, int feat, int count, long lba, bool l48, int dir, byte[] dataIn, int len, int timeoutSec) {
    Reset();
    if (!Allow(cmd, feat, count, lba, l48, dir, len)) { Refuse("refused: not a named ATA definition"); return; }
    if (timeoutSec < 1 || timeoutSec > ${ATA_TIMEOUT_MAX_SEC}) { Refuse("refused: timeout out of range"); return; }
    if (BlockProblem(dir, dataIn, len) != "") { Refuse(BlockProblem(dir, dataIn, len)); return; }
    SafeFileHandle h; bool held = Holding(disk);
    try { h = held ? Held : Open(disk); } catch (Exception e) { RefusedReason = "open failed: " + e.Message; Refused = true; return; }
    try { Exec(h, cmd, feat, count, lba, l48, dir, dataIn, len, timeoutSec); } finally { if (!held) h.Dispose(); }
  }
  // ERASE PREPARE and ERASE UNIT on one handle with nothing between them. UNIT goes out only when
  // PREPARE was issued, returned without a transport failure, and its registers show a clean completion
  // (ERR, DF, DRQ and BSY clear, Error 00h). Returns the two outcomes in PrepRegs/UnitRegs statics.
  public static bool PrepareThenUnit(int disk, byte[] unitBlock, int timeoutSec, bool enhanced) {
    Reset();
    ResetPair();
    if (BlockProblem(2, unitBlock, 512) != "") { Refuse(BlockProblem(2, unitBlock, 512)); return false; }
    SafeFileHandle h; bool held = Holding(disk);
    try { h = held ? Held : Open(disk); } catch (Exception e) { RefusedReason = "open failed: " + e.Message; Refused = true; return false; }
    try {
      Exec(h, 0xF3, 0, 0, 0, false, 0, null, 0, Math.Min(timeoutSec, 60));
      PrepIssued = Issued; PrepIoctlOk = IoctlOk; PrepError = Win32Error; PrepRegs = Regs; PrepRefused = Refused; PrepReturnComplete = ReturnComplete;
      if (Refused || !Issued || !IoctlOk || !ReturnComplete || !CleanCompletion(Regs)) return false;
      Exec(h, 0xF4, 0, 1, 0, false, 2, unitBlock, 512, timeoutSec);
      UnitSent = Issued; UnitIoctlOk = IoctlOk; UnitError = Win32Error; UnitRegs = Regs; UnitRefused = Refused; UnitReturnComplete = ReturnComplete;
      return IoctlOk && ReturnComplete && CleanCompletion(Regs);
    } finally { if (!held) h.Dispose(); }
  }
  public static bool PrepIssued, PrepIoctlOk, PrepRefused, UnitSent, UnitIoctlOk, UnitRefused; public static int PrepError, UnitError;
  public static byte[] PrepRegs = new byte[16], UnitRegs = new byte[16];
  public static bool PrepReturnComplete, UnitReturnComplete;
  static void ResetPair() { PrepIssued = false; PrepIoctlOk = false; PrepRefused = false; PrepReturnComplete = false; PrepError = 0; PrepRegs = new byte[16]; UnitSent = false; UnitIoctlOk = false; UnitRefused = false; UnitReturnComplete = false; UnitError = 0; UnitRegs = new byte[16]; }
  // Clean: ERR (01h), DRQ (08h), DF (20h) and BSY (80h) clear in Current[6], DRDY (40h) set, Error Current[0] 00h.
  public static bool CleanCompletion(byte[] regs) {
    byte err = regs[8], status = regs[14];
    return (status & 0xe9) == 0x40 && err == 0;
  }
}`;
