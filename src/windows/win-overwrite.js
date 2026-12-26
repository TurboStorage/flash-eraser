// Windows overwrite erase: one full pass over every logical block, then a verify that recomputes
// what each sampled block must hold. Works on any disk Windows can write to (NVMe, SATA, SAS, USB),
// so it is the route of last resort when a drive offers no Sanitize, Format, TCG or vendor route
// that runs in full Windows. Needs an administrator. Two callers: tools/overwrite-win.mjs (dry run
// by default) and the guided job behind POST /api/erase (server.js, erase-jobs.js; only with
// --allow-erase, the session key and the per-disk lease).
//
// Assurance (NIST SP 800-88 Rev. 1 Table A-8, NVMe; Rev. 2 FAQ): a single overwrite pass of the
// user-addressable space is "Clear", not "Purge". On flash it does not reach over-provisioned,
// retired or remapped blocks, so drives with a Purge route (Sanitize, Format, crypto erase) should
// use that instead; the planner ranks overwrite last.
//
// Pattern: block i (4 KiB units from LBA 0) holds 512 64-bit words w[k] = splitmix64(seed ^ (i * 512 + k)).
// The seed is random per run. Unlike a zero fill, a verified block proves this run's data reached
// the medium (an SSD returns zeros for deallocated blocks whether or not it was written).
//
// Everything runs in ONE PowerShell process (volume locks end with the process):
//   1. Re-read the disk (same checks as win-prep.js): serial, not system/boot/page file/cluster/pool.
//   2. Lock every volume (all or nothing), dismount, take the disk offline (Persist = FALSE).
//   3. Write the pattern over every byte (4 MiB writes, unbuffered; one FlushFileBuffers at the end
//      sends the drive a Flush, so no per-write FUA is needed: the verify reads back anyway), writing a
//      progress file every few seconds.
//   4. Flush, then verify: first and last 64 MiB plus N random 4 KiB blocks (or everything with
//      verify = 'full') must equal the recomputed pattern.
//   5. Unlock; bring the disk back online.

import { getStandard, DEFAULT_STANDARD, describePass, standardSummary } from '../erase/overwrite-standards.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomBytes } from 'node:crypto';
import { PREP_CSHARP, identityPs, refusalPs, heldDiskPs, bindDiskPs, SERIAL_RE } from './win-prep.js';
import { workMarkPs } from './win-erase-mutex.js';
import { selfTestGatePs } from './win-verify.js';
import { NVME_QUERY_CSHARP } from '../drives/nvme-query.js';
import { compactCs, leanCs as lean } from './win-erase.js';
import { runScriptFile } from './win-script-file.js';
import { LIVE_PS, runLive } from './win-live.js';
import { SCAN_CSHARP } from '../scan/media-scan.js';
import { analyzeCapacity } from '../erase/capacity-check.js';
import { overwriteAssurance } from '../erase/assurance.js';
const run = promisify(execFile);

export const STEPS = Object.freeze([
  'Re-read the disk: serial, system/boot/page file, cluster, pool',
  'Lock every volume (all or nothing), dismount, take the disk offline until reboot',
  'Write a per-run pseudo-random pattern over every logical block (one pass)',
  'Flush, then verify sampled blocks (first/last 64 MiB and random blocks) against the recomputed pattern',
  'Unlock; bring the disk online',
]);
export const VERIFY_MODES = Object.freeze(['sample', 'full', 'capacity']);

// The same generator in JavaScript (for tests and offline checks of the C# below).
const M64 = (1n << 64n) - 1n;
export function splitmix64(x) {
  let z = (BigInt.asUintN(64, x) + 0x9e3779b97f4a7c15n) & M64;
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & M64;
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & M64;
  return z ^ (z >> 31n);
}
export function patternBlock(seed, blockIndex) {
  const b = Buffer.alloc(4096);
  for (let k = 0; k < 512; k++) b.writeBigUInt64LE(splitmix64(BigInt.asUintN(64, seed) ^ BigInt(blockIndex * 512 + k)), k * 8);
  return b;
}

export const CSHARP = String.raw`
using System; using System.Collections.Generic; using System.ComponentModel; using System.IO; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserOverwrite {
  // Tests only: write and read this image file instead of \\.\PhysicalDriveN. Never set by the app.
  public static string PathOverride;
  // The handle kept for a whole run: every pass and read-back uses the disk that was checked on it.
  public static SafeFileHandle Held;
  public static void Hold(int disk) { Release(); Held = Open(disk, true); }
  public static void Release() { if (Held != null) Held.Dispose(); Held = null; }
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetFilePointerEx(SafeFileHandle h, long d, out long np, uint m);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool WriteFile(SafeFileHandle h, IntPtr b, int n, out int w, IntPtr o);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool ReadFile(SafeFileHandle h, IntPtr b, int n, out int r, IntPtr o);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool FlushFileBuffers(SafeFileHandle h);
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr VirtualAlloc(IntPtr a, UIntPtr s, uint t, uint p);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool VirtualFree(IntPtr a, UIntPtr s, uint t);
  const int CHUNK = 4 << 20;
  static void Chk(bool ok, string what) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), what); }
  static SafeFileHandle Open(int disk, bool write) {
    // FILE_FLAG_NO_BUFFERING only (no per-write FUA; measured 0.12 GB/s with write-through on a hot PCIe 4.0 drive,
    // 2026-11-22); buffers come from VirtualAlloc (page aligned). WriteAll ends with FlushFileBuffers.
    var h = CreateFileW(PathOverride ?? "\\\\.\\PhysicalDrive" + disk, write ? 0xC0000000u : 0x80000000u, 3, IntPtr.Zero, 3, 0x20000000u, IntPtr.Zero);
    if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "open");
    return h;
  }
  static ulong Mix(ulong x) { ulong z = x + 0x9e3779b97f4a7c15UL; z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9UL; z = (z ^ (z >> 27)) * 0x94d049bb133111ebUL; return z ^ (z >> 31); }
  public static ulong Word(ulong seed, long index) { return Mix(seed ^ (ulong)index); }
  static readonly long[] Words = new long[CHUNK / 8];
  static void Fill(IntPtr buf, int bytes, ulong seed, long firstBlock) {
    int words = bytes / 8; long baseWord = firstBlock * 512;
    for (int k = 0; k < words; k++) Words[k] = (long)Mix(seed ^ (ulong)(baseWord + k));
    Marshal.Copy(Words, 0, buf, words);
  }
  // Pattern passes: bytes repeat from disk offset 0, so a chunk starts at phase (offset % length).
  static byte[] Tile; static int TileLen;
  static void PrepareTile(byte[] pat) { TileLen = pat.Length; Tile = new byte[CHUNK + 16]; for (int i = 0; i < Tile.Length; i++) Tile[i] = pat[i % pat.Length]; }
  static void FillPattern(IntPtr buf, int bytes, long offset) { Marshal.Copy(Tile, (int)(offset % TileLen), buf, bytes); }
  static readonly byte[] Bytes = new byte[CHUNK];
  static long FirstMismatchPattern(IntPtr buf, int bytes, long offset) {
    Marshal.Copy(buf, Bytes, 0, bytes); int ph = (int)(offset % TileLen);
    for (int k = 0; k < bytes; k++) if (Bytes[k] != Tile[ph + k]) return offset + k;
    return -1;
  }
  public static int Pass = 1, Passes = 1;
  static long FirstMismatch(IntPtr buf, int bytes, ulong seed, long offset) {
    int words = bytes / 8; long baseWord = offset / 8;
    Marshal.Copy(buf, Words, 0, words);
    for (int k = 0; k < words; k++) if ((ulong)Words[k] != Mix(seed ^ (ulong)(baseWord + k))) return offset + (long)k * 8;
    return -1;
  }
  public static long Written; public static string ProgressPath, StopPath; public static bool Stopped;
  // True once the stop file exists. Checked between chunks, so a stop never cuts a write in half.
  public static bool StopNow() { if (!Stopped && StopPath != null && File.Exists(StopPath)) Stopped = true; return Stopped; }
  // Writes the pattern over [0, size). size must be a multiple of the sector size (512 bytes or more).
  public static void WriteAll(int disk, long size, ulong seed) { WriteAll(disk, size, seed, null); }
  public static void WriteAll(int disk, long size, ulong seed, byte[] pattern) {
    if (pattern != null) PrepareTile(pattern);
    IntPtr buf = VirtualAlloc(IntPtr.Zero, new UIntPtr((uint)CHUNK), 0x3000, 0x04); if (buf == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "alloc");
    try {
      var h = Held ?? Open(disk, true);
      try {
        long np; Chk(SetFilePointerEx(h, 0, out np, 0), "seek");
        var sw = System.Diagnostics.Stopwatch.StartNew(); long lastReport = -1000;
        for (Written = 0; Written < size; ) {
          int n = (int)Math.Min(CHUNK, size - Written);
          if (pattern != null) FillPattern(buf, n, Written); else Fill(buf, n, seed, Written / 4096);
          int w; Chk(WriteFile(h, buf, n, out w, IntPtr.Zero), "write at " + Written);
          if (w != n) throw new IOException("short write at " + Written);
          Written += n; if (Written < size && StopNow()) break;
          if (ProgressPath != null && sw.ElapsedMilliseconds - lastReport >= 1000) {
            lastReport = sw.ElapsedMilliseconds;
            File.WriteAllText(ProgressPath, "{\"phase\":\"write\",\"pass\":" + Pass + ",\"passes\":" + Passes + ",\"written\":" + Written + ",\"size\":" + size + ",\"seconds\":" + (sw.ElapsedMilliseconds / 1000) + "}");
          }
        }
        Chk(FlushFileBuffers(h), "flush");
      } finally { if (h != Held) h.Dispose(); }
    } finally { VirtualFree(buf, UIntPtr.Zero, 0x8000); }
  }
  // Reads [offset, offset+len) and returns the byte offset of the first mismatch, or -1.
  public static long Verify(int disk, long offset, long len, ulong seed) { return Verify(disk, offset, len, seed, null); }
  public static long Verify(int disk, long offset, long len, ulong seed, byte[] pattern) {
    if (pattern != null) PrepareTile(pattern);
    IntPtr buf = VirtualAlloc(IntPtr.Zero, new UIntPtr((uint)CHUNK), 0x3000, 0x04); if (buf == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "alloc");
    try {
      var h = Held ?? Open(disk, false);
      try {
        long np; Chk(SetFilePointerEx(h, offset, out np, 0), "seek");
        for (long done = 0; done < len; ) {
          int n = (int)Math.Min(CHUNK, len - done); int r;
          Chk(ReadFile(h, buf, n, out r, IntPtr.Zero), "read at " + (offset + done));
          if (r != n) throw new IOException("short read at " + (offset + done));
          long m = pattern != null ? FirstMismatchPattern(buf, n, offset + done) : FirstMismatch(buf, n, seed, offset + done); if (m >= 0) return m;
          done += n; if (done < len && StopNow()) return -1;
          if (ProgressPath != null && len > CHUNK && (done % (256L << 20)) == 0)
            File.WriteAllText(ProgressPath, "{\"phase\":\"verify\",\"verified\":" + done + ",\"of\":" + len + "}");
        }
      } finally { if (h != Held) h.Dispose(); }
      return -1;
    } finally { VirtualFree(buf, UIntPtr.Zero, 0x8000); }
  }
  // Capacity check (capacity-check.js has the same logic in JavaScript and the analysis): after a full
  // stream scan, read a spread sample of the mismatching blocks and say what each holds.
  // splitmix64 is a bijection: Unmix inverts it, so word 0 of a block names the stream block it holds.
  static ulong Inv(ulong a) { ulong x = a; for (int i = 0; i < 6; i++) x = x * (2UL - a * x); return x; }
  static readonly ulong IM1 = Inv(0xbf58476d1ce4e5b9UL), IM2 = Inv(0x94d049bb133111ebUL);
  static ulong Unshift(ulong z, int s) { ulong x = z; for (int i = 0; i < 64 / s + 1; i++) x = z ^ (x >> s); return x; }
  public static ulong Unmix(ulong z) { ulong x = Unshift(z, 31); x = Unshift(x * IM2, 27); x = Unshift(x * IM1, 30); return x - 0x9e3779b97f4a7c15UL; }
  // Same choice of offsets as samplePlan() in capacity-check.js.
  public static long[] SamplePlan(long length, int[] cellMismatch, long[] firstMismatches, int perCell, int max) {
    var set = new SortedSet<long>(); foreach (long o in firstMismatches) set.Add(o - o % 4096);
    int cells = cellMismatch.Length; double cellBytes = (double)length / cells;
    var bad = new List<int>(); for (int c = 0; c < cells; c++) if (cellMismatch[c] > 0) bad.Add(c);
    int room = Math.Max(1, max - set.Count);
    if (bad.Count > room) { var b2 = new List<int>(); for (int i = 0; i < room; i++) b2.Add(bad[(int)Math.Floor((double)i * bad.Count / room)]); bad = b2; }
    int per = Math.Max(1, Math.Min(perCell, room / Math.Max(1, bad.Count)));
    foreach (int c in bad) {
      long a = (long)Math.Ceiling(Math.Floor(c * cellBytes) / 4096), b = (long)Math.Floor(Math.Floor((c + 1) * cellBytes) / 4096), n = Math.Max(0, b - a), k = Math.Min(per, n);
      for (long i = 0; i < k; i++) set.Add((a + (long)Math.Floor((double)(i * n) / k)) * 4096);
    }
    var outList = new List<long>(); foreach (long o in set) { if (o + 4096 <= length) outList.Add(o); if (outList.Count >= max) break; }
    return outList.ToArray();
  }
  // "offset:ok", "offset:zeros", "offset:ones", "offset:alias:sourceByte", "offset:other" or "offset:unreadable".
  // Word 0 names the stream word w the data was written for; any 512-byte sector boundary (w % 64 == 0)
  // is accepted, so a drive that wraps at a sector granularity is still recognised (sourceWord in
  // capacity-check.js is the same check).
  public static string[] Classify(int disk, long[] offsets, ulong seed) {
    var result = new string[offsets.Length];
    IntPtr buf = VirtualAlloc(IntPtr.Zero, new UIntPtr(4096u), 0x3000, 0x04); if (buf == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "alloc");
    var w = new long[512]; var want = new long[512];
    try {
      var h = Held ?? Open(disk, false);
      try {
        for (int j = 0; j < offsets.Length; j++) {
          long off = offsets[j]; int r = 0; long np;
          if (!SetFilePointerEx(h, off, out np, 0) || !ReadFile(h, buf, 4096, out r, IntPtr.Zero) || r != 4096) { result[j] = off + ":unreadable"; continue; }
          Marshal.Copy(buf, w, 0, 512);
          bool z = true, f = true; for (int k = 0; k < 512 && (z || f); k++) { if (w[k] != 0) z = false; if (w[k] != -1L) f = false; }
          if (z) { result[j] = off + ":zeros"; continue; }
          if (f) { result[j] = off + ":ones"; continue; }
          ulong v = Unmix((ulong)w[0]) ^ seed;
          if (v % 64 != 0 || v > (ulong)(long.MaxValue / 8 - 512)) { result[j] = off + ":other"; continue; }
          long src = (long)v; bool same = true;
          for (int k = 0; k < 512; k++) if ((ulong)w[k] != Mix(seed ^ (ulong)(src + k))) { same = false; break; }
          result[j] = !same ? off + ":other" : src == off / 8 ? off + ":ok" : off + ":alias:" + (src * 8);
        }
      } finally { if (h != Held) h.Dispose(); }
    } finally { VirtualFree(buf, UIntPtr.Zero, 0x8000); }
    return result;
  }
}`;

// Parses Classify() output into capacity-check.js samples.
export const parseClassified = (lines) => (lines ?? []).map((s) => { const [o, cls, from] = String(s).split(':'); return { offset: Number(o), cls, ...(cls === 'alias' ? { fromByte: Number(from) } : {}) }; });

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');

// Seed for random pass i (1-based): pass 1 uses the run seed itself, so a 1-pass run is unchanged.
export const passSeed = (seed, i) => (i === 1 ? BigInt.asUintN(64, seed) : BigInt.asUintN(64, splitmix64(BigInt.asUintN(64, seed) ^ BigInt(i))));
const passListPs = (std, seed) => std.passes.map((p, i) => p.random
  ? `@{ seed = [UInt64]::Parse('${passSeed(seed, i + 1).toString()}'); pattern = $null; label = 'random' }`
  : `@{ seed = [UInt64]0; pattern = [Convert]::FromBase64String('${Buffer.from(p.bytes).toString('base64')}'); label = '${describePass(p)}' }`).join(', ');

export function overwriteScript(diskNumber, { diskSerial, seed, verify = 'sample', samples = 4096, progressPath = null, stopPath = null, standard = DEFAULT_STANDARD, expected = null } = {}) {
  const std = getStandard(standard);
  if (!std) throw new RangeError('standard');
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  if (typeof diskSerial !== 'string' || !SERIAL_RE.test(diskSerial)) throw new RangeError('serial');
  if (typeof seed !== 'bigint' || seed < 0n || seed > M64) throw new RangeError('seed');
  if (!VERIFY_MODES.includes(verify)) throw new RangeError('verify');
  if (verify === 'capacity' && !std.passes.at(-1).random) throw new RangeError('the capacity check needs a standard whose last pass is random');
  if (!Number.isInteger(samples) || samples < 16 || samples > 1_000_000) throw new RangeError('samples');
  if (progressPath != null && (typeof progressPath !== 'string' || !/^[A-Za-z]:\\[^\0"'`$]*$/.test(progressPath))) throw new RangeError('progress path');
  if (stopPath != null && (typeof stopPath !== 'string' || !/^[A-Za-z]:\\[^\0"'`$]*$/.test(stopPath))) throw new RangeError('stop path');
  // Before the first write and before every pass: the disk on the held handle is still the confirmed one.
  const onHandle = '  Assert-Held';
  return `$ErrorActionPreference='Stop'
${workMarkPs(diskNumber)}
Add-Type -TypeDefinition @'
${lean(PREP_CSHARP)}
'@
Add-Type -TypeDefinition @'
${lean(CSHARP)}
'@
Add-Type -TypeDefinition @'
${compactCs(NVME_QUERY_CSHARP)}
'@
${verify === 'capacity' ? `Add-Type -ReferencedAssemblies System.Core -TypeDefinition @'
${SCAN_CSHARP}
'@
` : ''}$o = [ordered]@{ disk = ${diskNumber}; method = 'overwrite'; standard = '${std.id}'; passes = ${std.passes.length}; passesDone = 0; steps = @(); written = 0 }
$offline = $false
function Assert-Held {
  $th = [FlashEraserOverwrite]::Held
${heldDiskPs(diskNumber, diskSerial)}
}
${LIVE_PS}
Send-Live 'check'
${progressPath ? `[FlashEraserOverwrite]::ProgressPath = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(progressPath)}'))` : ''}
${progressPath && verify === 'capacity' ? '[FlashEraserScan]::ProgressPath = [FlashEraserOverwrite]::ProgressPath' : ''}
${stopPath ? `[FlashEraserOverwrite]::StopPath = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(stopPath)}'))${verify === 'capacity' ? '; [FlashEraserScan]::StopPath = [FlashEraserOverwrite]::StopPath' : ''}` : ''}
try {
${identityPs(diskNumber, b64(diskSerial), { expected })}
${refusalPs(diskNumber)}
  $o.volumes = $vols; $o.steps += 'disk re-read and checks passed'
${bindDiskPs(diskNumber, diskSerial)}
  if ($d.BusType -eq 'NVMe') {  # no other drive has this log
${selfTestGatePs(diskNumber)}
  }
  $size = [long]$d.Size; $sector = [int]$d.LogicalSectorSize
  $o.size = $size; $o.logicalSectorSize = $sector
  if ($size -le 0 -or $sector -lt 512 -or ($size % $sector) -ne 0) { throw "refusing: disk size $size is not a multiple of the sector size $sector" }
  Send-Live 'lock'
  $err = [FlashEraserPrep]::LockAll([string[]]$vols, 20, ${diskNumber})
  if ($err) { $o.refused = $err; throw "lock failed: $err" }
  $o.steps += "locked $($vols.Count) volume(s)"
  [FlashEraserPrep]::DismountAll(); $o.steps += 'dismounted'
  [FlashEraserPrep]::SetOffline(${diskNumber}, $true); $offline = $true; [FlashEraserPrep]::SoleUse(${diskNumber}); $o.steps += 'disk offline until reboot'
  [FlashEraserOverwrite]::Hold(${diskNumber})
${onHandle}
  $passList = @(${passListPs(std, seed)})
  [FlashEraserOverwrite]::Passes = $passList.Count
  if ([FlashEraserOverwrite]::StopNow()) { $o.stopped = 'before'; throw 'stopped on request' }
  $t0 = Get-Date; $o.sent = $true
  $failPass = $null
  for ($pi = 0; $pi -lt $passList.Count; $pi++) {
    $p = $passList[$pi]; [FlashEraserOverwrite]::Pass = $pi + 1
${onHandle}
    Send-Live 'write' @{ pass = $pi + 1; passes = $passList.Count; label = $p.label }
    try { [FlashEraserOverwrite]::WriteAll(${diskNumber}, $size, $p.seed, $p.pattern) }
    catch {
      # Capacity check: a drive that fails writes past its real size gets a verdict, not a bare error
      # (unbuffered writes: Written is exactly what was written before the failing chunk).
      if ('${verify}' -ne 'capacity') { throw }
      $failPass = $p; $o.writeFailedAt = [FlashEraserOverwrite]::Written
      $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }
      $o.steps += "pass $($pi + 1): writes failed after $($o.writeFailedAt) bytes ($m)"; break
    }
    finally { $o.written = [FlashEraserOverwrite]::Written }
    if ([FlashEraserOverwrite]::Stopped) { $o.stopped = 'write'; $o.writeSeconds = [int]((Get-Date) - $t0).TotalSeconds; throw 'stopped on request' }
    $o.passesDone = $pi + 1; $o.steps += "pass $($pi + 1) of $($passList.Count) ($($p.label)): wrote $size bytes"
  }
  $last = $passList[$passList.Count - 1]; $seed = $last.seed; $pat = $last.pattern
  $scanLen = $size
  if ($failPass) { $seed = $failPass.seed; $scanLen = [long]$o.writeFailedAt - ([long]$o.writeFailedAt % 4096) }
  $o.writeSeconds = [int]((Get-Date) - $t0).TotalSeconds
  $t1 = Get-Date; $bad = @()
  Send-Live 'verify'
  if ('${verify}' -eq 'capacity' -and $failPass -and $null -ne $failPass.pattern) {
    # Writes failed during a pattern pass: nothing to compare; the write failure is the verdict.
    $o.capacityScan = [ordered]@{ length = 0; MismatchBlocks = 0; FirstMismatches = @(); CellMismatch = @(); UnreadableSectors = 0; UnreadableChunks = 0; FirstUnreadable = -1; StopReason = $null; Seconds = 0; BytesRead = 0 }
    $o.capacitySamples = @(); $o.verified = 'capacity'
  } elseif ('${verify}' -eq 'capacity' -and $scanLen -le 0) {
    $o.capacityScan = [ordered]@{ length = 0; MismatchBlocks = 0; FirstMismatches = @(); CellMismatch = @(); UnreadableSectors = 0; UnreadableChunks = 0; FirstUnreadable = -1; StopReason = $null; Seconds = 0; BytesRead = 0 }
    $o.capacitySamples = @(); $o.verified = 'capacity'
  } elseif ('${verify}' -eq 'capacity') {
${onHandle}
    # Every block read back (parallel scan, expect this pass's stream), then a sample of the mismatches classed.
    # Read errors are bounded: no per-sector retry, stop after 64 failed chunks or the time budget.
    [FlashEraserScan]::NoBisect = $true; [FlashEraserScan]::MaxBadChunks = 64; [FlashEraserScan]::TimeBudgetSeconds = [Math]::Max(3600, [Math]::Ceiling($scanLen / 20e6) + 600)
    $r = [FlashEraserScan]::Scan('\\\\.\\PhysicalDrive${diskNumber}', 0, $scanLen, 4194304, $sector, [long]1073741824, $false, 4, [byte[]]@(0), $seed, 2048, 8, 0, $false)
    if ($r.Error) { throw "capacity scan: $($r.Error)" }
    $offs = [FlashEraserOverwrite]::SamplePlan($scanLen, $r.CellMismatch, $r.FirstMismatches.ToArray(), 16, 4096)
    $o.capacityScan = [ordered]@{ length = $scanLen; MismatchBlocks = $r.MismatchBlocks; FirstMismatches = @($r.FirstMismatches); CellMismatch = @($r.CellMismatch); UnreadableSectors = $r.UnreadableSectors;
      UnreadableChunks = $r.UnreadableChunks; FirstUnreadable = $r.FirstUnreadable; StopReason = $r.StopReason; Stopped = $r.Stopped; Seconds = $r.Seconds; BytesRead = $r.BytesRead }
    $o.capacitySamples = @([FlashEraserOverwrite]::Classify(${diskNumber}, $offs, $seed))
    if ($r.MismatchBlocks -gt 0) { $bad += $r.FirstMismatches[0] }
    $o.verified = 'capacity'
  } elseif ('${verify}' -eq 'full') {
    $m = [FlashEraserOverwrite]::Verify(${diskNumber}, 0, $size, $seed, $pat); if ($m -ge 0) { $bad += $m }
    $o.verified = 'full'
  } else {
    $edge = [Math]::Min([long]64MB, $size)
    $m = [FlashEraserOverwrite]::Verify(${diskNumber}, 0, $edge, $seed, $pat); if ($m -ge 0) { $bad += $m }
    $m = [FlashEraserOverwrite]::Verify(${diskNumber}, $size - $edge, $edge, $seed, $pat); if ($m -ge 0) { $bad += $m }
    $blocks = [long][Math]::Floor($size / 4096); $rng = New-Object System.Random
    for ($i = 0; $i -lt ${samples}; $i++) {
      $blk = [long][Math]::Floor($rng.NextDouble() * $blocks)
      $m = [FlashEraserOverwrite]::Verify(${diskNumber}, $blk * 4096, 4096, $seed, $pat); if ($m -ge 0) { $bad += $m; if ($bad.Count -ge 50) { break } }
    }
    $o.verified = "first and last $edge bytes, ${samples} random 4 KiB blocks"
  }
  $o.verifySeconds = [int]((Get-Date) - $t1).TotalSeconds
  if ([FlashEraserOverwrite]::Stopped -or ($r -and $r.Stopped -and -not $r.StopReason)) { $o.stopped = 'verify'; $o.verified = $null; throw 'stopped on request' }
  $o.mismatches = $bad.Count; $o.mismatchOffsets = @($bad | Select-Object -First 50)
  $o.ok = ($bad.Count -eq 0); $o.steps += "verify: $($bad.Count) mismatching block(s)"
} catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $o.ok = $false; $o.error = $m }
finally {
  Send-Live 'finish'
  [FlashEraserOverwrite]::Release()
  [FlashEraserPrep]::UnlockAll()
  if ($o.identityChanged) { $o.steps += 'disk left offline: its identity changed' }
  elseif ($offline) { try { [FlashEraserPrep]::SetOffline(${diskNumber}, $false); $o.steps += 'disk online' } catch { $o.onlineError = $_.Exception.Message } }
}
ConvertTo-Json $o -Compress -Depth 4`;
}

// verify = 'capacity': the scan totals and classified samples from the script become the verdict.
export function withCapacity(r) {
  const c = r.capacityScan; if (!c) return r;
  const userStop = c.Stopped && !c.StopReason;
  const capacity = userStop ? { verdict: 'incomplete', ok: false, summary: 'the capacity scan was stopped before the end; no verdict', bytesScanned: c.BytesRead, mismatchBlocks: c.MismatchBlocks }
    : { ...analyzeCapacity({ size: r.size, length: c.length, mismatchBlocks: c.MismatchBlocks, firstMismatch: c.FirstMismatches?.[0] ?? null, cellMismatch: c.CellMismatch ?? [], samples: parseClassified(r.capacitySamples),
      bytesScanned: c.BytesRead, firstUnreadable: c.FirstUnreadable ?? -1, unreadableChunks: c.UnreadableChunks ?? 0, stopReason: c.StopReason ?? null, writeFailedAt: r.writeFailedAt ?? null }),
    unreadableSectors: c.UnreadableSectors, scanSeconds: c.Seconds, bytesScanned: c.BytesRead };
  const { capacityScan, capacitySamples, ...rest } = r;
  return { ...rest, capacity, mismatches: capacity.mismatchBlocks, ok: r.ok === true && !r.error && capacity.ok, steps: [...(r.steps ?? []), `capacity check: ${capacity.verdict}: ${capacity.summary}`] };
}

export function summarize(r) {
  const gb = (n) => (n / 1e9).toFixed(1) + ' GB';
  const result = r.stopped === 'before' ? 'stopped on request before anything was written'
    : r.stopped === 'write' ? `stopped on request in pass ${(r.passesDone ?? 0) + 1} of ${r.passes ?? 1} after ${gb(r.written ?? 0)}; ${(r.passesDone ?? 0) > 0 ? 'earlier passes covered the whole drive' : 'the rest of the drive still holds its old data'}`
    : r.stopped === 'verify' ? `stopped on request during the read-back: ${r.passesDone ?? 1} pass(es) written over ${gb(r.size)}, not checked`
    : !r.sent ? `not started: ${r.error ?? 'refused'}`
    : r.ok ? `overwrite complete (${getStandard(r.standard)?.name ?? 'single pass'}): ${r.passesDone ?? 1} pass(es) over ${gb(r.size)} in ${r.writeSeconds} s, last pass verified (${r.verified})`
    : r.capacity && !r.capacity.ok ? `capacity check FAILED (${r.capacity.verdict}): ${r.capacity.summary}`
    : r.mismatches > 0 ? `overwrite FAILED verify: ${r.mismatches} block(s) do not hold this run's pattern`
    : `overwrite stopped in pass ${(r.passesDone ?? 0) + 1} of ${r.passes ?? 1} after ${gb(r.written ?? 0)}: ${r.error ?? 'unknown'}`;
  return { ...r, assurance: overwriteAssurance(r), result };
}

export async function runOverwrite(diskNumber, ids, { execute = run, dryRun = true, verify = 'sample', samples = 4096, progressPath = null, stopPath = null, seed = null, standard = DEFAULT_STANDARD, scriptOpts = {}, onLive = null, expected = null } = {}) {
  const s = seed ?? randomBytes(8).readBigUInt64LE(0);
  const script = overwriteScript(diskNumber, { ...ids, seed: s, verify, samples, progressPath, stopPath, standard, expected });
  if (dryRun) return { dryRun: true, disk: diskNumber, method: 'overwrite', standard: standardSummary(getStandard(standard)), verify, steps: STEPS };
  const raw = await runScriptFile(script, async (exe, args, o) => runLive(execute, exe, args, o, onLive), { timeout: 7 * 24 * 3600 * 1000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, scriptOpts); // by file (win-script-file.js)
  const lastRandom = getStandard(standard)?.passes.at(-1)?.random === true, n = getStandard(standard)?.passes.length ?? 1;
  return { dryRun: false, ...(lastRandom ? { scanSeed: passSeed(s, n).toString() } : {}), ...summarize(withCapacity(raw)) };
}
