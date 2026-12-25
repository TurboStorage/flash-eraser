// Media scan (read only): reads every sector of a disk (or a region), and reports
//   - read latency per chunk in buckets (<=5, <=20, <=50, <=150, <=500, >500 ms) and the slowest regions,
//   - unreadable sectors, located by bisecting a failed chunk down to single sectors (one retry each),
//   - throughput against position (one sample per second),
//   - content: each 4 KiB block classed as all-zero, all-FF or data, and optionally checked against what
//     an erase should have left (zeros, ones, a repeating byte pattern, or Flash Eraser's overwrite stream),
//   - a fingerprint: SHA-256 of everything read plus one SHA-256 per region (default 1 GiB), so a later
//     scan shows exactly which regions changed (compareScans).
// Nothing is written to the disk. Raw disk reads need administrator on Windows.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { windowsPowershellPath } from '../drives/devices.js';
const run = promisify(execFile);

export const BUCKETS_MS = Object.freeze([5, 20, 50, 150, 500]);
export const EXPECT = Object.freeze(['none', 'zeros', 'ones', 'pattern', 'seed']);

// Scan modes: what each is for, its pros and cons, and its settings. The UI lists these; every
// option can still be changed under "Options".
export const MODES = Object.freeze([
  { id: 'quick', name: 'Quick check', threads: 8, samples: 2048, hash: false, reread: false, expect: 'none',
    summary: 'Reads 2,048 chunks spread evenly over the whole drive (about 8 GB), in parallel.',
    pros: ['Done in seconds to a minute on any drive', 'Shows whether the drive reads at all, how fast, and roughly what it holds', 'A good first look before a long scan'],
    cons: ['Reads only a small sample: bad sectors between samples are missed', 'No fingerprint, so it cannot be compared later', 'Not proof of an erase'] },
  { id: 'full', name: 'Full read (fast)', threads: 8, samples: 0, hash: false, reread: false, expect: 'none',
    summary: 'Reads every sector with 8 reads in flight, as fast as the drive allows.',
    pros: ['Finds every unreadable sector', 'Near the drive\'s top read speed (minutes, not hours)', 'Content map of the whole drive'],
    cons: ['Read times include queueing behind the other 7 reads, so latency is less exact than Precise', 'No fingerprint'] },
  { id: 'fingerprint', name: 'Full read + fingerprint', threads: 8, samples: 0, hash: true, reread: false, expect: 'none',
    summary: 'Full fast read plus a SHA-256 fingerprint: one per 4 MiB chunk, rolled up per 1 GiB region and into one top hash.',
    pros: ['Everything Full read does', 'Save the report and compare later: shows exactly which 1 GiB regions changed (bit rot, tampering, an erase that missed parts)', 'Hashing runs on several cores, so it costs little speed'],
    cons: ['Uses more CPU', 'Only comparable with another fingerprint scan of the same span'] },
  { id: 'verify', name: 'Erase verification', threads: 8, samples: 0, hash: false, reread: false, expect: 'zeros',
    summary: 'Reads every block and checks it holds what the erase should have left (zeros, 0xFF, a pattern, or the overwrite stream).',
    pros: ['Checks the whole drive instead of samples', 'Pinpoints the first blocks that still hold old data', 'Catches data written to the wrong place when checking the overwrite stream'],
    cons: ['Needs the expected content: Sanitize and NVMe secure erase leave whatever the drive reports (DLFEAT), usually zeros', 'Reads only what the drive exposes: over-provisioned and remapped flash is never visible to any read, and zeros do not show that the flash was erased'] },
  { id: 'precise', name: 'Precise latency', threads: 1, samples: 0, hash: false, reread: true, expect: 'none',
    summary: 'One read at a time, like Victoria or HD Tune; any chunk slower than 150 ms is read twice more.',
    pros: ['Each read time is the drive alone, so the latency map is exact', 'Separates weak areas (slow every time) from one-off stalls', 'Best for spotting a failing or throttling drive'],
    cons: ['Slowest mode: one read at a time is far below the drive\'s top speed', 'No fingerprint (turn it on under Options if needed)'] },
]);
export const getMode = (id) => MODES.find((m) => m.id === id) ?? null;

export const SCAN_CSHARP = String.raw`
using System; using System.Collections.Generic; using System.ComponentModel; using System.IO; using System.Runtime.InteropServices;
using System.Security.Cryptography; using System.Threading; using Microsoft.Win32.SafeHandles;
public class FlashEraserScanResult {
  public long BytesRead, ZeroBlocks, FfBlocks, DataBlocks, MismatchBlocks, UnreadableSectors, ChunksRead, ChunksPlanned, PersistentSlow; public double Seconds;
  public long[] Buckets = new long[6]; public List<long> BadSectors = new List<long>(); public List<long> FirstMismatches = new List<long>();
  public List<double[]> Throughput = new List<double[]>(); public List<double[]> Slowest = new List<double[]>(); public List<double[]> Rereads = new List<double[]>();
  public string Sha256; public List<string> RegionHashes = new List<string>(); public string Error; public bool Stopped, Sampled; public int Threads;
  // Bounded error mode (capacity check): chunks that failed to read, the lowest such offset, and why the scan stopped early.
  public long UnreadableChunks; public long FirstUnreadable = -1; public string StopReason;
  // Map cells: the span split into equal cells. Max read latency (0.1 ms units, -1 = not read),
  // unreadable sectors, mismatching blocks, and content seen (bit 1 zeros, 2 FF, 4 data).
  public int[] CellLatency, CellBad, CellMismatch, CellContent;
}
public static class FlashEraserScan {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetFilePointerEx(SafeFileHandle h, long d, out long np, uint m);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool ReadFile(SafeFileHandle h, IntPtr b, int n, out int r, IntPtr o);
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr VirtualAlloc(IntPtr a, UIntPtr s, uint t, uint p);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool VirtualFree(IntPtr a, UIntPtr s, uint t);
  static ulong Mix(ulong x) { ulong z = x + 0x9e3779b97f4a7c15UL; z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9UL; z = (z ^ (z >> 27)) * 0x94d049bb133111ebUL; return z ^ (z >> 31); }
  public static string ProgressPath, StopPath;
  // Bounded error mode for the capacity check: a failed chunk is not bisected into sectors (a fake drive
  // that fails every read past its real size would cost billions of failing reads), the scan stops after
  // MaxBadChunks failed chunks or TimeBudgetSeconds, and reports where reads start failing. 0 = off.
  public static bool NoBisect; public static int MaxBadChunks; public static double TimeBudgetSeconds;
  static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }
  static SafeFileHandle Open(string path) {
    var h = CreateFileW(path, 0x80000000u, 3, IntPtr.Zero, 3, 0x20000000u, IntPtr.Zero); // GENERIC_READ, NO_BUFFERING
    if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "open " + path);
    return h;
  }
  static bool ReadAt(SafeFileHandle h, IntPtr buf, long off, int n) { long np; if (!SetFilePointerEx(h, off, out np, 0)) return false; int r; return ReadFile(h, buf, n, out r, IntPtr.Zero) && r == n; }

  class Ctx {
    public string Path; public long Offset, Length, Count, Next; public int Chunk, Sector, Cells, Expect; public bool Hash, Reread; public volatile bool Stop;
    public long[] Indices; public byte[] Pattern; public ulong Seed; public byte[][] ChunkHashes; public FlashEraserScanResult Res; public List<double[]> Slow = new List<double[]>();
    public Exception Failure; public long LastPos;
  }
  static int CellOf(Ctx c, long rel) { return (int)Math.Min(c.Cells - 1, (rel * (long)c.Cells) / c.Length); }

  static void Worker(object o) {
    var c = (Ctx)o; var res = c.Res; var freq = (double)System.Diagnostics.Stopwatch.Frequency;
    SafeFileHandle h = null; IntPtr buf = IntPtr.Zero; HashAlgorithm sha = null;
    try {
      h = Open(c.Path); buf = VirtualAlloc(IntPtr.Zero, new UIntPtr((uint)c.Chunk), 0x3000, 0x04);
      if (buf == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "alloc");
      byte[] data = new byte[c.Chunk]; long[] words = new long[c.Chunk / 8]; if (c.Hash) sha = new SHA256Cng();
      while (!c.Stop) {
        long k = Interlocked.Increment(ref c.Next) - 1; if (k >= c.Count) break;
        long ci = c.Indices != null ? c.Indices[k] : k, rel = ci * c.Chunk; int n = (int)Math.Min(c.Chunk, c.Length - rel); long at = c.Offset + rel;
        long t0 = System.Diagnostics.Stopwatch.GetTimestamp(); bool ok = ReadAt(h, buf, at, n);
        double ms = (System.Diagnostics.Stopwatch.GetTimestamp() - t0) * 1000.0 / freq;
        long bad = 0; var badList = new List<long>();
        if (ok) Marshal.Copy(buf, data, 0, n);
        else if (NoBisect) {
          Array.Clear(data, 0, n); bad = n / c.Sector;
          lock (res) { res.UnreadableChunks++; if (res.FirstUnreadable < 0 || at < res.FirstUnreadable) res.FirstUnreadable = at; if (MaxBadChunks > 0 && res.UnreadableChunks >= MaxBadChunks && !c.Stop) { c.Stop = true; res.Stopped = true; res.StopReason = "too many unreadable chunks"; } }
        }
        else for (int s = 0; s < n; s += c.Sector) {
          bool sok = ReadAt(h, buf, at + s, c.Sector) || ReadAt(h, buf, at + s, c.Sector);
          if (sok) Marshal.Copy(buf, data, s, c.Sector); else { Array.Clear(data, s, c.Sector); bad++; badList.Add((at + s) / c.Sector); }
        }
        // Precise mode: re-read a slow chunk twice; slow every time means a weak area, not a one-off stall.
        double r1 = -1, r2 = -1;
        if (c.Reread && ok && ms > 150) {
          long a0 = System.Diagnostics.Stopwatch.GetTimestamp(); ReadAt(h, buf, at, n); r1 = (System.Diagnostics.Stopwatch.GetTimestamp() - a0) * 1000.0 / freq;
          a0 = System.Diagnostics.Stopwatch.GetTimestamp(); ReadAt(h, buf, at, n); r2 = (System.Diagnostics.Stopwatch.GetTimestamp() - a0) * 1000.0 / freq;
        }
        Buffer.BlockCopy(data, 0, words, 0, n);
        long zc = 0, fc = 0, dc = 0, mm = 0; var mmList = new List<long>(); var cellBits = new Dictionary<int, int>(); var cellMm = new Dictionary<int, int>();
        for (int blk = 0; blk < (n + 4095) / 4096; blk++) {
          // The last block of a disk whose size is no multiple of 4096 is shorter.
          int bl = Math.Min(4096, n - blk * 4096), bw = bl / 8;
          bool z = true, f = true; int w0 = blk * 512; int bc = CellOf(c, rel + (long)blk * 4096);
          for (int q = 0; q < bw && (z || f); q++) { long v = words[w0 + q]; if (v != 0) z = false; if (v != -1) f = false; }
          int bit = z ? 1 : f ? 2 : 4; if (z) zc++; else if (f) fc++; else dc++;
          int prev; cellBits.TryGetValue(bc, out prev); cellBits[bc] = prev | bit;
          if (c.Expect == 0) continue;
          bool match;
          if (c.Expect == 1) match = z; else if (c.Expect == 2) match = f;
          else if (c.Expect == 3) { match = true; long bo = at + (long)blk * 4096; for (int q = 0; q < bl; q++) if (data[blk * 4096 + q] != c.Pattern[(int)((bo + q) % c.Pattern.Length)]) { match = false; break; } }
          else { match = true; long baseWord = ((at / 4096) + blk) * 512; for (int q = 0; q < bw; q++) if ((ulong)words[w0 + q] != Mix(c.Seed ^ (ulong)(baseWord + q))) { match = false; break; } }
          if (!match) { mm++; if (mmList.Count < 50) mmList.Add(at + (long)blk * 4096); int pm; cellMm.TryGetValue(bc, out pm); cellMm[bc] = pm + 1; }
        }
        if (sha != null) c.ChunkHashes[ci] = sha.ComputeHash(data, 0, n);
        int lat10 = (int)Math.Min(int.MaxValue, Math.Round(ms * 10)); int cs = CellOf(c, rel), ce = CellOf(c, rel + n - 1);
        int b = 0; while (b < 5 && ms > new double[] { 5, 20, 50, 150, 500 }[b]) b++;
        lock (res) {
          res.BytesRead += n; res.ChunksRead++; res.Buckets[b]++; res.ZeroBlocks += zc; res.FfBlocks += fc; res.DataBlocks += dc; res.MismatchBlocks += mm; res.UnreadableSectors += bad;
          for (int x = cs; x <= ce; x++) if (lat10 > res.CellLatency[x]) res.CellLatency[x] = lat10;
          foreach (var kv in cellBits) res.CellContent[kv.Key] |= kv.Value;
          foreach (var kv in cellMm) res.CellMismatch[kv.Key] += kv.Value;
          foreach (long lba in badList) { res.CellBad[CellOf(c, lba * c.Sector - c.Offset)]++; res.BadSectors.Add(lba); } if (res.BadSectors.Count > 10000) { res.BadSectors.Sort(); res.BadSectors.RemoveRange(10000, res.BadSectors.Count - 10000); }
          if (mmList.Count > 0) { res.FirstMismatches.AddRange(mmList); if (res.FirstMismatches.Count > 50) { res.FirstMismatches.Sort(); res.FirstMismatches.RemoveRange(50, res.FirstMismatches.Count - 50); } }
          c.Slow.Add(new double[] { at, ms }); if (c.Slow.Count > 256) { c.Slow.Sort((p, q2) => q2[1].CompareTo(p[1])); c.Slow.RemoveRange(32, c.Slow.Count - 32); }
          if (r1 >= 0) { res.Rereads.Add(new double[] { at, ms, r1, r2 }); if (Math.Min(r1, r2) > 150) res.PersistentSlow++; }
          if (at + n > c.LastPos) c.LastPos = at + n;
        }
      }
    } catch (Exception e) { lock (res) { if (c.Failure == null) c.Failure = e; } c.Stop = true; }
    finally { if (buf != IntPtr.Zero) VirtualFree(buf, UIntPtr.Zero, 0x8000); if (h != null) h.Dispose(); if (sha != null) sha.Dispose(); }
  }

  static void Progress(FlashEraserScanResult res, long done, long total, double mbps, bool final) {
    var sb = new System.Text.StringBuilder(64 * 1024); var inv = System.Globalization.CultureInfo.InvariantCulture;
    sb.Append("{\"phase\":\"").Append(final ? "done" : "scan").Append("\",\"verified\":").Append(done).Append(",\"of\":").Append(total)
      .Append(",\"bad\":").Append(res.UnreadableSectors).Append(",\"mismatch\":").Append(res.MismatchBlocks).Append(",\"mbps\":").Append(Math.Round(mbps, 1).ToString(inv))
      .Append(",\"zero\":").Append(res.ZeroBlocks).Append(",\"ff\":").Append(res.FfBlocks).Append(",\"data\":").Append(res.DataBlocks).Append(",\"persistentSlow\":").Append(res.PersistentSlow)
      .Append(",\"buckets\":[").Append(string.Join(",", res.Buckets)).Append("]");
    Action<string, int[]> arr = (name, a) => { sb.Append(",\"").Append(name).Append("\":[").Append(string.Join(",", a)).Append("]"); };
    arr("lat", res.CellLatency); arr("cbad", res.CellBad); arr("cmm", res.CellMismatch); arr("ct", res.CellContent);
    sb.Append(",\"tp\":[");
    for (int i = 0; i < res.Throughput.Count; i++) { if (i > 0) sb.Append(","); sb.Append("[").Append(res.Throughput[i][0].ToString(inv)).Append(",").Append(Math.Round(res.Throughput[i][1], 1).ToString(inv)).Append("]"); }
    sb.Append("]}");
    string tmp = ProgressPath + ".tmp"; File.WriteAllText(tmp, sb.ToString()); File.Copy(tmp, ProgressPath, true); File.Delete(tmp);
  }

  // threads: parallel readers (1 = one read at a time, most precise latency). samples > 0: read only
  // that many chunks spread evenly over the span. Fingerprint: SHA-256 per chunk, region hash = SHA-256
  // of its chunk hashes in order, top hash = SHA-256 of the region hashes (full scans only).
  public static FlashEraserScanResult Scan(string path, long offset, long length, int chunk, int sector, long regionSize, bool hash, int expect, byte[] pattern, ulong seed, int cells, int threads, int samples, bool reread) {
    if (chunk % 4096 != 0 || sector <= 0 || chunk % sector != 0 || offset % 4096 != 0 || length % sector != 0 || regionSize % chunk != 0 || threads < 1 || threads > 64) throw new ArgumentException("alignment or threads");
    var res = new FlashEraserScanResult(); res.Threads = threads;
    res.CellLatency = new int[cells]; res.CellBad = new int[cells]; res.CellMismatch = new int[cells]; res.CellContent = new int[cells];
    for (int x = 0; x < cells; x++) res.CellLatency[x] = -1;
    long nChunks = (length + chunk - 1) / chunk;
    var c = new Ctx { Path = path, Offset = offset, Length = length, Chunk = chunk, Sector = sector, Cells = cells, Expect = expect, Pattern = pattern, Seed = seed, Res = res, Reread = reread, LastPos = offset };
    if (samples > 0 && samples < nChunks) {
      c.Indices = new long[samples]; for (int i = 0; i < samples; i++) c.Indices[i] = samples == 1 ? 0 : (long)Math.Round((double)i * (nChunks - 1) / (samples - 1));
      c.Count = samples; res.Sampled = true; hash = false;
    } else c.Count = nChunks;
    c.Hash = hash; if (hash) c.ChunkHashes = new byte[nChunks][];
    res.ChunksPlanned = c.Count;
    long plannedBytes = res.Sampled ? Math.Min(length, c.Count * (long)chunk) : length;
    var sw = System.Diagnostics.Stopwatch.StartNew();
    var pool = new List<Thread>();
    for (int t = 0; t < threads; t++) { var th = new Thread(Worker); th.IsBackground = true; th.Start(c); pool.Add(th); }
    long lastBytes = 0; double lastT = 0; double lastWrite = -5;
    while (true) {
      bool alive = false; foreach (var th in pool) if (th.Join(0) == false) { alive = true; break; }
      double now = sw.Elapsed.TotalSeconds;
      if (StopPath != null && File.Exists(StopPath) && !c.Stop) { c.Stop = true; res.Stopped = true; }
      if (TimeBudgetSeconds > 0 && now > TimeBudgetSeconds && !c.Stop) { c.Stop = true; res.Stopped = true; lock (res) { res.StopReason = "time budget reached"; } }
      if (now - lastT >= 1.0 || !alive) {
        long b; long pos; lock (res) { b = res.BytesRead; pos = c.LastPos; }
        double mbps = now > lastT ? (b - lastBytes) / 1e6 / (now - lastT) : 0;
        if (now - lastT >= 1.0) { lock (res) { res.Throughput.Add(new double[] { pos, mbps }); } lastBytes = b; lastT = now; }
        if (ProgressPath != null && (now - lastWrite >= 1.0 || !alive)) { lock (res) { Progress(res, b, plannedBytes, mbps, false); } lastWrite = now; }
      }
      if (!alive) break;
      Thread.Sleep(100);
    }
    res.Seconds = sw.Elapsed.TotalSeconds;
    if (c.Failure != null) res.Error = c.Failure.Message;
    if (hash && !res.Stopped && c.Failure == null) {
      using (var top = new SHA256Cng()) {
        long per = regionSize / chunk;
        for (long r0 = 0; r0 < nChunks; r0 += per) {
          using (var rh = new SHA256Cng()) {
            for (long ci = r0; ci < Math.Min(nChunks, r0 + per); ci++) rh.TransformBlock(c.ChunkHashes[ci], 0, 32, null, 0);
            rh.TransformFinalBlock(new byte[0], 0, 0); res.RegionHashes.Add(Hex(rh.Hash)); top.TransformBlock(rh.Hash, 0, 32, null, 0);
          }
        }
        top.TransformFinalBlock(new byte[0], 0, 0); res.Sha256 = Hex(top.Hash);
      }
    }
    res.FirstMismatches.Sort(); res.BadSectors.Sort(); // parallel readers find them out of order
    c.Slow.Sort((p, q2) => q2[1].CompareTo(p[1])); res.Slowest = c.Slow.GetRange(0, Math.Min(20, c.Slow.Count));
    if (ProgressPath != null) Progress(res, res.BytesRead, plannedBytes, res.Seconds > 0 ? res.BytesRead / 1e6 / res.Seconds : 0, true);
    return res;
  }
}
`;

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');

// target: { disk: N } (\\.\PhysicalDriveN, size from Get-Disk) or { file: 'C:\\path' } (tests, images).
export function scanScript(target, { offset = 0, length = null, chunkMiB = 4, regionGiB = 1, hash = true, expect = 'none', pattern = null, seed = null, progressPath = null, stopPath = null, cells = 2048, threads = 8, samples = 0, reread = false } = {}) {
  if (!Number.isInteger(threads) || threads < 1 || threads > 64) throw new RangeError('threads');
  if (!Number.isInteger(samples) || samples < 0 || samples > 1_000_000) throw new RangeError('samples');
  if (stopPath != null && !(typeof stopPath === 'string' && /^[A-Za-z]:\\[^\0"'`$]*$/.test(stopPath))) throw new RangeError('stop path');
  if (!Number.isInteger(cells) || cells < 16 || cells > 16384) throw new RangeError('cells');
  const disk = target?.disk, file = target?.file;
  if (disk != null && !(Number.isSafeInteger(disk) && disk >= 0 && disk <= 4096)) throw new RangeError('disk');
  if (file != null && !(typeof file === 'string' && /^[A-Za-z]:\\[^\0"'`$]*$/.test(file))) throw new RangeError('file');
  if ((disk == null) === (file == null)) throw new RangeError('target: disk or file');
  if (!Number.isSafeInteger(offset) || offset < 0 || offset % 4096) throw new RangeError('offset');
  if (length != null && (!Number.isSafeInteger(length) || length <= 0 || length % 4096)) throw new RangeError('length');
  if (![1, 2, 4, 8, 16].includes(chunkMiB)) throw new RangeError('chunk');
  if (!(Number.isFinite(regionGiB) && regionGiB > 0 && regionGiB <= 1024)) throw new RangeError('region');
  if (!EXPECT.includes(expect)) throw new RangeError('expect');
  if (expect === 'pattern' && !(Array.isArray(pattern) && pattern.length >= 1 && pattern.length <= 16 && pattern.every((v) => Number.isInteger(v) && v >= 0 && v <= 255))) throw new RangeError('pattern');
  if (expect === 'seed' && !(typeof seed === 'bigint' && seed >= 0n && seed < 1n << 64n)) throw new RangeError('seed');
  if (progressPath != null && !(typeof progressPath === 'string' && /^[A-Za-z]:\\[^\0"'`$]*$/.test(progressPath))) throw new RangeError('progress path');
  const expectCode = EXPECT.indexOf(expect);
  const patB64 = Buffer.from(expect === 'pattern' ? pattern : [0]).toString('base64');
  return `$ErrorActionPreference='Stop'
Add-Type -ReferencedAssemblies System.Core -TypeDefinition @'
${SCAN_CSHARP}
'@
$o = [ordered]@{ target = ${disk != null ? `'disk ${disk}'` : `'file'`}; expect = '${expect}'; readOnly = $true }
${progressPath ? `[FlashEraserScan]::ProgressPath = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(progressPath)}'))` : ''}
${stopPath ? `[FlashEraserScan]::StopPath = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(stopPath)}'))` : ''}
try {
${disk != null
    ? `  $d = Get-Disk -Number ${disk}; $path = '\\\\.\\PhysicalDrive${disk}'; $size = [long]$d.Size; $sector = [int]$d.LogicalSectorSize
  $o.model = $d.FriendlyName; $o.serial = $d.SerialNumber`
    : `  $path = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(file)}')); $size = (Get-Item -LiteralPath $path).Length; $sector = 4096`}
  $len = ${length != null ? `[long]${length}` : `$size - ${offset}`}
  if (${offset} + $len -gt $size) { throw "region ends past the end of the target ($size bytes)" }
  $o.LeftOut = $len % $sector; $len = $len - $o.LeftOut
  $o.size = $size; $o.sector = $sector; $o.offset = ${offset}; $o.length = $len
  $r = [FlashEraserScan]::Scan($path, ${offset}, $len, ${chunkMiB * 1048576}, $sector, [long]${Math.round(regionGiB * 1073741824)}, $${hash}, ${expectCode}, [Convert]::FromBase64String('${patB64}'), [UInt64]::Parse('${(seed ?? 0n).toString()}'), ${cells}, ${threads}, ${samples}, $${Boolean(reread)})
  foreach ($k in 'BytesRead','Seconds','ZeroBlocks','FfBlocks','DataBlocks','MismatchBlocks','UnreadableSectors','Sha256','Stopped','Sampled','Threads','ChunksRead','ChunksPlanned','PersistentSlow') { $o[$k] = $r.$k }
  if ($r.Error) { throw $r.Error }
  $o.Rereads = @($r.Rereads | Select-Object -First 200 | ForEach-Object { ,@($_[0], [Math]::Round($_[1], 1), [Math]::Round($_[2], 1), [Math]::Round($_[3], 1)) })
  $o.fingerprintScheme = 'sha256-chunk-region-top'; $o.chunk = ${chunkMiB * 1048576}
  $o.CellLatency = @($r.CellLatency); $o.CellBad = @($r.CellBad); $o.CellMismatch = @($r.CellMismatch); $o.CellContent = @($r.CellContent)
  $o.Buckets = @($r.Buckets); $o.BadSectors = @($r.BadSectors); $o.FirstMismatches = @($r.FirstMismatches); $o.RegionHashes = @($r.RegionHashes)
  $o.Throughput = @($r.Throughput | ForEach-Object { ,@($_[0], [Math]::Round($_[1], 1)) }); $o.Slowest = @($r.Slowest | ForEach-Object { ,@($_[0], [Math]::Round($_[1], 2)) })
  $o.ok = $true
} catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; $o.ok = $false; $o.error = $m }
ConvertTo-Json $o -Compress -Depth 5`;
}

// Plain-language summary of a raw scan result.
export function summarizeScan(r, { regionGiB = 1 } = {}) {
  if (!r?.ok) return { ok: false, result: `scan not completed: ${r?.error ?? 'unknown'}` };
  const blocks = (r.ZeroBlocks ?? 0) + (r.FfBlocks ?? 0) + (r.DataBlocks ?? 0);
  const pct = (x) => (blocks ? Math.round((1000 * x) / blocks) / 10 : 0);
  const mbps = r.Seconds > 0 ? Math.round(r.BytesRead / 1e6 / r.Seconds) : null;
  const labels = ['<=5 ms', '<=20 ms', '<=50 ms', '<=150 ms', '<=500 ms', '>500 ms'];
  const latency = Object.fromEntries(labels.map((l, i) => [l, r.Buckets?.[i] ?? 0]));
  const slowChunks = (r.Buckets?.[4] ?? 0) + (r.Buckets?.[5] ?? 0);
  const sampleNote = r.Sampled ? ` (sampled: ${r.ChunksRead} of the drive's chunks)` : '';
  // Every planned chunk was read: by bytes for a full scan, by count for a sampled one, whose last chunk may be partial.
  const whole = r.Sampled ? r.ChunksRead > 0 && r.ChunksRead === r.ChunksPlanned : r.BytesRead > 0 && r.BytesRead === r.length;
  const verdict = r.AtWork ? `stopped after ${(r.BytesRead / 1e9).toFixed(1)} GB: another Flash Eraser job is at work on this disk`
    : r.Stopped && r.StopReason ? `stopped after ${(r.BytesRead / 1e9).toFixed(1)} of ${((r.length ?? r.BytesRead) / 1e9).toFixed(1)} GB: ${r.StopReason}`
    : r.Stopped ? `stopped by the user after ${(r.BytesRead / 1e9).toFixed(1)} of ${((r.length ?? r.BytesRead) / 1e9).toFixed(1)} GB`
    : !whole ? 'the scan ended early: not everything it was to read was read'
    : r.UnreadableSectors > 0 ? 'unreadable sectors found'
    : r.expect !== 'none' && r.MismatchBlocks > 0 ? `content check failed: ${r.MismatchBlocks} block(s) do not hold the expected ${r.expect}`
    : r.LeftOut > 0 ? `partly checked: the last ${r.LeftOut} bytes are not a whole block and were not read`
    : slowChunks > 0 ? `${r.Sampled ? 'all sampled chunks read' : 'all sectors read'}; ${slowChunks} slow chunk(s) over 150 ms${r.PersistentSlow ? `, ${r.PersistentSlow} slow on every re-read` : ''}`
    : r.Sampled ? 'all sampled chunks read, no slow chunks' : 'all sectors read, no slow chunks';
  return {
    ok: whole && !(r.LeftOut > 0) && !r.Stopped && !r.AtWork && r.UnreadableSectors === 0 && (r.expect === 'none' || r.MismatchBlocks === 0),
    result: `${verdict}${sampleNote}. ${(r.BytesRead / 1e9).toFixed(1)} GB in ${Math.round(r.Seconds)} s (${mbps} MB/s average).`,
    content: { zeroPercent: pct(r.ZeroBlocks), ffPercent: pct(r.FfBlocks), dataPercent: pct(r.DataBlocks) },
    latency, unreadableSectors: r.UnreadableSectors, badSectors: r.BadSectors ?? [], mismatchBlocks: r.MismatchBlocks, firstMismatches: r.FirstMismatches ?? [],
    fingerprint: r.Sha256 ? { sha256: r.Sha256, regionGiB, regions: r.RegionHashes?.length ?? 0 } : null,
  };
}

// Which regions changed between two scans of the same span (same offset, length and region size).
export function compareScans(a, b, { regionGiB = 1 } = {}) {
  if (!a?.RegionHashes?.length || !b?.RegionHashes?.length) return { comparable: false, reason: 'both scans need fingerprints' };
  if (a.offset !== b.offset || a.length !== b.length || a.RegionHashes.length !== b.RegionHashes.length) return { comparable: false, reason: 'the scans cover different spans' };
  if ((a.fingerprintScheme ?? 'stream') !== (b.fingerprintScheme ?? 'stream') || (a.chunk ?? 0) !== (b.chunk ?? 0)) return { comparable: false, reason: 'the scans used different fingerprint methods or chunk sizes' };
  const changed = a.RegionHashes.map((h, i) => (h === b.RegionHashes[i] ? null : i)).filter((i) => i !== null);
  const bytes = Math.round(regionGiB * 1073741824);
  return { comparable: true, identical: changed.length === 0 && a.Sha256 === b.Sha256, changedRegions: changed.length, totalRegions: a.RegionHashes.length,
    changed: changed.slice(0, 200).map((i) => ({ region: i, from: a.offset + i * bytes, to: Math.min(a.offset + (i + 1) * bytes, a.offset + a.length) })) };
}

export async function runScan(target, opts = {}, { execute = run } = {}) {
  const script = scanScript(target, opts);
  const { stdout } = await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], { timeout: 7 * 24 * 3600 * 1000, windowsHide: true, maxBuffer: 64 * 1024 * 1024 });
  const raw = JSON.parse(stdout);
  return { raw, ...summarizeScan(raw, opts) };
}
