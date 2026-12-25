// Before/after evidence for Windows erase routes that trust the drive (Sanitize, Format through the
// TCG Revert). Runs inside the executor's own PowerShell process, after the disk is
// locked and offline (raw writes work on an offline disk; seen on hardware 2026-11-22):
//   before: write 3 marker blocks of 4 KiB (1 MiB in, the middle, 1 MiB before the end) that carry
//           this run's nonce, and read them back.
//   after:  each marker block must no longer hold the marker; the GPT header ("EFI PART" at LBA 1
//           for 512 B and 4 KiB sectors), the backup one at the last LBA and the MBR signature (55AA) must be gone; 64 random 4 KiB
//           blocks plus the marker blocks are sampled and, when the route deallocates (Format or
//           Sanitize block/crypto on a drive whose DLFEAT says deallocated blocks read as zeros or
//           ones), must read that pattern. TCG crypto erase leaves unreadable ciphertext, so only
//           the marker and signature checks apply there. A crypto sanitize may do the same: after a sanitize
//           the drive "should" deallocate (NVMe Base 8.1.27), so there the pattern is recorded, not required.
//   data:   up to 64 blocks that held data before the run (hashes only, kept in memory) must not read back
//           the same after it. This is the direct check that the old data is gone, whatever the drive returns.
// Proves the logical erase (what the host can read), not the state of every NAND cell.

export const VERIFY_CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserVerify {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetFilePointerEx(SafeFileHandle h, long d, out long np, uint m);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool ReadFile(SafeFileHandle h, byte[] b, int n, out int r, IntPtr o);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool WriteFile(SafeFileHandle h, byte[] b, int n, out int w, IntPtr o);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool FlushFileBuffers(SafeFileHandle h);
  static void Chk(bool ok, string w) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), w); }
  // A handle kept between a check of the disk and what is written there; Write and Read use it while it is held.
  public static SafeFileHandle Held;
  public static void Hold(int disk) { Release(); Held = Open(disk, true); }
  public static void Release() { if (Held != null) Held.Dispose(); Held = null; }
  static SafeFileHandle Open(int disk, bool write) { var h = CreateFileW("\\\\.\\PhysicalDrive" + disk, write ? 0xC0000000u : 0x80000000u, 3, IntPtr.Zero, 3, write ? 0x80000000u : 0u, IntPtr.Zero); if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "open"); return h; }
  public static void Write(int disk, long off, byte[] b) { var h = Held ?? Open(disk, true); try { long np; Chk(SetFilePointerEx(h, off, out np, 0), "seek"); int w; Chk(WriteFile(h, b, b.Length, out w, IntPtr.Zero), "write"); if (w != b.Length) throw new Exception("short write"); Chk(FlushFileBuffers(h), "flush"); } finally { if (h != Held) h.Dispose(); } }
  public static byte[] Read(int disk, long off, int len) { var h = Held ?? Open(disk, false); try { long np; Chk(SetFilePointerEx(h, off, out np, 0), "seek"); var b = new byte[len]; int r; Chk(ReadFile(h, b, len, out r, IntPtr.Zero), "read"); if (r != len) throw new Exception("short read"); return b; } finally { if (h != Held) h.Dispose(); } }
  public static byte[] Marker(string nonce, long off) { var t = System.Text.Encoding.ASCII.GetBytes("FLASH-ERASER-MARKER " + nonce + " " + off + " "); var b = new byte[4096]; for (int i = 0; i < 4096; i++) b[i] = t[i % t.Length]; return b; }
  public static bool Same(byte[] a, byte[] b) { if (a.Length != b.Length) return false; for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false; return true; }
  public static int Fill(byte[] b, byte v) { int n = 0; foreach (byte x in b) if (x != v) n++; return n; }
  public static bool Contains(byte[] b, byte[] pat) { for (int i = 0; i + pat.Length <= b.Length; i++) { int k = 0; while (k < pat.Length && b[i + k] == pat[k]) k++; if (k == pat.Length) return true; } return false; }
}`;

import { BACKUP_GPT, unreadNote } from '../erase/read-back.js';
import { MANIFEST_FOLDER_PS, PINNED_ADD_TYPE_PS, MANIFEST_WRITE_PS } from './win-manifest.js';

const NONCE_RE = /^[A-Za-z0-9-]{8,64}$/;

const METHOD_RE = /^[a-z0-9-]{1,40}$/;

// Blocks read before the first write to find ones that hold data: at most this many reads, stopping at DATA_SAMPLES.
export const DATA_SAMPLES = 64, DATA_SAMPLE_READS = 512;
// PowerShell: expects $size. Fills $preSamples (offset, SHA-256) from the start and end of the disk and random
// 4 KiB blocks. A block of one repeated byte holds no data and is skipped; an unreadable one is
// skipped too and counted in $preUnread, so that the result can say it was not compared.
export const dataSamplesPs = (diskNumber) => `
  $preSamples = @(); $preUnread = 0; $preReads = 0; $preRng = New-Object System.Random; $preBlocks = [long]([math]::Floor($size / 4096)); $preSeen = @{}; $preSha = [Security.Cryptography.SHA256]::Create()
  $preMark = @([long]1MB, [long]([math]::Floor($size / 2 / 4096) * 4096), [long]($size - 1MB))
  while ($preReads -lt ${DATA_SAMPLE_READS} -and $preSamples.Count -lt ${DATA_SAMPLES}) {
    $po = if ($preReads -eq 0) { [long]0 } elseif ($preReads -eq 1) { [long](($preBlocks - 1) * 4096) } else { [long][math]::Floor($preRng.NextDouble() * $preBlocks) * 4096 }
    $preReads++; if ($preSeen.ContainsKey($po) -or $preMark -contains $po) { continue }; $preSeen[$po] = $true
    try { $pb = [FlashEraserVerify]::Read(${diskNumber}, $po, 4096) } catch { $preUnread++; continue }
    if ([FlashEraserVerify]::Fill($pb, $pb[0]) -ne 0) { $preSamples += [pscustomobject]@{ offset = $po; sha = [Convert]::ToBase64String($preSha.ComputeHash($pb)) } }
  }
  $o.dataSamplesBefore = $preSamples.Count; $o.dataSamplesUnread = $preUnread; $o.steps += "read $preReads blocks before the first write; $($preSamples.Count) hold data$(if ($preUnread) { ", $preUnread could not be read" })"`;

// PowerShell: expects $size (bytes). Writes markers; sets $o.markers. Throws if a read-back differs.
// With a backup path, the 3 original blocks are saved first (CreateNew, flushed) together with what
// a later restore needs to check: method, job id (= nonce), Identify serial and the readings taken
// before the markers ($o.sanitizeBeforeReading for Sanitize, $o.lockingBefore for TCG Revert).
// guard: PowerShell run after the reads and files, right before the first marker block is written.
export function markPs(diskNumber, nonce, backupPath = null, { method = null, manifestPath = null, guard = '' } = {}) {
  if (!NONCE_RE.test(nonce)) throw new RangeError('nonce');
  if (method != null && !METHOD_RE.test(method)) throw new RangeError('method');
  if (manifestPath != null && (typeof manifestPath !== 'string' || backupPath == null)) throw new RangeError('manifest');
  return `${dataSamplesPs(diskNumber)}
  $mMid = [long]([math]::Floor($size / 2 / 4096) * 4096)  # computed first: in @(a, b * c, d) the comma binds before *
  $mOffs = @([long]1MB, $mMid, [long]($size - 1MB))
${backupPath ? `  if ($size -lt 4MB -or @($mOffs | Select-Object -Unique).Count -ne 3) { throw 'refusing: marker offsets are not distinct' }
  $originals = @(); foreach ($mo in $mOffs) { $originals += [ordered]@{ offset = $mo; data = [Convert]::ToBase64String([FlashEraserVerify]::Read(${diskNumber}, $mo, 4096)) } }
  $backupPath = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${Buffer.from(backupPath, 'utf8').toString('base64')}'))
${manifestPath ? `  # Restore manifest (win-manifest.js): offsets and SHA-256 of the 3 original blocks, written with CreateNew
  # before the saved-blocks file and the markers. A failure here throws before any marker write.
  $mfPath = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${Buffer.from(manifestPath, 'utf8').toString('base64')}'))
${MANIFEST_FOLDER_PS}
${PINNED_ADD_TYPE_PS}
${MANIFEST_WRITE_PS}
  # The job folder is opened by handle first (owner, DACL, final path through that handle) and kept open while
  # the file is created with CreateNew; the new file's owner and final path are re-checked through its own handle (Write-ManifestPinned).
  $mHashes = @($originals | ForEach-Object { [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String($_.data))).Replace('-', '').ToLower() })
  $mBytes = [Text.Encoding]::UTF8.GetBytes(([ordered]@{ jobId = '${nonce}'; serial = $want; size = $size; offsets = @($mOffs | ForEach-Object { [long]$_ }); sha256 = $mHashes } | ConvertTo-Json -Compress -Depth 4))
  Write-ManifestPinned $mfPath $mBytes
  $o.manifestFile = $mfPath; $o.steps += 'restore manifest written'
` : ''}  $saved = [ordered]@{ disk = ${diskNumber}; serial = $want; size = $size; nonce = '${nonce}'; jobId = '${nonce}'; method = ${method ? `'${method}'` : '$null'}; identifySerial = $o.identifySerial
    createdAt = [DateTime]::UtcNow.ToString('o'); before = $o.sanitizeBeforeReading; lockingBefore = $o.lockingBefore; blocks = $originals }
  $bytes = [Text.Encoding]::UTF8.GetBytes(($saved | ConvertTo-Json -Compress -Depth 5))
  $file = [IO.File]::Open($backupPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
  try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
  $o.savedBlocks = $backupPath` : ''}
${guard}
  $o.markers = @()
  foreach ($mo in $mOffs) {
    $mb = [FlashEraserVerify]::Marker('${nonce}', $mo); ${backupPath ? '$o.markersWritten = $true; ' : ''}[FlashEraserVerify]::Write(${diskNumber}, $mo, $mb)
    if (-not [FlashEraserVerify]::Same([FlashEraserVerify]::Read(${diskNumber}, $mo, 4096), $mb)) { throw "marker read-back failed at $mo" }
    $o.markers += $mo
  }
${guard ? '  [FlashEraserVerify]::Release()\n' : ''}  $o.steps += "wrote and read back $($mOffs.Count) marker blocks"`;
}

// PowerShell functions: read the Sanitize Status log (log 81h, 512 bytes) through StorNVMe and decode
// the fields the state checks compare (NVMe Base 2.4 Figure 312): SPROG bytes 0-1, SSTAT bytes 2-3
// (SOS bits 2:0, Global Data Erased bit 8, bit 10 = NDE for a namespace-scope log), SCDW10 bytes 4-7.
// Raw SSTAT is kept next to the decoded fields. Needs FlashEraserNvme (nvme-query.js).
// Device Self-test log 06h before anything is written (NVMe Base 2.4 section 5.2.13.1.7, Figure 218): byte 0 bits 3:0
// (DSTOS) 0 means no operation; byte 1 bits 6:0 is the completion percentage. A log that cannot be read is unknown and refuses.
// RAE is set by the query (nvme-query.js Query, data type 2). Expects $o; runs before the locks and the marker writes.
export const selfTestGatePs = (diskNumber, so = 'nothing written') => `  $stg = [FlashEraserNvme]::Open(${diskNumber}); $sl = $null; $se = ''; $gid = $null; $gie = ''
  try {
    foreach ($sp in 49, 50) { try { $gid = [FlashEraserNvme]::Query($stg, $sp, 1, 1, 0, 4096); break } catch { $gie = $_.Exception.Message } }
    if (-not $gid -or $gid.Length -lt 258) { throw "refusing: Identify Controller not read for the self-test gate ($gie); ${so}" }
    # OACS bits 1:0 at bytes 257:256; bit 4 = Device Self-test (NVMe Base 2.4 Figure 275). Log 06h is asked only then.
    if (($gid[256] -band 0x10) -ne 0) {
      foreach ($sp in 49, 50) { try { $sl = [FlashEraserNvme]::Query($stg, $sp, 2, 6, 0, 564); break } catch { $se = $_.Exception.Message } }
      if (-not $sl -or $sl.Length -lt 2) { throw "refusing: self-test log 06h not read ($se); ${so}" }
      $stc = $sl[0] -band 0xf; if ($stc -ne 0) { throw "refusing: $(@{1='short';2='extended'}[[int]$stc]) self-test is running ($($sl[1] -band 0x7f)%); abort it first; ${so}" }
    }
  } finally { $stg.Dispose() }`;

export const SANITIZE_LOG_PS = `function Read-SanitizeLog($h) {
  foreach ($prop in 49, 50) { try { return [FlashEraserNvme]::Query($h, $prop, 2, 0x81, 0, 512) } catch { $e = $_.Exception.InnerException.Message; if (-not $e) { $e = $_.Exception.Message } } }
  throw "Sanitize Status log: $e"
}
function ConvertTo-SanitizeReading($l) {
  if ($null -eq $l -or $l.Length -lt 20) { throw 'Sanitize Status log: short read' }
  $raw = [int][BitConverter]::ToUInt16($l, 2)
  [ordered]@{ sstatRaw = $raw; sos = ($raw -band 7); gde = (($raw -shr 8) -band 1); nde = (($raw -shr 10) -band 1); scdw10 = [long][BitConverter]::ToUInt32($l, 4); sprog = [int][BitConverter]::ToUInt16($l, 0) }
}
function Get-SanitizeReading([int]$disk) {
  $h = [FlashEraserNvme]::Open($disk); try { $l = Read-SanitizeLog $h } finally { $h.Dispose() }
  ConvertTo-SanitizeReading $l
}`;

// PowerShell: the nothing-changed evidence. Sets $nc and $o.nothingChanged; never throws.
//   logCheck: the Sanitize Status log is read twice, waitSeconds apart; each reading must equal $armed
//             (the reading taken after the marker writes) in SOS, SCDW10, GDE and NDE, must not be in
//             progress, and $armed.gde must be 0 (otherwise GDE cannot show a later sanitize).
//   always:   every marker block in offsetsVar must still read back byte-equal to Marker(nonce, offset);
//             a read error counts as changed (a drive aborts reads while it sanitizes).
// Every reading is recorded with the reasons, so the result shows observation and interpretation apart.
// logCheck: true, false, or '$logCheck' (decided at run time by that PowerShell variable).
export function nothingChangedPs(diskNumber, nonce, { logCheck = true, waitSeconds = 5, offsetsVar = '$o.markers' } = {}) {
  if (!NONCE_RE.test(nonce)) throw new RangeError('nonce');
  if (!Number.isInteger(waitSeconds) || waitSeconds < 0 || waitSeconds > 60) throw new RangeError('wait');
  if (!['$o.markers', '$offsets'].includes(offsetsVar)) throw new RangeError('offsets');
  if (![true, false, '$logCheck'].includes(logCheck)) throw new RangeError('logCheck');
  return `
  $nc = [ordered]@{ ok = $false; reasons = @(); log1 = $null; log2 = $null; markers = @() }
${logCheck ? `  if (${logCheck === true ? '$true' : logCheck}) { try {
    if ($null -eq $armed) { throw 'no reading after the marker writes' }
    if ($armed.gde -ne 0) { $nc.reasons += 'drive did not clear Global Data Erased after the marker writes' }
    $nc.log1 = Get-SanitizeReading ${diskNumber}
    Start-Sleep -Seconds ${waitSeconds}
    $nc.log2 = Get-SanitizeReading ${diskNumber}
    foreach ($r in @($nc.log1, $nc.log2)) {
      if ($r.sos -eq 2) { $nc.reasons += 'a sanitize is in progress' }
      foreach ($k in 'sos', 'scdw10', 'gde', 'nde') { if ([long]$r.$k -ne [long]$armed.$k) { $nc.reasons += "Sanitize log $k changed: $($armed.$k) after the markers, $($r.$k) now" } }
    }
  } catch { $nm = $_.Exception.InnerException.Message; if (-not $nm) { $nm = $_.Exception.Message }; $nc.reasons += "Sanitize log not read: $nm" } }
` : ''}  $ncOffs = @(${offsetsVar})
  if ($ncOffs.Count -ne 3) { $nc.reasons += "expected 3 marker blocks, have $($ncOffs.Count)" }
  foreach ($mo in $ncOffs) {
    try {
      $same = [FlashEraserVerify]::Same([FlashEraserVerify]::Read(${diskNumber}, [long]$mo, 4096), [FlashEraserVerify]::Marker('${nonce}', [long]$mo))
      $nc.markers += [ordered]@{ offset = $mo; intact = $same }
      if (-not $same) { $nc.reasons += "marker at $mo no longer reads back as written" }
    } catch { $nm = $_.Exception.InnerException.Message; if (-not $nm) { $nm = $_.Exception.Message }; $nc.markers += [ordered]@{ offset = $mo; error = $nm }; $nc.reasons += "marker at $mo not readable: $nm" }
  }
  $nc.ok = ($nc.reasons.Count -eq 0)
  $o.nothingChanged = $nc; $o.steps += "nothing-changed check: $(if ($nc.ok) { 'passed' } else { 'FAILED: ' + ($nc.reasons -join '; ') })"`;
}

// Only call while the operation is known not to have started and the disk is still offline.
// A saved block goes back only where the disk holds this run's marker; a block that already holds the original is left
// alone, and anything else in any of the places means nothing at all is written.
// guard: PowerShell that checks the disk on $th; the blocks are then read and written on that handle.
export function restoreMarkersPs(diskNumber, nonce, guard) {
  if (!NONCE_RE.test(nonce)) throw new RangeError('nonce');
  if (typeof guard !== 'string' || !guard) throw new RangeError('guard');
  return `  if ($o.markersWritten) {
    [FlashEraserVerify]::Hold(${diskNumber}); $th = [FlashEraserVerify]::Held
${guard}
    $back = @()
    foreach ($original in $originals) {
      $data = [Convert]::FromBase64String($original.data)
      $now = [FlashEraserVerify]::Read(${diskNumber}, [long]$original.offset, 4096)
      if ([FlashEraserVerify]::Same($now, $data)) { continue }
      if (-not [FlashEraserVerify]::Same($now, [FlashEraserVerify]::Marker('${nonce}', [long]$original.offset))) { throw "the block at $($original.offset) holds neither this run's test block nor the original; nothing was written back" }
      $back += $original
    }
    foreach ($original in $back) {
      $data = [Convert]::FromBase64String($original.data)
      [FlashEraserVerify]::Write(${diskNumber}, [long]$original.offset, $data)
      if (-not [FlashEraserVerify]::Same([FlashEraserVerify]::Read(${diskNumber}, [long]$original.offset, 4096), $data)) { throw "original block read-back failed at $($original.offset)" }
    }
    [FlashEraserVerify]::Release()
    $o.markersRestored = $true; $o.steps += 'original blocks restored and read back'
  }`;
}

// PowerShell: after the erase. expect = 'zeros' | 'ones' | 'any' | 'auto' ('auto' reads $verifyExpect,
// set by the executor from Identify Namespace DLFEAT). Sets $o.verify; never throws.
// patternRequired false (crypto erase): blocks off the pattern are counted in patternOff and do not fail the check.
// Every planned block must have been read: a missing test block, sample or data block is a check that did not run.
// live: report where each check landed (win-live.js); only for scripts that define Send-Live.
export function checkPs(diskNumber, nonce, expect, { patternRequired = true, live = false } = {}) {
  if (!NONCE_RE.test(nonce)) throw new RangeError('nonce');
  if (!['zeros', 'ones', 'any', 'auto'].includes(expect)) throw new RangeError('expect');
  return `
  $ve = '${expect}'; if ($ve -eq 'auto') { $ve = $verifyExpect; if (-not $ve) { $ve = 'any' } }
  $vl = @(); $vm = @($o.markers | Where-Object { $null -ne $_ }); $vd = @($preSamples | Where-Object { $null -ne $_ }); $vn = 0
  $v = [ordered]@{ expect = $ve; markersLeft = 0; signatures = @(); samples = 0; samplesOff = 0; patternOff = 0; dataSamples = 0; dataSurvived = 0; dataUnread = [int]$preUnread; error = $null }
  try {
    if ($vm.Count -ne 3) { throw "not checked: $($vm.Count) of 3 test blocks are known" }
    foreach ($mo in $vm) { if ([FlashEraserVerify]::Same([FlashEraserVerify]::Read(${diskNumber}, $mo, 4096), [FlashEraserVerify]::Marker('${nonce}', $mo))) { $v.markersLeft++; $vl += "m:$($mo):0" } else { $vl += "m:$($mo):1" } }
    $head = [FlashEraserVerify]::Read(${diskNumber}, 0, 8192)
    if ($head[510] -eq 0x55 -and $head[511] -eq 0xAA) { $v.signatures += 'MBR 55AA' }
    foreach ($g in 512, 4096) { if ([Text.Encoding]::ASCII.GetString($head, $g, 8) -eq 'EFI PART') { $v.signatures += "GPT header at $g" } }
    $tail = [FlashEraserVerify]::Read(${diskNumber}, [long]($size - 4096), 4096)
    foreach ($g in 0, 3584) { if ([Text.Encoding]::ASCII.GetString($tail, $g, 8) -eq 'EFI PART') { $v.signatures += '${BACKUP_GPT}' } }
    $rng = New-Object System.Random; $blocks = [long][math]::Floor($size / 4096); $offs = $vm + @(1..64 | ForEach-Object { [long][math]::Floor($rng.NextDouble() * $blocks) * 4096 }); $vn = $offs.Count
    foreach ($so in $offs) {
      $b = [FlashEraserVerify]::Read(${diskNumber}, $so, 4096); $v.samples++
      $before = $v.samplesOff
      $off = ($ve -eq 'zeros' -and [FlashEraserVerify]::Fill($b, 0) -ne 0) -or ($ve -eq 'ones' -and [FlashEraserVerify]::Fill($b, 255) -ne 0); if ($off) { $v.patternOff++ }
      if (${patternRequired ? '$off' : '$false'}) { $v.samplesOff++ }
      elseif ([FlashEraserVerify]::Contains($b, [Text.Encoding]::ASCII.GetBytes('FLASH-ERASER-MARKER ${nonce}'))) { $v.samplesOff++ }
      if ($v.samples -gt $vm.Count) { $vl += "s:$($so):$(if ($v.samplesOff -ne $before) { 0 } elseif ($off) { 2 } else { 1 })" }
    }
    foreach ($ps in $vd) {
      $v.dataSamples++; if ([Convert]::ToBase64String([Security.Cryptography.SHA256]::Create().ComputeHash([FlashEraserVerify]::Read(${diskNumber}, [long]$ps.offset, 4096))) -eq $ps.sha) { $v.dataSurvived++; $vl += "d:$($ps.offset):0" } else { $vl += "d:$($ps.offset):1" } }
  } catch { $v.error = $_.Exception.Message }
  if (-not $v.error -and ($vn -lt 67 -or $v.samples -ne $vn -or $v.dataSamples -ne $vd.Count)) { $v.error = "not checked: $($v.samples) of $vn samples and $($v.dataSamples) of $($vd.Count) data blocks were read" }
  $v.passed = (-not $v.error) -and $v.dataSurvived -eq 0 -and $v.markersLeft -eq 0 -and $v.signatures.Count -eq 0 -and $v.samplesOff -eq 0
${live ? "  Send-Live 'checks' @{ list = ($vl -join ' '); expect = $ve; patternRequired = $" + patternRequired + " }\n" : ''}  $o.verify = $v; $o.steps += "verify: markers left $($v.markersLeft), signatures $($v.signatures.Count), samples off $($v.samplesOff) of $($v.samples), old data still readable in $($v.dataSurvived) of $($v.dataSamples) data samples$(if ($v.dataUnread) { ", $($v.dataUnread) blocks not readable before the erase" })"`;
}

// PowerShell: sets $verifyExpect from an Identify Namespace buffer variable (DLFEAT, byte 33 bits 2:0).
export const dlfeatPs = (nsVar) => `  $verifyExpect = 'any'; if (${nsVar}) { $dl = ${nsVar}[33] -band 7; if ($dl -eq 1) { $verifyExpect = 'zeros' } elseif ($dl -eq 2) { $verifyExpect = 'ones' } }`;

// Which pattern a route should leave: Format/Sanitize deallocate on drives whose DLFEAT reports it.
export function expectedPattern(route, deallocatedReads) {
  if (route === 'tcg') return 'any';
  return deallocatedReads === 'zeroes' ? 'zeros' : deallocatedReads === 'ones' ? 'ones' : 'any';
}
// Combine the executor's own success with the verify result.
export function withVerify(r) {
  if (!r?.verify) return r;
  // A pass without samples is a check that did not run.
  const v = r.verify, passed = v.passed === true && v.samples > 0, note = unreadNote(v);
  const why = v.error ?? (v.passed && !passed ? 'not checked: no sampled block was read' : null);
  const verified = passed ? `markers gone, no partition signatures, ${v.samples} sampled blocks ${v.expect === 'any' ? 'free of the marker' : v.patternOff > 0 ? `free of the marker (${v.patternOff} do not read as ${v.expect}, which a crypto erase allows)` : `read as ${v.expect}`}${v.dataSamples > 0 ? `, old data gone from all ${v.dataSamples} sampled blocks that held data` : ''}${note ? ` (${note})` : ''}` : null;
  return { ...r, verified, mismatches: passed ? 0 : (v.markersLeft + v.signatures.length + v.samplesOff + (v.dataSurvived ?? 0)) || 1, ok: Boolean(r.ok && passed),
    ...(r.ok && !passed ? { error: `the drive reported success but the read-back check failed: ${why ?? `markers left ${v.markersLeft}, signatures ${v.signatures.join(', ') || 'none'}, samples off ${v.samplesOff}${v.dataSurvived > 0 ? `, old data still readable in ${v.dataSurvived} of ${v.dataSamples} data samples` : ''}`}` } : {}) };
}
