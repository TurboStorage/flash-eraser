// Test helper (not shipped): runs the REAL generated executor PowerShell against managed, in-memory
// fakes of the native classes. No fake opens a device; every byte read or written lives in the
// dictionaries below. runPowerShell runs a script from a file in a test-owned temporary folder with
// TEMP and TMP pointed there (Add-Type compile files land there too) and removes the folder after.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Test stand-in for the protected per-run script folders (win-script-file.js): a plain mkdir inside a temp folder the test owns.
export function testScriptOpts(dir) { return { base: dir, top: dir, create: (d) => mkdirSync(d) }; }
// Manifest folders for tests: dir/manifests under top dir (ensureManifestDir checks that the parent of base is under top).
export function testManifestOpts(dir) { return { base: join(dir, 'manifests'), top: dir, create: (d) => mkdirSync(d, { recursive: true }) }; }
// Test helper: the script file path a route loader (win-script-file.js scriptLoader) opens, read from its base64 argument.
export function loaderFile(loader) { const m = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(loader); return m ? Buffer.from(m[1], 'base64').toString('utf8') : null; }

export function runPowerShell(script, { input = '', timeout = 60000, allowFail = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'flash-eraser-ps-'));
  try {
    const file = join(dir, 'fixture.ps1');
    writeFileSync(file, '﻿' + script, 'utf8');
    try { return execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', file], { encoding: 'utf8', timeout, input, env: { ...process.env, TEMP: dir, TMP: dir } }); }
    catch (e) { if (allowFail && typeof e.stdout === 'string') return e.stdout; throw e; }
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

// A test-owned folder for job files; done() removes it.
export function tempJobs() {
  const dir = mkdtempSync(join(tmpdir(), 'flash-eraser-jobs-'));
  return { dir, done: () => rmSync(dir, { recursive: true, force: true }) };
}

// Fakes. Knobs are statics set from PowerShell before the executor code runs.
//   FlashEraserPrep:     LockError (string returned by LockAll), Offline, Calls (ordered log)
//   FlashEraserNvme:     SetLogs("sstat,scdw10;...") queue of Sanitize Status log reads (last repeats),
//                        FailLogs ("2,5": 1-based read numbers that throw), Nn, Cmic, Oacs, Active,
//                        Allocated, AllocatedFails, SanitizeStarted (set by a send that "ran")
//   FlashEraserPassthru: Plan = success | rs3 | rsff | rs2 | rs5 | rs8 | h10 | timeout | throw-open | throw-after
//   FlashEraserScsi:     Plan = unexpected | ok | noop (clean status, nothing erased) | sense5 | timeout | not-issued
//   FlashEraserVerify:   reads return zeros once SanitizeStarted; FailWrites ("2,3": 1-based writes that throw),
//                        FailReadsAfterSend, Writes (count), Reads; Data (blocks hold varied bytes), After = zeros |
//                        garbage | kept (what an erased disk returns outside the marker blocks)
//   FlashEraserSec:      Discovery (hex Level 0 reply), DiscoveryAfterSend (used once a Send happened),
//                        DiscoveryFails (every Security Receive throws)
export const FAKE_CSHARP = String.raw`
using System; using System.Collections.Generic; using System.Linq;
// Managed stand-in for win-manifest.js PINNED_CSHARP (the real pinned read, with the final-path check, is tested in win-manifest.test.js).
// RefuseAs: a test sets it to the refusal the real helper gives when the owner or DACL changed at read time (the race case).
// OpenFolderPinned / CheckOwnerAndPath: no-ops that return a disposable; the real handle checks are tested natively in win-manifest-write.test.js.
public static class FePinned { public static string RefuseAs = null; public static byte[] ReadPinned(string path, long max) { if (RefuseAs != null) throw new System.IO.IOException(RefuseAs); var b = System.IO.File.ReadAllBytes(path); if (b.Length > max) throw new System.IO.IOException("file too large"); return b; }
  public static System.IO.Stream OpenFolderPinned(string path, string testOwnerSid) { return new System.IO.MemoryStream(); }
  public static void CheckOwnerAndPath(string path, string testOwnerSid) { } }
public static class FlashEraserPrep {
  public static string LockError = null; public static bool Offline; public static List<string> Calls = new List<string>();
  public static string LockAll(string[] vols, int tries, params int[] disks) { Calls.Add("lock"); return LockError; }
  // VmWhy: what the look for a virtual PC answers, from its VmFrom-th look on (the first is 1). VmFails: it cannot be read.
  public static string VmWhy = ""; public static int VmFrom, VmLooks; public static bool VmFails;
  public static string VirtualPc(int disk) { VmLooks++; if (VmFails) throw new Exception("fixture access list failure"); return VmLooks >= VmFrom ? VmWhy : ""; }
  public static string VirtualPc(FakeHandle h, int disk) { return VirtualPc(disk); }
  // InUse: another program has the disk open when it is looked at again, offline.
  public static string InUse = null; public static void SoleUse(int disk) { Calls.Add("sole"); if (InUse != null) throw new Exception(InUse); }
  public static void DismountAll() { Calls.Add("dismount"); } public static void UnlockAll() { Calls.Add("unlock"); }
  public static void SetOffline(int disk, bool value) { Calls.Add(value ? "offline" : "online"); Offline = value; }
  // The disk as a held handle reports it. Bad ("serial" | "size" | "unreadable" | "system" | "sysnull") applies once
  // When writes (marker blocks, overwrite passes) have happened.
  public static string DiskSerial = "", Bad = ""; public static long Size; public static int When, AfterReads, SerialReads;
  public static bool Swapped(string what) { return Bad == what && FlashEraserVerify.Writes + FlashEraserOverwrite.Writes >= When && SerialReads >= AfterReads; }
  public static int Live; public static FakeHandle Hold(int disk) { Live++; return new FakeHandle { Kept = true }; }
  public static FakeHandle HoldRead(int disk) { return new FakeHandle(); }
  // Wording: how the descriptor on a handle words the serial number, when not as Get-Disk does.
  public static string Wording = null, LayoutWhy = ""; public static bool LayoutFails;
  public static string LayoutRefusal(FakeHandle h) { if (LayoutFails) throw new Exception("fixture layout failure"); return LayoutWhy; }
  public static string Serial(FakeHandle h) { SerialReads++; if (Swapped("unreadable")) throw new Exception("fixture descriptor failure"); return Swapped("serial") ? "OTHER" : Wording ?? DiskSerial; }
  public static long Length(FakeHandle h) { if (Bad == "nolength") throw new Exception("fixture length failure"); return Swapped("size") ? Size + 4096 : Size; }
}
public static class FlashEraserOverwrite {
  public static int Pass = 1, Passes = 1, Writes; public static long Written; public static string ProgressPath, StopPath; public static bool Stopped;
  public static FakeHandle Held; public static void Hold(int disk) { Held = new FakeHandle(); } public static void Release() { Held = null; }
  public static bool StopNow() { return false; }
  public static void WriteAll(int disk, long size, ulong seed, byte[] pattern) { Writes++; Written = size; }
  public static long Verify(int disk, long offset, long len, ulong seed, byte[] pattern) { return -1; }
}
public sealed class FakeHandle : IDisposable { public bool Kept; public void Dispose() { if (Kept) FlashEraserPrep.Live--; Kept = false; } }
public static class FlashEraserNvme {
  static List<long[]> logs = new List<long[]>() { new long[] { 1, 0 } }; static int next;
  public static byte SelfTestCur, SelfTestPct; public static bool FailSelfTest; // Device Self-test log 06h (not counted in Logs)
  public static int Logs, IdReads; public static int IdFrom = 2; public static bool IdFailSecond; public static string FailLogs = "", Serial2 = null; public static bool SanitizeStarted, AllocatedFails;
  public static uint Nn = 1, Sanicap = 7; public static byte Cmic = 0, Fna = 0, Dlfeat = 0; public static ushort Oacs = 0; public static uint[] Active = { 1 }, Allocated = { 1 };
  public static void SetLogs(string spec) { logs = spec.Split(';').Select(e => e.Split(',').Select(long.Parse).ToArray()).ToList(); next = 0; }
  public static FakeHandle Open(int disk) { return new FakeHandle(); }
  static void List(byte[] b, uint[] ids) { for (int i = 0; i < ids.Length; i++) BitConverter.GetBytes(ids[i]).CopyTo(b, i * 4); }
  public static byte[] Query(FakeHandle h, int prop, int type, int id, int ns, int len) {
    var b = new byte[len];
    if (type == 2 && id == 6) { if (FailSelfTest) throw new Exception("self-test log unavailable"); b[0] = SelfTestCur; b[1] = SelfTestPct; return b; }
    if (type == 2) {
      Logs++; if (FailLogs.Split(',').Contains(Logs.ToString())) throw new Exception("log unavailable");
      var e = logs[Math.Min(next++, logs.Count - 1)]; BitConverter.GetBytes((ushort)e[0]).CopyTo(b, 2); BitConverter.GetBytes((uint)e[1]).CopyTo(b, 4); return b;
    }
    if (id == 1) { IdReads++; if (IdFailSecond && IdReads >= IdFrom) throw new Exception("identify not readable"); System.Text.Encoding.ASCII.GetBytes((!string.IsNullOrEmpty(Serial2) && IdReads >= IdFrom ? Serial2 : "I").PadRight(20)).CopyTo(b, 4); BitConverter.GetBytes(Sanicap).CopyTo(b, 328); b[524] = Fna; BitConverter.GetBytes(Nn).CopyTo(b, 516); b[76] = Cmic; BitConverter.GetBytes(Oacs).CopyTo(b, 256); }
    if (id == 0) b[33] = Dlfeat;
    if (id == 2) List(b, Active);
    if (id == 0x10) { if (AllocatedFails) throw new Exception("CNS 10h refused"); List(b, Allocated); }
    return b;
  }
}
public static class FlashEraserPassthru {
  public static FakeHandle Held; public static void Hold(int disk) { Held = new FakeHandle(); } public static void Release() { Held = null; }
  public static uint Status = 0xFFFFFFFFu, Dw0, ErrorCode; public static int Win32Error, Sends; public static bool IoctlOk, Issued; public static string ErrorInfo = "", Plan = "rs3";
  public static byte[] Send(int disk, byte[] cmd, int dir, byte[] output, int len) {
    Sends++; Status = 0xFFFFFFFFu; Win32Error = 0; IoctlOk = false; Issued = false;
    if (Plan == "throw-open") throw new System.ComponentModel.Win32Exception(5);
    Issued = true;
    if (Plan == "throw-after") throw new Exception("fixture failure after the IOCTL was issued");
    switch (Plan) {
      case "success": IoctlOk = true; Status = 1; FlashEraserNvme.SanitizeStarted = true; break;
      case "rs3": IoctlOk = true; Status = 3; break; case "rsff": IoctlOk = true; Status = 255; break;
      case "rs2": IoctlOk = true; Status = 2; break; case "rs5": IoctlOk = true; Status = 5; break; case "rs8": IoctlOk = true; Status = 8; break;
      case "h10": Win32Error = 317; Status = 0; break; case "timeout": Win32Error = 121; Status = 0; break;
    }
    return new byte[0];
  }
}
// STORAGE_REINITIALIZE_MEDIA send (win-erase.js REINIT_CSHARP): records the 16 bytes it was given.
public static class FlashEraserReinit {
  public static FakeHandle Held; public static void Hold(int disk) { Held = new FakeHandle(); } public static void Release() { Held = null; }
  public static int Sends; public static bool Issued, IoctlOk; public static int Win32Error; public static string LastBuf = "", Plan = "ok";
  public static void Send(int disk, byte[] inputBuf) {
    Sends++; Issued = false; IoctlOk = false; Win32Error = 0; LastBuf = BitConverter.ToString(inputBuf).Replace("-", "");
    if (Plan == "throw-open") throw new System.ComponentModel.Win32Exception(5);
    Issued = true;
    if (Plan == "ok") { IoctlOk = true; FlashEraserNvme.SanitizeStarted = true; }
    else if (Plan == "timeout") { Win32Error = 121; }
  }
}
public static class FlashEraserScsi {
  public static FakeHandle Held; public static void Hold(int disk) { Held = new FakeHandle(); } public static void Release() { Held = null; }
  public static string Sense = "", Plan = "unexpected"; public static byte ScsiStatus; public static bool Issued, IoctlOk; public static int Win32Error, SenseKey = -1, Asc = -1, Ascq = -1, Calls;
  public static void NoData(int d, byte[] c, uint t) {
    Calls++; Issued = false; IoctlOk = false; ScsiStatus = 0; SenseKey = -1;
    if (Plan == "unexpected") throw new Exception("unexpected SCSI call");
    if (Plan == "not-issued") throw new System.ComponentModel.Win32Exception(2);
    Issued = true;
    if (Plan == "ok") { IoctlOk = true; FlashEraserNvme.SanitizeStarted = true; }
    else if (Plan == "noop") { IoctlOk = true; }
    else if (Plan == "sense5") { IoctlOk = true; ScsiStatus = 2; SenseKey = 5; Asc = 0x24; Ascq = 0; Sense = "70000500000000000000000024"; }
    else if (Plan == "timeout") { Win32Error = 121; }
  }
}
public static class FlashEraserVerify {
  static Dictionary<long,byte[]> data = new Dictionary<long,byte[]>();
  public static int Writes, Reads, HeldWrites; public static FakeHandle Held; public static void Hold(int disk) { Held = new FakeHandle(); } public static void Release() { Held = null; }
  public static string FailWrites = ""; public static bool FailReadsAfterSend, Data; public static string After = "zeros";
  static byte[] Varied(long o, int n, int salt) { var b = new byte[n]; new Random((int)(o / 4096) * 7 + salt).NextBytes(b); return b; }
  public static List<long> WriteLog = new List<long>();
  static bool Erased() { return FlashEraserNvme.SanitizeStarted; }
  public static byte[] Read(int d, long o, int n) {
    Reads++;
    if (FailReadsAfterSend && (FlashEraserPassthru.Sends > 0 || FlashEraserScsi.Calls > 0)) throw new Exception("read aborted");
    if (Erased()) { if (After == "garbage" && o != 0) return Varied(o, n, 2); if (After == "kept" && o != 0 && !WriteLog.Contains(o)) return Varied(o, n, 1); return new byte[n]; }
    if (Data && !data.ContainsKey(o)) return Varied(o, n, 1);
    if (!data.ContainsKey(o)) { var b = new byte[n]; for (int i = 0; i < n; i++) b[i] = (byte)(o / 1048576); data[o] = b; }
    var r = new byte[n]; Array.Copy(data[o], r, Math.Min(n, data[o].Length)); return r;
  }
  public static void Write(int d, long o, byte[] b) { Writes++; if (Held != null) HeldWrites++; WriteLog.Add(o); if (FailWrites.Split(',').Contains(Writes.ToString())) throw new Exception("fixture write failure"); data[o] = (byte[])b.Clone(); }
  public static void Seed(long o, byte[] b) { data[o] = (byte[])b.Clone(); }
  public static byte[] Marker(string n, long o) { var b = new byte[4096]; for (int i = 0; i < b.Length; i++) b[i] = 254; return b; }
  public static bool Same(byte[] a, byte[] b) { return a.SequenceEqual(b); }
  public static int Fill(byte[] b, byte v) { return b.Count(x => x != v); }
  public static bool Contains(byte[] b, byte[] p) { return false; }
}
public static class FlashEraserSec {
  public static FakeHandle Held = new FakeHandle(); public static string DiscoveryAfterWrites = null;
  public static string Discovery = "", DiscoveryAfterSend = null; public static bool DiscoveryFails; public static int Sends; public static List<string> Ops = new List<string>();
  public static void Open(int disk) { Ops.Add("open"); FlashEraserPrep.Calls.Add("sec-open"); } public static void Close() { Ops.Add("close"); FlashEraserPrep.Calls.Add("sec-close"); }
  static byte[] Hex(string s) { var b = new byte[2048]; for (int i = 0; i * 2 < s.Length && i < 2048; i++) b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16); return b; }
  public static byte[] Xfer(bool output, int comId, byte[] data, int len) {
    if (output) { Sends++; Ops.Add("send"); return new byte[0]; }
    Ops.Add("recv" + comId);
    if (DiscoveryFails) throw new Exception("fixture Security Receive failure");
    return Hex(Sends > 0 && DiscoveryAfterSend != null ? DiscoveryAfterSend : FlashEraserVerify.Writes >= 3 && DiscoveryAfterWrites != null ? DiscoveryAfterWrites : Discovery);
  }
}`;

// Level 0 Discovery reply with one Locking feature (code 0002h, byte 0 = flags) after the 48-byte header.
export function discoveryHex(lockingByte) {
  const b = Buffer.alloc(48 + 16); b.writeUInt32BE(b.length - 4, 0); b.writeUInt16BE(0x0002, 48); b[50] = 0x10; b[51] = 12; b[52] = lockingByte;
  return b.toString('hex');
}

// Get-Disk for the fixtures: the serial and the system flags the checks before a send read.
export const fakeDiskPs = () => `function Get-Disk { param($Number) [pscustomobject]@{ Number = $(if ($null -ne $Number) { $Number } else { 3 }); IsOffline = [FlashEraserPrep]::Offline; SerialNumber = [FlashEraserPrep]::DiskSerial; UniqueId = ''
  IsSystem = $(if ([FlashEraserPrep]::Swapped('sysnull')) { $null } else { [FlashEraserPrep]::Swapped('system') }); IsBoot = $false } }`;

// Strips the native Add-Type blocks, replaces the identity and refusal block (Get-Disk, CIM) with fixed
// values, and puts the fakes and a fake Get-Disk/Start-Sleep in front. `start` is the text that opens the
// identity block in the script; it is replaced up to (not including) "  $o.volumes = $vols;".
export function fixtureScript(script, { start, setup = '', after = '', size = '16MB', timeLimit = null, winPE = true, pollGrace = 1 } = {}) {
  script = script.replace(/Add-Type -TypeDefinition @'\r?\n[\s\S]*?\r?\n'@/g, '');
  const begin = script.indexOf(start), end = script.indexOf('  $o.volumes = $vols;', begin);
  assert.ok(begin >= 0 && end > begin, 'identity block found');
  const gate = script.slice(begin, end).split('\n').find((l) => l.includes('Control\\MiniNT')) ?? ''; // the WinPE gate is kept: it runs with winPE below
  script = script.slice(0, begin) + `${start.split('\n')[0]}\n${gate}\n  $d = [pscustomobject]@{ BusType = 'NVMe'; Size = [long]${size}; LogicalSectorSize = 512; IsOffline = [FlashEraserPrep]::Offline }; $want = 'fixture'; $vols = @(); $norm = { param($s) ([string]$s) -replace '[\\s._]', '' }\n` + script.slice(end);
  if (timeLimit != null) { assert.ok(script.includes('$o.timeLimitSeconds = $limit')); script = script.replace('$o.timeLimitSeconds = $limit', `$o.timeLimitSeconds = ${timeLimit}`); }
  script = script.replace("Test-Path -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\MiniNT'", `$${winPE}`).replace(/\$pollGraceSeconds = \d+/, `$pollGraceSeconds = ${pollGrace}`);
  assert.doesNotMatch(script, /Add-Type|DllImport|kernel32/i, 'native device code must be removed before executing a fixture');
  // The confirmed serial the script carries for its checks before a send.
  const confirmed = /\$gw = \[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([A-Za-z0-9+/=]*)'\)\)/.exec(script)?.[1] ?? '';
  return `Add-Type -TypeDefinition @'\n${FAKE_CSHARP}\n'@
[FlashEraserPrep]::DiskSerial = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${confirmed}')); [FlashEraserPrep]::Size = [long]${size}
${fakeDiskPs()}
function Start-Sleep { param([int]$Seconds, [int]$Milliseconds) [Threading.Thread]::Sleep(10) }
${setup}
${script}
${after}`;
}

// Counters printed after the executor's own JSON line.
export const COUNTERS_PS = `[Console]::Out.Flush(); [ordered]@{ sends = [FlashEraserPassthru]::Sends; scsiCalls = [FlashEraserScsi]::Calls; writes = [FlashEraserVerify]::Writes; writeLog = @([FlashEraserVerify]::WriteLog); reads = [FlashEraserVerify]::Reads; logs = [FlashEraserNvme]::Logs; prep = @([FlashEraserPrep]::Calls); sec = @([FlashEraserSec]::Ops); reinit = [FlashEraserReinit]::Sends; reinitBuf = [FlashEraserReinit]::LastBuf; passes = [FlashEraserOverwrite]::Writes; heldWrites = [FlashEraserVerify]::HeldWrites } | ConvertTo-Json -Compress`;

// Parses "executor JSON line, counters JSON line" output.
export function parseTwo(out) {
  const lines = out.trim().split(/\r?\n/).filter((l) => l.trim().startsWith('{'));
  assert.ok(lines.length >= 2, `expected two JSON lines, got: ${out}`);
  return { result: JSON.parse(lines.at(-2)), counters: JSON.parse(lines.at(-1)) };
}

// Fixture stand-ins for the manifest folder check (win-manifest.js MANIFEST_FOLDER_PS): an administrator-owned,
// non-reparse folder whose only non-admin grant is read for Authenticated Users (the production descriptor).
// Refusal tests redefine Get-Acl / Get-Item after this (later definitions win).
export const ADMIN_ACL_FIXTURE_PS = `function Get-Item { param($LiteralPath, [switch]$Force) [pscustomobject]@{ Attributes = 0 } }
function Get-Acl { param($LiteralPath) [pscustomobject]@{ Owner = 'BUILTIN\\Administrators'; Access = @([pscustomobject]@{ IdentityReference = 'NT AUTHORITY\\Authenticated Users'; AccessControlType = 'Allow'; FileSystemRights = 0x120089 }) } }`;
