// Windows transport for TCG sessions, plus the Revert erase runner. Administrator; not run on a real drive (experimental.js).
// One PowerShell helper process per run:
//   start: re-read the disk (win-prep.js identity, duplicate identity and refusals); Identify Controller
//          (serial must match; CMIC bit 1 refuses; NN > 1 needs one active namespace and, with
//          Namespace Management, an equal allocated list: a Revert acts on the whole drive, Opal 2.30
//          5.1.2.2, and only this disk is offline); Level 0 Discovery (Locking feature byte 0 kept raw
//          as lockingBefore; refused unless it says Locking is enabled, C2); lock every volume, dismount, take the disk offline (Persist = FALSE); save
//          the 3 marker blocks to data\jobs\<job>.markers.json, then write and read back markers; reply
//          {"ready":true,...}. A start failure after markers were written restores them first and
//          brings the disk online only if they read back; the reply says what happened.
//   then:  one JSON request per stdin line, one JSON reply per stdout line:
//          {"op":"send","comId":N,"data":"<b64>"} -> SCSI SECURITY PROTOCOL OUT, protocol 01h
//          {"op":"recv","comId":N,"len":2048}     -> SECURITY PROTOCOL IN, protocol 01h
//          {"op":"check"}                         -> read-back of markers, signatures, samples (reads only)
//          {"op":"discovery"}                     -> Level 0 Discovery Locking byte (reads only)
//          {"op":"verify-unchanged"}              -> markers intact and Locking byte equal to lockingBefore
//          {"op":"restore"}                       -> write the saved blocks back; only after verify-unchanged
//                                                    passed in this process
//          {"op":"end","online":true}            -> unlock, bring the disk online if asked, exit. If stdin
//                                                    closes without "end", the disk stays offline.
//   CDB: B5h/A2h, protocol, ComID big-endian in bytes 2-3, INC_512 = 0, byte length in 6-9
//   (sedutil windows/DtaDiskNVMe.cpp). Timeout 60 s per transfer (sedutil uses 2 s; a Revert that
//   erases can take longer to answer, and we poll anyway).
// The session itself (tokens, PSID handling) stays in tcg-session.js / tcg-erase.js. The PSID is
// passed only inside the StartSession bytes on the helper's stdin and is never logged. The runner
// records the transport's sends and receives (recordingTransport tags the Revert frame by its bytes)
// and classifies the Revert itself (classifyRevert):
// not-sent (no Revert byte left the host), rejected (a well-formed Revert status other than SUCCESS;
// "refused" only once verify-unchanged passed), sent (status SUCCESS), unknown (the send failed, no
// answer, a malformed answer, or the TPer ended the session instead of answering).

import { commandError } from './win-live.js';
import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { windowsPowershellPath } from '../drives/devices.js';
import { PREP_CSHARP, identityPs, refusalPs, heldDiskPs, bindDiskPs, SERIAL_RE } from './win-prep.js';
import { workMarkPs } from './win-erase-mutex.js';
import { NVME_QUERY_CSHARP } from '../drives/nvme-query.js';
import { tcgRevert, secretFreeEnv, isRevertFrame } from '../tcg/tcg-erase.js';
import { unframe, methodResult } from '../tcg/tcg-session.js';
import { randomUUID } from 'node:crypto';
import { VERIFY_CSHARP, selfTestGatePs, markPs, checkPs, restoreMarkersPs, nothingChangedPs, withVerify } from './win-verify.js';
import { leanCs, compactCs, assertCommandLine, namespaceScopePs, notSentBeforeStart, sendGuardPs, holdVerifyPs } from './win-erase.js';
import { dataDir, dataPath } from '../server/app-data.js';
import { ensureManifestDir, removeManifestDir, discardSavedBlocks } from './win-manifest.js';
import { writeScriptFile, removeScriptFile, scriptLaunchArgs } from './win-script-file.js';
import { toolCommand } from '../server/tool-command.js';

export const SEC_CSHARP = String.raw`
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class FlashEraserSec {
  [StructLayout(LayoutKind.Sequential)]
  public struct SPT { public ushort Length; public byte ScsiStatus, PathId, TargetId, Lun, CdbLength, SenseInfoLength, DataIn;
    public uint DataTransferLength, TimeOutValue; public UIntPtr DataBufferOffset; public uint SenseInfoOffset;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst=16)] public byte[] Cdb; }
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool DeviceIoControl(SafeFileHandle h, uint c, IntPtr i, int il, IntPtr o, int ol, out int r, IntPtr ov);
  static SafeFileHandle H;
  public static void Open(int disk) { H = CreateFileW("\\\\.\\PhysicalDrive" + disk, 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero); if (H.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error()); }
  public static void Close() { if (H != null) H.Dispose(); }
  public static SafeFileHandle Held { get { return H; } }
  public static byte[] Xfer(bool output, int comId, byte[] data, int len) {
    int length = output ? data.Length : len;
    byte[] cdb = new byte[12]; cdb[0] = (byte)(output ? 0xB5 : 0xA2); cdb[1] = 0x01; cdb[2] = (byte)(comId >> 8); cdb[3] = (byte)comId;
    cdb[6] = (byte)(length >> 24); cdb[7] = (byte)(length >> 16); cdb[8] = (byte)(length >> 8); cdb[9] = (byte)length;
    int sz = Marshal.SizeOf(typeof(SPT)), so = sz, dof = (sz + 32 + 7) & ~7, total = dof + length;
    SPT s = new SPT(); s.Length = (ushort)sz; s.CdbLength = 12; s.SenseInfoLength = 32; s.DataIn = (byte)(output ? 0 : 1);
    s.DataTransferLength = (uint)length; s.TimeOutValue = 60; s.DataBufferOffset = new UIntPtr((uint)dof); s.SenseInfoOffset = (uint)so; s.Cdb = new byte[16]; Array.Copy(cdb, s.Cdb, 12);
    IntPtr p = Marshal.AllocHGlobal(total);
    try {
      for (int i = 0; i < total; i++) Marshal.WriteByte(p, i, 0);
      Marshal.StructureToPtr(s, p, false);
      if (output) Marshal.Copy(data, 0, new IntPtr(p.ToInt64() + dof), length);
      int r; if (!DeviceIoControl(H, 0x4D004, p, total, p, total, out r, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
      SPT x = (SPT)Marshal.PtrToStructure(p, typeof(SPT));
      if (x.ScsiStatus != 0) { byte[] sense = new byte[32]; Marshal.Copy(new IntPtr(p.ToInt64() + so), sense, 0, 32); throw new Exception("SCSI status 0x" + x.ScsiStatus.ToString("x2") + " sense " + BitConverter.ToString(sense).Replace("-", "")); }
      if (output) return new byte[0];
      byte[] o = new byte[length]; Marshal.Copy(new IntPtr(p.ToInt64() + dof), o, 0, length); return o;
    } finally { Marshal.FreeHGlobal(p); }
  }
}`;
const CSHARP = SEC_CSHARP;

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');

// PowerShell: Level 0 Discovery (Security Receive, protocol 01h, ComID 0001h) through FlashEraserSec, and
// the Locking feature (0002h) byte 0 kept raw: bit 1 LockingEnabled, bit 2 Locked (Opal 2.30 3.1.1.3;
// same decoding as tcg.js). Bounds-checked; stops at a zero feature code (a drive that pads with zeros).
// raw is $null when there is no Locking feature.
export const LOCKING_PS = `function Get-Locking {
  $b = [FlashEraserSec]::Xfer($false, 1, $null, 2048)
  $len = ([long]$b[0] -shl 24) -bor ([long]$b[1] -shl 16) -bor ([long]$b[2] -shl 8) -bor [long]$b[3]
  $end = [long][Math]::Min([long]$b.Length, $len + 4); $i = 48
  while ($i + 4 -le $end) {
    $code = ([int]$b[$i] -shl 8) -bor [int]$b[$i + 1]; $fl = [int]$b[$i + 3]
    if ($code -eq 0) { break }
    if ($code -eq 2 -and $i + 4 -lt $end) { $raw = [int]$b[$i + 4]; return [ordered]@{ raw = $raw; lockingEnabled = [bool]($raw -band 2); locked = [bool]($raw -band 4) } }
    $i += 4 + $fl
  }
  [ordered]@{ raw = $null; lockingEnabled = $null; locked = $null }
}`;

// Transient transport for an anonymous read-only Get. No volume, marker or disk-state changes.
export function windowsTcgReadTransport(diskNumber, execute = promisify(execFile)) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  const call = async (output, comId, data, length) => {
    if (!Number.isInteger(comId) || comId < 0 || comId > 0xffff) throw new RangeError('comId');
    if (output && (!Buffer.isBuffer(data) || data.length > 4096)) throw new RangeError('payload');
    if (!output && length !== 2048) throw new RangeError('length');
    const payload = output ? data.toString('base64') : '';
    const script = `$ErrorActionPreference='Stop'\nAdd-Type -TypeDefinition @'\n${CSHARP}\n'@\n[FlashEraserSec]::Open(${diskNumber})\ntry { $r = [FlashEraserSec]::Xfer($${output}, ${comId}, [Convert]::FromBase64String('${payload}'), ${output ? 0 : length}); [Console]::Out.WriteLine([Convert]::ToBase64String($r)) } finally { [FlashEraserSec]::Close() }`;
    const { stdout } = await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], { timeout: 30000, windowsHide: true, maxBuffer: 1024 * 1024, env: secretFreeEnv() });
    return Buffer.from(String(stdout).trim(), 'base64');
  };
  return { send: async (comId, data) => { await call(true, comId, data, 0); }, recv: (comId) => call(false, comId, null, 2048) };
}

export function windowsTcgHelperScript(diskNumber, diskSerial, nonce = 'verify-nonce-0000', { identifySerial, backupPath = path.join(dataPath('jobs'), `${nonce}.markers.json`), method = 'tcg-revert', manifestPath = null, expected = null } = {}) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  for (const s of [diskSerial, identifySerial]) if (typeof s !== 'string' || !SERIAL_RE.test(s)) throw new RangeError('serial');
  return `$ErrorActionPreference='Stop'
${workMarkPs(diskNumber)}
Add-Type -TypeDefinition @'
${leanCs(PREP_CSHARP)}
'@
Add-Type -TypeDefinition @'
${leanCs(NVME_QUERY_CSHARP)}
'@
Add-Type -TypeDefinition @'
${leanCs(CSHARP)}
'@
Add-Type -TypeDefinition @'
${leanCs(VERIFY_CSHARP)}
'@
function Reply($r) { [Console]::Out.WriteLine(($r | ConvertTo-Json -Compress -Depth 6)); [Console]::Out.Flush() }
function Get-Msg($er) { $x = $er.Exception.InnerException.Message; if (-not $x) { $x = $er.Exception.Message }; $x }
${LOCKING_PS}
# The drive on the handle $th is still the confirmed one (serial, size, system disk, Identify serial).
function Assert-Disk {
${compactCs(heldDiskPs(diskNumber, diskSerial))}
}
function Assert-Confirmed {
${compactCs(sendGuardPs(diskNumber, diskSerial, { held: true, disk: '  Assert-Disk' }))}
}
$o = [ordered]@{ steps = @(); commandState = 'not-sent'; markersWritten = $false; markersRestored = $false }; $offline = $false; $mayRestore = $false
try {
${identityPs(diskNumber, b64(diskSerial), { expected })}
${refusalPs(diskNumber)}
  $o.volumes = $vols; $o.steps += 'disk re-read and checks passed'
${compactCs(bindDiskPs(diskNumber, diskSerial))}
${selfTestGatePs(diskNumber)}
  $h = [FlashEraserNvme]::Open(${diskNumber})
  try {
    $id = $null; foreach ($prop in 49, 50) { try { $id = [FlashEraserNvme]::Query($h, $prop, 1, 1, 0, 4096); break } catch { } }
    if (-not $id) { throw 'refusing: Identify Controller not read' }
    $o.identifySerial = [Text.Encoding]::ASCII.GetString($id, 4, 20).Trim()
    $wantId = (& $norm ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(identifySerial)}')))).ToUpperInvariant()
    if ((& $norm $o.identifySerial).ToUpperInvariant() -ne $wantId) { throw "identity mismatch: Identify reports serial '$($o.identifySerial)'" }
${namespaceScopePs('TCG Revert')}
  } finally { $h.Dispose() }
  # The Security handle is open only for this read, then again after the markers (as before): no drive
  # handle of ours stays open across lock, dismount, offline and the marker writes.
  try { [FlashEraserSec]::Open(${diskNumber}); try { $o.lockingBefore = Get-Locking } finally { [FlashEraserSec]::Close() } } catch { throw "refusing: Level 0 Discovery not read ($(Get-Msg $_))" }
  if ($null -eq $o.lockingBefore.raw) { throw 'refusing: Level 0 Discovery has no Locking feature' }
  # C2 where the Revert is sent: Locking enabled in this read, else a Revert removes no user data (Opal 2.30 5.1.2.2).
  if ($o.lockingBefore.lockingEnabled -ne $true) { throw "refusing: Locking is not enabled (Locking feature byte $($o.lockingBefore.raw)); a Revert removes no user data on this drive" }
  $err = [FlashEraserPrep]::LockAll([string[]]$vols, 20, ${diskNumber})
  if ($err) { throw "lock failed: $err" }
  [FlashEraserPrep]::DismountAll()
  [FlashEraserPrep]::SetOffline(${diskNumber}, $true); $offline = $true; [FlashEraserPrep]::SoleUse(${diskNumber})
  $size = [long]$d.Size
${markPs(diskNumber, nonce, backupPath, { method, manifestPath, guard: holdVerifyPs(diskNumber, '  Assert-Confirmed') })}
  [FlashEraserSec]::Open(${diskNumber})
  # The handle the Revert goes out on: the drive on it must still be the one that was checked above.
  $th = [FlashEraserSec]::Held; Assert-Confirmed
  try { $held = Get-Locking } catch { throw "refusing: Level 0 Discovery not read on the open handle ($(Get-Msg $_))" }
  if ($null -eq $held.raw -or $held.raw -ne $o.lockingBefore.raw) { throw "refusing: Level 0 Discovery changed (Locking feature byte $($o.lockingBefore.raw) before, $($held.raw) now)" }
  Reply ([ordered]@{ ready = $true; volumes = @($vols).Count; savedBlocks = $o.savedBlocks; markersWritten = $o.markersWritten; lockingBefore = $o.lockingBefore })
} catch {
  $startError = Get-Msg $_
  if ($o.identityChanged) { $o.restoreError = 'not attempted: identity changed' }
  elseif ($offline -and $o.markersWritten) {
    try {
${compactCs(restoreMarkersPs(diskNumber, nonce, '    Assert-Disk'))}
    } catch { $o.restoreError = $_.Exception.Message }
  }
  [FlashEraserSec]::Close(); [FlashEraserPrep]::UnlockAll()
  if ($offline -and -not $o.identityChanged -and (-not $o.markersWritten -or $o.markersRestored)) { try { [FlashEraserPrep]::SetOffline(${diskNumber}, $false); $offline = $false } catch { $o.onlineError = $_.Exception.Message } }
  Reply ([ordered]@{ ready = $false; error = $startError; commandState = 'not-sent'; markersWritten = $o.markersWritten; markersRestored = $o.markersRestored; savedBlocks = $o.savedBlocks; restoreError = $o.restoreError; lockingBefore = $o.lockingBefore; nowOffline = $offline })
  exit 1
}
$online = $false
$selfTestRead = $false
while ($true) {
  $line = [Console]::In.ReadLine(); if ($null -eq $line) { break }
  try {
    $q = $line | ConvertFrom-Json
    if ($q.op -eq 'send') {
      $why = $null
      try {
        $th = [FlashEraserSec]::Held; Assert-Confirmed
        # Once, before the first command of the session.
        if (-not $selfTestRead) {
${compactCs(selfTestGatePs(diskNumber, 'nothing was sent'))}
          $selfTestRead = $true
        }
      } catch { $why = Get-Msg $_ }
      if ($why) { Reply @{ ok = $false; notSent = $true; error = $why } }
      else { [void][FlashEraserSec]::Xfer($true, [int]$q.comId, [Convert]::FromBase64String($q.data), 0); Reply @{ ok = $true } }
    }
    elseif ($q.op -eq 'recv') { Reply @{ ok = $true; data = [Convert]::ToBase64String([FlashEraserSec]::Xfer($false, [int]$q.comId, $null, [int]$q.len)) } }
    elseif ($q.op -eq 'check') {
${compactCs(checkPs(diskNumber, nonce, 'any'))}
      Reply @{ ok = $true; verify = $o.verify }
    }
    elseif ($q.op -eq 'discovery') { Reply @{ ok = $true; locking = (Get-Locking) } }
    elseif ($q.op -eq 'verify-unchanged') {
${compactCs(nothingChangedPs(diskNumber, nonce, { logCheck: false }))}
      $la = $null; try { $la = Get-Locking } catch { $nc.reasons += "Level 0 Discovery not read: $(Get-Msg $_)" }
      if ($o.identityChanged) { $nc.reasons += 'the disk identity changed' }
      if ($la -and ($null -eq $la.raw -or $la.raw -ne $o.lockingBefore.raw)) { $nc.reasons += "Locking feature byte changed: $($o.lockingBefore.raw) before, $($la.raw) now" }
      $mayRestore = ($nc.reasons.Count -eq 0)
      Reply ([ordered]@{ ok = $true; unchanged = $mayRestore; reasons = @($nc.reasons); markers = $nc.markers; lockingAfter = $la })
    }
    elseif ($q.op -eq 'restore') {
      if (-not $mayRestore) { Reply @{ ok = $false; error = 'restore refused: the drive was not shown unchanged in this run' } }
      else {
${compactCs(restoreMarkersPs(diskNumber, nonce, '    Assert-Disk'))}
        Reply @{ ok = $true; markersRestored = $o.markersRestored }
      }
    }
    elseif ($q.op -eq 'end') { $online = [bool]$q.online; break }
    else { Reply @{ ok = $false; error = 'unknown op' } }
  } catch { Reply @{ ok = $false; error = (Get-Msg $_) } }
}
[FlashEraserSec]::Close(); [FlashEraserPrep]::UnlockAll()
if ($offline -and $online -and -not $o.identityChanged) { try { [FlashEraserPrep]::SetOffline(${diskNumber}, $false); $offline = $false } catch { } }
Reply @{ ended = $true; nowOffline = $offline }`;
}

// Starts the helper and returns { ready, send, recv, check, discovery, verifyUnchanged, restore, end }.
// A start failure throws an Error with .startReply (the helper's ready:false reply) or .noReply.
// The helper is written to a protected script file and started through the fixed loader (win-script-file.js): with the
// restore manifest it is longer than the command line allows. The file is removed when the helper exits (or fails to start).
export async function windowsTcgTransport(diskNumber, diskSerial, { spawnFn = spawn, identifySerial, nonce = randomUUID(), backupPath, manifestPath = null, scriptOpts, expected = null } = {}) {
  const script = windowsTcgHelperScript(diskNumber, diskSerial, nonce, { identifySerial, backupPath, manifestPath, expected });
  const written = writeScriptFile(script, scriptOpts);
  let child;
  try { child = spawnFn(windowsPowershellPath(), scriptLaunchArgs(written), { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env: secretFreeEnv() }); }
  catch (e) { removeScriptFile(written); throw e; }
  child.on?.('exit', () => removeScriptFile(written)); child.on?.('error', () => removeScriptFile(written));
  const waiting = []; let buf = '', exited = false;
  const gone = () => { exited = true; while (waiting.length) waiting.shift()({ ok: false, exited: true, error: 'helper exited' }); };
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (c) => { buf += c; let i; while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1); if (!line.startsWith('{')) continue; let r; try { r = JSON.parse(line); } catch { continue; } if (waiting.length) waiting.shift()(r); } });
  child.stdin?.on?.('error', () => {});
  child.on('exit', gone); child.on('error', gone);
  const next = () => new Promise((res) => { if (exited) res({ ok: false, exited: true, error: 'helper exited' }); else waiting.push(res); });
  const ask = async (q) => { const p = next(); if (!exited) child.stdin.write(JSON.stringify(q) + '\n'); const r = await p; if (!r.ok) throw Object.assign(new Error(r.error), r.notSent === true ? { notSent: true } : {}); return r; };
  const hello = await next();
  if (hello.exited) throw Object.assign(new Error('the helper stopped before it was ready'), { noReply: true });
  if (!hello.ready) throw Object.assign(new Error(hello.error || 'helper did not start'), { startReply: hello });
  return {
    ready: hello,
    send: async (comId, data) => { await ask({ op: 'send', comId, data: data.toString('base64') }); },
    recv: async (comId) => Buffer.from((await ask({ op: 'recv', comId, len: 2048 })).data, 'base64'),
    check: async () => (await ask({ op: 'check' })).verify,
    discovery: async () => (await ask({ op: 'discovery' })).locking,
    verifyUnchanged: async () => ask({ op: 'verify-unchanged' }),
    restore: async () => ask({ op: 'restore' }),
    end: async (online = true) => { const p = next(); if (!exited) child.stdin.write(JSON.stringify({ op: 'end', online }) + '\n'); return p; },
  };
}

// Wraps a TCG transport and records every send and receive into events (shared with linux-tcg.js).
// A send is tagged revert: true when its frame is the Revert(Admin SP) (tcg-erase.js isRevertFrame);
// the send bytes themselves are not kept (a StartSession carries the PSID or MSID).
export function recordingTransport(t, events) {
  return {
    send: async (c, d) => { const ev = { kind: 'send', revert: isRevertFrame(d) }; events.push(ev); try { await t.send(c, d); } catch (e) { ev.error = e?.message ?? String(e); if (e?.notSent === true) ev.notSent = true; throw e; } },
    recv: async (c) => { const b = await t.recv(c); events.push({ kind: 'recv', buf: b }); return b; },
  };
}

// Classifies the Revert from what the transport recorded, without touching
// the session code. The Revert is the last send tagged revert (its frame bytes, never its position:
// An EndSession sent after a refusal is a later untagged send); its answer is the first
// payload received after it and before the next send. No tagged send once the flow got as far as the
// Revert is unknown, never refused.
export function classifyRevert({ flowError = null, events = [] } = {}) {
  if (flowError && flowError.revertSent !== true) return { state: 'not-sent', cause: flowError.message };
  const at = events.findLastIndex((e) => e.kind === 'send' && e.revert === true), send = events[at];
  if (!send) return { state: 'unknown', cause: `the Revert send was not recorded${flowError ? ` (${flowError.message})` : ''}` };
  if (send.notSent) return { state: 'not-sent', cause: send.error };
  if (send.error) return { state: 'unknown', cause: `the Revert send failed (${send.error})` };
  let payload = null;
  for (const e of events.slice(at + 1)) { if (e.kind === 'send') break; if (e.kind !== 'recv') continue; const u = unframe(e.buf); if (u.payload) { payload = u.payload; break; } }
  if (!payload) return { state: 'unknown', cause: flowError ? `no Revert answer (${flowError.message})` : 'no Revert answer recorded' };
  let res; try { res = methodResult(payload); } catch (e) { res = { error: e.message }; }
  if (res.closed) return { state: 'unknown', closed: true, cause: 'the drive ended the session instead of answering the Revert' };
  if (res.error) return { state: 'unknown', cause: `malformed Revert answer (${res.error})` };
  if (res.status === 0) return flowError ? { state: 'unknown', cause: flowError.message } : { state: 'sent', tcgStatus: 0, tcgStatusName: res.statusName };
  return { state: 'rejected', tcgStatus: res.status, tcgStatusName: res.statusName };
}

const PSID_HINT = ' If the PSID was mistyped, check the label; drives limit PSID tries until a power cycle.';
export function revertText(r) {
  const err = r.error ?? 'refused';
  const notRestored = `Three 4 KiB test blocks (at 1 MiB, the middle and 1 MiB before the end) were overwritten and could NOT be restored${r.restoreError ? ` (${r.restoreError})` : ''}; the first one can be the start of partition 1. Saved originals: ${r.savedBlocks ?? 'unavailable'}. The disk was left offline.`;
  if (r.commandState === 'sent') return r.result ?? 'Revert completed (status SUCCESS)';
  if (r.commandState === 'unknown') return `Revert state UNKNOWN: ${err}. The drive may have erased itself or may not. Nothing more was written and the disk was left offline. Run: ${toolCommand('erase-win.mjs')} --disk ${r.disk} --status, then --restore-markers ${r.jobId ?? '<job>'} if it shows nothing changed.`;
  if (r.commandState === 'refused') return `The drive refused the Revert (${r.tcgStatusName ?? err}) and the test blocks still read back unchanged; ${r.markersRestored ? 'they were written back and read back.' : `but writing them back failed. ${notRestored}`}`;
  // One try-limit hint: tcg-erase.js already puts a status-specific one (NOT_AUTHORIZED, AUTHORITY_LOCKED_OUT)
  // in the StartSession error; this general one is only for a PSID refusal that does not carry it.
  const hint = r.psidRefused && !/power cycle/i.test(err) ? PSID_HINT : '';
  if (r.markersWritten === false) return `Revert not sent (${err}). Nothing was written to the drive.${hint}`;
  if (r.markersWritten == null) return `Revert not sent (${err}). Whether test blocks were written was not recorded; see ${r.savedBlocks ?? 'data\\jobs'}.${hint}`;
  if (r.markersRestored) return `Revert not sent (${err}). Three 4 KiB test blocks were written before the attempt and have been written back and read back; the drive holds its original data.${hint}`;
  return `Revert not sent (${err}). ${notRestored}${hint}`;
}

const tcgSteps = (flow) => [
  'Re-read the disk: serial, system/boot/page file, cluster, pool, duplicate identity',
  'Read Identify Controller (serial, CMIC, namespaces: active and allocated) and Level 0 Discovery (Locking feature; refused unless Locking is enabled)',
  'Lock every volume (all or nothing), dismount, take the disk offline until reboot',
  'Save the 3 blocks at 1 MiB, the middle and 1 MiB before the end to data\\jobs\\<job>.markers.json, then write marker blocks there and read them back',
  flow === 'psid' ? 'StartSession(Admin SP, PSID)' : 'read MSID, StartSession(Admin SP, SID with MSID)',
  'Revert(Admin SP)',
  'Revert completed: read back markers, signatures and samples; read Level 0 Discovery again',
  'Revert not sent, or refused with nothing changed (markers intact, Locking feature unchanged; a refused Revert then gets EndSession in its session): write the 3 saved blocks back and read them back',
  'Unlock; bring the disk online (left offline if the Revert state is unknown or the test blocks were not restored)',
];

export async function runWindowsTcgRevert(diskNumber, { diskSerial, identifySerial, comId, flow, psid = null }, { dryRun = true, transportFn = windowsTcgTransport, backupId = randomUUID(), jobsDir = null, manifestOpts = {}, scriptOpts, expected = null } = {}) {
  const method = `tcg-${flow}-revert`;
  if (dryRun) return { dryRun: true, disk: diskNumber, method, comId, steps: tcgSteps(flow) };
  // Errors before the helper starts are a not-sent result, never a throw (win-erase.js notSentBeforeStart):
  // a throw reaches the job runner as state unknown (erase-jobs.js), which overstates it.
  let savedBlocks, manifestPath;
  try {
    if (!/^[0-9a-f-]{36}$/i.test(backupId)) throw new RangeError('backup id');
    if (typeof identifySerial !== 'string' || !SERIAL_RE.test(identifySerial)) throw new RangeError('Identify serial');
    savedBlocks = path.join(jobsDir ?? dataPath('jobs'), `${backupId}.markers.json`);
    if (!jobsDir) dataDir('jobs');
    // Restore manifest: the protected per-job folder is created before the start (win-manifest.js).
    manifestPath = ensureManifestDir(backupId, manifestOpts);
  } catch (e) { return notSentBeforeStart({ disk: diskNumber, method, error: e, what: 'Revert' }); }
  const base = { dryRun: false, disk: diskNumber, method, jobId: backupId, savedBlocks };
  const psidRefused = (msg) => flow === 'psid' && /StartSession refused|NOT_AUTHORIZED/.test(String(msg));
  let t;
  try { t = await transportFn(diskNumber, diskSerial, { identifySerial, nonce: backupId, backupPath: savedBlocks, manifestPath, scriptOpts, expected }); }
  catch (e) {
    // Nothing was written if neither the saved blocks nor the manifest exist: remove the empty job folder (a manifest the run wrote stays).
    if (!existsSync(savedBlocks) && !existsSync(manifestPath)) removeManifestDir(manifestPath);
    const s = e.startReply;
    const r = s ? { ...base, sent: false, commandState: 'not-sent', markersWritten: s.markersWritten === true, markersRestored: s.markersRestored === true, savedBlocks: s.savedBlocks ?? savedBlocks, restoreError: s.restoreError ?? null, lockingBefore: s.lockingBefore ?? null, nowOffline: s.nowOffline ?? null, ok: false, error: e.message }
      : { ...base, sent: false, commandState: 'not-sent', markersWritten: existsSync(savedBlocks), markersRestored: false, ok: false, error: `the helper stopped before the Revert (${commandError(e)})` };
    const result = s ? revertText(r) : r.markersWritten
      ? `Revert not sent: ${r.error}; test blocks may have been written: see ${savedBlocks}. The disk may be offline. Run: ${toolCommand('erase-win.mjs')} --disk ${diskNumber} --status, then --restore-markers ${backupId} if it shows nothing changed.`
      : `Revert not sent: ${r.error}. No saved-blocks file exists, so no test block was written.`;
    return { ...r, result };
  }
  const events = [];
  let flowError = null, flowResult = null;
  // endSessionOnRefusal: a refused Revert's session is ended below, after verify-unchanged and before
  // the restore (tcg-erase.js tcgRevert comment); classifyRevert pins the Revert frame, so that later
  // EndSession never decides the state.
  try { flowResult = await tcgRevert({ transport: recordingTransport(t, events), comId, flow, psid, endSessionOnRefusal: true }); } catch (e) { flowError = e; }
  const c = classifyRevert({ flowError, events });
  const common = { ...base, markersWritten: t.ready?.markersWritten ?? true, markersRestored: false, lockingBefore: t.ready?.lockingBefore ?? null, steps: flowResult?.steps ?? [], tcgStatus: c.tcgStatus ?? null, tcgStatusName: c.tcgStatusName ?? null, sessionClosedByTPer: c.closed === true };
  const end = async (online) => { try { const e = await t.end(online); return e?.nowOffline ?? null; } catch { return null; } };
  let r;
  if (c.state === 'sent') {
    const verify = await t.check().catch((e) => ({ passed: false, error: e.message, markersLeft: 0, signatures: [], samplesOff: 0, samples: 0, expect: 'any' }));
    const lockingAfter = await t.discovery().catch(() => null);
    const nowOffline = await end(true);
    r = withVerify({ ...common, sent: true, commandState: 'sent', ok: true, verify, lockingAfter, nowOffline, result: 'Revert completed (status SUCCESS)' });
  } else if (c.state === 'not-sent' || c.state === 'rejected') {
    const vu = await t.verifyUnchanged().catch((e) => ({ unchanged: false, reasons: [e.message] }));
    const error = c.state === 'rejected' ? `the drive refused the Revert (${c.tcgStatusName})` : c.cause;
    if (vu.unchanged === true) {
      // Refused and shown unchanged: end the Revert's session now (never throws; its outcome is only
      // recorded), then write the saved blocks back.
      const se = c.state === 'rejected' && typeof flowError?.endSession === 'function' ? await flowError.endSession().catch((e) => ({ sent: false, error: e?.message ?? String(e) })) : null;
      let restoreError = null;
      try { await t.restore(); } catch (e) { restoreError = e.message; }
      const nowOffline = await end(!restoreError);
      r = { ...common, sent: false, commandState: c.state === 'rejected' ? 'refused' : 'not-sent', markersRestored: !restoreError, restoreError, nothingChanged: vu, lockingAfter: vu.lockingAfter ?? null, nowOffline, ok: false, error, psidRefused: c.state === 'not-sent' && psidRefused(c.cause),
        ...(se ? { sessionEnded: se.sent === true, sessionEndError: se.error ?? null } : {}) };
    } else if (c.state === 'rejected') {
      const nowOffline = await end(false);
      r = { ...common, sent: null, commandState: 'unknown', nothingChanged: vu, nowOffline, ok: false, error: `${error}, but the drive could not be shown unchanged (${(vu.reasons ?? []).join('; ') || 'no reason recorded'})` };
    } else {
      const nowOffline = await end(false);
      r = { ...common, sent: false, commandState: 'not-sent', nothingChanged: vu, restoreError: `the drive could not be shown unchanged (${(vu.reasons ?? []).join('; ') || 'no reason recorded'}), so nothing was written back`, nowOffline, ok: false, error, psidRefused: psidRefused(c.cause) };
    }
  } else {
    const readBack = await t.check().catch((e) => ({ passed: false, error: e.message }));
    const nowOffline = await end(false);
    r = { ...common, sent: null, commandState: 'unknown', readBack, nowOffline, ok: false, error: c.cause };
  }
  return { ...discardSavedBlocks(r, manifestPath), result: revertText(r) };
}
