// Windows transport for the Opal lock route (tcg-lock-route.js). One PowerShell helper per flow, started
// with the hash-checked loader (win-script-file.js scriptLaunchArgs), so the script text is never on the
// command line. The helper opens the disk once (FlashEraserSec, win-tcg.js SEC_CSHARP: SECURITY PROTOCOL
// IN/OUT through IOCTL_SCSI_PASS_THROUGH), checks that it is the drive with the confirmed serial number, model and
// size and not the system or boot disk (on that handle, again before every send), for a lock also that it is in no
// pool or cluster and is no dynamic disk, and then reads one JSON request per stdin line:
//   {"op":"send","comId":N,"data":"<base64 frame>"}  -> {"ok":true}
//   {"op":"recv","comId":N}                           -> {"ok":true,"data":"<base64>"}
//   {"op":"end"}                                       -> {"ok":true}, then the helper closes the disk and exits.
// A frame carries the StartSession challenge (the hashed password) and nothing else secret; it travels only
// over the child's stdin. The argv and the script file hold no password bytes (tests check both).
//
// Buffers: a send's frame buffer is zeroed once the helper has answered. The base64 string made from it is a
// JS string and cannot be zeroed; the caller must not keep it. The hashed password itself lives in a Buffer
// that tcg-lock.js zeroes when the flow ends.

import { spawn } from 'node:child_process';
import { SEC_CSHARP } from './win-tcg.js';
import { PREP_CSHARP, identityPs, refusalPs, notSystemPs, heldDiskPs, bindDiskPs, SERIAL_RE } from './win-prep.js';
import { writeScriptFile, removeScriptFile, scriptLaunchArgs } from './win-script-file.js';
import { windowsPowershellPath } from '../drives/devices.js';
import { secretFreeEnv } from '../tcg/tcg-erase.js';

// The helper script for one disk. Contains no password, hash or frame: the disk number, its serial and the protocol.
export function lockHelperScript(disk, { serial, expected = null, lock = false } = {}) {
  if (!Number.isSafeInteger(disk) || disk < 0 || disk > 4096) throw new RangeError('disk number');
  if (typeof serial !== 'string' || !SERIAL_RE.test(serial)) throw new RangeError('serial');
  const serialB64 = Buffer.from(String(serial), 'utf8').toString('base64');
  const check = `  $th = [FlashEraserSec]::Held
${heldDiskPs(disk, serial)}`;
  return `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${PREP_CSHARP}
'@
Add-Type -TypeDefinition @'
${SEC_CSHARP}
'@
$o = @{}; $boundSerial = $null; $boundLength = -1
try {
${identityPs(disk, serialB64, { expected })}
${lock ? refusalPs(disk) : notSystemPs('$d')}
${bindDiskPs(disk, serial)}
  [FlashEraserSec]::Open(${disk})
${check}
} catch { $m = $_.Exception.InnerException.Message; if (-not $m) { $m = $_.Exception.Message }; [FlashEraserSec]::Close(); [Console]::Out.WriteLine((ConvertTo-Json @{ ready = $false; error = $m } -Compress)); exit 1 }
[Console]::Out.WriteLine('{"ready":true}')
while ($true) {
  $line = [Console]::In.ReadLine()
  if ($line -eq $null) { break }
  $r = @{ ok = $false }
  try {
    $q = ConvertFrom-Json $line
    if ($q.op -eq 'send') {
${check}
      $bytes = [Convert]::FromBase64String([string]$q.data)
      [FlashEraserSec]::Xfer($true, [int]$q.comId, $bytes, 0) | Out-Null
      $r = @{ ok = $true }
    } elseif ($q.op -eq 'recv') {
      $d = [FlashEraserSec]::Xfer($false, [int]$q.comId, $null, 2048)
      $r = @{ ok = $true; data = [Convert]::ToBase64String($d) }
    } elseif ($q.op -eq 'end') {
      [Console]::Out.WriteLine((ConvertTo-Json @{ ok = $true } -Compress))
      break
    } else { $r = @{ ok = $false; error = 'unknown request' } }
  } catch { $r = @{ ok = $false; error = $_.Exception.Message } }
  [Console]::Out.WriteLine((ConvertTo-Json $r -Compress))
}
[FlashEraserSec]::Close()
`;
}

// Opens the helper for one disk. Returns { send(comId, buf), recv(comId), close() }. close() ends the helper
// (EndOfSession is the flow's job; this only releases the disk). Every wait has a timeout.
export async function windowsLockTransport(disk, { serial, expected, lock, spawnFn = spawn, writeScript = writeScriptFile, removeScript = removeScriptFile, scriptOpts, timeoutMs = 60000 } = {}) {
  const written = writeScript(lockHelperScript(disk, { serial, expected, lock }), scriptOpts);
  let child;
  try { child = spawnFn(windowsPowershellPath(), scriptLaunchArgs(written), { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env: secretFreeEnv() }); }
  catch (e) { removeScript(written); throw e; }
  let gone = false;
  const waiting = [];
  const exited = () => { gone = true; while (waiting.length) waiting.shift()({ ok: false, error: 'the helper stopped' }); removeScript(written); };
  child.on?.('exit', exited);
  child.on?.('error', exited);
  child.stdin?.on?.('error', () => {});
  let buf = '';
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buf += chunk;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
      if (!line.startsWith('{')) continue;
      let r; try { r = JSON.parse(line); } catch { continue; }
      const w = waiting.shift(); if (w) w(r);
    }
  });
  const next = () => new Promise((resolve, reject) => {
    if (gone) return reject(new Error('the helper stopped before it answered'));
    const t = setTimeout(() => { reject(new Error('the helper did not answer in time')); try { child.kill?.(); } catch { /* already gone */ } }, timeoutMs);
    waiting.push((r) => { clearTimeout(t); resolve(r); });
  });
  const ask = (q) => { if (gone) throw new Error('the helper stopped before it answered'); const p = next(); child.stdin.write(JSON.stringify(q) + '\n'); return p; };
  const hello = await next();
  if (!hello.ready) throw new Error(hello.error || 'the helper could not open the disk');
  const checkComId = (comId) => { if (!Number.isInteger(comId) || comId < 0 || comId > 0xffff) throw new RangeError('comId'); };
  return {
    send: async (comId, frameBuf) => {
      checkComId(comId);
      try {
        const r = await ask({ op: 'send', comId, data: Buffer.from(frameBuf).toString('base64') });
        if (!r.ok) throw new Error(r.error || 'send failed');
      } finally { frameBuf.fill(0); }
    },
    recv: async (comId) => {
      checkComId(comId);
      const r = await ask({ op: 'recv', comId });
      if (!r.ok) throw new Error(r.error || 'receive failed');
      return Buffer.from(r.data, 'base64');
    },
    close: async () => {
      if (gone) return;
      try { await ask({ op: 'end' }); } catch { /* the helper may already be gone */ }
    },
  };
}
