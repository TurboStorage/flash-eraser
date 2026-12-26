// Puts back the 3 blocks a Windows erase run (Sanitize, Format, TCG Revert) saved before
// it wrote its marker blocks, for runs that ended "unknown" or could not restore them. Ran on
// hardware for Sanitize jobs only (docs/HARDWARE-VALIDATION.md). Administrator. Used only from tools/erase-win.mjs --restore-markers (preview by
// default; the write needs --execute, --serial and --confirm ERASE).
//
// One PowerShell process (volume locks end with the process):
//   1. Re-read the disk (win-prep.js identity, duplicate identity, refusals); Identify serial must match.
//   2. Load data\jobs\<job>.markers.json (and <job>.armed.json for Sanitize jobs): job id, serial and
//      disk size must match this disk. A guided job's record data\jobs\<job>.json that says
//      "running" (or cannot be read) refuses here, before any lock or write (jobRecordBlocker).
//   3. If the disk is online: lock every volume (all or nothing; a refused lock stops here), dismount,
//      take it offline (Persist = FALSE: a reboot since the job may have brought it back).
//   4. Evidence that nothing ran since the job (win-verify.js nothingChangedPs): all 3 marker blocks
//      still read back as written; for Sanitize jobs the Sanitize Status log equals the armed reading
//      (state, SCDW10, GDE, NDE). Without an armed reading (the job stopped between the markers and
//      that read, so its own command was never sent) the reading before the markers stands in, with GDE
//      and NDE expected 0 (our marker writes clear them, NVMe Base 2.4 Figure 312). For TCG jobs the
//      Level 0 Discovery Locking byte must equal the one recorded before the markers.
//   5. Only then write each saved block and read it back; record <job>.restored.json (readings, no
//      data); delete the saved-blocks file (it holds up to 12 KiB of user data in clear text).
//   6. Unlock; online after a full restore. If nothing was written, the disk returns to the state it
//      had when the tool started; after a partial write it stays offline.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { shellArg } from '../server/shell-arg.js';
import { windowsPowershellPath } from '../drives/devices.js';
import { PREP_CSHARP, identityPs, refusalPs, SERIAL_RE, heldDiskPs, bindDiskPs } from './win-prep.js';
import { workMarkPs } from './win-erase-mutex.js';
import { NVME_QUERY_CSHARP } from '../drives/nvme-query.js';
import { VERIFY_CSHARP, SANITIZE_LOG_PS, nothingChangedPs } from './win-verify.js';
import { compactCs, assertCommandLine } from './win-erase.js';
import { SEC_CSHARP, LOCKING_PS } from './win-tcg.js';
import { dataPath, readPlain } from '../server/app-data.js';
import { manifestPathFor, MANIFEST_NAME, MANIFEST_FOLDER_PS, PINNED_ADD_TYPE_PS } from './win-manifest.js';
import { runScriptFile } from './win-script-file.js';
import { toolCommand } from '../server/tool-command.js';
const run = promisify(execFile);

export const JOB_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const key = (s) => (typeof s === 'string' ? s.replace(/[\s._]/g, '').toUpperCase() : '');
const readJson = (readFile, f) => JSON.parse(String(readFile(f, 'utf8')).replace(/^﻿/, ''));

// Saved-blocks files for one serial (normalized as the Windows identity checks do). Malformed files,
// other serials and names that are not <uuid>.markers.json are skipped. Pure apart from the reads.
export function findSavedBlocks({ dir = dataPath('jobs'), serial, readdir = readdirSync, readFile = readFileSync } = {}) {
  const want = key(serial);
  if (!want) return [];
  let names; try { names = readdir(dir); } catch { return []; }
  const out = [];
  for (const name of names) {
    const m = /^(.{36})\.markers\.json$/.exec(name);
    if (!m || !JOB_RE.test(m[1])) continue;
    let j; try { j = readJson(readFile, path.join(dir, name)); } catch { continue; }
    if (!j || typeof j !== 'object' || key(j.serial) !== want || !Array.isArray(j.blocks) || j.blocks.length !== 3) continue;
    let armed = null; try { armed = readJson(readFile, path.join(dir, `${m[1]}.armed.json`))?.armed ?? null; } catch { armed = null; }
    out.push({ jobId: m[1], path: path.join(dir, name), disk: j.disk ?? null, size: j.size ?? null, nonce: j.nonce ?? null, method: j.method ?? null, identifySerial: j.identifySerial ?? null,
      createdAt: j.createdAt ?? null, before: j.before ?? null, armed, lockingBefore: j.lockingBefore ?? null, offsets: j.blocks.map((b) => b?.offset ?? null) });
  }
  return out.sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
}

// The guided job store (erase-jobs.js fileJobStore) keeps data\jobs\<job>.json next to the saved
// blocks. While it says "running" the job's own helper may still write or restore these blocks, so the
// restore refuses; no record at all (a CLI run) does not. This check does not judge liveness itself:
// a record left "running" by a server that stopped mid-job is marked "interrupted" at the next server
// start (erase-jobs.js recoverInterruptedJobs, only when the owner process stamped in the record is
// gone), and then passes here; the restore's evidence checks still decide whether anything is written.
// The same rule is repeated inside the restore script. Returns the blocker text or null.
export function jobRecordBlocker({ dir = dataPath('jobs'), jobId, readFile = (file) => readPlain(file, null, { manyNames: true }) } = {}) {
  const f = path.join(dir, `${jobId}.json`);
  let text; try { text = readFile(f, 'utf8'); } catch (e) { return e?.code === 'ENOENT' ? null : `the job record ${f} could not be read (${e?.code ?? e?.message})`; }
  let rec; try { rec = JSON.parse(String(text).replace(/^﻿/, '')); } catch { return `the job record ${f} could not be read (not JSON)`; }
  if (rec?.state !== 'running') return null;
  const pid = Number.isSafeInteger(rec?.owner?.pid) ? ` (Flash Eraser pid ${rec.owner.pid})` : '';
  return `the job record ${f} says this job is still running${pid}; restore only after it has ended. If that Flash Eraser server has stopped, start Flash Eraser again once: it marks the record interrupted when the process that ran the job is gone`;
}

// What --status says about one saved-blocks job, from the current Sanitize log (decodeSanitizeStatusLog
// shape). It reports what was read; it never calls anything safe.
export function savedBlocksAdvice(job, sanitize, diskNumber, serial) {
  const restore = `${toolCommand('erase-win.mjs')} --disk ${diskNumber} --restore-markers ${job.jobId} --serial ${serial ? shellArg(serial, 'win32') : '<serial>'} --execute --confirm ERASE`;
  if (String(job.method ?? '').startsWith('sanitize-')) {
    if (sanitize?.statusCode === 2) return 'A sanitize is running. Do not restore anything. Run --status again later.';
    if (!sanitize) return 'The Sanitize Status log was not read now, so whether the sanitize ran is not known. Do not restore until it is read.';
    // Same reference as the restore: the armed reading, else the reading before the markers with GDE
    // expected 0 (the marker writes clear it).
    const ref = job.armed ?? (job.before ? { sos: job.before.sos, scdw10: job.before.scdw10, gde: 0 } : null);
    if (!ref) return 'The job holds no Sanitize Status log reading, so whether the sanitize ran is not known; the restore will refuse.';
    const changed = sanitize.statusCode !== ref.sos || sanitize.lastCommandDword10 !== ref.scdw10 || (sanitize.globalDataErased === true) !== (ref.gde === 1);
    if (changed && (sanitize.statusCode === 1 || sanitize.statusCode === 4)) return `The sanitize ran (the log changed since the job). The saved blocks are pre-erase data: delete ${job.path} once you no longer need it; do not restore.`;
    if (changed) return `The Sanitize Status log changed since the job (state ${sanitize.statusCode}). Do not restore; read the log again.`;
    return `Nothing appears to have run (the Sanitize log read now matches the job's reading; the restore also checks the markers before writing). To put back the 3 blocks: ${restore}`;
  }
  const what = String(job.method ?? '').startsWith('tcg-') ? 'the 3 marker blocks and the TCG Locking feature' : 'the 3 marker blocks';
  return `Not read by --status. The restore reads ${what} first and writes nothing unless they are unchanged since the job. To put back the 3 blocks: ${restore}`;
}

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
const sib = (file, ext) => (file.endsWith('.markers.json') ? file.slice(0, -'.markers.json'.length) + ext : `${file}${ext}`);

export function restoreScript(diskNumber, { diskSerial, identifySerial, jobId, file, manifestFile = manifestPathFor(jobId), settleSeconds = 5 } = {}) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  for (const s of [diskSerial, identifySerial]) if (typeof s !== 'string' || !SERIAL_RE.test(s)) throw new RangeError('serial');
  if (typeof jobId !== 'string' || !JOB_RE.test(jobId)) throw new RangeError('job id');
  if (typeof file !== 'string' || !file.endsWith(`${jobId}.markers.json`)) throw new RangeError('saved-blocks file');
  if (typeof manifestFile !== 'string' || path.basename(manifestFile) !== MANIFEST_NAME || path.basename(path.dirname(manifestFile)) !== jobId) throw new RangeError('manifest file');
  return `$ErrorActionPreference='Stop'
${workMarkPs(diskNumber)}
Add-Type -TypeDefinition @'
${compactCs(PREP_CSHARP)}
'@
Add-Type -TypeDefinition @'
${compactCs(NVME_QUERY_CSHARP)}
'@
Add-Type -TypeDefinition @'
${compactCs(SEC_CSHARP)}
'@
Add-Type -TypeDefinition @'
${compactCs(VERIFY_CSHARP)}
'@
$o = [ordered]@{ disk = ${diskNumber}; action = 'restore-markers'; jobId = '${jobId}'; steps = @(); written = 0; markersRestored = $false; ok = $false }
$offline = $false; $tookOffline = $false; $armed = $null; $offsets = @()
${SANITIZE_LOG_PS}
${LOCKING_PS}
function Get-Msg($er) { $x = $er.Exception.InnerException.Message; if (-not $x) { $x = $er.Exception.Message }; $x }
try {
${identityPs(diskNumber, b64(diskSerial))}
${refusalPs(diskNumber)}
  $o.volumes = $vols; $o.steps += 'disk re-read and checks passed'
${bindDiskPs(diskNumber, diskSerial)}
  $h = [FlashEraserNvme]::Open(${diskNumber})
  try { $id = $null; foreach ($prop in 49, 50) { try { $id = [FlashEraserNvme]::Query($h, $prop, 1, 1, 0, 4096); break } catch { } } } finally { $h.Dispose() }
  if (-not $id) { throw 'refusing: Identify Controller not read' }
  $o.identifySerial = [Text.Encoding]::ASCII.GetString($id, 4, 20).Trim()
  $wantId = (& $norm ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(identifySerial)}')))).ToUpperInvariant()
  if ((& $norm $o.identifySerial).ToUpperInvariant() -ne $wantId) { throw "identity mismatch: Identify reports serial '$($o.identifySerial)'" }
  $file = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(file)}'))
  $armedFile = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(sib(file, '.armed.json'))}'))
  $doneFile = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(sib(file, '.restored.json'))}'))
  # The guided job's record (jobRecordBlocker): refuse while it says running, or when it cannot be read.
  $jobFile = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(sib(file, '.json'))}'))
  if ([IO.File]::Exists($jobFile)) {
    $jr = $null; try { $jr = [IO.File]::ReadAllText($jobFile) | ConvertFrom-Json } catch { throw "refusing: the job record $jobFile could not be read. Nothing was written." }
    if ([string]$jr.state -eq 'running') { throw "refusing: the job record $jobFile says this job is still running; restore only after it has ended. Nothing was written." }
  }
  $rec =[IO.File]::ReadAllText($file) | ConvertFrom-Json
  if ([string]$rec.jobId -ne '${jobId}' -or [string]$rec.nonce -ne '${jobId}') { throw 'refusing: the saved-blocks file does not belong to this job' }
  if ((& $norm ([string]$rec.serial)).ToUpperInvariant() -ne (& $norm $want).ToUpperInvariant()) { throw "refusing: the saved blocks belong to serial '$($rec.serial)'" }
  if ([long]$rec.size -ne [long]$d.Size) { throw "refusing: disk size $($d.Size) differs from the recorded $($rec.size)" }
  if (@($rec.blocks).Count -ne 3) { throw 'refusing: the record does not hold 3 blocks' }
  # The offsets are recomputed from this disk's size (the rule markPs in win-verify.js uses) and must
  # match the record exactly, in order; every saved block must be 4096 bytes. Both before the lock and any write.
  $mMid = [long]([math]::Floor([long]$d.Size / 2 / 4096) * 4096)
  $expOffs = @([long]1MB, $mMid, [long]([long]$d.Size - 1MB))
  $recOffs = @($rec.blocks | ForEach-Object { [long]$_.offset })
  for ($bi = 0; $bi -lt 3; $bi++) { if ($recOffs[$bi] -ne $expOffs[$bi]) { throw "refusing: saved block offsets do not match this disk size (expected $($expOffs -join ','), record $($recOffs -join ',')); nothing was written" } }
  foreach ($b in @($rec.blocks)) { if ([Convert]::FromBase64String([string]$b.data).Length -ne 4096) { throw "refusing: saved block at $($b.offset) is not 4096 bytes; nothing was written" } }
  # Manifest: the record must match the manifest the elevated erase wrote before its markers.
  $mfFile = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(manifestFile)}'))
  # Before the manifest is trusted, its base folder, job folder and file must be
  # non-reparse, Administrators/SYSTEM-owned, and free of non-admin write grants (MANIFEST_FOLDER_PS).
${MANIFEST_FOLDER_PS}
${PINNED_ADD_TYPE_PS}
  $mfDir = [IO.Path]::GetDirectoryName($mfFile)
  if ([IO.Directory]::Exists($mfDir)) {
    $mfProblem = Test-ManifestFolders $mfDir $mfFile
    if ($mfProblem) { throw "refusing: the restore manifest folder fails the ownership check ($mfProblem); nothing was written" }
  }
  if ([IO.File]::Exists($mfFile)) {
    $mf = $null; try { $mf = (Read-PinnedText $mfFile) | ConvertFrom-Json } catch { throw ('refusing: the restore manifest could not be read safely (' + $_.Exception.Message + '); nothing was written') }
    if ([string]$mf.jobId -ne '${jobId}') { throw 'refusing: the restore manifest belongs to another job; nothing was written' }
    if ((& $norm ([string]$mf.serial)).ToUpperInvariant() -ne (& $norm $want).ToUpperInvariant()) { throw 'refusing: the restore manifest serial differs from this disk; nothing was written' }
    if ([long]$mf.size -ne [long]$d.Size) { throw 'refusing: the restore manifest size differs from this disk; nothing was written' }
    $mOffs = @($mf.offsets | ForEach-Object { [long]$_ }); $mHash = @($mf.sha256)
    if ($mOffs.Count -ne 3 -or $mHash.Count -ne 3) { throw 'refusing: the restore manifest does not hold 3 offsets and 3 hashes; nothing was written' }
    for ($bi = 0; $bi -lt 3; $bi++) {
      if ($mOffs[$bi] -ne $expOffs[$bi] -or $recOffs[$bi] -ne $mOffs[$bi]) { throw 'refusing: the saved-blocks offsets do not match the restore manifest; nothing was written' }
      $hx = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String([string]$rec.blocks[$bi].data))).Replace('-', '').ToLower()
      if ($hx -ne ([string]$mHash[$bi]).ToLower()) { throw "refusing: saved block at $($recOffs[$bi]) does not match the restore manifest hash (the record changed after the erase); nothing was written" }
    }
    $o.manifest = 'matched'; $o.steps += 'record matches the restore manifest (offsets and SHA-256 of the 3 blocks)'
  } else { throw 'refusing: this job predates manifests or its manifest is missing, so this app cannot restore its markers safely. The saved-blocks file is kept; nothing was written.' }
  $o.method = [string]$rec.method; $offsets = @($rec.blocks | ForEach-Object { [long]$_.offset }); $o.offsets = $offsets
  if ($o.method -like 'sanitize-*') {
    if ([IO.File]::Exists($armedFile)) { $armed = ([IO.File]::ReadAllText($armedFile) | ConvertFrom-Json).armed; $o.evidenceAgainst = 'the reading after the marker writes' }
    elseif ($rec.before) { $armed = [ordered]@{ sos = $rec.before.sos; scdw10 = $rec.before.scdw10; gde = 0; nde = 0 }; $o.evidenceAgainst = 'the reading before the marker writes (no armed reading was saved), with GDE and NDE cleared by the marker writes' }
    if ($null -eq $armed) { throw 'refusing: the record holds no Sanitize Status log reading' }
  } elseif ($o.method -like 'tcg-*') { if ($null -eq $rec.lockingBefore -or $null -eq $rec.lockingBefore.raw) { throw 'refusing: the record holds no Locking feature reading' } }
  elseif ($o.method -notlike 'win-format-*') { throw "refusing: unknown method '$($o.method)' in the record" }
  $o.wasOnline = -not $d.IsOffline
  if ($o.wasOnline) {
    $err = [FlashEraserPrep]::LockAll([string[]]$vols, 20, ${diskNumber})
    if ($err) { throw "a program holds a volume on this disk ($err); close it and try again. Nothing was written." }
    [FlashEraserPrep]::DismountAll(); [FlashEraserPrep]::SetOffline(${diskNumber}, $true); $offline = $true; $tookOffline = $true
    $o.steps += "locked $(@($vols).Count) volume(s), dismounted, disk offline until reboot"
  } else { $offline = $true; $o.steps += 'disk already offline' }
  try { [FlashEraserPrep]::SoleUse(${diskNumber}) } catch { throw "$(Get-Msg $_); close it and try again. Nothing was written." }
  $logCheck = ($o.method -like 'sanitize-*')
${nothingChangedPs(diskNumber, jobId, { logCheck: '$logCheck', waitSeconds: settleSeconds, offsetsVar: '$offsets' })}
  if ($o.method -like 'tcg-*') {
    $la = $null; try { [FlashEraserSec]::Open(${diskNumber}); try { $la = Get-Locking } finally { [FlashEraserSec]::Close() } } catch { $nc.reasons += "Level 0 Discovery not read: $(Get-Msg $_)" }
    if ($la -and ($null -eq $la.raw -or $la.raw -ne $rec.lockingBefore.raw)) { $nc.reasons += "Locking feature byte changed: $($rec.lockingBefore.raw) at the job, $($la.raw) now" }
    $o.lockingNow = $la; $nc.ok = ($nc.reasons.Count -eq 0)
  }
  if (-not $nc.ok) { throw "refusing: the drive does not show that nothing ran since the job ($($nc.reasons -join '; ')). Nothing was written." }
  # Written on one handle, checked after the disk is offline: serial number, size, system disk.
  [FlashEraserPrep]::SoleUse(${diskNumber})
  [FlashEraserVerify]::Hold(${diskNumber}); $th = [FlashEraserVerify]::Held
${heldDiskPs(diskNumber, diskSerial)}
  $o.blocks = @()
  foreach ($b in @($rec.blocks)) {
    $data = [Convert]::FromBase64String([string]$b.data)
    if ($data.Length -ne 4096) { throw "refusing: saved block at $($b.offset) is not 4096 bytes" }
    [FlashEraserVerify]::Write(${diskNumber}, [long]$b.offset, $data); $o.written++
    $same = [FlashEraserVerify]::Same([FlashEraserVerify]::Read(${diskNumber}, [long]$b.offset, 4096), $data)
    $o.blocks += [ordered]@{ offset = [long]$b.offset; readBack = $same }
    if (-not $same) { throw "original block read-back failed at $($b.offset)" }
  }
  $o.markersRestored = $true; $o.ok = $true; $o.steps += 'original blocks written back and read back'
  $rb = [Text.Encoding]::UTF8.GetBytes(([ordered]@{ jobId = '${jobId}'; restoredAt = [DateTime]::UtcNow.ToString('o'); evidence = $nc; evidenceAgainst = $o.evidenceAgainst; manifest = $o.manifest; blocks = $o.blocks } | ConvertTo-Json -Compress -Depth 6))
  $rf = [IO.File]::Open($doneFile, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
  try { $rf.Write($rb, 0, $rb.Length); $rf.Flush($true) } finally { $rf.Dispose() }
  [IO.File]::Delete($file); if ([IO.File]::Exists($armedFile)) { [IO.File]::Delete($armedFile) }
  $o.recordFile = $doneFile; $o.steps += 'saved-blocks file deleted; record kept (readings only)'
} catch { $o.ok = $false; $o.error = Get-Msg $_ }
finally {
  [FlashEraserVerify]::Release()
  [FlashEraserPrep]::UnlockAll()
  if ($offline) {
    if ($o.markersRestored -or ($tookOffline -and $o.written -eq 0 -and -not $o.identityChanged)) { try { [FlashEraserPrep]::SetOffline(${diskNumber}, $false); $o.steps += 'disk online' } catch { $o.onlineError = $_.Exception.Message } }
    else { $o.steps += 'disk left offline' }
  }
}
try { $o.nowOffline = (Get-Disk -Number ${diskNumber}).IsOffline } catch { }
ConvertTo-Json $o -Compress -Depth 6`;
}

export function summarizeRestore(r) {
  const result = r.ok ? `The 3 saved blocks were written back and read back${r.recordFile ? `; record: ${r.recordFile}` : ''}. The saved-blocks file was deleted.`
    : r.written > 0 ? `Restore FAILED after ${r.written} of 3 blocks were written (${r.error}). The disk was left offline; the saved-blocks file was kept.`
    : `Nothing was written: ${r.error ?? 'not restored'}`;
  return { ...r, result };
}

export async function runRestore(diskNumber, ids, { execute = run, jobId, file, manifestFile, scriptOpts = {} } = {}) {
  const script = restoreScript(diskNumber, { ...ids, jobId, file, manifestFile });
  const { stdout } = await runScriptFile(script, execute, { timeout: 600000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, scriptOpts);
  return summarizeRestore(JSON.parse(stdout));
}
