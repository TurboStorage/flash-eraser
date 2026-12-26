// Format NVM (user data erase or cryptographic erase) in full Windows, for drives that have Format but not the
// matching Sanitize action. User data erase has run on a drive (docs/HARDWARE-VALIDATION.md), crypto erase has not.
// Needs an administrator.
//
// Full Windows refuses a direct Format NVM (admin 80h) through IOCTL_STORAGE_PROTOCOL_COMMAND. StorNVMe builds
// one itself from SCSI SANITIZE (48h). ScsiSanitizeRequest in stornvme.sys 10.0.26100.10248, read from the binary:
//   1. Service action 02h with SANICAP bit 1, or 03h with SANICAP bit 0: NVMe Sanitize (84h). That is win-erase.js.
//   2. Otherwise, with Format NVM reported (OACS bit 1): Format NVM (80h) with SES 1 (service action 02h) or
//      SES 2 (03h, only with FNA bit 2), the LBA format from FLBAS bits 3:0, PI and PIL 0, and NSID FFFFFFFFh
//      when FNA bit 1 is set, else the namespace of the disk.
//   3. Otherwise: ILLEGAL REQUEST, sense 5/24h/00h; nothing reaches the drive.
// Microsoft's "StorNVMe SCSI translation support" page describes only the Sanitize translation. This one is known from
// driver analysis, and for user data erase from a StorPort trace on one drive: one Format NVM, NSID 1, SES 1, the current
// LBA format, PI and PIL 0 (the trace also lists MSET 1, which has no effect without metadata). The script therefore checks every condition the driver branches on, refuses a
// driver other than stornvme.sys, labels a build other than the analysed one, and judges the result by the read-back, never by the SCSI status alone.
//
// There is no Sanitize log evidence on this path: a clean SCSI status means the driver reported completion. After a
// timeout the state is unknown, the disk stays offline and nothing is written back. No other command is tried.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { windowsPowershellPath } from '../drives/devices.js';
import { PREP_CSHARP, identityPs, refusalPs, heldDiskPs, bindDiskPs, SERIAL_RE } from './win-prep.js';
import { workMarkPs } from './win-erase-mutex.js';
import { NVME_QUERY_CSHARP } from '../drives/nvme-query.js';
import { SCSI_CSHARP, SEND_TIMEOUT_SEC, WIN_SANITIZE_BUILD, compactCs, sendGuardPs, holdAndCheckPs, holdVerifyPs, scsiSanitizeCdb, notStartedText, unknownText, lostHelperResult, notSentBeforeStart } from './win-erase.js';
import { VERIFY_CSHARP, selfTestGatePs, markPs, nothingChangedPs, restoreMarkersPs, checkPs, dlfeatPs, withVerify } from './win-verify.js';
import { TRANSLATED_FORMAT_METHODS as METHODS, STORNVME_BRANCH } from './windows-erase-transports.js';
import { dataDir, dataPath } from '../server/app-data.js';
import { manifestPathFor, ensureManifestDir, removeManifestDir, discardSavedBlocks } from './win-manifest.js';
import { NVME_DRIVER_PS } from './win-stack.js';
import { scriptLaunchArgs, writeScriptFile, removeScriptFile } from './win-script-file.js';
import { LIVE_PS, runLive } from './win-live.js';
import { experimentalNotice } from '../erase/experimental.js';

const run = promisify(execFile);
const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
export const translatedFormatCdb = (method) => {
  if (!Object.hasOwn(METHODS, method)) throw new RangeError('method');
  return scsiSanitizeCdb(METHODS[method].sanitize);
};
export const FORMAT_STEPS = Object.freeze([
  `Check the Windows build and the NVMe driver (StorNVMe ${STORNVME_BRANCH.text}, the analysed branch)`,
  'Re-read the disk: serial, system/boot/page file, cluster, pool, duplicate identity',
  'Read Identify Controller and Namespace: serial, Format support, no matching Sanitize action, one namespace, no metadata or protection information',
  'Lock every volume (all or nothing), dismount, take the disk offline until reboot',
  'Save the 3 blocks at 1 MiB, the middle and 1 MiB before the end to data\\jobs\\<job>.markers.json, then write marker blocks there and read them back',
  'Send SCSI SANITIZE 48h (IMMED=0) through IOCTL_SCSI_PASS_THROUGH; StorNVMe builds a Format NVM from it at the current LBA format',
  'If it is refused: check that the markers are intact; no other command is sent in this run',
  'Read back markers, partition signatures and 64 samples',
  'If nothing was sent, or the command was refused and nothing changed: write the 3 saved blocks back and read them back',
  'Unlock; bring the disk online (left offline if the Format state is unknown)',
]);

export function translatedFormatCommand(diskNumber, method) {
  const c = translatedFormatCdb(method);
  return `IOCTL_SCSI_PASS_THROUGH on \\\\.\\PhysicalDrive${diskNumber}: SANITIZE 48h service action ${c[1].toString(16).padStart(2, '0')}h, IMMED=0 (CDB ${[...c].map((x) => x.toString(16).padStart(2, '0')).join(' ')}); on a drive without that Sanitize action StorNVMe sends Format NVM 80h, SES=${METHODS[method].ses}, at the current LBA format`;
}

export function windowsFormatScript(diskNumber, method, { diskSerial, identifySerial, nonce = 'verify-nonce-0000', backupPath = path.join(dataPath('jobs'), `${nonce}.markers.json`), manifestPath = null, settleSeconds = 5, expected = null } = {}) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  if (!Object.hasOwn(METHODS, method)) throw new RangeError('method');
  const m = METHODS[method];
  for (const s of [diskSerial, identifySerial]) if (typeof s !== 'string' || !SERIAL_RE.test(s)) throw new RangeError('serial');
  return `$ErrorActionPreference='Stop'
${workMarkPs(diskNumber)}
Add-Type -TypeDefinition @'
${compactCs(PREP_CSHARP)}
'@
Add-Type -TypeDefinition @'
${compactCs(NVME_QUERY_CSHARP)}
'@
Add-Type -TypeDefinition @'
${compactCs(SCSI_CSHARP)}
'@
Add-Type -TypeDefinition @'
${compactCs(VERIFY_CSHARP)}
'@
$o = [ordered]@{ disk = ${diskNumber}; method = '${method}'; route = 'scsi-format'; steps = @(); sent = $false; commandState = 'not-sent'; markersWritten = $false; markersRestored = $false }
$offline = $false
function Get-Msg($er) { $x = $er.Exception.InnerException.Message; if (-not $x) { $x = $er.Exception.Message }; $x }
${NVME_DRIVER_PS}
${LIVE_PS}
Send-Live 'check'
try {
  $o.build = [Environment]::OSVersion.Version.Build
  if ($o.build -lt ${WIN_SANITIZE_BUILD}) { throw "refusing: Windows build $($o.build); this route needs Windows 11 or Windows Server 2022 and later" }
${identityPs(diskNumber, b64(diskSerial), { expected })}
${refusalPs(diskNumber)}
  $o.volumes = $vols; $o.steps += 'disk re-read and checks passed'
${bindDiskPs(diskNumber, diskSerial)}
  if ([string]$d.BusType -ne 'NVMe') { throw 'refusing: this route needs a directly attached NVMe disk' }
  $o.driver = Get-NvmeDriver ${diskNumber}
  if ($o.driver.controller -ne 'stornvme' -or $o.driver.disk -ne 'disk') { throw "refusing: the drive runs on '$($o.driver.controller)' with '$($o.driver.disk)', not on StorNVMe with the standard disk driver; the Format translation belongs to StorNVMe" }
  # A StorNVMe build other than the analysed one is labelled, not refused: the run still sends the command and the label names the build.
  $o.experimental = @()
  if ($o.driver.major -ne 10 -or $o.driver.build -ne ${STORNVME_BRANCH.build} -or ($o.driver.revision -lt ${STORNVME_BRANCH.minRevision} -and @(${STORNVME_BRANCH.revisions.join(', ')}) -notcontains $o.driver.revision)) { $o.experimental += "stornvme.sys major $($o.driver.major), build $($o.driver.build), revision $($o.driver.revision) was not analysed for this route (analysed: ${STORNVME_BRANCH.text})" }
${selfTestGatePs(diskNumber)}
  $q = [FlashEraserNvme]::Open(${diskNumber})
  try {
    $id = $null; foreach ($prop in 49, 50) { try { $id = [FlashEraserNvme]::Query($q, $prop, 1, 1, 0, 4096); break } catch { } }
    if (-not $id) { throw 'refusing: Identify Controller not read' }
    $ns = $null; foreach ($prop in 49, 50) { try { $ns = [FlashEraserNvme]::Query($q, $prop, 1, 0, 1, 4096); break } catch { } }
  } finally { $q.Dispose() }
  $o.identifySerial = [Text.Encoding]::ASCII.GetString($id, 4, 20).Trim(); $o.identifyModel = [Text.Encoding]::ASCII.GetString($id, 24, 40).Trim()
  $wantId = (& $norm ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64(identifySerial)}')))).ToUpperInvariant()
  if ((& $norm $o.identifySerial).ToUpperInvariant() -ne $wantId) { throw "identity mismatch: Identify reports serial '$($o.identifySerial)'" }
  # The conditions StorNVMe branches on, in the same fields it reads.
  $o.sanicap = [BitConverter]::ToUInt32($id, 328); $o.oacs = [BitConverter]::ToUInt16($id, 256); $o.fna = [int]$id[524]; $o.cmic = [int]$id[76]; $o.nn = [BitConverter]::ToUInt32($id, 516)
  if ($o.sanicap -band ${m.sanicapBit}) { throw 'refusing: the drive reports this Sanitize action, so StorNVMe would send Sanitize and not the NVMe secure erase; use the Sanitize method' }
  if (-not ($o.oacs -band 2)) { throw 'refusing: drive does not report NVMe secure erase (OACS bit 1)' }
${m.ses === 2 ? "  if (-not ($o.fna -band 4)) { throw 'refusing: drive does not report NVMe secure erase with crypto erase (FNA bit 2)' }\n" : ''}  if ($o.cmic -band 2) { throw 'refusing: controller is shared with other controllers (CMIC bit 1)' }
  if ($o.nn -ne 1) { throw "refusing: the controller supports $($o.nn) namespaces; this route is for drives with one" }
  if (-not $ns) { throw 'refusing: Identify Namespace 1 not read' }
  $flbas = $ns[26]; if ($flbas -band 0x60) { throw 'refusing: the current LBA format index is above 15; StorNVMe passes only its low 4 bits' }
  $o.currentLbaFormat = $flbas -band 0xf
  if ($ns[29] -band 7) { throw 'refusing: end-to-end protection information is enabled on the namespace' }
  $o.metadataBytes = [BitConverter]::ToUInt16($ns, 128 + 4 * $o.currentLbaFormat); if ($o.metadataBytes -ne 0) { throw "refusing: LBA format $($o.currentLbaFormat) carries $($o.metadataBytes) metadata bytes" }
  $o.expectedNvme = [ordered]@{ opcode = 0x80; nsid = $(if ($o.fna -band 2) { [long]4294967295 } else { [long]1 }); cdw10 = (${m.ses} * 512) -bor $o.currentLbaFormat; basis = '${m.ses === 1 ? 'driver analysis and a driver trace on one drive' : 'driver analysis'}; the drive-side command is not observed in this run' }
  if ($o.experimental.Count) { $o.expectedNvme.basis = 'this StorNVMe build was not analysed; the Format translation is assumed, not read' }
  $o.steps += 'driver and Identify checks passed'
  Send-Live 'lock'
  $err = [FlashEraserPrep]::LockAll([string[]]$vols, 20, ${diskNumber})
  if ($err) { $o.refused = $err; throw "lock failed: $err" }
  $o.steps += "locked $($vols.Count) volume(s)"
  [FlashEraserPrep]::DismountAll(); $o.steps += 'dismounted'
  [FlashEraserPrep]::SetOffline(${diskNumber}, $true); $offline = $true; [FlashEraserPrep]::SoleUse(${diskNumber}); $o.steps += 'disk offline until reboot'
  Send-Live 'mark'
  $size = [long]$d.Size
${dlfeatPs('$ns')}
${markPs(diskNumber, nonce, backupPath, { method, manifestPath, guard: holdVerifyPs(diskNumber, sendGuardPs(diskNumber, diskSerial, { held: true })) })}
${holdAndCheckPs('FlashEraserScsi', diskNumber, diskSerial)}
  Send-Live 'erase'
  $t0 = Get-Date; $o.sendTimeoutSeconds = ${SEND_TIMEOUT_SEC}; $o.commandState = 'unknown'
  try { [FlashEraserScsi]::NoData(${diskNumber}, [Convert]::FromBase64String('${translatedFormatCdb(method).toString('base64')}'), [uint32]$o.sendTimeoutSeconds) }
  catch { if (-not [FlashEraserScsi]::Issued) { $o.commandState = 'not-sent'; throw "SCSI SANITIZE not sent: $(Get-Msg $_)" }; throw }
  $o.seconds = [Math]::Round(((Get-Date) - $t0).TotalSeconds, 1)
  $o.scsi = [ordered]@{ issued = [FlashEraserScsi]::Issued; ioctlOk = [FlashEraserScsi]::IoctlOk; win32Error = [FlashEraserScsi]::Win32Error; scsiStatus = [int][FlashEraserScsi]::ScsiStatus; senseKey = [FlashEraserScsi]::SenseKey; asc = [FlashEraserScsi]::Asc; ascq = [FlashEraserScsi]::Ascq; sense = [FlashEraserScsi]::Sense }
  if ($o.scsi.ioctlOk -and $o.scsi.scsiStatus -eq 0) { $o.sent = $true; $o.commandState = 'sent'; $o.steps += 'SCSI SANITIZE completed (IMMED=0)' }
  elseif ($o.scsi.ioctlOk -and $o.scsi.scsiStatus -eq 2 -and $o.scsi.senseKey -eq 5) {
    $o.steps += "SCSI SANITIZE refused: ILLEGAL REQUEST (sense 5/$($o.scsi.asc)/$($o.scsi.ascq))"
    Start-Sleep -Seconds ${settleSeconds}
${nothingChangedPs(diskNumber, nonce, { logCheck: false })}
    if ($nc.ok) { $o.commandState = 'refused'; $o.sent = $false; throw "the command was refused (ILLEGAL REQUEST, sense 5/$($o.scsi.asc)/$($o.scsi.ascq)) and the markers are intact" }
    throw "the command was refused, but the drive could not be shown unchanged: $($nc.reasons -join '; ')"
  } else { throw "NVMe secure erase state unknown: Win32 error $($o.scsi.win32Error), SCSI status $($o.scsi.scsiStatus), sense $($o.scsi.sense)" }
  $o.ok = $true
  # The LBA format the namespace has now: what a driver that was not analysed asks for is not known.
  try {
    $q = [FlashEraserNvme]::Open(${diskNumber})
    try { $after = $null; foreach ($prop in 49, 50) { try { $after = [FlashEraserNvme]::Query($q, $prop, 1, 0, 1, 4096); break } catch { } } } finally { $q.Dispose() }
    if ($after) { $o.lbaFormatAfter = $after[26] -band 0xf }
  } catch { }
  Send-Live 'verify'
${checkPs(diskNumber, nonce, 'auto', { patternRequired: m.ses !== 2, live: true })}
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
  [FlashEraserScsi]::Release()
  [FlashEraserPrep]::UnlockAll()
  if ($offline) {
    if (($mayRestore -and (-not $o.markersWritten -or $o.markersRestored)) -or $o.commandState -eq 'sent') { try { [FlashEraserPrep]::SetOffline(${diskNumber}, $false); $o.steps += 'disk online' } catch { $o.onlineError = $_.Exception.Message } }
    else { $o.steps += 'disk left offline: Format state unknown or test blocks not restored (reboot or prep-disk --action online brings it back)' }
  }
}
try { $o.nowOffline = (Get-Disk -Number ${diskNumber}).IsOffline } catch { }
ConvertTo-Json $o -Compress -Depth 6`;
}

const experimentalDriver = (r) => Array.isArray(r.experimental) && r.experimental.length > 0;

export function summarizeFormat(r) {
  const cs = r.commandState ?? (r.sent === true ? 'sent' : r.sent === false ? 'not-sent' : 'unknown');
  const v = withVerify(r);
  const result = cs === 'unknown' ? unknownText(r, 'NVMe secure erase')
    : cs === 'not-sent' || cs === 'refused' ? notStartedText(r, 'NVMe secure erase')
    : v.ok ? `Windows reported the command complete in ${r.seconds} s and the read-back passed. ${experimentalDriver(r)
      ? 'This Windows driver was not analysed, so whether it turned this command into an NVMe secure erase is not known'
      : `The Windows driver turns this command into an NVMe secure erase (${r.method === 'win-format-user-data' ? 'driver analysis, and a driver trace on one drive' : 'driver analysis'}); that was not observed in this run`}`
    : `the command completed but the erase is not confirmed: ${v.error ?? 'no read-back recorded'}`;
  const experimental = Array.isArray(r.experimental) && r.experimental.length ? `${experimentalNotice('nvme')}: ${r.experimental.join('; ')}.` : null;
  const changed = Number.isInteger(r.lbaFormatAfter) && Number.isInteger(r.currentLbaFormat) && r.lbaFormatAfter !== r.currentLbaFormat
    ? ` The current LBA format changed from ${r.currentLbaFormat} to ${r.lbaFormatAfter}.` : '';
  return { ...v, experimental, result: `${result}${changed}${experimental ? ` ${experimental}` : ''}` };
}

export async function runWindowsFormat(diskNumber, method, ids, { execute = run, dryRun = true, expected = null, backupId = randomUUID(), jobsDir = null, checkJobs = () => dataDir('jobs'), scriptOpts = {}, manifestOpts = {}, onLive = null } = {}) {
  const manifestBase = manifestOpts.base ?? dataPath('manifests');
  const prepare = () => {
    if (!/^[0-9a-f-]{36}$/i.test(backupId)) throw new RangeError('backup id');
    const savedBlocks = path.join(jobsDir ?? dataPath('jobs'), `${backupId}.markers.json`);
    return { savedBlocks, command: translatedFormatCommand(diskNumber, method), script: windowsFormatScript(diskNumber, method, { ...ids, nonce: backupId, backupPath: savedBlocks, manifestPath: manifestPathFor(backupId, manifestBase), expected }) };
  };
  if (dryRun) { const { command } = prepare(); return { dryRun: true, disk: diskNumber, method, route: 'scsi-format', command, steps: FORMAT_STEPS }; }
  // Errors before the helper starts are a not-sent result, never a throw (win-erase.js notSentBeforeStart).
  let savedBlocks, script, command, written = null, manifestFolder = null;
  try {
    ({ savedBlocks, script, command } = prepare());
    if (!jobsDir) checkJobs();
    manifestFolder = ensureManifestDir(backupId, { ...manifestOpts, base: manifestBase });
    written = writeScriptFile(script, scriptOpts);
  } catch (e) { removeScriptFile(written); removeManifestDir(manifestFolder); return notSentBeforeStart({ disk: diskNumber, method, command, error: e, what: 'NVMe secure erase' }); }
  try {
    const raw = await runLive(execute, windowsPowershellPath(), scriptLaunchArgs(written), { timeout: (SEND_TIMEOUT_SEC + 900) * 1000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, onLive);
    return { dryRun: false, command, ...discardSavedBlocks(summarizeFormat(raw), manifestFolder) };
  } catch (e) {
    return lostHelperResult({ disk: diskNumber, command, savedBlocks, error: e.message, what: 'NVMe secure erase' });
  } finally { removeScriptFile(written); }
}
