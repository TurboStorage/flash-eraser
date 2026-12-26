// Pure evidence assessment only: this module cannot perform device operations.
import { duration } from './erase-notes.js';
import { gapText, readBackGap, unreadNote } from './read-back.js';
import { busFamily } from '../ata/ata.js';

const outcomes = new Set(['completed', 'failed', 'incomplete', 'interrupted']);
const checks = new Set(['passed', 'failed', 'not_performed']);

export function assessSanitization(record) {
  if (!record || !outcomes.has(record.execution) || !checks.has(record.verification) || !checks.has(record.validation)) {
    throw new TypeError('Invalid sanitization evidence');
  }
  if (record.execution !== 'completed') return { status: record.execution, successful: false };
  if (record.verification === 'failed' || record.validation === 'failed') return { status: 'failed', successful: false };
  if (record.verification !== 'passed' || record.validation !== 'passed' || record.completionEvidence !== true) {
    return { status: 'unverified', successful: false };
  }
  // No device methods, evidence schemas or independent validation exist yet.
  // A future implementation must replace this gate only with method-specific evidence validation.
  return { status: 'unverified', successful: false };
}

// Method-specific evidence completeness screen. This is not validation and
// deliberately cannot make a successful sanitization or compliance claim.
export function assessMethodEvidence(record) {
  const methods = new Set(['overwrite', 'ata-sanitize', 'nvme-sanitize', 'scsi-sanitize']);
  if (!record || record.schemaVersion !== 1 || !methods.has(record.method) ||
      !outcomes.has(record.execution) || !record.scope || typeof record.scope !== 'string' || record.scope.length > 256) {
    throw new TypeError('Invalid method evidence');
  }
  if (record.execution !== 'completed') return { status: record.execution, successful: false, missing: [] };
  if ([record.completion, record.verification, record.validation, record.protocolStatus].some(x => x?.state === 'failed')) {
    return { status: 'failed', successful: false, missing: [] };
  }
  const missing = [];
  const observed = x => x && x.state === 'observed' && typeof x.source === 'string' && x.source.trim().length > 0 && x.source.length <= 256;
  if (!observed(record.completion)) missing.push('completion-observation');
  if (!observed(record.verification)) missing.push('verification-observation');
  if (!observed(record.validation)) missing.push('independent-validation');
  if (record.method === 'overwrite') {
    const c = record.coverage;
    if (!c || !Number.isSafeInteger(c.expectedBytes) || c.expectedBytes <= 0 || !Number.isSafeInteger(c.verifiedBytes) || c.verifiedBytes !== c.expectedBytes) missing.push('complete-logical-coverage');
  } else if (!observed(record.protocolStatus)) missing.push('protocol-status-observation');
  return { status: 'unverified', successful: false, missing };
}

// ---- Claims for an erase result ---------------------------
// claimFromResult is the only place that words an erase result: the banner, the outcome, and the
// method class. It reads only what the executor recorded; a missing or unexpected field never moves
// the claim upward ("unknown is not false"). The strongest result claim is a logical erase: what the
// host can read after the command. It never says NAND was erased, and it is not a certification or
// compliance statement. Erase counts are not read as evidence either way: on one
// tested drive they stayed the same during Sanitize, crypto erase and TRIM and rose on the next write.
//
// Method class names come from NIST SP 800-88 Rev. 1 (2014) Table A-8, "NVM Express SSDs" row
// (Clear = overwrite; Purge = Format user data / crypto erase, TCG Opal crypto erase). Rev. 1 is
// superseded by Rev. 2 (September 2025); it is cited only as the source of the category names. A
// class is shown only for a logically verified result and only with the route's own evidence (D14):
//   Sanitize:       no class yet (needs drive-reported PRGD, which needs PREQ; not sent today).
//   Windows Format:  no class (the drive-side command is inferred from driver analysis, not observed in the job).
//   TCG Revert:     Purge with Locking enabled read before the Revert in the same run, Revert status
//                   0 (not a session the TPer closed), and the planner having counted this SSC's Revert
//                   as data removal (tcgEraseSupport via the plan's deviceSupport === true).
//   overwrite:      Clear when every pass of the standard was written.

const CLASS_NAME = { purge: 'Purge', clear: 'Clear' };
const STATES = new Set(['not-sent', 'refused', 'sent', 'unknown']);
const BANNER = {
  'not-run': 'No erase performed',
  unknown: 'ERASE STATE UNKNOWN: the command may have run',
  unclassified: 'Result could not be classified; treat the erase as NOT done',
  unchanged: 'Erase not started; the drive was not changed',
  restored: 'Erase not started; test blocks were written and restored',
  notRecorded: 'Erase not started (whether test blocks were written was not recorded)',
  changed: 'Erase not started, but the drive WAS CHANGED (test blocks not restored)',
  failed: 'ERASE FAILED or NOT VERIFIED',
  stopped: 'STOPPED on request; the erase is NOT complete',
  unverified: 'Command completed; not verified',
  stillRunning: 'Sanitize still running in the drive: keep it powered. The result is not known yet',
  partial: 'Command completed; partly checked: the drive returned no data for some blocks',
  none: 'Command completed; not checked: the drive returned no data for any sampled block',
  noBlocks: 'Command completed; not checked: there was no read-back',
  noCompare: 'Command completed; partly checked: there were no test blocks to compare with',
  sampled: 'Logical erase verified (sampled)',
  full: 'Logical erase verified (every block read back)',
  hidden: (n) => `Overwrite completed, but ${n} hidden sector${n === 1 ? ' was' : 's were'} not reached and keep${n === 1 ? 's its' : ' their'} old data`,
};
const TONE = { 'not-run': 'warn', 'not-started': 'warn', 'not-started-changed': 'fail', unknown: 'fail', failed: 'fail', 'completed-unverified': 'warn', 'partly-checked': 'warn', 'not-checked': 'warn', 'logical-verified': 'ok' };

// Route family from the plan's method id (not result.method: the TCG executor names its methods
// differently).
export function routeOf(methodId) {
  const id = String(methodId ?? '');
  if (id.startsWith('sanitize-')) return 'sanitize';
  if (id.startsWith('ata-sanitize-')) return 'ata-sanitize';
  if (id.startsWith('scsi-sanitize-')) return 'scsi-sanitize';
  if (id.startsWith('ata-security-')) return 'ata-security';
  if (id.startsWith('tcg-')) return 'tcg';
  if (id.startsWith('win-format-')) return 'win-format';
  if (id.startsWith('format-')) return 'format';
  if (id === 'overwrite') return 'overwrite';
  return 'other';
}

// Command state as the Windows executors record it (not-sent | refused | sent | unknown). Older
// results without commandState: sent true -> sent, false -> not-sent, null -> unknown. An overwrite
// sets sent only right before its first write (win-overwrite.js script line `$o.sent = $true`,
// linux-overwrite.js after the O_EXCL claim), and a lost helper reaches here as sent: null, so an
// overwrite result without sent that does not claim ok never wrote. sent: null always means unknown.
function commandStateOf(route, r) {
  if (r.sent === null) return 'unknown';
  if (r.commandState !== undefined && r.commandState !== null) return STATES.has(r.commandState) ? r.commandState : 'unclassified';
  if (r.sent === true) return 'sent';
  if (r.sent === false) return 'not-sent';
  if (route === 'overwrite' && r.ok !== true) return 'not-sent';
  return r.ok === true ? 'unclassified' : 'unknown';
}

// SCSI has no completed bit: the flow (scsi-sanitize-flow.js) records final only after the drive accepted the command
// or was seen sanitizing, and then reported itself idle or failed.
const scsiFinalKnown = (r) => typeof r.sanitize?.final?.completedOk === 'boolean' && typeof r.sanitize.final.failed === 'boolean';

// A final SANITIZE STATUS EXT reading exists when it says completed-without-error or it is an ABRT (SD3 failed).
const finalStatusKnown = (r) => typeof r.sanitize?.final?.completedOk === 'boolean' || r.sanitize?.final?.abrt === true;

const posInt = (v) => Number.isSafeInteger(v) && v > 0;

// The read-back the run recorded: { passed, coverage: 'sampled'|'full', detail } or null when none.
export function readBackOf(route, r) {
  if (r?.verify && typeof r.verify === 'object') {
    // A pass without samples is a check that did not run.
    const v = r.verify, passed = v.passed === true && v.samples > 0, unread = unreadNote(v), gap = readBackGap(v);
    if (gap) return { passed: false, gap, coverage: 'sampled', detail: `read-back ${gapText(v)}; in what was read: no test block, no partition signature${v.dataSamples > 0 ? ', none of the old data that was compared' : ''}${unread ? `; ${unread}` : ''}` };
    const detail = passed
      ? `read-back: markers left ${v.markersLeft ?? '?'}, partition signatures ${Array.isArray(v.signatures) ? v.signatures.length : '?'}, ${v.samples ?? '?'} sampled blocks${v.expect && v.expect !== 'any' && !(v.patternOff > 0) ? ` read as ${v.expect}` : ' free of the marker'}${v.dataSamples > 0 ? `, old data gone from ${v.dataSamples - (v.dataSurvived ?? 0)} of ${v.dataSamples} data samples` : ''}${unread ? `; ${unread}` : ''}`
      : `read-back failed: ${v.error ?? (v.passed === true ? 'no sampled block was read' : null) ?? `markers left ${v.markersLeft ?? '?'}, signatures ${Array.isArray(v.signatures) ? v.signatures.join(', ') || 'none' : '?'}, samples off ${v.samplesOff ?? '?'}${v.dataSurvived > 0 ? `, old data still readable in ${v.dataSurvived} of ${v.dataSamples} data samples` : ''}`}`;
    return { passed, coverage: 'sampled', detail };
  }
  if (route === 'overwrite' && typeof r?.verified === 'string' && typeof r.mismatches === 'number') {
    const capacityMode = r.verified === 'capacity' || /every block, capacity check$/.test(r.verified);
    const capOk = r.capacity ? r.capacity.ok === true : null;
    const passed = r.mismatches === 0 && ((capacityMode || r.capacity) ? capOk === true : true);
    const full = r.verified === 'full' || /^pass \d+ \([^)]*\): full$/.test(r.verified) || (capacityMode && capOk === true);
    return { passed, coverage: full ? 'full' : 'sampled', detail: `read-back of the last pass: ${r.verified}; ${r.mismatches} mismatching block(s)` };
  }
  return null;
}

// Whether an overwrite reaches every sector of a drive on this bus without a look for hidden ones. Not on SAS: a SATA drive
// behind a SAS controller is reported as SAS, and a SAS drive can be set to a smaller capacity with MODE SELECT (SBC-4).
export const overwriteReachesAll = (bus) => busFamily(bus) === 'nvme';
export const overwriteLevel = (bus) => (overwriteReachesAll(bus) ? 'NIST SP 800-88 Clear; not Purge' : 'No method class: whether the drive hides sectors from the system is not checked here');
// The overwrite executors' own assurance string (win-overwrite.js and linux-overwrite.js summarize).
// It names Clear only on the terms classFor uses below plus a passing read-back of the last pass. The executors do not look
// for hidden sectors, so on a drive that can have them (anything but NVMe) and on an unknown bus it names no class;
// a run that did not start, stopped, or failed its read-back gets a neutral string.
export function overwriteAssurance(r) {
  const rb = readBackOf('overwrite', r);
  return r?.sent === true && r.ok === true && posInt(r.passes) && r.passesDone === r.passes && rb?.passed === true
    ? overwriteReachesAll(r.bus ?? r.busType) ? 'NIST SP 800-88 Clear (every pass written, last pass read back); not Purge'
      : 'No method class: every pass was written and the last one read back, but whether the drive hides sectors from the system was not checked'
    : 'No method class: not every overwrite pass was written and read back';
}

// The Status register the ERASE UNIT step recorded, as printed; never assumed.
function eraseStatusText(e) {
  return Number.isInteger(e.status) && e.status >= 0 && e.status <= 255 ? `status ${e.status.toString(16).padStart(2, '0')}h` : 'status not recorded';
}

function classFor(route, r, planEvidence) {
  if (route === 'sanitize') return { cls: null, need: 'drive-reported purge (PREQ/PRGD not requested)' };
  if (route === 'win-format') return { cls: null, need: 'drive-side evidence of which command ran in this job (the command is inferred from driver analysis)' };
  if (route === 'format') return { cls: null, need: 'evidence that the NVMe secure erase erased the flash rather than deallocating it' };
  if (route === 'ata-sanitize') {
    // The drive's own completed bit must show this run's sanitize finished.
    const s = r.sanitize ?? {}, fin = s.final;
    if (!fin || fin.abrt === true) return { cls: null, need: 'a SANITIZE STATUS read at the end without ABRT' };
    if (!(fin.completedOk === true && fin.inProgress === false)) return { cls: null, need: 'SANITIZE STATUS at the end with completed-without-error bit 1 and in-progress bit 0' };
    if (!(s.seenInProgress === true || s.armed?.completedOk === false)) return { cls: null, need: 'drive-side evidence this sanitize ran (completed bit was already 1 and no in-progress reading)' };
    if (planEvidence?.assurance !== 'purge') return { cls: null, need: `a Purge class listed for this drive's media (planner assurance: ${planEvidence?.assurance ?? 'none'})` };
    return { cls: 'Purge', evidence: s.seenInProgress === true ? 'in-progress reading, then completed without error' : 'completed-without-error bit went from 0 to 1 in this run' };
  }
  if (route === 'scsi-sanitize') {
    const f = r.sanitize?.final;
    if (f?.endObserved === false) return { cls: null, need: 'the end of the sanitize observed' };
    if (!(f?.completedOk === true && f.failed === false)) return { cls: null, need: 'the drive reporting the sanitize ended without failure' };
    if (planEvidence?.assurance !== 'purge') return { cls: null, need: `a Purge class listed for this drive's media (planner assurance: ${planEvidence?.assurance ?? 'none'})` };
    return { cls: 'Purge', evidence: r.sanitize.seenInProgress === true ? 'sanitize seen in progress, then ended without failure' : 'SANITIZE accepted by the drive, then ended without failure' };
  }
  if (route === 'ata-security') {
    // ERASE UNIT must be the command that completed (no timeout, no possible host reset), and a fresh IDENTIFY
    // after it must read word 128 bit 1 as 0 (ACS-4 7.35.2: success returns the drive to SEC1).
    const e = r.eraseUnit ?? {};
    if (e.commandState !== 'sent') return { cls: null, need: 'ERASE UNIT completed without error (status 50h)' };
    if (e.timedOut !== false || e.possibleReset !== false) return { cls: null, need: 'ERASE UNIT completed without a timeout or a possible host reset (both recorded as false)' };
    if (r.securityAfter?.enabled !== false) return { cls: null, need: 'IDENTIFY after the erase shows security disabled (word 128 bit 1 = 0)' };
    if (!CLASS_NAME[planEvidence?.assurance]) return { cls: null, need: `a class listed for this drive's media (planner assurance: ${planEvidence?.assurance ?? 'none'})` };
    return { cls: CLASS_NAME[planEvidence.assurance], evidence: `ERASE UNIT completed (${eraseStatusText(e)}) in ${Number.isFinite(e.minutes) ? `${e.minutes} min` : 'time not recorded'}; security enabled after: 0` };
  }
  if (route === 'overwrite') {
    if (!(posInt(r.passes) && r.passesDone === r.passes)) return { cls: null, need: `every overwrite pass written (passes written: ${r.passesDone ?? 'not recorded'} of ${r.passes ?? 'not recorded'})` };
    // An ATA row carries hiddenArea from the planner; hidden sectors or an unrun check withhold Clear.
    const h = planEvidence?.hiddenArea;
    if (!h && !overwriteReachesAll(r.bus ?? r.busType)) return { cls: null, need: 'hidden area not checked' };
    if (h) {
      if (h.checked !== true) return { cls: null, need: 'hidden area not checked' };
      if (h.sectors > 0) return { cls: null, need: `every sector written (${h.sectors} hidden sectors not reachable)` };
    }
    return { cls: 'Clear', evidence: `${r.passesDone} of ${r.passes} overwrite pass(es) written` };
  }
  if (route === 'tcg') {
    const lb = r.lockingBefore;
    if (lb?.lockingEnabled !== true) return { cls: null, need: `Locking enabled before the Revert (read: ${lb?.lockingEnabled === false ? 'not enabled; a Revert then removes no user data' : 'not known'})` };
    if (r.sessionClosedByTPer === true) return { cls: null, need: 'a Revert status from the drive (the drive ended the session instead)' };
    if (r.tcgStatus !== 0) return { cls: null, need: `Revert status 0 (recorded: ${r.tcgStatus ?? 'not recorded'})` };
    if (planEvidence?.deviceSupport !== true) return { cls: null, need: "the planner's evidence that this drive's Revert removes data (SSC and active mechanism)" };
    return { cls: 'Purge', evidence: 'Locking enabled before the Revert; Revert status 0 (SUCCESS)' };
  }
  return { cls: null, need: 'no evidence rule for this method' };
}

function completionEvidence(route, r) {
  if (route === 'sanitize') return `Sanitize Status log: ${r.sanitizeState ?? (r.sanitizeFinal != null ? `state ${r.sanitizeFinal}` : 'not recorded')}${r.globalDataErased != null ? `; Global Data Erased ${r.globalDataErased ? 1 : 0}` : ''}`;
  if (route === 'tcg') return `Revert status ${r.tcgStatus ?? 'not recorded'}${r.tcgStatusName ? ` (${r.tcgStatusName})` : ''}`;
  if (route === 'win-format') return `Windows reported SCSI SANITIZE complete${Number.isInteger(r.scsi?.scsiStatus) ? ` (SCSI status ${r.scsi.scsiStatus})` : ''}; ${Array.isArray(r.experimental) && r.experimental.length ? 'this Windows driver was not analysed, so the Format NVM is assumed' : 'Format NVM inferred from driver analysis'}, not observed in this job`;
  if (route === 'format') return 'nvme format returned success';
  if (route === 'overwrite') return `${r.passesDone ?? '?'} of ${r.passes ?? '?'} pass(es) written`;
  if (route === 'ata-security') {
    const e = r.eraseUnit ?? {};
    const after = r.securityAfter?.enabled;
    return `ERASE UNIT ${e.commandState === 'sent' ? `completed (${eraseStatusText(e)})` : 'not confirmed'}${Number.isFinite(e.minutes) ? ` in ${e.minutes} min` : ''}; security enabled after: ${after === false ? 0 : after === true ? 1 : 'not read'}`;
  }
  if (route === 'scsi-sanitize') {
    const s = r.sanitize ?? {};
    const end = s.final?.failed === true ? 'failed' : s.final?.completedOk === true ? 'ended without failure' : s.final?.endObserved === false ? 'end not observed' : 'end not recorded';
    return `SCSI SANITIZE: ${end}; in progress seen ${s.seenInProgress === true ? 'yes' : 'no'}`;
  }
  if (route === 'ata-sanitize') {
    const s = r.sanitize ?? {};
    return `SANITIZE STATUS EXT: completed without error ${s.final?.completedOk === true ? 1 : 0}; in progress seen ${s.seenInProgress === true ? 'yes' : 'no'}; armed completed bit ${s.armed?.completedOk === true ? 1 : 0}`;
  }
  return 'command reported complete';
}

// Schema 1 outcome words (pass / fail / not-started / not-run) for older callers, from the same claim.
const LEGACY = { 'not-run': 'not-run', 'not-started': 'not-started', 'logical-verified': 'pass' };
export const legacyOutcome = (claim) => LEGACY[claim?.outcome] ?? 'fail';

export function claimFromResult({ method, result, planEvidence = null } = {}) {
  const route = routeOf(method);
  const intendedName = CLASS_NAME[planEvidence?.assurance];
  const intended = `Intended method class (planner): ${intendedName ?? 'not classified'}`;
  const out = (outcome, banner, extra = {}) => {
    const missing = [...(extra.missing ?? []), 'independent-validation'];
    return { outcome, banner, tone: extra.tone ?? TONE[outcome] ?? 'fail', methodClass: extra.methodClass ?? null,
      assuranceText: extra.assuranceText ?? `Method class not established: ${extra.why ?? 'the erase did not pass a logical read-back'}.`,
      intended, evidence: extra.evidence ?? [], missing, readBack: extra.readBack ?? null };
  };
  const r = result;
  if (!r || typeof r !== 'object' || r.dryRun || r.statusOnly) return out('not-run', BANNER['not-run'], { why: 'no erase was performed' });
  const state = commandStateOf(route, r);
  // A Sanitize that had not ended by the time limit goes on inside the drive: neither failed nor finished.
  if (r.stillRunning === true) return out('unknown', BANNER.stillRunning, { tone: 'warn', why: 'the Sanitize had not ended', evidence: [completionEvidence(route, r), ...(r.stall ? [`percentage unchanged at ${r.stall.percent}% for ${duration(r.stall.seconds)}`] : [])] });
  if (route === 'sanitize' && state === 'sent' && r.timedOut === true) return out('unknown', BANNER.unknown, { evidence: ['the Sanitize Status log could not be read at the time limit'] });
  // An ATA Sanitize whose final status is not known (timed out, or no SANITIZE STATUS EXT reading) may still be running.
  if (route === 'ata-sanitize' && state === 'sent' && (r.timedOut === true || !finalStatusKnown(r))) return out('unknown', BANNER.unknown, { evidence: ['the final SANITIZE STATUS EXT was not read, or the command timed out'] });
  // A read-back that ran and found old data is a failure, whether or not the end was observed.
  if (route === 'scsi-sanitize' && state === 'sent' && (r.timedOut === true || !scsiFinalKnown(r)) && !(r.verify?.passed === false && !r.verify.error && !readBackGap(r.verify))) return out('unknown', BANNER.unknown, { evidence: ['the end of the SCSI SANITIZE was not read'] });
  if (state === 'unclassified') return out('unknown', BANNER.unclassified, { evidence: [`command state recorded as ${JSON.stringify(r.commandState)}`] });
  if (state === 'unknown') return out('unknown', BANNER.unknown, { evidence: [r.error ? `cause: ${r.error}` : 'command state unknown'] });
  if (state === 'not-sent' || state === 'refused') {
    const how = state === 'refused' ? 'the command was refused and the drive was shown unchanged' : 'the command was not sent';
    // An overwrite route has no test blocks; it writes nothing before sent is set.
    const written = route === 'overwrite' && r.markersWritten === undefined ? false : r.markersWritten;
    if (written === true && r.markersRestored === true) return out('not-started', BANNER.restored, { evidence: [how, 'test blocks written, then written back and read back'] });
    if (written === true) return out('not-started-changed', BANNER.changed, { evidence: [how, `test blocks not restored (${r.restoreError ?? 'restore not confirmed'})`, `saved originals: ${r.savedBlocks ?? 'not recorded'}`] });
    if (written === false) return out('not-started', BANNER.unchanged, { evidence: [how] });
    return out('not-started', BANNER.notRecorded, { evidence: [how, 'whether test blocks were written was not recorded'] });
  }
  // state === 'sent'
  const rb = readBackOf(route, r);
  // The drive ended the erase without a failure but refused reads: neither passed nor failed.
  if (rb?.gap && !r.error && !r.stopped) {
    const none = rb.gap === 'none';
    return out(none ? 'not-checked' : 'partly-checked', BANNER[rb.gap], { readBack: rb, evidence: [completionEvidence(route, r), rb.detail], missing: ['a read of the blocks that returned no data', 'state of the flash itself'], why: none ? 'no sampled block returned data' : 'some of the blocks returned no data' });
  }
  // It completed, and there were no test blocks to look for: the flow says so itself.
  if (!rb && r.readBackGap && !r.error && !r.stopped) {
    const none = r.readBackGap === 'none', c = r.contentsCheck;
    return out(none ? 'not-checked' : 'partly-checked', none ? BANNER.noBlocks : BANNER.noCompare, { evidence: [completionEvidence(route, r), ...(c ? [`read without a comparison: ${c.samples} sampled blocks, ${c.samplesOff} off, partition signatures ${c.signatures.length}`] : [])], missing: ['a read-back of test blocks', 'state of the flash itself'], why: 'no test blocks were written before the erase' });
  }
  if (r.ok !== true || rb?.passed === false) return out('failed', r.stopped ? BANNER.stopped : BANNER.failed, { readBack: rb, evidence: [completionEvidence(route, r), ...(rb ? [rb.detail] : []), ...(r.error ? [`error: ${r.error}`] : [])] });
  if (!rb) return out('completed-unverified', BANNER.unverified, { evidence: [completionEvidence(route, r)], missing: ['logical read-back'] });
  const evidence = [completionEvidence(route, r), rb.detail];
  const c = classFor(route, r, planEvidence);
  // For Security Erase the class rests on the ERASE UNIT record that the completion line already states.
  const classEvidence = route === 'ata-security' ? [] : [c.evidence];
  // A finished status and zeros on reading say what the host sees, not what happened in the flash.
  const missing = [...(c.need ? [c.need] : []), 'state of the flash itself', ...(rb.coverage === 'sampled' ? ['full-read-back'] : [])];
  // An overwrite ends at the last sector the system can reach, and so does its read-back. Hidden sectors behind it still hold their data.
  const area = route === 'overwrite' ? planEvidence?.hiddenArea : null;
  if (area?.checked === true && area.sectors > 0) return out('partly-checked', BANNER.hidden(area.sectors), { readBack: rb, evidence, missing, why: c.need });
  const banner = rb.coverage === 'full' ? BANNER.full : BANNER.sampled;
  if (!c.cls) return out('logical-verified', banner, { readBack: rb, evidence, missing, why: c.need });
  return out('logical-verified', banner, { readBack: rb, methodClass: c.cls, evidence: [...evidence, ...classEvidence], missing,
    assuranceText: `Method category: ${c.cls} as named in NIST SP 800-88 Rev. 1 Table A-8 (superseded by Rev. 2). Evidence: ${[c.evidence, rb.detail].join('; ')}. Not a certification or compliance statement; NAND state was not examined.` });
}
