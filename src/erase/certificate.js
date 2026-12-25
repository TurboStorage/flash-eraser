// Erase certificate: one record per erase job, as JSON (machine) and HTML (people).
// Built only from what the job actually recorded: drive identity as read at the start, the method
// and the exact command description, the command state and test-block record the executor reported,
// its read-back, and the times. Nothing is inferred: a missing field prints as "not recorded".
//
// The outcome, banner and method class come only from assurance.js claimFromResult; this file prints them and adds no wording of its own. The
// planner's level is printed only as the intended method class.
//
// Schema 2: `command` block, `claim` block, `integrity` renamed `checksum`. The checksum
// is a SHA-256 of the canonical JSON body: it shows whether the file still matches itself; anyone who
// edits the file can recompute it, so it is not a signature and proves nothing about who produced it.
// Schema 1 records (with `integrity`) are still read by checksumMatches and certificateHtml.

import { createHash, createPublicKey, randomUUID, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { claimFromResult, legacyOutcome } from './assurance.js';
import { eraseTimeText } from '../ata/ata.js';
import { VERSION } from '../server/version.js';

export const CERT_SCHEMA = 2;

/** @deprecated schema 1 outcome word; use claimFromResult. Delegates, so there is one classifier. */
export const outcome = (result, methodId = null) => legacyOutcome(claimFromResult({ method: methodId, result }));

// Canonical JSON (sorted keys) so the hash is stable.
function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  return JSON.stringify(v ?? null);
}
const sha256 = (body) => createHash('sha256').update(canonical(body)).digest('hex');

// What only a SATA or SAS job records. readBefore is what the app read from the drive before the job started.
function driveFacts(methodId, result, method, device, readBefore) {
  const identifySerial = result?.identifySerial ?? device.identifySerial ?? null;
  if (String(methodId).startsWith('ata-')) {
    const facts = readBefore?.ataErase ?? null, sec = facts?.security ?? null;
    const state = (s) => (s ? { supported: s.supported ?? null, enabled: s.enabled ?? null, locked: s.locked ?? null, frozen: s.frozen ?? null } : null);
    const time = String(methodId).startsWith('ata-security') && sec ? eraseTimeText(methodId.endsWith('enhanced') ? sec.enhancedEraseTime : sec.eraseTime) : null;
    return { sata: {
      identifySerial, firmware: result?.firmware ?? device.firmware ?? null, eraseTimeEstimate: time,
      securityBefore: state(sec), securityAfter: unlockedWhenOff(result?.securityAfter ?? state(result?.security)),
      sanitizeStart: result?.sanitize?.armed ?? null, sanitizeEnd: result?.sanitize?.final ?? null, hiddenArea: method.hiddenArea ?? null,
    } };
  }
  if (String(methodId).startsWith('scsi-')) {
    const read = readBefore?.scsi ?? null;
    return { sas: {
      identifySerial, designator: read?.designator ?? null, blockLength: read?.blockLength ?? null, support: read?.support?.[methodId] ?? null,
      startState: result?.sanitize?.armed ?? null, endState: result?.sanitize?.final ?? null, blocksWithNoData: result?.verify?.notReturned ?? null,
    } };
  }
  return {};
}

export function buildCertificate({ readBefore = null, job, device, method, result, operator = null, host = null, tool = 'Flash Eraser', toolVersion = VERSION, now = () => new Date(), conditions = null }) {
  if (!device || !method) throw new TypeError('device and method required');
  const methodId = method.method ?? method.id;
  const claim = claimFromResult({ method: methodId, result, planEvidence: method });
  const rb = claim.readBack;
  const body = {
    schema: CERT_SCHEMA,
    certificateId: job?.id ?? randomUUID(),
    issuedAt: now().toISOString(),
    tool: { name: tool, version: toolVersion },
    host, operator,
    outcome: claim.outcome,
    ...(result?.experimental || method.experimental ? { experimental: result?.experimental || method.experimental } : {}),
    drive: {
      model: device.model ?? null, serial: device.serial ?? null, identifySerial: result?.identifySerial ?? device.identifySerial ?? null,
      firmware: result?.firmware ?? device.firmware ?? null, uniqueId: device.reportedUniqueId ?? null, sizeBytes: device.size ?? null,
      bus: device.bus ?? null, path: device.path ?? null, 
    },
    ...driveFacts(methodId, result, method, device, readBefore),
    method: { id: methodId, label: method.label ?? null, scope: method.scope ?? null, command: result?.command ?? method.dryRunCommand ?? null, ...(method.standard ? { standard: { id: method.standard.id, name: method.standard.name, origin: method.standard.origin, passes: method.standard.passes, sequence: method.standard.sequence, passesCompleted: result?.passesDone ?? null } } : {}) },
    // What happened to the command and to the three test blocks.
    command: {
      state: result?.commandState ?? null, sent: result?.sent ?? null,
      markersWritten: result?.markersWritten ?? null, markersRestored: result?.markersRestored ?? null,
      savedBlocks: result?.savedBlocks ?? null, ...(result?.savedBlocksDeleted != null ? { savedBlocksDeleted: result.savedBlocksDeleted } : {}), ...(result?.savedBlocksNote ? { savedBlocksNote: result.savedBlocksNote } : {}), restoreError: result?.restoreError ?? null,
      protocol: result?.protocol ?? null, scsi: result?.scsi ?? null, tcgStatus: result?.tcgStatus ?? null,
    },
    claim: { banner: claim.banner, tone: claim.tone, methodClass: claim.methodClass, assuranceText: claim.assuranceText, intended: claim.intended, evidence: claim.evidence, missing: claim.missing },
    // A Sanitize still running at the time limit has no finish time: the job stopped watching it.
    timeline: result?.stillRunning === true ? { started: job?.startedAt ?? null, finished: null, seconds: null, stillRunningAt: job?.finishedAt ?? null }
      : { started: job?.startedAt ?? null, finished: job?.finishedAt ?? null, seconds: job?.startedAt && job?.finishedAt ? Math.round((Date.parse(job.finishedAt) - Date.parse(job.startedAt)) / 1000) : null },
    steps: Array.isArray(result?.steps) ? result.steps : [],
    // The same read-back facts the claim used, so this row cannot contradict the banner.
    verification: rb ? { performed: rb.detail, coverage: rb.coverage, mismatches: result?.mismatches ?? null, passed: rb.passed }
      : { performed: 'not recorded', coverage: null, mismatches: null, passed: null },
    result: result?.result ?? null, error: result?.error ?? null,
    conditions: conditions ?? null,
    // The planner's notes plus what the run itself found (e.g. a drive that reports no write cache).
    warnings: [...new Set([...(Array.isArray(method.warnings) ? method.warnings : []), ...(Array.isArray(result?.warnings) ? result.warnings : [])])],
    references: ['NIST SP 800-88 Rev. 1 (2014, superseded) Table A-8; NIST SP 800-88 Rev. 2 (2025)'],
  };
  const checksum = { algorithm: 'SHA-256', of: 'canonical JSON of every field except checksum', value: sha256(body), note: 'checksum (not a signature): it shows whether this file still matches itself; anyone who edits the file can recompute it.' };
  return { ...body, checksum };
}

// Schema 2 carries `checksum`; schema 1 carried the same hash as `integrity`.
export function checksumMatches(cert) {
  const key = cert?.checksum?.value ? 'checksum' : cert?.integrity?.value ? 'integrity' : null;
  if (!key) return false;
  const { [key]: sum, signature: _sig, ...body } = cert;
  return sha256(body) === sum.value;
}
/** @deprecated use checksumMatches; kept for one release. */
export const verifyCertificate = checksumMatches;

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function signCertificate(cert, privateKey, publicKey) {
  const { signature: _old, ...body } = cert;
  const rawPub = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  const keyId = createHash('sha256').update(rawPub).digest('hex').slice(0, 16);
  const sig = cryptoSign(null, Buffer.from(canonical(body), 'utf8'), privateKey);
  return {
    ...body,
    signature: {
      algorithm: 'Ed25519',
      keyId,
      publicKeyBase64: rawPub.toString('base64'),
      value: sig.toString('base64'),
    },
  };
}

export function signatureMatches(cert, expectedPublicKey = null) {
  const sig = cert?.signature;
  if (!sig || sig.algorithm !== 'Ed25519' || typeof sig.value !== 'string' || typeof sig.publicKeyBase64 !== 'string') return false;
  const { signature: _sig, ...body } = cert;
  try {
    const rawPub = Buffer.from(sig.publicKeyBase64, 'base64');
    if (rawPub.length !== 32) return false;
    const keyObj = expectedPublicKey ?? createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]), format: 'der', type: 'spki' });
    return cryptoVerify(null, Buffer.from(canonical(body), 'utf8'), keyObj, Buffer.from(sig.value, 'base64'));
  } catch {
    return false;
  }
}

const esc = (v) => String(v ?? 'not recorded').replace(/[\u0000-\u001f\u007f-\u009f‪-‮⁦-⁩]/g, '�').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const TONE = { ok: ['#0b7a0b', '#0b5a0b', '✔'], warn: ['#b26a00', '#7a4a00', '⚠'], fail: ['#b3261e', '#8c1d18', '✖'] };
const list = (a) => (Array.isArray(a) && a.length ? a.join('; ') : null);

// A drive read with security disabled is not locked (ACS: locked needs a password).
const unlockedWhenOff = (s) => (s?.enabled === false ? { ...s, locked: false } : s);
const flags = (s) => (s ? Object.entries(s).map(([k, v]) => `${k} ${typeof v === 'boolean' ? (v ? 'yes' : 'no') : v ?? 'not read'}`).join(', ') : null);
function driveRows(cert, row) {
  const a = cert.sata, s = cert.sas;
  if (a) {
    return [row('SATA: serial from IDENTIFY', a.identifySerial), row('SATA: firmware', a.firmware), ...(a.eraseTimeEstimate ? [row('SATA: erase time the drive states', a.eraseTimeEstimate)] : []),
      row('SATA: security before (read by the app before the job)', flags(a.securityBefore)), row('SATA: security after', flags(a.securityAfter)),
      ...(a.sanitizeStart || a.sanitizeEnd ? [row('SATA: sanitize state at the start', flags(a.sanitizeStart)), row('SATA: sanitize state at the end', flags(a.sanitizeEnd))] : []),
      row('SATA: hidden area', a.hiddenArea ? (a.hiddenArea.checked ? `${a.hiddenArea.sectors} hidden sectors` : `not checked: ${a.hiddenArea.reason ?? ''}`) : null)];
  }
  if (s) {
    return [row('SAS: serial (VPD page 80h)', s.identifySerial), row('SAS: designator', s.designator), row('SAS: logical block length (bytes)', s.blockLength), row('SAS: drive reports support for this action', s.support),
      row('SAS: sanitize state at the start', flags(s.startState)), row('SAS: sanitize state at the end', flags(s.endState)), row('SAS: reads that returned no data', s.blocksWithNoData)];
  }
  return [];
}

export function certificateHtml(cert) {
  const old = cert.schema !== 2 || !cert.claim;
  // A schema 1 record predates the evidence rules: show its fields, never its old banner.
  const claim = old ? { banner: `Older certificate (schema ${cert.schema ?? '?'}): its outcome "${cert.outcome ?? '?'}" was worded before the evidence rules; read the fields below`, tone: 'warn' } : cert.claim;
  const [border, color, mark] = TONE[claim.tone] ?? TONE.fail;
  const sum = cert.checksum ?? cert.integrity ?? {};
  const row = (k, v) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`;
  const d = cert.drive ?? {}, m = cert.method ?? {}, cmd = cert.command, tl = cert.timeline ?? {}, ver = cert.verification ?? {};
  const rows = [
    row('Certificate ID', cert.certificateId), row('Issued', cert.issuedAt), row('Outcome', cert.outcome), ...(cert.experimental ? [row('Label', cert.experimental)] : []), row('Operator', cert.operator), row('Host', cert.host), row('Tool', `${cert.tool?.name ?? ''}${cert.tool?.version ? ` ${cert.tool.version}` : ''}`),
    row('Model', d.model), row('Serial (OS)', d.serial), row('Serial (Identify)', d.identifySerial), row('Firmware', d.firmware), row('Unique ID', d.uniqueId), row('Capacity (bytes)', d.sizeBytes), row('Bus', d.bus), row('Path', d.path),
    ...driveRows(cert, row),
    row('Method', m.label ?? m.id), ...(m.standard ? [row('Overwrite standard', `${m.standard.name} (${m.standard.origin}); ${m.standard.passesCompleted ?? '?'} of ${m.standard.passes} passes completed: ${(m.standard.sequence ?? []).join(', ')}`)] : []), row('Scope', m.scope), row('Command', m.command),
    ...(old ? [row('Assurance (as recorded in schema 1)', m.assurance)] : []),
    ...(cmd ? [row('Command state', cmd.state), row('Command sent', cmd.sent), row('Test blocks written', cmd.markersWritten), row('Test blocks restored', cmd.markersRestored), row('Saved original blocks', cmd.savedBlocksDeleted === true ? 'deleted after the read-back passed' : cmd.savedBlocksNote ? `NOT deleted. ${cmd.savedBlocksNote}` : cmd.savedBlocks), ...(cmd.restoreError ? [row('Restore error', cmd.restoreError)] : []),
      ...(cmd.protocol ? [row('Windows pass-through status', JSON.stringify(cmd.protocol))] : []), ...(cmd.scsi ? [row('SCSI status', JSON.stringify(cmd.scsi))] : []), ...(cmd.tcgStatus != null ? [row('TCG method status', cmd.tcgStatus)] : []),
    ] : []),
    ...(old ? [] : [row('Method class', claim.methodClass ?? 'not established'), row('Method class detail', claim.assuranceText), row('Intended method class (planner)', String(claim.intended ?? '').replace(/^Intended method class \(planner\): /, '')), row('Evidence', list(claim.evidence)), row('Not covered', list(claim.missing))]),
    row('Started', tl.started), ...(tl.stillRunningAt ? [row('Finished', 'no; the Sanitize was still running in the drive'), row('Last watched', tl.stillRunningAt)] : [row('Finished', tl.finished), row('Duration (s)', tl.seconds)]),
    row('Read-back', typeof ver.performed === 'string' ? ver.performed : JSON.stringify(ver.performed ?? null)), ...(ver.coverage ? [row('Read-back coverage', ver.coverage)] : []), row('Verification passed', ver.passed),
    row('Executor message', cert.result), ...(cert.error ? [row('Error', cert.error)] : []),
  ].join('');
  const c = cert.conditions;
  const cond = c ? `<h2>Drive conditions during the job</h2><table>${[row('Samples', c.samples), row('Temperature', c.tempMinC != null ? `${c.tempMinC} to ${c.tempMaxC} °C${c.warningC != null ? ` (drive warning ${c.warningC} °C, critical ${c.criticalC} °C)` : ''}` : null), row('Minutes above warning temperature (drive counter)', c.minutesAboveWarning), row('Thermal throttling (drive counters, seconds)', c.throttleSeconds), row('Write speed average / peak (MB/s)', c.writeAvgMBs != null ? `${c.writeAvgMBs} / ${c.writePeakMBs}` : null)].join('')}</table>` : '';
  const steps = cert.steps?.length ? `<h2>Steps reported by the executor</h2><ol>${cert.steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>` : '';
  const warns = cert.warnings?.length ? `<h2>Method notes</h2><ul>${cert.warnings.map((s) => `<li>${esc(s)}</li>`).join('')}</ul>` : '';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Erase certificate ${esc(cert.certificateId)}</title>
<style>body{font:15px system-ui,sans-serif;max-width:900px;margin:2em auto;padding:0 1em;color:#1d2026}h1{font-size:1.5em;margin-bottom:.2em}.banner{padding:.8em 1em;border:2px solid ${border};color:${color};font-weight:600;margin:1em 0}table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;border-bottom:1px solid #d6d6d6;padding:.5em;overflow-wrap:anywhere}th{width:30%;color:#444}code{font-size:12px}.small{font-size:12px;color:#555}</style></head><body>
<h1>Flash Eraser erase certificate</h1><div class="banner">${mark} ${esc(claim.banner)}</div><table>${rows}</table>${cond}${steps}${warns}
<h2>Checksum (not a signature)</h2><p class="small">${esc(sum.algorithm)} of ${esc(sum.of)}: <code>${esc(sum.value)}</code>. ${esc(sum.note)}</p>
<p class="small">References: ${(cert.references ?? []).map(esc).join('; ')}.</p></body></html>`;
}
