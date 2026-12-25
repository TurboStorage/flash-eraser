import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { windowsEraseScript, reinitializeMediaBuffer } from '../../src/windows/win-erase.js';
import { overwriteScript } from '../../src/windows/win-overwrite.js';
import { runPowerShell, tempJobs, fixtureScript, COUNTERS_PS, parseTwo, ADMIN_ACL_FIXTURE_PS } from '../kits/ps-fixture.js';

// The REAL generated executor PowerShell runs against managed in-memory fakes (ps-fixture.js): the
// classification, the nothing-changed check and the restore guard run as written, not re-typed.
const skip = process.platform !== 'win32';
const N = '12345678-aaaa-bbbb-cccc-1234567890ab';
// Sanitize Status log readings "SSTAT,SCDW10": 257 = SOS 1 + GDE 1 (the state before our writes), 1 = SOS 1
// with GDE cleared by our marker writes (the armed reading), 2 = in progress.
const BEFORE = '257,0', ARMED = '1,0';

// serial: what Get-Disk reports for the disk at the identity re-read before a send (the confirmed serial is 'S');
// serial2: what Identify reports on its second read, the re-read before the send (the first read gives 'I').
function runErase({ method = 'sanitize-block', route = 'nvme', plan = 'unexpected', scsi = 'unexpected', reinit = 'ok', logs, failLogs = '', setup = '', timeLimit = null, winPE = true, serial = 'S', serial2 = null, idFail2 = false }) {
  // IdFrom: the Identify read number that answers with Serial2 / fails. Erase script read order: self-test gate, Identify check,
  // re-read before the markers, re-read before the send. 3 = the re-read before the markers.
  setup = `${ADMIN_ACL_FIXTURE_PS}\n[FlashEraserNvme]::IdFrom = 3; ${setup}`;
  const jobs = tempJobs();
  try {
    const backupPath = join(jobs.dir, `${N}.markers.json`), armedPath = join(jobs.dir, `${N}.armed.json`);
    const manifestPath = join(jobs.dir, N, 'manifest.json'); mkdirSync(join(jobs.dir, N)); // the protected job folder (created before the start in production)
    const s = windowsEraseScript(1, method, { diskSerial: 'S', identifySerial: 'I', route, nonce: N, backupPath, manifestPath, pollSeconds: 1, settleSeconds: 0 });
    const disk = `function Get-Disk { param($Number) [pscustomobject]@{ IsOffline = [FlashEraserPrep]::Offline; SerialNumber = $(if ([FlashEraserPrep]::Offline) { '${serial}' } else { 'S' }); UniqueId = ''; IsSystem = $false; IsBoot = $false } }`;
    const ps = fixtureScript(s, { start: 'try {\n  $o.build =', timeLimit, winPE,
      setup: `[FlashEraserPassthru]::Plan = '${plan}'; [FlashEraserScsi]::Plan = '${scsi}'; [FlashEraserReinit]::Plan = '${reinit}'; [FlashEraserNvme]::SetLogs('${logs}'); [FlashEraserNvme]::FailLogs = '${failLogs}'; [FlashEraserNvme]::Serial2 = ${serial2 == null ? '$null' : `'${serial2}'`}; [FlashEraserNvme]::IdFailSecond = ${idFail2 ? '$true' : '$false'}\n${setup}\n${disk}`, after: COUNTERS_PS });
    const { result, counters } = parseTwo(runPowerShell(ps));
    const read = (f) => (existsSync(f) ? JSON.parse(readFileSync(f, 'utf8').replace(/^﻿/, '')) : null);
    return { result, counters, saved: read(backupPath), armed: read(armedPath), manifest: read(manifestPath) };
  } finally { jobs.done(); }
}
const state = (r) => ({ sent: r.sent, commandState: r.commandState, markersWritten: r.markersWritten, markersRestored: r.markersRestored, nowOffline: r.nowOffline });
const RESTORED_ONLINE = (cs) => ({ sent: false, commandState: cs, markersWritten: true, markersRestored: true, nowOffline: false });
const UNKNOWN_OFFLINE = { sent: null, commandState: 'unknown', markersWritten: true, markersRestored: false, nowOffline: true };

test('fixture: Send throws before the IOCTL (device open failed) -> not-sent, restored, online', { skip }, () => {
  const { result, counters, saved } = runErase({ plan: 'throw-open', logs: [BEFORE, ARMED].join(';') });
  assert.deepEqual(state(result), RESTORED_ONLINE('not-sent'));
  assert.equal(saved.blocks.length, 3); assert.equal(saved.method, 'sanitize-block'); assert.equal(saved.jobId, N); assert.equal(saved.identifySerial, 'I'); assert.equal(saved.before.sos, 1); assert.equal(saved.before.gde, 1);
  assert.equal(counters.sends, 1); assert.equal(counters.scsiCalls, 0);
  assert.match(result.result ?? result.error, /not sent/i);
});

test('fixture: Send throws after the IOCTL was issued -> unknown, offline, nothing restored', { skip }, () => {
  const { result, counters } = runErase({ plan: 'throw-after', logs: [BEFORE, ARMED].join(';') });
  assert.deepEqual(state(result), UNKNOWN_OFFLINE); assert.equal(counters.writes, 3, 'only the 3 marker writes');
});

test('fixture: armed log unreadable -> not-sent, restored, online; no command', { skip }, () => {
  const { result, counters, armed } = runErase({ plan: 'success', logs: BEFORE, failLogs: '2,3' }); // both property ids
  assert.deepEqual(state(result), RESTORED_ONLINE('not-sent')); assert.equal(counters.sends, 0); assert.equal(armed, null);
  assert.match(result.error, /not read after the marker writes/);
});

test('fixture: armed log shows a sanitize in progress -> not-sent, restored, online; no command', { skip }, () => {
  const { result, counters } = runErase({ plan: 'success', logs: [BEFORE, '2,0'].join(';') });
  assert.deepEqual(state(result), RESTORED_ONLINE('not-sent')); assert.equal(counters.sends, 0);
});

for (const plan of ['rs3', 'rsff']) {
  test(`fixture: ReturnStatus ${plan === 'rs3' ? 3 : 'FFh'} + log equal to the armed reading + markers intact -> refused, restored, online, no SCSI call`, { skip }, () => {
    const { result, counters, armed } = runErase({ plan, logs: [BEFORE, ARMED].join(';') });
    assert.deepEqual(state(result), RESTORED_ONLINE('refused'));
    assert.equal(counters.scsiCalls, 0); assert.equal(counters.sends, 1);
    assert.equal(armed.armed.gde, 0); assert.equal(result.nothingChanged.ok, true); assert.equal(result.protocol.form, 'rejected');
    assert.match(result.error, /--route scsi \(its own preview and confirmation\)/);
    assert.deepEqual(counters.writeLog.slice(3).sort(), counters.writeLog.slice(0, 3).sort(), 'restore writes the same 3 offsets');
  });
}

test('fixture: ReturnStatus 3 with GDE still 1 after the markers -> unknown, offline, not restored', { skip }, () => {
  const { result } = runErase({ plan: 'rs3', logs: [BEFORE, BEFORE].join(';') });
  assert.deepEqual(state(result), UNKNOWN_OFFLINE);
  assert.ok(result.nothingChanged.reasons.some((x) => /did not clear Global Data Erased/.test(x)));
});

test('fixture: ReturnStatus 3 but the log changed after the command -> unknown, offline, not restored', { skip }, () => {
  const { result } = runErase({ plan: 'rs3', logs: [BEFORE, ARMED, '1,2'].join(';') });
  assert.deepEqual(state(result), UNKNOWN_OFFLINE);
  assert.ok(result.nothingChanged.reasons.some((x) => /scdw10 changed/.test(x)));
});

test('fixture: ReturnStatus 3 but a marker read fails during the check -> unknown, offline', { skip }, () => {
  const { result } = runErase({ plan: 'rs3', logs: [BEFORE, ARMED].join(';'), setup: '[FlashEraserVerify]::FailReadsAfterSend = $true' });
  assert.deepEqual(state(result), UNKNOWN_OFFLINE);
  assert.ok(result.nothingChanged.reasons.some((x) => /not readable/.test(x)));
});

for (const plan of ['rs2', 'rs5', 'rs8', 'h10', 'timeout']) {
  test(`fixture: ${plan} with the log unchanged -> unknown (never refused), offline, not restored`, { skip }, () => {
    const { result, counters } = runErase({ plan, logs: [BEFORE, ARMED].join(';') });
    assert.deepEqual(state(result), UNKNOWN_OFFLINE);
    assert.equal(result.protocol.form, 'transport'); assert.equal(counters.scsiCalls, 0); assert.equal(counters.writes, 3);
  });
}

test('fixture: timeout but the log shows a sanitize in progress -> sent, polled to the end', { skip }, () => {
  const { result } = runErase({ plan: 'timeout', logs: [BEFORE, ARMED, '2,2', '2,2', '257,2'].join(';') });
  assert.equal(result.commandState, 'sent'); assert.equal(result.sent, true); assert.match(result.protocolNote, /shows this sanitize/);
  assert.equal(result.seenInProgress, true); assert.equal(result.sanitizeFinal, 1); assert.equal(result.nowOffline, false);
  assert.ok(result.verify, 'the read-back runs and is recorded');
});

test('fixture: Win32 317 with ReturnStatus 0, but the log changed -> treated as this sanitize, never refused', { skip }, () => {
  const { result } = runErase({ plan: 'h10', logs: [BEFORE, ARMED, '257,2'].join(';') });
  assert.equal(result.commandState, 'sent'); assert.equal(result.markersRestored, false);
});

test('fixture: a sanitize finished before the first poll (GDE 0 -> 1, same SCDW10) is confirmed and verified', { skip }, () => {
  const { result } = runErase({ plan: 'success', logs: ['257,2', '1,2', '257,2'].join(';') });
  assert.equal(result.commandState, 'sent'); assert.equal(result.unconfirmed, false); assert.equal(result.ok, true);
  assert.equal(result.verify.passed, true); assert.equal(result.sanitizeEvidence.gdeArmed, 0); assert.equal(result.sanitizeEvidence.gdeFinal, 1);
  assert.equal(result.nowOffline, false);
});

test('fixture: same log as the armed reading (GDE 0 -> 0) is unconfirmed, and the read-back is still recorded', { skip }, () => {
  const { result } = runErase({ plan: 'success', logs: ['257,2', '1,2', '1,2'].join(';') });
  assert.equal(result.unconfirmed, true); assert.equal(result.ok, false); assert.ok(result.verify);
});

test('fixture: Sanitize overwrite refused -> refused, restored, and no other route offered', { skip }, () => {
  const { result } = runErase({ method: 'sanitize-overwrite', plan: 'rs3', logs: [BEFORE, ARMED].join(';') });
  assert.deepEqual(state(result), RESTORED_ONLINE('refused')); assert.doesNotMatch(result.error, /--route scsi/);
});

test('fixture: namespace scope: allocated list differs, or cannot be read -> refused before any write', { skip }, () => {
  for (const setup of ['[FlashEraserNvme]::Nn = 4; [FlashEraserNvme]::Oacs = 8; [FlashEraserNvme]::Allocated = [uint32[]]@(1, 2)', '[FlashEraserNvme]::Nn = 4; [FlashEraserNvme]::Oacs = 8; [FlashEraserNvme]::AllocatedFails = $true', '[FlashEraserNvme]::Nn = 2; [FlashEraserNvme]::Active = [uint32[]]@(1, 2)', '[FlashEraserNvme]::Cmic = 2']) {
    const { result, counters } = runErase({ plan: 'success', logs: BEFORE, setup });
    assert.equal(result.commandState, 'not-sent', setup); assert.equal(result.markersWritten, false); assert.equal(counters.writes, 0); assert.equal(counters.sends, 0);
    assert.match(result.error, /refusing/);
  }
  const ok = runErase({ plan: 'success', logs: ['257,2', '1,2', '257,2'].join(';'), setup: '[FlashEraserNvme]::Nn = 4; [FlashEraserNvme]::Oacs = 8; [FlashEraserNvme]::Allocated = [uint32[]]@(1)' });
  assert.equal(ok.result.ok, true, 'allocated list equal to the active list passes'); assert.deepEqual(ok.result.allocatedNamespaceIds, [1]);
});

// Route scsi: chosen explicitly; never reached from the NVMe route.
test('fixture route scsi: ILLEGAL REQUEST + nothing changed -> refused, restored, online; no NVMe send', { skip }, () => {
  const { result, counters } = runErase({ route: 'scsi', scsi: 'sense5', logs: [BEFORE, ARMED].join(';') });
  assert.deepEqual(state(result), RESTORED_ONLINE('refused')); assert.equal(result.fallbackRefused, 'sense 5/36/0'); assert.equal(counters.sends, 0);
});
test('fixture route scsi: timeout, then a poll sees in progress -> sent', { skip }, () => {
  const { result } = runErase({ route: 'scsi', scsi: 'timeout', logs: [BEFORE, ARMED, '2,2', '257,2'].join(';') });
  assert.equal(result.commandState, 'sent'); assert.equal(result.sanitizeFinal, 1); assert.equal(result.nowOffline, false);
});
test('fixture route scsi: timeout and no change by the time limit -> unknown, offline', { skip }, () => {
  const { result } = runErase({ route: 'scsi', scsi: 'timeout', logs: [BEFORE, ARMED].join(';'), timeLimit: 1 });
  assert.deepEqual(state(result), UNKNOWN_OFFLINE); assert.match(result.error, /no change by the time limit/);
});
test('fixture route scsi: timeout past the whole time limit still polls and follows a running sanitize to its end', { skip }, () => {
  const { result, counters } = runErase({ route: 'scsi', scsi: 'timeout', logs: [BEFORE, ARMED, '2,2', '2,2', '257,2'].join(';'), timeLimit: 0 });
  assert.equal(result.commandState, 'sent'); assert.equal(result.sanitizeFinal, 1); assert.equal(result.seenInProgress, true); assert.equal(result.ok, true); assert.equal(result.nowOffline, false);
  assert.equal(counters.scsiCalls, 1, 'one send');
});
test('fixture route scsi: Windows reports success but the log never changes -> unconfirmed, never ok', { skip }, () => {
  const { result } = runErase({ route: 'scsi', scsi: 'ok', logs: [BEFORE, ARMED].join(';') });
  assert.equal(result.unconfirmed, true); assert.equal(result.ok, false);
});
test('fixture route nvme outside WinPE: refused before any lock, offline or write; nothing sent', { skip }, () => {
  const { result, counters, saved } = runErase({ route: 'nvme', plan: 'success', logs: [BEFORE, ARMED].join(';'), winPE: false });
  assert.match(result.error, /full Windows blocks NVMe Sanitize/); assert.equal(result.commandState, 'not-sent'); assert.equal(result.markersWritten, false); assert.equal(result.nowOffline, false);
  assert.equal(counters.sends + counters.scsiCalls, 0); assert.equal(counters.writes, 0); assert.equal(saved, null);
  assert.ok(!(counters.prep ?? []).some((c) => /lock|dismount|offline/i.test(c) && !/unlock/i.test(c)), JSON.stringify(counters.prep));
});
test('fixture route scsi: not issued -> not-sent, restored, online', { skip }, () => {
  const { result } = runErase({ route: 'scsi', scsi: 'not-issued', logs: [BEFORE, ARMED].join(';') });
  assert.deepEqual(state(result), RESTORED_ONLINE('not-sent'));
});
test('fixture route scsi: clean completion -> sent, confirmed by GDE, verified', { skip }, () => {
  const { result } = runErase({ route: 'scsi', scsi: 'ok', logs: [BEFORE, ARMED, '257,2'].join(';') });
  assert.equal(result.commandState, 'sent'); assert.equal(result.ok, true); assert.equal(result.nowOffline, false);
});

test('fixture reinitialize: the struct carries the send timeout (not 0), SanitizeMethod Block and the 0x10 exit bit', { skip }, () => {
  const { counters } = runErase({ route: 'reinitialize', logs: [BEFORE, ARMED].join(';'), timeLimit: 1 });
  assert.equal(counters.reinit, 1, 'one reinitialize send');
  assert.equal(counters.reinitBuf, reinitializeMediaBuffer('sanitize-block', 1800).toString('hex').toUpperCase());
});

test('fixture: the disk serial changes before the send -> nothing sent, no restore onto that disk, left offline', { skip }, () => {
  for (const route of ['nvme', 'scsi', 'reinitialize']) {
    const { result, counters } = runErase({ route, plan: 'success', scsi: 'ok', reinit: 'ok', logs: [BEFORE, ARMED].join(';'), serial: 'CHANGED' });
    assert.equal(counters.sends + counters.scsiCalls + counters.reinit, 0, `${route}: no command sent`);
    assert.deepEqual(state(result), { sent: false, commandState: 'not-sent', markersWritten: false, markersRestored: false, nowOffline: true }, route);
    assert.equal(counters.writes, 0, `${route}: no marker written (the re-read is before the first write)`);
    assert.match(result.error, /identity changed before the send/, route);
  }
});

test('fixture: the Identify serial changes before the send -> nothing sent, no restore, left offline', { skip }, () => {
  for (const route of ['nvme', 'scsi', 'reinitialize']) {
    const { result, counters } = runErase({ route, plan: 'success', scsi: 'ok', reinit: 'ok', logs: [BEFORE, ARMED].join(';'), serial2: 'OTHER' });
    assert.equal(counters.sends + counters.scsiCalls + counters.reinit, 0, `${route}: no command sent`);
    assert.deepEqual(state(result), { sent: false, commandState: 'not-sent', markersWritten: false, markersRestored: false, nowOffline: true }, route);
    assert.equal(counters.writes, 0, `${route}: no marker written`);
    assert.match(result.error, /Identify serial changed before the send/, route);
  }
});

test('fixture: Identify cannot be re-read before the send (the serial still matches) -> nothing sent, markers restored, online', { skip }, () => {
  for (const route of ['nvme', 'scsi', 'reinitialize']) {
    const { result, counters } = runErase({ route, plan: 'success', scsi: 'ok', reinit: 'ok', logs: [BEFORE, ARMED].join(';'), idFail2: true });
    assert.equal(counters.sends + counters.scsiCalls + counters.reinit, 0, `${route}: no command sent`);
    assert.deepEqual(state(result), { sent: false, commandState: 'not-sent', markersWritten: false, markersRestored: false, nowOffline: false }, route);
    assert.equal(counters.writes, 0, `${route}: refused before the first marker write, so nothing to restore`);
    assert.match(result.error, /Identify not re-read/, route);
  }
});

const CHANGED_OFFLINE = { sent: false, commandState: 'not-sent', markersWritten: false, markersRestored: false, nowOffline: true };
// Device Self-test (NVMe Base 2.4 section 5.2.13.1.7): log 06h is read before the locks and the marker writes; a running
// test or an unreadable log refuses with nothing written. The fake answers log 06h from SelfTestCur / SelfTestPct.
for (const setup of ['[FlashEraserNvme]::Oacs = 0x10; [FlashEraserNvme]::SelfTestCur = 2; [FlashEraserNvme]::SelfTestPct = 70']) {
  for (const route of ['nvme', 'scsi', 'reinitialize']) {
    test(`fixture self-test gate (sanitize ${route}): a running extended self-test refuses before any write or command`, { skip }, () => {
      const { result, counters } = runErase({ route, plan: 'success', scsi: 'ok', reinit: 'ok', logs: [BEFORE, ARMED].join(';'), setup });
      assert.match(result.error, /extended self-test is running \(70%\); abort it first/, route);
      assert.equal(counters.writes, 0, `${route}: no marker written`); assert.equal(counters.sends + counters.scsiCalls + counters.reinit, 0, `${route}: no command`);
      assert.equal(counters.prep.includes('lock'), false, `${route}: no lock`);
    });
  }
}
test('fixture self-test gate (sanitize): an unreadable log 06h refuses before any write (unknown is not none)', { skip }, () => {
  const { result, counters } = runErase({ plan: 'success', logs: [BEFORE, ARMED].join(';'), setup: '[FlashEraserNvme]::Oacs = 0x10; [FlashEraserNvme]::FailSelfTest = $true' });
  assert.match(result.error, /self-test log 06h not read/); assert.equal(counters.writes, 0); assert.equal(counters.sends, 0);
});
// The gate reads Identify first and asks for log 06h only when OACS bit 4 (Device Self-test) is set
// (NVMe Base 2.4 Figure 275 OACS; section 5.2.13.1.7). A drive without self-test support passes with the log unread.
test('fixture self-test gate: a drive without Device Self-test support (OACS bit 4 clear) passes even when log 06h cannot be read', { skip }, () => {
  const { result, counters } = runErase({ plan: 'success', logs: [BEFORE, ARMED].join(';'), setup: '[FlashEraserNvme]::Oacs = 0; [FlashEraserNvme]::FailSelfTest = $true' });
  assert.doesNotMatch(result.error ?? '', /self-test/, 'the gate does not refuse');
  assert.ok(counters.writes > 0, 'the run reached the marker writes');
});
test('script order: each destructive Windows script reads log 06h after the disk checks and before the lock', { skip: false }, () => {
  const e = windowsEraseScript(1, 'sanitize-block', { diskSerial: 'S', identifySerial: 'I', route: 'nvme', nonce: N, backupPath: 'x.json' });
  const o = overwriteScript(1, { diskSerial: 'S', seed: 1n });
  for (const [name, s] of [['erase', e], ['overwrite', o]]) {
    const gate = s.indexOf('[FlashEraserNvme]::Open(1); $sl = $null'), lock = s.indexOf('[FlashEraserPrep]::LockAll');
    assert.ok(gate > 0 && lock > gate, `${name}: gate before LockAll`);
    assert.ok(s.indexOf("$o.volumes = $vols") < gate, `${name}: gate after the disk checks`);
  }
});

// Erase side: the elevated erase writes the restore manifest after reading the three original blocks and
// before its marker writes. It must agree with the saved-blocks record: the same offsets and the SHA-256 of each saved block.
test('fixture: the erase writes the restore manifest (offsets and SHA-256 of the saved blocks) before the markers', { skip }, () => {
  const { saved, manifest, counters } = runErase({ plan: 'success', logs: [BEFORE, ARMED].join(';') });
  assert.ok(manifest, 'manifest written');
  assert.equal(manifest.jobId, N); assert.equal(manifest.serial, saved.serial); assert.equal(manifest.size, saved.size);
  assert.deepEqual(manifest.offsets, saved.blocks.map((b) => b.offset));
  assert.deepEqual(manifest.sha256, saved.blocks.map((b) => createHash('sha256').update(Buffer.from(b.data, 'base64')).digest('hex')));
  assert.ok(counters.writes >= 3, 'the markers were written after the manifest');
});

// The erase checks the manifest folder before it writes the manifest (refusal before any marker).
test('erase: a reparse point in the manifest folder is refused before the manifest or any marker is written', { skip }, () => {
  const r = runErase({ method: 'sanitize-block', route: 'nvme', logs: BEFORE, setup: 'function Get-Item { param($LiteralPath, [switch]$Force) [pscustomobject]@{ Attributes = [IO.FileAttributes]::ReparsePoint } }' });
  assert.equal(r.manifest, null); assert.equal(r.result.sent, false);
  assert.match(String(r.result.error), /reparse point \(link or junction\)/);
});

// Data samples: hashes of blocks that held data before the run are compared after it.
const OK_LOGS = [BEFORE, ARMED, '257,2'].join(';');
const dataRun = (method, after, dlfeat) => runErase({ method, route: 'scsi', scsi: 'ok', logs: OK_LOGS, setup: `[FlashEraserVerify]::Data = $true; [FlashEraserVerify]::After = '${after}'; [FlashEraserNvme]::Dlfeat = ${dlfeat}` }).result;
test('fixture data samples: 64 blocks with data are recorded before the first write and none reads the same after the erase', { skip }, () => {
  const r = dataRun('sanitize-block', 'zeros', 1);
  assert.equal(r.dataSamplesBefore, 64); assert.equal(r.verify.dataSamples, 64); assert.equal(r.verify.dataSurvived, 0); assert.equal(r.verify.expect, 'zeros'); assert.equal(r.ok, true);
  assert.ok(r.steps.findIndex((s) => /before the first write/.test(s)) < r.steps.findIndex((s) => /marker blocks/.test(s)));
});
test('fixture data samples: old data that still reads back fails the run, for every method and even when the drive promises no pattern', { skip }, () => {
  for (const method of ['sanitize-block', 'sanitize-crypto']) {
    const r = dataRun(method, 'kept', 0);
    assert.equal(r.verify.passed, false, method); assert.ok(r.verify.dataSurvived > 0); assert.equal(r.verify.markersLeft, 0, 'the markers alone would have passed');
  }
});
test('fixture crypto erase: blocks that read as something other than the pattern pass when the old data is gone; a block erase does not', { skip }, () => {
  const c = dataRun('sanitize-crypto', 'garbage', 1);
  assert.equal(c.verify.passed, true); assert.ok(c.verify.patternOff > 0); assert.equal(c.verify.samplesOff, 0); assert.equal(c.ok, true);
  const b = dataRun('sanitize-block', 'garbage', 1);
  assert.equal(b.verify.passed, false); assert.ok(b.verify.samplesOff > 0);
});
test('fixture data samples: a blank disk has none, and the run still passes on the other checks', { skip }, () => {
  const { result } = runErase({ route: 'scsi', scsi: 'ok', logs: OK_LOGS });
  assert.equal(result.dataSamplesBefore, 0); assert.equal(result.verify.dataSamples, 0); assert.equal(result.verify.passed, true);
});
