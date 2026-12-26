import test from 'node:test';
import { resolvePsid } from '../../src/tcg/tcg-erase.js';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { writeFileSync, mkdirSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { writeScriptFile, removeScriptFile, scriptLaunchArgs, LOADER_MAX_CHARS } from '../../src/windows/win-script-file.js';
import { argvLength } from '../../src/windows/win-erase.js';
import { windowsTcgHelperScript, windowsTcgTransport, windowsTcgReadTransport, runWindowsTcgRevert, classifyRevert, recordingTransport } from '../../src/windows/win-tcg.js';
import { commandLineLength, COMMAND_LINE_LIMIT, assertCommandLine } from '../../src/windows/win-erase.js';
import { windowsPowershellPath } from '../../src/drives/devices.js';
// Manifest folders for the Revert tests stay inside the test job folder (never the app data folder); the fake create skips the SDDL.
const manifestOpts = (dir) => ({ base: join(dir, 'manifests'), top: dir, create: (p) => mkdirSync(p, { recursive: true }) });
import { UID, frame, unframe, uint, decodeTokens, revertPayload, startSessionPayload, endSessionPayload } from '../../src/tcg/tcg-session.js';
import { planErase } from '../../src/erase/erase-plan.js';
import { main, parseArgs } from '../../tools/tcg-erase-win.mjs';
import { runPowerShell, tempJobs, fixtureScript, COUNTERS_PS, discoveryHex, loaderFile } from '../kits/ps-fixture.js';

const JOB = '12345678-1234-1234-1234-123456789abc';

test('helper script: identity, Identify serial, CMIC and namespace checks, Discovery, then lock, offline, saved blocks, markers; serials passed encoded', () => {
  const s = windowsTcgHelperScript(3, 'SER-1', 'abcdef12-3456', { identifySerial: 'IDSER-9', backupPath: 'C:\\x\\j.markers.json' });
  const order = ['Get-Disk -Number 3', 'refusing: system or boot disk', '[FlashEraserNvme]::Query($h, $prop, 1, 1, 0, 4096)', 'identity mismatch: Identify reports serial', 'CMIC bit 1', '& $nsl 2', '& $nsl 0x10',
    '[FlashEraserSec]::Open(3)', '$o.lockingBefore = Get-Locking', '[FlashEraserSec]::Close()', 'has no Locking feature', 'LockAll', 'DismountAll()', 'SetOffline(3, $true)', '[IO.FileMode]::CreateNew', 'savedBlocks = $backupPath', "Marker('abcdef12-3456'", '[FlashEraserSec]::Open(3)', 'ready = $true',
    "$q.op -eq 'send'", "$q.op -eq 'verify-unchanged'", "$q.op -eq 'restore'", 'UnlockAll()', 'SetOffline(3, $false)'];
  let at = 0; for (const k of order) { const i = s.indexOf(k, at); assert.ok(i >= 0, `missing or out of order: ${k}`); at = i; }
  assert.ok(!s.includes('SER-1') && !s.includes('IDSER-9')); assert.match(s, /cdb\[0\] = \(byte\)\(output \? 0xB5 : 0xA2\); cdb\[1\] = 0x01/);
  assert.match(s, /if \(-not \$mayRestore\) \{ Reply @\{ ok = \$false; error = 'restore refused/);
  assert.match(s, /^\$online = \$false$/m, 'stdin closing without "end" leaves the disk offline');
  assert.throws(() => windowsTcgHelperScript(3, "x'\n", 'abcdef12-3456', { identifySerial: 'I' }), /serial/);
  assert.throws(() => windowsTcgHelperScript(3, 'S', 'abcdef12-3456'), /serial/, 'Identify serial required');
});

// Script files for the transport tests go to a temp folder the test owns (never data\scripts); t.after removes it.
function tmpScripts(t) {
  const dir = mkdtempSync(join(tmpdir(), 'fe-tcg-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return { base: join(dir, 'scripts'), top: dir, create: (p) => mkdirSync(p) };
}

test('transport speaks one JSON line per request and reply; start failures carry the reply', async (ctx) => {
  const scriptOpts = tmpScripts(ctx);
  const mk = () => { const stdin = new PassThrough(), stdout = new PassThrough(); return { stdin, stdout, child: Object.assign(new EventEmitter(), { stdin, stdout, stderr: new PassThrough() }) }; };
  const { stdin, stdout, child } = mk(), lines = [];
  stdin.setEncoding('utf8'); stdin.on('data', (l) => { for (const x of l.trim().split('\n')) { const q = JSON.parse(x); lines.push(q);
    stdout.write(JSON.stringify(q.op === 'recv' ? { ok: true, data: Buffer.from('reply').toString('base64') } : q.op === 'end' ? { ended: true, nowOffline: false } : { ok: true }) + '\n'); } });
  const p = windowsTcgTransport(3, 'S', { spawnFn: () => child, identifySerial: 'I', nonce: JOB, backupPath: 'C:\\j.json', scriptOpts });
  stdout.write('WARNING: not json\n' + JSON.stringify({ ready: true, volumes: 0, lockingBefore: { raw: 7 } }) + '\n');
  const t = await p;
  assert.equal(t.ready.lockingBefore.raw, 7);
  await t.send(0x7fe, Buffer.from([1, 2]));
  assert.equal((await t.recv(0x7fe)).toString(), 'reply');
  assert.deepEqual(await t.end(true), { ended: true, nowOffline: false });
  assert.deepEqual(lines.map((l) => l.op), ['send', 'recv', 'end']); assert.equal(lines[0].data, 'AQI='); assert.equal(lines[0].comId, 0x7fe);
  const f = mk(); const q = windowsTcgTransport(3, 'S', { spawnFn: () => f.child, identifySerial: 'I', nonce: JOB, backupPath: 'C:\\j.json', scriptOpts });
  f.stdout.write(JSON.stringify({ ready: false, error: 'lock failed: in use', markersWritten: false, commandState: 'not-sent' }) + '\n');
  await assert.rejects(q, (e) => e.startReply?.markersWritten === false && /lock failed/.test(e.message));
  const g = mk(); const r = windowsTcgTransport(3, 'S', { spawnFn: () => g.child, identifySerial: 'I', nonce: JOB, backupPath: 'C:\\j.json', scriptOpts });
  g.child.emit('exit', 1);
  await assert.rejects(r, (e) => e.noReply === true);
});

// A fake TPer (as in tcg-erase.test.js): StartSession -> SyncSession, Get MSID -> PIN, Revert -> status, FA or a send failure.
function fakeTper({ revertReply = 'ok', startStatus = 0, endFails = false } = {}) {
  let pending = null, tsnNext = 0x2000;
  const hex = (x) => x?.type === 'bytes' ? x.value.toString('hex').toUpperCase() : null;
  return { send: async (comId, buf) => {
    const t = decodeTokens(unframe(buf).payload); const ok = Buffer.from('F9F0000000F1', 'hex');
    if (t[0].value === 0xfa) { if (endFails) throw new Error('SCSI status 0x02'); pending = Buffer.from('FA', 'hex'); return; }
    if (hex(t[2]) === UID.StartSession) pending = Buffer.concat([Buffer.from('F8A800000000000000FFA8000000000000FF03F0', 'hex'), uint(105), uint(tsnNext++), Buffer.from(`F1F9F0${startStatus.toString(16).padStart(2, '0')}0000F1`, 'hex')]);
    else if (hex(t[2]) === UID.Get) pending = Buffer.concat([Buffer.from('F0F0F203', 'hex'), Buffer.from([0xad]), Buffer.from('MSID-PIN-0001'), Buffer.from('F3F1F1', 'hex'), ok]);
    else if (hex(t[2]) === UID.Revert) {
      if (revertReply === 'send-fails') throw new Error('SCSI status 0x02');
      if (revertReply === 'recv-fails') { pending = 'fail'; return; }
      pending = revertReply === 'closed' ? Buffer.from('FA', 'hex') : revertReply === 'refused' ? Buffer.from('F0F1F9F0010000F1', 'hex') : Buffer.concat([Buffer.from('F0F1', 'hex'), ok]);
    }
  }, recv: async (comId) => { if (pending === 'fail') throw new Error('helper exited'); if (!pending) return Buffer.alloc(2048); const f = frame(pending, { comId }); pending = null; return f; } };
}
function fakeTransport(tper, { unchanged = true, restoreFails = false, startReply = null, noReply = false } = {}) {
  const calls = [];
  const fn = async (disk, serial, opts) => {
    calls.push({ op: 'start', opts });
    if (startReply) throw Object.assign(new Error(startReply.error), { startReply });
    if (noReply) throw Object.assign(new Error('the helper stopped before it was ready'), { noReply: true });
    // Every send is recorded; an EndSession (bare FA token) shows as 'end-session' in ops().
    const send = async (c, d) => { calls.push({ op: decodeTokens(unframe(d).payload)[0].value === 0xfa ? 'end-session' : 'send' }); return tper.send(c, d); };
    return { ready: { ready: true, markersWritten: true, savedBlocks: opts.backupPath, lockingBefore: { raw: 7, lockingEnabled: true } }, send, recv: tper.recv,
      check: async () => { calls.push({ op: 'check' }); return { passed: true, expect: 'any', markersLeft: 0, signatures: [], samples: 67, samplesOff: 0 }; },
      discovery: async () => { calls.push({ op: 'discovery' }); return { raw: 1, lockingEnabled: false }; },
      verifyUnchanged: async () => { calls.push({ op: 'verify-unchanged' }); return { ok: true, unchanged, reasons: unchanged ? [] : ['marker at 1048576 no longer reads back as written'] }; },
      restore: async () => { calls.push({ op: 'restore' }); if (restoreFails) throw new Error('original block read-back failed at 1048576'); return { ok: true, markersRestored: true }; },
      end: async (online) => { calls.push({ op: 'end', online }); return { ended: true, nowOffline: !online }; } };
  };
  return { fn, calls, ops: () => calls.filter((c) => c.op !== 'send').map((c) => (c.op === 'end' ? `end(${c.online})` : c.op)) };
}
async function revert(tperOpts, transportOpts = {}, ids = {}) {
  const jobs = tempJobs();
  try {
    const f = fakeTransport(fakeTper(tperOpts), transportOpts);
    const r = await runWindowsTcgRevert(3, { diskSerial: 'S', identifySerial: 'I', comId: 1, flow: 'psid', psid: 'PSID1234', ...ids }, { dryRun: false, transportFn: f.fn, backupId: JOB, jobsDir: jobs.dir, manifestOpts: manifestOpts(jobs.dir) });
    return { r, f };
  } finally { jobs.done(); }
}

test('Revert: PSID StartSession refused -> not-sent; verify-unchanged, restore, online; "written back" and the PSID hint', async () => {
  const { r, f } = await revert({ startStatus: 1 });
  assert.equal(r.commandState, 'not-sent'); assert.equal(r.sent, false); assert.equal(r.markersRestored, true);
  assert.deepEqual(f.ops(), ['start', 'verify-unchanged', 'restore', 'end(true)']);
  assert.match(r.result, /Revert not sent .*written back and read back/); assert.match(r.result, /Check the PSID on the label/);
  assert.doesNotMatch(r.result, /nothing changed on the drive/);
});
test('Revert: the PSID try-limit hint appears once (NOT_AUTHORIZED, AUTHORITY_LOCKED_OUT, and a refusal without the session hint)', async () => {
  for (const startStatus of [0x01, 0x12]) {
    const { r } = await revert({ startStatus });
    assert.equal(r.result.match(/power cycle/g)?.length, 1, `status ${startStatus}: ${r.result}`);
  }
  const { revertText } = await import('../../src/windows/win-tcg.js');
  const t = revertText({ commandState: 'not-sent', markersWritten: true, markersRestored: true, psidRefused: true, error: 'StartSession refused: FAIL' });
  assert.equal(t.match(/power cycle/g)?.length, 1, t); assert.match(t, /PSID was mistyped/);
});
test('Revert: not sent and the restore fails -> left offline, "could NOT be restored" with the saved file', async () => {
  const { r, f } = await revert({ startStatus: 1 }, { restoreFails: true });
  assert.equal(r.markersRestored, false); assert.deepEqual(f.ops().slice(-1), ['end(false)']);
  assert.match(r.result, /could NOT be restored/); assert.match(r.result, new RegExp(`${JOB}\\.markers\\.json`));
});
test('Revert: status NOT_AUTHORIZED + unchanged -> refused (not unknown); EndSession after the check, before the restore; online', async () => {
  const { r, f } = await revert({ revertReply: 'refused' });
  assert.equal(r.commandState, 'refused'); assert.equal(r.tcgStatus, 1); assert.equal(r.markersRestored, true); assert.equal(r.sessionClosedByTPer, false);
  assert.deepEqual(f.ops(), ['start', 'verify-unchanged', 'end-session', 'restore', 'end(true)']); assert.match(r.result, /refused the Revert \(NOT_AUTHORIZED\)/);
  assert.equal(r.sessionEnded, true);
});
test('Revert: refused, unchanged, and the EndSession send fails -> still refused and restored', async () => {
  const { r, f } = await revert({ revertReply: 'refused', endFails: true });
  assert.equal(r.commandState, 'refused'); assert.equal(r.markersRestored, true); assert.equal(r.sessionEnded, false); assert.match(r.sessionEndError, /SCSI status 0x02/);
  assert.deepEqual(f.ops(), ['start', 'verify-unchanged', 'end-session', 'restore', 'end(true)']);
});
test('Revert: status NOT_AUTHORIZED but not shown unchanged -> unknown, nothing written or sent (no EndSession), offline', async () => {
  const { r, f } = await revert({ revertReply: 'refused' }, { unchanged: false });
  assert.equal(r.commandState, 'unknown'); assert.equal(r.sent, null); assert.ok(!f.ops().includes('restore')); assert.ok(!f.ops().includes('end-session')); assert.deepEqual(f.ops().slice(-1), ['end(false)']);
  assert.match(r.result, /Revert state UNKNOWN/); assert.match(r.result, new RegExp(`--restore-markers ${JOB}`));
});
test('Revert: the TPer ends the session instead of answering -> unknown, no restore, offline', async () => {
  const { r, f } = await revert({ revertReply: 'closed' });
  assert.equal(r.commandState, 'unknown'); assert.equal(r.sessionClosedByTPer, true); assert.ok(!f.ops().includes('restore'));
  assert.deepEqual(f.ops(), ['start', 'check', 'end(false)'], 'read-only check for the record, then offline');
  assert.match(r.result, /ended the session instead of answering/);
});
for (const reply of ['send-fails', 'recv-fails']) {
  test(`Revert: ${reply} -> unknown, no restore, offline`, async () => {
    const { r, f } = await revert({ revertReply: reply });
    assert.equal(r.commandState, 'unknown'); assert.ok(!f.ops().includes('restore')); assert.deepEqual(f.ops().slice(-1), ['end(false)']);
  });
}
test('Revert: status SUCCESS -> sent, read-back and Discovery recorded, online', async () => {
  const { r, f } = await revert({});
  assert.equal(r.commandState, 'sent'); assert.equal(r.sent, true); assert.equal(r.ok, true); assert.equal(r.verify.passed, true);
  assert.deepEqual(r.lockingBefore, { raw: 7, lockingEnabled: true }); assert.deepEqual(r.lockingAfter, { raw: 1, lockingEnabled: false });
  assert.deepEqual(f.ops(), ['start', 'check', 'discovery', 'end(true)']);
  // The real result shape passes the guided job's state rule (erase-jobs.js jobStateOf via the claim).
  const { jobStateOf } = await import('../../src/erase/erase-jobs.js'), { claimFromResult } = await import('../../src/erase/assurance.js');
  const claim = claimFromResult({ method: 'tcg-psid-revert', result: r, planEvidence: { assurance: 'purge', deviceSupport: true } });
  assert.equal(claim.outcome, 'logical-verified'); assert.equal(claim.methodClass, 'Purge'); assert.equal(jobStateOf(claim), 'passed');
});
test('Revert: helper start refused (lock) -> not-sent with the reply, never "state unknown"', async () => {
  const { r } = await revert({}, { startReply: { ready: false, error: 'lock failed: in use', markersWritten: false, markersRestored: false, commandState: 'not-sent' } });
  assert.equal(r.commandState, 'not-sent'); assert.equal(r.sent, false); assert.equal(r.markersWritten, false); assert.match(r.result, /Nothing was written to the drive/);
  const w = await revert({}, { startReply: { ready: false, error: 'fixture write failure', markersWritten: true, markersRestored: false, restoreError: 'x', savedBlocks: 'C:\\j\\x.markers.json', nowOffline: true } });
  assert.match(w.r.result, /could NOT be restored/); assert.equal(w.r.nowOffline, true);
});
test('Revert: helper gone without any reply -> not-sent; markersWritten true only when the saved-blocks file exists', async () => {
  const jobs = tempJobs();
  try {
    const run = () => runWindowsTcgRevert(3, { diskSerial: 'S', identifySerial: 'I', comId: 1, flow: 'msid' }, { dryRun: false, transportFn: fakeTransport(null, { noReply: true }).fn, backupId: JOB, jobsDir: jobs.dir, manifestOpts: manifestOpts(jobs.dir) });
    const none = await run(); assert.equal(none.markersWritten, false); assert.match(none.result, /no test block was written/);
    writeFileSync(join(jobs.dir, `${JOB}.markers.json`), '{}');
    const some = await run(); assert.equal(some.markersWritten, true); assert.match(some.result, /test blocks may have been written/); assert.match(some.result, /--restore-markers/);
  } finally { jobs.done(); }
  assert.equal((await runWindowsTcgRevert(3, { comId: 1, flow: 'msid' })).dryRun, true);
  const noId = await runWindowsTcgRevert(3, { diskSerial: 'S', comId: 1, flow: 'msid' }, { dryRun: false, transportFn: async () => { throw new Error('not reached'); } });
  assert.equal(noId.commandState, 'not-sent'); assert.match(noId.error, /Identify serial/);
});

test('classifyRevert: phase table without touching the session code', () => {
  const rv = (payload) => ({ kind: 'recv', buf: frame(Buffer.from(payload, 'hex'), { comId: 1 }) });
  const R = { kind: 'send', revert: true }, other = { kind: 'send', revert: false };
  const refusedErr = () => Object.assign(new Error('Revert refused: NOT_AUTHORIZED'), { revertSent: true });
  assert.equal(classifyRevert({ flowError: Object.assign(new Error('StartSession refused: NOT_AUTHORIZED'), { revertSent: false }) }).state, 'not-sent');
  assert.equal(classifyRevert({ events: [other, rv('F0F1F9F0000000F1'), R, rv('F0F1F9F0000000F1')] }).state, 'sent');
  assert.deepEqual(classifyRevert({ events: [R, { kind: 'recv', buf: Buffer.alloc(2048) }, rv('F0F1F9F03F0000F1')], flowError: Object.assign(new Error('Revert refused'), { revertSent: true }) }), { state: 'rejected', tcgStatus: 0x3f, tcgStatusName: 'FAIL' });
  assert.equal(classifyRevert({ events: [R, rv('FA')] }).closed, true);
  assert.equal(classifyRevert({ events: [{ ...R, error: 'x' }], flowError: Object.assign(new Error('x'), { revertSent: true }) }).state, 'unknown');
  assert.equal(classifyRevert({ events: [R, rv('F0E0')], flowError: Object.assign(new Error('bad'), { revertSent: true }) }).state, 'unknown', 'a malformed answer');
  // An EndSession after the refusal is a later send; the Revert's own answer still decides.
  assert.deepEqual(classifyRevert({ events: [R, rv('F0F1F9F0010000F1'), other, rv('FA')], flowError: refusedErr() }), { state: 'rejected', tcgStatus: 1, tcgStatusName: 'NOT_AUTHORIZED' });
  // The Revert is pinned by its tag, never by position: no tagged send after revertSent is unknown.
  assert.equal(classifyRevert({ events: [other, rv('F0F1F9F0010000F1')], flowError: refusedErr() }).state, 'unknown');
  assert.equal(classifyRevert({ events: [other, rv('F0F1F9F0000000F1')] }).state, 'unknown', 'success with no recorded Revert frame is not claimed');
  // Only answers before the next send belong to the Revert.
  assert.equal(classifyRevert({ events: [R, other, rv('F0F1F9F0000000F1')], flowError: refusedErr() }).state, 'unknown');
});

test('recordingTransport tags the Revert(Admin SP) send by its bytes, keeps no payload, and records send errors', async () => {
  const events = [], seen = [];
  const t = recordingTransport({ send: async (c, d) => { seen.push(d); if (d.length === 1) throw new Error('boom'); }, recv: async () => Buffer.from('r') }, events);
  await t.send(1, frame(startSessionPayload({ write: false }), { comId: 1 }));
  await t.send(1, frame(revertPayload(UID.AdminSP), { comId: 1, tsn: 5, hsn: 6 }));
  await t.send(1, frame(endSessionPayload(), { comId: 1, tsn: 5, hsn: 6 }));
  assert.equal((await t.recv(1)).toString(), 'r');
  await assert.rejects(t.send(1, Buffer.from('x')), /boom/);
  assert.deepEqual(events.map((e) => [e.kind, e.revert ?? null, e.error ?? null]), [['send', false, null], ['send', true, null], ['send', false, null], ['recv', null, null], ['send', false, 'boom']]);
  assert.ok(events.every((e) => e.kind === 'recv' || !('buf' in e)), 'send payloads (which carry the PSID) are not kept');
  assert.equal(seen.length, 4);
});

// The real helper PowerShell against in-memory fakes, fed one stdin line per request.
function runHelper({ setup = '', input = [], size = '16MB', edit = (s) => s } = {}) {
  const jobs = tempJobs();
  try {
    const s = edit(windowsTcgHelperScript(3, 'S', 'abcdef12-3456', { identifySerial: 'I', backupPath: join(jobs.dir, 'j.markers.json') }));
    const ps = fixtureScript(s, { start: 'try {\n  $norm =', size, setup: `[FlashEraserSec]::Discovery = '${discoveryHex(0x07)}'\n${setup}`, after: COUNTERS_PS });
    const out = runPowerShell(ps, { input: input.map((q) => JSON.stringify(q)).join('\n') + (input.length ? '\n' : ''), allowFail: true });
    return out.trim().split(/\r?\n/).filter((l) => l.startsWith('{')).map((l) => JSON.parse(l));
  } finally { jobs.done(); }
}
const skip = process.platform !== 'win32';

test('helper fixture: a marker write fails at start -> originals restored, disk online, reply says so', { skip }, () => {
  const [reply] = runHelper({ setup: "[FlashEraserVerify]::FailWrites = '2'" });
  assert.equal(reply.ready, false); assert.equal(reply.markersWritten, true); assert.equal(reply.markersRestored, true); assert.equal(reply.nowOffline, false); assert.equal(reply.commandState, 'not-sent');
});
test('helper fixture: marker write and the restore both fail -> left offline with restoreError', { skip }, () => {
  const [reply] = runHelper({ setup: "[FlashEraserVerify]::FailWrites = '2,3,4,5'" });
  assert.equal(reply.ready, false); assert.equal(reply.markersRestored, false); assert.equal(reply.nowOffline, true); assert.match(reply.restoreError, /fixture write failure/);
});
test('helper fixture: CMIC, namespace scope or no Locking feature refuse before any write', { skip }, () => {
  for (const setup of ['[FlashEraserNvme]::Cmic = 2', '[FlashEraserNvme]::Nn = 4; [FlashEraserNvme]::Oacs = 8; [FlashEraserNvme]::Allocated = [uint32[]]@(1, 2)', "[FlashEraserSec]::Discovery = '00000030'"]) {
    const out = runHelper({ setup });
    assert.equal(out[0].ready, false, setup); assert.equal(out[0].markersWritten, false); assert.match(out[0].error, /refusing/); assert.equal(out[0].savedBlocks, null, 'no saved-blocks file: no write began');
  }
});
// C2 where the Revert is sent: the helper's own Discovery read must say Locking is enabled, else it
// refuses before any lock, offline or marker write.
function runHelperCounted(setup) {
  const jobs = tempJobs();
  try {
    // A start failure ends the helper with "exit 1"; print the counters just before it.
    const s = windowsTcgHelperScript(3, 'S', 'abcdef12-3456', { identifySerial: 'I', backupPath: join(jobs.dir, 'j.markers.json') });
    assert.equal(s.match(/^  exit 1$/gm)?.length, 1);
    const ps = fixtureScript(s.replace(/^  exit 1$/m, `  ${COUNTERS_PS}\n  exit 1`), { start: 'try {\n  $norm =', setup: `[FlashEraserSec]::Discovery = '${discoveryHex(0x07)}'\n${setup}` });
    const lines = runPowerShell(ps, { allowFail: true }).trim().split(/\r?\n/).filter((l) => l.startsWith('{')).map((l) => JSON.parse(l));
    return { reply: lines[0], counters: lines.at(-1) };
  } finally { jobs.done(); }
}
test('helper fixture: Locking not enabled, or Discovery unreadable -> refused before any write; not-sent, markersWritten false', { skip }, () => {
  for (const [setup, re] of [[`[FlashEraserSec]::Discovery = '${discoveryHex(0x01)}'`, /refusing: Locking is not enabled \(Locking feature byte 1\); a Revert removes no user data/],
    [`[FlashEraserSec]::Discovery = '${discoveryHex(0x00)}'`, /refusing: Locking is not enabled/],
    ['[FlashEraserSec]::DiscoveryFails = $true', /refusing: Level 0 Discovery not read \(fixture Security Receive failure\)/]]) {
    const { reply, counters } = runHelperCounted(setup);
    assert.equal(reply.ready, false, setup); assert.equal(reply.commandState, 'not-sent'); assert.equal(reply.markersWritten, false); assert.equal(reply.savedBlocks, null);
    assert.match(reply.error, re); assert.equal(reply.nowOffline, false);
    assert.equal(counters.writes, 0); assert.ok(!counters.prep.some((x) => ['lock', 'dismount', 'offline'].includes(x)), counters.prep.join(','));
  }
});

test('helper fixture: restore only after verify-unchanged passed; then online on "end"', { skip }, () => {
  const out = runHelper({ input: [{ op: 'discovery' }, { op: 'check' }, { op: 'restore' }, { op: 'verify-unchanged' }, { op: 'restore' }, { op: 'end', online: true }] });
  const [ready, disc, chk, early, vu, restored, ended, counters] = out;
  assert.equal(disc.locking.raw, 7); assert.equal(chk.verify.markersLeft, 3, 'read-only check: markers still there');
  assert.equal(ready.ready, true); assert.equal(ready.markersWritten, true); assert.equal(ready.lockingBefore.raw, 7);
  assert.equal(early.ok, false); assert.match(early.error, /restore refused/);
  assert.equal(vu.unchanged, true); assert.equal(restored.markersRestored, true); assert.equal(ended.nowOffline, false);
  assert.equal(counters.writes, 6, '3 markers, then 3 originals');
  assert.deepEqual(counters.prep.slice(0, 7), ['sec-open', 'sec-close', 'lock', 'dismount', 'offline', 'sole', 'sec-open'], 'no Security handle open across lock, dismount, offline and the marker writes');
});
test('helper fixture: order (verify-unchanged, then the EndSession send and its recv, then restore) keeps the restore allowed', { skip }, () => {
  const fa = frame(endSessionPayload(), { comId: 0x07fe, tsn: 0x2000, hsn: 105 }).toString('base64');
  const out = runHelper({ input: [{ op: 'verify-unchanged' }, { op: 'send', comId: 0x07fe, data: fa }, { op: 'recv', comId: 0x07fe, len: 2048 }, { op: 'restore' }, { op: 'end', online: true }] });
  const [ready, vu, sent, recv, restored, ended, counters] = out;
  assert.equal(ready.ready, true); assert.equal(vu.unchanged, true); assert.equal(sent.ok, true); assert.equal(recv.ok, true);
  assert.equal(restored.ok, true); assert.equal(restored.markersRestored, true); assert.equal(ended.nowOffline, false);
  assert.equal(counters.writes, 6, '3 markers, then 3 originals');
  const sec = counters.sec, s = sec.indexOf('send');
  assert.ok(s > 0 && sec.slice(0, s).filter((x) => x === 'recv1').length >= 2, 'Discovery read at start and in verify-unchanged, before the EndSession send');
});

test('helper fixture: a running or unread self-test refuses at the start, before any write', { skip }, () => {
  for (const [setup, re] of [['[FlashEraserNvme]::SelfTestCur = 2; [FlashEraserNvme]::SelfTestPct = 70', /extended self-test is running \(70%\); abort it first; nothing written/], ['[FlashEraserNvme]::FailSelfTest = $true', /self-test log 06h not read/]]) {
    const { reply, counters } = runHelperCounted(`[FlashEraserNvme]::Oacs = 0x10; ${setup}`);
    assert.equal(reply.ready, false); assert.equal(reply.commandState, 'not-sent'); assert.match(reply.error, re);
    assert.equal(counters.writes, 0); assert.ok(!counters.prep.includes('lock'), counters.prep.join(','));
  }
});
test('helper fixture: a self-test that began after the test blocks were written stops the first command; nothing goes out and the blocks are put back', { skip }, () => {
  // The fixture's self-test starts with the first request, after the helper reported ready.
  const input = [{ op: 'send', comId: 0x07fe, data: 'AA==' }, { op: 'verify-unchanged' }, { op: 'restore' }, { op: 'end', online: true }];
  const [ready, sent, vu, restored, ended, counters] = runHelper({ setup: '[FlashEraserNvme]::Oacs = 0x10', input, edit: (s) => s.replace('$selfTestRead = $false', '[FlashEraserNvme]::SelfTestCur = 1; $selfTestRead = $false') });
  assert.equal(ready.ready, true); assert.equal(ready.markersWritten, true);
  assert.equal(sent.ok, false); assert.equal(sent.notSent, true); assert.match(sent.error, /short self-test is running \(0%\); abort it first; nothing was sent/);
  assert.ok(!counters.sec.includes('send'), counters.sec.join(','));
  assert.equal(vu.unchanged, true); assert.equal(restored.markersRestored, true); assert.equal(ended.nowOffline, false);
});
test('helper fixture: the self-test log is read before the first command only', { skip }, () => {
  const send = { op: 'send', comId: 0x07fe, data: 'AA==' };
  const [, first, second] = runHelper({ setup: '[FlashEraserNvme]::Oacs = 0x10', input: [send, send], edit: (s) => s.replace('$selfTestRead = $true', '$selfTestRead = $true; [FlashEraserNvme]::FailSelfTest = $true') });
  assert.equal(first.ok, true); assert.equal(second.ok, true);
});

test('helper fixture: Locking byte changed after a send -> not unchanged, restore refused; stdin closed -> stays offline', { skip }, () => {
  const out = runHelper({ setup: `[FlashEraserSec]::DiscoveryAfterSend = '${discoveryHex(0x01)}'`, input: [{ op: 'send', comId: 1, data: 'AA==' }, { op: 'verify-unchanged' }, { op: 'restore' }] });
  const vu = out.find((x) => 'unchanged' in x), restore = out.at(-3), ended = out.at(-2);
  assert.equal(vu.unchanged, false); assert.ok(vu.reasons.some((x) => /Locking feature byte changed: 7 before, 1 now/.test(x)));
  assert.equal(restore.ok, false); assert.equal(ended.ended, true); assert.equal(ended.nowOffline, true); assert.equal(out.at(-1).writes, 3);
});

const id = { model: 'SED 1 ', serial: 'S123 ', firmware: 'F', vendorId: 0x144d, namespaces: 1, oacs: { securitySendReceive: true, formatNvm: true }, sanicap: { cryptoErase: false, blockErase: false, overwrite: false }, fna: { cryptoEraseSupported: false } };
const opal = (blockSid = { sidValueEqualsMsid: true, sidAuthenticationBlocked: false }) => ({ state: 'enabled-unlocked', summary: 'x', discovery: { ssc: ['Opal SSC 2.0'], features: [{ code: '0x0203', decoded: { baseComId: 0x07fe } }], blockSid, locking: { lockingEnabled: true } } });
const disk = { id: 'disk-3', path: '\\\\.\\PhysicalDrive3', model: 'SED', serial: 'X', bus: 'NVMe', size: 1e12, system: false, boot: false, volumes: [] };

test('read-only TCG transport uses mocked requests without lock, offline, markers or Revert', async () => {
  const calls = [];
  const transport = windowsTcgReadTransport(3, async (_exe, args) => { calls.push(args.at(-1)); return { stdout: Buffer.alloc(2048).toString('base64') }; });
  await transport.send(2046, Buffer.from('hello')); assert.equal((await transport.recv(2046)).length, 2048);
  assert.equal(calls.length, 2);
  for (const s of calls) { assert.doesNotMatch(s, /SetOffline|LockAll|FlashEraserVerify|Revert/); assert.match(s, /FlashEraserSec.*Xfer/s); }
});

test('planner TCG routes: Opal gets both; Block SID or an owner password leaves PSID only; Pyrite 1.0 none', () => {
  const p = planErase({ platform: 'win32', osBuild: 26300, device: disk, identifyController: id, tcg: opal() });
  const msid = p.methods.find((m) => m.method === 'tcg-revert-msid'), psid = p.methods.find((m) => m.method === 'tcg-psid-revert');
  assert.equal(msid.available, true); assert.equal(psid.available, true); assert.equal(p.recommended, 'tcg-revert-msid');
  assert.match(msid.dryRunCommand, /tcg-erase-win\.mjs --disk 3 --flow msid .*ComID 2046/); assert.ok(msid.warnings.some((w) => /crypto erase/.test(w)));
  assert.equal(msid.warnings.filter((w) => /Experimental: not yet proven on a real drive/.test(w)).length, 1, 'the hardware notice appears once');
  const blocked = planErase({ platform: 'win32', osBuild: 26300, device: disk, identifyController: id, tcg: opal({ sidValueEqualsMsid: true, sidAuthenticationBlocked: true }) });
  assert.match(blocked.methods.find((m) => m.method === 'tcg-revert-msid').blockers.join(), /Block SID is active/);
  assert.equal(blocked.recommended, 'tcg-psid-revert');
  const owned = planErase({ platform: 'win32', osBuild: 26300, device: disk, identifyController: id, tcg: opal({ sidValueEqualsMsid: false }) });
  assert.match(owned.methods.find((m) => m.method === 'tcg-revert-msid').blockers.join(), /owner password/);
  const pyrite1 = planErase({ platform: 'win32', osBuild: 26300, device: disk, identifyController: id, tcg: { discovery: { ssc: ['Pyrite SSC 1.0'], features: [] } } });
  assert.match(pyrite1.methods.find((m) => m.method === 'tcg-psid-revert').blockers.join(), /does not remove user data/);
  const unread = planErase({ platform: 'win32', osBuild: 26300, device: disk, identifyController: id, tcg: { state: 'unknown', summary: 'needs administrator' } });
  assert.equal(unread.methods.find((m) => m.method === 'tcg-psid-revert').deviceSupport, null);
});

test('planner refuses Opal and Pyrite Revert when locking is not enabled on either platform', () => {
  for (const platform of ['win32', 'linux']) for (const ssc of ['Opal SSC 2.0', 'Pyrite SSC 2.0']) {
    const t = opal(); t.discovery.ssc = [ssc]; t.discovery.locking.lockingEnabled = false;
    const p = planErase({ platform, osBuild: 26300, device: disk, identifyController: id, tcg: t });
    for (const m of p.methods.filter((x) => x.method.startsWith('tcg-'))) {
      assert.equal(m.available, false); assert.match(m.blockers.join(' '), /Locking is not enabled/);
    }
  }
});

test('CLI: PSID never printed; exact confirmation; Identify serial passed; refused when unsupported or ambiguous', async () => {
  assert.equal(parseArgs(['--disk', '3', '--flow', 'psid', '--psid', '-']).psid, '-');
  const outs = [], runs = [];
  const deps = { resolvePsid: (v) => resolvePsid(v, { env: {}, warn: () => {} }), discover: async () => [disk], query: async () => ({ identifyController: id, tcg: opal(), identity: { result: 'match' } }), run: async (d, ids, o) => { runs.push({ ids, o }); return { dryRun: o.dryRun, ok: true }; } };
  await main(['--disk', '3', '--flow', 'psid', '--psid', 'SECRETPSID99'], { platform: 'win32', out: (s) => outs.push(s), deps });
  await assert.rejects(main(['--disk', '3', '--flow', 'psid', '--psid', 'SECRETPSID99', '--execute', '--confirm', 'x'], { platform: 'win32', out: (s) => outs.push(s), deps }), /--confirm ERASE/);
  await main(['--disk', '3', '--flow', 'psid', '--psid', 'SECRETPSID99', '--serial', 'S123', '--execute', '--confirm', 'ERASE'], { platform: 'win32', out: (s) => outs.push(s), deps });
  assert.equal(runs.at(-1).o.expected?.model, disk.model);
  assert.equal(runs.at(-1).ids.psid, 'SECRETPSID99'); assert.equal(runs.at(-1).ids.comId, 0x07fe); assert.equal(runs.at(-1).ids.identifySerial, 'S123');
  assert.ok(outs.every((s) => !s.includes('SECRETPSID99')), 'PSID never in the output');
  await assert.rejects(main(['--disk', '3', '--flow', 'psid', '--serial', 'S123', '--execute', '--confirm', 'ERASE'], { platform: 'win32', out: () => {}, deps }), /PSID needed/);
  const { Readable } = await import('node:stream');
  assert.equal(await resolvePsid('-', { stdin: Readable.from(['FROMSTDIN1\r\n', 'ignored']) }), 'FROMSTDIN1');
  assert.equal(await resolvePsid(null, { env: { FLASH_ERASER_PSID: ' FROMENV12 ' } }), 'FROMENV12');
  let warned = ''; await resolvePsid('ARGVPSID1', { env: {}, warn: (m) => { warned = m; } }); assert.match(warned, /visible to other processes/);
  await assert.rejects(resolvePsid('short', { env: {} }), /8 to 64/);
  const p1 = await main(['--disk', '3', '--flow', 'msid'], { platform: 'win32', out: () => {}, deps: { ...deps, query: async () => ({ identifyController: id, tcg: { discovery: { ssc: ['Pyrite SSC 1.0'], features: [] } } }) } });
  assert.equal(p1.sent, false);
  const unknownLocking = opal(); delete unknownLocking.discovery.locking;
  const p2 = await main(['--disk', '3', '--flow', 'msid'], { platform: 'win32', out: () => {}, deps: { ...deps, query: async () => ({ identifyController: id, tcg: unknownLocking, identity: { result: 'match' } }) } });
  assert.equal(p2.sent, false); assert.ok(p2.refused.some((x) => /TCG support not established: not known: Locking SP state not known/.test(x)), p2.refused.join('; '));
  let touched = false;
  await assert.rejects(main(['--disk', '3', '--flow', 'msid'], { platform: 'win32', out: () => {}, deps: { ...deps, discover: async () => [disk, { ...disk, path: '\\\\.\\PhysicalDrive4', serial: 'x.' }], query: async () => { touched = true; } } }), /more than one disk/);
  assert.equal(touched, false);
});

test('runWindowsTcgRevert: a bad backup id or Identify serial is a not-sent result, never thrown; the job reads as not started', async () => {
  let started = false; const transportFn = async () => { started = true; throw new Error('should not start'); };
  const ids = { diskSerial: 'SER-1', identifySerial: 'IDSER-9', comId: 0x7fe, flow: 'msid' };
  const { claimFromResult } = await import('../../src/erase/assurance.js'), { jobStateOf } = await import('../../src/erase/erase-jobs.js');
  for (const [c, re] of [[{ opts: { backupId: '../../x' } }, /backup id/], [{ ids: { identifySerial: "x'\n" } }, /Identify serial/], [{ ids: { identifySerial: null } }, /Identify serial/]]) {
    const r = await runWindowsTcgRevert(3, { ...ids, ...(c.ids ?? {}) }, { dryRun: false, transportFn, jobsDir: join('unused-dir'), ...(c.opts ?? {}) });
    assert.equal(r.commandState, 'not-sent', String(re)); assert.equal(r.sent, false); assert.equal(r.markersWritten, false); assert.equal(r.markersRestored, false); assert.equal(r.ok, false);
    assert.match(r.error, re); assert.match(r.result, /^Revert not started: refused before anything was sent .*Nothing was written to the drive\./);
    assert.equal(jobStateOf(claimFromResult({ method: 'tcg-revert-msid', result: r, planEvidence: { assurance: 'purge', deviceSupport: true } })), 'not-started');
  }
  assert.equal(started, false, 'no helper started');
});

// The Revert writes the restore manifest through the same markPs path as the erase.
test('TCG helper script: with a manifest path it writes the manifest (CreateNew) after the folder check; without one it does not', () => {
  const withM = windowsTcgHelperScript(3, 'SER-1', 'abcdef12-3456', { identifySerial: 'IDSER-9', backupPath: 'C:\\x\\j.markers.json', manifestPath: 'C:\\x\\m\\j\\manifest.json' });
  assert.match(withM, /function Test-ManifestFolders/); assert.match(withM, /Test-ManifestFolders \(\[IO\.Path\]::GetDirectoryName\(\$mfPath\)\) \$mfPath/);
  assert.ok(withM.indexOf('Test-ManifestFolders (') < withM.indexOf('[IO.FileMode]::CreateNew, [IO.FileAccess]::Write'), 'folder check before the manifest write');
  const without = windowsTcgHelperScript(3, 'SER-1', 'abcdef12-3456', { identifySerial: 'IDSER-9', backupPath: 'C:\\x\\j.markers.json' });
  assert.ok(!without.includes('Test-ManifestFolders'));
});
test('Revert: the transport gets the manifest path; the protected job folder is created before the start', async () => {
  const jobs = tempJobs();
  try {
    let got = null;
    const transportFn = async (d, s, o) => { got = o; throw Object.assign(new Error('stop before send'), { startReply: null }); };
    await runWindowsTcgRevert(3, { diskSerial: 'S', identifySerial: 'I', comId: 1, flow: 'msid' }, { dryRun: false, transportFn, backupId: JOB, jobsDir: jobs.dir, manifestOpts: manifestOpts(jobs.dir) });
    assert.equal(got.manifestPath, join(jobs.dir, 'manifests', JOB, 'manifest.json'));
    // Nothing was written (no saved blocks, no manifest), so the empty job folder is removed again.
    assert.equal(existsSync(join(jobs.dir, 'manifests', JOB)), false);
  } finally { jobs.done(); }
});

// The Revert's helper goes on the inline -Command line, and it now carries the manifest path too.
// A realistic long manifest path (a long checkout folder) and a deep path near MAX_PATH must both stay under the CreateProcess limit.
test('TCG helper: a long manifest path puts the helper in a file; the launch line (the fixed loader) stays short', (t) => {
  const id = '12345678-1234-1234-1234-123456789abc';
  const exe = windowsPowershellPath();
  const scriptOpts = tmpScripts(t);
  for (const root of ['C:\\Users\\Example User\\Documents\\Projects\\Flash Eraser Checkouts\\flash-eraser-windows-erase-f82200', 'E:\\' + 'Long Folder Name '.repeat(12) + 'Flash Eraser']) {
    const data = `${root}\\data`;
    const backupPath = `${data}\\jobs\\${id}.markers.json`, manifestPath = `${data}\\manifests\\${id}\\manifest.json`;
    const script = windowsTcgHelperScript(3, 'S'.repeat(40), id, { identifySerial: 'I'.repeat(20), backupPath, manifestPath });
    const written = writeScriptFile(script, scriptOpts);
    try {
      const launch = scriptLaunchArgs(written);
      const n = argvLength([exe, ...launch]);
      t.diagnostic(`root ${root.length} chars, manifest path ${manifestPath.length} chars: helper ${script.length} characters in the file; launch line ${n} of ${COMMAND_LINE_LIMIT}`);
      assert.ok(script.length > COMMAND_LINE_LIMIT, 'the helper is longer than the command line: it can only run from the file');
      assert.ok(n < LOADER_MAX_CHARS, `launch line ${n}`);
      assert.equal(readFileSync(loaderFile(launch.at(-1)), 'utf8'), '﻿' + script, 'the file holds the helper text, with its BOM');
    } finally { removeScriptFile(written); }
  }
});
