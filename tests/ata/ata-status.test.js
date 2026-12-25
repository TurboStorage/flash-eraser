import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyAtaResult, resultCode, observationFromWindows, observationFromSgIo, ATA_STATES, ATA_RESULT_PS, ATA_RESULT_ROWS } from '../../src/ata/ata-status.js';
import { runPowerShell } from '../kits/ps-fixture.js';

// One table for both the JavaScript classifier and the PowerShell mirror. Each row is an observation (IOCTL
// issued, IOCTL result, returned status and error registers, whether the output was complete), the caller's
// nothing-changed evidence, and the expected code. Codes: not-sent, refused, sent, unknown, possible-reset
// (possible-reset is unknown until the caller reads IDENTIFY; see ata-status.js).

test('the row table covers every boundary and the cases the table leaves open', () => {
  const codes = new Set(ATA_RESULT_ROWS.map((r) => r.want));
  for (const c of ['not-sent', 'refused', 'sent', 'unknown', 'possible-reset']) assert.ok(codes.has(c), c);
  assert.ok(ATA_RESULT_ROWS.length >= 40, `rows: ${ATA_RESULT_ROWS.length}`);
});

test('classifyAtaResult matches the shared table for every row', () => {
  for (const row of ATA_RESULT_ROWS) {
    const out = classifyAtaResult(row.obs, row.evidence);
    assert.ok(ATA_STATES.includes(out.state), `state ${out.state}`);
    assert.equal(resultCode(out), row.want, JSON.stringify({ obs: row.obs, evidence: row.evidence, reason: out.reason }));
  }
});

test('"refused" is never returned without the caller\'s nothing-changed evidence, for any row', () => {
  for (const row of ATA_RESULT_ROWS) {
    const out = classifyAtaResult(row.obs);
    assert.notEqual(out.state, 'refused', JSON.stringify(row.obs));
  }
});

test('the PowerShell mirror gives the same code for every row', { skip: process.platform !== 'win32' }, () => {
  const lit = (v) => (v === undefined || v === null ? '$null' : typeof v === 'boolean' ? (v ? '$true' : '$false') : typeof v === 'string' ? `'${v}'` : String(v));
  const calls = ATA_RESULT_ROWS.map((r) => {
    const o = r.obs;
    return `Get-AtaResultState ${[o.issued, o.ioctlOk, o.status, o.error, o.returnComplete, r.evidence?.nothingChanged, o.refusedBySystem].map(lit).join(' ')}`;
  }).join('\n');
  const out = runPowerShell(`${ATA_RESULT_PS}\n${calls}`).trim().split(/\r?\n/).map((s) => s.trim());
  assert.deepEqual(out, ATA_RESULT_ROWS.map((r) => r.want));
});

test('the PowerShell mirror declares untyped parameters and checks each type itself (no $null-to-0 or -to-False coercion)', () => {
  assert.doesNotMatch(ATA_RESULT_PS, /\[(bool|int|uint32|byte)\]\s*\$/);
  assert.match(ATA_RESULT_PS, /function Get-AtaResultState\(/);
});

// ---- the stricter rules, asserted by name ---------------------------------------------------------

test('status 00h (no DRDY, no ERR, DF, DRQ or BSY) is unknown, not success', () => {
  const out = classifyAtaResult({ issued: true, ioctlOk: true, returnComplete: true, status: 0x00, error: 0x00 });
  assert.equal(out.state, 'unknown');
});

test('abort requires the error register to be exactly ABRT (04h); ABRT with any other error bit is unknown', () => {
  for (const error of [0x84, 0x06, 0x0c, 0x14, 0x05]) {
    assert.equal(classifyAtaResult({ issued: true, ioctlOk: true, returnComplete: true, status: 0x51, error }, { nothingChanged: true }).state, 'unknown', error.toString(16));
  }
});

test('an abort with DF, DRQ or BSY set is unknown even with the nothing-changed evidence', () => {
  for (const status of [0x71, 0x59, 0xd1, 0x7d]) {
    assert.equal(classifyAtaResult({ issued: true, ioctlOk: true, returnComplete: true, status, error: 0x04 }, { nothingChanged: true }).state, 'unknown', status.toString(16));
  }
});

test('the nothing-changed evidence must be exactly true; a truthy string or a missing object is not evidence', () => {
  const obs = { issued: true, ioctlOk: true, returnComplete: true, status: 0x51, error: 0x04 };
  for (const ev of [undefined, {}, { nothingChanged: 'true' }, { nothingChanged: 1 }, { nothingChanged: null }, null]) {
    assert.equal(classifyAtaResult(obs, ev).state, 'unknown', JSON.stringify(ev));
  }
  assert.equal(classifyAtaResult(obs, { nothingChanged: true }).state, 'refused');
});

test('a transport failure is never refused, even with the nothing-changed evidence', () => {
  assert.equal(classifyAtaResult({ issued: true, ioctlOk: false, returnComplete: false, status: 0x51, error: 0x04 }, { nothingChanged: true }).state, 'unknown');
});

test('50h with error 01h is possible-reset: unknown until the caller reads IDENTIFY, and never sent by itself', () => {
  const out = classifyAtaResult({ issued: true, ioctlOk: true, returnComplete: true, status: 0x50, error: 0x01 });
  assert.equal(out.state, 'unknown'); assert.equal(out.possibleReset, true);
  assert.equal(classifyAtaResult({ issued: true, ioctlOk: true, returnComplete: true, status: 0x40, error: 0x01 }).possibleReset, false);
});

test('a truncated return (returnComplete false) is unknown even when the registers look like success', () => {
  assert.equal(classifyAtaResult({ issued: true, ioctlOk: true, returnComplete: false, status: 0x50, error: 0x00 }).state, 'unknown');
});

test('missing or non-byte registers are unknown, never coerced', () => {
  for (const [status, error] of [[null, 0], [0x50, null], [undefined, 0], [0x50, undefined], ['80', 0], [0x50, '0'], [256, 0], [-1, 0], [0x50, 256], [0x50, 1.5], [NaN, 0]]) {
    assert.equal(classifyAtaResult({ issued: true, ioctlOk: true, returnComplete: true, status, error }).state, 'unknown', `${status}/${error}`);
  }
});

test('issued and ioctlOk: not-sent needs issued false and ioctlOk false; a missing field is unknown', () => {
  assert.equal(classifyAtaResult({ issued: false, ioctlOk: false }).state, 'not-sent');
  assert.equal(classifyAtaResult({ issued: false, ioctlOk: true, returnComplete: true, status: 0x50, error: 0 }).state, 'unknown');
  assert.equal(classifyAtaResult({ ioctlOk: false }).state, 'unknown');
  assert.equal(classifyAtaResult({ issued: false }).state, 'unknown');
  assert.equal(classifyAtaResult({ issued: 'false', ioctlOk: false }).state, 'unknown');
  assert.equal(classifyAtaResult(undefined).state, 'unknown');
  assert.equal(classifyAtaResult(null).state, 'unknown');
});

test('a not-sent step is never sent, whatever its status', () => {
  for (const status of [0x50, 0x51, 0xff, null]) assert.equal(classifyAtaResult({ issued: false, ioctlOk: false, returnComplete: true, status, error: 0 }).state, 'not-sent');
});

test('all-zero and all-one registers are unknown', () => {
  assert.equal(classifyAtaResult({ issued: true, ioctlOk: true, returnComplete: true, status: 0x00, error: 0x00 }).state, 'unknown');
  assert.equal(classifyAtaResult({ issued: true, ioctlOk: true, returnComplete: true, status: 0xff, error: 0xff }).state, 'unknown');
});

// ---- normalizers: Windows task file and Linux SG_IO result ----------------------------------------

test('Windows: status is CurrentTaskFile[6] and error is [0]; a short output is incomplete', () => {
  const ok = observationFromWindows({ issued: true, ioctlOk: true, currentTaskFile: [0, 1, 0, 0, 0, 0x40, 0x50, 0] });
  assert.deepEqual(ok, { issued: true, ioctlOk: true, returnComplete: true, status: 0x50, error: 0 });
  assert.equal(observationFromWindows({ issued: true, ioctlOk: true, currentTaskFile: [0, 1, 0, 0, 0, 0x40, 0x50] }).returnComplete, false, 'seven bytes');
  assert.equal(observationFromWindows({ issued: true, ioctlOk: true, currentTaskFile: null }).returnComplete, false, 'no output');
  assert.equal(observationFromWindows({ issued: true, ioctlOk: false, currentTaskFile: [0, 0, 0, 0, 0, 0, 0x51, 0] }).ioctlOk, false, 'IOCTL failure wins');
  assert.equal(classifyAtaResult(observationFromWindows({ issued: false, ioctlOk: false })).state, 'not-sent');
});

test('Linux: a complete descriptor with host and driver status clear gives the register bytes; SCSI CHECK CONDITION is not a failure', () => {
  const o = observationFromSgIo({ issued: true, hostStatus: 0, driverStatus: 0x08, scsiStatus: 2, registers: { status: 0x50, error: 0 } });
  assert.equal(classifyAtaResult(o).state, 'sent');
});

test('Linux: a host or driver error, or no register descriptor, is a transport failure (unknown)', () => {
  const regs = { status: 0x51, error: 0x04 };
  assert.equal(classifyAtaResult(observationFromSgIo({ issued: true, hostStatus: 0x03, driverStatus: 0x08, registers: regs }), { nothingChanged: true }).state, 'unknown', 'host status');
  assert.equal(classifyAtaResult(observationFromSgIo({ issued: true, hostStatus: 0, driverStatus: 0x01, registers: regs }), { nothingChanged: true }).state, 'unknown', 'driver status');
  assert.equal(classifyAtaResult(observationFromSgIo({ issued: true, hostStatus: 0, driverStatus: 0x08, registers: null }), { nothingChanged: true }).state, 'unknown', 'no descriptor');
  assert.equal(classifyAtaResult(observationFromSgIo({ issued: false })).state, 'not-sent');
  assert.equal(classifyAtaResult(observationFromSgIo({ issued: true, hostStatus: undefined, driverStatus: 0x08, registers: regs }), { nothingChanged: true }).state, 'unknown', 'missing host status');
});

// Sweep: every status and error byte, with the output complete and the IOCTL succeeded. Only three patterns leave
// unknown: a clean status with error 00h (sent), the abort bits (refused, with the evidence), and 50h with error
// 01h (possible-reset). Clean means ERR, DF, DRQ and BSY clear and DRDY set; bits 4, 2 and 1 are free.
test("sweep of all 65,536 status and error pairs: only the clean, abort and possible-reset patterns leave unknown", () => {
  const counts = { sent: 0, refused: 0, "possible-reset": 0 };
  for (let status = 0; status <= 255; status++) for (let error = 0; error <= 255; error++) {
    const obs = { issued: true, ioctlOk: true, returnComplete: true, status, error };
    const code = resultCode(classifyAtaResult(obs, { nothingChanged: true }));
    if (code === "sent") { counts.sent++; assert.ok((status & 0xe9) === 0x40 && error === 0, `${status}/${error}`); }
    if (code === "refused") { counts.refused++; assert.ok((status & 0xe9) === 0x41 && error === 0x04, `${status}/${error}`); }
    if (code === "possible-reset") { counts["possible-reset"]++; assert.ok(status === 0x50 && error === 0x01, `${status}/${error}`); }
  }
  assert.equal(counts.sent, 8);
  assert.equal(counts.refused, 8);
  assert.equal(counts["possible-reset"], 1);
});

// A C# byte[] task file gives [byte] elements. The mirror must read them as bytes, and must still refuse strings,
// $null and non-integral numbers.
test('the PowerShell mirror reads [byte] and other integral register types, and refuses strings, $null and doubles', { skip: process.platform !== 'win32' }, () => {
  const calls = [
    ['$true $true ([byte]0x50) ([byte]0) $true $null', 'sent'],
    ['$true $true ([byte]0x51) ([byte]4) $true $true', 'refused'],
    ['$true $true ([byte]0x51) ([byte]4) $true $false', 'unknown'],
    ['$true $true ([byte]0x50) ([byte]1) $true $null', 'possible-reset'],
    ['$true $true ([uint16]0x50) ([uint32]0) $true $null', 'sent'],
    ['$true $true ([sbyte]80) ([int64]0) $true $null', 'sent'],
    ["$true $true '80' ([byte]0) $true $null", 'unknown'],
    ['$true $true $null ([byte]0) $true $null', 'unknown'],
    ['$true $true ([double]80) ([byte]0) $true $null', 'unknown'],
    ['$true $true ([byte]0x50) ([int]256) $true $null', 'unknown'],
  ];
  const out = runPowerShell(`${ATA_RESULT_PS}\n${calls.map(([args]) => `Get-AtaResultState ${args}`).join('\n')}`).trim().split(/\r?\n/).map((s) => s.trim());
  assert.deepEqual(out, calls.map(([, want]) => want));
});

test('the PowerShell mirror gives the shared-table codes when every register is passed as a [byte]', { skip: process.platform !== 'win32' }, () => {
  const lit = (v) => (v === undefined || v === null ? '$null' : typeof v === 'boolean' ? (v ? '$true' : '$false') : typeof v === 'string' ? `'${v}'` : typeof v === 'number' ? (v > 255 || v < 0 ? `([int]${v})` : `([byte]${v})`) : String(v));
  const calls = ATA_RESULT_ROWS.map((r) => {
    const o = r.obs;
    return `Get-AtaResultState ${[o.issued, o.ioctlOk, o.status, o.error, o.returnComplete, r.evidence?.nothingChanged, o.refusedBySystem].map(lit).join(' ')}`;
  }).join('\n');
  const out = runPowerShell(`${ATA_RESULT_PS}\n${calls}`).trim().split(/\r?\n/).map((s) => s.trim());
  const expected = ATA_RESULT_ROWS.map((r) => (r.obs.status === 256 || r.obs.error === 256 || r.obs.error === 0x100 ? 'unknown' : r.want));
  assert.deepEqual(out, expected);
});
