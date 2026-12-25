import test from 'node:test';
import assert from 'node:assert/strict';
import { overwriteScript, summarize, withCapacity, parseClassified } from '../../src/windows/win-overwrite.js';

const IDS = { diskSerial: '0000_0000_0000_0001.' };

test('capacity verify on Windows: scan and classify run in the same process, after the writes, while the disk is offline', () => {
  const s = overwriteScript(1, { ...IDS, seed: 7n, verify: 'capacity', progressPath: 'C:\\Temp\\p.json' });
  assert.match(s, /public static class FlashEraserScan/); assert.match(s, /\[FlashEraserScan\]::ProgressPath = \[FlashEraserOverwrite\]::ProgressPath/);
  const scanAt = s.indexOf('[FlashEraserScan]::Scan('), lastPass = s.indexOf('for ($pi = 0'), online = s.indexOf('SetOffline(1, $false)');
  assert.ok(scanAt > lastPass && scanAt < online, 'scan after every pass and before the disk comes back online');
  assert.ok(s.slice(scanAt, scanAt + 160).includes("('\\\\.\\PhysicalDrive1', 0, $scanLen, 4194304, $sector, [long]1073741824, $false, 4, [byte[]]@(0), $seed, 2048"));
  assert.ok(s.includes('[FlashEraserOverwrite]::Classify(1, $offs, $seed)'));
  assert.ok(s.includes('[FlashEraserScan]::NoBisect = $true; [FlashEraserScan]::MaxBadChunks = 64'), 'read errors bounded in the capacity scan');
  assert.ok(s.includes("if ('capacity' -ne 'capacity') { throw }"), 'a write failure becomes a capacity verdict');
  assert.ok(overwriteScript(1, { ...IDS, seed: 7n, verify: 'full' }).includes("if ('full' -ne 'capacity') { throw }"), 'other modes still fail on a write error');
  assert.doesNotMatch(overwriteScript(1, { ...IDS, seed: 7n }), /public static class FlashEraserScan/, 'the scan engine is only compiled for the capacity check');
  assert.throws(() => overwriteScript(1, { ...IDS, seed: 7n, verify: 'capacity', standard: 'zeros' }), /last pass is random/);
});

test('parseClassified reads the C# Classify lines', () => {
  assert.deepEqual(parseClassified(['4096:alias:2867200', '0:zeros', '8192:unreadable']), [{ offset: 4096, cls: 'alias', fromByte: 2867200 }, { offset: 0, cls: 'zeros' }, { offset: 8192, cls: 'unreadable' }]);
});

test('withCapacity: the script scan totals and samples become the verdict and the result line', () => {
  // 1000 blocks reported, 256 real: a wrap.
  const raw = { sent: true, ok: true, size: 1000 * 4096, standard: 'nist-800-88-clear', passesDone: 1, writeSeconds: 1, verified: 'capacity', steps: ['pass 1 of 1'],
    capacityScan: { length: 1000 * 4096, MismatchBlocks: 744, FirstMismatches: [0], CellMismatch: [100, 100, 100, 100, 100, 100, 100, 44, 0, 0], UnreadableSectors: 0, Seconds: 1, BytesRead: 1000 * 4096 },
    capacitySamples: Array.from({ length: 30 }, (_, i) => { const a = i * 24; return `${a * 4096}:alias:${(a + 768 - (a >= 232 ? 256 : 0) - (a >= 488 ? 256 : 0)) * 4096}`; }) };
  const r = summarize(withCapacity(raw));
  assert.equal(r.ok, false); assert.equal(r.capacity.verdict, 'wrapped'); assert.equal(r.capacity.realCapacityEstimate, 256 * 4096);
  assert.equal(r.capacityScan, undefined); assert.match(r.result, /capacity check FAILED \(wrapped\)/); assert.match(r.steps.at(-1), /capacity check: wrapped/);
  const honest = summarize(withCapacity({ ...raw, capacityScan: { ...raw.capacityScan, MismatchBlocks: 0, FirstMismatches: [], CellMismatch: new Array(10).fill(0) }, capacitySamples: [] }));
  assert.equal(honest.ok, true); assert.match(honest.result, /overwrite complete/);
  assert.equal(withCapacity({ ok: true, size: 1 }).capacity, undefined, 'no capacity block when not asked');
  const wf = summarize(withCapacity({ ...raw, writeFailedAt: 64 << 20, capacityScan: { length: 0, MismatchBlocks: 0, FirstMismatches: [], CellMismatch: [], BytesRead: 0 }, capacitySamples: [] }));
  assert.equal(wf.capacity.verdict, 'missing'); assert.equal(wf.capacity.realCapacityEstimate, 64 << 20); assert.match(wf.result, /writes fail from about byte 67108864/);
  const user = withCapacity({ ...raw, capacityScan: { ...raw.capacityScan, Stopped: true, StopReason: null } });
  assert.equal(user.capacity.verdict, 'incomplete'); assert.equal(user.ok, false);
  const errs = withCapacity({ ...raw, capacityScan: { ...raw.capacityScan, Stopped: true, StopReason: 'too many unreadable chunks', UnreadableChunks: 64, FirstUnreadable: 1 << 20, BytesRead: 2 << 20 } });
  assert.equal(errs.capacity.verdict, 'missing'); assert.equal(errs.capacity.realCapacityEstimate, 1 << 20);
});
