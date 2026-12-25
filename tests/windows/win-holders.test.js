// Who holds a drive: WSL is named, other programs keep their own name. Fixtures only: no drive, no handle read.
import test from 'node:test';
import assert from 'node:assert/strict';
import { nameHolders, heldByText, explainHeld, WSL_DRIVES_APPID, WSL_NAME } from '../../src/windows/win-holders.js';
import { runWindowsPrep } from '../../src/windows/win-prep.js';
import { runHolders } from '../../src/drives/drive-tools.js';
import { summarizeFormat } from '../../src/windows/win-format.js';

const held = (pid, processName) => ({ pid, processName, path: '\\Device\\HarddiskVolume9\\', dosPath: 'G:\\', accessMask: 0x100001 });
const probe = (...holders) => async () => ({ used: true, ok: true, data: { holders } });
const says = (...pids) => async () => ({ stdout: pids.join('\r\n') + '\r\n' });
const refusedText = 'lock failed: \\\\?\\Volume{a}: lock refused (in use): Access is denied';

test('only the dllhost that serves WSL is named WSL', async () => {
  let script; const h = await nameHolders([held(10, 'dllhost'), held(11, 'dllhost'), held(12, 'explorer')], { execute: async (exe, args) => { script = args.at(-1); return says(10)(); } });
  assert.ok(script.includes(WSL_DRIVES_APPID)); assert.match(script, /ProcessId=10 OR ProcessId=11"/); assert.doesNotMatch(script, /ProcessId=12/);
  assert.deepEqual(h.map((x) => x.name), [WSL_NAME, 'dllhost', 'explorer']);
  assert.match(heldByText(h), /^held by WSL \(Linux inside Windows\) \(10\): G:\\; dllhost \(11\): G:\\; explorer \(12\): G:\\\. .*wsl --shutdown/);
  assert.doesNotMatch(heldByText(h.slice(1)), /WSL/);
});

test('no question to Windows without a dllhost; a failed question or an odd process number leaves the plain name', async () => {
  let asked = 0; const no = async () => { asked++; throw new Error('denied'); };
  assert.equal((await nameHolders([held(12, 'explorer')], { execute: no }))[0].name, 'explorer'); assert.equal(asked, 0);
  assert.equal((await nameHolders([held('1 OR 1=1', 'dllhost')], { execute: no }))[0].name, 'dllhost'); assert.equal(asked, 0, 'only a number goes into the question');
  assert.equal((await nameHolders([held(10, 'dllhost')], { execute: no }))[0].name, 'dllhost'); assert.equal(asked, 1);
  assert.deepEqual(await nameHolders(undefined), []);
});

test('an erase refused at the lock says who holds the drive; every other result is untouched', async () => {
  const r = summarizeFormat({ ok: false, sent: false, commandState: 'not-sent', markersWritten: false, error: refusedText, method: 'win-format-user-data' });
  const e = await explainHeld(r, 1, { nativeProbe: probe(held(10, 'dllhost')), execute: says(10) });
  assert.match(e.result, /not started: .*Nothing was written to the drive\. Checked just after: the drive is held by WSL \(Linux inside Windows\) \(10\): G:\\\. WSL opens every drive/); assert.match(e.error, /Access is denied\. Checked just after: the drive is held by WSL/);
  assert.equal(e.ok, false); assert.equal(e.sent, false); assert.equal(e.commandState, 'not-sent'); assert.equal(e.markersWritten, false);
  const never = async () => { throw new Error('asked'); };
  for (const other of [null, { ok: true, result: 'fine' }, { ok: false, sent: true, error: refusedText }, { ok: false, sent: null, commandState: 'unknown', error: refusedText }, { ok: false, sent: false, commandState: 'unknown', error: refusedText }, { ok: false, sent: false, error: 'serial changed' }]) assert.equal(await explainHeld(other, 1, { nativeProbe: never }), other);
  assert.equal(await explainHeld(r, 1, { nativeProbe: never }), r, 'a failed look-up leaves the refusal as it was'); assert.equal(await explainHeld(r, 1, { nativeProbe: probe() }), r);
});

test('the lock test and "What is using it?" name WSL too', async () => {
  const refused = JSON.stringify({ ok: false, refused: '\\\\?\\Volume{a}: lock refused (in use): Access is denied', error: 'lock failed' });
  let n = 0; const p = await runWindowsPrep(2, 'check', 'SER123', { dryRun: false, nativeProbe: probe(held(10, 'dllhost')), execute: async () => ({ stdout: n++ ? '10' : refused }) });
  assert.match(p.error, /held by WSL \(Linux inside Windows\) \(10\): G:\\.*wsl --shutdown/);
  const h = await runHolders(2, { nativeProbe: probe(held(10, 'dllhost')), execute: says(10) }); assert.equal(h.holders[0].name, WSL_NAME); assert.match(h.holders[0].reason, /wsl --shutdown/);
});
