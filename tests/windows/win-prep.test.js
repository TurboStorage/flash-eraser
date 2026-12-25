import test from 'node:test';
import assert from 'node:assert/strict';
import { windowsPrepScript, runWindowsPrep, STEPS } from '../../src/windows/win-prep.js';
import { main } from '../../tools/prep-disk.mjs';
import { planErase } from '../../src/erase/erase-plan.js';

test('prep script: validated inputs, identity re-check, all-or-nothing lock, non-persistent offline', () => {
  const s = windowsPrepScript(5, 'prepare', "SER'IAL 1");
  assert.match(s, /0x90018/); assert.match(s, /0x90020/); assert.match(s, /0x7C0F4/);
  assert.match(s, /b\[4\] = 0;\s+\/\/ Persist = FALSE/);
  assert.match(s, /identity mismatch/); assert.match(s, /refusing: system or boot disk/); assert.match(s, /Storage Spaces pool member/);
  assert.doesNotMatch(s, /SER'IAL/); // serial travels base64-encoded, never spliced into the script
  assert.throws(() => windowsPrepScript('5;x', 'prepare', 'a'), RangeError);
  assert.throws(() => windowsPrepScript(5, 'erase', 'a'), RangeError);
  assert.throws(() => windowsPrepScript(5, 'check', ''), RangeError);
});

test('runWindowsPrep is a dry run unless told otherwise', async () => {
  let called = false;
  const r = await runWindowsPrep(3, 'prepare', 'X', { execute: async () => { called = true; } });
  assert.equal(r.dryRun, true); assert.equal(called, false); assert.deepEqual(r.steps, STEPS.prepare);
});

test('prep CLI: refuses system disks, needs a matching serial or UniqueId to execute', async () => {
  const dev = { path: '\\\\.\\PhysicalDrive5', model: 'VHD', serial: null, reportedUniqueId: '6002248ABC', system: false, boot: false, volumes: [] };
  const runs = [];
  const deps = { discover: async () => [dev], run: async (n, a, id, o) => { runs.push({ n, a, id, dry: o.dryRun }); return o.dryRun ? { dryRun: true, steps: STEPS[a] } : { dryRun: false, ok: true, steps: [], nowOffline: a === 'prepare' }; } };
  const out = () => {};
  await main(['--disk', '5', '--action', 'prepare'], { platform: 'win32', out, deps });
  assert.equal(runs[0].dry, true);
  await assert.rejects(main(['--disk', '5', '--action', 'prepare', '--execute', '--confirm-serial', 'nope'], { platform: 'win32', out, deps }), /confirm-serial/);
  await main(['--disk', '5', '--action', 'prepare', '--execute', '--confirm-serial', '6002248abc'], { platform: 'win32', out, deps });
  assert.deepEqual(runs.at(-1), { n: 5, a: 'prepare', id: '6002248abc', dry: false });
  await assert.rejects(main(['--disk', '5', '--action', 'check'], { platform: 'win32', out, deps: { ...deps, discover: async () => [{ ...dev, boot: true }] } }), /system, boot or page-file/);
  await assert.rejects(main(['--disk', '5', '--action', 'check'], { platform: 'linux', out, deps }), /Windows only/);
});

test('planner on Windows: cluster and pool members block; prep steps are listed', () => {
  const id = { oacs: { securitySendReceive: false, formatNvm: true }, sanicap: { cryptoErase: true, blockErase: true, overwrite: false }, fna: { cryptoEraseSupported: false }, namespaces: 1 };
  const device = { id: 'disk-3', path: '\\\\.\\PhysicalDrive3', bus: 'NVMe', system: false, boot: false, volumes: [{ path: 'E:\\', mountpoints: ['E:\\', '\\\\?\\Volume{e748c96d}\\'] }] };
  const base = { platform: 'win32', osBuild: 26300, identifyController: id, identity: { result: 'match' } };
  const crypto = p => p.methods.find(m => m.method === 'sanitize-crypto');
  const ok = crypto(planErase({ ...base, device }));
  assert.equal(ok.available, true); assert.ok(ok.warnings.some(w => /1 volume\(s\) are locked/.test(w)));
  assert.ok(crypto(planErase({ ...base, device: { ...device, clustered: true } })).blockers.some(b => /cluster/.test(b)));
  assert.ok(crypto(planErase({ ...base, device: { ...device, poolMember: true } })).blockers.some(b => /Storage Spaces/.test(b)));
});
