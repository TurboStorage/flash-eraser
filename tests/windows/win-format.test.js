import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { windowsFormatScript, runWindowsFormat, summarizeFormat, translatedFormatCdb, translatedFormatCommand, FORMAT_STEPS } from '../../src/windows/win-format.js';
import { windowsEraseScript } from '../../src/windows/win-erase.js';
import { translatedFormatSupport, TRANSLATED_FORMAT_METHODS } from '../../src/windows/windows-erase-transports.js';
import { planErase, HARDWARE_TESTED } from '../../src/erase/erase-plan.js';
import { claimFromResult, routeOf } from '../../src/erase/assurance.js';
import { main, parseArgs } from '../../tools/erase-win.mjs';
import { runPowerShell, tempJobs, fixtureScript, COUNTERS_PS, parseTwo, ADMIN_ACL_FIXTURE_PS, testScriptOpts, testManifestOpts } from '../kits/ps-fixture.js';

const skip = process.platform !== 'win32';
const N = '12345678-aaaa-bbbb-cccc-1234567890ab';
const IDS = { diskSerial: '0000_0000_0000_0001.', identifySerial: 'DRIVETEST00000000001' };
const UD = 'win-format-user-data', CR = 'win-format-crypto';

const id = (over = {}) => ({ vendorId: 0x1234, model: 'Test Drive', serial: 'DRIVETEST00000000001', firmware: 'FW1', namespaces: 1, cmic: 0, unallocatedCapacityBytes: '0',
  oacs: { formatNvm: true, securitySendReceive: false, deviceSelfTest: false }, fna: { cryptoEraseSupported: true, formatAllNamespaces: false, secureEraseAllNamespaces: false },
  sanicap: { cryptoErase: false, blockErase: false, overwrite: false }, ...over });
const ns = (over = {}) => ({ currentFormat: 0, formats: [{ index: 0, metadataBytes: 0 }, { index: 1, metadataBytes: 8 }], protectionInformation: 0, writeProtected: false, ...over });
const device = { id: 'd', path: '\\\\.\\PhysicalDrive3', model: 'Test Drive', serial: '0000_0000_0000_0001.', size: 512e9, bus: 'NVMe', system: false, boot: false, volumes: [] };
const plan = (i = id(), n = ns(), over = {}) => planErase({ platform: 'win32', osBuild: 26300, device, identifyController: i, identifyNamespace: n, identity: { result: 'match' }, ...over });
const row = (p, m) => p.methods.find((x) => x.method === m);

test('the CDB is SCSI SANITIZE with IMMED 0 and AUSE 0: block erase for user data, crypto erase for crypto', () => {
  assert.deepEqual([...translatedFormatCdb(UD)], [0x48, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
  assert.deepEqual([...translatedFormatCdb(CR)], [0x48, 3, 0, 0, 0, 0, 0, 0, 0, 0]);
  assert.throws(() => translatedFormatCdb('constructor'), /method/); assert.throws(() => translatedFormatCdb('sanitize-block'), /method/);
  assert.match(translatedFormatCommand(3, UD), /PhysicalDrive3: SANITIZE 48h service action 02h.*Format NVM 80h, SES=1/);
  assert.match(translatedFormatCommand(3, CR), /service action 03h.*SES=2/);
});

test('support follows every condition StorNVMe branches on; an unread field is not known, never yes', () => {
  const s = (i, n = ns(), m = UD, d = device) => translatedFormatSupport(m, { device: d, identifyController: i, identifyNamespace: n });
  assert.deepEqual(s(id()), { supported: true, lbaf: 0 });
  assert.equal(s(id(), ns(), CR).supported, true);
  const cases = [
    [s(id({ sanicap: { blockErase: true, cryptoErase: false } })), false, /use the Sanitize method/],
    [s(id({ sanicap: { blockErase: false, cryptoErase: true } }), ns(), CR), false, /use the Sanitize method/],
    [s(id({ oacs: { formatNvm: false } })), false, /OACS bit 1/],
    [s(id({ fna: { cryptoEraseSupported: false } }), ns(), CR), false, /FNA bit 2/],
    [s(id({ namespaces: 2 })), false, /one namespace/],
    [s(id({ cmic: 2 })), false, /shared controller/],
    [s(id(), ns({ currentFormat: 1 })), false, /metadata/],
    [s(id(), ns({ currentFormat: 16 })), false, /above 15/],
    [s(id(), ns({ protectionInformation: 1 })), false, /protection information/],
    [s(id(), ns(), UD, { ...device, bus: 'USB' }), false, /directly attached/],
    [s(null), null, /not read/], [s(id({ sanicap: {} })), null, /SANICAP/], [s(id({ cmic: undefined })), null, /CMIC/],
    [s(id(), null), null, /Namespace 1 not read/], [s(id(), { currentFormat: 0 }), null, /not read/],
  ];
  for (const [r, want, re] of cases) { assert.equal(r.supported, want, String(re)); assert.match(r.reason, re); }
  // User data erase does not need the crypto bit.
  assert.equal(s(id({ fna: { cryptoEraseSupported: false } })).supported, true);
  assert.throws(() => translatedFormatSupport('toString', {}), /method/);
});

test('planner: offered only without the Sanitize action; user data erase is tested and recommended, crypto erase is neither', () => {
  const p = plan();
  for (const m of [UD, CR]) {
    const r = row(p, m);
    assert.equal(r.available, true, r.blockers.join()); assert.equal(r.hardwareTested, m === UD); assert.match(r.warnings.join(' '), m === UD ? /Ran on one drive model/ : /Experimental: not yet proven on a real drive/);
    assert.match(r.warnings.join(' '), m === UD ? /does not document this translation; a driver trace on one drive/ : /does not document this translation; driver traces on one drive showed the command it sends, with a driver setting this app does not use/); assert.match(r.dryRunCommand, /Format NVM 80h, SES=[12], at LBA format 0/);
    assert.equal(HARDWARE_TESTED.win32.includes(m), m === UD);
  }
  assert.equal(p.recommended, UD, 'the crypto row comes first but was never seen on a drive: selectable, not recommended');
  assert.equal(row(p, 'format-user-data').available, false); assert.equal(row(p, 'sanitize-block').available, false);
  const both = plan(id({ sanicap: { cryptoErase: true, blockErase: true, overwrite: false } }));
  assert.equal(row(both, UD).available, false); assert.equal(row(both, CR).available, false); assert.equal(both.recommended, 'sanitize-crypto');
  // One action only: each row follows its own SANICAP bit.
  const cryptoOnly = plan(id({ sanicap: { cryptoErase: true, blockErase: false, overwrite: false } }));
  assert.equal(row(cryptoOnly, UD).available, true); assert.equal(row(cryptoOnly, CR).available, false);
  assert.equal(row(plan(id(), ns(), { osBuild: 19045 }), UD).available, false);
  assert.equal(row(plan(id(), ns(), { osBuild: null }), UD).available, false);
  assert.match(row(plan(id(), ns(), { sanitizeLog: { statusCode: 3 } }), UD).blockers.join(), /failed sanitize/);
  const lin = planErase({ platform: 'linux', device: { ...device, path: '/dev/nvme0n1' }, identifyController: id(), identifyNamespace: ns(), linuxControllerPath: '/dev/nvme0' });
  assert.match(row(lin, UD).blockers.join(), /Windows-only/);
  const sata = planErase({ platform: 'win32', osBuild: 26300, device: { ...device, bus: 'SATA' } });
  assert.equal(row(sata, UD), undefined);
});

test('planner: firmware waiting for a restart and namespace write protection are warnings; next slot equal to the active one is not', () => {
  const w = (over, n = ns()) => row(plan(id(), n, over), 'sanitize-block').warnings.join(' ');
  assert.match(w({ firmwareLog: { activeSlot: 1, nextResetSlot: 2 } }), /slot 1 runs now, slot 2 after the restart/);
  for (const f of [{ activeSlot: 1, nextResetSlot: 1 }, { activeSlot: 1, nextResetSlot: null }, null]) assert.doesNotMatch(w({ firmwareLog: f }), /waiting for a restart/);
  assert.match(w({}, ns({ writeProtected: true })), /write protection/); assert.doesNotMatch(w({}), /write protection/);
});

test('script order: driver and Identify gates, lock, offline, markers, identity re-read, one send, unlock', () => {
  const s = windowsFormatScript(3, UD, IDS);
  const order = ['Get-Disk -Number 3', 'refusing: system or boot disk', "-ne 'NVMe'", 'Get-NvmeDriver 3', 'was not analysed for this route', '$o.sanicap -band 2', 'OACS', 'CMIC bit 1', '$o.nn -ne 1', 'above 15', 'protection information', 'metadata bytes',
    '[FlashEraserPrep]::LockAll', 'DismountAll()', 'SetOffline(3, $true)', '[IO.FileMode]::CreateNew', 'identity changed before the send', '[FlashEraserVerify]::Write(', 'identity changed before the send', "$o.commandState = 'unknown'", '[FlashEraserScsi]::NoData(3', '[FlashEraserPrep]::UnlockAll()', 'SetOffline(3, $false)'];
  let at = 0; for (const k of order) { const i = s.indexOf(k, at); assert.ok(i >= 0, `missing or out of order: ${k}`); at = i; }
  assert.equal(s.split('[FlashEraserScsi]::NoData(').length - 1, 1, 'one send');
  assert.ok(!s.includes(IDS.identifySerial) && !s.includes(IDS.diskSerial), 'serials are passed base64-encoded');
  assert.ok(!s.includes('FNA bit 2')); const c = windowsFormatScript(3, CR, IDS); assert.ok(c.includes('$o.fna -band 4') && c.includes('$o.sanicap -band 1'));
  assert.throws(() => windowsFormatScript(-1, UD, IDS), /disk/); assert.throws(() => windowsFormatScript(3, 'sanitize-block', IDS), /method/);
  assert.throws(() => windowsFormatScript(3, UD, { ...IDS, diskSerial: "x'\n" }), /serial/);
});

// The real generated PowerShell against managed fakes (ps-fixture.js). driver replaces the driver read.
function runFormat({ method = UD, scsi = 'unexpected', setup = '', sanicap = 0, fna = 4, oacs = 2, driver = {}, serial = 'S' } = {}) {
  const jobs = tempJobs();
  try {
    const backupPath = join(jobs.dir, `${N}.markers.json`), manifestPath = join(jobs.dir, N, 'manifest.json'); mkdirSync(join(jobs.dir, N));
    let s = windowsFormatScript(1, method, { diskSerial: 'S', identifySerial: 'I', nonce: N, backupPath, manifestPath, settleSeconds: 0 });
    const d = { disk: 'disk', controller: 'stornvme', major: 10, build: 26100, revision: 10248, ...driver };
    assert.ok(s.includes('$o.driver = Get-NvmeDriver 1'));
    s = s.replace('$o.driver = Get-NvmeDriver 1', `$o.driver = [ordered]@{ disk = '${d.disk}'; controller = '${d.controller}'; major = ${d.major}; build = ${d.build}; revision = ${d.revision} }`);
    const ps = fixtureScript(s, { start: 'try {\n  $o.build =', after: COUNTERS_PS,
      setup: `${ADMIN_ACL_FIXTURE_PS}\nfunction Get-Disk { param($Number) [pscustomobject]@{ IsOffline = [FlashEraserPrep]::Offline; SerialNumber = '${serial}'; UniqueId = ''; IsSystem = $false; IsBoot = $false } }
[FlashEraserNvme]::Sanicap = ${sanicap}; [FlashEraserNvme]::Fna = ${fna}; [FlashEraserNvme]::Oacs = ${oacs}; [FlashEraserScsi]::Plan = '${scsi}'; ${setup}` });
    const { result, counters } = parseTwo(runPowerShell(ps));
    return { result, counters, saved: existsSync(backupPath) ? JSON.parse(readFileSync(backupPath, 'utf8').replace(/^\uFEFF/, '')) : null };
  } finally { jobs.done(); }
}
const state = (r) => ({ sent: r.sent, commandState: r.commandState, markersWritten: r.markersWritten, markersRestored: r.markersRestored, nowOffline: r.nowOffline });
const RESTORED_ONLINE = (cs) => ({ sent: false, commandState: cs, markersWritten: true, markersRestored: true, nowOffline: false });
const UNKNOWN_OFFLINE = { sent: null, commandState: 'unknown', markersWritten: true, markersRestored: false, nowOffline: true };

test('fixture format: clean completion and a passing read-back -> ok, online; the expected NVMe command is recorded as inferred', { skip }, () => {
  const { result, counters, saved } = runFormat({ scsi: 'ok' });
  assert.equal(result.error, undefined); assert.equal(result.ok, true); assert.equal(result.commandState, 'sent'); assert.equal(result.verify.passed, true); assert.equal(result.nowOffline, false);
  assert.equal(counters.scsiCalls, 1); assert.equal(counters.sends, 0); assert.equal(saved.method, UD);
  assert.deepEqual({ ...result.expectedNvme }, { opcode: 0x80, nsid: 1, cdw10: 0x200, basis: 'driver analysis and a driver trace on one drive; the drive-side command is not observed in this run' });
  const c = runFormat({ method: CR, scsi: 'ok', fna: 6 }).result; assert.equal(c.ok, true); assert.equal(c.expectedNvme.cdw10, 0x400); assert.equal(c.expectedNvme.nsid, 0xffffffff);
});

test('fixture format: a clean status with the markers still there is not a success', { skip }, () => {
  const { result } = runFormat({ scsi: 'noop' });
  assert.equal(result.commandState, 'sent'); assert.equal(result.verify.passed, false); assert.equal(result.verify.markersLeft, 3);
  const s = summarizeFormat(result); assert.equal(s.ok, false); assert.match(s.result, /not confirmed/);
  assert.equal(claimFromResult({ method: UD, result: s }).outcome, 'failed');
});

test('fixture format: ILLEGAL REQUEST with intact markers -> refused, restored, online; timeout -> unknown, offline, nothing restored; not issued -> not-sent', { skip }, () => {
  const r = runFormat({ scsi: 'sense5' }); assert.deepEqual(state(r.result), RESTORED_ONLINE('refused')); assert.equal(r.counters.scsiCalls, 1);
  const t = runFormat({ scsi: 'timeout' }); assert.deepEqual(state(t.result), UNKNOWN_OFFLINE); assert.equal(t.counters.writes, 3, 'only the marker writes'); assert.match(t.result.error, /state unknown: Win32 error 121/);
  assert.deepEqual(state(runFormat({ scsi: 'not-issued' }).result), RESTORED_ONLINE('not-sent'));
});

// A StorNVMe build other than the analysed one is labelled, not refused: the command runs and the label names the build.
test('fixture format: a StorNVMe build that was not analysed runs, labelled with the build it found', { skip }, () => {
  for (const driver of [{ build: 28000 }, { revision: 1 }]) {
    const { result, counters } = runFormat({ driver, scsi: 'ok' });
    assert.equal(counters.scsiCalls, 1, JSON.stringify(driver));
    assert.match(result.experimental.join(), /^stornvme\.sys major 10, build \d+, revision \d+ was not analysed for this route/);
    assert.match(summarizeFormat(result).experimental, /^Experimental: not yet proven on a real drive: stornvme\.sys major 10, build \d+, revision \d+ was not analysed for this route/);
    assert.equal(result.sent, true, JSON.stringify(driver));
  }
  const read = runFormat({ driver: { revision: 7920 }, scsi: 'ok' }).result;
  assert.equal(read.sent, true); assert.deepEqual([read.experimental].flat().filter(Boolean), []);
});
test('fixture format: every gate refuses before the lock, any write and any command', { skip }, () => {
  const cases = [
    [{ sanicap: 2 }, /use the Sanitize method/], [{ method: CR, sanicap: 1 }, /use the Sanitize method/], [{ oacs: 0 }, /OACS/], [{ method: CR, fna: 0 }, /FNA bit 2/],
    [{ setup: '[FlashEraserNvme]::Nn = 2;' }, /2 namespaces/], [{ setup: '[FlashEraserNvme]::Cmic = 2;' }, /CMIC/],
    [{ driver: { controller: 'iaStorVD' } }, /not on StorNVMe/], [{ driver: { disk: 'nvmedisk' } }, /not on StorNVMe/],
  ];
  for (const [c, re] of cases) {
    const { result, counters } = runFormat({ ...c, scsi: 'ok' });
    assert.match(result.error, re); assert.equal(result.commandState, 'not-sent'); assert.equal(counters.writes, 0); assert.equal(counters.scsiCalls, 0); assert.ok(![].concat(counters.prep ?? []).includes('lock'));
  }
});

test('fixture format: another disk under the same number before the first write -> nothing sent, nothing written, left offline', { skip }, () => {
  const { result, counters } = runFormat({ scsi: 'ok', serial: 'X' });
  assert.equal(result.identityChanged, true); assert.equal(counters.writes, 0); assert.equal(counters.scsiCalls, 0); assert.equal(result.commandState, 'not-sent');
});

test('result wording: no method class, and the Format is named as inferred', () => {
  assert.equal(routeOf(UD), 'win-format'); assert.equal(routeOf(CR), 'win-format');
  const result = summarizeFormat({ commandState: 'sent', sent: true, ok: true, seconds: 4, scsi: { scsiStatus: 0 }, markersWritten: true, verify: { passed: true, expect: 'zeros', markersLeft: 0, signatures: [], samples: 67, samplesOff: 0 } });
  const c = claimFromResult({ method: UD, result, planEvidence: { assurance: 'purge' } });
  assert.equal(c.outcome, 'logical-verified'); assert.equal(c.methodClass, null); assert.match(c.evidence.join(' '), /inferred from driver analysis, not observed/); assert.match(result.result, /not observed/);
  assert.equal(claimFromResult({ method: UD, result: { sent: null, commandState: 'unknown', error: 'x' } }).outcome, 'unknown');
});

test('runWindowsFormat: dry run by default; errors before the start are not-sent; a lost helper is unknown', async () => {
  let ran = 0; const execute = async () => { ran++; throw new Error('gone'); };
  const d = await runWindowsFormat(3, UD, IDS, { execute }); assert.equal(d.dryRun, true); assert.deepEqual(d.steps, FORMAT_STEPS); assert.equal(ran, 0);
  const bad = await runWindowsFormat(3, UD, { ...IDS, identifySerial: "x'\n" }, { dryRun: false, execute }); assert.equal(bad.commandState, 'not-sent'); assert.equal(ran, 0);
  const jobs = tempJobs();
  try {
    const lost = await runWindowsFormat(3, UD, IDS, { dryRun: false, execute, jobsDir: jobs.dir, scriptOpts: testScriptOpts(jobs.dir), manifestOpts: testManifestOpts(jobs.dir) });
    assert.equal(ran, 1); assert.equal(lost.sent, null); assert.equal(lost.commandState, 'unknown');
  } finally { jobs.done(); }
});

test('erase-win CLI: win-format methods take their own executor, need the exact confirmation and accept no --route', async () => {
  assert.equal(parseArgs(['--disk', '3', '--method', UD]).route, 'scsi-format');
  assert.throws(() => parseArgs(['--disk', '3', '--method', UD, '--route', 'scsi']), /does not apply/);
  const calls = [], out = () => {};
  const deps = (i = id(), n = ns()) => ({ discover: async () => [device], query: async () => ({ status: 'reported', osBuild: 26300, identity: { result: 'match' }, identifyController: i, identifyNamespace: n, logs: {} }),
    run: async () => { throw new Error('wrong executor'); }, runFormat: async (...a) => { calls.push(a); return { ok: true }; } });
  const go = (args, d = deps()) => main(['--disk', '3', '--method', UD, ...args], { platform: 'win32', out, deps: d });
  assert.deepEqual((await go([])).blockers, []); assert.equal(calls[0][3].dryRun, true);
  await assert.rejects(go(['--execute', '--confirm', 'nope']), /--confirm ERASE/); assert.equal(calls.length, 1);
  await go(['--serial', 'DRIVETEST00000000001', '--execute', '--confirm', 'ERASE']); assert.equal(calls[1][1], UD); assert.equal(calls[1][3].dryRun, false);
  assert.equal(calls[1][3].expected?.model, device.model, 'the model read in this run goes to the executor');
  const r = await go(['--execute', '--confirm', 'x'], deps(id({ sanicap: { blockErase: true, cryptoErase: true } }))); assert.equal(r.sent, false); assert.match(r.refused.join(), /use the Sanitize method/);
  const unread = await go([], deps(id(), null)); assert.match(unread.refused.join(), /not known: Identify Namespace 1 not read/); assert.equal(calls.length, 2);
});

test('crypto Sanitize refuses when Windows is set to turn it into Format for this vendor; block erase has no such check', () => {
  const o = { ...IDS, route: 'scsi' };
  const c = windowsEraseScript(3, 'sanitize-crypto', o); assert.ok(c.indexOf('ForceCryptoEraseToUseFormatNVM') > 0 && c.indexOf('ForceCryptoEraseToUseFormatNVM') < c.indexOf('LockAll([string[]]$vols'));
  assert.ok(!windowsEraseScript(3, 'sanitize-block', o).includes('ForceCryptoEraseToUseFormatNVM'));
  assert.equal(Object.keys(TRANSLATED_FORMAT_METHODS).length, 2);
});

test('crypto Sanitize setting check: matches this vendor only, and an absent value passes', { skip }, () => {
  const s = windowsEraseScript(3, 'sanitize-crypto', { ...IDS, route: 'scsi' }), lines = s.split('\n').filter((l) => l.includes('$ff'));
  assert.equal(lines.length, 2);
  const go = (value) => runPowerShell(`$ErrorActionPreference='Stop'; $id = New-Object byte[] 4096; $id[0] = 0x86; $id[1] = 0x80
function Get-ItemProperty { param($LiteralPath, $ErrorAction) ${value} }
try {\n${lines.join('\n')}\n'passed' } catch { $_.Exception.Message }`).trim();
  assert.equal(go('$null'), 'passed'); assert.equal(go("[pscustomobject]@{ Other = 1 }"), 'passed');
  assert.equal(go("[pscustomobject]@{ ForceCryptoEraseToUseFormatNVM = @('VEN_144D&DEV_A80B&REV_?? 1') }"), 'passed');
  assert.match(go("[pscustomobject]@{ ForceCryptoEraseToUseFormatNVM = @('VEN_144D&DEV_A80B&REV_?? 1', 'VEN_8086&DEV_F1A6&REV_?? 1') }"), /would send an NVMe secure erase \(Format NVM\) instead of Sanitize/);
});
