import { readFileSync } from 'node:fs';
import { PS_LOADER_ARGS } from '../../src/windows/win-script-file.js';
import { loaderFile } from '../kits/ps-fixture.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { splitmix64, patternBlock, overwriteScript, runOverwrite, summarize } from '../../src/windows/win-overwrite.js';
import { main, parseArgs, blockersFor } from '../../tools/overwrite-win.mjs';
import { NVME_QUERY_CSHARP } from '../../src/drives/nvme-query.js';
import { compactCs, argvLength, COMMAND_LINE_LIMIT } from '../../src/windows/win-erase.js';
import { claimFromResult } from '../../src/erase/assurance.js';
import { runPowerShell, tempJobs, testScriptOpts } from '../kits/ps-fixture.js';

const IDS = { diskSerial: '0000_0000_0000_0001.' };

test('splitmix64 matches the published reference values', () => {
  // splitmix64 sequence from state 0: first outputs are mix(0x9e37...), mix(2*0x9e37...), ...
  // Here mix(x) = splitmix64 step on input x; reference: mix(0) = 0xe220a8397b1dcdaf.
  assert.equal(splitmix64(0n), 0xe220a8397b1dcdafn);
  assert.equal(splitmix64(0x9e3779b97f4a7c15n), 0x6e789e6aa1b965f4n);
});

test('pattern blocks differ by seed and position, and are 4 KiB', () => {
  const a = patternBlock(1n, 0), b = patternBlock(1n, 1), c = patternBlock(2n, 0);
  assert.equal(a.length, 4096);
  assert.notDeepEqual(a, b); assert.notDeepEqual(a, c);
  assert.deepEqual(patternBlock(1n, 7), patternBlock(1n, 7));
  assert.equal(a.readBigUInt64LE(8), splitmix64(1n ^ 1n));
});

test('script order: checks, lock, dismount, offline, write, verify, unlock/online; inputs validated', () => {
  const s = overwriteScript(1, { ...IDS, seed: 123n });
  const order = ['Get-Disk -Number 1', 'refusing: system or boot disk', 'not a multiple of the sector size', '[FlashEraserPrep]::LockAll', 'DismountAll()', 'SetOffline(1, $true)',
    '[FlashEraserOverwrite]::WriteAll(1, $size, $p.seed, $p.pattern)', '[FlashEraserOverwrite]::Verify(1, 0, $edge, $seed, $pat)', '[FlashEraserPrep]::UnlockAll()', 'SetOffline(1, $false)'];
  let at = 0;
  for (const k of order) { const i = s.indexOf(k, at); assert.ok(i >= 0, `missing or out of order: ${k}`); at = i; }
  assert.match(s, /\[UInt64\]::Parse\('123'\)/);
  assert.match(overwriteScript(1, { ...IDS, seed: 1n, verify: 'full' }), /-eq 'full'/);
  assert.ok(!s.includes(IDS.diskSerial), 'serial passed base64-encoded');
  assert.throws(() => overwriteScript(1, { ...IDS, seed: -1n }), /seed/);
  assert.throws(() => overwriteScript(1, { ...IDS, seed: 1n, verify: 'none' }), /verify/);
  assert.throws(() => overwriteScript(1, { ...IDS, seed: 1n, progressPath: "C:\\x'; rm" }), /progress/);
  assert.throws(() => overwriteScript(-1, { ...IDS, seed: 1n }), /disk/);
});

test('runOverwrite is a dry run unless told otherwise; summary wording', async () => {
  let called = false;
  const r = await runOverwrite(1, IDS, { execute: async () => { called = true; return { stdout: '{}' }; } });
  assert.equal(r.dryRun, true); assert.equal(called, false);
  const sj = tempJobs();
  const live = await runOverwrite(1, IDS, { dryRun: false, seed: 5n, scriptOpts: testScriptOpts(sj.dir), execute: async (exe, args) => { assert.match(exe, /powershell\.exe$/i); assert.deepEqual(args.slice(0, -1), [...PS_LOADER_ARGS]); assert.ok(argvLength([exe, ...args]) < COMMAND_LINE_LIMIT, 'launched by file, so the command line stays short'); assert.match(readFileSync(loaderFile(args.at(-1)), 'utf8'), /Parse\('5'\)/); return { stdout: JSON.stringify({ busType: 'NVMe', sent: true, ok: true, size: 2e12, writeSeconds: 900, verified: 'x', passes: 1, passesDone: 1, mismatches: 0 }) }; } });
  sj.done();
  assert.match(live.result, /overwrite complete \(NIST SP 800-88 \(1 pass, random\)\): 1 pass\(es\) over 2000\.0 GB in 900 s, last pass verified/); assert.match(live.assurance, /Clear.*not Purge/);
  // The assurance string names Clear only when every pass ran and the read-back passed.
  const failed = summarize({ sent: true, ok: false, mismatches: 3, passes: 1, passesDone: 1, verified: 'x' });
  assert.match(failed.result, /FAILED verify: 3/);
  const stopped = summarize({ sent: true, ok: false, mismatches: 0, written: 1e9, error: 'write at 1', passes: 1, passesDone: 0 });
  assert.match(stopped.result, /stopped in pass 1 of 1 after 1\.0 GB/);
  const notStarted = summarize({ sent: false, error: 'refusing: system' });
  assert.match(notStarted.result, /not started/);
  const short = summarize({ sent: true, ok: true, passes: 3, passesDone: 2, mismatches: 0, verified: 'x' });
  const noReadBack = summarize({ sent: true, ok: true, passes: 1, passesDone: 1, verified: 'x' });
  const notOk = summarize({ sent: true, ok: false, passes: 1, passesDone: 1, mismatches: 0, verified: 'x', error: 'online failed' });
  for (const r of [failed, stopped, notStarted, short, noReadBack, notOk]) { assert.doesNotMatch(r.assurance, /\bClear\b/, JSON.stringify(r)); assert.match(r.assurance, /No method class/); }
});

const DEVICE = { path: '\\\\.\\PhysicalDrive1', serial: IDS.diskSerial, model: 'Test SSD 2TB', size: 2000398934016, bus: 'NVMe', system: false, boot: false, offline: false };

const IDLE = { status: 'reported', identity: { result: 'match' }, log: { current: 'none', currentPercent: 0, results: [] } };

test('CLI: refuses system/boot/read-only/offline disks; preview by default; exact confirmation', async () => {
  assert.deepEqual(blockersFor(DEVICE), []);
  assert.match(blockersFor({ ...DEVICE, system: true }).join(), /system or boot/);
  assert.match(blockersFor({ ...DEVICE, readOnly: true }).join(), /read-only/);
  assert.match(blockersFor({ ...DEVICE, size: 0 }).join(), /size not reported/);
  assert.throws(() => parseArgs(['--disk', '1', '--verify', 'none']), /--verify/);
  const runs = [];
  const deps = { discover: async () => [DEVICE], selfTestPoll: async () => IDLE, run: async (disk, ids, opts) => { runs.push(opts); return { dryRun: opts.dryRun }; } };
  const p = await main(['--disk', '1'], { platform: 'win32', out: () => {}, deps });
  assert.equal(p.confirmWith, 'ERASE'); assert.equal(runs[0].dryRun, true);
  await assert.rejects(main(['--disk', '1', '--execute', '--confirm', 'nope'], { platform: 'win32', out: () => {}, deps }), /--confirm ERASE/);
  await main(['--disk', '1', '--serial', '0000_0000_0000_0001.', '--execute', '--confirm', 'ERASE', '--verify', 'full'], { platform: 'win32', out: () => {}, deps });
  assert.equal(runs.at(-1).dryRun, false); assert.equal(runs.at(-1).verify, 'full');
  assert.equal(runs.at(-1).expected?.model, DEVICE.model);
  const sys = await main(['--disk', '1', '--execute', '--confirm', 'x'], { platform: 'win32', out: () => {}, deps: { ...deps, discover: async () => [{ ...DEVICE, system: true }] } });
  assert.equal(sys.sent, false); assert.doesNotMatch(sys.assurance, /\bClear\b/, 'a refused run carries no method class');
  assert.match(p.assurance, /NIST SP 800-88 Clear; not Purge/, 'the preview keeps the route level');
});

test('overwrite standards: pass sequences, per-pass seeds, last pass verified, every standard is Clear', async () => {
  const { STANDARDS, getStandard, standardSummary, describePass } = await import('../../src/erase/overwrite-standards.js');
  const { overwriteScript, passSeed } = await import('../../src/windows/win-overwrite.js');
  assert.equal(new Set(STANDARDS.map((s) => s.id)).size, STANDARDS.length);
  assert.deepEqual(getStandard('dod-5220-22-m').passes.map(describePass), ['0x00', '0xFF', 'random']);
  assert.equal(getStandard('dod-5220-22-m-ece').passes.length, 7);
  assert.equal(getStandard('gutmann').passes.length, 35);
  assert.deepEqual(getStandard('gutmann').passes.slice(4, 9).map(describePass), ['0x55', '0xAA', '0x92 0x49 0x24', '0x49 0x24 0x92', '0x24 0x92 0x49']);
  assert.deepEqual(getStandard('bsi-vsitr').passes.map(describePass), ['0x00', '0xFF', '0x00', '0xFF', '0x00', '0xFF', '0xAA']);
  assert.equal(getStandard(null).id, 'nist-800-88-clear'); assert.equal(getStandard('nope'), null);
  for (const s of STANDARDS) assert.ok(!('assurance' in standardSummary(s)), 'the class depends on the drive, not on the standard');
  assert.equal(standardSummary(getStandard('gutmann'), { sizeBytes: 2e12, mbPerSecond: 2000 }).estimatedHours, 9.7);
  assert.equal(passSeed(7n, 1), 7n); assert.notEqual(passSeed(7n, 3), passSeed(7n, 2));
  const s = overwriteScript(1, { diskSerial: 'S1', seed: 7n, standard: 'dod-5220-22-m' });
  assert.match(s, /standard = 'dod-5220-22-m'; passes = 3/);
  assert.ok(s.includes(`pattern = [Convert]::FromBase64String('${Buffer.from([0]).toString('base64')}'); label = '0x00'`));
  assert.ok(s.includes(`pattern = [Convert]::FromBase64String('${Buffer.from([0xff]).toString('base64')}'); label = '0xFF'`));
  assert.ok(s.includes(`seed = [UInt64]::Parse('${passSeed(7n, 3)}'); pattern = $null; label = 'random'`));
  assert.match(s, /\$last = \$passList\[\$passList.Count - 1\]; \$seed = \$last.seed; \$pat = \$last.pattern/);
  assert.ok(s.indexOf('for ($pi = 0') > s.indexOf('SetOffline(1, $true)'));
  assert.throws(() => overwriteScript(1, { diskSerial: 'S1', seed: 7n, standard: 'made-up' }), /standard/);
});

test('CLI: a running NVMe self-test blocks the overwrite before anything is sent; an unread log refuses', async () => {
  const runs = [], polled = [];
  const deps = { discover: async () => [DEVICE], run: async (disk, ids, opts) => { runs.push(opts); return { dryRun: opts.dryRun }; } };
  const running = { ...IDLE, log: { current: 'extended', currentPercent: 40, results: [] } };
  const r = await main(['--disk', '1', '--serial', '0000_0000_0000_0001.', '--execute', '--confirm', 'ERASE'], { platform: 'win32', out: () => {}, deps: { ...deps, selfTestPoll: async (d, o) => { polled.push(o.platform); return running; } } });
  assert.equal(r.sent, false); assert.match(r.refused.join(), /extended self-test is running \(40%\)/); assert.equal(runs.length, 0); assert.deepEqual(polled, ['win32']);
  const unread = await main(['--disk', '1'], { platform: 'win32', out: () => {}, deps: { ...deps, selfTestPoll: async () => ({ status: 'unavailable', reason: 'needs administrator' }) } });
  assert.match(unread.blockers.join(), /not read \(needs administrator\), so a running self-test could not be ruled out/);
  const mismatch = await main(['--disk', '1'], { platform: 'win32', out: () => {}, deps: { ...deps, selfTestPoll: async () => ({ ...IDLE, identity: { result: 'mismatch' } }) } });
  assert.match(mismatch.blockers.join(), /does not match the inventory entry/);
  const unknown = await main(['--disk', '1'], { platform: 'win32', out: () => {}, deps: { ...deps, selfTestPoll: async () => ({ ...IDLE, identity: { result: 'unknown' } }) } });
  assert.match(unknown.blockers.join(), /not read \(the answer could not be tied to the inventory entry\)/); assert.deepEqual(unknown.warnings, []);
  let polledSystem = false;
  await main(['--disk', '1'], { platform: 'win32', out: () => {}, deps: { ...deps, discover: async () => [{ ...DEVICE, system: true }], selfTestPoll: async () => { polledSystem = true; return IDLE; } } });
  assert.equal(polledSystem, false, 'a refused disk is not queried');
  let asked = false;
  const sata = await main(['--disk', '1'], { platform: 'win32', out: () => {}, deps: { ...deps, discover: async () => [{ ...DEVICE, bus: 'SATA' }], selfTestPoll: async () => { asked = true; return running; } } });
  assert.equal(asked, false, 'only NVMe drives are asked'); assert.deepEqual(sata.warnings, []);
});

// The self-test gate uses [FlashEraserNvme], so the overwrite script must compile the real
// nvme-query.js class before the gate. The checks read the real source, not the ps-fixture fake.
test('the overwrite script compiles the real FlashEraserNvme class before the self-test gate', () => {
  const s = overwriteScript(1, { diskSerial: 'S1', seed: 7n });
  assert.ok(s.includes(compactCs(NVME_QUERY_CSHARP)), 'the nvme-query.js C# is in the script text');
  const classAt = s.indexOf('public static class FlashEraserNvme');
  const gateAt = s.indexOf('[FlashEraserNvme]::Open(1)');
  assert.ok(classAt > 0 && gateAt > classAt, 'the class is compiled before the gate uses it');
});

test('the overwrite Add-Type prefix compiles in PowerShell and exposes FlashEraserNvme (no device opened)', { skip: process.platform === 'win32' ? false : 'win32 only' }, () => {
  const s = overwriteScript(1, { diskSerial: 'S1', seed: 7n });
  const prefix = s.slice(0, s.indexOf('\ntry {'));
  const out = runPowerShell(`${prefix}\n'TYPES ' + [FlashEraserNvme].FullName + ' ' + [FlashEraserOverwrite].FullName`, { timeout: 180000 });
  assert.match(out, /TYPES FlashEraserNvme FlashEraserOverwrite/);
});

test('stop between chunks on an image file: the write ends early, flushed, with the exact byte count; a read-back stops too', { skip: process.platform === 'win32' ? false : 'win32 only' }, () => {
  const cs = /Add-Type -TypeDefinition @'\r?\n([\s\S]*?class FlashEraserOverwrite[\s\S]*?)\r?\n'@/.exec(overwriteScript(1, { ...IDS, seed: 1n }).split("'@\n").find((x) => x.includes('class FlashEraserOverwrite')) + "'@")?.[1];
  assert.ok(cs, 'overwrite class found');
  const out = runPowerShell(`$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
${cs}
'@
$img = Join-Path $env:TEMP 'disk.img'; $stop = Join-Path $env:TEMP 'stop'
$f = [IO.File]::Create($img); $f.SetLength(64MB); $f.Close()
$t = [FlashEraserOverwrite]; $t::PathOverride = $img; $t::StopPath = $stop
$t::WriteAll(1, 64MB, 7); $full = $t::Written; $s0 = $t::Stopped; $ok = $t::Verify(1, 0, 64MB, 7)
[IO.File]::WriteAllText($stop, 'stop')
$t::WriteAll(1, 64MB, 9); $part = $t::Written; $s1 = $t::Stopped
$head = $t::Verify(1, 0, 4096, 9); $tail = $t::Verify(1, 60MB, 4096, 7)
"$full|$s0|$ok|$part|$s1|$head|$tail"`);
  const [full, s0, ok, part, s1, head, tail] = out.trim().split('|');
  assert.equal(Number(full), 64 * 2 ** 20); assert.equal(s0, 'False'); assert.equal(ok, '-1');
  assert.ok(Number(part) > 0 && Number(part) < 64 * 2 ** 20, part); assert.equal(s1, 'True'); assert.equal(head, '-1', 'the start holds the new pattern'); assert.equal(tail, '-1', 'the end still holds the old one');
});

test('stop: order in the script, wording and claim for each point it can stop at', () => {
  const s = overwriteScript(1, { ...IDS, seed: 1n, verify: 'capacity', stopPath: 'C:\\run\\stop' });
  assert.match(s, /\[FlashEraserScan\]::StopPath = \[FlashEraserOverwrite\]::StopPath/); assert.ok(s.indexOf("$o.stopped = 'before'") < s.indexOf('$o.sent = $true'));
  assert.ok(!overwriteScript(1, { ...IDS, seed: 1n }).includes('::StopPath ='), 'no stop file unless the caller gives one');
  assert.throws(() => overwriteScript(1, { ...IDS, seed: 1n, stopPath: "C:\\x'; rm" }), /stop path/);
  const base = { ok: false, error: 'stopped on request', size: 512e9, standard: 'nist-800-88-clear' };
  const before = summarize({ ...base, stopped: 'before' }), write = summarize({ ...base, sent: true, stopped: 'write', passes: 1, passesDone: 0, written: 78e9 }), verify = summarize({ ...base, sent: true, stopped: 'verify', passes: 1, passesDone: 1, written: 512e9 });
  assert.match(before.result, /before anything was written/); assert.match(write.result, /pass 1 of 1 after 78\.0 GB; the rest of the drive still holds its old data/); assert.match(verify.result, /1 pass\(es\) written over 512\.0 GB, not checked/);
  assert.equal(claimFromResult({ method: 'overwrite', result: before }).outcome, 'not-started');
  for (const r of [write, verify]) { const c = claimFromResult({ method: 'overwrite', result: r }); assert.equal(c.outcome, 'failed'); assert.match(c.banner, /STOPPED on request; the erase is NOT complete/); assert.equal(c.methodClass, null); }
});
