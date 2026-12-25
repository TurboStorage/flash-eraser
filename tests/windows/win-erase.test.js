import test from 'node:test';
import assert from 'node:assert/strict';
import { windowsEraseScript, sanitizeCommand, runWindowsErase, summarize, WIN_METHODS, stepsFor, commandLineLength, COMMAND_LINE_LIMIT, SCSI_CSHARP } from '../../src/windows/win-erase.js';
import { runPowerShell, tempJobs, testScriptOpts, loaderFile } from '../kits/ps-fixture.js';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { READ_ONLY_FOR_USERS_SDDL } from '../../src/server/elevated-paths.js';
import { PS_LOADER_ARGS, LOADER_MAX_CHARS } from '../../src/windows/win-script-file.js';
import { argvLength } from '../../src/windows/win-erase.js';
import { submissionEntry, PASSTHRU_CSHARP, STORAGE_PROTOCOL_COMMAND_SIZE, COMMAND_OFFSET } from '../../src/drives/passthru.js';
import { main, parseArgs } from '../../tools/erase-win.mjs';

const IDS = { diskSerial: '0000_0000_0000_0001.', identifySerial: 'SER123' };

test('Sanitize command: admin 84h, NSID 0, CDW10 = SANACT (overwrite: OWPASS 1, pattern 0)', () => {
  const b = sanitizeCommand('sanitize-block'), c = sanitizeCommand('sanitize-crypto');
  assert.equal(b.opcode, 0x84); assert.equal(b.nsid, 0); assert.equal(b.cdw10, 2); assert.equal(c.cdw10, 4);
  const sqe = submissionEntry(b);
  assert.equal(sqe[0], 0x84); assert.equal(sqe.readUInt32LE(40), 2); assert.equal(sqe.readUInt32LE(4), 0);
  const o = sanitizeCommand('sanitize-overwrite'); assert.equal(o.cdw10, 0x13); assert.equal(o.cdw11, 0);
  assert.throws(() => sanitizeCommand('sanitize-exit-failure'), /method/);
});

test('pass-through header: Length = sizeof(STORAGE_PROTOCOL_COMMAND) = 84, command at offset 80', () => {
  assert.equal(STORAGE_PROTOCOL_COMMAND_SIZE, 84); assert.equal(COMMAND_OFFSET, 80);
  assert.match(PASSTHRU_CSHARP, /const int head = 80, size = 84/);
  assert.match(PASSTHRU_CSHARP, /W\(buf, 4, size\)/);
  assert.doesNotMatch(PASSTHRU_CSHARP, /W\(buf, 4, head\)/);
});

test('script order: checks, Identify, lock, dismount, offline, send, poll, unlock/online; validated inputs', () => {
  const s = windowsEraseScript(5, 'sanitize-block', IDS);
  assert.ok(!s.includes('MiniNT'), 'the default route has no WinPE gate');
  const order = ['-lt 20348', 'Get-Disk -Number 5', "refusing: system or boot disk", '[FlashEraserNvme]::Query($h, $prop, 1, 1, 0, 4096)', 'SANICAP', 'CMIC bit 1', '& $nsl 2', '& $nsl 0x10', 'already in progress',
    '[FlashEraserPrep]::LockAll', '[FlashEraserPrep]::DismountAll()', 'SetOffline(5, $true)', '[IO.FileMode]::CreateNew', '[FlashEraserVerify]::Write(', '$armed = Get-SanitizeReading 5', "$o.commandState = 'unknown'",
    '[FlashEraserScsi]::NoData(5', '$r = Get-SanitizeReading 5', '[FlashEraserPrep]::UnlockAll()', 'SetOffline(5, $false)'];
  let at = 0;
  for (const k of order) { const i = s.indexOf(k, at); assert.ok(i >= 0, `missing or out of order: ${k}`); at = i; }
  assert.match(s, /-band 2\)\) \{ throw 'refusing: drive does not report/); // block erase = SANICAP bit 1 (value 2)
  assert.match(windowsEraseScript(5, 'sanitize-crypto', IDS), /-band 1\)\) \{ throw 'refusing: drive does not report/);
  assert.match(s, /disk left offline: sanitize not finished/);
  assert.ok(!s.includes(IDS.identifySerial) && !s.includes(IDS.diskSerial), 'serials are passed base64-encoded, never spliced as text');
  assert.throws(() => windowsEraseScript(-1, 'sanitize-block', IDS), /disk/);
  assert.throws(() => windowsEraseScript(5, 'format-user-data', IDS), /method/);
  assert.throws(() => windowsEraseScript(5, 'sanitize-block', { ...IDS, identifySerial: "x'\n" }), /serial/);
});

test('every route is written to a file and loaded by a fixed loader: the script never sits on the command line, even past 32,767 characters', async () => {
  const nonce = '12345678-1234-1234-1234-123456789abc', jobsDir = `C:\\${'x'.repeat(40000)}`;
  const ids = { diskSerial: '0000_0000_0000_0001_8CE3_8E03_0012_34AB.', identifySerial: 'S7DNNJ0WB12345X     ', nonce };
  const scripts = tempJobs(); const manifests = tempJobs();
  for (const [m, route] of [['sanitize-block', 'nvme'], ['sanitize-crypto', 'scsi'], ['sanitize-overwrite', 'nvme']]) {
    let seen = null;
    const execute = async (exe, args) => { const file = loaderFile(args.at(-1)); seen = { args, loader: args.at(-1), file, text: readFileSync(file, 'utf8'), existed: existsSync(file) }; return { stdout: '{}' }; };
    await runWindowsErase(5, m, ids, { dryRun: false, execute, route, backupId: nonce, jobsDir, scriptOpts: testScriptOpts(scripts.dir), manifestOpts: { base: manifests.dir, top: path.dirname(manifests.dir), create: (d) => mkdirSync(d, { recursive: true }) } }); // one job id, three routes
    assert.ok(seen, `${m} ${route}: PowerShell was started`);
    assert.deepEqual(seen.args.slice(0, -1), [...PS_LOADER_ARGS], `${m} ${route}: fixed -Command loader, never -File`);
    assert.ok(seen.text.length > 32767, `${m} ${route}: the script is longer than the command-line limit (${seen.text.length})`);
    assert.equal(seen.existed, true); assert.equal(existsSync(seen.file), false, `${m} ${route}: the script file is removed after the run`);
    assert.ok(argvLength([String.raw`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, ...seen.args]) < LOADER_MAX_CHARS, `${m} ${route}: the launch line (loader) is short`);
    assert.equal(path.dirname(path.dirname(seen.file)), scripts.dir, `${m} ${route}: written in its own protected folder`);
    assert.match(seen.file, /script-[0-9a-f-]{36}\.ps1$/);
  }
  scripts.done();
});

test('state machine in the script: not-sent first, unknown just before the send, armed read between markers and send, guarded restore', () => {
  const s = windowsEraseScript(5, 'sanitize-block', { ...IDS, route: 'nvme' });
  assert.match(s, /commandState = 'not-sent'; markersWritten = \$false/);
  const lines = s.split('\n'), send = lines.findIndex((l) => l.includes('[FlashEraserPassthru]::Send(5'));
  assert.match(lines[send - 1], /^\s*\$o\.commandState = 'unknown'\s*$/, 'unknown is set on the line before the send');
  assert.match(lines[send + 1], /if \(-not \[FlashEraserPassthru\]::Issued\) \{ \$o\.commandState = 'not-sent'/, 'not-sent only when the IOCTL was never issued');
  const lastMarker = s.lastIndexOf('[FlashEraserVerify]::Write(5, $mo, $mb)'), armed = s.indexOf('$armed = Get-SanitizeReading 5');
  assert.ok(lastMarker < armed && armed < s.indexOf('[FlashEraserPassthru]::Send(5'));
  for (const k of ['sos', 'scdw10', 'gde', 'nde']) assert.ok(s.includes(`'${k}'`), k);
  assert.match(s, /\[long\]\$r\.\$k -ne \[long\]\$armed\.\$k/);
  assert.match(s, /\$mayRestore = \(\$o\.commandState -in @\('not-sent', 'refused'\)\) -and -not \$o\.identityChanged/);
  assert.match(s, /if \(\$offline -and \$mayRestore -and \$o\.markersWritten\)/);
  assert.ok(s.indexOf("if ($pf -eq 'rejected')") < s.indexOf("$o.commandState = 'refused'"), 'refused only inside the rejected branch');
  assert.equal(s.split("$o.commandState = 'refused'").length - 1, 1);
  assert.ok(s.indexOf('if ($nc.ok)') < s.indexOf("$o.commandState = 'refused'"), 'refused only after the nothing-changed check');
});

test('runWindowsErase: errors before anything is sent (bad serial, bad backup id) are not-sent results, never thrown', async () => {
  let ran = false; const execute = async () => { ran = true; return { stdout: '{}' }; };
  const cases = [
    [{ ids: { ...IDS, diskSerial: "x'\n" } }, /serial/],
    [{ opts: { backupId: '../../x' } }, /backup id/],
  ];
  for (const [c, re] of cases) {
    const r = await runWindowsErase(5, 'sanitize-block', c.ids ?? IDS, { dryRun: false, execute, ...(c.opts ?? {}) });
    assert.equal(r.commandState, 'not-sent', String(re)); assert.equal(r.sent, false); assert.equal(r.markersWritten, false); assert.equal(r.ok, false);
    assert.match(r.error, re); assert.match(r.result, /^Erase not started: .*Nothing was written to the drive\./);
  }
  assert.equal(ran, false, 'no PowerShell started');
  // The dry run still throws on a bad input (nothing to classify).
  await assert.rejects(runWindowsErase(5, 'sanitize-block', { ...IDS, diskSerial: "x'\n" }), /serial/);
});

test('runWindowsErase is a dry run unless told otherwise; summary wording', async () => {
  let ran = false;
  const r = await runWindowsErase(5, 'sanitize-block', IDS, { execute: async () => { ran = true; } });
  assert.equal(r.dryRun, true); assert.equal(ran, false); assert.deepEqual(r.steps, stepsFor('sanitize-block', 'scsi')); assert.match(r.command, /SANITIZE 48h service action 02h/);
  assert.match(summarize({ sent: false, commandState: 'not-sent', markersWritten: false, error: 'refusing: system or boot disk' }).result, /^Erase not started: refusing: system or boot disk\. Nothing was written to the drive\./);
  assert.match(summarize({ sent: true, ok: true, sanitizeFinal: 1, globalDataErased: true }).result, /^sanitize completed/);
  assert.match(summarize({ sent: true, ok: false, sanitizeFinal: 3 }).result, /FAILED/);
  assert.match(summarize({ sent: true, timedOut: true, sanitizeFinal: 2 }).result, /left offline/);
  assert.match(summarize({ sent: true, ok: false, unconfirmed: true, sanitizeFinal: 1 }).result, /^unconfirmed/);
  const s = windowsEraseScript(5, 'sanitize-block', IDS);
  assert.match(s, /if \(\$final -eq 2\) \{ \$seen = \$true \}/);
  assert.match(s, /\$o\.ok = \(\(\$final -eq 1 -or \$final -eq 4\) -and -not \$o\.unconfirmed\)/);
});

function fakeWin({ sanicap = { cryptoErase: false, blockErase: true, overwrite: false }, device = {}, identity = 'match', osBuild = 26300, sanitize = { statusCode: 0 } } = {}) {
  const dev = { id: 'disk:5', path: '\\\\.\\PhysicalDrive5', bus: 'NVMe', model: 'Test Drive', serial: IDS.diskSerial, system: false, boot: false, pageFile: false, volumes: [], ...device };
  const runs = [];
  return {
    runs,
    deps: {
      discover: async () => [dev],
      query: async () => ({ status: 'reported', osBuild, identity: { result: identity }, identifyController: { model: 'Test Drive ', serial: 'SER123 ', sanicap, oacs: { formatNvm: true, securitySendReceive: false }, fna: {}, namespaces: 1 }, logs: { sanitize } }),
      run: async (disk, method, ids, opts) => { runs.push({ disk, method, ids, opts }); return opts.dryRun ? { dryRun: true, steps: [] } : { dryRun: false, sent: true, ok: true, result: 'sanitize completed' }; },
    },
  };
}

test('erase-win CLI: preview, refusal and exact confirmation', async () => {
  await assert.rejects(main(['--disk', '5'], { platform: 'linux', out: () => {} }), /Windows only/);
  assert.throws(() => parseArgs(['--disk', '5', '--method', 'format-user-data']), /--method sanitize-block .*win-format-user-data/);
  const f = fakeWin();
  const p = await main(['--disk', '5'], { platform: 'win32', out: () => {}, deps: f.deps });
  assert.deepEqual(p.listed, { model: 'Test Drive', sizeBytes: null }, 'the preview shows what an erase is bound to');
  assert.deepEqual(p.blockers, []); assert.equal(p.confirmWith, 'ERASE'); assert.equal(f.runs[0].opts.dryRun, true);
  assert.deepEqual(f.runs[0].ids, { diskSerial: IDS.diskSerial, identifySerial: 'SER123' });
  await assert.rejects(main(['--disk', '5', '--serial', 'WRONG', '--execute', '--confirm', 'ERASE'], { platform: 'win32', out: () => {}, deps: f.deps }), /not this drive/);
  for (const args of [['--execute'], ['--execute', '--confirm', 'ERASE'], ['--serial', 'SER123', '--execute'], ['--serial', 'SER123', '--execute', '--confirm', 'Test Drive SER123']]) await assert.rejects(main(['--disk', '5', ...args], { platform: 'win32', out: () => {}, deps: f.deps }), /--execute needs/);
  assert.equal(f.runs.length, 1, 'nothing ran');
  const r = await main(['--disk', '5', '--serial', 'SER123', '--execute', '--confirm', 'ERASE'], { platform: 'win32', out: () => {}, deps: f.deps });
  assert.equal(f.runs.at(-1).opts.expected?.model, 'Test Drive', 'the model read in this run goes to the executor');
  assert.equal(r.sent, true); assert.equal(f.runs.at(-1).opts.dryRun, false);
  for (const [opts, re] of [
    [{ device: { system: true, boot: true } }, /system or boot/],
    [{ sanicap: { blockErase: false, cryptoErase: false, overwrite: false } }, /SANICAP/],
    [{ identity: 'mismatch' }, /does not match|not tied/],
    [{ osBuild: 19045 }, /no in-OS path/],
    [{ sanitize: { statusCode: 2, progressPercent: 40 } }, /already in progress/],
    [{ device: { offline: true } }, /already offline/],
  ]) {
    const g = fakeWin(opts);
    const x = await main(['--disk', '5', '--serial', 'SER123', '--execute', '--confirm', 'ERASE'], { platform: 'win32', out: () => {}, deps: g.deps });
    assert.equal(x.sent, false); assert.ok(x.refused.some(b => re.test(b)), `${JSON.stringify(opts)}: ${x.refused}`);
    assert.equal(g.runs.length, 0);
  }
});

test('erase-win CLI --route scsi: own preview, warnings and dry run; the planner never offers an automatic fallback', async () => {
  const f = fakeWin({ sanicap: { cryptoErase: true, blockErase: true, overwrite: false } });
  const p = await main(['--disk', '5', '--method', 'sanitize-crypto', '--route', 'scsi'], { platform: 'win32', out: () => {}, deps: f.deps });
  assert.equal(p.route, 'scsi'); assert.equal(f.runs[0].opts.route, 'scsi'); assert.equal(f.runs[0].opts.dryRun, true);
  assert.ok(p.warnings.some((w) => /Route scsi: SCSI SANITIZE/.test(w))); assert.ok(!p.warnings.some((w) => /can be planned/.test(w)));
  // The default is the same route, in the CLI and in the guided job (which passes no route).
  const n = await main(['--disk', '5', '--method', 'sanitize-crypto'], { platform: 'win32', out: () => {}, deps: f.deps });
  assert.equal(n.route, 'scsi'); assert.equal(f.runs[1].opts.route, 'scsi');
  assert.equal((await runWindowsErase(5, 'sanitize-block', IDS)).route, 'scsi');
  const { planErase } = await import('../../src/erase/erase-plan.js');
  const plan = planErase({ platform: 'win32', osBuild: 26300, device: { path: '\\\\.\\PhysicalDrive5', bus: 'NVMe', system: false, boot: false, volumes: [] }, identifyController: { sanicap: { cryptoErase: true, blockErase: true, overwrite: true }, oacs: {}, fna: {} } });
  for (const [id, sa] of [['sanitize-crypto', '03h'], ['sanitize-block', '02h']]) {
    const m = plan.methods.find((x) => x.method === id);
    assert.match(m.dryRunCommand, new RegExp(`IOCTL_SCSI_PASS_THROUGH, SCSI SANITIZE 48h service action ${sa}`), id);
    assert.doesNotMatch(m.dryRunCommand, /IOCTL_STORAGE_PROTOCOL_COMMAND/, id); assert.equal(m.available, true, id);
  }
  const ow = plan.methods.find((x) => x.method === 'sanitize-overwrite');
  assert.equal(ow.available, false); assert.ok(ow.blockers.some((b) => /Full Windows blocks Sanitize overwrite/.test(b))); assert.ok(!ow.dryRunCommand);
});

test('route nvme is blocked in full Windows: in the CLI before anything runs, in the script before any lock or write', async () => {
  const f = fakeWin({ sanicap: { cryptoErase: true, blockErase: true, overwrite: true } });
  const cli = (args, winPE) => main(['--disk', '5', ...args, '--serial', 'SER123', '--execute', '--confirm', 'ERASE'], { platform: 'win32', out: () => {}, deps: { ...f.deps, winPE: () => winPE } });
  for (const args of [['--route', 'nvme'], ['--method', 'sanitize-overwrite']]) {
    const r = await cli(args, false);
    assert.equal(r.sent, false); assert.ok(r.refused.some((b) => /WinPE only/.test(b)), String(args));
  }
  assert.equal(f.runs.length, 0, 'no run was started');
  assert.equal((await cli(['--route', 'nvme'], true)).sent, true, 'WinPE keeps the direct route');
  for (const method of ['sanitize-block', 'sanitize-overwrite']) {
    const s = windowsEraseScript(5, method, { ...IDS, route: 'nvme' }), gate = s.indexOf(String.raw`Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\MiniNT'`);
    assert.ok(gate > 0 && gate < s.indexOf('Get-Disk -Number 5') && gate < s.indexOf('LockAll([string[]]'), method);
  }
});

test('polling slows down after two minutes, so it does not get in the way of the sanitize', () => {
  const s = windowsEraseScript(5, 'sanitize-block', IDS);
  const slow = s.indexOf('if ($at - $sendSeconds -ge 120) { $wait = [Math]::Max($wait, 120) }');
  assert.ok(slow > s.indexOf('if ($at -ge $stopAt)') && slow < s.indexOf('$o.sanitizeFinal = $final'), 'inside the poll loop, after the stop check');
});

test('the blocking send has its own timeout: 1800 s without a drive estimate, never the 24 h polling limit', () => {
  for (const route of ['scsi', 'reinitialize']) {
    const s = windowsEraseScript(5, 'sanitize-block', { ...IDS, route });
    assert.match(s, /\$limit = 86400; \$sendLimit = 1800 \}/);
    assert.match(s, /\[Math\]::Min\(\[Math\]::Max\(\$limit, 1800\), 108000\)/);
    const send = s.split('\n').find((l) => l.includes('[FlashEraserScsi]::NoData(5') || l.includes('CopyTo($rb, 8)'));
    assert.match(send, /sendTimeoutSeconds/); assert.doesNotMatch(send, /timeLimitSeconds/);
  }
});

test('Windows methods map to SANICAP bits', () => {
  assert.deepEqual(WIN_METHODS['sanitize-block'], { sanact: 2, sanicapBit: 2, cdw10: 0x2, estOffset: 12 });
  assert.deepEqual(WIN_METHODS['sanitize-crypto'], { sanact: 4, sanicapBit: 1, cdw10: 0x4, estOffset: 16 });
  assert.deepEqual(WIN_METHODS['sanitize-overwrite'], { sanact: 3, sanicapBit: 4, cdw10: 0x13, estOffset: 8 });
});

test('Sanitize overwrite script: estimate from log bytes 8-11, NVMe route only, read-back expects zeros', async () => {
  const s = windowsEraseScript(3, 'sanitize-overwrite', { diskSerial: 'S1', identifySerial: 'I1' });
  assert.match(s, /\$est = \[BitConverter\]::ToUInt32\(\$log, 8\)/);
  assert.match(s, /-band 4\)\) \{ throw 'refusing: drive does not report this Sanitize action/);
  assert.ok(!s.includes('FlashEraserScsi') && !s.includes('--route scsi'));
  assert.match(s, /\$ve = 'zeros'/);
  assert.throws(() => windowsEraseScript(3, 'sanitize-overwrite', { diskSerial: 'S1', identifySerial: 'I1', route: 'scsi' }), RangeError);
  assert.throws(() => stepsFor('sanitize-overwrite', 'scsi'), RangeError);
});

test('SCSI SANITIZE is its own route: CDB 48h with service action, IMMED=0; never sent from the NVMe route', async () => {
  const { scsiSanitizeCdb } = await import('../../src/windows/win-erase.js');
  assert.deepEqual([...scsiSanitizeCdb('sanitize-block')], [0x48, 0x02, 0, 0, 0, 0, 0, 0, 0, 0]);
  assert.deepEqual([...scsiSanitizeCdb('sanitize-crypto')].slice(0, 2), [0x48, 0x03]);
  assert.throws(() => scsiSanitizeCdb('sanitize-overwrite'), /method/);
  const nvme = windowsEraseScript(5, 'sanitize-crypto', { ...IDS, route: 'nvme' }), scsi = windowsEraseScript(5, 'sanitize-crypto', { ...IDS, route: 'scsi' });
  assert.ok(!nvme.includes('[FlashEraserScsi]::NoData') && !nvme.includes('public static class FlashEraserScsi'), 'the NVMe route script carries no SCSI send');
  assert.ok(!scsi.includes('[FlashEraserPassthru]::Send') && !scsi.includes('public static class FlashEraserPassthru'), 'the SCSI route script carries no NVMe send');
  assert.ok(scsi.includes(scsiSanitizeCdb('sanitize-crypto').toString('base64')));
  assert.equal(scsi.split('[FlashEraserScsi]::NoData(').length - 1, 1, 'one SCSI send');
  assert.match(nvme, /Use the default route instead: node tools\/erase-win\.mjs --disk 5 --method sanitize-crypto --route scsi \(its own preview and confirmation\)/);
  const dn = await runWindowsErase(5, 'sanitize-block', IDS, { route: 'nvme' }), ds = await runWindowsErase(5, 'sanitize-block', IDS, { route: 'scsi' });
  assert.doesNotMatch(dn.command, /SCSI_PASS_THROUGH/); assert.ok(!dn.steps.some((x) => /SCSI SANITIZE 48h/.test(x)));
  assert.match(ds.command, /IOCTL_SCSI_PASS_THROUGH .*SANITIZE 48h service action 02h, IMMED=0 \(CDB 48 02 00 00 00 00 00 00 00 00\)/);
  assert.doesNotMatch(ds.command, /PROTOCOL_COMMAND/); assert.ok(ds.steps.some((x) => /SCSI SANITIZE 48h/.test(x)));
  for (const steps of [dn.steps, ds.steps]) {
    assert.ok(steps.some((x) => /Save the 3 blocks .*markers\.json/.test(x)) && steps.some((x) => /Global Data Erased must now be 0/.test(x)) && steps.some((x) => /write the 3 saved blocks back/.test(x)));
  }
});

test('SCSI_PASS_THROUGH layout (ntddscsi.h): x64 size 56, DataBufferOffset 24, SenseInfoOffset 32, Cdb 36; x86 44, 20, 24, 28 (compiled, no device opened)', { skip: process.platform !== 'win32' }, () => {
  const out = runPowerShell(`Add-Type -TypeDefinition @'\n${SCSI_CSHARP}\n'@\n$t = [FlashEraserScsi+SPT]; $m = [Runtime.InteropServices.Marshal]\n'{0} {1} {2} {3} {4}' -f [IntPtr]::Size, $m::SizeOf([Type]$t), $m::OffsetOf([Type]$t, 'DataBufferOffset'), $m::OffsetOf([Type]$t, 'SenseInfoOffset'), $m::OffsetOf([Type]$t, 'Cdb')`).trim().split(' ').map(Number);
  const [ptr, ...layout] = out;
  assert.deepEqual(layout, ptr === 8 ? [56, 24, 32, 36] : [44, 20, 24, 28]);
});

test('summarize: one text per command state; "not started" never hides test blocks that were written', () => {
  const base = { disk: 5, error: 'Windows refused NVMe Sanitize (ReturnStatus 3) and nothing changed', savedBlocks: 'C:\\data\\jobs\\j.markers.json' };
  const rows = [
    [{ commandState: 'not-sent', sent: false, markersWritten: false }, /^Erase not started: .*Nothing was written to the drive\.$/],
    [{ commandState: 'refused', sent: false, markersWritten: true, markersRestored: true }, /^Erase not started: .*Three 4 KiB test blocks were written, then written back and read back\.$/],
    [{ commandState: 'not-sent', sent: false, markersWritten: true, markersRestored: false, restoreError: 'write failed' }, /^Erase not started, but the drive WAS CHANGED: .*not restored \(write failed\)\. Saved originals: C:\\data\\jobs\\j\.markers\.json\. Disk left offline\.$/],
    [{ commandState: 'unknown', sent: null, markersWritten: true }, /^Erase state UNKNOWN: .*The command may have run\. Nothing more was written; the disk was left offline\. Saved originals .*j\.markers\.json .*Next: node tools\/erase-win\.mjs --disk 5 --status$/],
    [{ commandState: 'sent', sent: true, ok: true, sanitizeFinal: 1, globalDataErased: true }, /^sanitize completed/],
    [{ commandState: 'sent', sent: true, ok: false, sanitizeFinal: 3 }, /FAILED/],
    [{ commandState: 'sent', sent: true, timedOut: true, sanitizeFinal: 2 }, /left offline/],
    [{ commandState: 'sent', sent: true, ok: false, unconfirmed: true, sanitizeFinal: 1 }, /^unconfirmed/],
  ];
  for (const [r, re] of rows) {
    const s = summarize({ ...base, ...r });
    assert.match(s.result, re, JSON.stringify(r)); assert.equal(s.sent, r.sent);
    if (r.markersWritten === true && /not (sent|started)/i.test(s.result)) assert.match(s.result, /test blocks/, 'markers written: the text says so');
    if (r.commandState !== 'sent') assert.notEqual(s.ok, true);
  }
  assert.match(summarize({ ...base, commandState: 'sent', sent: true, ok: true, sanitizeFinal: 1, globalDataErased: false, gdeNotSet: true }).result, /did not set Global Data Erased/);
});

test('erase-win --status: read only, reports a running, failed or finished sanitize and an offline disk', async () => {
  const dev = { path: '\\\\.\\PhysicalDrive3', model: 'M', serial: 'S', offline: true };
  let ran = false;
  const deps = (code) => ({ discover: async () => [dev], query: async (_device, options) => { assert.equal(options.tcg, false); return { identifyController: { model: 'M ' }, logs: { sanitize: { statusCode: code, progressPercent: 40 } } }; }, run: async () => { ran = true; return {}; } });
  const running = await main(['--disk', '3', '--status'], { platform: 'win32', out: () => {}, deps: deps(2) });
  assert.match(running.advice, /running inside the drive/); assert.equal(running.next, undefined);
  const done = await main(['--disk', '3', '--status'], { platform: 'win32', out: () => {}, deps: deps(1) });
  assert.match(done.advice, /completed/); assert.match(done.next, /prep-disk\.mjs --disk 3 --action online/);
  assert.match((await main(['--disk', '3', '--status'], { platform: 'win32', out: () => {}, deps: deps(3) })).advice, /FAILED/);
  assert.equal(ran, false, 'status never runs an erase');
});

test('reinitialize gate is build 20348 (Windows Server 2022; ntddstor.h has no NTDDI guard), in the executor and the planner', async () => {
  const { WIN_REINIT_BUILD } = await import('../../src/windows/win-erase.js');
  const { WIN_REINIT_STRUCT_BUILD, planErase } = await import('../../src/erase/erase-plan.js');
  assert.equal(WIN_REINIT_BUILD, 20348); assert.equal(WIN_REINIT_STRUCT_BUILD, 20348);
  const planAt = (osBuild) => planErase({ platform: 'win32', osBuild, device: { path: '\\\\.\\PhysicalDrive5', bus: 'NVMe', system: false, boot: false, volumes: [] }, identifyController: { sanicap: { cryptoErase: true, blockErase: true, overwrite: true }, oacs: {}, fna: {} } }).methods.find((x) => x.method === 'sanitize-block');
  assert.doesNotMatch(planAt(20347).dryRunCommand ?? '', /REINITIALIZE_MEDIA/);
  assert.match(planAt(20348).dryRunCommand ?? '', /IOCTL_SCSI_PASS_THROUGH/, 'the planner shows the SCSI SANITIZE route at 20348');
  assert.match(planAt(20348).warnings.join(' '), /native NVMe driver .*IOCTL_STORAGE_REINITIALIZE_MEDIA/, 'the reinitialize route is only mentioned');
  assert.ok(!planAt(20348).blockers.some((b) => /Windows 10/.test(b)), 'the planner blocker no longer says Windows 10');
});

test('IOCTL_STORAGE_REINITIALIZE_MEDIA route: builds 16-byte struct, checks build >= 20348, never mixes with nvme/scsi', async () => {
  const { reinitializeMediaBuffer } = await import('../../src/windows/win-erase.js');
  const bBlock = reinitializeMediaBuffer('sanitize-block', 0);
  assert.equal(bBlock.length, 16);
  assert.equal(bBlock.readUInt32LE(0), 16);
  assert.equal(bBlock.readUInt32LE(4), 16);
  assert.equal(bBlock.readUInt32LE(8), 0);
  assert.equal(bBlock.readUInt32LE(12), 0x11);
  assert.equal(reinitializeMediaBuffer('sanitize-crypto', 60).readUInt32LE(12), 0x12);
  assert.throws(() => reinitializeMediaBuffer('sanitize-overwrite'), /reinitialize/);
  const script = windowsEraseScript(5, 'sanitize-crypto', { ...IDS, route: 'reinitialize' });
  assert.ok(script.includes('FlashEraserReinit') && script.includes('0x2D9640'));
  assert.ok(!script.includes('FlashEraserPassthru') && !script.includes('FlashEraserScsi'));
  assert.ok(script.includes('-lt 20348') && script.includes('Windows 11 or Windows Server 2022 and later'));
  assert.ok(!script.includes('19043') && !script.includes('21H1'), 'no Windows 10 gate text');
  assert.ok(!script.includes(reinitializeMediaBuffer('sanitize-crypto', 0).toString('base64')), 'the time limit is computed in the script, not a fixed 0');
  const dry = await runWindowsErase(5, 'sanitize-block', IDS, { route: 'reinitialize' });
  assert.match(dry.command, /IOCTL_STORAGE_REINITIALIZE_MEDIA \(0x2D9640\)/);
  assert.ok(!dry.steps.some((x) => /classpnp/.test(x)) && !script.includes('classpnp'), 'the unsourced classpnp claim is gone');
});

// Sanitize in full Windows (the SCSI route; the direct IOCTL is WinPE only in practice): Microsoft Learn "StorNVMe command set support" (ms.date 2024-12-20,
// checked 2026-12-15), row 84h: full Windows from Windows 11 and Windows Server 2022; WinPE only before that when the
// IOCTL is used. Windows Server 2022 is build 20348 and Windows 11 starts at 22000, so the gate is 20348 for both.
test('sanitize gate is build 20348 (Windows 11 or Windows Server 2022 and later), in the executor, the planner and the CLI', async () => {
  const { WIN_SANITIZE_BUILD } = await import('../../src/windows/win-erase.js');
  const { planErase, WIN_SANITIZE_BUILD: PLAN_BUILD } = await import('../../src/erase/erase-plan.js');
  assert.equal(WIN_SANITIZE_BUILD, 20348); assert.equal(PLAN_BUILD, 20348);
  const script = windowsEraseScript(5, 'sanitize-block', { diskSerial: 'S', identifySerial: 'S', route: 'nvme' });
  assert.match(script, /-lt 20348/);
  assert.ok(script.includes('Sanitize needs Windows 11 or Windows Server 2022 and later (build 20348 or later)'), 'message names the same OS as the gate');
  assert.doesNotMatch(script, /-lt 22000/);
  const planAt = (osBuild) => planErase({ platform: 'win32', osBuild, device: { path: '\\\\.\\PhysicalDrive5', bus: 'NVMe', system: false, boot: false, volumes: [] }, identifyController: { sanicap: { cryptoErase: true, blockErase: true, overwrite: true }, oacs: {}, fna: {} } }).methods.find((x) => x.method === 'sanitize-block');
  assert.equal(planAt(20347).dryRunCommand ?? '', '');
  assert.match(planAt(20348).dryRunCommand ?? '', /IOCTL_SCSI_PASS_THROUGH/);
  assert.match(planAt(22000).dryRunCommand ?? '', /IOCTL_SCSI_PASS_THROUGH/);
});

// The identity re-read (serial, then Identify) comes after the disk is offline and before the
// first marker write, so a changed drive is refused before anything is written; the guard before the send stays.
test('the erase script re-reads identity after offline and before the marker writes', () => {
  const s = windowsEraseScript(1, 'sanitize-block', { diskSerial: 'S1', identifySerial: 'S1', route: 'nvme', nonce: 'verify-nonce-0000' });
  const offline = s.indexOf('SetOffline(1, $true)');
  const reread = s.indexOf('refusing: disk identity changed before the send');
  const marker = s.indexOf('$mb = [FlashEraserVerify]::Marker');
  assert.ok(offline > 0 && reread > offline, 'the re-read follows SetOffline');
  assert.ok(marker > reread, 'the re-read is before the first marker write');
  assert.ok(s.indexOf('refusing: disk identity changed before the send', reread + 1) > marker, 'the guard before the send is kept');
});

// runWindowsErase: a failing jobs-folder check leaves no script.
test('the erase: a jobs-folder failure before the send leaves no script file or folder behind', async () => {
  const tmp = mkdtempSync(path.join(tmpdir(), 'fe-er-'));
  try {
    let started = false;
    const r = await runWindowsErase(1, 'sanitize-block', { ...IDS, nonce: '0123456789abcdef0123456789abcdef' }, { dryRun: false, backupId: '01234567-89ab-cdef-0123-456789abcdef',
      execute: async () => { started = true; return { stdout: '{}' }; }, checkJobs: () => { throw new Error('jobs folder unavailable'); }, scriptOpts: { base: tmp, top: tmp, create: (dir) => mkdirSync(dir) } });
    assert.equal(started, false); assert.equal(r.sent, false);
    assert.deepEqual(readdirSync(tmp), [], 'no script folder left');
  } finally { rmSync(tmp, { recursive: true, force: true }); }
});

// Erase side, Node: the job's protected manifest folder is created before the start with the
// read-only-for-users descriptor, the script names the manifest inside it, and a dry run creates nothing.
test('the erase creates its protected manifest folder before the start (read-only for users) and the script names the manifest in it', async () => {
  const jobs = tempJobs(); const manifests = tempJobs(); const scripts = tempJobs();
  const backupId = '01234567-89ab-cdef-0123-456789abcdef';
  try {
    const calls = [];
    let seen = null;
    const execute = async (exe, args) => { seen = { text: readFileSync(loaderFile(args.at(-1)), 'utf8') }; return { stdout: '{}' }; };
    const manifestOpts = { base: manifests.dir, top: path.dirname(manifests.dir), create: (dir, sddl) => { calls.push({ dir, sddl }); mkdirSync(dir); } };
    await runWindowsErase(5, 'sanitize-block', { ...IDS, nonce: backupId }, { dryRun: false, backupId, jobsDir: jobs.dir, execute, manifestOpts, scriptOpts: testScriptOpts(scripts.dir) });
    assert.deepEqual(calls, [{ dir: path.join(manifests.dir, backupId), sddl: READ_ONLY_FOR_USERS_SDDL }]);
    assert.ok(seen.text.includes(Buffer.from(path.join(manifests.dir, backupId, 'manifest.json'), 'utf8').toString('base64')), 'the script writes the manifest into the job folder');
    const dry = await runWindowsErase(5, 'sanitize-block', { ...IDS, nonce: backupId }, { backupId, jobsDir: jobs.dir, manifestOpts: { base: path.join(manifests.dir, 'never'), top: manifests.dir, create: () => { throw new Error('dry run created a folder'); } } });
    assert.equal(dry.dryRun, true); assert.equal(existsSync(path.join(manifests.dir, 'never')), false);
  } finally { jobs.done(); manifests.done(); scripts.done(); }
});
