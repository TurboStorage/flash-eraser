import test from 'node:test';
import assert from 'node:assert/strict';
import { markPs, restoreMarkersPs, checkPs, withVerify, expectedPattern } from '../../src/windows/win-verify.js';
import { runWindowsFormat } from '../../src/windows/win-format.js';
import { windowsEraseScript, summarize as summarizeSanitize, runWindowsErase } from '../../src/windows/win-erase.js';
import { outcome } from '../../src/erase/certificate.js';
import { windowsTcgHelperScript } from '../../src/windows/win-tcg.js';
import { tempJobs, testScriptOpts } from '../kits/ps-fixture.js';
import { mkdirSync } from 'node:fs';
// The same job id is used for both routes and both written/unwritten cases, so the stand-in create tolerates an existing folder.
const tolerantOpts = (dir) => ({ base: join(dir, 'manifests'), top: dir, create: (d) => mkdirSync(d, { recursive: true }) });
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

const N = 'abcdef12-3456';
const ids = { diskSerial: 'S', identifySerial: 'I', nonce: N };

test('markers go on after the disk is offline and before the erase command; the read-back runs after success', () => {
  const at = (s, k, from = 0) => { const i = s.indexOf(k, from); assert.ok(i >= 0, `missing ${k}`); return i; };
  const s = windowsEraseScript(3, 'sanitize-block', ids);
  const so = at(s, 'SetOffline(3, $true)'), sm = at(s, `Marker('${N}'`, so), send = at(s, '[FlashEraserScsi]::NoData(3', sm), sc = at(s, '$v.markersLeft++', send);
  assert.ok(so < sm && sm < send && send < sc);
  const t = windowsTcgHelperScript(3, 'S', N, { identifySerial: 'I' });
  assert.ok(at(t, 'SetOffline(3, $true)') < at(t, `Marker('${N}'`) && at(t, `Marker('${N}'`) < at(t, 'ready = $true') && at(t, "op -eq 'check'") > 0);
  assert.match(t, /\$ve = 'any'/);
  assert.throws(() => markPs(1, 'bad nonce!'), /nonce/); assert.throws(() => checkPs(1, N, 'maybe'), /expect/);
});

test('withVerify: drive success plus a passing read-back = ok; a failing read-back turns success into failure', () => {
  const pass = withVerify({ ok: true, sent: true, verify: { passed: true, expect: 'zeros', samples: 67, markersLeft: 0, signatures: [], samplesOff: 0 } });
  assert.equal(pass.ok, true); assert.match(pass.verified, /67 sampled blocks read as zeros/); assert.equal(pass.mismatches, 0);
  const fail = withVerify({ ok: true, sent: true, verify: { passed: false, expect: 'zeros', samples: 67, markersLeft: 1, signatures: ['GPT header at 512'], samplesOff: 3 } });
  assert.equal(fail.ok, false); assert.equal(fail.mismatches, 5); assert.match(fail.error, /reported success but the read-back check failed: markers left 1, signatures GPT header at 512, samples off 3/);
  assert.deepEqual(withVerify({ ok: true }), { ok: true });
  assert.equal(expectedPattern('tcg', 'zeroes'), 'any'); assert.equal(expectedPattern('format', 'zeroes'), 'zeros'); assert.equal(expectedPattern('sanitize', 'unknown'), 'any');
});

test('marker offsets evaluate in real PowerShell to three longs (comma binds before *)', { skip: process.platform !== 'win32' }, async () => {
  const { execFileSync } = await import('node:child_process');
  const lines = markPs(1, N).split('\n'), line = lines.slice(0, lines.findIndex((l) => l.includes('$mOffs =')) + 1).join('\n');
  const size = 2000398934016;
  const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `$size = [long]${size}\n${line}\n$mOffs.Count; $mOffs | ForEach-Object { $_.GetType().Name + ' ' + $_ }`], { encoding: 'utf8', timeout: 60000 }).trim().split(/\r?\n/);
  assert.deepEqual(out, ['3', `Int64 ${1 << 20}`, `Int64 ${Math.floor(size / 2 / 4096) * 4096}`, `Int64 ${size - (1 << 20)}`]);
});

test('marker recovery saves originals before writing and restores them after a pre-command refusal', { skip: process.platform !== 'win32' }, async () => {
  const { execFileSync } = await import('node:child_process');
  const { mkdtempSync, rmSync, readFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const dir = mkdtempSync(join(tmpdir(), 'flash-eraser-marker-fixture-'));
  const file = join(dir, 'saved.json');
  try {
    const script = `Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
public static class FlashEraserVerify {
  static Dictionary<long,byte[]> blocks = new Dictionary<long,byte[]>();
  public static byte[] Read(int disk, long off, int n) { if (!blocks.ContainsKey(off)) { var b = new byte[n]; for (int i = 0; i < n; i++) b[i] = (byte)(off / 1048576); blocks[off] = b; } return (byte[])blocks[off].Clone(); }
  public static void Write(int disk, long off, byte[] b) { blocks[off] = (byte[])b.Clone(); }
  public static object Held = null; public static void Hold(int disk) { } public static void Release() { }
  public static byte[] Marker(string nonce, long off) { var b = new byte[4096]; for (int i = 0; i < b.Length; i++) b[i] = 254; return b; }
  public static int Fill(byte[] b, byte v) { int n = 0; foreach (byte x in b) if (x != v) n++; return n; }
  public static bool Same(byte[] a, byte[] b) { return System.Linq.Enumerable.SequenceEqual(a, b); }
}
'@
$ErrorActionPreference = 'Stop'; $size = [long]16MB; $want = 'fixture'; $o = [ordered]@{ steps = @(); markersWritten = $false; markersRestored = $false }
${markPs(1, N, file)}
${restoreMarkersPs(1, N, '$null = $o')}
if (-not $o.markersWritten -or -not $o.markersRestored) { throw 'recovery did not finish' }
foreach ($entry in $originals) { if (-not [FlashEraserVerify]::Same([FlashEraserVerify]::Read(1, $entry.offset, 4096), [Convert]::FromBase64String($entry.data))) { throw 'restored bytes differ' } }
'ok'`;
    assert.equal(execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8', timeout: 30000, env: { ...process.env, TEMP: dir, TMP: dir } }).trim(), 'ok');
    const saved = JSON.parse(readFileSync(file, 'utf8'));
    assert.equal(saved.serial, 'fixture'); assert.equal(saved.blocks.length, 3);
    assert.deepEqual(saved.blocks.map((b) => Buffer.from(b.data, 'base64')[0]), [1, 8, 15]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('refusal and unknown command paths retain recovery information and never restore on unknown', () => {
  const sanitize = windowsEraseScript(3, 'sanitize-overwrite', ids);
  for (const s of [sanitize]) {
    assert.ok(s.indexOf('[IO.FileMode]::CreateNew') < s.indexOf('[FlashEraserVerify]::Write('));
    // The NVMe/SCSI/reinitialize script also refuses the restore after an identity change (win-erase.js sendGuardPs).
    assert.match(s, /\$mayRestore = \(\$o\.commandState -in @\('not-sent', 'refused'\)\) -and -not \$o\.identityChanged/);
    assert.match(s, /if \(\$offline -and \$mayRestore -and \$o\.markersWritten\)/);
    assert.match(s, /\$o\.commandState = 'unknown'/);
    assert.match(s, /original block read-back failed/);
    assert.match(s, /\$o = \[ordered\]@\{[^\n]*commandState = 'not-sent'/);
  }
  assert.match(sanitize, /Sanitize command state unknown: Win32 error/);
  assert.ok(!sanitize.includes('FlashEraserScsi'), 'no SCSI command in the NVMe route');
});

test('overwrite refusal reports restored marker blocks', () => {
  const r = summarizeSanitize({ disk: 5, sent: false, commandState: 'refused', markersWritten: true, markersRestored: true, error: 'refused' });
  assert.match(r.result, /Three 4 KiB test blocks were written, then written back and read back/);
});

test('an unknown Sanitize state reports the saved blocks and the status command', () => {
  const r = summarizeSanitize({ disk: 5, sent: null, commandState: 'unknown', markersWritten: true, savedBlocks: 'saved.json', error: 'log read failed' });
  assert.match(r.result, /state UNKNOWN/); assert.match(r.result, /saved\.json/); assert.match(r.result, /--disk 5 --status/);
  assert.equal(outcome(r), 'fail');
});

test('a lost helper result stays unknown; markersWritten is true when the saved-blocks file exists, false when it does not', async () => {
  const execute = async () => { throw new Error('helper exited'); };
  const backupId = '12345678-1234-1234-1234-123456789abc';
  const jobs = tempJobs();
  try {
    for (const written of [false, true]) {
      if (written) writeFileSync(join(jobs.dir, `${backupId}.markers.json`), '{}');
      const s = await runWindowsErase(3, 'sanitize-block', ids, { dryRun: false, execute, backupId, jobsDir: jobs.dir, scriptOpts: testScriptOpts(jobs.dir), manifestOpts: tolerantOpts(jobs.dir) });
      const p = await runWindowsFormat(3, 'win-format-user-data', ids, { dryRun: false, execute, backupId, jobsDir: jobs.dir, scriptOpts: testScriptOpts(jobs.dir), manifestOpts: tolerantOpts(jobs.dir) });
      for (const r of [s, p]) {
        assert.equal(r.commandState, 'unknown'); assert.equal(r.sent, null); assert.equal(r.markersWritten, written);
        assert.match(r.savedBlocks, /12345678-1234-1234-1234-123456789abc\.markers\.json$/);
        assert.match(r.result, /state UNKNOWN: the helper did not return a result \(helper exited\)/); assert.equal(outcome(r), 'fail');
        assert.match(r.result, written ? /Saved originals of the three 4 KiB test blocks/ : /no test block was written/);
      }
    }
  } finally { jobs.done(); }
});

test('withVerify wording: data samples, a pattern a crypto erase need not leave, and surviving data', () => {
  const v = { passed: true, expect: 'zeros', samples: 67, markersLeft: 0, signatures: [], samplesOff: 0, patternOff: 0, dataSamples: 64, dataSurvived: 0 };
  assert.match(withVerify({ ok: true, verify: v }).verified, /67 sampled blocks read as zeros, old data gone from all 64 sampled blocks that held data/);
  assert.match(withVerify({ ok: true, verify: { ...v, patternOff: 60 } }).verified, /60 do not read as zeros, which a crypto erase allows/);
  const f = withVerify({ ok: true, verify: { ...v, passed: false, dataSurvived: 5 } });
  assert.equal(f.ok, false); assert.equal(f.mismatches, 5); assert.match(f.error, /old data still readable in 5 of 64 data samples/);
});
