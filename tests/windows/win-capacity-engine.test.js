// Windows only: the real C# of the capacity check (FlashEraserOverwrite.WriteAll / SamplePlan / Classify
// and the FlashEraserScan engine in bounded mode) compiled and run on image files in a temp folder.
// No disk is opened: WriteAll and Classify use the test-only PathOverride, Scan is given the image path.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, open, rm, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { CSHARP, withCapacity } from '../../src/windows/win-overwrite.js';
import { SCAN_CSHARP } from '../../src/scan/media-scan.js';
import { patternAt } from '../../src/linux/linux-overwrite.js';
import { samplePlan, classifyBlock } from '../../src/erase/capacity-check.js';
import { sectorWrapImage } from '../kits/capacity-fixtures.js';

test('Windows C# capacity engine on image files: honest image ok, wrapped and sector-wrapped images wrapped, same sample plan and classes as JavaScript', { skip: process.platform !== 'win32' }, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'fe-wincap-')), size = 64 << 20, N = size / 4096, R = (16 << 20) / 4096, seed = 0x1234_abcd_5678_ef01n;
  try {
    const honest = path.join(dir, 'honest.img'), wrap = path.join(dir, 'wrap.img'), swrap = path.join(dir, 'swrap.img'), Rs = (16 << 20) / 512 + 3;
    await writeFile(swrap, sectorWrapImage(seed, size, Rs));
    { const fh = await open(honest, 'w+'); await fh.truncate(size); await fh.close(); }
    { const fh = await open(wrap, 'w+'), last = (m) => { let a = m; while (a + R < N) a += R; return a; };
      for (let a = 0; a < N; a += 1024) { const out = Buffer.alloc(4 << 20); for (let b = 0; b < 1024; b++) patternAt(seed, last((a + b) % R) * 4096, 4096).copy(out, b * 4096); await fh.write(out, 0, out.length, a * 4096); }
      await fh.close(); }
    const one = (img, write) => `
[FlashEraserOverwrite]::PathOverride = '${img}'
${write ? `[FlashEraserOverwrite]::WriteAll(0, ${size}, [UInt64]::Parse('${seed}'))` : ''}
[FlashEraserScan]::NoBisect = $true; [FlashEraserScan]::MaxBadChunks = 64; [FlashEraserScan]::TimeBudgetSeconds = 600
$r = [FlashEraserScan]::Scan('${img}', 0, ${size}, 4194304, 4096, [long]1073741824, $false, 4, [byte[]]@(0), [UInt64]::Parse('${seed}'), 2048, 8, 0, $false)
$offs = [FlashEraserOverwrite]::SamplePlan(${size}, $r.CellMismatch, $r.FirstMismatches.ToArray(), 16, 4096)
$out += ,([ordered]@{ length = ${size}; MismatchBlocks = $r.MismatchBlocks; FirstMismatches = @($r.FirstMismatches); CellMismatch = @($r.CellMismatch); UnreadableSectors = $r.UnreadableSectors; UnreadableChunks = $r.UnreadableChunks; FirstUnreadable = $r.FirstUnreadable; StopReason = $r.StopReason; Stopped = $r.Stopped; Seconds = $r.Seconds; BytesRead = $r.BytesRead; offs = @($offs); samples = @([FlashEraserOverwrite]::Classify(0, $offs, [UInt64]::Parse('${seed}'))) })`;
    const script = `$ErrorActionPreference='Stop'\nAdd-Type -TypeDefinition @'\n${CSHARP}\n'@\nAdd-Type -ReferencedAssemblies System.Core -TypeDefinition @'\n${SCAN_CSHARP}\n'@\n$out = @()\n${one(honest, true)}\n${one(wrap, false)}\n${one(swrap, false)}\nConvertTo-Json -InputObject $out -Compress -Depth 4`;
    const f = path.join(dir, 'run.ps1'); await writeFile(f, `﻿${script}`);
    const res = JSON.parse(execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', f], { encoding: 'utf8', maxBuffer: 64 << 20, timeout: 120000 }));
    const verdict = (c) => withCapacity({ ok: true, size, capacityScan: c, capacitySamples: c.samples }).capacity;
    const h = verdict(res[0]);
    assert.equal(h.verdict, 'ok', h.summary); assert.equal(res[0].BytesRead, size); assert.equal(res[0].UnreadableChunks, 0);
    const w = verdict(res[1]);
    assert.equal(w.verdict, 'wrapped', w.summary); assert.equal(w.realCapacityEstimate, 16 << 20);
    assert.deepEqual(res[1].offs.map(Number), samplePlan({ length: size, firstMismatches: res[1].FirstMismatches, cellMismatch: res[1].CellMismatch }), 'C# SamplePlan equals the JavaScript');
    // Wrap at a sector granularity (R = 16 MiB + 1.5 KiB): wrapped, and C# Classify agrees with JavaScript block by block.
    const sw = verdict(res[2]);
    assert.equal(sw.verdict, 'wrapped', sw.summary); assert.ok(Math.abs(sw.realCapacityEstimate - Rs * 512) < 4096, sw.summary);
    const img = await readFile(swrap);
    const js = res[2].offs.map(Number).map((o) => { const c = classifyBlock(seed, o / 4096, img.subarray(o, o + 4096)); return `${o}:${c.cls}${c.fromByte != null ? `:${c.fromByte}` : ''}`; });
    assert.deepEqual(res[2].samples, js, 'C# Classify equals the JavaScript classifyBlock');
    assert.ok(js.some((l) => /:alias:\d+$/.test(l) && Number(l.split(':')[2]) % 4096 !== 0), 'sector-offset aliases were sampled');
  } finally { await rm(dir, { recursive: true, force: true }); }
});
