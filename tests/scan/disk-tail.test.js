// A disk whose size is no multiple of 4096 bytes: its last, shorter block is written, read and compared like the others.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, open, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { CSHARP } from '../../src/windows/win-overwrite.js';
import { SCAN_CSHARP, runScan, scanScript, summarizeScan } from '../../src/scan/media-scan.js';
import { patternAt } from '../../src/linux/linux-overwrite.js';
import { runLinuxScan } from '../../src/linux/linux-scan.js';
import { runPowerShell } from '../kits/ps-fixture.js';

const TAIL = 1536, WHOLE = 5 << 20, SIZE = WHOLE + TAIL, SEED = 0x1234_5678_9abc_def1n, win = { skip: process.platform === 'win32' ? false : 'win32 only' };
const withDir = async (f) => { const dir = await mkdtemp(path.join(tmpdir(), 'fe-tail-')); try { return await f(dir); } finally { await rm(dir, { recursive: true, force: true }); } };
const spoil = async (file, at) => { const fh = await open(file, 'r+'); try { await fh.write(Buffer.from([0x5a]), 0, 1, at); } finally { await fh.close(); } };
const image = () => Buffer.concat([patternAt(SEED, 0, WHOLE), patternAt(SEED, WHOLE, 4096).subarray(0, TAIL)]);

test('Windows overwrite and scan: the tail is written, read back and compared, also from a start that is not on a 4 KiB step', win, () => withDir(async (dir) => {
  const good = path.join(dir, 'good.img'), bad = path.join(dir, 'bad.img'), zero = path.join(dir, 'zero.img');
  for (const f of [good, bad]) await writeFile(f, Buffer.alloc(SIZE, 7));
  await writeFile(zero, Buffer.concat([Buffer.alloc(SIZE - 1), Buffer.from([1])]));
  const scan = (img, expect) => `$r = [FlashEraserScan]::Scan('${img}', 0, ${SIZE}, 4194304, 512, [long]1073741824, $true, ${expect}, [byte[]]@(0), $seed, 64, 2, 0, $false)
"scan $($r.BytesRead) $($r.MismatchBlocks) $($r.FirstMismatches -join ',') $($r.ZeroBlocks + $r.FfBlocks + $r.DataBlocks) $($r.Error)"`;
  const out = runPowerShell(`$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
${CSHARP}
'@
Add-Type -ReferencedAssemblies System.Core -TypeDefinition @'
${SCAN_CSHARP}
'@
$t = [FlashEraserOverwrite]; $seed = [UInt64]::Parse('${SEED}')
foreach ($img in '${good}', '${bad}') { $t::PathOverride = $img; $t::WriteAll(1, ${SIZE}, $seed); "wrote $($t::Written)" }
$h = [IO.File]::Open('${bad}', 'Open', 'ReadWrite'); $h.Position = ${SIZE - 8}; $h.WriteByte(90); $h.Close()
foreach ($img in '${good}', '${bad}') { $t::PathOverride = $img; "verify $($t::Verify(1, 0, ${SIZE}, $seed)) $($t::Verify(1, ${SIZE} - 1MB, 1MB, $seed))" }
${scan(good, 4)}
${scan(bad, 4)}
${scan(zero, 1)}`, { timeout: 120000 }).trim().split(/\r?\n/).map((l) => l.trim());
  const blocks = WHOLE / 4096 + 1;
  assert.deepEqual(out, [`wrote ${SIZE}`, `wrote ${SIZE}`, 'verify -1 -1', `verify ${SIZE - 8} ${SIZE - 8}`, `scan ${SIZE} 0  ${blocks}`, `scan ${SIZE} 1 ${WHOLE} ${blocks}`, `scan ${SIZE} 1 ${WHOLE} ${blocks}`]);
}));

test('Linux scan reader: the tail is compared, and bytes after it are not', () => withDir(async (dir) => {
  const file = path.join(dir, 'disk.img');
  const read = async (expect) => {
    const counter = new SharedArrayBuffer(8), stop = new SharedArrayBuffer(4), sums = { n: 0, blocks: 0, mm: 0, list: [] };
    const w = new Worker(new URL('../../src/linux/linux-scan.js', import.meta.url), { workerData: { flashEraserScan: true, path: file, offset: 0, length: SIZE, chunk: 1 << 20, sector: 512, cells: 16, expect, pattern: null, seed: SEED, hash: false, reread: false, counter, stop, count: 6, indices: null, noBisect: false } });
    await new Promise((resolve, reject) => { w.on('error', reject); w.on('exit', resolve); w.on('message', (m) => { if (m.failure) return reject(new Error(m.failure)); sums.n += m.n; sums.blocks += m.zc + m.fc + m.dc; sums.mm += m.mm; sums.list.push(...m.mmList); return null; }); });
    return sums;
  };
  await writeFile(file, image());
  assert.deepEqual(await read(4), { n: SIZE, blocks: 1281, mm: 0, list: [] });
  await spoil(file, SIZE - 8);
  assert.deepEqual(await read(4), { n: SIZE, blocks: 1281, mm: 1, list: [WHOLE] });
  await writeFile(file, Buffer.alloc(SIZE));
  assert.deepEqual(await read(1), { n: SIZE, blocks: 1281, mm: 0, list: [] });
  await spoil(file, SIZE - 8);
  assert.deepEqual(await read(1), { n: SIZE, blocks: 1281, mm: 1, list: [WHOLE] });
}));

test('bytes a scan leaves out are named: never "all sectors read", never passed', async () => {
  const s = scanScript({ disk: 1 }, {});
  assert.doesNotMatch(s, /\$len % 4096/); assert.match(s, /\$o\.LeftOut = \$len % \$sector/);
  const raw = { ok: true, expect: 'none', length: WHOLE, BytesRead: WHOLE, Seconds: 1, ZeroBlocks: 1, UnreadableSectors: 0, MismatchBlocks: 0, Buckets: [1, 0, 0, 0, 0, 0] };
  assert.equal(summarizeScan({ ...raw, LeftOut: 0 }).ok, true);
  const left = summarizeScan({ ...raw, LeftOut: TAIL });
  assert.equal(left.ok, false); assert.match(left.result, /^partly checked: the last 1536 bytes/); assert.doesNotMatch(left.result, /all sectors/);
  assert.match(summarizeScan({ ...raw, LeftOut: TAIL, UnreadableSectors: 2 }).result, /^unreadable sectors/);
  await withDir(async (dir) => {
    const file = path.join(dir, 'odd.img');
    await writeFile(file, Buffer.alloc(SIZE));
    // Image files are read in whole 4 KiB blocks only.
    const linux = await runLinuxScan(file, { hash: false, threads: 1 });
    assert.equal(linux.LeftOut, TAIL); assert.equal(summarizeScan(linux).ok, false);
    if (process.platform === 'win32') { const r = await runScan({ file }, { hash: false, threads: 1 }); assert.equal(r.ok, false); assert.match(r.result, /last 1536 bytes/); }
  });
});
