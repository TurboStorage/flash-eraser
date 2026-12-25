import { listenSafe } from '../../src/server/listen-safe.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { scanScript, summarizeScan, compareScans, runScan } from '../../src/scan/media-scan.js';
import { parseArgs } from '../../tools/scan-win.mjs';
import { patternBlock } from '../../src/windows/win-overwrite.js';

test('scan script: read only, validated inputs, expected-content codes', () => {
  const s = scanScript({ disk: 1 }, { expect: 'pattern', pattern: [0xaa, 0x55] });
  assert.match(s, /0x80000000u/); assert.doesNotMatch(s, /WriteFile|0xC0000000|SetOffline|LockAll/);
  assert.match(s, /\[FlashEraserScan\]::Scan\(\$path, 0, \$len, 4194304, \$sector, \[long\]1073741824, \$true, 3,/);
  assert.throws(() => scanScript({ disk: 1, file: 'C:\\x' }), /target/); assert.throws(() => scanScript({ disk: 1 }, { offset: 100 }), /offset/);
  assert.throws(() => scanScript({ disk: 1 }, { expect: 'pattern', pattern: [] }), /pattern/); assert.throws(() => scanScript({ disk: 1 }, { expect: 'seed' }), /seed/);
  assert.throws(() => scanScript({ file: 'rel\\path' }), /file/);
  assert.deepEqual(parseArgs(['--disk', '1', '--expect', 'pattern:ff00']).pattern, [0xff, 0x00]);
  assert.equal(parseArgs(['--disk', '1', '--expect', 'seed:42']).seed, 42n);
  assert.throws(() => parseArgs(['--expect', 'zeros']), /--disk/); assert.throws(() => parseArgs(['--disk', '1', '--expect', 'junk']), /--expect/);
});

test('summary and comparison', () => {
  const r = { ok: true, expect: 'zeros', length: 2e9, BytesRead: 2e9, Seconds: 2, ZeroBlocks: 90, FfBlocks: 0, DataBlocks: 10, MismatchBlocks: 10, UnreadableSectors: 0, Buckets: [5, 0, 0, 0, 1, 0], BadSectors: [], FirstMismatches: [4096], Sha256: 'ab', RegionHashes: ['a', 'b'] };
  const s = summarizeScan(r);
  assert.equal(s.ok, false); assert.match(s.result, /content check failed: 10 block\(s\) do not hold the expected zeros/); assert.equal(s.content.zeroPercent, 90); assert.match(s.result, /1000 MB\/s/);
  assert.match(summarizeScan({ ...r, expect: 'none' }).result, /1 slow chunk/);
  assert.match(summarizeScan({ ...r, UnreadableSectors: 3 }).result, /unreadable sectors found/);
  assert.equal(summarizeScan({ ok: false, error: 'Access is denied' }).result, 'scan not completed: Access is denied');
  const a = { offset: 0, length: 3 * 2 ** 30, Sha256: 'x', RegionHashes: ['1', '2', '3'] };
  assert.deepEqual(compareScans(a, { ...a, Sha256: 'y', RegionHashes: ['1', '9', '3'] }).changed, [{ region: 1, from: 2 ** 30, to: 2 * 2 ** 30 }]);
  assert.equal(compareScans(a, { ...a }).identical, true); assert.equal(compareScans(a, { ...a, length: 1 }).comparable, false);
});

test('scan of an image file: content classes, hashes, expected content, overwrite stream, changed region', { skip: process.platform !== 'win32' }, async () => {
  const dir = await mkdtemp(join(tmpdir(), 'fe-scan-')), f = join(dir, 'img.bin'), M = 1 << 20;
  try {
    const seed = 0x1234n, ow = Buffer.concat(Array.from({ length: 1024 }, (_, i) => patternBlock(seed, 1024 + i))); // blocks 1024-2047 = the 4-8 MiB span
    const img = Buffer.concat([Buffer.alloc(4 * M, 0), ow, Buffer.alloc(4 * M, 0xff), randomBytes(4 * M)]);
    await writeFile(f, img);
    const g = 4 / 1024; // 4 MiB regions
    const a = await runScan({ file: f }, { regionGiB: g });
    // Fingerprint: SHA-256 per 4 MiB chunk, region = SHA-256 of its chunk hashes, top = SHA-256 of the region hashes.
    const sha = (b) => createHash('sha256').update(b).digest(), chunks = [0, 1, 2, 3].map((i) => sha(img.subarray(i * 4 * M, (i + 1) * 4 * M)));
    const regions = chunks.map((h) => sha(h));
    assert.deepEqual(a.raw.RegionHashes, regions.map((r) => r.toString('hex'))); assert.equal(a.raw.Sha256, sha(Buffer.concat(regions)).toString('hex'));
    assert.equal(a.raw.fingerprintScheme, 'sha256-chunk-region-top');
    assert.deepEqual(a.content, { zeroPercent: 25, ffPercent: 25, dataPercent: 50 }); assert.equal(a.unreadableSectors, 0);
    assert.equal((await runScan({ file: f }, { length: 4 * M, expect: 'zeros', hash: false })).ok, true);
    const allZero = await runScan({ file: f }, { expect: 'zeros', hash: false });
    assert.equal(allZero.mismatchBlocks, 3072); assert.equal(allZero.firstMismatches[0], 4 * M);
    assert.equal((await runScan({ file: f }, { offset: 4 * M, length: 4 * M, expect: 'seed', seed, hash: false })).ok, true, 'overwrite stream verified by position');
    assert.equal((await runScan({ file: f }, { offset: 4 * M, length: 4 * M, expect: 'seed', seed: seed + 1n, hash: false })).mismatchBlocks, 1024);
    assert.equal((await runScan({ file: f }, { offset: 8 * M, length: 4 * M, expect: 'pattern', pattern: [0xff], hash: false })).ok, true);
    img[13 * M] ^= 1; await writeFile(f, img);
    const b = await runScan({ file: f }, { regionGiB: g });
    assert.deepEqual(compareScans(a.raw, b.raw, { regionGiB: g }).changed.map((x) => x.region), [3]);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('map cells: every cell is filled when chunks are larger than cells; content lands in the right cell', { skip: process.platform !== 'win32' }, async () => {
  const dir = await mkdtemp(join(tmpdir(), 'fe-scan-')), f = join(dir, 'img.bin'), M = 1 << 20;
  try {
    await writeFile(f, Buffer.concat([Buffer.alloc(8 * M, 0), Buffer.alloc(8 * M, 0xff)]));
    const r = (await runScan({ file: f }, { hash: false, cells: 64, chunkMiB: 4 })).raw;
    assert.equal(r.CellLatency.length, 64); assert.ok(r.CellLatency.every((v) => v >= 0), 'no cell left unread');
    assert.ok(r.CellContent.slice(0, 32).every((v) => v === 1) && r.CellContent.slice(32).every((v) => v === 2), 'zeros in the first half, FF in the second');
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('server scan routes: header-gated, one at a time, options validated, status and report', async () => {
  const { createServer } = await import('../../src/server/server.js');
  const dev = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', serial: 'S1', model: 'M', size: 8 * 2 ** 20, bus: 'NVMe', reportedUniqueId: 'U' };
  let release, calls = [];
  const gate = new Promise((r) => { release = r; });
  const scanRunner = async (a) => { calls.push(a); await gate; return { ok: true, offset: 0, length: dev.size, BytesRead: dev.size, Seconds: 1, ZeroBlocks: 2048, FfBlocks: 0, DataBlocks: 0, MismatchBlocks: 0, UnreadableSectors: 0, Buckets: [2, 0, 0, 0, 0, 0], CellLatency: [10, 12], CellBad: [0, 0], CellMismatch: [0, 0], CellContent: [1, 1], Throughput: [[0, 8]], RegionHashes: ['aa'], Sha256: 'aa', BadSectors: [], FirstMismatches: [], Slowest: [[0, 1.2]], expect: 'zeros' }; };
  const server = createServer({ discoverDevices: async () => [dev], platform: 'win32', scanRunner, scanDir: tmpdir() });
  await listenSafe(server);
  const b = `http://127.0.0.1:${server.address().port}`, H = { 'X-Flash-Eraser-Request': 'scan', 'Content-Type': 'application/json' };
  try {
    const inv = await (await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    const post = (body, headers = H) => fetch(`${b}/api/scan`, { method: 'POST', headers, body: JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1', ...body }) });
    assert.equal((await post({}, { 'Content-Type': 'application/json' })).status, 403, 'header required');
    assert.equal((await post({ expect: 'pattern', pattern: 'zz' })).status, 400);
    assert.equal((await post({ expect: 'seed', seed: '99999999999999999999999' })).status, 400);
    const r = await post({ expect: 'zeros' }); assert.equal(r.status, 202); const { id } = await r.json();
    assert.equal((await post({})).status, 409, 'one scan at a time');
    assert.deepEqual(calls[0].opts, { mode: 'fingerprint', expect: 'zeros', hash: true, threads: 8, samples: 0, reread: false, chunkMiB: 4 });
    assert.equal((await post({ mode: 'verify', expect: 'none' })).status, 409, 'busy first');
    assert.equal((await (await fetch(`${b}/api/scan/modes`, { headers: H })).json()).modes.length, 5); assert.equal(calls[0].disk, 1);
    const st = await (await fetch(`${b}/api/scan?id=${id}`, { headers: H })).json(); assert.equal(st.state, 'waiting');
    assert.equal((await fetch(`${b}/api/scan/stop?id=${id}`, { method: 'POST', headers: H })).status, 200);
    release(); await new Promise((res) => setTimeout(res, 20));
    const done = await (await fetch(`${b}/api/scan?id=${id}`, { headers: H })).json();
    assert.equal(done.state, 'done'); assert.equal(done.live.lat.length, 2); assert.equal(done.live.zero, 2048); assert.match(done.result.result, /all sectors read/); assert.equal(done.regionHashes[0], 'aa');
    const rep = await fetch(`${b}/api/scan/report?id=${id}`, { headers: H }); assert.match(rep.headers.get('content-disposition'), /flash-eraser-scan\.json/); assert.equal((await rep.json()).raw.Sha256, 'aa');
    assert.equal((await fetch(`${b}/api/scan?id=nope`, { headers: H })).status, 404);
  } finally { server.close(); }
});

test('modes: quick samples the span without a fingerprint; precise reads one at a time; mode table complete', async () => {
  const { MODES, getMode } = await import('../../src/scan/media-scan.js');
  assert.deepEqual(MODES.map((m) => m.id), ['quick', 'full', 'fingerprint', 'verify', 'precise']);
  for (const m of MODES) { assert.ok(m.pros.length >= 2 && m.cons.length >= 1 && m.summary, m.id); assert.ok(Number.isInteger(m.threads)); }
  assert.equal(getMode('precise').threads, 1); assert.equal(getMode('precise').reread, true); assert.equal(getMode('verify').expect, 'zeros'); assert.equal(getMode('nope'), null);
  assert.match(scanScript({ disk: 1 }, { threads: 1, samples: 0, reread: true }), /2048, 1, 0, \$true\)/);
  assert.throws(() => scanScript({ disk: 1 }, { threads: 0 }), /threads/);
  if (process.platform !== 'win32') return;
  const dir = await mkdtemp(join(tmpdir(), 'fe-scan-')), f = join(dir, 'img.bin'), M = 1 << 20;
  try {
    await writeFile(f, Buffer.concat([Buffer.alloc(32 * M, 0), randomBytes(32 * M)]));
    const q = await runScan({ file: f }, { threads: 4, samples: 4, hash: true, cells: 64 });
    assert.equal(q.raw.Sampled, true); assert.equal(q.raw.ChunksRead, 4); assert.equal(q.raw.BytesRead, 16 * M); assert.equal(q.raw.Sha256, null, 'no fingerprint for a sample');
    assert.equal(q.raw.CellLatency.filter((v) => v >= 0).length, 16, 'only the sampled cells are read (4 chunks x 4 cells each)'); assert.match(q.result, /sampled: 4/);
    const pr = await runScan({ file: f }, { threads: 1, reread: true, hash: false, cells: 64 });
    assert.equal(pr.raw.Threads, 1); assert.equal(pr.raw.ChunksRead, 16); assert.equal(pr.raw.BytesRead, 64 * M); assert.deepEqual(pr.content, { zeroPercent: 50, ffPercent: 0, dataPercent: 50 });
    const par = await runScan({ file: f }, { threads: 8, hash: true, cells: 64 }), one = await runScan({ file: f }, { threads: 1, hash: true, cells: 64 });
    assert.equal(par.raw.Sha256, one.raw.Sha256, 'same fingerprint whatever the thread count');
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('cross-system: an image written with the Linux overwrite stream passes the Windows scanner seed check', { skip: process.platform !== 'win32' }, async () => {
  const { patternAt } = await import('../../src/linux/linux-overwrite.js');
  const dir = await mkdtemp(join(tmpdir(), 'fe-xsys-')), f = join(dir, 'ow.img'), M = 1 << 20;
  try {
    await writeFile(f, patternAt(0xfeedfacecafebeefn, 0, 16 * M));
    const ok = await runScan({ file: f }, { expect: 'seed', seed: 0xfeedfacecafebeefn, hash: false });
    assert.equal(ok.mismatchBlocks, 0); assert.equal(ok.ok, true);
    assert.equal((await runScan({ file: f }, { expect: 'seed', seed: 1n, hash: false })).mismatchBlocks, 4096);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('a progress file that is a second name of another file is not shown', async () => {
  const { createServer } = await import('../../src/server/server.js');
  const { mkdtemp, writeFile, link, rm } = await import('node:fs/promises');
  const { join } = await import('node:path');
  const dir = await mkdtemp(join(tmpdir(), 'fe-scanlink-'));
  const dev = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', serial: 'S1', model: 'M', size: 8 * 2 ** 20, bus: 'NVMe', reportedUniqueId: 'U' };
  let release;
  const gate = new Promise((r) => { release = r; });
  const server = createServer({ discoverDevices: async () => [dev], platform: 'win32', scanRunner: async () => { await gate; return { ok: false, error: 'done' }; }, scanDir: dir });
  await listenSafe(server);
  const b = `http://127.0.0.1:${server.address().port}`, H = { 'X-Flash-Eraser-Request': 'scan', 'Content-Type': 'application/json' };
  try {
    const inv = await (await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    const { id } = await (await fetch(`${b}/api/scan`, { method: 'POST', headers: H, body: JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1' }) })).json();
    await writeFile(join(dir, 'secret.json'), JSON.stringify({ hidden: 'text' }));
    await link(join(dir, 'secret.json'), join(dir, `flash-eraser-scan-${id}.progress.json`));
    const st = await (await fetch(`${b}/api/scan?id=${id}`, { headers: H })).json();
    assert.equal(st.live, null);
  } finally { release(); server.close(); await rm(dir, { recursive: true, force: true }); }
});
