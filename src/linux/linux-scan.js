// Linux media scan (read only): the same engine design and result format as the Windows scanner in
// media-scan.js, in Node worker threads. Each worker reads chunks claimed from a shared counter,
// times each read, bisects failed chunks to sectors, classes every 4 KiB block (zeros / 0xFF / data),
// checks expected content (zeros, ones, byte pattern) and hashes the chunk. The main thread merges the
// results into map cells, throughput samples and the region / top fingerprint. Reads go through the
// page cache (no O_DIRECT from Node), so a scan of a whole disk is not distorted by caching but latency
// of single reads is less exact than on Windows. Block devices need root.

import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { openSync, readSync, closeSync, statSync, readFileSync, writeFileSync, renameSync, existsSync } from 'node:fs';
import { holdDir } from '../server/app-data.js';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fillStream } from '../erase/overwrite-stream.js';
import { spawnNativeProbe } from '../drives/native-probe.js';

const DISK_RE = /^\/dev\/(sd[a-z]+|nvme\d+n\d+|mmcblk\d+|vd[a-z]+|xvd[a-z]+|loop\d+)$/;

export function targetInfo(target) {
  if (DISK_RE.test(target)) {
    const name = target.slice(5), sys = `/sys/class/block/${name}`;
    const sectors = Number(readFileSync(`${sys}/size`, 'utf8').trim());
    let sector = 512; try { sector = Number(readFileSync(`/sys/block/${name}/queue/logical_block_size`, 'utf8').trim()) || 512; } catch { /* default */ }
    return { device: true, size: sectors * 512, sector };
  }
  const st = statSync(target); if (!st.isFile()) throw new RangeError('target: a whole-disk device or an image file');
  return { device: false, size: st.size - (st.size % 4096), sector: 4096, leftOut: st.size % 4096 };
}

if (!isMainThread && workerData?.flashEraserScan) {
  const w = workerData, next = new BigInt64Array(w.counter), stop = new Int32Array(w.stop);
  const fd = openSync(w.path, 'r'), buf = Buffer.alloc(w.chunk), words = new BigUint64Array(buf.buffer, buf.byteOffset, w.chunk / 8);
  const u32 = new Uint32Array(buf.buffer, buf.byteOffset, w.chunk / 4), expected = new Uint32Array(1024);
  const ONES = 0xffffffffffffffffn, cellOf = (rel) => Math.min(w.cells - 1, Math.floor((rel * w.cells) / w.length));
  const read = (pos, n, into = buf, off = 0) => { let got = 0; while (got < n) { const r = readSync(fd, into, off + got, n - got, pos + got); if (r <= 0) throw new Error('short read'); got += r; } };
  try {
    for (;;) {
      if (Atomics.load(stop, 0)) break;
      const k = Number(Atomics.add(next, 0, 1n)); if (k >= w.count) break;
      const ci = w.indices ? w.indices[k] : k, rel = ci * w.chunk, n = Math.min(w.chunk, w.length - rel), at = w.offset + rel;
      const t0 = process.hrtime.bigint(); let ok = true;
      try { read(at, n); } catch { ok = false; }
      const ms = Number(process.hrtime.bigint() - t0) / 1e6, badList = [];
      if (!ok && w.noBisect) { buf.fill(0, 0, n); badList.push(-1 - at); } // whole chunk unreadable (bounded error mode)
      else if (!ok) for (let s = 0; s < n; s += w.sector) { try { read(at + s, w.sector, buf, s); } catch { try { read(at + s, w.sector, buf, s); } catch { buf.fill(0, s, s + w.sector); badList.push((at + s) / w.sector); } } }
      let r1 = -1, r2 = -1;
      if (w.reread && ok && ms > 150) { const tmp = Buffer.alloc(n); let a = process.hrtime.bigint(); try { read(at, n, tmp); } catch { /* counted once */ } r1 = Number(process.hrtime.bigint() - a) / 1e6; a = process.hrtime.bigint(); try { read(at, n, tmp); } catch { /* counted once */ } r2 = Number(process.hrtime.bigint() - a) / 1e6; }
      let zc = 0, fc = 0, dc = 0, mm = 0; const mmList = [], cellBits = new Map(), cellMm = new Map();
      for (let blk = 0; blk < n / 4096; blk++) {
        // The last block of a disk whose size is no multiple of 4096 is shorter.
        const bl = Math.min(4096, n - blk * 4096), bw = bl / 8;
        let z = true, f = true; const w0 = blk * 512, bc = cellOf(rel + blk * 4096);
        for (let q = 0; q < bw && (z || f); q++) { const v = words[w0 + q]; if (v !== 0n) z = false; if (v !== ONES) f = false; }
        if (z) zc++; else if (f) fc++; else dc++;
        cellBits.set(bc, (cellBits.get(bc) ?? 0) | (z ? 1 : f ? 2 : 4));
        if (!w.expect) continue;
        let match;
        if (w.expect === 1) match = z; else if (w.expect === 2) match = f;
        else if (w.expect === 3) { match = true; const bo = at + blk * 4096, pl = w.pattern.length; for (let q = 0; q < bl; q++) if (buf[blk * 4096 + q] !== w.pattern[(bo + q) % pl]) { match = false; break; } }
        else { match = true; fillStream(w.seed, at / 4096 + blk, expected); for (let q = 0; q < bl / 4; q++) if (u32[blk * 1024 + q] !== expected[q]) { match = false; break; } }
        if (!match) { mm++; if (mmList.length < 50) mmList.push(at + blk * 4096); cellMm.set(bc, (cellMm.get(bc) ?? 0) + 1); }
      }
      const hash = w.hash ? createHash('sha256').update(buf.subarray(0, n)).digest() : null;
      parentPort.postMessage({ ci, rel, at, n, ms, zc, fc, dc, mm, mmList, badList, cellBits: [...cellBits], cellMm: [...cellMm], hash, r1, r2 });
    }
  } catch (e) { parentPort.postMessage({ failure: e.message }); }
  finally { closeSync(fd); }
}

// The temp file is always created new (O_EXCL: a planted file or link makes the write fail).
// Written through the held folder: a folder swapped meanwhile gets nothing.
const atomicWrite = (file, text) => {
  const folder = holdDir(path.dirname(file));
  try {
    const to = folder.at(path.basename(file)), tmp = `${to}.${process.pid}.${Date.now()}.tmp`;
    writeFileSync(tmp, text, { flag: 'wx', mode: 0o600 });
    renameSync(tmp, to);
  } finally { folder.close(); }
};

export function buildScanDirectArgs(target, { offset = 0, length = null, chunkMiB = 4, threads = 8, samples = 0, reread = false, hash = true, expect = 'none', pattern = null, seed = null, noBisect = false, maxBadChunks = 0, timeBudgetSeconds = 0, useIoUring = false } = {}) {
  const args = ['--path', target, '--offset', String(offset), '--chunk-mib', String(chunkMiB), '--threads', String(threads), '--samples', String(samples), '--max-bad-chunks', String(maxBadChunks), '--time-budget-seconds', String(timeBudgetSeconds)];
  if (length != null) args.push('--length', String(length));
  if (reread) args.push('--reread');
  if (!hash) args.push('--no-hash');
  if (noBisect) args.push('--no-bisect');
  if (useIoUring) args.push('--io-uring');
  if (expect === 'pattern' && pattern) args.push('--expect', 'pattern', Buffer.from(pattern).toString('hex'));
  else if (expect === 'seed' && seed != null) args.push('--expect', 'seed', seed.toString());
  else args.push('--expect', expect);
  return args;
}

// A progress file that cannot be written (its folder replaced, the disk full) never ends the scan or the process: it is
// said once, in the scan's result.
function report(res, progressPath, onProgress, value) {
  try { if (progressPath) atomicWrite(progressPath, JSON.stringify(value)); } catch (e) { res.ProgressError ??= `The progress of this scan could not be written (${e.code ?? e.message}); the scan went on.`; }
  try { onProgress?.(value); } catch (e) { res.ProgressError ??= `The progress of this scan could not be shown (${e.code ?? e.message}); the scan went on.`; }
}

export function runLinuxScanDirect(child, info, { offset = 0, length = null, chunkMiB = 4, regionGiB = 1, hash = true, expect = 'none', cells = 2048, threads = 8, samples = 0, progressPath = null, stopPath = null, shouldStop = null, onProgress = null } = {}) {
  const chunk = chunkMiB * 1048576, regionSize = Math.round(regionGiB * 1073741824);
  const len = (length ?? info.size - offset) - ((length ?? info.size - offset) % info.sector);
  const nChunks = Math.ceil(len / chunk), count = samples > 0 && samples < nChunks ? samples : nChunks, sampled = samples > 0 && samples < nChunks;
  if (sampled) hash = false;
  const res = { ok: false, target: info.device ? `device ${info.path || ''}`.trim() : 'file', expect, readOnly: true, directIo: true, size: info.size, sector: info.sector, offset, length: len, LeftOut: length == null ? info.leftOut ?? 0 : 0, BytesRead: 0, Seconds: 0, ZeroBlocks: 0, FfBlocks: 0, DataBlocks: 0, MismatchBlocks: 0, UnreadableSectors: 0,
    Sha256: null, Stopped: false, Sampled: sampled, Threads: threads, ChunksRead: 0, ChunksPlanned: count, PersistentSlow: 0, Rereads: [], fingerprintScheme: 'sha256-chunk-region-top', chunk,
    UnreadableChunks: 0, FirstUnreadable: -1, StopReason: null, CellLatency: new Array(cells).fill(-1), CellBad: new Array(cells).fill(0), CellMismatch: new Array(cells).fill(0), CellContent: new Array(cells).fill(0), Buckets: [0, 0, 0, 0, 0, 0], BadSectors: [], FirstMismatches: [], RegionHashes: [], Throughput: [], Slowest: [], platform: 'linux' };
  const chunkHashes = hash ? new Array(nChunks).fill(null) : null, slow = [];
  const plannedBytes = sampled ? Math.min(len, count * chunk) : len, cellOf = (rel) => Math.min(cells - 1, Math.floor((rel * cells) / len));
  const t0 = Date.now(); let lastT = t0, lastBytes = 0, lastPos = offset, failure = null, buf = '', ended = false, asked = false;
  const progress = (final) => {
    const L = { phase: final ? 'done' : 'scan', verified: res.BytesRead, of: plannedBytes, bad: res.UnreadableSectors, mismatch: res.MismatchBlocks, mbps: res.Throughput.at(-1)?.[1] ?? 0, zero: res.ZeroBlocks, ff: res.FfBlocks, data: res.DataBlocks, persistentSlow: res.PersistentSlow, buckets: res.Buckets, lat: res.CellLatency, cbad: res.CellBad, cmm: res.CellMismatch, ct: res.CellContent, tp: res.Throughput };
    report(res, progressPath, onProgress, L);
  };
  const tick = setInterval(() => {
    const now = Date.now(); res.Throughput.push([lastPos, Math.round(((res.BytesRead - lastBytes) / 1e6 / ((now - lastT) / 1000)) * 10) / 10]); lastT = now; lastBytes = res.BytesRead;
    if (((stopPath && existsSync(stopPath)) || shouldStop?.()) && !asked) { asked = res.Stopped = true; try { child.kill(); } catch { } }
    progress(false);
  }, 1000);
  return new Promise((resolve) => {
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (d) => {
      buf += d;
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx).trim(); buf = buf.slice(idx + 1);
        if (!line) continue;
        let msg; try { msg = JSON.parse(line); } catch { continue; }
        if (msg.kind === 'chunk') {
          const rel = msg.offset - offset, ms = (msg.latencyUs ?? 0) / 1000, ci = Math.floor(rel / chunk);
          res.BytesRead += msg.len; res.ChunksRead++; res.ZeroBlocks += msg.zeroBlocks; res.FfBlocks += msg.ffBlocks; res.DataBlocks += msg.dataBlocks; res.MismatchBlocks += msg.mismatchBlocks;
          if (msg.error && (!msg.badSectors || !msg.badSectors.length)) {
            res.UnreadableChunks++; res.UnreadableSectors += msg.len / info.sector; if (res.FirstUnreadable < 0 || msg.offset < res.FirstUnreadable) res.FirstUnreadable = msg.offset;
          } else if (msg.badSectors?.length) {
            res.UnreadableSectors += msg.badSectors.length;
            for (const lba of msg.badSectors) { res.CellBad[cellOf(lba * info.sector - offset)]++; res.BadSectors.push(lba); }
          }
          let b = 0; while (b < 5 && ms > [5, 20, 50, 150, 500][b]) b++; res.Buckets[b]++;
          const lat10 = Math.round(ms * 10); for (let c = cellOf(rel); c <= cellOf(rel + msg.len - 1); c++) if (lat10 > res.CellLatency[c]) res.CellLatency[c] = lat10;
          const bits = (msg.zeroBlocks ? 1 : 0) | (msg.ffBlocks ? 2 : 0) | (msg.dataBlocks ? 4 : 0);
          for (let c = cellOf(rel); c <= cellOf(rel + msg.len - 1); c++) { res.CellContent[c] |= bits; if (msg.mismatchBlocks) res.CellMismatch[c] += msg.mismatchBlocks; }
          if (msg.mismatchOffsets?.length) { res.FirstMismatches.push(...msg.mismatchOffsets); if (res.FirstMismatches.length > 50) { res.FirstMismatches.sort((a, z) => a - z); res.FirstMismatches.length = 50; } }
          if (chunkHashes && msg.sha256) chunkHashes[ci] = Buffer.from(msg.sha256, 'hex');
          slow.push([msg.offset, ms]); if (slow.length > 256) { slow.sort((a, z) => z[1] - a[1]); slow.length = 32; }
          if (msg.reread1Us != null) { const r1 = msg.reread1Us / 1000, r2 = (msg.reread2Us ?? msg.reread1Us) / 1000; res.Rereads.push([msg.offset, ms, r1, r2]); if (Math.min(r1, r2) > 150) res.PersistentSlow++; }
          if (msg.offset + msg.len > lastPos) lastPos = msg.offset + msg.len;
        } else if (msg.schemaVersion === 1) {
          ended = true;
          if (!msg.ok) failure = msg.error || 'scan-direct failed';
          else if (msg.data) {
            res.directIo = Boolean(msg.data.directIo);
            res.engine = msg.data.engine ?? null;
            res.Stopped = res.Stopped || Boolean(msg.data.stopped);
            res.StopReason = msg.data.stopReason ?? res.StopReason;
          }
        }
      }
    });
    child.on('error', (e) => { failure = failure ?? e.message; });
    // 'close', not 'exit': only then has everything the helper printed been read.
    child.on('close', () => {
      clearInterval(tick); res.Seconds = (Date.now() - t0) / 1000;
      if (!failure && !asked && !res.StopReason) {
        if (!ended) failure = 'the scan helper ended without a result';
        else if (res.Stopped || res.ChunksRead !== count) failure = `the scan helper ended early: ${res.ChunksRead} of ${count} chunks read`;
      }
      if (failure) res.error = failure;
      if (hash && !res.Stopped && !failure && chunkHashes.every(Boolean)) {
        const per = regionSize / chunk, top = createHash('sha256');
        for (let r0 = 0; r0 < nChunks; r0 += per) { const rh = createHash('sha256'); for (let ci = r0; ci < Math.min(nChunks, r0 + per); ci++) rh.update(chunkHashes[ci]); const d = rh.digest(); res.RegionHashes.push(d.toString('hex')); top.update(d); }
        res.Sha256 = top.digest('hex');
      }
      res.FirstMismatches.sort((a, b) => a - b); if (res.FirstMismatches.length > 50) res.FirstMismatches.length = 50;
      res.BadSectors.sort((a, b) => a - b); if (res.BadSectors.length > 10000) res.BadSectors.length = 10000;
      res.Slowest = slow.sort((a, b) => b[1] - a[1]).slice(0, 20).map(([o, ms]) => [o, Math.round(ms * 100) / 100]);
      res.ok = !failure; progress(true); resolve(res);
    });
  });
}

// noBisect / maxBadChunks / timeBudgetSeconds: bounded error mode for the capacity check (see the C#
// engine in media-scan.js): a failed chunk counts whole, the scan stops after maxBadChunks failed chunks
// or the time budget, and reports UnreadableChunks, FirstUnreadable and StopReason.
export async function runLinuxScan(target, opts = {}) {
  let { offset = 0, length = null, chunkMiB = 4, regionGiB = 1, hash = true, expect = 'none', pattern = null, seed = null, cells = 2048, threads = 8, samples = 0, reread = false, progressPath = null, stopPath = null, shouldStop = null, onProgress = null, noBisect = false, maxBadChunks = 0, timeBudgetSeconds = 0, useIoUring = false, nativeSpawn = spawnNativeProbe } = opts;
  const info = targetInfo(target), chunk = chunkMiB * 1048576, regionSize = Math.round(regionGiB * 1073741824);
  if (![1, 2, 4, 8, 16].includes(chunkMiB) || regionSize % chunk) throw new RangeError('chunk / region');
  const expectCode = { none: 0, zeros: 1, ones: 2, pattern: 3, seed: 4 }[expect]; if (expectCode === undefined) throw new RangeError('expect');
  if (expect === 'seed' && !(typeof seed === 'bigint' && seed >= 0n && seed < 1n << 64n)) throw new RangeError('seed');
  if (expect === 'seed' && offset % 4096) throw new RangeError('offset must be 4 KiB aligned for the stream check');
  if (process.platform === 'linux' || opts.nativeSpawn) {
    if ((stopPath && existsSync(stopPath)) || shouldStop?.()) {
      const len = (length ?? info.size - offset) - ((length ?? info.size - offset) % info.sector);
      const nChunks = Math.ceil(len / chunk), count = samples > 0 && samples < nChunks ? samples : nChunks, sampled = samples > 0 && samples < nChunks;
      return { ok: true, target: info.device ? `device ${target}` : 'file', expect, readOnly: true, directIo: true, size: info.size, sector: info.sector, offset, length: len, LeftOut: length == null ? info.leftOut ?? 0 : 0, BytesRead: 0, Seconds: 0, ZeroBlocks: 0, FfBlocks: 0, DataBlocks: 0, MismatchBlocks: 0, UnreadableSectors: 0,
        Sha256: null, Stopped: true, Sampled: sampled, Threads: threads, ChunksRead: 0, ChunksPlanned: count, PersistentSlow: 0, Rereads: [], fingerprintScheme: 'sha256-chunk-region-top', chunk,
        UnreadableChunks: 0, FirstUnreadable: -1, StopReason: null, CellLatency: new Array(cells).fill(-1), CellBad: new Array(cells).fill(0), CellMismatch: new Array(cells).fill(0), CellContent: new Array(cells).fill(0), Buckets: [0, 0, 0, 0, 0, 0], BadSectors: [], FirstMismatches: [], RegionHashes: [], Throughput: [], Slowest: [], platform: 'linux' };
    }
    const child = nativeSpawn('scan-direct', buildScanDirectArgs(target, { offset, length, chunkMiB, threads, samples, reread, hash, expect, pattern, seed, noBisect, maxBadChunks, timeBudgetSeconds, useIoUring }));
    if (child) return runLinuxScanDirect(child, { ...info, path: target }, { offset, length, chunkMiB, regionGiB, hash, expect, cells, threads, samples, progressPath, stopPath, shouldStop, onProgress });
  }
  const len = (length ?? info.size - offset) - ((length ?? info.size - offset) % info.sector);
  const nChunks = Math.ceil(len / chunk); let indices = null, count = nChunks, sampled = false;
  if (samples > 0 && samples < nChunks) { indices = Array.from({ length: samples }, (_, i) => (samples === 1 ? 0 : Math.round((i * (nChunks - 1)) / (samples - 1)))); count = samples; sampled = true; hash = false; }
  const res = { ok: false, target: info.device ? `device ${target}` : 'file', expect, readOnly: true, size: info.size, sector: info.sector, offset, length: len, LeftOut: length == null ? info.leftOut ?? 0 : 0, BytesRead: 0, Seconds: 0, ZeroBlocks: 0, FfBlocks: 0, DataBlocks: 0, MismatchBlocks: 0, UnreadableSectors: 0,
    Sha256: null, Stopped: false, Sampled: sampled, Threads: threads, ChunksRead: 0, ChunksPlanned: count, PersistentSlow: 0, Rereads: [], fingerprintScheme: 'sha256-chunk-region-top', chunk,
    UnreadableChunks: 0, FirstUnreadable: -1, StopReason: null, CellLatency: new Array(cells).fill(-1), CellBad: new Array(cells).fill(0), CellMismatch: new Array(cells).fill(0), CellContent: new Array(cells).fill(0), Buckets: [0, 0, 0, 0, 0, 0], BadSectors: [], FirstMismatches: [], RegionHashes: [], Throughput: [], Slowest: [], platform: 'linux' };
  const chunkHashes = hash ? new Array(nChunks).fill(null) : null, slow = [];
  const counter = new SharedArrayBuffer(8), stopBuf = new SharedArrayBuffer(4), stop = new Int32Array(stopBuf);
  const plannedBytes = sampled ? Math.min(len, count * chunk) : len, cellOf = (rel) => Math.min(cells - 1, Math.floor((rel * cells) / len));
  const t0 = Date.now(); let lastT = t0, lastBytes = 0, lastPos = offset, failure = null;
  const progress = (final) => {
    const L = { phase: final ? 'done' : 'scan', verified: res.BytesRead, of: plannedBytes, bad: res.UnreadableSectors, mismatch: res.MismatchBlocks, mbps: res.Throughput.at(-1)?.[1] ?? 0, zero: res.ZeroBlocks, ff: res.FfBlocks, data: res.DataBlocks, persistentSlow: res.PersistentSlow, buckets: res.Buckets, lat: res.CellLatency, cbad: res.CellBad, cmm: res.CellMismatch, ct: res.CellContent, tp: res.Throughput };
    report(res, progressPath, onProgress, L);
  };
  // A stop flag that already exists stops the scan before the first read.
  if ((stopPath && existsSync(stopPath)) || shouldStop?.()) { Atomics.store(stop, 0, 1); res.Stopped = true; }
  return new Promise((resolve) => {
    const workers = []; let alive = threads;
    const tick = setInterval(() => {
      const now = Date.now(); res.Throughput.push([lastPos, Math.round(((res.BytesRead - lastBytes) / 1e6 / ((now - lastT) / 1000)) * 10) / 10]); lastT = now; lastBytes = res.BytesRead;
      if (((stopPath && existsSync(stopPath)) || shouldStop?.()) && !Atomics.load(stop, 0)) { Atomics.store(stop, 0, 1); res.Stopped = true; }
      if (timeBudgetSeconds > 0 && (now - t0) / 1000 > timeBudgetSeconds && !Atomics.load(stop, 0)) { Atomics.store(stop, 0, 1); res.Stopped = true; res.StopReason = 'time budget reached'; }
      progress(false);
    }, 1000);
    const finish = () => {
      clearInterval(tick); res.Seconds = (Date.now() - t0) / 1000;
      if (!failure && !res.Stopped && res.ChunksRead !== count) failure = `the scan ended early: ${res.ChunksRead} of ${count} chunks read`;
      if (failure) res.error = failure;
      if (hash && !res.Stopped && !failure) {
        const per = regionSize / chunk, top = createHash('sha256');
        for (let r0 = 0; r0 < nChunks; r0 += per) { const rh = createHash('sha256'); for (let ci = r0; ci < Math.min(nChunks, r0 + per); ci++) rh.update(chunkHashes[ci]); const d = rh.digest(); res.RegionHashes.push(d.toString('hex')); top.update(d); }
        res.Sha256 = top.digest('hex');
      }
      res.FirstMismatches.sort((a, b) => a - b); res.BadSectors.sort((a, b) => a - b);
      res.Slowest = slow.sort((a, b) => b[1] - a[1]).slice(0, 20).map(([o, ms]) => [o, Math.round(ms * 100) / 100]);
      res.ok = !failure; progress(true); resolve(res);
    };
    for (let t = 0; t < threads; t++) {
      const wk = new Worker(new URL(import.meta.url), { workerData: { flashEraserScan: true, path: target, offset, length: len, chunk, sector: info.sector, cells, expect: expectCode, pattern, seed, hash, reread, counter, stop: stopBuf, count, indices, noBisect } });
      wk.on('message', (m) => {
        if (m.failure) { failure = failure ?? m.failure; Atomics.store(stop, 0, 1); return; }
        const whole = m.badList.length === 1 && m.badList[0] < 0;
        if (whole) {
          res.UnreadableChunks++; res.UnreadableSectors += m.n / info.sector; if (res.FirstUnreadable < 0 || m.at < res.FirstUnreadable) res.FirstUnreadable = m.at; m.badList = [];
          if (maxBadChunks > 0 && res.UnreadableChunks >= maxBadChunks && !Atomics.load(stop, 0)) { Atomics.store(stop, 0, 1); res.Stopped = true; res.StopReason = 'too many unreadable chunks'; }
        }
        res.BytesRead += m.n; res.ChunksRead++; res.ZeroBlocks += m.zc; res.FfBlocks += m.fc; res.DataBlocks += m.dc; res.MismatchBlocks += m.mm; res.UnreadableSectors += m.badList.length;
        let b = 0; while (b < 5 && m.ms > [5, 20, 50, 150, 500][b]) b++; res.Buckets[b]++;
        const lat10 = Math.round(m.ms * 10); for (let c = cellOf(m.rel); c <= cellOf(m.rel + m.n - 1); c++) if (lat10 > res.CellLatency[c]) res.CellLatency[c] = lat10;
        for (const [c, bits] of m.cellBits) res.CellContent[c] |= bits; for (const [c, k] of m.cellMm) res.CellMismatch[c] += k;
        for (const lba of m.badList) { res.CellBad[cellOf(lba * info.sector - offset)]++; res.BadSectors.push(lba); }
        if (res.BadSectors.length > 10000) { res.BadSectors.sort((a, z) => a - z); res.BadSectors.length = 10000; }
        if (m.mmList.length) { res.FirstMismatches.push(...m.mmList); if (res.FirstMismatches.length > 50) { res.FirstMismatches.sort((a, z) => a - z); res.FirstMismatches.length = 50; } }
        if (chunkHashes) chunkHashes[m.ci] = Buffer.from(m.hash);
        slow.push([m.at, m.ms]); if (slow.length > 256) { slow.sort((a, z) => z[1] - a[1]); slow.length = 32; }
        if (m.r1 >= 0) { res.Rereads.push([m.at, m.ms, m.r1, m.r2]); if (Math.min(m.r1, m.r2) > 150) res.PersistentSlow++; }
        if (m.at + m.n > lastPos) lastPos = m.at + m.n;
      });
      wk.on('error', (e) => { failure = failure ?? e.message; Atomics.store(stop, 0, 1); });
      wk.on('exit', () => { if (--alive === 0) finish(); });
      workers.push(wk);
    }
  });
}

export const linuxScanPaths = (dir, id) => ({ out: path.join(dir, `flash-eraser-scan-${id}.json`), progress: path.join(dir, `flash-eraser-scan-${id}.progress.json`), stop: path.join(dir, `flash-eraser-scan-${id}.stop`) });
