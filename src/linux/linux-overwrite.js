// Linux overwrite erase: every pass of an overwrite standard (overwrite-standards.js; default one
// random pass) over every logical block of a whole-disk device, then a verify of the last pass that
// recomputes what each sampled range must hold. NIST SP 800-88 Clear, the last-resort route (see
// win-overwrite.js for the assurance note). On a drive only the start and a stop part-way have run; complete runs are tested on image files.
//
// Needs node itself running as root (the exclusive claim below is a kernel check that only means
// something when we can open the device read/write). Steps, in one process:
//   1. Find the drive by serial (exactly one match), refuse system/boot, mounted, swap or held
//      devices (target-prep.js), refuse partitions (whole disks only).
//   2. Open the device O_RDWR | O_EXCL: the kernel refuses (EBUSY) while anything has it claimed,
//      including a mounted partition (bd_may_claim). The handle is held to the end.
//      With the handle open the drive is listed again: it must still be the confirmed one, unused, and
//      the handle's device number must be the listed one, before the first write.
//   3. For each pass of the standard, write it over [0, size) in 4 MiB writes, fsync every 1 GiB and
//      at the end of the pass (so an earlier pass is never merged away in the page cache).
//   4. Drop the device's page cache (blockdev --flushbufs, BLKFLSBUF), so the verify reads the
//      device, not memory. Verify the first and last 64 MiB and N random 4 KiB blocks (or all), or
//      with verify = 'capacity' scan every block and class the mismatches (fake capacity and
//      misdirected writes; see capacityCheckLinux and capacity-check.js).
// deps.shouldStop() is asked between chunks while writing and reading back; a stopped run returns stopped =
// 'before' | 'write' | 'verify' with ok false and no read-back claim.
// Random passes: Flash Eraser's overwrite stream (overwrite-stream.js), the same as the Windows
// overwrite: each 4 KiB block depends on a per-pass seed (passSeed(run seed, pass number), as on
// Windows) and its position, so the verify proves this run's data reached the right place, and a
// later media scan on either system can check every block with the returned scanSeed (given only
// when the last pass is random). Byte-pattern passes repeat their bytes from offset 0 of the disk;
// scanPattern is returned when the last pass is a pattern.

import { CONFIRM_WORD, sameDrive, driveIdentity } from '../erase/erase-confirm.js';
import { randomBytes } from 'node:crypto';
import { fillStream } from '../erase/overwrite-stream.js';
import { open as openDefault, readFile as readFileDefault, constants as fsc } from 'node:fs/promises';
import path from 'node:path';
import { holdDir } from '../server/app-data.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { discover } from '../drives/devices.js';
import { linuxInUse } from '../erase/target-prep.js';
import { getStandard, DEFAULT_STANDARD, describePass, standardSummary } from '../erase/overwrite-standards.js';
import { overwriteAssurance, overwriteLevel } from '../erase/assurance.js';
import { passSeed } from '../windows/win-overwrite.js';
import { classifyBlock, analyzeCapacity, samplePlan } from '../erase/capacity-check.js';
import { querySelfTestPoll } from '../drives/nvme-query.js';
import { selfTestCheck, driveLabel } from '../erase/erase-plan.js';
import { openedAgain } from '../erase/erase-exec.js';
import { chooseMark } from './linux-at-work.js';
import { listedChange } from './linux-recheck.js';
import { linuxDeviceNumber } from './linux-swap.js';
import { openAlone, otherUsers } from './linux-other-users.js';
const run = promisify(execFile);

export const CHUNK = 4 << 20;
const norm = (s) => String(s ?? '').replace(/[\s._-]/g, '').toUpperCase();

// Stream bytes for [offset, offset + length); both multiples of 4096 (whole blocks).
export function patternAt(seed, offset, length) {
  if (offset % 4096 !== 0 || length % 4096 !== 0) throw new RangeError('offset and length must be 4 KiB aligned');
  const b = Buffer.alloc(length); fillStream(seed, offset / 4096, new Uint32Array(b.buffer, b.byteOffset, length / 4)); return b;
}

// The passes of a standard with their seeds: random pass i (1-based position in the whole list, as
// on Windows) uses passSeed(seed, i), so pattern passes still advance the index.
export function passPlan(standard, seed) {
  const std = getStandard(standard); if (!std) throw new RangeError(`unknown standard ${standard}`);
  return std.passes.map((p, i) => (p.random ? { random: true, seed: passSeed(seed, i + 1), label: 'random' } : { random: false, bytes: [...p.bytes], label: describePass(p) }));
}

// Bytes a pass puts at [off, off + n) of a disk of `size` bytes (n <= CHUNK unless random). Random: the
// stream; a disk whose size is not a multiple of 4 KiB gets the start of the next stream block in its
// tail. Pattern: the bytes repeat from offset 0, so a chunk starts at phase off % length (one tile, sliced).
export function passBytes(pass, size) {
  if (pass.random) {
    const size4k = size - (size % 4096), tail = size - size4k;
    return (off, n) => (off + n <= size4k ? patternAt(pass.seed, off, n)
      : Buffer.concat([off < size4k ? patternAt(pass.seed, off, size4k - off) : Buffer.alloc(0), patternAt(pass.seed, size4k, 4096).subarray(0, tail)]).subarray(0, n));
  }
  const L = pass.bytes.length, tile = Buffer.alloc(CHUNK + L);
  for (let i = 0; i < tile.length; i++) tile[i] = pass.bytes[i % L];
  return (off, n) => { if (n > CHUNK) throw new RangeError('chunk'); const ph = off % L; return tile.subarray(ph, ph + n); };
}

// Capacity check (verify = 'capacity'; analysis in capacity-check.js): after the whole drive holds the
// stream, a full parallel scan compares every block (linux-scan.js, expect seed), then a sample of the
// mismatching blocks is read back through the held handle and classed (alias of another block, blank,
// other), which tells a wrapped or misdirected write (fake capacity) from writes that never stuck.
// The scan workers open the device read-only, which the O_EXCL claim allows. The scan covers whole
// 4 KiB blocks only (a device is otherwise rounded to its sector size, and a partial last block would be
// compared against stale buffer bytes); a sub-4 KiB tail is checked through the handle against
// `tailExpected`. A sample that cannot be read (fake drives often fail reads past their real size) is
// Classed unreadable instead of ending the check. Read errors are bounded: no per-sector retry,
// the scan stops after 64 failed chunks or a time budget, and the verdict says where reads start failing.
// flush() drops the page cache again before the sample reads, so they come from the device, not from
// the cache the scan just filled. limit / writeFailedAt: writes failed at that offset, so only
// [0, limit) is scanned and the verdict is missing capacity from there.
export async function capacityCheckLinux(target, { fh, size, seed, tailExpected = null, scan = null, onProgress = null, flush = null, limit = null, writeFailedAt = null, shouldStop = null }) {
  const runScan = scan ?? (await import('./linux-scan.js')).runLinuxScan, size4k = size - (size % 4096), scanLen = limit != null ? limit - (limit % 4096) : size4k;
  if (scanLen <= 0) return analyzeCapacity({ size, length: 0, mismatchBlocks: 0, cellMismatch: [], samples: [], writeFailedAt });
  const res = await runScan(target, { expect: 'seed', seed, length: scanLen, hash: false, threads: 8, cells: 2048, noBisect: true, maxBadChunks: 64, shouldStop, timeBudgetSeconds: Math.max(3600, Math.ceil(scanLen / 20e6) + 600),
    onProgress: onProgress ? (p) => onProgress({ phase: 'verify', verified: p.verified, of: p.of, mismatch: p.mismatch }) : null });
  if (res.Stopped && !res.StopReason && shouldStop?.()) return { verdict: 'stopped', ok: false, summary: 'stopped on request', scanSeconds: res.Seconds };
  if (res.error || (res.Stopped && !res.StopReason)) return { verdict: 'incomplete', ok: false, summary: `scan did not finish: ${res.error ?? 'stopped'}`, scanSeconds: res.Seconds };
  if (flush) await flush();
  const offsets = samplePlan({ length: res.length, firstMismatches: res.FirstMismatches, cellMismatch: res.CellMismatch });
  const samples = [], buf = Buffer.alloc(4096), scratch = new Uint32Array(1024);
  for (const off of offsets) {
    let bytesRead = 0; try { ({ bytesRead } = await fh.read(buf, 0, 4096, off)); } catch { /* classed below */ }
    samples.push({ offset: off, ...(bytesRead === 4096 ? classifyBlock(seed, off / 4096, buf, scratch) : { cls: 'unreadable' }) });
  }
  const a = analyzeCapacity({ size, length: res.length, mismatchBlocks: res.MismatchBlocks, firstMismatch: res.FirstMismatches[0] ?? null, cellMismatch: res.CellMismatch, samples,
    bytesScanned: res.BytesRead, firstUnreadable: res.FirstUnreadable ?? -1, unreadableChunks: res.UnreadableChunks ?? 0, stopReason: res.StopReason ?? null, writeFailedAt });
  let tail = null;
  if (limit == null && size > size4k && tailExpected) {
    const t = Buffer.alloc(size - size4k); let n = 0; try { ({ bytesRead: n } = await fh.read(t, 0, t.length, size4k)); } catch { /* not ok */ }
    tail = { bytes: t.length, ok: n === t.length && t.equals(tailExpected) };
    if (!tail.ok) { a.ok = false; if (a.verdict === 'ok') { a.verdict = 'corrupt'; a.summary = `all whole blocks read back right, but the last ${t.length} bytes (the tail after the last 4 KiB block) did not`; } }
  }
  return { ...a, tail, unreadableSectors: res.UnreadableSectors, scanSeconds: res.Seconds, bytesScanned: res.BytesRead };
}

// For the guided erase job (erase-jobs.js; the server runs as root): preview, then the run with the
// drive the window showed (expected, checked again before the exclusive open), progress written to
// progressPath for the UI, live stage events (win-live.js shape), a stop flag, and a one-line result.
export async function runLinuxOverwrite(serial, { expected = null, standard = DEFAULT_STANDARD, verify = 'sample', progressPath = null, onLive = null, shouldStop = null, deps = {} } = {}) {
  // Progress goes to the app's data/tmp folder (owned by the user) while this runs as root: never write through an existing
  // path (a planted symlink would redirect a root write). New file, exclusive create, mode 0600, then
  // an atomic rename over the target (as linux-scan.js does).
  const fsp = await import('node:fs/promises');
  const writeFileP = deps.writeFile ?? (async (file, text) => {
    const folder = holdDir(path.dirname(file)); // a folder swapped meanwhile gets nothing
    try {
      const to = folder.at(path.basename(file)), tmp = `${to}.${process.pid}.${Date.now()}.tmp`;
      await fsp.writeFile(tmp, text, { flag: 'wx', mode: 0o600 });
      try { await fsp.rename(tmp, to); } catch (e) { await fsp.unlink(tmp).catch(() => {}); throw e; }
    } finally { folder.close(); }
  });
  if (onLive) deps = { ...deps, onLive };
  if (shouldStop) deps = { ...deps, shouldStop };
  try { deps.onLive?.({ stage: 'check', at: new Date().toISOString(), data: null }); } catch { /* view only */ }
  const p = await overwriteLinux(serial, { standard, verify, deps });
  if (!p.dryRun) return { ...p, ok: false, result: `not started: ${p.error ?? (p.refused ?? []).join(' ') ?? 'refused'}`, assurance: overwriteAssurance(p) };
  let lastWrite = 0, progressError = null;
  // A progress file that cannot be written does not stop the job; it is said once.
  const onProgress = (e) => { const t = Date.now(); if (!progressPath || t - lastWrite < 2000) return; lastWrite = t; writeFileP(progressPath, JSON.stringify(e)).catch((err) => { progressError ??= `The progress of this job could not be written (${err.code ?? err.message}); the job went on.`; }); };
  const r = await overwriteLinux(serial, { execute: true, expected, standard, verify, deps: { ...deps, onProgress, onVerifyProgress: onProgress } });
  const gb = (n) => `${((n ?? 0) / 1e9).toFixed(1)} GB`;
  const result = r.stopped === 'before' ? 'stopped on request before anything was written'
    : r.stopped === 'write' ? `stopped on request in pass ${(r.passesDone ?? 0) + 1} of ${r.passes} after ${gb(r.written)}; ${r.passesDone > 0 ? 'earlier passes covered the whole drive' : 'the rest of the drive still holds its old data'}${r.error ? `; ${r.error}` : ''}`
    : r.stopped === 'verify' ? `stopped on request during the read-back: ${r.passesDone} pass(es) written over ${gb(r.size)}, the read-back is not complete${r.writeFailedAt != null ? `; writes had failed after ${gb(r.writeFailedAt)}` : ''}${r.mismatches > 0 ? `; ${r.mismatches} range(s) read so far do not hold this run's data` : ''}`
    : !r.sent ? `not started: ${r.error ?? 'refused'}`
    : r.capacity && !r.capacity.ok ? `capacity check FAILED (${r.capacity.verdict}): ${r.capacity.summary}`
    : r.ok ? `overwrite complete (${getStandard(standard).name}): ${r.passesDone} pass(es) over ${gb(r.size)} in ${r.writeSeconds} s, ${r.verified}`
    : r.mismatches > 0 ? `overwrite FAILED verify: ${r.mismatches} range(s) do not hold this run's data`
    : `overwrite stopped in pass ${(r.passesDone ?? 0) + 1} of ${r.passes} after ${gb(r.written)}: ${r.error ?? 'unknown'}`;
  return { ...r, result: progressError ? `${result}. ${progressError}` : result, ...(progressError ? { warnings: [...(r.warnings ?? []), progressError] } : {}), assurance: overwriteAssurance(r) };
}

// The kernel sends a cache flush on fsync only to a device that reports a volatile write cache
// (/sys/block/<dev>/queue/write_cache = "write back"; Documentation/block/writeback_cache_control.rst:
// for "write through" the block layer completes flush requests without passing them to the driver).
// A USB bridge or drive that reports no cache but caches anyway can then keep the last writes in its
// cache and answer the read-back from there. Not fixable from here without a new device command, so
// the result says so.
export const WRITE_THROUGH_NOTE = 'The drive reports no write cache ("write through"), so Linux sends it no cache flush after the writes. A drive or USB bridge that caches anyway could keep the last writes in its cache and answer the read-back from there, so the verify proves less for the most recent writes. To check what the drive really kept, unplug it, plug it back in and run a media scan with this run\'s seed.';
export async function writeCacheNote(devPath, readFile = readFileDefault) {
  const name = /^\/dev\/([a-z0-9]+)$/.exec(devPath || '')?.[1];
  if (!name) return null;
  try { return (await readFile(`/sys/block/${name}/queue/write_cache`, 'utf8')).trim() === 'write through' ? WRITE_THROUGH_NOTE : null; } catch { return null; }
}

export function checkTarget(devices, serial) {
  const hits = devices.filter((d) => norm(d.serial) && norm(d.serial) === norm(serial));
  if (hits.length !== 1) return { error: `serial ${serial}: found ${hits.length} drives, need exactly one` };
  const d = hits[0], blockers = [];
  if (!/^\/dev\/(nvme\d+n\d+|sd[a-z]+|vd[a-z]+|mmcblk\d+)$/.test(d.path || '')) blockers.push(`not a whole-disk device path: ${d.path}`);
  if (d.system === true || d.boot === true) blockers.push('system or boot disk');
  if (d.readOnly === true) blockers.push('read-only');
  if (!(d.size > 0)) blockers.push('size not reported');
  const use = linuxInUse(d); blockers.push(...use.blockers);
  return { device: d, blockers };
}

// The disk looked at again with the exclusive handle open: the listing, and the device number behind the handle.
// Returns why nothing may be written, or null.
async function changedSinceCheck(fh, was, serial, expected, listDisks) {
  try {
    const devices = await listDisks(), now = checkTarget(devices, serial);
    const why = now.error ?? (now.blockers.join(' ') || sameDrive(expected, driveIdentity(now.device), { notRead: ['identifySerial'] }) || listedChange(was, devices));
    if (why) return why;
    const open = linuxDeviceNumber((await fh.stat({ bigint: true })).rdev);
    if (!open || open !== now.device.kernelDeviceNumber) return `the opened device is ${open ?? 'unknown'}, the listed ${was.path} is ${now.device.kernelDeviceNumber ?? 'unknown'}`;
    return null;
  } catch (e) { return `the drive could not be read again (${e.code ?? e.message})`; }
}

// Every result that is not a preview takes its assurance string from what the run recorded
// (assurance.js overwriteAssurance); the preview keeps the route's intended level.
export async function overwriteLinux(serial, opts = {}) {
  const held = [];
  let r;
  try { r = await overwriteLinuxRun(serial, opts, held); } finally { for (const mark of held) mark.release(); }
  return r.dryRun ? r : { ...r, assurance: overwriteAssurance(r) };
}
async function overwriteLinuxRun(serial, { execute = false, expected = null, verify = 'sample', samples = 4096, standard = DEFAULT_STANDARD, deps = {} } = {}, held = []) {
  const std = getStandard(standard); if (!std) throw new RangeError(`unknown standard ${standard}`);
  if (!['sample', 'full', 'capacity'].includes(verify)) throw new RangeError('verify: sample | full | capacity');
  if (verify === 'capacity' && !std.passes.at(-1).random) throw new RangeError('the capacity check needs a standard whose last pass is random');
  const devices = await (deps.discover ?? discover)();
  const t = checkTarget(devices, serial);
  if (t.error) return { sent: false, error: t.error };
  const d = t.device;
  // NVMe: a running device self-test blocks the overwrite, as in the planner. Read again on every call,
  // so the execute call (root) checks just before the exclusive open; a preview without root can only warn.
  const warnings = [], selfTest = t.blockers.length ? {} : await selfTestCheck(d, deps.selfTestPoll ?? querySelfTestPoll, 'linux');
  if (selfTest.blocker) t.blockers.push(selfTest.blocker); if (selfTest.warning) warnings.push(selfTest.warning);
  const cacheNote = await writeCacheNote(d.path, deps.readFile); if (cacheNote) warnings.push(cacheNote);
  const preview = { device: d.path, model: d.model, serial: d.serial, size: d.size, blockers: t.blockers, warnings, confirmWith: CONFIRM_WORD, bus: d.bus ?? null, assurance: overwriteLevel(d.bus),
    standard: std.id, passes: std.passes.length, experimental: driveLabel(d.bus) };
  if (t.blockers.length) return { ...preview, sent: false, refused: t.blockers };
  if (!execute) return { ...preview, dryRun: true, standardSummary: standardSummary(std, { sizeBytes: d.size }), steps: ['re-check', 'O_EXCL claim', `write ${std.passes.length} pass(es), fsync after each`, 'flush page cache', 'verify the last pass'] };
  // The inventory lists the serial; the one the drive answers with is not read here.
  const changed = sameDrive(expected, driveIdentity(d), { notRead: ['identifySerial'] });
  if (changed) throw new Error(changed);
  if (!(deps.isRoot ?? (() => process.getuid?.() === 0))()) return { ...preview, sent: false, error: 'node must run as root for the exclusive claim and raw writes' };
  const openFile = deps.open ?? openDefault, exec = deps.exec ?? run, now = deps.now ?? Date.now;
  const others = deps.others ?? (deps.open ? () => [] : otherUsers);
  // size4k: whole 4 KiB blocks; a disk whose size is not a multiple of 4 KiB also gets its tail written
  // (see passBytes) and verified, so no sector is left untouched.
  const key = deps.seed ?? randomBytes(8).readBigUInt64LE(0), size = d.size, size4k = size - (size % 4096), tail = size - size4k;
  const plan = passPlan(std.id, key), last = plan.at(-1), o = { ...preview, steps: [], sent: false, passesDone: 0 };
  if (last.random) o.scanSeed = last.seed.toString(); else o.scanPattern = last.bytes;
  const expectedAt = passBytes(last, size);
  const mark = chooseMark('overwrite', deps)(d);
  held.push(mark);
  if (mark.warning) warnings.push(mark.warning);
  let fh;
  try { fh = await openedAgain(() => openAlone(d.path, () => openFile(d.path, fsc.O_RDWR | fsc.O_EXCL), others)); }
  catch (e) { return { ...o, error: `exclusive open refused: ${e.by ? `the drive is open in ${e.by}` : e.code ?? e.message}` }; }
  const stopNow = () => Boolean(deps.shouldStop?.());
  const live = (stage, data = null) => { try { deps.onLive?.({ stage, at: new Date().toISOString(), data }); } catch { /* the view must not affect the erase */ } };
  try {
    o.steps.push('exclusive claim held');
    const changed = await changedSinceCheck(fh, d, serial, expected, deps.discover ?? discover);
    if (changed) return { ...o, ok: false, error: `checked again with the drive open: ${changed}; nothing was written` };
    if (stopNow()) return { ...o, ok: false, stopped: 'before', written: 0 };
    o.sent = true;
    const t0 = now();
    // Capacity check: fsync every 64 MiB, so a drive that fails writes past its real size is placed to
    // within 64 MiB (the error surfaces at the fsync of buffered writes), and the failure becomes the
    // Verdict instead of a generic error. Other modes fsync every 1 GiB.
    const syncEvery = verify === 'capacity' ? 64 << 20 : 1 << 30;
    let writeFail = null;
    for (let pi = 0; pi < plan.length && !writeFail; pi++) {
      const bytesAt = passBytes(plan[pi], size), pass = pi + 1;
      let synced = 0, off = 0;
      try {
        for (let sinceSync = 0; off < size; ) {
          if (off === 0) live('write', { pass, passes: plan.length });
          if ((pi > 0 || off > 0) && stopNow()) { o.stopped = 'write'; break; }
          const n = Math.min(CHUNK, size - off), data = bytesAt(off, n);
          for (let done = 0; done < n; ) { // a short write continues where it stopped
            const { bytesWritten } = await fh.write(data, done, n - done, off + done);
            if (!(bytesWritten > 0)) throw new Error(`write returned ${bytesWritten} at ${off + done} in pass ${pass}`);
            done += bytesWritten;
          }
          off += n; sinceSync += n; o.written = off;
          if (sinceSync >= syncEvery) { await fh.sync(); sinceSync = 0; synced = off; }
          deps.onProgress?.({ phase: 'write', pass, passes: plan.length, label: plan[pi].label, written: off, size });
        }
        if (!o.stopped) { await fh.sync(); synced = size; }
      } catch (e) {
        if (verify !== 'capacity') throw e;
        writeFail = { pass, at: synced, plan: plan[pi], error: e.code ?? e.message }; o.writeFailedAt = synced;
        o.steps.push(`pass ${pass}: writes failed after ${synced} bytes (${writeFail.error})`); break;
      }
      // Stopped between chunks: what was written is flushed before it is recorded.
      if (o.stopped) {
        o.written = off; o.ok = false; o.writeSeconds = Math.round((now() - t0) / 1000);
        o.steps.push(`pass ${pass} of ${plan.length}: stopped on request after ${off} bytes`);
        await fh.sync();
        return o;
      }
      o.passesDone = pass; o.steps.push(`pass ${pass} of ${plan.length} (${plan[pi].label}): wrote ${size} bytes`);
      await deps.afterPass?.(pass);
    }
    o.writeSeconds = Math.round((now() - t0) / 1000);
    const stopRead = () => { o.stopped = 'verify'; o.ok = false; o.steps.push('read-back stopped on request'); return o; };
    if (stopNow()) return stopRead();
    await exec('blockdev', ['--flushbufs', d.path], { timeout: 60000 }); o.steps.push('page cache dropped (BLKFLSBUF)');
    live('verify');
    if (verify === 'capacity') {
      const flush = () => exec('blockdev', ['--flushbufs', d.path], { timeout: 60000 });
      // After a write failure only [0, failure) is checked, against the pass that was being written (when it was random).
      const c = writeFail && !writeFail.plan.random ? analyzeCapacity({ size, length: 0, mismatchBlocks: 0, cellMismatch: [], samples: [], writeFailedAt: writeFail.at })
        : await capacityCheckLinux(d.path, { fh, size, seed: writeFail ? writeFail.plan.seed : last.seed, tailExpected: tail ? expectedAt(size4k, tail) : null, scan: deps.scan, onProgress: deps.onProgress, flush, shouldStop: deps.shouldStop,
          ...(writeFail ? { limit: writeFail.at, writeFailedAt: writeFail.at } : {}) });
      if (c.verdict === 'stopped') return stopRead();
      o.capacity = c; o.verified = `pass ${plan.length} (random): every block, capacity check`; o.mismatches = c.mismatchBlocks ?? null; o.ok = c.ok;
      o.steps.push(`capacity check: ${c.verdict}: ${c.summary}`);
      return o;
    }
    const ranges = [];
    if (verify === 'full') ranges.push([0, size]);
    else {
      const edge = Math.min(64 << 20, size4k || size); ranges.push([0, edge], [size4k - edge, edge]); if (tail) ranges.push([size4k, tail]);
      const blocks = Math.floor(size4k / 4096), rnd = deps.random ?? Math.random;
      for (let i = 0; i < samples; i++) ranges.push([Math.floor(rnd() * blocks) * 4096, 4096]);
    }
    const bad = [];
    for (const [start, len] of ranges) {
      for (let off = start; off < start + len && bad.length < 50; ) {
        if (stopNow()) { if (bad.length) { o.mismatches = bad.length; o.mismatchOffsets = bad; } return stopRead(); }
        const n = Math.min(CHUNK, start + len - off), buf = Buffer.alloc(n);
        const { bytesRead } = await fh.read(buf, 0, n, off);
        if (bytesRead !== n || !buf.equals(expectedAt(off, n))) { bad.push(off); break; }
        off += n;
        if (verify === 'full') deps.onVerifyProgress?.({ phase: 'verify', verified: off, of: size });
      }
    }
    o.verified = `pass ${plan.length} (${last.label}): ${verify === 'full' ? 'full' : `first and last 64 MiB, ${samples} random 4 KiB blocks`}`;
    o.mismatches = bad.length; o.mismatchOffsets = bad; o.ok = bad.length === 0;
    o.steps.push(`verify: ${bad.length} mismatching range(s)`);
  } catch (e) { o.ok = false; o.error = e.message; }
  finally { await fh.close(); }
  return o;
}
