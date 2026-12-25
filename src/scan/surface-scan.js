// Read-only surface scan: reads the drive's logical blocks and records how long each read
// took and where reads failed. Opens the device read-only and never writes.
// Windows: \\.\PhysicalDriveN (administrator). Linux: /dev/nvmeXnY or /dev/sdX (root).
// Timing caveat: reads go through the OS without cache bypass. A scan of a drive's own
// data is mostly uncached, but repeated scans can be served from RAM.
import { open } from 'node:fs/promises';

export const BUCKETS_MS = Object.freeze([1, 5, 20, 100, 500]); // last bucket is >= 500 ms

// mode 'sample': `samples` reads spread evenly; 'full': every chunk in order.
export function scanPlan({ sizeBytes, sectorBytes = 512, mode = 'sample', chunkBytes = 1 << 20, samples = 4096, regions = 256 }) {
  if (!Number.isSafeInteger(sizeBytes) || sizeBytes <= 0) throw new RangeError('size');
  if (![512, 4096].includes(sectorBytes)) throw new RangeError('sector size');
  if (!Number.isSafeInteger(chunkBytes) || chunkBytes < sectorBytes || chunkBytes % sectorBytes || chunkBytes > 16 << 20) throw new RangeError('chunk size');
  if (!['sample', 'full'].includes(mode)) throw new RangeError('mode');
  const chunks = Math.floor(sizeBytes / chunkBytes);
  if (chunks < 1) throw new RangeError('drive smaller than one chunk');
  const count = mode === 'full' ? chunks : Math.min(samples, chunks);
  const offsetOf = i => (mode === 'full' ? i : Math.floor(i * (chunks - 1) / Math.max(count - 1, 1))) * chunkBytes;
  return { sizeBytes, sectorBytes, mode, chunkBytes, count, offsetOf, regions: Math.min(regions, count), coveredBytes: count * chunkBytes };
}

export async function runScan(handle, plan, { now = () => performance.now(), onProgress, signal, maxErrors = 32 } = {}) {
  const buf = Buffer.alloc(plan.chunkBytes);
  const r = { status: 'complete', mode: plan.mode, chunkBytes: plan.chunkBytes, planned: plan.count, read: 0, bytesRead: 0, errors: [],
    buckets: new Array(BUCKETS_MS.length + 1).fill(0), slowest: [], regions: Array.from({ length: plan.regions }, () => ({ reads: 0, maxMs: 0, totalMs: 0, errors: 0 })), totalMs: 0 };
  try {
    for (let i = 0; i < plan.count; i++) {
      if (signal?.aborted) { r.status = 'stopped'; break; }
      const offset = plan.offsetOf(i), region = r.regions[Math.min(plan.regions - 1, Math.floor(i * plan.regions / plan.count))];
      const t0 = now();
      try {
        const { bytesRead } = await handle.read(buf, 0, plan.chunkBytes, offset);
        const ms = now() - t0;
        if (bytesRead !== plan.chunkBytes) throw Object.assign(new Error('short read'), { code: 'SHORT_READ' });
        r.read++; r.bytesRead += bytesRead; r.totalMs += ms; region.reads++; region.totalMs += ms; region.maxMs = Math.max(region.maxMs, ms);
        const b = BUCKETS_MS.findIndex(limit => ms < limit); r.buckets[b < 0 ? BUCKETS_MS.length : b]++;
        if (r.slowest.length < 10 || ms > r.slowest.at(-1).ms) { r.slowest.push({ offset, ms: Math.round(ms * 100) / 100 }); r.slowest.sort((a, z) => z.ms - a.ms); r.slowest.length = Math.min(r.slowest.length, 10); }
      } catch (e) {
        region.errors++; r.errors.push({ offset, lba: Math.floor(offset / plan.sectorBytes), code: e.code || 'READ_ERROR' });
        if (r.errors.length >= maxErrors) { r.status = 'stopped-errors'; break; }
      }
      if (onProgress && (i % 64 === 0 || i === plan.count - 1)) onProgress({ done: i + 1, of: plan.count });
    }
  } finally { buf.fill(0); }
  if (r.status === 'complete' && r.errors.length) r.status = 'complete-with-errors';
  r.regions = r.regions.map(x => ({ reads: x.reads, errors: x.errors, maxMs: Math.round(x.maxMs * 100) / 100, avgMs: x.reads ? Math.round(x.totalMs / x.reads * 100) / 100 : null }));
  r.avgMs = r.read ? Math.round(r.totalMs / r.read * 100) / 100 : null;
  r.mbPerSec = r.totalMs ? Math.round(r.bytesRead / 1e6 / (r.totalMs / 1000)) : null;
  delete r.totalMs;
  return r;
}

export function devicePathAllowed(path, platform) {
  return platform === 'win32' ? /^\\\\\.\\PhysicalDrive\d{1,4}$/.test(path) : /^\/dev\/(nvme\d+n\d+|sd[a-z]{1,3})$/.test(path);
}

// Open read-only ('r'); the caller re-checks identity before and after.
export async function openReadOnly(path, platform = process.platform, opener = open) {
  if (!devicePathAllowed(path, platform)) throw new RangeError('not a whole-disk device path');
  return opener(path, 'r');
}

// Text latency map: one character per region, by worst read in that region.
export function latencyMap(regions, width = 64) {
  const glyph = x => x.errors ? 'X' : x.reads === 0 ? ' ' : x.maxMs < 5 ? '.' : x.maxMs < 20 ? ':' : x.maxMs < 100 ? '+' : x.maxMs < 500 ? '#' : '@';
  const s = regions.map(glyph).join('');
  return s.match(new RegExp(`.{1,${width}}`, 'g')).join('\n');
}
