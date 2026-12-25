import { open, lstat } from 'node:fs/promises';
import { discover } from '../drives/devices.js';
import { linuxDeviceNumber } from './linux-swap.js';
import { sameReportedIdentifier } from '../drives/identifiers.js';

function matchingDeviceNumber(stat, expected) {
  if (!stat?.isBlockDevice() || typeof stat.rdev !== 'bigint') return false;
  return linuxDeviceNumber(stat.rdev) === expected;
}

// Bounded, read-only diagnostic; it never returns block contents or writes.
// This is not an authorization boundary, exclusivity check, capacity test or
// sanitization verification. It is not connected to the preview UI/service.
// Cancellation is checked between reads; it cannot interrupt a blocked kernel
// read. Device removal, timeouts and transport behavior require validation.
export async function inspectLinuxDevice(reference, { length = 65536, chunkSize = 4096, signal } = {}, dependencies = {}) {
  const { discoverDevices = discover, statPath = lstat, openDevice = open, platform = process.platform } = dependencies;
  const invalid = () => ({ status: 'blocked', reason: 'invalid-or-ambiguous-target' });
  if (platform !== 'linux') return { status: 'blocked', reason: 'unsupported-platform' };
  if (!reference || typeof reference.path !== 'string' || !/^\/dev\/[A-Za-z0-9._-]+$/.test(reference.path) ||
      (!reference.serial && !reference.reportedUniqueId) || typeof reference.kernelDeviceNumber !== 'string' || !/^\d{1,6}:\d{1,10}$/.test(reference.kernelDeviceNumber) || !Number.isSafeInteger(reference.size) || reference.size < 1 ||
      !Number.isSafeInteger(reference.logicalSector) || reference.logicalSector < 1 || reference.logicalSector > 65536 ||
      !Number.isSafeInteger(length) || length < 1 || length > 1024 * 1024 || length > reference.size ||
      !Number.isSafeInteger(chunkSize) || chunkSize < 1 || chunkSize > 65536 || length % reference.logicalSector !== 0 || chunkSize % reference.logicalSector !== 0) return invalid();
  const matches = async () => {
    const devices = await discoverDevices();
    if (!Array.isArray(devices)) return false;
    const matchingPath = devices.filter(d => d.path === reference.path);
    const conflicts = devices.filter(d => sameReportedIdentifier(reference.serial, d.serial) || sameReportedIdentifier(reference.reportedUniqueId, d.reportedUniqueId));
    return matchingPath.length === 1 && conflicts.length === 1 && ['path','serial','reportedUniqueId','model','size','kernelDeviceNumber','logicalSector'].every(k => matchingPath[0][k] === reference[k]);
  };
  try { if (!(await matches()) || !matchingDeviceNumber(await statPath(reference.path, { bigint: true }), reference.kernelDeviceNumber)) return invalid(); }
  catch { return { status: 'blocked', reason: 'discovery-or-device-unavailable' }; }
  let handle;
  try {
    handle = await openDevice(reference.path, 'r');
    if (!matchingDeviceNumber(await handle.stat({ bigint: true }), reference.kernelDeviceNumber)) return invalid();
    if (!(await matches())) return { status: 'blocked', reason: 'identity-changed' };
    const buffer = Buffer.alloc(Math.min(chunkSize, length));
    const result = { status: 'complete', requestedBytes: length, readBytes: 0, untestedBytes: length, errors: [],
      notice: 'Read-only logical range; this does not establish capacity, media health, or sanitization.' };
    try {
      while (result.readBytes < length) {
        if (signal?.aborted) { result.status = 'interrupted'; break; }
        try {
          const count = Math.min(buffer.length, length - result.readBytes);
          const { bytesRead } = await handle.read(buffer, 0, count, result.readBytes);
          if (!Number.isInteger(bytesRead) || bytesRead < 0 || bytesRead > count) throw new Error('Invalid read result');
          if (bytesRead === 0) { result.status = 'incomplete'; break; }
          result.readBytes += bytesRead;
        } catch (error) { result.status = 'failed'; result.errors.push({ offset: result.readBytes, code: typeof error.code === 'string' ? error.code : 'READ_ERROR' }); break; }
      }
    } finally { buffer.fill(0); }
    result.untestedBytes = length - result.readBytes;
    try { if (!(await matches())) { result.status = 'unverified'; result.errors.push({ code: 'IDENTITY_CHANGED' }); } }
    catch { result.status = 'unverified'; result.errors.push({ code: 'IDENTITY_UNAVAILABLE' }); }
    return result;
  } catch (error) { return { status: 'unavailable', reason: typeof error.code === 'string' ? error.code : 'device-open-or-query-failed' }; }
  finally { if (handle) await handle.close(); }
}
