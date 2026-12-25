import { lstat, open } from 'node:fs/promises';

// Bounded read-only diagnostic for regular-file emulators only. Never reads a
// block device: the opened handle is checked before the first read.
export async function inspectImage(file, { offset = 0, length = 65536, chunkSize = 4096, signal } = {}) {
  const limit = 16 * 1024 * 1024;
  if (typeof file !== 'string' || !file || !Number.isSafeInteger(offset) || offset < 0 ||
      !Number.isSafeInteger(length) || length < 1 || length > limit ||
      !Number.isSafeInteger(chunkSize) || chunkSize < 1 || chunkSize > 65536 || offset + length > Number.MAX_SAFE_INTEGER) {
    throw new TypeError('Invalid image diagnostic request');
  }
  // Avoid opening known special files and links; recheck the actual handle as
  // the path may change between lookup and open.
  if (!(await lstat(file)).isFile()) throw new Error('Only regular image files are accepted');
  const handle = await open(file, 'r');
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new Error('Only regular image files are accepted');
    const result = { schemaVersion: 1, kind: 'regular-file-read-diagnostic', status: 'complete',
      requestedBytes: length, readBytes: 0, untestedBytes: length, offset, errors: [],
      notice: 'Read-only image test; this does not assess a physical device or capacity.' };
    const buffer = Buffer.alloc(Math.min(chunkSize, length));
    while (result.readBytes < length) {
      if (signal?.aborted) { result.status = 'interrupted'; break; }
      const want = Math.min(buffer.length, length - result.readBytes);
      try {
        const { bytesRead } = await handle.read(buffer, 0, want, offset + result.readBytes);
        if (!bytesRead) { result.status = 'incomplete'; break; }
        result.readBytes += bytesRead;
      } catch (error) {
        result.status = 'failed'; result.errors.push({ code: typeof error.code === 'string' ? error.code : 'READ_ERROR', offset: offset + result.readBytes }); break;
      }
    }
    result.untestedBytes = length - result.readBytes;
    return result;
  } finally { await handle.close(); }
}
