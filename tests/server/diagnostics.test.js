import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { inspectImage } from '../../src/server/diagnostics.js';

test('regular image diagnostics report exact coverage and leave image unchanged', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'flash-eraser-'));
  try {
    const file = path.join(dir, 'image'); await writeFile(file, 'abcdefgh');
    const result = await inspectImage(file, { offset: 2, length: 10, chunkSize: 3 });
    assert.deepEqual([result.status, result.readBytes, result.untestedBytes], ['incomplete', 6, 4]);
    const { readFile } = await import('node:fs/promises'); assert.equal(await readFile(file, 'utf8'), 'abcdefgh');
    const complete = await inspectImage(file, { length: 8 }); assert.equal(complete.status, 'complete');
    const interrupted = await inspectImage(file, { length: 8, signal: AbortSignal.abort() }); assert.equal(interrupted.untestedBytes, 8); assert.equal(interrupted.status, 'interrupted');
    await assert.rejects(inspectImage(dir), /regular image files/);
    await assert.rejects(inspectImage(file, { length: 16 * 1024 * 1024 + 1 }), /Invalid/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
