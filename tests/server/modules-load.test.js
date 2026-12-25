// Every Windows and Linux module loads on both systems, so a missing import, export or file fails here. Loading a module
// opens no drive and starts nothing. Names used but never imported show only when the code runs: the boot entry and
// partition name readers, which turn a fault into "could not be read", are run here to tell the two apart.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';
import { once } from 'node:events';
import { MODULES, ROOT } from '../kits/source.js';
import { bindFirmwareApi } from '../../src/windows/win-notice.js';

const own = MODULES.map((f) => String(f).replaceAll(path.sep, '/')).map((f) => f.slice(f.lastIndexOf('src/'))).filter((f) => /^src\/(windows|linux)\//.test(f));

// These run as threads and start work when loaded: here with no command and no open file.
const THREADS = { 'src/linux/linux-ata-worker.js': () => ({ fd: -1, calls: [], stage: new SharedArrayBuffer(4) }), 'src/linux/linux-sgio-worker.js': () => ({ call: { fd: -1 } }) };
const UNLOADED = /ReferenceError|SyntaxError|ERR_MODULE_NOT_FOUND|is not defined/;

test('every Windows and Linux module loads', async (t) => {
  assert.ok(own.filter((f) => f.startsWith('src/windows/')).length > 20 && own.filter((f) => f.startsWith('src/linux/')).length > 20);
  for (const f of own) await t.test(f, async () => {
    if (THREADS[f]) {
      const worker = new Worker(pathToFileURL(path.join(ROOT, f)), { workerData: THREADS[f]() });
      const said = await once(worker, 'message').then(([m]) => JSON.stringify(m), (e) => `${e.name} ${e.code} ${e.message}`);
      await worker.terminate();
      assert.doesNotMatch(said, UNLOADED);
      return;
    }
    assert.ok(Object.keys(await import(pathToFileURL(path.join(ROOT, f)).href)).length > 0);
  });
});

test('the reader of boot entries and partition names finds its library in the app folder', () => {
  try { assert.equal(typeof bindFirmwareApi().variable, 'function'); }
  catch (e) { assert.notEqual(process.platform, 'win32', e.message); assert.ok(!(e instanceof ReferenceError), e.message); }
});
