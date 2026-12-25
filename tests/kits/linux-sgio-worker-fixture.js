// TEST-ONLY worker entry for linux-sgio-testing.js. It imports a fake ioctl module named in workerData, so tests can
// run sgIo against a fake kernel on a worker thread. Not listed in package.json "files" and never imported by any
// shipped module (linux-sgio.test.js checks both). The production entry is linux-sgio-worker.js.
import { parentPort, workerData } from 'node:worker_threads';
import { sgIo } from '../../src/linux/linux-sgio.js';

async function run() {
  const { call, ioctlModule, createExport } = workerData;
  try {
    const mod = await import(ioctlModule);
    const create = mod[createExport];
    if (typeof create !== 'function') throw new TypeError(`${createExport} is not a function in the test module`);
    const ioctl = await create();
    const result = sgIo({ ...call, ioctl });
    parentPort.postMessage({ ok: true, result });
  } catch (e) {
    parentPort.postMessage({
      ok: false,
      error: { name: e?.name ?? 'Error', message: String(e?.message ?? e), code: e?.code ?? null, errno: e?.errno ?? null },
    });
  }
}

run();
