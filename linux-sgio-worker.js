// Worker entry for runSgIoInWorker (linux-sgio.js). Runs one sgIo call on a worker_thread, so a blocking SG_IO does
// not stall the server's event loop. It loads the real loader (loadLinuxIoctl) itself and reads no module name from
// workerData: the only thing it takes from its parent is the plain call arguments. Posts { ok, result }
// or { ok: false, error }. Nothing here opens a device; the fd comes from the caller.
import { parentPort, workerData } from 'node:worker_threads';
import { sgIo, loadLinuxIoctl } from './linux-sgio.js';

async function run() {
  const { call } = workerData;
  try {
    const ioctl = await loadLinuxIoctl();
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
