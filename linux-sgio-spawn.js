// Runs one SG_IO call on a worker_thread and reports its outcome. Shared by runSgIoInWorker (linux-sgio.js, the
// production entry, which takes no caller-chosen code) and the test harness (linux-sgio-testing.js). Not a public API:
// nothing on the server path passes an entry or workerData from outside.
//
// The wall-clock limit terminates the worker, but the promise settles only from the worker's 'exit'
// event. A worker blocked in the kernel's SG_IO still holds the fd, so the caller's finally (which closes the fd) must
// not run before the worker has really exited. A message that arrives after the limit is ignored.
import { Worker } from 'node:worker_threads';

export class SgIoError extends Error {
  constructor(message, { errno = null } = {}) {
    super(message);
    this.name = 'SgIoError';
    this.code = 'SG_IO_FAILED';
    this.errno = errno;
  }
}

function errorFromWorker(e) {
  const message = String(e?.message ?? 'SG_IO worker error');
  if (e?.name === 'RangeError') return new RangeError(message);
  if (e?.name === 'TypeError') return new TypeError(message);
  if (e?.name === 'SgIoError') return new SgIoError(message, { errno: e.errno ?? null });
  return new Error(message);
}

// entry: a file URL of a worker entry. workerData: plain data only. onEvent(name) is for tests: 'message', 'wall-timeout', 'exit'.
export function spawnSgIoWorker({ entry, workerData, wallTimeoutMs, onEvent = () => {} }) {
  return new Promise((resolve, reject) => {
    let answer = null, failure = null, timedOut = false;
    const worker = new Worker(entry, { workerData });
    // A Node timer takes at most 2^31-1 ms (a larger delay fires at once), so a longer limit is waited in parts.
    let timer, left = wallTimeoutMs;
    const arm = () => {
      const part = Math.min(left, 0x7fff_ffff);
      left -= part;
      timer = setTimeout(() => {
        if (left > 0) return arm();
        timedOut = true;
        onEvent('wall-timeout');
        // terminate() cannot interrupt a synchronous ioctl; the 'exit' event below is the only settle point.
        worker.terminate();
      }, part);
    };
    arm();
    worker.on('message', (msg) => {
      if (timedOut || answer !== null) return;
      answer = msg;
      onEvent('message');
    });
    worker.on('error', (e) => { if (failure === null) failure = new SgIoError(`SG_IO worker failed: ${e?.message ?? e}`); });
    worker.once('exit', (code) => {
      clearTimeout(timer);
      onEvent('exit');
      if (timedOut) return reject(new SgIoError('SG_IO worker passed its wall-clock limit and has now exited; only after that may the device be closed'));
      if (answer?.ok) {
        const r = answer.result;
        return resolve({ ...r, senseBytes: Buffer.from(r.senseBytes), data: Buffer.from(r.data) });
      }
      if (answer) return reject(errorFromWorker(answer.error));
      reject(failure ?? new SgIoError(`SG_IO worker exited with code ${code} before answering`));
    });
  });
}
