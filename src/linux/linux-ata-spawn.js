// Runs a list of commands in a worker. There is no time limit here: the kernel holds each command to its own SG_IO
// limit, and a thread inside an ioctl cannot be ended. Settles when the worker has exited, so the caller never
// closes the descriptor under a command.
import { Worker } from 'node:worker_threads';
import { LOST, NOT_SENT } from './linux-ata-send.js';

const ENTRY = new URL('./linux-ata-worker.js', import.meta.url);

// entry is a parameter for tests; the app uses the default.
export function sendInWorker({ fd, calls }, { entry = ENTRY } = {}) {
  return new Promise((resolve) => {
    const stage = new SharedArrayBuffer(4);
    let answer = null;
    // What a worker that gave no answer leaves: the calls it had reached are issued with no result.
    const lost = () => {
      const reached = Atomics.load(new Int32Array(stage), 0);
      return calls.map((c, i) => (i < reached ? LOST : i === 0 ? NOT_SENT : c.afterClean ? null : NOT_SENT));
    };
    let worker;
    try { worker = new Worker(entry, { workerData: { fd, calls, stage } }); } catch { return resolve(lost()); }
    worker.on('message', (m) => { answer = m; });
    worker.on('error', () => {});
    worker.once('exit', () => {
      // Structured clone gives Uint8Array for a Buffer.
      resolve(answer ? answer.map((r) => (r?.data ? { ...r, data: Buffer.from(r.data) } : r)) : lost());
    });
  });
}
