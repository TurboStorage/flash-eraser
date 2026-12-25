// Worker entry: one list of SATA erase commands, sent with the real ioctl, off the app's event loop. The stage word
// is written before each ioctl, so the parent knows what may have reached the drive even when this thread dies.
import { parentPort, workerData } from 'node:worker_threads';
import { loadLinuxIoctl } from './linux-sgio.js';
import { runAtaCalls } from './linux-ata-send.js';

const { fd, calls, stage } = workerData;
const mark = (n) => Atomics.store(new Int32Array(stage), 0, n);
const ioctl = await loadLinuxIoctl();
parentPort.postMessage(runAtaCalls({ fd, calls, ioctl, mark }));
