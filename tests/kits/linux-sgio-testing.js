// TEST HARNESS ONLY. Lets tests run sgIo on a worker thread against a fake ioctl module (a file: or data: URL that
// exports createExport). It uses the test-only worker entry (linux-sgio-worker-fixture.js). No shipped module imports
// This file (linux-sgio.test.js checks it), so the server path cannot choose a module.
import { spawnSgIoWorker } from '../../src/linux/linux-sgio-spawn.js';

const TEST_ENTRY = new URL('./linux-sgio-worker-fixture.js', import.meta.url);

export function runSgIoInWorkerForTest({ ioctlModule, createExport = 'createIoctl', wallTimeoutMs, onEvent, ...call } = {}) {
  if (typeof ioctlModule !== 'string' || !/^(file|data):/.test(ioctlModule)) return Promise.reject(new TypeError('ioctlModule must be a file: or data: URL'));
  if (typeof createExport !== 'string' || createExport === '') return Promise.reject(new TypeError('createExport must be an export name'));
  const wall = wallTimeoutMs ?? (Number.isInteger(call.timeoutMs) ? call.timeoutMs : 0) + 5000;
  if (!Number.isInteger(wall) || wall < 1) return Promise.reject(new RangeError('wallTimeoutMs must be a positive integer'));
  return spawnSgIoWorker({ entry: TEST_ENTRY, workerData: { call, ioctlModule, createExport }, wallTimeoutMs: wall, onEvent });
}
