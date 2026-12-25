import test from 'node:test';
import { readRepo } from '../kits/source.js';
import assert from 'node:assert/strict';
import {
  SG_IO, SG_INTERFACE_ID, SG_DXFER, SG_IO_HDR_SIZE, SG_IO_HDR_OFFSETS, SG_SENSE_LEN,
  sgIo, loadLinuxIoctl, SgIoError,
} from '../../src/linux/linux-sgio.js';

// Independent derivation of struct sg_io_hdr (include/scsi/sg.h, Linux kernel master, fetched 2026-11-22).
// Field order and types from the header, offsets from natural
// alignment on LP64 (x86-64 and arm64): each field aligns to its own size; the size rounds up to 8.
// The table in linux-sgio.js is checked against this derivation, not against itself.
const SG_IO_HDR_FIELDS = [
  ['interface_id', 4, 4], ['dxfer_direction', 4, 4], ['cmd_len', 1, 1], ['mx_sb_len', 1, 1],
  ['iovec_count', 2, 2], ['dxfer_len', 4, 4], ['dxferp', 8, 8], ['cmdp', 8, 8], ['sbp', 8, 8],
  ['timeout', 4, 4], ['flags', 4, 4], ['pack_id', 4, 4], ['usr_ptr', 8, 8],
  ['status', 1, 1], ['masked_status', 1, 1], ['msg_status', 1, 1], ['sb_len_wr', 1, 1],
  ['host_status', 2, 2], ['driver_status', 2, 2], ['resid', 4, 4], ['duration', 4, 4], ['info', 4, 4],
];
function deriveLp64(fields) {
  let off = 0; let maxAlign = 1; const offsets = {};
  for (const [name, size, align] of fields) {
    off = Math.ceil(off / align) * align;
    offsets[name] = off;
    off += size;
    maxAlign = Math.max(maxAlign, align);
  }
  return { offsets, size: Math.ceil(off / maxAlign) * maxAlign };
}

test('sg_io_hdr_t is 88 bytes on LP64 (design section 1.5: sizeof 88 on x86-64)', () => {
  assert.equal(SG_IO_HDR_SIZE, 88);
  assert.equal(deriveLp64(SG_IO_HDR_FIELDS).size, 88);
});

test('every sg_io_hdr_t offset in the table equals the natural-alignment derivation on LP64', () => {
  const derived = deriveLp64(SG_IO_HDR_FIELDS).offsets;
  assert.deepEqual({ ...SG_IO_HDR_OFFSETS }, derived);
});

test('pointer members sit at 16 (dxferp), 24 (cmdp), 32 (sbp) and 56 (usr_ptr, after 4 bytes of pack_id padding)', () => {
  assert.equal(SG_IO_HDR_OFFSETS.dxferp, 16);
  assert.equal(SG_IO_HDR_OFFSETS.cmdp, 24);
  assert.equal(SG_IO_HDR_OFFSETS.sbp, 32);
  assert.equal(SG_IO_HDR_OFFSETS.usr_ptr, 56);
});

test('SG_IO is 0x2285 and the interface id is the ASCII letter S (0x53)', () => {
  assert.equal(SG_IO, 0x2285);
  assert.equal(SG_INTERFACE_ID, 0x53);
});

test('the transfer directions are the sg.h values SG_DXFER_NONE -1, TO_DEV -2, FROM_DEV -3', () => {
  assert.deepEqual({ ...SG_DXFER }, { none: -1, 'to-dev': -2, 'from-dev': -3 });
});

test('the sense buffer length used is 64, within the 8-bit mx_sb_len field', () => {
  assert.equal(SG_SENSE_LEN, 64);
  assert.ok(SG_SENSE_LEN <= 255);
});

// ---- Lazy Koffi load ---------------------------------------------------------------------------

test('on win32 the Koffi loader refuses and never imports koffi', async () => {
  let imported = 0;
  await assert.rejects(
    loadLinuxIoctl({ platform: 'win32', arch: 'x64', importKoffi: async () => { imported++; return {}; } }),
    /Linux only/,
  );
  assert.equal(imported, 0);
});

test('on darwin the loader also refuses without importing koffi', async () => {
  let imported = 0;
  await assert.rejects(loadLinuxIoctl({ platform: 'darwin', arch: 'arm64', importKoffi: async () => { imported++; return {}; } }), /Linux only/);
  assert.equal(imported, 0);
});

test('on 32-bit Linux the loader refuses: the table is LP64 only (the ia32 size is 64)', async () => {
  let imported = 0;
  await assert.rejects(loadLinuxIoctl({ platform: 'linux', arch: 'ia32', importKoffi: async () => { imported++; return {}; } }), /LP64/);
  assert.equal(imported, 0);
});

test('a missing koffi package is a named error, not a crash in a later call', async () => {
  await assert.rejects(
    loadLinuxIoctl({ platform: 'linux', arch: 'x64', importKoffi: async () => { throw new Error('Cannot find package koffi'); } }),
    /Koffi is not installed/,
  );
});

// ---- sgIo argument validation (fake ioctl; nothing is opened) -----------------------------------

const neverCalled = () => { throw new Error('ioctl must not be called'); };

test('sgIo refuses a bad fd (negative, fractional, or not a number) before any call', () => {
  for (const fd of [-1, 1.5, '3', null, 0x8000_0000]) {
    assert.throws(() => sgIo({ fd, cdb: Buffer.alloc(12), direction: 'none', timeoutMs: 1000, ioctl: neverCalled }), RangeError, String(fd));
  }
});

test('sgIo refuses a direction outside the allowlist', () => {
  for (const direction of ['both', 'DATA_IN', -3, undefined]) {
    assert.throws(() => sgIo({ fd: 3, cdb: Buffer.alloc(12), direction, timeoutMs: 1000, ioctl: neverCalled }), RangeError, String(direction));
  }
});

test('sgIo refuses a CDB shorter than 6 or longer than 16 bytes', () => {
  assert.throws(() => sgIo({ fd: 3, cdb: Buffer.alloc(5), direction: 'none', timeoutMs: 1000, ioctl: neverCalled }), RangeError);
  assert.throws(() => sgIo({ fd: 3, cdb: Buffer.alloc(17), direction: 'none', timeoutMs: 1000, ioctl: neverCalled }), RangeError);
});

test('sgIo refuses a data length that is negative, fractional, above 1 MiB, or nonzero for a non-data command', () => {
  for (const dataLength of [-1, 1.5, (1 << 20) + 1]) {
    assert.throws(() => sgIo({ fd: 3, cdb: Buffer.alloc(16), direction: 'from-dev', dataLength, timeoutMs: 1000, ioctl: neverCalled }), RangeError, String(dataLength));
  }
  assert.throws(() => sgIo({ fd: 3, cdb: Buffer.alloc(16), direction: 'none', dataLength: 512, timeoutMs: 1000, ioctl: neverCalled }), RangeError);
});

test('sgIo refuses a timeout that is zero, fractional, or above 2^31-1 milliseconds', () => {
  for (const timeoutMs of [0, -5, 1.5, 0x1_0000_0000, NaN, Infinity]) {
    assert.throws(() => sgIo({ fd: 3, cdb: Buffer.alloc(16), direction: 'none', timeoutMs, ioctl: neverCalled }), RangeError, String(timeoutMs));
  }
});

test('sgIo refuses to run without an ioctl function (it never loads Koffi by itself)', () => {
  assert.throws(() => sgIo({ fd: 3, cdb: Buffer.alloc(16), direction: 'none', timeoutMs: 1000 }), TypeError);
});

test('to-dev needs a data-out Buffer of exactly dataLength bytes', () => {
  assert.throws(() => sgIo({ fd: 3, cdb: Buffer.alloc(16), direction: 'to-dev', dataLength: 512, timeoutMs: 1000, ioctl: neverCalled }), RangeError);
  assert.throws(() => sgIo({ fd: 3, cdb: Buffer.alloc(16), direction: 'to-dev', dataLength: 512, dataOut: Buffer.alloc(100), timeoutMs: 1000, ioctl: neverCalled }), RangeError);
});

// ---- sgIo with a fake kernel ---------------------------------------------------------------------

// The fake reads the header object the way the kernel reads sg_io_hdr_t, writes results into it and into the
// buffers the pointers name, and returns the ioctl result. It records what it saw.
function fakeKernel(script) {
  const seen = [];
  const fn = (fd, request, hdr) => {
    seen.push({ fd, request, hdr: { ...hdr, dxferp: hdr.dxferp, cmdp: hdr.cmdp, sbp: hdr.sbp } });
    return script(hdr, seen.length);
  };
  fn.seen = seen;
  return fn;
}

test('sgIo passes the fd, SG_IO and a header with the CDB copied, the direction, lengths, timeout and 64-byte sense', () => {
  const cdb = Buffer.from('85062000da00000000004f00c240b000', 'hex');
  const kernel = fakeKernel(() => ({ ret: 0, errno: 0 }));
  sgIo({ fd: 7, cdb, direction: 'none', timeoutMs: 15000, ioctl: kernel });
  const [call] = kernel.seen;
  assert.equal(call.fd, 7);
  assert.equal(call.request, SG_IO);
  assert.equal(call.hdr.interface_id, SG_INTERFACE_ID);
  assert.equal(call.hdr.dxfer_direction, -1);
  assert.equal(call.hdr.cmd_len, 16);
  assert.equal(call.hdr.mx_sb_len, 64);
  assert.equal(call.hdr.dxfer_len, 0);
  assert.equal(call.hdr.timeout, 15000);
  assert.deepEqual([...call.hdr.cmdp], [...cdb]);
  assert.notEqual(call.hdr.cmdp, cdb, 'the CDB is copied, not aliased');
});

test('from-dev sets dxfer_direction -3 and a data Buffer of dataLength; the returned data is dataLength minus resid', () => {
  const kernel = fakeKernel((hdr) => {
    hdr.dxferp.fill(0x5a);
    hdr.status = 0x00; hdr.resid = 0; hdr.host_status = 0; hdr.driver_status = 0; hdr.sb_len_wr = 0;
    return { ret: 0, errno: 0 };
  });
  const r = sgIo({ fd: 3, cdb: Buffer.alloc(12), direction: 'from-dev', dataLength: 512, timeoutMs: 1000, ioctl: kernel });
  assert.equal(kernel.seen[0].hdr.dxfer_direction, -3);
  assert.equal(r.data.length, 512);
  assert.equal(r.data[0], 0x5a);
  assert.equal(r.residValid, true);
});

test('a CHECK CONDITION fixture: status 02h, driver status 08h, resid 4 of 512, a 22-byte sense block', () => {
  // Descriptor-format sense: 72h, key 01h, ASC/ASCQ 00h/1Dh, additional length 0Eh (22 bytes), then descriptor 09h.
  const sense = Buffer.from('7201001d0000000e' + '090c00000000000000' + '4f00c24050', 'hex');
  const kernel = fakeKernel((hdr) => {
    sense.copy(hdr.sbp, 0, 0, sense.length);
    hdr.status = 0x02; hdr.driver_status = 0x08; hdr.host_status = 0; hdr.sb_len_wr = sense.length; hdr.resid = 4;
    return { ret: 0, errno: 0 };
  });
  const r = sgIo({ fd: 3, cdb: Buffer.alloc(16), direction: 'from-dev', dataLength: 512, timeoutMs: 1000, ioctl: kernel });
  assert.equal(r.status, 0x02);
  assert.equal(r.driverStatus, 0x08);
  assert.equal(r.hostStatus, 0);
  assert.equal(r.resid, 4);
  assert.equal(r.data.length, 508);
  assert.deepEqual([...r.senseBytes], [...sense]);
});

test('sb_len_wr above the buffer is clamped to the 64-byte sense buffer; sense is never read past it', () => {
  const kernel = fakeKernel((hdr) => { hdr.sb_len_wr = 200; hdr.status = 0x02; return { ret: 0, errno: 0 }; });
  const r = sgIo({ fd: 3, cdb: Buffer.alloc(16), direction: 'none', timeoutMs: 1000, ioctl: kernel });
  assert.equal(r.senseBytes.length, 64);
});

test('a resid larger than the transfer is not trusted: no data is returned and residValid is false', () => {
  const kernel = fakeKernel((hdr) => { hdr.resid = 600; hdr.status = 0; return { ret: 0, errno: 0 }; });
  const r = sgIo({ fd: 3, cdb: Buffer.alloc(16), direction: 'from-dev', dataLength: 512, timeoutMs: 1000, ioctl: kernel });
  assert.equal(r.residValid, false);
  assert.equal(r.data.length, 0);
});

test('ioctl returning -1 is surfaced as SgIoError carrying the errno, never a silent success', () => {
  const kernel = fakeKernel(() => ({ ret: -1, errno: 13 }));
  assert.throws(() => sgIo({ fd: 3, cdb: Buffer.alloc(16), direction: 'none', timeoutMs: 1000, ioctl: kernel }), (e) => {
    assert.ok(e instanceof SgIoError);
    assert.equal(e.errno, 13);
    assert.equal(e.code, 'SG_IO_FAILED');
    return true;
  });
});

test('a host_status or driver_status error is returned to the caller unchanged, not turned into success', () => {
  const kernel = fakeKernel((hdr) => { hdr.host_status = 0x03; hdr.driver_status = 0x00; hdr.status = 0; return { ret: 0, errno: 0 }; });
  const r = sgIo({ fd: 3, cdb: Buffer.alloc(16), direction: 'none', timeoutMs: 1000, ioctl: kernel });
  assert.equal(r.hostStatus, 0x03);
});

// ---- Koffi agreement (Linux with koffi installed; skipped elsewhere) ----------------------------

const koffiSkip = process.platform === 'linux' ? false : 'Linux only: Koffi is loaded only on Linux';

test('Koffi agrees with the table: sizeof and offsetof of sg_io_hdr_t equal 88 and the table offsets', { skip: koffiSkip }, async () => {
  const { declareSgIoHdr } = await import('../../src/linux/linux-sgio.js');
  const koffi = (await import('koffi')).default;
  const T = declareSgIoHdr(koffi);
  assert.equal(koffi.sizeof(T), SG_IO_HDR_SIZE);
  for (const [name, off] of Object.entries(SG_IO_HDR_OFFSETS)) assert.equal(koffi.offsetof(T, name), off, name);
});

// ---- runSgIoInWorker: sgIo on a real worker_thread -----------------------------------------------
// The fake ioctl lives in a data: module that the TEST-ONLY worker entry imports (linux-sgio-testing.js). The
// production path takes no module: it always loads the real loader (findings 4 and 5).
// sgIo is synchronous and blocks for up to its timeout; the helper keeps that off the server thread.
import { runSgIoInWorkerForTest } from '../kits/linux-sgio-testing.js';
import { readFileSync, existsSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

const moduleUrl = (src) => `data:text/javascript,${encodeURIComponent(src)}`;
// A fake ioctl that blocks the worker thread in a native call, like a slow SG_IO. spawnSync waits on a child process
// for ~800 ms; worker.terminate() cannot interrupt that native wait (an Atomics.wait fake would be interrupted by V8).
const BLOCK_MARK = join(tmpdir(), `fe-sgio-block-${process.pid}-${Date.now()}.txt`);
const BLOCK_KERNEL = moduleUrl(`
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
export function createIoctl() {
  return (fd, request, hdr) => {
    writeFileSync(${JSON.stringify(BLOCK_MARK)}, String(Date.now()));   // the moment the call is really in the block
    // A spawn that fails at once returns at once and would look like a block that ended early (seen once, in a full
    // parallel run): retry it, and if it still did not run, fail with its cause instead of passing.
    let r = null;
    for (let i = 0; i < 3 && !(r && !r.error && r.status === 0); i++) r = spawnSync(process.execPath, ['-e', 'Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1500)']);
    if (!r || r.error || r.status !== 0) throw new Error('blocking child did not run: ' + (r?.error?.code ?? r?.status));
    hdr.status = 0; hdr.driver_status = 0; hdr.host_status = 0; hdr.resid = 0; hdr.sb_len_wr = 0;
    return { ret: 0, errno: 0 };
  };
}`);
const FAKE_KERNEL = moduleUrl(`
import { isMainThread } from 'node:worker_threads';
export function createIoctl() {
  return (fd, request, hdr) => {
    if (fd === 99) return { ret: -1, errno: 22 };
    hdr.status = isMainThread ? 0xee : 0x02;          // 0x02 only when the call runs on a worker thread
    hdr.driver_status = 0x08; hdr.host_status = 0; hdr.resid = 0; hdr.sb_len_wr = 2;
    hdr.sbp[0] = 0x70; hdr.sbp[1] = 0x05;
    if (hdr.dxferp) hdr.dxferp.fill(0x3c);
    return { ret: 0, errno: 0 };
  };
}`);
test('runSgIoInWorker runs the call on a worker thread and returns the same result shape', async () => {
  const r = await runSgIoInWorkerForTest({ ioctlModule: FAKE_KERNEL, createExport: 'createIoctl', fd: 5, cdb: Buffer.alloc(16), direction: 'from-dev', dataLength: 512, timeoutMs: 1000 });
  assert.equal(r.status, 0x02, 'the fake reports 02h only when it runs off the main thread');
  assert.ok(Buffer.isBuffer(r.data) && r.data.length === 512 && r.data[0] === 0x3c);
  assert.deepEqual([...r.senseBytes], [0x70, 0x05]);
  assert.equal(r.residValid, true);
});

test('an ioctl failure inside the worker comes back as SgIoError with its errno', async () => {
  const { SgIoError: Err } = await import('../../src/linux/linux-sgio.js');
  await assert.rejects(runSgIoInWorkerForTest({ ioctlModule: FAKE_KERNEL, createExport: 'createIoctl', fd: 99, cdb: Buffer.alloc(16), direction: 'none', timeoutMs: 1000 }),
    (e) => e instanceof Err && e.errno === 22 && e.code === 'SG_IO_FAILED');
});

test('an argument refused by sgIo inside the worker comes back as RangeError, not a crash', async () => {
  await assert.rejects(runSgIoInWorkerForTest({ ioctlModule: FAKE_KERNEL, createExport: 'createIoctl', fd: -1, cdb: Buffer.alloc(16), direction: 'none', timeoutMs: 1000 }), RangeError);
});

// The wall-clock stop terminates the worker, but the reject waits for its 'exit' event. A worker blocked in
// SG_IO still holds the fd, so the caller's finally (which closes the fd) must run only after the worker has exited.
test('a worker stopped at its wall-clock limit rejects only after it exits, so the fd is closed after the ioctl returns', async () => {
  const { SgIoError: Err } = await import('../../src/linux/linux-sgio.js');
  const events = [];
  rmSync(BLOCK_MARK, { force: true });
  let rejectedAt = 0;
  try {
    // 400 ms leaves time for the worker to load and enter the block even in a loaded parallel run.
    await runSgIoInWorkerForTest({ ioctlModule: BLOCK_KERNEL, createExport: 'createIoctl', fd: 5, cdb: Buffer.alloc(16), direction: 'none', timeoutMs: 5000, wallTimeoutMs: 400, onEvent: (e) => events.push(e) });
    events.push('resolved');
  } catch (e) {
    rejectedAt = Date.now();
    events.push(e instanceof Err && /wall-clock/.test(e.message) ? 'reject' : `other:${e?.message}`);
  } finally {
    events.push('caller-close');
  }
  assert.deepEqual(events, ['wall-timeout', 'exit', 'reject', 'caller-close']);
  // If the worker was stopped before it reached the call, nothing was in flight and an early exit is right.
  // If it was in the block, the reject must come after the block returned (about 1500 ms after entry).
  if (existsSync(BLOCK_MARK)) {
    const entered = Number(readFileSync(BLOCK_MARK, 'utf8'));
    rmSync(BLOCK_MARK, { force: true });
    assert.ok(rejectedAt - entered >= 1200, `the reject waited for the blocked ioctl to return (${rejectedAt - entered} ms after entry)`);
  }
});

test('a worker that answers in time is not stopped, and its result is not delayed by the wall timer', async () => {
  const events = [];
  const r = await runSgIoInWorkerForTest({ ioctlModule: FAKE_KERNEL, createExport: 'createIoctl', fd: 5, cdb: Buffer.alloc(16), direction: 'from-dev', dataLength: 512, timeoutMs: 1000, wallTimeoutMs: 5000, onEvent: (e) => events.push(e) });
  assert.equal(r.data.length, 512);
  assert.deepEqual(events, ['message', 'exit']);
});

// The server path has no module parameter. It refuses one before any worker starts.
test('runSgIoInWorker refuses an ioctlModule or createExport argument before any worker starts', async () => {
  const { runSgIoInWorker } = await import('../../src/linux/linux-sgio.js');
  const base = { fd: 5, cdb: Buffer.alloc(16), direction: 'none', timeoutMs: 1000 };
  await assert.rejects(runSgIoInWorker({ ...base, ioctlModule: FAKE_KERNEL }), TypeError);
  await assert.rejects(runSgIoInWorker({ ...base, createExport: 'createIoctl' }), TypeError);
  await assert.rejects(runSgIoInWorker({ ...base, ioctlModule: 'C:/not-a-url.js' }), TypeError);
});

test('the production worker entry imports only linux-sgio.js and reads no module name from workerData', () => {
  const src = readFileSync(new URL('../../src/linux/linux-sgio-worker.js', import.meta.url), 'utf8');
  assert.match(src, /from '\.\/linux-sgio\.js'/);
  assert.doesNotMatch(src, /ioctlModule|createExport|import\(/);
});

test('the test-only worker entry and harness are not in the shipped files list, and no shipped module imports them', () => {
  const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));
  const testOnly = ['linux-sgio-testing.js', 'linux-sgio-worker-fixture.js'];
  for (const name of testOnly) assert.equal(pkg.files.some((f) => f.endsWith(name)), false, `${name} must not ship`);
  for (const name of pkg.files.filter((f) => f.endsWith('.js'))) {
    const src = readRepo(name);
    for (const t of testOnly) assert.equal(new RegExp(`from ['"][^'"]*/${t.replace('.', '\\.')}['"]`).test(src), false, `${name} imports ${t}`);
  }
});

test('on win32 the default worker loads the real loader, which refuses before any call (Koffi never loads)', { skip: process.platform === 'win32' ? false : 'win32 only' }, async () => {
  const { runSgIoInWorker } = await import('../../src/linux/linux-sgio.js');
  await assert.rejects(runSgIoInWorker({ fd: 5, cdb: Buffer.alloc(16), direction: 'none', timeoutMs: 1000 }), /Linux only/);
});
