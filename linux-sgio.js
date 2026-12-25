// Linux SG_IO: one ioctl(fd, SG_IO, &sg_io_hdr) call, the only native call in Flash Eraser
// (Koffi, for SG_IO only). Layout facts from the kernel header include/scsi/sg.h (Linux master,
// fetched 2026-11-22; GPL-2.0 header, facts only). The struct is LP64 (x86-64 and arm64) and is
// asserted in linux-sgio.test.js against a natural-alignment derivation (88 bytes).
//
import { SgIoError, spawnSgIoWorker } from './linux-sgio-spawn.js';
export { SgIoError };

// Koffi is loaded only by loadLinuxIoctl, only on Linux, and only on x64 or arm64. Nothing here opens a
// device: callers pass an fd they own. sgIo itself never loads Koffi; it takes the ioctl function.
// Every call is synchronous and bounded by timeoutMs, which the kernel enforces.

export const SG_IO = 0x2285;
export const SG_INTERFACE_ID = 0x53;                       // 'S'
export const SG_DXFER = Object.freeze({ none: -1, 'to-dev': -2, 'from-dev': -3 });
export const SG_IO_HDR_SIZE = 88;
export const SG_IO_HDR_OFFSETS = Object.freeze({
  interface_id: 0, dxfer_direction: 4, cmd_len: 8, mx_sb_len: 9, iovec_count: 10, dxfer_len: 12,
  dxferp: 16, cmdp: 24, sbp: 32, timeout: 40, flags: 44, pack_id: 48, usr_ptr: 56,
  status: 64, masked_status: 65, msg_status: 66, sb_len_wr: 67, host_status: 68, driver_status: 70,
  resid: 72, duration: 76, info: 80,
});
export const SG_SENSE_LEN = 64;
const MAX_DATA = 1 << 20;
// sg_io_hdr.timeout is 32 bits of milliseconds. Above 2^31-1 the kernel's msecs_to_jiffies gives its largest offset.
const MAX_TIMEOUT_MS = 0xffff_ffff;
const MAX_FD = 0x7fff_ffff;

// The struct as Koffi sees it. Pointer members are typed 'void *'; a Buffer or null is passed for each.
// Cached per Koffi module object, because Koffi refuses to declare the same struct name twice.
const declared = new WeakMap();
export function declareSgIoHdr(koffi) {
  if (declared.has(koffi)) return declared.get(koffi);
  const type = koffi.struct('sg_io_hdr_t', {
    interface_id: 'int', dxfer_direction: 'int', cmd_len: 'uint8', mx_sb_len: 'uint8',
    iovec_count: 'uint16', dxfer_len: 'uint32', dxferp: 'void *', cmdp: 'void *', sbp: 'void *',
    timeout: 'uint32', flags: 'uint32', pack_id: 'int', usr_ptr: 'void *',
    status: 'uint8', masked_status: 'uint8', msg_status: 'uint8', sb_len_wr: 'uint8',
    host_status: 'uint16', driver_status: 'uint16', resid: 'int', duration: 'uint32', info: 'uint32',
  });
  declared.set(koffi, type);
  return type;
}

// Returns ioctl(fd, request, hdr) -> { ret, errno } bound to libc through Koffi. Linux only, LP64 only.
// The ioctl declaration is non-variadic: glibc's variadic ioctl passes one pointer in the same register,
// so the call is the same on x86-64 and arm64. errno is read right after the call on this thread.
export async function loadLinuxIoctl({ platform = process.platform, arch = process.arch, importKoffi = () => import('koffi') } = {}) {
  if (platform !== 'linux') throw new Error('SG_IO is Linux only; Koffi is not loaded on this platform');
  if (arch !== 'x64' && arch !== 'arm64') throw new Error(`SG_IO header layout is LP64 only (x64 or arm64), not ${arch}`);
  let mod;
  try { mod = await importKoffi(); }
  catch (cause) { throw new Error('Koffi is not installed; run npm install on Linux (package koffi)', { cause }); }
  const koffi = mod?.default ?? mod;
  declareSgIoHdr(koffi);
  const libc = koffi.load('libc.so.6');
  const ioctlFn = libc.func('int ioctl(int fd, unsigned long request, _Inout_ sg_io_hdr_t *hdr)');
  return (fd, request, hdr) => {
    const ret = ioctlFn(fd, request, hdr);
    return { ret, errno: ret === -1 ? koffi.errno() : 0 };
  };
}

// One SG_IO call. Validates every input, builds the header (buffers owned here), calls ioctl, and returns
// what the kernel wrote. A failed ioctl throws SgIoError; a SCSI or host error is returned for the caller.
//
// BLOCKING: sgIo is synchronous. The kernel holds the calling thread for up to timeoutMs (a slow ATA
// command can take that long). Do not call it on the server's event loop: go through runSgIoInWorker
// (below), which runs the same call on a worker_thread. This is required before any wiring into server.js.
export function sgIo({ fd, cdb, direction, dataLength = 0, dataOut = null, timeoutMs, senseLength = SG_SENSE_LEN, ioctl } = {}) {
  if (!Number.isInteger(fd) || fd < 0 || fd > MAX_FD) throw new RangeError('fd must be a non-negative integer');
  if (!Object.hasOwn(SG_DXFER, direction)) throw new RangeError(`direction must be one of ${Object.keys(SG_DXFER).join(', ')}`);
  if (!(cdb instanceof Uint8Array) || cdb.length < 6 || cdb.length > 16) throw new RangeError('CDB must be 6 to 16 bytes');
  if (!Number.isInteger(dataLength) || dataLength < 0 || dataLength > MAX_DATA) throw new RangeError(`dataLength must be 0 to ${MAX_DATA}`);
  if (direction === 'none' && dataLength !== 0) throw new RangeError('a non-data command takes no data length');
  if (direction === 'to-dev' && (!(dataOut instanceof Uint8Array) || dataOut.length !== dataLength)) throw new RangeError('to-dev needs dataOut of exactly dataLength bytes');
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS) throw new RangeError('timeoutMs must be an integer from 1 to 2^32-1');
  if (!Number.isInteger(senseLength) || senseLength < 1 || senseLength > 255) throw new RangeError('senseLength must be 1 to 255');
  if (typeof ioctl !== 'function') throw new TypeError('an ioctl function is required (loadLinuxIoctl on Linux)');

  const cdbBuf = Buffer.from(cdb);
  const data = direction === 'to-dev' ? Buffer.from(dataOut) : Buffer.alloc(dataLength);
  const sense = Buffer.alloc(senseLength);
  const hdr = {
    interface_id: SG_INTERFACE_ID, dxfer_direction: SG_DXFER[direction], cmd_len: cdbBuf.length,
    mx_sb_len: senseLength, iovec_count: 0, dxfer_len: dataLength, dxferp: dataLength > 0 ? data : null,
    cmdp: cdbBuf, sbp: sense, timeout: timeoutMs, flags: 0, pack_id: 0, usr_ptr: null,
    status: 0, masked_status: 0, msg_status: 0, sb_len_wr: 0, host_status: 0, driver_status: 0,
    resid: 0, duration: 0, info: 0,
  };
  const res = ioctl(fd, SG_IO, hdr);
  if (!res || typeof res.ret !== 'number') throw new SgIoError('ioctl returned no result');
  if (res.ret !== 0) {
    throw new SgIoError(`SG_IO failed: ioctl returned ${res.ret}, errno ${res.errno}`, { errno: res.ret === -1 ? res.errno : null });
  }

  const sbWritten = Math.min(Math.max(0, hdr.sb_len_wr), senseLength);
  const resid = hdr.resid;
  const residValid = Number.isInteger(resid) && resid >= 0 && resid <= dataLength;
  const outData = direction === 'from-dev' && residValid ? Buffer.from(data.subarray(0, dataLength - resid)) : Buffer.alloc(0);
  return {
    status: hdr.status,
    senseBytes: Buffer.from(sense.subarray(0, sbWritten)),
    data: outData,
    hostStatus: hdr.host_status,
    driverStatus: hdr.driver_status,
    resid,
    residValid,
    sbLenWr: hdr.sb_len_wr,
  };
}

// Runs one sgIo call on a worker_thread (worker entry: linux-sgio-worker.js), so a blocking SG_IO does not stall the
// caller. The worker always loads the real loader (loadLinuxIoctl, the Koffi binding). There is no module parameter:
// A caller cannot choose the code the worker imports; an ioctlModule or createExport key is refused.
// wallTimeoutMs (default timeoutMs + 5 s) stops a worker that does not answer. The promise settles only at the
// Worker's 'exit', so the caller's fd close runs after the kernel has returned from the ioctl.
const WORKER_ENTRY = new URL('./linux-sgio-worker.js', import.meta.url);

export function runSgIoInWorker({ wallTimeoutMs, ...call } = {}) {
  if (Object.hasOwn(call, 'ioctlModule') || Object.hasOwn(call, 'createExport')) return Promise.reject(new TypeError('runSgIoInWorker takes no ioctl module: the worker always loads the real loader'));
  const wall = wallTimeoutMs ?? (Number.isInteger(call.timeoutMs) ? call.timeoutMs : 0) + 5000;
  if (!Number.isInteger(wall) || wall < 1) return Promise.reject(new RangeError('wallTimeoutMs must be a positive integer'));
  return spawnSgIoWorker({ entry: WORKER_ENTRY, workerData: { call }, wallTimeoutMs: wall });
}
