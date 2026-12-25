import test from 'node:test';
import assert from 'node:assert/strict';
import { readLinuxAtaRegs, readLinuxAtaRead } from '../../src/linux/linux-ata-read.js';
import { decodeNativeMaxRegs, decodeDcoIdentify } from '../../src/ata/ata-hidden.js';
import { runSgIoInWorkerForTest } from '../kits/linux-sgio-testing.js';
import { buildAtaRead } from '../../src/ata/ata-commands.js';
import { buildAtaPassThrough16, PROTOCOL } from '../../src/ata/sat-ata16.js';

// No test here opens a device. openFd and runSgIo are injected; the worker test uses a fake ioctl in a data: module.
const DEV = '/dev/sdb';
const fakeOpen = () => { const log = { opened: [], closed: 0 }; return { log, openFd: async (p) => { log.opened.push(p); return { fd: 7, close: async () => { log.closed++; } }; } }; };

// SAT ATA Status Return descriptor 09h, sense format 72h (sat-ata16.js parseAtaStatusReturn). Byte map: 2 EXTEND,
// 3 ERROR, 4/5 COUNT, 6/7 LBA 31:24/7:0, 8/9 LBA 39:32/15:8, 10/11 LBA 47:40/23:16, 12 DEVICE, 13 STATUS.
function senseFor(lba, { extend = true, status = 0x50, error = 0 } = {}) {
  const L = BigInt(lba), d = Buffer.alloc(14);
  d[0] = 0x09; d[1] = 0x0c; d[2] = extend ? 1 : 0; d[3] = error;
  d[6] = Number((L >> 24n) & 0xffn); d[7] = Number(L & 0xffn); d[8] = Number((L >> 32n) & 0xffn); d[9] = Number((L >> 8n) & 0xffn);
  d[10] = Number((L >> 40n) & 0xffn); d[11] = Number((L >> 16n) & 0xffn);
  d[12] = 0x40; d[13] = status;
  const s = Buffer.alloc(8 + 14); s[0] = 0x72; s[1] = 0x00; s[2] = 0x00; s[3] = 0x1d; s[7] = 14; d.copy(s, 8);
  return s;
}
const sgReply = (sense, over = {}) => ({ status: 0x02, senseBytes: sense, data: Buffer.alloc(0), hostStatus: 0, driverStatus: 0, resid: 0, residValid: true, sbLenWr: sense.length, ...over });

test('get-native-max over SG_IO: SAT CDB 85h, protocol 3 non-data, CK_COND, command 78h, feature 0, device 40h; fd closed after', async () => {
  const { log, openFd } = fakeOpen();
  const seen = [];
  const runSgIo = async (call) => { seen.push(call); return sgReply(senseFor(1000007n)); };
  const r = await readLinuxAtaRegs(DEV, 'get-native-max', { openFd, runSgIo });
  const c = seen[0];
  assert.equal(c.direction, 'none'); assert.equal(c.dataLength, 0); assert.equal(c.fd, 7);
  assert.equal(c.cdb[0], 0x85); assert.equal(c.cdb[1], (3 << 1) | 1, 'protocol 3, EXTEND set for 48-bit');
  assert.equal(c.cdb[2] & 0x20, 0x20, 'CK_COND set');
  assert.equal(c.cdb[13], 0x40); assert.equal(c.cdb[14], 0x78);
  assert.deepEqual([...c.cdb.subarray(3, 7)], [0, 0, 0, 0], 'feature 0000h, count 0');
  assert.deepEqual(log.opened, [DEV]); assert.equal(log.closed, 1);
  assert.equal(decodeNativeMaxRegs('get-native-max', r).maxLba, 1000007n);
});

test('27h over SG_IO is non-data 48-bit (EXTEND), command 27h; a 48-bit LBA above 2^32 decodes through the HOB half', async () => {
  const { openFd } = fakeOpen();
  const big = (1n << 40n) + 77n;
  const seen = [];
  const r = await readLinuxAtaRegs(DEV, 'read-native-max-ext', { openFd, runSgIo: async (c) => { seen.push(c); return sgReply(senseFor(big)); } });
  assert.equal(seen[0].cdb[14], 0x27); assert.equal(seen[0].cdb[1] & 1, 1);
  assert.equal(decodeNativeMaxRegs('read-native-max-ext', r).maxLba, big);
});

test('F8h is refused before any open or SG_IO call (a 28-bit descriptor has no HOB, so bits 27:24 are not checked)', async () => {
  const { log, openFd } = fakeOpen();
  let sent = 0;
  const runSgIo = async () => { sent++; return sgReply(senseFor(5n, { extend: false })); };
  await assert.rejects(() => readLinuxAtaRegs(DEV, 'read-native-max', { openFd, runSgIo }), RangeError, /27:24/);
  assert.equal(sent, 0, 'no SG_IO call'); assert.equal(log.opened.length, 0, 'the device is not opened');
});

test('the pre-send guard requires EXTEND in the CDB of every 48-bit register read, and refuses a 28-bit one', async () => {
  const { regsCdbGuard } = await import('../../src/linux/linux-ata-read.js');
  const spec48 = buildAtaRead('get-native-max'), spec28 = buildAtaRead('read-native-max');
  const cdb48 = buildAtaPassThrough16({ command: spec48.command, feature: spec48.feature, count: 0, lba: 0n, lba48: true, device: spec48.device, protocol: PROTOCOL.NON_DATA, ckCond: true });
  assert.doesNotThrow(() => regsCdbGuard(spec48, cdb48));
  const noExtend = Buffer.from(cdb48); noExtend[1] &= ~1;
  assert.throws(() => regsCdbGuard(spec48, noExtend), /EXTEND/);
  assert.throws(() => regsCdbGuard(spec28, cdb48), /28-bit|F8h/);
});

test('a descriptor that is not extended for a 48-bit command has no HOB: not checked', async () => {
  const { openFd } = fakeOpen();
  await assert.rejects(() => readLinuxAtaRegs(DEV, 'get-native-max', { openFd, runSgIo: async () => sgReply(senseFor(5n, { extend: false })) }), /no HOB/);
});

test('the ATA error or status in the 09h descriptor fails the read; so does a transport error or a missing descriptor', async () => {
  const { openFd } = fakeOpen();
  await assert.rejects(() => readLinuxAtaRegs(DEV, 'get-native-max', { openFd, runSgIo: async () => sgReply(senseFor(1n, { status: 0x51, error: 0x04 })) }), /ATA status 0x51 error 0x04/);
  await assert.rejects(() => readLinuxAtaRegs(DEV, 'get-native-max', { openFd, runSgIo: async () => sgReply(senseFor(1n), { hostStatus: 0x03 }) }), /host_status/);
  await assert.rejects(() => readLinuxAtaRegs(DEV, 'get-native-max', { openFd, runSgIo: async () => sgReply(Buffer.alloc(8, 0)) }), /no ATA status return/);
});

test('register reads are refused for non-SD paths and for names that are not register reads, before any open or SG_IO call', async () => {
  const { log, openFd } = fakeOpen();
  let called = 0; const runSgIo = async () => { called++; return sgReply(senseFor(1n)); };
  await assert.rejects(() => readLinuxAtaRegs('/dev/nvme0n1', 'get-native-max', { openFd, runSgIo }), RangeError);
  await assert.rejects(() => readLinuxAtaRegs(DEV, 'identify', { openFd, runSgIo }), RangeError);
  await assert.rejects(() => readLinuxAtaRegs(DEV, 'sanitize-status', { openFd, runSgIo }), RangeError);
  await assert.rejects(() => readLinuxAtaRegs(DEV, 'dco-identify', { openFd, runSgIo }), RangeError);
  assert.equal(called, 0); assert.equal(log.opened.length, 0);
});

test('dco-identify over SG_IO is data-in PIO (protocol 4), command B1h, feature C2h, count 1, 512 bytes', async () => {
  const { log, openFd } = fakeOpen();
  const seen = [];
  const block = Buffer.alloc(512, 0x11);
  const r = await readLinuxAtaRead(DEV, 'dco-identify', undefined, { openFd, runSgIo: async (c) => { seen.push(c); return { status: 0, senseBytes: Buffer.alloc(0), data: block, hostStatus: 0, driverStatus: 0, resid: 0, residValid: true }; } });
  const c = seen[0];
  assert.equal(c.direction, 'from-dev'); assert.equal(c.dataLength, 512);
  assert.equal(c.cdb[0], 0x85); assert.equal(c.cdb[1], 4 << 1, 'protocol 4, no EXTEND');
  assert.equal(c.cdb[2], 0x0e, 'T_DIR in, BYTE_BLOCK, T_LENGTH in COUNT');
  assert.equal(c.cdb[4], 0xc2); assert.equal(c.cdb[6], 1); assert.equal(c.cdb[14], 0xb1);
  assert.equal(r.raw.length, 512); assert.deepEqual(log.opened, [DEV]); assert.equal(log.closed, 1);
});

test('dco-identify over SG_IO: a check condition, a short transfer or a blank block is refused', async () => {
  const { openFd } = fakeOpen();
  const block = Buffer.alloc(512, 0x11);
  const cases = [
    [{ status: 0x02, data: block }, /SCSI status 0x02/],
    [{ status: 0, data: block, resid: 4, residValid: true }, /resid/],
    [{ status: 0, data: Buffer.alloc(512, 0) }, /all-zero/],
  ];
  for (const [over, re] of cases) {
    await assert.rejects(() => readLinuxAtaRead(DEV, 'dco-identify', undefined, { openFd, runSgIo: async () => ({ senseBytes: Buffer.alloc(0), hostStatus: 0, driverStatus: 0, resid: 0, residValid: true, ...over }) }), re);
  }
});

test('the SG_IO path with a fake ioctl module: runSgIoInWorker runs the register read on a worker and the decode gets the LBA back', async () => {
  // The fake fills the sense buffer with a 09h descriptor for LBA 1,000,007 (48-bit, EXTEND) and reports CHECK CONDITION.
  const FAKE = `data:text/javascript,${encodeURIComponent(`
export function createIoctl() {
  return (fd, request, hdr) => {
    const L = 1000007, d = Buffer.alloc(14);
    d[0] = 0x09; d[1] = 0x0c; d[2] = 1; d[7] = L & 0xff; d[9] = (L >> 8) & 0xff; d[11] = (L >> 16) & 0xff; d[12] = 0x40; d[13] = 0x50;
    const s = hdr.sbp; s[0] = 0x72; s[7] = 14; d.copy(s, 8);
    hdr.status = 0x02; hdr.host_status = 0; hdr.driver_status = 0x08; hdr.resid = 0; hdr.sb_len_wr = 22;
    return { ret: 0, errno: 0 };
  };
}`)}`;
  const { openFd } = fakeOpen();
  const r = await readLinuxAtaRegs(DEV, 'get-native-max', {
    openFd,
    runSgIo: (call) => runSgIoInWorkerForTest({ ...call, ioctlModule: FAKE, createExport: 'createIoctl' }),
  });
  assert.equal(decodeNativeMaxRegs('get-native-max', r).maxLba, 1000007n);
});

test('dco-identify bytes decode with the same DCO rules as Windows: a valid block gives its max LBA', async () => {
  const { openFd } = fakeOpen();
  const block = Buffer.alloc(512); block.writeUInt16LE(2, 0); block.writeUInt32LE(1000007, 6);
  let sum = 0; for (let i = 0; i < 310; i++) sum += block[i]; block[510] = 0xa5; sum += 0xa5;
  block[511] = (-sum) & 0xff;
  const r = await readLinuxAtaRead(DEV, 'dco-identify', undefined, { openFd, runSgIo: async () => ({ status: 0, data: block, hostStatus: 0, driverStatus: 0, resid: 0, residValid: true, senseBytes: Buffer.alloc(0) }) });
  assert.equal(decodeDcoIdentify(r.raw).maxLba, 1000007n);
});
