import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readLinuxAtaStatus } from '../../src/linux/linux-ata-status.js';
import { SgIoError } from '../../src/linux/linux-sgio.js';

// A fake runSgIo: records the call and returns the SG_IO result the worker would return for one kernel answer.
function sgIoReturning({ status = 0x02, driverStatus = 0x08, hostStatus = 0, sense = null, throws = null } = {}) {
  const calls = [];
  const runSgIo = async (call) => {
    calls.push(call);
    if (throws) throw throws;
    return { status, senseBytes: sense ?? Buffer.alloc(0), data: Buffer.alloc(0), hostStatus, driverStatus, resid: 0, residValid: true, sbLenWr: (sense ?? []).length };
  };
  runSgIo.calls = calls;
  return runSgIo;
}

// Descriptor-format sense with a SAT ATA Status Return 09h descriptor: status 50h, LBA 23:8 = C24Fh.
const SMART_NORMAL_SENSE = Buffer.from('7201001d0000000e' + '090c00000000000000' + '4f00c24050', 'hex');

test('readLinuxAtaStatus sends SMART RETURN STATUS as the SAT CDB, non-data, on the fd it was given, with the timeout', async () => {
  const runSgIo = sgIoReturning({ sense: SMART_NORMAL_SENSE });
  await readLinuxAtaStatus({ fd: 9, name: 'smart-return-status', runSgIo, timeoutMs: 15000 });
  assert.equal(runSgIo.calls.length, 1);
  assert.equal(runSgIo.calls[0].fd, 9);
  assert.equal(runSgIo.calls[0].direction, 'none', 'non-data');
  assert.equal(runSgIo.calls[0].timeoutMs, 15000);
  assert.equal(Buffer.from(runSgIo.calls[0].cdb).toString('hex'), '85062000da00000000004f00c240b000');
});

test('a normal SMART return reads back as registers: outcome registers, status 50h, LBA C24F00h', async () => {
  const r = await readLinuxAtaStatus({ fd: 9, name: 'smart-return-status', runSgIo: sgIoReturning({ sense: SMART_NORMAL_SENSE }) });
  assert.equal(r.outcome, 'registers');
  assert.equal(r.scsiStatus, 0x02);
  assert.equal(r.registers.status, 0x50);
  assert.equal(r.registers.lba, 0xc24f00n);
});

test('DRIVER_SENSE (08h) is the normal answer to CHECK CONDITION and reads back as registers, also with suggestion bits', async () => {
  for (const driverStatus of [0x08, 0x18]) {
    const r = await readLinuxAtaStatus({ fd: 9, name: 'smart-return-status', runSgIo: sgIoReturning({ sense: SMART_NORMAL_SENSE, driverStatus }) });
    assert.equal(r.outcome, 'registers', `driver_status 0x${driverStatus.toString(16)}`);
    assert.equal(r.driverStatus, driverStatus);
  }
});

test('a driver_status other than DRIVER_SENSE is transport, even when the sense holds a good descriptor', async () => {
  for (const driverStatus of [0x01, 0x02, 0x07]) {
    const r = await readLinuxAtaStatus({ fd: 9, name: 'smart-return-status', runSgIo: sgIoReturning({ sense: SMART_NORMAL_SENSE, driverStatus }) });
    assert.equal(r.outcome, 'transport', `driver_status 0x${driverStatus.toString(16)}`);
    assert.equal(r.registers, null, 'the register return is not trusted');
    assert.match(r.reason, /driver_status/);
  }
});

test('a name outside the status allowlist is refused before any SG_IO call', async () => {
  const runSgIo = sgIoReturning({});
  for (const name of ['sanitize-status', 'identify', 'set-password']) {
    await assert.rejects(readLinuxAtaStatus({ fd: 9, name, runSgIo }), RangeError, name);
  }
  assert.equal(runSgIo.calls.length, 0);
});

test('a CHECK CONDITION with no sense bytes is outcome no-register-return with the reason, not a success', async () => {
  const r = await readLinuxAtaStatus({ fd: 9, name: 'check-power-mode', runSgIo: sgIoReturning({ sense: null }) });
  assert.equal(r.outcome, 'no-register-return');
  assert.equal(r.registers, null);
  assert.equal(r.reason, 'short-sense');
});

test('a sense block with no 09h descriptor is no-register-return, reason no-ata-status-descriptor', async () => {
  const noDesc = Buffer.from('7201001d00000000', 'hex');
  const r = await readLinuxAtaStatus({ fd: 9, name: 'check-power-mode', runSgIo: sgIoReturning({ sense: noDesc }) });
  assert.equal(r.outcome, 'no-register-return');
  assert.equal(r.reason, 'no-ata-status-descriptor');
});

test('a non-zero host_status is outcome transport: the register return is not trusted', async () => {
  const r = await readLinuxAtaStatus({ fd: 9, name: 'smart-return-status', runSgIo: sgIoReturning({ sense: SMART_NORMAL_SENSE, hostStatus: 0x07 }) });
  assert.equal(r.outcome, 'transport');
  assert.equal(r.hostStatus, 0x07);
});

test('an SG_IO failure from the worker (SgIoError with its errno) is thrown; nothing is returned as a result', async () => {
  const err = new SgIoError('SG_IO failed: ioctl returned -1, errno 22', { errno: 22 });
  await assert.rejects(readLinuxAtaStatus({ fd: 9, name: 'check-power-mode', runSgIo: sgIoReturning({ throws: err }) }),
    (e) => e instanceof SgIoError && e.errno === 22);
});

test('the status read goes through runSgIoInWorker: the module imports it and does not call sgIo on the calling thread', () => {
  const src = readFileSync(new URL('../../src/linux/linux-ata-status.js', import.meta.url), 'utf8');
  assert.match(src, /import \{ runSgIoInWorker \} from '\.\/linux-sgio\.js'/);
  assert.doesNotMatch(src, /\bsgIo\(/);
  assert.doesNotMatch(src, /\bioctl\(/);
});
