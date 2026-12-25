// The fixed SCSI definitions, byte for byte, and the decoders of what they return.
import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeMedia, MAX_TRANSFER, SCSI_COMMAND_NAMES, definedCommand, decodeInquiry, decodeReadCapacity16, decodeSupport, decodeVpdDeviceId, decodeVpdSerial, scsiCommand } from '../../src/scsi/scsi-commands.js';
import { ScsiSim } from '../../simulator/scsi-sim.js';

const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join(' ');

test('every definition is these bytes', () => {
  const cdbs = Object.fromEntries(SCSI_COMMAND_NAMES.map((n) => [n, hex(scsiCommand(n).cdb)]));
  assert.deepEqual(cdbs, {
    'inquiry': '12 00 00 00 60 00',
    'vpd-serial': '12 01 80 00 fc 00',
    'vpd-device-id': '12 01 83 04 00 00',
    'vpd-block-characteristics': '12 01 b1 00 40 00',
    'support-overwrite': 'a3 0c 03 48 00 01 00 00 00 40 00 00',
    'support-block-erase': 'a3 0c 03 48 00 02 00 00 00 40 00 00',
    'support-crypto-erase': 'a3 0c 03 48 00 03 00 00 00 40 00 00',
    'read-capacity-16': '9e 10 00 00 00 00 00 00 00 00 00 00 00 20 00 00',
    'request-sense': '03 00 00 00 fc 00',
    'test-unit-ready': '00 00 00 00 00 00',
    'sanitize-overwrite': '48 81 00 00 00 00 00 00 08 00',
    'sanitize-block-erase': '48 82 00 00 00 00 00 00 00 00',
    'sanitize-crypto-erase': '48 83 00 00 00 00 00 00 00 00',
  });
});

test('sanitize sets IMMED, never AUSE or ZNR; EXIT FAILURE MODE is not defined', () => {
  const sanitize = SCSI_COMMAND_NAMES.map(scsiCommand).filter((c) => c.cdb[0] === 0x48);
  assert.equal(sanitize.length, 3);
  for (const c of sanitize) {
    assert.equal(c.cdb[1] & 0xe0, 0x80);
    assert.notEqual(c.cdb[1] & 0x1f, 0x1f);
  }
});

test('overwrite sends one pass of a 4-byte zero pattern, no invert', () => {
  const c = scsiCommand('sanitize-overwrite');
  assert.equal(c.direction, 'to-dev');
  assert.equal(hex(c.dataOut), '01 00 00 04 00 00 00 00');
  assert.equal(c.cdb.readUInt16BE(7), c.dataOut.length);
});

test('a caller cannot change a definition', () => {
  const a = scsiCommand('sanitize-block-erase');
  a.cdb[1] = 0x1f;
  assert.equal(scsiCommand('sanitize-block-erase').cdb[1], 0x82);
  const o = scsiCommand('sanitize-overwrite');
  o.dataOut[0] = 0x9f;
  assert.equal(scsiCommand('sanitize-overwrite').dataOut[0], 1);
  assert.throws(() => scsiCommand('sanitize-exit-failure-mode'), /unknown SCSI command/);
  assert.throws(() => scsiCommand('constructor'), /unknown SCSI command/);
});

test('INQUIRY, serial and capacity decode; short or wrong pages are not readable', () => {
  const sim = new ScsiSim({ blockLength: 520, blocks: 1000 });
  assert.equal(decodeInquiry(sim.inquiry().data).vendor, 'SIMVEND');
  assert.equal(decodeVpdSerial(sim.vpdSerial().data), 'SIMSAS0001');
  assert.deepEqual(decodeReadCapacity16(sim.readCapacity().data), { blocks: 1000, blockLength: 520, protection: 0 });
  const p = sim.readCapacity().data; p[12] = 0x03;
  assert.equal(decodeReadCapacity16(p).protection, 2);
  assert.equal(decodeInquiry(Buffer.alloc(35)), null);
  assert.equal(decodeVpdSerial(sim.vpdSerial().data.subarray(0, 8)), null);
  assert.equal(decodeVpdSerial(sim.vpdDeviceId().data), null);
  assert.equal(decodeReadCapacity16(Buffer.alloc(32)), null);
  assert.equal(decodeReadCapacity16(Buffer.alloc(8)), null);
  assert.equal(decodeReadCapacity16(null), null);
});

test('the designator is the logical unit one, never a port one', () => {
  assert.equal(decodeVpdDeviceId(new ScsiSim().vpdDeviceId().data), 'naa.5000c500a1b2c3d4');
  assert.equal(decodeVpdDeviceId(new ScsiSim({ designator: null }).vpdDeviceId().data), null);
  assert.equal(decodeVpdDeviceId(Buffer.from([0, 0x83, 0, 6, 1, 3, 0, 8, 1, 2])), null, 'truncated descriptor');
});

test('READ, WRITE and SYNCHRONIZE CACHE (16): the only variables are LBA, count and block length', () => {
  for (const blockLength of [512, 520, 528, 4096, 4160, 4224]) {
    const r = scsiCommand('read-16', { lba: 0x123456789a, count: 3, blockLength });
    assert.equal(hex(r.cdb), '88 00 00 00 00 12 34 56 78 9a 00 00 00 03 00 00');
    assert.deepEqual([r.direction, r.dataLength], ['from-dev', 3 * blockLength]);
    const data = Buffer.alloc(3 * blockLength, 7);
    const w = scsiCommand('write-16', { lba: 2048, count: 3, blockLength, data });
    assert.equal(hex(w.cdb), '8a 08 00 00 00 00 00 00 08 00 00 00 00 03 00 00');
    assert.deepEqual([w.direction, w.dataLength], ['to-dev', 3 * blockLength]);
    assert.equal(definedCommand(r), 'read-16');
    assert.equal(definedCommand(w), 'write-16');
    assert.throws(() => scsiCommand('write-16', { lba: 0, count: 3, blockLength, data: data.subarray(1) }), RangeError);
    assert.throws(() => scsiCommand('read-16', { lba: 0, count: Math.floor(MAX_TRANSFER / blockLength) + 1, blockLength }), RangeError);
  }
  assert.equal(hex(scsiCommand('synchronize-cache-16', { lba: 2048, count: 1 }).cdb), '91 00 00 00 00 00 00 00 08 00 00 00 00 01 00 00');
  for (const bad of [{ lba: -1 }, { lba: 1.5 }, { count: 0 }, { blockLength: 0 }, { blockLength: 100 }, { lba: 2 ** 60 }]) {
    assert.throws(() => scsiCommand('read-16', { lba: 0, count: 1, blockLength: 512, ...bad }), RangeError);
  }
  assert.throws(() => scsiCommand('read-16'), RangeError);
});

test('only the definitions pass the check before a send', () => {
  for (const name of SCSI_COMMAND_NAMES) assert.equal(definedCommand(scsiCommand(name)), name);
  const changed = (name, at, value, values) => { const c = scsiCommand(name, values); c.cdb[at] = value; return definedCommand(c); };
  const block = { lba: 1, count: 1, blockLength: 512, data: Buffer.alloc(512) };
  assert.equal(changed('sanitize-block-erase', 1, 0x1f), null);
  assert.equal(changed('sanitize-block-erase', 1, 0xa2), null);
  assert.equal(changed('write-16', 1, 0x20, block), null, 'another WRPROTECT');
  assert.equal(changed('write-16', 14, 1, block), null);
  assert.equal(changed('read-16', 0, 0x28, block), null);
  assert.equal(definedCommand({ ...scsiCommand('read-16', block), direction: 'to-dev' }), null);
  assert.equal(definedCommand({ ...scsiCommand('write-16', block), dataOut: Buffer.alloc(511) }), null);
  assert.equal(definedCommand({ ...scsiCommand('sanitize-overwrite'), dataOut: Buffer.alloc(8, 0xff) }), null);
  assert.equal(definedCommand({ cdb: Buffer.from([0x04, 0, 0, 0, 0, 0]), direction: 'none', dataLength: 0 }), null);
  assert.equal(definedCommand(), null);
});

test('the simulated drive answers every definition by its bytes', () => {
  const sim = new ScsiSim({ blockLength: 520 });
  const run = (name, values) => { const c = scsiCommand(name, values); return sim.execute(c.cdb, c.dataOut); };
  for (const name of SCSI_COMMAND_NAMES.filter((n) => !n.startsWith('sanitize'))) assert.equal(run(name).status, 0, name);
  const data = Buffer.alloc(1040, 9);
  assert.equal(run('write-16', { lba: 5, count: 2, blockLength: 520, data }).status, 0);
  assert.equal(run('synchronize-cache-16', { lba: 5, count: 2 }).status, 0);
  assert.deepEqual(run('read-16', { lba: 5, count: 2, blockLength: 520 }).data, data);
});

test('support: yes only when the answer names the command asked about', () => {
  const data = (b1, usage = [0x48, 0x02]) => Buffer.from([0, b1, 0, 10, ...usage, 0, 0, 0, 0, 0, 0, 0, 0]);
  assert.deepEqual(decodeSupport(data(0x23), 2), { support: 'yes', otherUnits: false });
  assert.deepEqual(decodeSupport(data(0x03), 2), { support: 'yes', otherUnits: null });
  assert.deepEqual(decodeSupport(data(0x45), 2), { support: 'yes', otherUnits: true });
  assert.equal(decodeSupport(data(0x01), 2).support, 'no');
  for (const d of [data(0x00), data(0x02), data(0x03, [0x48, 0x03]), data(0x03, [0x93, 0x02]), Buffer.alloc(2), null]) assert.equal(decodeSupport(d, 2).support, 'unknown');
});

test('medium rotation rate: not rotating, a speed, or nothing usable', () => {
  const page = (rate) => Buffer.from([0, 0xb1, 0, 0x3c, rate >> 8, rate & 0xff]);
  assert.deepEqual([1, 7200, 0, 2, 0xffff].map((r) => decodeMedia(page(r))), ['ssd', 'hdd', undefined, undefined, undefined]);
  assert.equal(decodeMedia(null), undefined);
});
