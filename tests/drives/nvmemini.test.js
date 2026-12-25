import test from 'node:test';
import assert from 'node:assert/strict';
import { buildNvmeMiniBuffer, NVMEMINI_CONTROL_CODE, NVMEMINI_HEADER_SIZE } from '../../src/drives/nvmemini.js';

test('buildNvmeMiniBuffer matches the NvmeMini SRB_IO_CONTROL + Format NVM layout (public NVMe pass-through documentation; unverified on hardware)', () => {
  const buf = buildNvmeMiniBuffer({ name: 'format-ses1', opcode: 0x80, nsid: 1, cdw10: 0x200, direction: 'none', dataLength: 0 }, { timeoutSec: 300 });
  assert.equal(buf.length, NVMEMINI_HEADER_SIZE);
  assert.equal(buf.readUInt32LE(0), 0x1c);
  assert.equal(buf.toString('ascii', 4, 12), 'NvmeMini');
  assert.equal(buf.readUInt32LE(12), 300);
  assert.equal(buf.readUInt32LE(16), NVMEMINI_CONTROL_CODE);
  assert.equal(buf.readUInt32LE(24), NVMEMINI_HEADER_SIZE - 0x1c);
  assert.equal(buf.readUInt32LE(0x34), 0x80);
  assert.equal(buf.readUInt32LE(0x38), 1);
  assert.equal(buf.readUInt32LE(0x5c), 0x200);
  assert.equal(buf.readUInt32LE(0x84), 0);
  assert.equal(buf.readUInt32LE(0x94), NVMEMINI_HEADER_SIZE);
});

test('buildNvmeMiniBuffer: a direction option must agree with the command data direction; omitted means the command\'s own', () => {
  const read = { name: 'read', opcode: 0x02, nsid: 1, cdw10: 0, direction: 'read', dataLength: 512 };
  const write = { name: 'write', opcode: 0x01, nsid: 1, cdw10: 0, direction: 'write', dataLength: 512, data: Buffer.alloc(512) };
  const none = { name: 'none', opcode: 0x80, nsid: 1, cdw10: 0x200, direction: 'none', dataLength: 0 };
  assert.equal(buildNvmeMiniBuffer(read).readUInt32LE(0x84), 2);
  assert.equal(buildNvmeMiniBuffer(read, { direction: 2 }).readUInt32LE(0x84), 2);
  assert.throws(() => buildNvmeMiniBuffer(read, { direction: 1 }), /contradicts/);
  assert.equal(buildNvmeMiniBuffer(write, { direction: 1 }).readUInt32LE(0x84), 1);
  assert.throws(() => buildNvmeMiniBuffer(write, { direction: 2 }), /contradicts/);
  assert.equal(buildNvmeMiniBuffer(none).readUInt32LE(0x84), 0);
  assert.throws(() => buildNvmeMiniBuffer(none, { direction: 2 }), /contradicts/);
});
