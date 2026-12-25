import test from 'node:test';
import assert from 'node:assert/strict';
import { selfTestCommand, selfTestReadiness, describeSelfTestLog } from '../../src/drives/selftest.js';
import { submissionEntry } from '../../src/drives/passthru.js';
import { main } from '../../tools/selftest.mjs';

test('self-test commands use opcode 14h with the right code and scope', () => {
  const s = selfTestCommand('short'); assert.equal(s.opcode, 0x14); assert.equal(s.cdw10, 1); assert.equal(s.nsid, 0xffffffff); assert.equal(s.direction, 'none');
  assert.equal(selfTestCommand('extended', { allNamespaces: false }).nsid, 0);
  assert.equal(selfTestCommand('abort').cdw10, 0xf); assert.throws(() => selfTestCommand('long'), RangeError);
});

test('readiness blocks unsupported drives, a running test and a running sanitize', () => {
  const id = { oacs: { deviceSelfTest: true }, selfTestMinutes: 30 };
  assert.equal(selfTestReadiness({ identifyController: id, selfTestLog: { current: 'none' } }).canStart, true);
  assert.equal(selfTestReadiness({ identifyController: { oacs: { deviceSelfTest: false } } }).canStart, false);
  assert.match(selfTestReadiness({ identifyController: id, selfTestLog: { current: 'short', currentPercent: 40 } }).reasons[0], /already running/);
  assert.equal(selfTestReadiness({ identifyController: id, sanitizeLog: { statusCode: 2 } }).canStart, false);
  assert.match(describeSelfTestLog({ current: 'none', results: [{ code: 'short', result: 'completed without error', powerOnHours: '10' }] }), /short: completed without error/);
});

test('self-test CLI shows status, dry-runs by default and refuses when not ready', async () => {
  const dev = { path: '\\\\.\\PhysicalDrive3', model: 'M', serial: 'S' };
  const info = { status: 'reported', identifyController: { oacs: { deviceSelfTest: true }, selfTestMinutes: 12 }, logs: { selfTest: { current: 'none', results: [] } } };
  const sent = [];
  const deps = { discover: async () => [dev], queryNvme: async () => info, send: async (t, c, o) => { sent.push([c.name, o.dryRun]); return { dryRun: o.dryRun, command: c.name, ok: true }; } };
  const out = () => {};
  await main(['--disk', '3'], { platform: 'win32', out, deps }); assert.equal(sent.length, 0);
  await main(['--disk', '3', '--start', 'short'], { platform: 'win32', out, deps }); assert.deepEqual(sent[0], ['nvme.self-test.short', true]);
  await main(['--disk', '3', '--start', 'extended', '--execute'], { platform: 'win32', out, deps }); assert.deepEqual(sent[1], ['nvme.self-test.extended', false]);
  const busy = { ...info, logs: { selfTest: { current: 'short', currentPercent: 5, results: [] } } };
  await assert.rejects(main(['--disk', '3', '--start', 'short'], { platform: 'win32', out, deps: { ...deps, queryNvme: async () => busy } }), /already running/);
  await main(['--disk', '3', '--start', 'abort'], { platform: 'win32', out, deps: { ...deps, queryNvme: async () => busy } }); assert.equal(sent[2][0], 'nvme.self-test.abort');
});

// Log page 06h (NVMe Base 2.4, section 5.2.13.1.7, Figure 218): byte 0 DSTOS is bits 3:0 (bits 7:4 reserved), byte 1 DSTCS
// is bits 6:0 (bit 7 reserved). Reserved bits must not change the state read.
import { decodeSelfTestLog } from '../../src/drives/nvme-decode.js';
test('self-test log: reserved bits are masked; DSTOS 0 is the only "none"', () => {
  const buf = Buffer.alloc(564);
  buf[0] = 0xf1; buf[1] = 0x80 | 25;
  const running = decodeSelfTestLog(buf);
  assert.equal(running.current, 'short'); assert.equal(running.currentPercent, 25);
  buf[0] = 0xe0; buf[1] = 0xff;
  assert.equal(decodeSelfTestLog(buf).current, 'none', 'reserved high nibble alone is not an operation');
  buf[0] = 0x3; buf[1] = 0;
  assert.equal(decodeSelfTestLog(buf).current, '0x3', 'Host-Initiated Refresh (3h) is reported as an operation, not dropped');
});

// Abort on the wire (NVMe Base 2.4 section 5.2.6, Figure 177): opcode 14h in byte 0, NSID in bytes 4-7, CDW10 at byte 40, STC Fh.
test('abort self-test submission entry: opcode 14h, NSID FFFFFFFFh, CDW10 = 0xF (STC Fh) little endian', () => {
  const b = submissionEntry(selfTestCommand('abort'));
  assert.equal(b.length, 64); assert.equal(b[0], 0x14); assert.equal(b.readUInt32LE(4), 0xffffffff); assert.equal(b.readUInt32LE(40), 0xf);
});
