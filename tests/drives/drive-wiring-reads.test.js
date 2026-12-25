// The read-only paths beside an erase: a SATA drive behind a USB adapter, the recovery actions that send no erase,
// and a SANITIZE the system does not pass. Simulated drives only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readUsbAta } from '../../src/drives/drive-read.js';
import { openWindow, wiringBench } from '../kits/drive-wiring-test-kit.js';

test('USB on Windows: a whole IDENTIFY is read from the helper session, and the session is closed', async (t) => {
  const b = wiringBench(t, 'ata');
  const data = b.bench.sim.execute({ command: 0xec, feature: 0, count: 1, lba: 0n, lba48: false }).data;
  let closed = 0;
  const open = (identify) => ({ helperScript: () => '', ensureFolder: () => '', openHelper: async () => ({ info: { identify }, close: async () => { closed++; } }) });
  const device = { path: '\\\\.\\PhysicalDrive9999', serial: 'SIMSATA0001' };
  const got = await readUsbAta(device, { platform: 'win32', deps: open(data.toString('base64')) });
  assert.equal(got.status, 'reported', got.reason);
  assert.equal(got.sections.identify.identify.strings.serial.text.trim(), 'SIMSATA0001');
  assert.equal(got.ataErase.security.supported, true);
  const dropped = await readUsbAta(device, { platform: 'win32', deps: open(null) });
  assert.equal(dropped.status, 'unavailable');
  assert.equal(closed, 2);
});

test('USB on Linux: an adapter that drops IDENTIFY leaves the drive read as before', async (t) => {
  const b = wiringBench(t, 'ata');
  const deps = { openFile: async () => ({ close: async () => {} }), send: async () => ({ ioctlOk: false, data: null }) };
  const got = await readUsbAta(b.state.device, { platform: 'linux', deps });
  assert.equal(got.status, 'unavailable');
});

test('Read again runs as a job and leaves the drive as it was', async (t) => {
  const b = wiringBench(t, 'ata');
  const w = await openWindow(t, b.make());
  const before = b.bench.sim.state().security;
  const r = await w.recover('inspect');
  assert.equal(r.status, 202, r.text);
  const { st, passwords } = await w.finish(r.json.jobId);
  assert.notEqual(st.state, 'running');
  assert.equal(passwords.length, 0);
  assert.equal(b.bench.sim.state().security, before);
});

test('Check the drive on a SAS drive sends no SANITIZE', async (t) => {
  const b = wiringBench(t, 'sas');
  const w = await openWindow(t, b.make());
  const r = await w.recover('settle');
  assert.equal(r.status, 202, r.text);
  await w.finish(r.json.jobId);
  assert.equal(b.bench.sim.sanitizeCommands, 0);
});

test('a SANITIZE the system does not pass: not passed, and the certificate shows the transport error', async (t) => {
  const b = wiringBench(t, 'sas', {}, { fault: (cdb) => (cdb[0] === 0x48 ? { errno: 22 } : null) });
  const w = await openWindow(t, b.make());
  const r = await w.erase('scsi-sanitize-block');
  assert.equal(r.status, 202, r.text);
  const { st } = await w.finish(r.json.jobId);
  assert.notEqual(st.state, 'passed');
  assert.match(st.result.error ?? st.result.result, /errno 22/);
  const cert = (await w.send(`/api/erase/certificate?id=${r.json.jobId}&format=json`, 'erase')).text;
  assert.match(cert, /errno 22/);
  assert.equal(b.bench.sim.sanitizeCommands, 0);
});
