// The SAS command line tool over the simulated drive: preview by default, the confirmation and how a drive is named.
import test from 'node:test';
import assert from 'node:assert/strict';
import { failed, findDrive, main, parseArgs } from '../../tools/erase-sas.mjs';
import { SERIAL, linuxBench, winBench } from '../kits/scsi-layer-test-kit.js';

const quiet = { out: () => {}, note: () => {} };
const listed = (b) => async () => [{ ...b.expected, reportedUniqueId: b.expected.uniqueId }];

for (const [platform, bench, extra] of [['linux', linuxBench, []], ['win32', winBench, ['--disk', '3']]]) {
  test(`${platform}: preview changes nothing, with or without --action; --execute needs --confirm ERASE`, async (t) => {
    const b = bench(t);
    const call = (args) => main(['--serial', SERIAL, ...extra, ...args], { platform, find: listed(b), deps: b.deps, ...quiet });
    await call([]);
    await call(['--action', 'erase', '--method', 'scsi-sanitize-block']);
    assert.equal(b.sim.sanitizeCommands + b.sim.written.size, 0);
    await assert.rejects(call(['--action', 'erase', '--method', 'scsi-sanitize-block', '--execute']), /--confirm ERASE/);
    await assert.rejects(call(['--action', 'settle', '--execute', '--confirm', 'erase']), /--confirm ERASE/);
    assert.equal(b.sim.sanitizeCommands, 0);
    const r = await call(['--action', 'erase', '--method', 'scsi-sanitize-block', '--execute', '--confirm', 'ERASE']);
    assert.equal(r.ok, true, r.error);
  });
}

for (const [platform, bench, extra] of [['linux', linuxBench, []], ['win32', winBench, ['--disk', '3']]]) {
  test(`${platform}: settle ends with 0 only for a job that completed and passed its read-back`, async (t) => {
    const act = async (b, ...args) => { const r = await main(['--serial', SERIAL, ...extra, ...args], { platform, find: listed(b), deps: b.deps, ...quiet }); return { r, code: failed(r, args.includes('--execute')) ? 1 : 0 }; };
    const go = ['--execute', '--confirm', 'ERASE'], b = bench(t);
    assert.equal((await act(b, '--action', 'settle', ...go)).code, 1, 'no job on this drive');
    assert.equal((await act(b, '--action', 'erase', '--method', 'scsi-sanitize-block', ...go)).code, 0);
    const again = await act(b, '--action', 'settle', ...go);
    assert.equal(again.r.ok, true, again.r.error); assert.equal(again.code, 0, 'the passed job is repeated as it ended');
    assert.equal(b.sim.sanitizeCommands, 1, 'settle sends no erase');
  });
}

test('--serial is checked against the serial the drive answers with, or the listed one', async (t) => {
  const b = winBench(t, { me: { serial: 'LISTED_FORM' } });
  const find = async () => [{ ...b.expected, serial: 'LISTED_FORM', reportedUniqueId: b.expected.uniqueId }];
  const call = (serial) => main(['--serial', serial, '--disk', '3', '--action', 'erase', '--method', 'scsi-sanitize-block', '--execute', '--confirm', 'ERASE'], { platform: 'win32', find, deps: b.deps, ...quiet });
  await assert.rejects(call('OTHER'), /not this drive/);
  assert.equal(b.sim.sanitizeCommands + b.sim.written.size, 0);
  assert.equal((await call(SERIAL)).ok, true);
});

test('--execute stops when the drive does not answer with its serial', async (t) => {
  let reads = 0;
  const b = linuxBench(t, { fault: (cdb) => (cdb[0] === 0x12 && cdb[2] === 0x80 && ++reads === 1 ? { errno: 5 } : null) });
  await assert.rejects(main(['--serial', SERIAL, '--action', 'erase', '--method', 'scsi-sanitize-block', '--execute', '--confirm', 'ERASE'], { platform: 'linux', find: listed(b), deps: b.deps, ...quiet }), /readable serial number/);
  assert.equal(b.sim.sanitizeCommands + b.sim.written.size, 0);
});

test('how the drive is named', () => {
  assert.throws(() => parseArgs([], 'linux'), /--serial/);
  assert.throws(() => parseArgs(['--serial', 'S'], 'win32'), /--disk/);
  assert.throws(() => parseArgs(['--serial', 'S', '--action', 'erase'], 'linux'), /--method/);
  assert.throws(() => parseArgs(['--serial', 'S', '--yes'], 'linux'), /unknown argument/);
  const d = (path, over) => ({ path, model: 'M', serial: 'S', size: 1, reportedUniqueId: 'W', ...over });
  const a = { serial: 'S', disk: null, path: null };
  assert.equal(findDrive([d('/dev/sda'), d('/dev/sdb')], a, 'linux').path, '/dev/sda');
  assert.throws(() => findDrive([d('/dev/sda'), d('/dev/sdb', { reportedUniqueId: 'X' })], a, 'linux'), /2 drives/);
  assert.throws(() => findDrive([d('/dev/sda')], { ...a, serial: 'Z' }, 'linux'), /no drive/);
  assert.equal(findDrive([d('/dev/sda'), d('/dev/sdb')], { ...a, serial: 'Z', path: '/dev/sdb' }, 'linux').path, '/dev/sdb');
  assert.equal(findDrive([d('\\\\.\\PhysicalDrive1'), d('\\\\.\\PhysicalDrive2')], { ...a, disk: '2' }, 'win32').path, '\\\\.\\PhysicalDrive2');
});

test('linux: an erase of a disk another job holds is refused before the drive is read', async (t) => {
  const b = linuxBench(t);
  const openExclusive = () => { throw Object.assign(new Error('busy'), { code: 'EBUSY' }); };
  await assert.rejects(main(['--serial', SERIAL, '--action', 'erase', '--method', 'scsi-sanitize-block', '--execute', '--confirm', 'ERASE'],
    { platform: 'linux', find: listed(b), deps: { ...b.deps, atWork: () => 'Another job holds it.', openExclusive, closeExclusive: () => {} }, ...quiet }), /Another job holds it/);
  assert.equal(b.log.length, 0);
});
