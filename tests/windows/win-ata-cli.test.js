// The command line, with runAta stood in: no helper and no drive.
import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { main, parseArgs, consoleSecret, readLine } from '../../tools/erase-win-ata.mjs';

const device = { path: '\\\\.\\PhysicalDrive3', model: 'Some SSD', serial: 'LISTED1', reportedUniqueId: 'U1', size: 1000, bus: 'SATA' };
function fake() {
  const calls = [], printed = [];
  const deps = {
    discover: async () => [device],
    onSecret: async () => true,
    progress: () => {},
    runAta: async (o) => {
      calls.push({ ...o, typed: o.operatorPassword?.secret.reveal(), identifier: o.operatorPassword?.identifier });
      return o.action === 'inspect' ? { identifySerial: 'DRIVE1', security: { enabled: false } } : { ok: true };
    },
  };
  return { calls, printed, run: (args) => main(args, { platform: 'win32', out: (t) => printed.push(t), deps }), deps };
}
const EXECUTE = ['--disk', '3', '--execute', '--confirm', 'ERASE', '--serial', 'DRIVE1', '--method', 'ata-security-erase'];

test('without --execute it only reads', async () => {
  const t = fake();
  const r = await t.run(['--disk', '3', '--method', 'ata-security-erase']);
  assert.equal(r.preview, true);
  assert.deepEqual(t.calls.map((c) => c.action), ['inspect']);
  assert.match(r.notes[0], /Windows PE/);
});

test('--execute runs the action with the drive as read, its own serial included', async () => {
  const t = fake();
  assert.equal((await t.run(EXECUTE)).ok, true);
  assert.deepEqual(t.calls[1].expected, { model: 'Some SSD', serial: 'LISTED1', uniqueId: 'U1', size: 1000, path: device.path, identifySerial: 'DRIVE1' });
});

for (const [name, args, message] of [
  ['without the word', EXECUTE.map((x) => (x === 'ERASE' ? 'yes' : x)), /--confirm ERASE/],
  ['without a serial', EXECUTE.filter((x) => x !== '--serial' && x !== 'DRIVE1'), /--serial/],
  ['with another serial', EXECUTE.map((x) => (x === 'DRIVE1' ? 'DRIVE2' : x)), /is not this drive/],
  ['without a method', EXECUTE.slice(0, -2), /--method/],
  ['with an unknown argument', [...EXECUTE, 'hunter2'], /unknown argument at position/],
]) {
  test(`--execute ${name} changes nothing`, async () => {
    const t = fake();
    await assert.rejects(t.run(args), (e) => message.test(e.message) && !e.message.includes('hunter2'));
    assert.ok(t.calls.every((c) => c.action === 'inspect'));
  });
}

test('a typed password comes from standard input, as text or hex bytes', async () => {
  const t = fake();
  t.deps.readPassword = async () => 'Their Pass 42';
  await t.run([...EXECUTE, '--action', 'unlock-disable', '--password-stdin', '--master']);
  assert.deepEqual([t.calls[1].typed, t.calls[1].identifier], ['Their Pass 42', 'master']);
  t.deps.readPassword = async () => '00 ff';
  await t.run([...EXECUTE, '--action', 'unlock-disable', '--password-stdin', '--hex']);
  assert.equal(t.calls[3].typed, String.fromCharCode(0, 0xff));
  assert.equal(t.printed.join('').includes('Their Pass 42'), false);
  assert.equal(await readLine(Readable.from(['abc def\r\nrest'])), 'abc def');
});

test('the job password goes to the console device only; without one the answer is false', async () => {
  const written = [];
  const channel = consoleSecret({ open: (name) => { assert.equal(name, '\\\\.\\CONOUT$'); return 7; }, write: (fd, text) => written.push([fd, text]), close: () => {} });
  assert.equal(await channel('job1', 'SECRET-TEXT'), true);
  assert.equal(written[0][0], 7);
  assert.match(written[0][1], /shown on this console only[\s\S]*SECRET-TEXT/);
  assert.equal(await consoleSecret({ open: () => { throw new Error('no console'); } })('job1', 'x'), false);
});

test('arguments', () => {
  assert.throws(() => parseArgs([]), /--disk/);
  assert.throws(() => parseArgs(['--disk', '1', '--action', 'format']), /--action/);
});
