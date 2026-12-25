// The parts of the Linux SATA erase layer on their own: command bytes, the command list, sense decoding, time
// limits, the worker, the job folder, keep-awake and the command line. No device is opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import * as fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { ATA_CALLS, assertAllowed, runAtaCalls, LOST, NOT_SENT } from '../../src/linux/linux-ata-send.js';
import { decodeLinuxAtaSense } from '../../src/linux/linux-ata-sense.js';
import { sendInWorker } from '../../src/linux/linux-ata-spawn.js';
import { timeoutMs, LIMITS, createLinuxAtaIo } from '../../src/linux/linux-ata-io.js';
import { createLinuxAtaStore } from '../../src/linux/linux-ata-store.js';
import { memFs } from '../kits/linux-memfs-test-kit.js';
import { keepAwake, NO_INHIBIT } from '../../src/linux/linux-ata-awake.js';
import { runSgIoInWorkerForTest } from '../kits/linux-sgio-testing.js';
import { sgIo, SG_DXFER } from '../../src/linux/linux-sgio.js';
import { buildAtaWriteBlock } from '../../src/ata/ata-erase-commands.js';
import { Secret } from '../../src/ata/ata-secret.js';
import { parseArgs, showOnTerminal, readTyped, main } from '../../tools/erase-ata.mjs';
import { buildSense, linuxBench, confirmedDevice } from '../kits/linux-ata-test-kit.js';

// SAT ATA PASS-THROUGH (16), byte for byte: 85h; protocol and EXTEND; CK_COND (20h), T_DIR (08h), BYTE_BLOCK (04h),
// T_LENGTH 2; FEATURES, COUNT and LBA with the high-order byte first of each pair; DEVICE 40h; COMMAND (ACS-4 r14
// 7.32 to 7.38; hdparm sgio.c lines 26-52 and 227-241).
const CDB = {
  'security-set-password': '850a2600000001000000000000 40f100',
  'security-unlock': '850a2600000001000000000000 40f200',
  'security-erase-prepare': '85062000000000000000000000 40f300',
  'security-erase-unit-normal': '850a2600000001000000000000 40f400',
  'security-erase-unit-enhanced': '850a2600000001000000000000 40f400',
  'security-disable-password': '850a2600000001000000000000 40f600',
  'sanitize-block': '85072000120000427200 45006b 40b400',
  'sanitize-crypto': '85072000110000437000 790072 40b400',
  'sanitize-overwrite': '85072000140001000057 004f00 40b400',
  'sanitize-status': '85072000000000000000000000 40b400',
  identify: '85082e00000001000000000000 40ec00',
  'smart-data': '85082e00d0000100000 04f00c2 40b000',
};

test('the command list holds these CDBs and the two mode page commands, and nothing else', () => {
  for (const [name, hex] of Object.entries(CDB)) assert.equal(ATA_CALLS[name].cdb.toString('hex'), hex.replaceAll(' ', ''), name);
  assert.equal(ATA_CALLS['sense-format-read'].cdb.toString('hex'), '1a080a001000');
  assert.equal(ATA_CALLS['sense-format-write'].cdb.toString('hex'), '151000001000');
  assert.deepEqual(Object.keys(ATA_CALLS).sort(), [...Object.keys(CDB), 'sense-format-read', 'sense-format-write'].sort());
});

test('the security block: control word, the password at byte 2, the enhanced bit', () => {
  const b = buildAtaWriteBlock('security-erase-unit-enhanced', 'Abc', {});
  assert.equal(b.subarray(0, 6).toString('hex'), '020041626300');
  assert.equal(b.length, 512);
});

test('the check right before the ioctl refuses any other header', () => {
  const good = () => ({ cmdp: Buffer.from(ATA_CALLS.identify.cdb), cmd_len: 16, dxfer_direction: SG_DXFER['from-dev'], dxfer_len: 512 });
  assert.doesNotThrow(() => assertAllowed(good()));
  const flush = good(); flush.cmdp[14] = 0xea;
  const freeze = good(); freeze.cmdp[14] = 0xf5;
  for (const hdr of [flush, freeze, { ...good(), dxfer_len: 1024 }, { ...good(), dxfer_direction: SG_DXFER['to-dev'] }, { ...good(), cmd_len: 12 }]) {
    assert.throws(() => assertAllowed(hdr), /refused/);
  }
  assert.throws(() => assertAllowed({ cmdp: Buffer.from(ATA_CALLS['sense-format-write'].cdb), cmd_len: 6, dxfer_direction: SG_DXFER['to-dev'], dxfer_len: 16, dxferp: Buffer.alloc(16) }), /mode page/);
  const out = runAtaCalls({ fd: 3, calls: [{ name: 'flush-cache', timeoutMs: 1000 }], ioctl: () => assert.fail('not reached') });
  assert.deepEqual(out, [NOT_SENT]);
});

test('blocks are overwritten with zeros, those the kernel was given too', () => {
  const block = buildAtaWriteBlock('security-set-password', 'Secret123', {});
  let given;
  runAtaCalls({ fd: 3, calls: [{ name: 'security-set-password', block, timeoutMs: 1000 }], ioctl: (fd, r, hdr) => { given = hdr.dxferp; return { ret: 0, errno: 0 }; } });
  assert.ok(block.every((x) => x === 0) && given.every((x) => x === 0));
});

const regs = { status: 0x50, error: 0, count: 0xc001, lba: 0x1234n, lba48: true };
test('registers from descriptor and from fixed sense', () => {
  const d = decodeLinuxAtaSense(buildSense(regs), { lba48: true });
  assert.deepEqual([d.status, d.cur[1], d.prev[1], d.cur[2], d.cur[3]], [0x50, 0x01, 0xc0, 0x34, 0x12]);
  const failed = decodeLinuxAtaSense(buildSense({ status: 0x51, error: 4, lba: 1n, lba48: true }), { lba48: true });
  assert.deepEqual([failed.status, failed.error, failed.cur[2], failed.prev[1]], [0x51, 4, 1, 0]);
  // Fixed format with a non-zero upper count: the value is not there, so it is not guessed.
  assert.equal(decodeLinuxAtaSense(buildSense({ status: 0x51, error: 4, count: 0x100, lba48: true }), { lba48: true }).prev, null);
});

test('missing, cut, foreign and old-kernel sense give no registers', () => {
  const desc = buildSense(regs);
  for (const [name, sense] of Object.entries({
    none: Buffer.alloc(0), cut: desc.subarray(0, 14), 'no descriptor': Buffer.from([0x72, 1, 0, 0x1d, 0, 0, 0, 0]),
    'another command': buildSense({ ...regs, lba48: false }),
    'fixed, not valid (a refused CDB)': Buffer.from([0x70, 0, 5, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0x24, 0, 0, 0, 0, 0]),
    'fixed, cut': buildSense({ status: 0x51, error: 4, lba48: true }).subarray(0, 10),
    'kernel 6.1 fixed': buildSense({ status: 0x51, error: 4, lba48: true, kernel: 'old' }),
  })) assert.equal(decodeLinuxAtaSense(sense, { lba48: true }), null, name);
});

test('time limits are 32-bit milliseconds', () => {
  assert.deepEqual(LIMITS, { maxSeconds: 4294967, unknownSeconds: 4294967 });
  assert.equal(timeoutMs(LIMITS.maxSeconds), 4294967000);
  assert.throws(() => timeoutMs(LIMITS.maxSeconds + 1), RangeError);
  let seen;
  sgIo({ fd: 3, cdb: Buffer.alloc(16), direction: 'none', timeoutMs: 4294967000, ioctl: (f, r, hdr) => { seen = hdr.timeout; return { ret: 0, errno: 0 }; } });
  assert.equal(seen, 4294967000);
});

test('a wall limit longer than a Node timer holds does not fire at once', async () => {
  const kernel = `data:text/javascript,${encodeURIComponent('export function createIoctl() { return () => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100); return { ret: 0, errno: 0 }; }; }')}`;
  const r = await runSgIoInWorkerForTest({ ioctlModule: kernel, fd: 5, cdb: Buffer.alloc(16), direction: 'none', timeoutMs: 1000, wallTimeoutMs: 0x1_0000_0000 });
  assert.equal(r.status, 0);
});

const entry = (body) => new URL(`data:text/javascript,${encodeURIComponent(`import { parentPort, workerData } from 'node:worker_threads'; ${body}`)}`);
const pair = () => ({ fd: 3, calls: [{ name: 'security-erase-prepare', timeoutMs: 1000 }, { name: 'security-erase-unit-normal', timeoutMs: 1000, afterClean: true }] });
const dies = (stage) => entry(`Atomics.store(new Int32Array(workerData.stage), 0, ${stage}); process.exit(1);`);

test('a worker that dies: what it had reached is lost, the rest was never issued', async () => {
  assert.deepEqual(await sendInWorker(pair(), { entry: dies(0) }), [NOT_SENT, null]);
  assert.deepEqual(await sendInWorker(pair(), { entry: dies(1) }), [LOST, null]);
  assert.deepEqual(await sendInWorker(pair(), { entry: dies(2) }), [LOST, LOST]);
  assert.deepEqual(await sendInWorker(pair(), { entry: entry('throw new Error("no module");') }), [NOT_SENT, null]);
});

test('a worker answer arrives with its data as a Buffer', async () => {
  const [r] = await sendInWorker({ fd: 3, calls: [{ name: 'identify', timeoutMs: 1000 }] }, { entry: entry('parentPort.postMessage([{ issued: true, data: Buffer.from("abc") }]);') });
  assert.equal(Buffer.isBuffer(r.data) && r.data.toString(), 'abc');
});

test('the real worker off Linux issues nothing', { skip: process.platform === 'linux' ? 'on Linux the real worker calls the real ioctl' : false }, async () => {
  assert.deepEqual(await sendInWorker(pair()), [NOT_SENT, null]);
});

test('nothing that writes goes out without the hold', async () => {
  const io = createLinuxAtaIo({ devicePath: '/dev/sdb', store: {}, showPassword: () => true, send: async () => assert.fail('not reached') });
  assert.deepEqual(await io.send('security-set-password', Buffer.alloc(512), 60), NOT_SENT);
  assert.deepEqual(await io.prepareThenErase('security-erase-unit-normal', Buffer.alloc(512), 60), { prepare: NOT_SENT, unit: null });
  await assert.rejects(io.writeBlocks(0, Buffer.alloc(4096)), /not held/);
});

test('records are replaced whole and listed oldest first; a damaged one is named; a key is not a path', async () => {
  const fs = memFs();
  fs.mkdirs('/app');
  const store = createLinuxAtaStore({ root: '/app/p', top: '/app', fs, makeParent: () => {} });
  assert.deepEqual(await store.listRecords('S'), []);
  assert.deepEqual(await store.findPasswords('S'), []);
  store.prepare();
  store.prepare();
  await store.writeRecord({ jobId: 'b', serial: 'S', createdAt: '2026-02-01', n: 1 });
  await store.writeRecord({ jobId: 'a', serial: 'S', createdAt: '2026-03-01' });
  await store.writeRecord({ jobId: 'b', serial: 'S', createdAt: '2026-02-01', n: 2 });
  fs.raw.writeFileSync('/app/p/records/torn.json', '{');
  assert.deepEqual((await store.listRecords('S')).map((r) => [r.jobId, r.n]), [['b', 2], ['a', undefined]]);
  assert.match(store.warnings[0], /torn\.json/);
  assert.deepEqual(fs.raw.readdirSync('/app/p/records'), ['a.json', 'b.json', 'torn.json']);
  await store.savePassword({ jobId: 'j1', serial: 'S', createdAt: 'x' }, new Secret('pw'));
  await store.savePassword({ jobId: 'j2', serial: 'T', createdAt: 'x' }, new Secret('pw'));
  assert.deepEqual((await store.findPasswords('S')).map((p) => p.jobId), ['j1']);
  await store.deleteOriginals('never-saved');
  await assert.rejects(store.writeRecord({ jobId: '../x' }), RangeError);
  store.close();
  assert.equal(fs.openCount(), 0);
});

const child = () => Object.assign(new EventEmitter(), { stdin: new PassThrough(), stdout: new PassThrough() });
test('keep-awake holds until released, and warns when systemd-inhibit is missing or ends', async () => {
  let c, args;
  const held = keepAwake({ spawn: (cmd, a) => { args = [cmd, ...a]; c = child(); setImmediate(() => c.stdout.write('held\n')); return c; } });
  const got = await held;
  assert.equal(got.held, true);
  assert.equal(args[0], 'systemd-inhibit');
  assert.ok(args.includes('--what=sleep:idle:shutdown:handle-lid-switch'));
  got.release();
  assert.equal(c.stdin.writableEnded, true);
  for (const event of ['error', 'exit']) {
    const none = await keepAwake({ spawn: () => { const x = child(); setImmediate(() => x.emit(event, new Error('ENOENT'))); return x; } });
    assert.equal(none.warning, NO_INHIBIT);
  }
});

test('the command line: arguments, the terminal writer, the typed password', async () => {
  assert.throws(() => parseArgs(['--serial', 'S', '--action', 'erase']), /--method/);
  assert.throws(() => parseArgs(['--serial', 'S', '--action', 'forget']), /--job/);
  assert.throws(() => parseArgs(['--serial', 'S', '--action', 'inspect', '--password', 'x']), /unknown argument/);
  let written = '';
  assert.equal(showOnTerminal('j', 'Abc', { open: (p) => { assert.equal(p, '/dev/tty'); return 9; }, write: (fd, b, at, n) => { written += b.toString('latin1', at, at + n); return n; }, close: () => {} }), true);
  assert.match(written, /job j: Abc/);
  assert.equal(showOnTerminal('j', 'Abc', { open: () => { throw new Error('ENXIO'); } }), false);
  const input = new PassThrough();
  const typed = readTyped({ input });
  input.write('their pass\nignored');
  assert.equal((await typed).reveal(), 'their pass');
});

test('the command line previews by default, executes with --execute and --confirm, and prints no password', async () => {
  const b = linuxBench();
  try {
    const out = [], notes = [], terminal = [];
    const run = (...argv) => main(argv, { platform: 'linux', out: (t) => out.push(t), note: (t) => notes.push(t), show: (id, text) => { terminal.push(text); return true; }, deps: b.deps });
    const preview = await run('--serial', b.device.serial, '--action', 'erase', '--method', 'ata-security-erase');
    assert.equal(preview.dryRun, true);
    assert.equal(b.changes().length, 0);
    await assert.rejects(run('--serial', b.device.serial, '--action', 'erase', '--method', 'ata-security-erase', '--execute', '--confirm', 'yes'), /--confirm ERASE/);
    await assert.rejects(run('--serial', 'NOBODY', '--action', 'erase', '--method', 'ata-security-erase', '--execute', '--confirm', 'ERASE'), /not this drive/);
    assert.equal(b.changes().length, 0);
    const done = await run('--serial', b.device.serial, '--action', 'erase', '--method', 'ata-security-erase', '--execute', '--confirm', 'ERASE');
    assert.equal(done.ok, true);
    assert.equal(terminal.length, 1);
    assert.equal([...out, ...notes].join('\n').includes(terminal[0]), false);
  } finally { b.done(); }
});

test('the real job folder and password files', { skip: process.platform !== 'linux' || process.getuid?.() !== 0 ? 'needs Linux and root: folder owner and modes' : false }, async () => {
  const root = mkdtempSync('/root/fe-ata-');
  try {
    const store = createLinuxAtaStore({ root: path.join(root, 'p'), top: root, makeParent: () => {} });
    store.prepare();
    await store.savePassword({ jobId: 'j1', serial: 'S', method: 'm', createdAt: 'x' }, new Secret('Abcd2345'));
    await store.writeRecord({ jobId: 'j1', serial: 'S', createdAt: 'x' });
    assert.equal((await store.findPasswords('S'))[0].secret.reveal(), 'Abcd2345');
    assert.equal((await store.listRecords('S')).length, 1);
    await store.saveOriginals('j1', [1]);
    assert.deepEqual(await store.readOriginals('j1'), [1]);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('a record or saved block that root alone does not control is not believed, and no write goes to such a folder', { skip: process.platform !== 'linux' || process.getuid?.() !== 0 ? 'needs Linux and root: file owner, modes and links' : false }, async () => {
  const change = {
    'another owner': (f) => fs.chownSync(f, 1000, 1000),
    'open to others': (f) => fs.chmodSync(f, 0o644),
    'a second name': (f) => fs.linkSync(f, `${f}.other`),
    'a link': (f) => { fs.renameSync(f, `${f}.real`); fs.symlinkSync(`${f}.real`, f); },
    'a pipe': (f) => { fs.unlinkSync(f); execFileSync('mkfifo', ['-m', '600', f]); },
  };
  for (const [name, spoil] of Object.entries(change)) {
    const root = mkdtempSync('/root/fe-ata-');
    try {
      const store = createLinuxAtaStore({ root: path.join(root, 'p'), top: root, makeParent: () => {} });
      store.prepare();
      await store.writeRecord({ jobId: 'j1', serial: 'S', createdAt: 'x' });
      await store.saveOriginals('j1', [1]);
      spoil(path.join(root, 'p', 'records', 'j1.json'));
      spoil(path.join(root, 'p', 'originals', 'j1.json'));
      assert.deepEqual(await store.listRecords('S'), [], name);
      assert.match(store.warnings[0], /cannot be read/, name);
      await assert.rejects(store.readOriginals('j1'), name);
      fs.chmodSync(path.join(root, 'p', 'records'), 0o755);
      await assert.rejects(store.writeRecord({ jobId: 'j2', serial: 'S', createdAt: 'x' }), /only root can open/, name);
    } finally { rmSync(root, { recursive: true, force: true }); }
  }
});

test('the command line refuses a serial that fits two drives, whether listed or their own', async () => {
  const b = linuxBench({}, { others: [{ ...confirmedDevice(), path: '/dev/sdc', serial: 'OTHER', reportedUniqueId: 'x' }] });
  try {
    // /dev/sdc answers IDENTIFY with the same serial that /dev/sdb lists.
    await assert.rejects(main(['--serial', b.device.serial, '--action', 'erase', '--method', 'ata-security-erase', '--execute', '--confirm', 'ERASE'],
      { platform: 'linux', out: () => {}, note: () => {}, show: () => true, deps: b.deps }), /fits 2 drives \(\/dev\/sdb, \/dev\/sdc\)/);
    assert.equal(b.changes().length, 0);
  } finally { b.done(); }
});

test('the command line erase of a disk another job holds is refused before the drive is read', async () => {
  const b = linuxBench({});
  try {
    let sends = 0;
    const send = (...args) => { sends++; return b.deps.send(...args); };
    const openExclusive = () => { throw Object.assign(new Error('busy'), { code: 'EBUSY' }); };
    await assert.rejects(main(['--serial', b.device.serial, '--action', 'erase', '--method', 'ata-security-erase', '--execute', '--confirm', 'ERASE'],
      { platform: 'linux', out: () => {}, deps: { ...b.deps, send, atWork: () => 'Another job holds it.', openExclusive } }), /Another job holds it/);
    assert.equal(sends, 0);
  } finally { b.done(); }
});
