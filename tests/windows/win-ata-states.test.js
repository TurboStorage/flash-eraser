import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createWinAtaStore } from '../../src/windows/win-ata-store.js';
import { OVER_LIMIT_NOTE, ataHelperScript } from '../../src/windows/win-ata-io.js';
import { createPasswordFile } from '../../src/windows/win-ata-password.js';
import { runAtaErase } from '../../src/ata/ata-erase-flow.js';
import { wrap, LOST } from '../kits/ata-erase-test-kit.js';
import { Secret } from '../../src/ata/ata-secret.js';
import { runAta } from '../../src/windows/win-ata-run.js';
import { openWindowsAtaHelper } from '../../src/windows/win-ata-io.js';
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import { bench, SERIAL, SECTORS } from '../kits/ata-erase-test-kit.js';
import { rig, skip, goodMachine, DISK, MODEL } from '../kits/win-ata-test-kit.js';

const device = (changes = {}) => ({ path: `\\\\.\\PhysicalDrive${DISK}`, model: MODEL, serial: SERIAL, reportedUniqueId: '5000000000000001', size: SECTORS * 512, bus: 'SATA', system: false, boot: false, ...changes });

function setup({ machine, fault, entry = device() } = {}) {
  const b = bench();
  const r = rig({ sim: b.sim, machine, fault });
  const deps = {
    discover: async () => [entry], openHelper: (s) => openWindowsAtaHelper(s, r.helperDeps), ensureFolder: () => r.jobs,
    helperScript: (o) => r.script({ serial: o.serial, readOnly: o.readOnly }), store: r.store,
  };
  const run = (options = {}) => runAta({ action: 'erase', method: 'ata-security-erase', device: entry, expected: driveIdentity(entry, SERIAL), onSecret: async () => true, deps, ...options });
  return { b, r, run, deps };
}

test('a damaged record file is left alone with a warning, and other drives work', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-rec-'));
  try {
    const store = createWinAtaStore({ dir });
    writeFileSync(path.join(dir, 'broken.record.json'), Buffer.alloc(64));
    writeFileSync(path.join(dir, 'odd.record.json'), '{"order":1}');
    await store.writeRecord({ jobId: 'good', serial: 'S2' });
    assert.deepEqual((await store.listRecords('S2')).map((r) => r.jobId), ['good']);
    assert.match(store.warnings.join(' '), /broken\.record\.json/);
    writeFileSync(path.join(dir, 'good.record.json'), '');
    await store.writeRecord({ jobId: 'good', serial: 'S2' });
    assert.equal((await store.listRecords('S2')).length, 1);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// The flow, the Windows store and the real password writer, with only the helper process stood in.
test('the password file the flow writes carries the model and size of the drive', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-pw-'));
  try {
    const written = [];
    const passwords = {
      create: (file, entry, secret) => createPasswordFile(file, entry, secret, { run: (script, line) => { written.push(JSON.parse(Buffer.from(line.split(' ')[2], 'base64').toString('utf8'))); return 'OK'; } }),
      read: () => ({ ...written.at(-1), secret: new Secret(written.at(-1).password) }),
    };
    const store = createWinAtaStore({ dir, passwords });
    const b = bench();
    const io = wrap(b.io, {
      savePassword: (save, entry, secret) => { writeFileSync(store.passwordFile(entry.jobId), ''); return store.savePassword(entry, secret); },
      findPasswords: (find, serial) => store.findPasswords(serial),
      prepareThenErase: async () => ({ prepare: { ...LOST }, unit: { ...LOST } }),
    });
    await runAtaErase(io, { method: 'ata-security-erase', serial: SERIAL });
    assert.equal(written.length, 1);
    assert.deepEqual([written[0].driveModel, written[0].driveSize], [MODEL, SECTORS * 512]);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the helper asks Windows for its own disk and partitions by number', () => {
  const script = ataHelperScript({ disk: DISK, serial: SERIAL, folder: 'C:\\none' });
  assert.equal((script.match(/Get-Disk(?! -Number 4000)/g) ?? []).length, 0);
  assert.equal((script.match(/Get-Partition(?! -DiskNumber 4000)/g) ?? []).length, 0);
  assert.doesNotMatch(script, /Get-Volume|Win32_DiskDrive/);
});

test('a typed password that cannot be used is answered with no helper started, and the next job runs', { skip }, async () => {
  const t = setup();
  try {
    let started = 0;
    const open = t.deps.openHelper;
    t.deps.openHelper = (s) => { started += 1; return open(s); };
    const result = await t.run({ action: 'unlock-disable', operatorPassword: { user: 'user', secret: 'passŁ' } });
    assert.equal(result.ok, false);
    assert.match(result.error, /Nothing was sent/);
    assert.doesNotMatch(JSON.stringify(result), /passŁ/);
    assert.equal(started, 0);
    assert.equal((await t.run({ action: 'inspect' })).security.enabled, false);
  } finally { t.r.done(); }
});

test('the text of Windows ends before ours begins', { skip }, async () => {
  const t = setup({ fault: (e) => (e.regs?.command === 0xf1 ? { code: 5 } : null) });
  try {
    const result = await t.run();
    assert.match(result.error, /with error 5: Access is denied\. Microsoft documents/);
  } finally { t.r.done(); }
});

test('the warning of a damaged record reaches the report', { skip }, async () => {
  const t = setup();
  try {
    writeFileSync(path.join(t.r.jobs, 'broken.record.json'), 'x');
    const result = await t.run();
    assert.equal(result.ok, true);
    assert.match(result.warnings.join(' '), /record cannot be read/);
  } finally { t.r.done(); }
});

test('the system disk can be read and not erased', { skip }, async () => {
  const t = setup({ entry: device({ system: true }), machine: goodMachine({ disk: { IsSystem: true } }) });
  try {
    const read = await t.run({ action: 'inspect' });
    assert.equal(read.security.enabled, false);
    assert.equal(t.r.drive.log.some((c) => 'write' in c || 'prep' in c), false);
    const erase = await t.run();
    assert.match(erase.error, /system or boot disk/);
  } finally { t.r.done(); }
});

test('the over-limit note claims only what its source shows', () => {
  assert.match(OVER_LIMIT_NOTE, /opensea-transport.*no Microsoft statement/);
  assert.doesNotMatch(OVER_LIMIT_NOTE, /Windows limit/);
});

test('the disk is brought online only after its identity is read again', () => {
  const script = ataHelperScript({ disk: DISK, serial: SERIAL, folder: 'C:\\none' });
  const online = script.slice(script.indexOf("$p[0] -eq 'online'"), script.indexOf("$p[0] -eq 'end'"));
  assert.ok(online.indexOf('identity mismatch') >= 0 && online.indexOf('identity mismatch') < online.indexOf('SetOffline'));
});

test('a USB adapter that clears EXTEND gives no registers for a 48-bit command', { skip }, async () => {
  const b = bench({ sim: true });
  const r = rig({ sim: b.sim, machine: goodMachine({ disk: { BusType: 'USB' } }), fault: (e) => (e.regs?.command === 0xb4 ? { noExtend: true } : null) });
  try {
    const { io, session } = await r.open();
    const status = await io.sanitizeStatus();
    assert.equal(status.returnComplete, false);
    assert.equal(status.cur, null);
    await session.close();
  } finally { r.done(); }
});

test('a kept password file of the system disk can be forgotten', { skip }, async () => {
  const t = setup({ entry: device({ system: true }), machine: goodMachine({ disk: { IsSystem: true } }) });
  try {
    const result = await t.run({ action: 'forget', jobId: 'none' });
    assert.equal(result.reason, 'No saved password for this job.');
  } finally { t.r.done(); }
});
