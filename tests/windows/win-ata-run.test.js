import test from 'node:test';
import assert from 'node:assert/strict';
import { runAta } from '../../src/windows/win-ata-run.js';
import { openWindowsAtaHelper } from '../../src/windows/win-ata-io.js';
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import { Secret } from '../../src/ata/ata-secret.js';
import { parseLive } from '../../src/windows/win-live.js';
import { bench, SERIAL, SECTORS, setForeignPassword } from '../kits/ata-erase-test-kit.js';
import { findPassword } from '../kits/ata-erase-search-kit.js';
import { rig, skip, goodMachine, DISK, MODEL, VIRTUAL_PC } from '../kits/win-ata-test-kit.js';

const PATH = `\\\\.\\PhysicalDrive${DISK}`;
const METHOD = 'ata-security-erase';
const entry = (changes = {}) => ({
  path: PATH, model: MODEL, serial: SERIAL, reportedUniqueId: '5000000000000001', size: SECTORS * 512, bus: 'SATA', system: false, boot: false, firmware: 'SIM1', ...changes,
});
const shownAs = (device = entry(), identifySerial = SERIAL) => driveIdentity(device, identifySerial);

// A simulated drive with runAta wired to it. devices: what the inventory lists; machine: what the helper reads.
function setup({ devices = [entry()], machine, sim: simOptions, fault } = {}) {
  const b = bench(simOptions);
  const r = rig({ sim: b.sim, machine, fault });
  const deps = {
    discover: async () => devices,
    openHelper: (script) => openWindowsAtaHelper(script, r.helperDeps),
    ensureFolder: () => r.jobs,
    helperScript: (o) => r.script({ serial: o.serial, readOnly: o.readOnly }),
    store: r.store,
    io: { wait: async () => { b.sim.sanitizeTick(1); } },
  };
  const secrets = [], live = [];
  const run = (options = {}) => runAta({
    action: 'erase', method: METHOD, device: devices[0], expected: shownAs(), onSecret: async (jobId, text) => { secrets.push({ jobId, text }); return true; },
    onLive: (e) => live.push(e), deps, ...options,
  });
  // Nothing but IDENTIFY reached the drive, and nothing was written.
  const nothingSent = () => {
    assert.deepEqual(r.drive.log.filter((e) => e.regs && e.regs.command !== 0xec), []);
    assert.equal(r.drive.log.some((c) => 'write' in c || 'prep' in c), false);
  };
  return { b, r, deps, run, secrets, live, nothingSent };
}

test('an erase of the confirmed drive: the report, its stages and the password channel', { skip }, async () => {
  const t = setup();
  try {
    const result = await t.run();
    assert.equal(result.ok, true);
    for (const [key, value] of Object.entries({ dryRun: false, disk: DISK, command: METHOD, method: METHOD, firmware: 'SIM1', identifySerial: SERIAL, sent: true, commandState: 'sent', stopped: null, markersWritten: true, savedBlocks: null, savedBlocksDeleted: true })) assert.equal(result[key], value, key);
    assert.deepEqual(t.live.map((e) => e.stage), ['check', 'lock', 'mark', 'password', 'erase', 'verify', 'finish']);
    for (const e of t.live) assert.ok(parseLive(`@@${JSON.stringify(e)}`), e.stage);
    assert.equal(t.secrets.length, 1);
    const find = (x) => findPassword(JSON.stringify(x), t.secrets[0].text);
    assert.equal(find(result), false);
    assert.equal(find(t.live), false);
    assert.equal(t.r.host.offline, false);
  } finally { t.r.done(); }
});

test('without a secret channel no password is set', { skip }, async () => {
  const t = setup();
  try {
    const result = await t.run({ onSecret: null });
    assert.equal(result.ok, false);
    assert.equal(t.r.drive.log.some((e) => e.regs?.command === 0xf1), false);
    assert.equal(t.b.sim.securityState(), 'SEC1');
  } finally { t.r.done(); }
});

for (const [field, value, message] of [
  ['model', 'Another Model', /model/],
  ['serial', 'LISTED9999', /serial/],
  ['identifySerial', 'DRIVE9999', /serial/],
  ['uniqueId', '5000000000000009', /unique ID/],
  ['size', 123456, /size/],
  ['path', '\\\\.\\PhysicalDrive4001', /not found|moved/],
]) {
  test(`a drive whose ${field} differs from the one shown gets nothing`, { skip }, async () => {
    const t = setup();
    try {
      const result = await t.run({ expected: { ...shownAs(), [field]: value } });
      assert.equal(result.sent, false);
      assert.match(result.error, message);
      t.nothingSent();
      assert.equal(t.secrets.length, 0);
    } finally { t.r.done(); }
  });
}

// Swapped after the inventory was read: the helper's own read finds another drive, or cannot read a value.
for (const [name, options, message] of [
  ['another model', { machine: goodMachine({ disk: { FriendlyName: 'Another Model' } }) }, /model/],
  ['another size', { machine: goodMachine({ disk: { Size: 1234567 } }) }, /size/],
  ['another unique ID', { machine: goodMachine({ disk: { UniqueId: '5000000000000009' } }) }, /unique ID/],
  ['another serial from the drive itself', { sim: { serial: 'SWAPPED0001' } }, /serial SWAPPED0001/],
  ['another listed serial', { machine: goodMachine({ disk: { SerialNumber: 'LISTED9999' } }) }, /identity mismatch/],
  ['no model read', { machine: goodMachine({ disk: { FriendlyName: '' } }) }, /model not reported/],
  ['no size read', { machine: goodMachine({ disk: { Size: null } }) }, /size changed/],
  ['no listed serial read', { machine: goodMachine({ disk: { SerialNumber: '' } }) }, /identity mismatch|no serial/],
  ['no unique ID read', { machine: goodMachine({ disk: { UniqueId: '' } }) }, /no unique ID/],
  ['no serial in the drive\'s own answer', { sim: { serial: '' } }, /no serial|IDENTIFY/],
]) {
  test(`${name} at the last check: nothing is sent`, { skip }, async () => {
    const t = setup(options);
    try {
      const result = await t.run();
      assert.equal(result.sent, false);
      assert.match(result.error, message);
      t.nothingSent();
    } finally { t.r.done(); }
  });
}

test('a drive whose listed serial is not the one it answers with is erased, and its job is kept under its own', { skip }, async () => {
  const device = entry({ serial: 'LISTED0001' });
  const t = setup({ devices: [device], machine: goodMachine({ disk: { SerialNumber: 'LISTED0001' } }) });
  try {
    const result = await t.run({ expected: shownAs(device) });
    assert.equal(result.ok, true);
    assert.equal(result.identifySerial, SERIAL);
    assert.equal((await t.r.store.listRecords(SERIAL)).length, 1);
  } finally { t.r.done(); }
});

test('when the drive\'s own serial was not shown, a drive that answers with another one gets nothing', { skip }, async () => {
  const t = setup({ sim: { serial: 'SWAPPED0001' } });
  try {
    const result = await t.run({ expected: driveIdentity(entry()) });
    assert.match(result.error, /SWAPPED0001.*not shown/);
    t.nothingSent();
  } finally { t.r.done(); }
});

for (const [name, devices, message] of [
  ['the system disk', [entry({ system: true })], /system or boot/],
  ['a disk behind RAID', [entry({ bus: 'RAID' })], /RAID/],
  ['two disks with one serial', [entry(), entry({ path: '\\\\.\\PhysicalDrive4001' })], /More than one disk/],
  ['two disks with one unique ID', [entry(), entry({ path: '\\\\.\\PhysicalDrive4001', serial: 'OTHER' })], /More than one disk/],
  ['a drive that is gone', [], /not found/],
]) {
  test(`${name} in the inventory is refused before any helper starts`, { skip }, async () => {
    const t = setup({ devices });
    try {
      const result = await t.run({ device: devices[0] ?? null });
      assert.match(result.error, message);
      assert.equal(t.r.children.length, 0);
    } finally { t.r.done(); }
  });
}

test('every changing action needs the shown drive; a read may name the inventory entry', { skip }, async () => {
  const t = setup();
  try {
    for (const action of ['erase', 'settle', 'unlock-disable', 'erase-again']) assert.match((await t.run({ action, expected: null })).error, /does not say which drive/);
    assert.equal((await t.run({ action: 'forget', expected: null })).removed, false);
    assert.equal(t.r.children.length, 0);
    const read = await t.run({ action: 'inspect', expected: null });
    assert.equal(read.security.enabled, false);
    assert.equal(t.r.drive.log.some((c) => 'write' in c || 'prep' in c), false);
  } finally { t.r.done(); }
});

test('a stop asked for before the start sends nothing', { skip }, async () => {
  const t = setup();
  try {
    const result = await t.run({ shouldStop: () => true });
    assert.equal(result.stopped, 'before');
    t.nothingSent();
  } finally { t.r.done(); }
});

test('a password someone else set is typed: unlocked and removed, in no output', { skip }, async () => {
  const t = setup();
  setForeignPassword(t.b.sim, 'Their Pass 42');
  try {
    const result = await t.run({ action: 'unlock-disable', operatorPassword: { secret: new Secret('Their Pass 42'), identifier: 'user' } });
    assert.equal(result.passwordRemoved, true);
    assert.equal(findPassword(JSON.stringify([result, t.live, t.r.output]), 'Their Pass 42'), false);
  } finally { t.r.done(); }
});

test('a command Windows refuses is reported with its error number and the route that works', { skip }, async () => {
  const t = setup({ fault: (e) => (e.regs?.command === 0xf1 ? { code: 5 } : null) });
  try {
    const result = await t.run();
    assert.deepEqual(result.windowsErrors.map((e) => [e.command, e.code]), [['SECURITY SET PASSWORD', 5]]);
    for (const text of [result.error, result.result]) assert.match(text, /rejected.*error 5.*Linux can run them/);
    assert.equal(result.nextActions.includes('run-again'), false);
  } finally { t.r.done(); }
});

test('ERASE UNIT refused after the password was set: the result says to type the shown password on Linux', { skip }, async () => {
  const t = setup({ fault: (e) => ([0xf4, 0xf6].includes(e.regs?.command) ? { code: 5 } : null) });
  try {
    const result = await t.run();
    assert.equal(result.passwordMayBeSet, true);
    for (const text of [result.error, result.result]) assert.match(text, /SECURITY ERASE UNIT with error 5.*may hold the password that was shown.*type that password/);
    assert.equal(result.nextActions.includes('erase-again'), false);
  } finally { t.r.done(); }
});

const VOLUME = () => goodMachine({ partitions: [{ AccessPaths: ['\\\\?\\Volume{11111111-1111-1111-1111-111111111111}\\'] }] });
const prep = (r) => r.drive.log.filter((c) => 'prep' in c).map((c) => Number(c.prep));

for (const method of ['ata-security-erase', 'ata-security-erase-enhanced', 'ata-sanitize-block', 'ata-sanitize-crypto', 'ata-sanitize-overwrite']) {
  const sanitize = method.startsWith('ata-sanitize-');
  const changes = (e) => e.regs && (sanitize ? e.regs.command === 0xb4 && e.regs.feature !== 0 : e.regs.command === 0xf1);
  test(`${method}: Windows refuses it (error 5): refused, the drive as it was`, { skip }, async () => {
    const t = setup({ fault: (e) => (changes(e) ? { code: 5 } : null) });
    try {
      const result = await t.run({ method });
      assert.equal(result.ok, false);
      assert.doesNotMatch(result.error, /UNKNOWN/);
      assert.match(result.error, /rejected.*error 5.*Linux can run/);
      assert.equal(result.commandState, sanitize ? 'refused' : 'not-sent');
      assert.equal(result.markersRestored, true);
      assert.equal(result.passwordMayBeSet, false);
      if (!sanitize) assert.equal(result.passwordFile.state, 'removed');
      assert.equal(t.r.host.offline, false);
      assert.equal(t.b.data.equals(t.b.sim.read(0, SECTORS).data), true);
      assert.deepEqual(await t.r.store.findPasswords(SERIAL), []);
    } finally { t.r.done(); }
  });
}

for (const [name, method, command, code, again] of [
  ['an I/O error on the sanitize', 'ata-sanitize-block', 0xb4, 1117, 'run-again'],
  ['a timeout on ERASE UNIT', 'ata-security-erase', 0xf4, 121, 'erase-again'],
]) {
  test(`${name} is not a refusal: said as not known, the actions kept`, { skip }, async () => {
    const t = setup({ fault: (e) => (e.regs?.command === command && (command !== 0xb4 || e.regs.feature !== 0) ? { code } : null) });
    try {
      const result = await t.run({ method });
      assert.equal(result.commandState, 'unknown');
      assert.match(result.error, new RegExp(`returned Windows error ${code}.*Whether it ran is not known`));
      assert.doesNotMatch(result.error, /rejected|Windows PE/);
      assert.ok(result.nextActions.includes(again === 'run-again' ? 'wait' : again), result.nextActions.join());
    } finally { t.r.done(); }
  });
}

test('a password typed as text is taken, and what a job throws comes back as a result without it', { skip }, async () => {
  const t = setup();
  setForeignPassword(t.b.sim, 'Their Pass 42');
  try {
    const typed = await t.run({ action: 'unlock-disable', operatorPassword: { secret: 'Their Pass 42', identifier: 'user' } });
    assert.equal(typed.passwordRemoved, true);
    assert.equal(typed.experimental.length > 0, true);
    assert.equal(typed.stillRunning, false);
    t.deps.store = { ...t.r.store, listRecords: async () => { throw new Error('the job folder cannot be read'); } };
    const failed = await t.run();
    assert.equal(failed.ok, false);
    assert.match(failed.error, /job folder cannot be read/);
    assert.equal(failed.commandState, 'not-sent');
  } finally { t.r.done(); }
});

test('a frozen drive on Windows: Linux is named and Read again offered', { skip }, async () => {
  const t = setup({ sim: { security: { frozen: true } } });
  try {
    const result = await t.run();
    assert.match(result.error, /frozen.*Linux/);
    assert.doesNotMatch(result.error, /sleep and wake|to sleep/);
    assert.deepEqual(result.nextActions, ['read-again']);
  } finally { t.r.done(); }
});

test('SET PASSWORD refused on a disk with a volume: the blocks go back under the same locks', { skip }, async () => {
  // Once the disk is offline its volumes can no longer be opened.
  const t = setup({ machine: VOLUME(), fault: (e) => (e.regs?.command === 0xf1 ? { code: 5, notRun: true } : e.open?.includes('Volume') && t.r.host.offline ? { code: 2 } : null) });
  try {
    const result = await t.run();
    assert.equal(result.markersRestored, true, result.restoreError);
    assert.equal(t.b.data.equals(t.b.sim.read(0, SECTORS).data), true);
    const calls = prep(t.r);
    assert.equal(calls.filter((c) => c === 0x90018).length, 1, 'locked once');
    assert.ok(calls.indexOf(0x9001c) > calls.lastIndexOf(0x7c0f4), 'unlocked only after the disk is online again');
  } finally { t.r.done(); }
});

test('a disk that is offline already is taken over without locking volumes', { skip }, async () => {
  const machine = VOLUME();
  machine.disks[0].IsOffline = true;
  const t = setup({ machine, fault: (e) => (e.open?.includes('Volume') ? { code: 2 } : null) });
  try {
    assert.equal((await t.run()).ok, true);
    assert.equal(prep(t.r).includes(0x90018), false);
  } finally { t.r.done(); }
});

// SECURITY SET PASSWORD, UNLOCK, ERASE PREPARE, ERASE UNIT, DISABLE PASSWORD, and every SANITIZE but the status read.
const CHANGES = (r) => [0xf1, 0xf2, 0xf3, 0xf4, 0xf6].includes(r.command) || (r.command === 0xb4 && r.feature !== 0);
for (const [name, offline, fault, why] of [
  ['a disk another program has open, offline already', true, (e) => (e.open?.endsWith(' alone') ? { code: 32 } : null), /another program has the disk open/],
  ['a disk another program has open', false, (e) => (e.open?.endsWith(' alone') ? { code: 32 } : null), /another program has the disk open/],
  ['a disk whose other users cannot be looked for', true, (e) => (e.open?.endsWith(' alone') ? { code: 5 } : null), /could not be checked/],
  ['a disk a virtual PC has', true, (e) => (e.open === 'access-list' ? { code: VIRTUAL_PC } : null), /virtual PC/],
  ['a disk whose access list cannot be read', true, (e) => (e.open === 'access-list' ? { code: 5 } : null), /virtual PC uses this disk could not be read/],
]) test(`${name}: nothing is written or sent`, { skip }, async () => {
  const machine = VOLUME();
  machine.disks[0].IsOffline = offline;
  const t = setup({ machine, fault });
  try {
    const result = await t.run();
    assert.equal(result.ok, false); assert.equal(result.sent, false);
    assert.match(result.error, why);
    assert.deepEqual(t.r.drive.log.filter((e) => e.write !== undefined || (e.regs && CHANGES(e.regs))), []);
  } finally { t.r.done(); }
});

test('the disk cannot be opened: nothing is issued', { skip }, async () => {
  const t = setup({ fault: (e) => (e.open?.includes('PhysicalDrive') ? { code: 32 } : null) });
  try {
    const result = await t.run();
    assert.equal(result.sent, false);
    assert.match(result.error, /Nothing was sent/);
    assert.deepEqual(t.r.drive.log.filter((e) => e.regs), []);
  } finally { t.r.done(); }
});

test('a disk that was offline before any job stays offline', { skip }, async () => {
  const t = setup({ machine: goodMachine({ disk: { IsOffline: true } }) });
  try {
    assert.equal((await t.run()).ok, true);
    assert.equal(t.r.drive.log.some((c) => 'prep' in c && Buffer.from(c.value, 'base64')[8] === 0), false);
  } finally { t.r.done(); }
});
