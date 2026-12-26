// The whole SATA flow through the Linux layer, with only the ioctl faked. The same jobs run over the simulator's own
// drive interface and the results are compared. No device is opened.
import test from 'node:test';
import { constants } from 'node:fs';
import assert from 'node:assert/strict';
import { runAtaErase, recoverAtaDrive, inspectAtaDrive, forgetAtaPassword, METHODS } from '../../src/ata/ata-erase-flow.js';
import { bench, wrap, setForeignPassword, userData, METHOD_IDS, OK } from '../kits/ata-erase-test-kit.js';
import { runAtaCalls, LOST } from '../../src/linux/linux-ata-send.js';
import { passwordForms, Secret } from '../../src/ata/ata-secret.js';
import { claimFromResult } from '../../src/erase/assurance.js';
import { createLinuxAtaStore } from '../../src/linux/linux-ata-store.js';
import { buildAtaWrite, buildAtaWriteBlock } from '../../src/ata/ata-erase-commands.js';
import { runAta, isLibata, targetBlockers, NO_MOUNT_WARNING, USB_WARNING } from '../../src/linux/linux-ata-run.js';
import { linuxBench, confirmedDevice, shownDevice, SERIAL } from '../kits/linux-ata-test-kit.js';

const SAME = ['method', 'ok', 'sent', 'commandState', 'error', 'result', 'nextActions', 'passwordMayBeSet', 'markersWritten', 'markersRestored', 'stillRunning', 'passwordRemoved'];
const same = (linux, sim) => { for (const k of SAME) assert.deepEqual(linux[k] ?? (k === 'stillRunning' || k.startsWith('markers') ? false : undefined), sim[k] ?? (k === 'stillRunning' || k.startsWith('markers') ? false : undefined), k); };
const withBench = async (options, extra, body) => { const b = linuxBench(options, extra); try { await body(b); } finally { b.done(); } };

// No password in anything that left the layer; the password files are the one place.
function noPassword(b, ...outputs) {
  const text = Buffer.from(JSON.stringify([outputs, b.live, b.openFiles()]));
  const all = [...b.shown.map((s) => s.password), ...b.kernel.calls.filter((c) => c.data && c.regs).map((c) => c.data.subarray(2, 34).toString('latin1').replace(/\0+$/, ''))].filter(Boolean);
  for (const password of all) for (const form of passwordForms(password)) assert.equal(text.includes(form), false, 'a password left the layer');
}

for (const method of METHOD_IDS) {
  test(`${method}: the same result as over the simulator, read back from the drive and not from the cache`, () => withBench({}, {}, async (b) => {
    const reference = bench();
    const want = await runAtaErase(reference.io, { method, serial: SERIAL });
    const got = await b.run('erase', { method });
    same(got, want);
    assert.equal(got.ok, true);
    assert.equal(got.verify.passed, true);
    assert.equal(got.verify.dataSurvived, 0);
    assert.deepEqual(b.sim.state(), reference.sim.state());
    assert.equal(got.experimental, got.label);
    assert.equal(got.firmware, 'SIM1');
    assert.equal(got.savedBlocksDeleted, true);
    assert.ok(got.command.includes(METHODS[method].kind === 'sanitize' ? 'B4h' : 'F4h'));
    assert.ok(claimFromResult({ method, result: got, planEvidence: { assurance: method === 'ata-security-erase' ? 'clear' : 'purge' } }).methodClass);
    assert.equal(b.disk.exclusive, false, 'the hold ended');
    assert.deepEqual(b.reread, [{ path: '/dev/sdb', held: false }]);
    assert.deepEqual(b.awake, { held: 1, released: 1 });
    assert.equal(b.kernel.dSense, false, 'the sense format is put back');
    const stages = [...new Set(b.live.map((e) => e.stage))];
    assert.deepEqual(stages, METHODS[method].kind === 'security' ? ['check', 'lock', 'mark', 'password', 'erase', 'verify', 'finish'] : ['check', 'lock', 'mark', 'erase', 'verify', 'finish']);
    noPassword(b, got);
  }));
}

test('a cached marker block does not survive into the read-back', () => withBench({}, {}, async (b) => {
  // With the flush taken out the read-back sees the old blocks: the fake cache is what makes this test mean something.
  b.deps.flush = async () => {};
  const got = await b.run('erase');
  assert.equal(got.ok, false);
  assert.ok(got.verify.markersLeft > 0);
}));

test('PREPARE and UNIT go out in one call with nothing between them, and UNIT not at all after a refused PREPARE', () => withBench({}, {}, async (b) => {
  const lists = [];
  const send = b.deps.send;
  b.deps.send = async (req) => { lists.push(req.calls.map((c) => c.name)); return send(req); };
  assert.equal((await b.run()).ok, true);
  assert.deepEqual(lists.find((l) => l.includes('security-erase-prepare')), ['security-erase-prepare', 'security-erase-unit-normal']);
  const at = b.kernel.calls.findIndex((c) => c.regs?.command === 0xf3);
  assert.equal(b.kernel.calls[at + 1].regs.command, 0xf4);
}));

for (const [name, fault] of Object.entries({ 'ioctl error': { throw: true }, 'host status': { host: 7, skip: true }, 'no sense': { noSense: true } })) {
  test(`PREPARE with ${name}: ERASE UNIT is never issued`, () => withBench({}, { fault: (c) => (c.regs?.command === 0xf3 ? fault : null) }, async (b) => {
    const got = await b.run();
    assert.equal(got.ok, false);
    assert.equal(b.kernel.calls.some((c) => c.regs?.command === 0xf4), false);
    noPassword(b, got);
  }));
}

// Every way the ioctl can fail, on every command that changes the drive: never a success, never a password outside.
const FAULTS = {
  'refused by the ioctl': { throw: true, errno: 1, skip: true },
  'lost before the drive': { host: 3, skip: true },
  'late: the drive finished, the answer did not': { host: 3 },
  'no registers': { noSense: true },
  'short': { resid: 4 },
  'cut sense': { sense: Buffer.from([0x72, 1, 0, 0x1d, 0, 0, 0, 14, 0x09, 0x0c, 0, 0]) },
  "another command's sense": { sense: Buffer.from([0x72, 1, 0, 0x1d, 0, 0, 0, 14, 0x09, 0x0c, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0x50]) },
};
for (const [name, fault] of Object.entries(FAULTS)) {
  for (const command of [0xf1, 0xf4, 0xb4]) {
    test(`command ${command.toString(16)} ${name}: no success without proof`, () => {
      const method = command === 0xb4 ? 'ata-sanitize-block' : 'ata-security-erase';
      let hit = false;
      return withBench({}, { fault: (c) => (c.regs?.command === command && (command !== 0xb4 || c.regs.feature !== 0) ? (hit = true, fault) : null) }, async (b) => {
        const got = await b.run('erase', { method });
        assert.equal(hit, true);
        if (got.ok) assert.equal(got.verify.passed, true, 'success only with a passing read-back');
        if (fault.skip) { assert.equal(got.ok, false); assert.equal(b.sim.erasesStarted(), 0); }
        if (command === 0xf1) assert.equal(got.ok, false);
        noPassword(b, got);
      });
    });
  }
}

test('a result that is unknown says not to mount or write', () => withBench({}, { fault: (c) => (c.regs?.command === 0xf4 ? { host: 3, skip: true } : null) }, async (b) => {
  const got = await b.run();
  assert.equal(got.commandState, 'unknown');
  assert.ok(got.warnings.includes(NO_MOUNT_WARNING));
  assert.equal(b.disk.exclusive, false);
}));

// The five recovery actions, each against the same action over the simulator's interface.
test('unlock and disable with a typed password, erase again, settle, inspect and forget', async () => {
  for (const [state, action, extra] of [
    ['foreign', 'unlock-disable', {}], ['foreign-locked', 'unlock-disable', {}], ['foreign-locked', 'erase-again', { method: 'ata-security-erase' }], ['foreign', 'inspect', {}], ['foreign', 'settle', {}],
  ]) {
    const reference = bench();
    const b = linuxBench();
    try {
      for (const sim of [reference.sim, b.sim]) { setForeignPassword(sim); if (state === 'foreign-locked') sim.powerCycle(); }
      const typed = action === 'inspect' || action === 'settle' ? null : { identifier: 'user', secret: 'their pass' };
      const opts = { serial: SERIAL, ...extra };
      const want = action === 'inspect' ? await inspectAtaDrive(reference.io, opts)
        : await recoverAtaDrive(reference.io, { ...opts, action, operatorPassword: typed && { identifier: 'user', secret: new Secret('their pass') } });
      const got = await b.run(action, { method: null, ...extra, operatorPassword: typed });
      same(got, want);
      assert.deepEqual(b.sim.state(), reference.sim.state(), `${state} ${action}`);
      noPassword(b, got);
    } finally { b.done(); }
  }
});

test('an erase that lost its answer is settled, and a kept password file is forgotten only on a drive with no password', async () => {
  const reference = bench();
  let lose = true;
  const b = linuxBench({}, { fault: (c) => (lose && c.regs?.command === 0xf4 ? { host: 3, skip: true } : null) });
  try {
    const first = await b.run();
    assert.equal(first.commandState, 'unknown');
    const jobId = first.jobId;
    lose = false;
    assert.deepEqual(await b.run('forget', { jobId }), { removed: false, reason: 'The drive still has a password.' });
    const inspected = await b.run('inspect');
    assert.equal(inspected.passwordMayBeSet, true);
    assert.equal(b.shown.at(-1).jobId, jobId);
    const again = await b.run('erase-again', { jobId });
    assert.equal(again.ok, true);
    assert.equal((await b.run('settle')).statusOnly, true);
    assert.equal((await forgetAtaPassword(reference.io, { serial: SERIAL, jobId })).removed, false);
    // A job with a lost command keeps its password file until it is forgotten on a drive with no password.
    assert.deepEqual(await b.run('forget', { jobId }), { removed: true, reason: '' });
    assert.deepEqual(await b.run('forget', { jobId }), { removed: false, reason: 'No saved password for this job.' });
    noPassword(b, first, inspected, again);
  } finally { b.done(); }
});

test('a password that cannot be shown: nothing is sent to the drive', () => withBench({}, {}, async (b) => {
  const got = await b.run('erase', { onSecret: null });
  assert.equal(got.ok, false);
  assert.equal(b.changes().length, 0);
  assert.deepEqual(b.sim.dataSnapshot(), userData());
}));

test('a password file that cannot be read is named by its job', () => withBench({}, {}, async (b) => {
  b.store.prepare();
  b.fs.raw.writeFileSync(`${b.root}/passwords/job-torn.ata-password`, '{"jobId":');
  assert.deepEqual(await b.store.findPasswords(SERIAL), [{ jobId: 'job-torn', unreadable: true }]);
}));

test('a failed sanitize is seen and restarted on an old kernel too', () => withBench({}, { kernel: 'old' }, async (b) => {
  b.sim.failSanitize();
  const inspected = await b.run('inspect');
  assert.equal(inspected.sanitizeStatus.failed, true);
  assert.deepEqual((({ ok, error, readBackGap }) => [ok, error, readBackGap])(await b.run('erase', { method: 'ata-sanitize-block' })), [false, null, 'partial']);
  assert.equal(b.kernel.dSense, false);
}));

test('USB: offered with a full IDENTIFY and a warning; refused when the adapter drops it', async () => {
  await withBench({}, { device: confirmedDevice({ bus: 'usb' }) }, async (b) => {
    const got = await b.run();
    assert.equal(got.ok, true);
    assert.ok(got.warnings.includes(USB_WARNING));
    assert.equal(b.kernel.calls.some((c) => !c.regs), false, 'no mode page is sent to an adapter');
  });
  await withBench({}, { device: confirmedDevice({ bus: 'usb' }), fault: (c) => (c.regs?.command === 0xec ? { noSense: true } : null) }, async (b) => {
    const got = await b.run();
    assert.match(got.error, /SATA port/);
    assert.equal(b.changes().length, 0);
  });
});

test('every wrong-disk refusal sends nothing', async () => {
  const device = confirmedDevice();
  const shown = shownDevice(device);
  const volume = (over) => ({ path: '/dev/sdb1', type: 'part', filesystem: null, mountpoints: [], topology: { holders: [] }, ...over });
  const cases = {
    'not root': { over: { deps: { uid: 1000 } }, match: /needs root/ },
    'nothing shown': { run: { expected: null }, match: /does not say which drive/ },
    'two with the serial': { others: [{ ...device, path: '/dev/sdc' }], match: /cannot be told apart/ },
    'two with the unique id': { others: [{ ...device, path: '/dev/sdc', serial: 'B' }], match: /same unique identifier/ },
    'not sd': { device: confirmedDevice({ path: '/dev/nvme0n1' }), match: /not a SATA disk/ },
    'system disk': { device: confirmedDevice({ system: true }), match: /system or boot/ },
    'boot disk': { device: confirmedDevice({ boot: true }), match: /system or boot/ },
    'swap': { device: confirmedDevice({ swap: true }), match: /swapoff/ },
    'mounted': { device: confirmedDevice({ volumes: [volume({ mountpoints: ['/mnt'] })] }), match: /Unmount first/ },
    'held': { device: confirmedDevice({ volumes: [volume({ topology: { holders: ['dm-0'] } })] }), match: /held by dm-0/ },
    'raid member': { device: confirmedDevice({ volumes: [volume({ filesystem: 'linux_raid_member' })] }), match: /md RAID member/ },
    'pool member': { device: confirmedDevice({ volumes: [volume({ filesystem: 'zfs_member' })] }), match: /ZFS pool member/ },
    'no method': { run: { method: 'nope' }, match: /method/ },
    'stopped before': { run: { shouldStop: () => true }, match: /Stopped on request/ },
  };
  for (const [name, c] of Object.entries(cases)) {
    const b = linuxBench({}, { device: c.device, others: c.others });
    try {
      Object.assign(b.deps, c.over?.deps);
      const got = await b.run('erase', c.run);
      assert.match(got.error, c.match, name);
      assert.equal(got.sent, false, name);
      assert.equal(b.kernel.calls.length, 0, name);
      assert.equal(b.disk.opens.length, 0, name);
    } finally { b.done(); }
  }
});

test('a disk another process holds is not touched', async () => {
  await withBench({}, {}, async (b) => {
    await b.disk.openFile('/dev/sdb', constants.O_EXCL);
    b.disk.exclusive = true;
    const got = await b.run();
    assert.match(got.error, /cannot be held exclusively/);
    assert.equal(b.kernel.calls.length, 0);
  });
});

test('a disk another program has open without a claim is not touched', async () => {
  await withBench({}, {}, async (b) => {
    b.deps.others = () => ['qemu-system-x86 (process 71)'];
    const got = await b.run();
    assert.match(got.error, /cannot be held exclusively: open in qemu-system-x86 \(process 71\)/);
    assert.equal(b.kernel.calls.length, 0);
  });
});

test('the layer reports LUKS as no pool, and a plain disk as free', () => {
  assert.deepEqual(targetBlockers(confirmedDevice({ volumes: [{ path: '/dev/sdb1', type: 'part', filesystem: 'crypto_LUKS', mountpoints: [], topology: { holders: [] } }] })), []);
});

test('another platform is refused without a discovery', async () => {
  const got = await runAta({ action: 'erase', deps: { platform: 'win32', uid: 0, discover: async () => { throw new Error('not reached'); } } });
  assert.equal(got.commandState, 'not-sent');
});

// Each value of the drive that was shown, different or missing on the drive as it reads now.
test('every difference from the drive that was shown sends nothing and names it', async () => {
  const shown = shownDevice(confirmedDevice());
  const differs = [
    ['serial', { serial: 'OTHER' }, /serial SIMSATA0001, not OTHER/], ['model', { model: 'Other' }, /model Simulated SATA SSD, not Other/],
    ['size', { size: 1 }, /size changed/], ['path', { path: '/dev/sdz' }, /moved/], ['uniqueId', { uniqueId: '0x5999' }, /unique ID/],
    ['identifySerial', { identifySerial: 'OTHER' }, /serial SIMSATA0001, not OTHER/],
  ];
  for (const [field, change, match] of differs) {
    await withBench({}, {}, async (b) => {
      const got = await b.run('erase', { expected: { ...shown, ...change } });
      assert.match(got.error, match, field);
      assert.equal(b.changes().length, 0, field);
      assert.deepEqual(b.sim.dataSnapshot(), userData(), field);
      assert.equal(b.disk.exclusive, false, field);
    });
  }
  for (const [field, over] of Object.entries({ model: { model: null }, serial: { serial: null }, size: { size: null }, path: { path: null }, uniqueId: { reportedUniqueId: null } })) {
    await withBench({}, { device: confirmedDevice(over) }, async (b) => {
      const got = await b.run('erase', { expected: shown });
      assert.equal(got.sent, false, field);
      assert.equal(b.kernel.calls.length, 0, field);
    });
  }
});

test('a serial the drive does not give, or that cannot be read, refuses with the reason', async () => {
  for (const [fault, match] of [[{ noSense: true }, /did not end cleanly/], [{ host: 3, skip: true }, /did not end cleanly/], [{ throw: true }, /did not end cleanly/]]) {
    await withBench({}, { fault: (c) => (c.regs?.command === 0xec ? fault : null) }, async (b) => {
      const got = await b.run();
      assert.match(got.error, match);
      assert.equal(b.changes().length, 0);
    });
  }
  await withBench({ serial: '' }, {}, async (b) => {
    const got = await b.run('erase', { expected: shownDevice(b.device, 'SIMSATA0001') });
    assert.match(got.error, /reports no serial now/);
    assert.equal(b.changes().length, 0);
  });
  await withBench({}, {}, async (b) => {
    b.deps.discover = async () => { throw new Error('lsblk failed'); };
    assert.match((await b.run()).error, /lsblk failed/);
    assert.equal(b.kernel.calls.length, 0);
  });
});

test('a drive whose listed serial differs from its own works, and its records carry its own', () => withBench({}, { device: confirmedDevice({ serial: 'LISTED-0001' }) }, async (b) => {
  const got = await b.run();
  assert.equal(got.ok, true);
  assert.equal(got.identifySerial, SERIAL);
  assert.equal((await b.store.listRecords(SERIAL)).length, 1);
}));

test('a drive swapped between the first check and the first command: nothing is sent', async () => {
  for (const change of [{ serial: 'SWAPPED' }, { model: 'Other' }, { size: 512 }, { path: '/dev/sdc' }, null, { system: true }]) {
    await withBench({}, {}, async (b) => {
      let reads = 0;
      const first = b.deps.discover;
      b.deps.discover = async () => (reads++ === 0 ? first() : change ? [{ ...b.device, ...change }] : []);
      const got = await b.run();
      assert.equal(got.sent, false);
      assert.equal(reads, 2);
      assert.equal(b.kernel.calls.length, 0, JSON.stringify(change));
      assert.equal(b.disk.exclusive, false);
    });
  }
  // The same listing over another drive: what the open device says about itself differs, or the held device is another.
  await withBench({ serial: 'SWAPPED' }, {}, async (b) => {
    assert.match((await b.run('erase', { expected: shownDevice(b.device) })).error, /serial SWAPPED, not SIMSATA0001/);
    assert.equal(b.changes().length, 0);
  });
  await withBench({}, {}, async (b) => {
    const open = b.disk.openFile;
    b.deps.openFile = async (p, flags) => { const h = await open(p, flags); if (flags & constants.O_EXCL) h.stat = async () => ({ rdev: 1 }); return h; };
    assert.match((await b.run()).error, /not the same device/);
    assert.equal(b.kernel.calls.length, 0);
    assert.equal(b.disk.exclusive, false);
  });
});

// UNLOCK and DISABLE PASSWORD, on a drive whose password another system set.
for (const [name, fault] of Object.entries(FAULTS)) {
  for (const command of [0xf2, 0xf6]) {
    test(`command ${command.toString(16)} ${name}: never a success, the password stays out of every output`, async () => {
      let hit = false;
      await withBench({}, { fault: (c) => (c.regs?.command === command ? (hit = true, fault) : null) }, async (b) => {
        setForeignPassword(b.sim);
        b.sim.powerCycle();
        const got = await b.run('unlock-disable', { method: null, operatorPassword: { identifier: 'user', secret: 'their pass' } });
        assert.equal(hit, true);
        assert.equal(got.ok, false);
        assert.equal(b.sim.erasesStarted(), 0);
        if (fault.skip) assert.notEqual(b.sim.state().security, 'SEC1');
        assert.equal(JSON.stringify([got, b.live, b.openFiles()]).includes('their pass'), false);
      });
    });
  }
}

test('a worker that dies during ERASE UNIT: unknown, and the password is kept', () => withBench({}, {}, async (b) => {
  const send = b.deps.send;
  b.deps.send = async (req) => {
    if (!req.calls.some((c) => c.name === 'security-erase-prepare')) return send(req);
    return [LOST, LOST];
  };
  const got = await b.run();
  assert.equal(got.ok, false);
  assert.equal(got.commandState, 'unknown');
  assert.equal(got.passwordMayBeSet, true);
  assert.equal(got.passwordFile.state, 'kept');
  assert.ok(got.warnings.includes(NO_MOUNT_WARNING));
  noPassword(b, got);
}));

test('every password block handed to send is zeros after the run, without send touching it', () => withBench({}, {}, async (b) => {
  const seen = [];
  b.deps.send = async ({ fd, calls }) => {
    for (const c of calls) if (c.block && c.name.startsWith('security-')) seen.push(c.block);
    return runAtaCalls({ fd, calls: calls.map((c) => ({ ...c, block: c.block && Buffer.from(c.block) })), ioctl: b.kernel.ioctl });
  };
  assert.equal((await b.run()).ok, true);
  assert.equal(seen.length, 2);
  for (const block of seen) assert.ok(block.every((x) => x === 0));
}));

test('a job folder that fails after SET PASSWORD: no success, and the password is reported as possibly set', () => withBench({}, {}, async (b) => {
  const send = b.deps.send;
  let sentOne = false;
  b.deps.send = async (req) => {
    const out = await send(req);
    if (req.calls[0].name === 'security-set-password') sentOne = true;
    return out;
  };
  // The job folder fails from here on, so the flow cannot finish and throws.
  const broken = () => { if (sentOne) throw new Error('disk full'); };
  const { writeRecord, listRecords, findPasswords } = b.store;
  b.store.writeRecord = async (r) => { broken(); return writeRecord(r); };
  b.store.listRecords = async (s) => { broken(); return listRecords(s); };
  b.store.findPasswords = async (s) => { broken(); return findPasswords(s); };
  const got = await b.run();
  assert.equal(got.ok, false);
  assert.equal(got.passwordMayBeSet, true);
  assert.equal(got.sent, false, 'no erase command went out');
}));

test('a flow that throws after a command went out reads as unknown', () => withBench({}, {}, async (b) => {
  const send = b.deps.send;
  let sentOne = false;
  b.deps.send = async (req) => {
    const out = await send(req);
    if (req.calls[0].name === 'security-set-password') sentOne = true;
    return out;
  };
  const { writeRecord, passwordFile } = b.store;
  b.store.writeRecord = async (r) => { if (sentOne) throw new Error('disk full'); return writeRecord(r); };
  b.store.passwordFile = (id) => { if (sentOne) throw new Error('gone'); return passwordFile(id); };
  const got = await b.run();
  assert.equal(got.ok, false);
  assert.equal(got.commandState, 'unknown');
  assert.equal(got.sent, true);
  assert.ok(got.warnings.includes(NO_MOUNT_WARNING));
  noPassword(b, got);
}));

// A job whose password this app set, stopped by a lost ERASE UNIT, then each recovery action over both interfaces.
test('settle, unlock and disable, and erase again on a password of this app match the simulator', async () => {
  for (const action of ['settle', 'unlock-disable', 'erase-again']) {
    const reference = bench();
    const lossy = wrap(reference.io, { prepareThenErase: async () => ({ prepare: OK, unit: LOST }) });
    let lose = true;
    const b = linuxBench({}, { fault: (c) => (lose && c.regs?.command === 0xf4 ? { host: 3, skip: true } : null) });
    try {
      same(await b.run(), await runAtaErase(lossy, { method: 'ata-security-erase', serial: SERIAL }));
      lose = false;
      const method = action === 'erase-again' ? 'ata-security-erase' : null;
      const want = await recoverAtaDrive(reference.io, { serial: SERIAL, action, method });
      const got = await b.run(action, { method });
      same(got, want);
      assert.deepEqual(b.sim.state(), reference.sim.state(), action);
      noPassword(b, got);
    } finally { b.done(); }
  }
});

test('the sense format is changed only on a disk the kernel serves itself, and never by inspect elsewhere', async () => {
  assert.equal(await isLibata('/dev/sdb', { resolve: async () => '/sys/devices/pci0000:00/0000:00:17.0/ata3/host2/target2:0:0/2:0:0:0' }), true);
  assert.equal(await isLibata('/dev/sdb', { resolve: async () => '/sys/devices/pci0000:00/0000:01:00.0/host0/port-0:0/end_device-0:0/target0:0:0/0:0:0:0' }), false);
  assert.equal(await isLibata('/dev/sdb', { resolve: async () => { throw new Error('ENOENT'); } }), false);
  await withBench({}, {}, async (b) => {
    b.deps.isLibata = async () => false;
    await b.run('inspect', { method: null });
    assert.equal(b.kernel.calls.some((c) => !c.regs), false);
  });
});

test('a disk is not reported offline once the hold on it has ended', () => withBench({}, { fault: (c) => (c.regs?.command === 0xf4 ? { host: 3, skip: true } : null) }, async (b) => {
  const r = await b.run('erase');
  assert.equal(b.disk.exclusive, false, 'fixture: the hold ended');
  assert.equal(r.diskOffline, false);
  b.sim.powerCycle();
  const settled = await b.run('settle');
  assert.equal(settled.diskOffline, false);
}));

test('a job that left test blocks and a password offers settle again once the password was removed elsewhere', () => withBench({}, { fault: (c) => (c.regs?.command === 0xf4 ? { host: 3, skip: true } : null) }, async (b) => {
  await b.run('erase');
  b.sim.powerCycle();
  for (const name of ['security-unlock', 'security-disable-password']) b.sim.execute(buildAtaWrite(name), buildAtaWriteBlock(name, b.shown[0].password, {}));
  const read = await b.run('inspect');
  assert.ok(read.nextActions.includes('settle'), JSON.stringify(read.nextActions));
  await b.run('settle');
}));

test('a read with the job folder mounted by another account says where earlier files may lie', () => withBench({}, {}, async (b) => {
  const store = createLinuxAtaStore({ top: '/app', fs: b.fs, makeParent: () => {}, place: () => ({ base: '/app/data', top: '/app', others: [], notice: 'Mounted.', hidden: 'Files may lie under /x: unmount it and start again.' }) });
  b.deps.store = store;
  const r = await b.run('inspect');
  assert.match(r.result, /unmount it and start again/);
  store.close();
}));

test('targetBlockers: a disk the system may use without mounting it now is refused', async () => {
  const { targetBlockers } = await import('../../src/linux/linux-ata-run.js');
  const d = { path: '/dev/sdb', volumes: [], topology: { holders: [] }, systemUse: { system: [], doubts: ['/etc/fstab could not be read.'] } };
  assert.match(targetBlockers(d).join(' '), /fstab could not be read/);
});
