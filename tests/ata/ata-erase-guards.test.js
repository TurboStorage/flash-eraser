// Guards of the SATA flow: what proves an erase, what happens to saved blocks, and where a password may show.
import test from 'node:test';
import assert from 'node:assert/strict';
import { inspect } from 'node:util';
import { runAtaErase, recoverAtaDrive, inspectAtaDrive } from '../../src/ata/ata-erase-flow.js';
import { claimFromResult } from '../../src/erase/assurance.js';
import { Secret, passwordForms, scrub } from '../../src/ata/ata-secret.js';
import { searcher, findPassword } from '../kits/ata-erase-search-kit.js';
import { bench, wrap, setForeignPassword, SERIAL, OK, LOST, ABORT } from '../kits/ata-erase-test-kit.js';

const run = (b, io = b.io, method = 'ata-security-erase') => runAtaErase(io, { method, serial: SERIAL });
const recover = (b, action, extra = {}) => recoverAtaDrive(b.io, { serial: SERIAL, action, ...extra });
const PW = 'Abcd2345Wxyz6789';

// A job that stops inside the erase call: the record says it may have run.
async function stoppedAtErase(b, inside) {
  let stop;
  const stopped = new Promise((resolve) => { stop = resolve; });
  run(b, wrap(b.io, { prepareThenErase: async (real, ...a) => { await inside(real, a); stop(); return new Promise(() => {}); } }));
  await stopped;
}

test('a drive with no password proves no erase by itself: another tool removed it and the data is there', async () => {
  const b = bench();
  await stoppedAtErase(b, async () => {});
  setForeignPassword(b.sim, b.storage.shown.at(-1).password);
  b.sim.execute({ command: 0xf6, feature: 0, count: 1, lba: 0n }, (() => { const x = Buffer.alloc(512); x.write(b.storage.shown.at(-1).password, 2, 'latin1'); return x; })());
  assert.equal(b.sim.state().security, 'SEC1');
  const report = await recover(b, 'settle');
  assert.equal(report.ok, false);
  assert.match(report.error, /UNKNOWN/);
});

test('an ERASE UNIT the drive aborted is never later counted as run', async () => {
  const b = bench();
  const report = await run(b, wrap(b.io, { prepareThenErase: async () => { b.sim.partialErase(); return { prepare: OK, unit: ABORT }; } }));
  assert.equal(report.ok, false);
  b.sim.execute({ command: 0xf6, feature: 0, count: 1, lba: 0n }, (() => { const x = Buffer.alloc(512); x.write(b.storage.shown.at(-1).password, 2, 'latin1'); return x; })());
  const later = await recover(b, 'settle');
  assert.equal(later.ok, false);
});

test('the saved blocks are deleted after a successful erase and after a restore, and kept while an erase is in doubt', async () => {
  const done = bench();
  assert.equal((await run(done)).savedBlocks, null);
  assert.equal(done.storage.originals.size, 0);
  const restored = bench();
  await run(restored, wrap(restored.io, { prepareThenErase: async () => ({ prepare: ABORT, unit: null }) }));
  assert.equal(restored.storage.originals.size, 0);
  const doubt = bench();
  const report = await run(doubt, wrap(doubt.io, { prepareThenErase: async () => { doubt.sim.partialErase(); return { prepare: OK, unit: LOST }; } }));
  assert.equal(doubt.storage.originals.size, 1);
  assert.ok(report.savedBlocks);
});

test('a job that ended is not decided again by a later check', async () => {
  for (const method of ['ata-security-erase', 'ata-sanitize-block']) {
    const b = bench();
    assert.equal((await run(b, b.io, method)).ok, true);
    const later = await recover(b, 'settle');
    assert.equal(later.ok, false);
    assert.equal(later.commandState, 'not-sent');
    assert.equal(later.concluded.ok, true);
  }
});

test('erasing again writes new test blocks, so blocks from the first attempt prove nothing', async () => {
  const b = bench();
  setForeignPassword(b.sim, 'their pass');
  const operatorPassword = { identifier: 'user', secret: new Secret('their pass') };
  const report = await recover(b, 'erase-again', { operatorPassword, method: 'ata-security-erase' });
  assert.equal(report.ok, true);
  const [record] = [...b.storage.records.values()];
  assert.equal(record.markerSet, 1);
});

test('a password object prints as hidden in every form and can be overwritten', () => {
  const secret = new Secret(PW);
  for (const text of [String(secret), `${secret}`, JSON.stringify({ secret }), inspect(secret), inspect({ a: [secret] })]) {
    assert.equal(findPassword(text, PW), false, text);
    assert.match(text, /hidden/);
  }
  assert.equal(secret.reveal(), PW);
  secret.wipe();
  assert.equal(secret.reveal(), '\0'.repeat(PW.length));
});

test('the search finds plain text, UTF-16, base64 at every alignment and hex; cleaning removes them', () => {
  const forms = [PW, Buffer.from(PW, 'utf16le'), Buffer.from(PW).toString('base64'), Buffer.from(`x${PW}`).toString('base64'), Buffer.from(`xy${PW}z`).toString('base64'),
    Buffer.from(PW).toString('hex'), Buffer.from(PW, 'utf16le').toString('hex'), Buffer.from(PW, 'utf16le').toString('base64')];
  for (const f of forms) assert.equal(findPassword(f, PW), true, String(f));
  assert.equal(findPassword('nothing here', PW), false);
  assert.ok(passwordForms(PW).length > 10);
  for (const f of forms.filter((x) => typeof x === 'string')) assert.equal(findPassword(scrub(f, [new Secret(PW)]), PW), false, f);
});

test('an error from any call leaves the flow without the password, message and stack', async () => {
  const search = searcher();
  try {
    for (const name of ['identify', 'readBlocks', 'writeBlocks', 'writeRecord', 'listRecords', 'findPasswords', 'savePassword', 'showPassword', 'takeOffline', 'bringOnline', 'send', 'prepareThenErase', 'passwordFile', 'saveOriginals', 'deleteOriginals', 'deletePassword']) {
      for (let nth = 1; nth <= 6; nth++) {
        const b = bench();
        let count = 0;
        const fail = () => { const known = b.storage.shown.at(-1)?.password ?? [...b.storage.passwords.values()].at(-1)?.password ?? ''; throw new Error(`failed with ${known} ${Buffer.from(known).toString('hex')}`); };
        const real = b.io[name].bind(b.io);
        const io = { ...b.io, [name]: name === 'passwordFile' ? (...a) => (++count === nth ? fail() : real(...a)) : async (...a) => (++count === nth ? fail() : real(...a)) };
        let thrown = null;
        let report = null;
        try { report = await run(b, io); } catch (e) { thrown = e; }
        const passwords = [...b.storage.shown, ...b.storage.passwords.values()].map((p) => p.password);
        if (thrown) search.error(thrown, passwords, `${name} ${nth}`);
        search.results(b, report ? [report] : [], passwords, `${name} ${nth}`);
        await inspectAtaDrive(b.io, { serial: SERIAL });
      }
    }
  } finally { search.close(); }
});

// The completed bit can be left over from an earlier sanitize. No in-progress state is seen in either case below.
const staleBit = () => bench({ sanitize: { completedOk: true } });

test('settling an interrupted sanitize: a completed bit set before the job is not proof that it ran', async () => {
  const b = staleBit();
  let stop;
  const stopped = new Promise((resolve) => { stop = resolve; });
  run(b, wrap(b.io, { send: async () => { stop(); return new Promise(() => {}); } }), 'ata-sanitize-block');
  await stopped;
  const report = await recover(b, 'settle');
  assert.equal(report.ok, false);
  assert.equal(report.commandState, 'unknown');
  assert.match(report.error, /UNKNOWN/);
});

test('a sanitize command without a clean result: a completed bit set before the job does not show that it started', async () => {
  for (const reply of [LOST, ABORT, { ...OK, error: 1 }]) {
    const b = staleBit();
    const report = await run(b, wrap(b.io, { send: async () => reply }), 'ata-sanitize-block');
    assert.equal(report.ok, false, JSON.stringify(reply));
    assert.notEqual(report.commandState, 'sent', JSON.stringify(reply));
    assert.equal(report.verify, undefined);
  }
});

test('a successful erase removes the saved blocks of every earlier job of the drive, a half-saved one too', async () => {
  const b = bench();
  await run(b, wrap(b.io, { prepareThenErase: async () => { b.sim.partialErase(); return { prepare: OK, unit: LOST }; } }));
  assert.equal(b.storage.originals.size, 1);
  b.sim.powerCycle();
  const cut = await run(b, wrap(b.io, { saveOriginals: async (real, ...a) => { await real(...a); throw new Error('stopped'); } }), 'ata-sanitize-block');
  assert.equal(cut.ok, false);
  await recover(b, 'unlock-disable');
  const done = await run(b);
  assert.equal(done.ok, true, done.error);
  assert.equal(b.storage.originals.size, 0);
  for (const record of b.storage.records.values()) assert.deepEqual(record.originals, []);
});

test('the passwords a run held are overwritten when it ends; a typed one stays with its caller', async () => {
  const b = bench();
  const held = [];
  await run(b, wrap(b.io, { showPassword: async (real, jobId, secret) => { held.push(secret); return real(jobId, secret); } }));
  assert.ok(held.length > 0);
  for (const secret of held) assert.match(secret.reveal(), /^\0+$/);
  const c = bench();
  setForeignPassword(c.sim, 'their pass');
  const typed = new Secret('their pass');
  await recover(c, 'unlock-disable', { operatorPassword: { identifier: 'user', secret: typed } });
  assert.equal(typed.reveal(), 'their pass');
});

test('a sanitize state that changes between the two status reads stops the job before the command', async () => {
  for (const [start, second] of [['failed', 'idle'], ['idle', 'failed']]) {
    const b = staleBit();
    if (start === 'failed') b.sim.failSanitize();
    let reads = 0;
    const idle = { ...OK, cur: [0, 0, 0xff, 0xff, 0, 0x40, 0, 0], prev: [0, 0x80, 0, 0, 0, 0, 0, 0] };
    const failedRead = { ...ABORT, cur: [0, 0, 1, 0, 0, 0x40, 0, 0], prev: [0, 0, 0, 0, 0, 0, 0, 0] };
    let sends = 0;
    const report = await run(b, wrap(b.io, {
      sanitizeStatus: async (real) => (++reads === 2 ? (second === 'idle' ? idle : failedRead) : real()),
      send: async (real, ...a) => { sends++; return real(...a); },
    }), 'ata-sanitize-block');
    assert.equal(sends, 0, `${start} then ${second}`);
    assert.equal(report.ok, false);
    assert.match(report.error, /state changed/);
  }
});

test('a password file that cannot be read is named and left in place, and stops nothing else', async () => {
  // While the drive is locked: a typed password still works.
  const b = bench();
  await run(b, wrap(b.io, { prepareThenErase: async () => { b.sim.partialErase(); return { prepare: OK, unit: LOST }; } }));
  const password = b.storage.shown.at(-1).password;
  const [jobId] = [...b.storage.passwords.keys()];
  b.storage.passwords.set(jobId, { jobId, torn: true });
  b.sim.powerCycle();
  const found = await inspectAtaDrive(b.io, { serial: SERIAL });
  assert.ok(found.warnings.some((w) => w.includes('cannot be read') && w.includes(jobId)));
  assert.deepEqual(found.nextActions, ['enter-password']);
  const done = await recover(b, 'unlock-disable', { operatorPassword: { identifier: 'user', secret: new Secret(password) } });
  assert.equal(done.passwordRemoved, true);
  assert.equal(b.storage.passwords.has(jobId), true);
  // During later runs of the same drive and of another.
  for (const method of ['ata-security-erase', 'ata-sanitize-block']) {
    const later = await run(b, b.io, method);
    assert.equal(later.ok, true, later.error);
    assert.equal(b.storage.originals.size, 0);
  }
  const other = bench({ serial: 'OTHER' });
  other.storage.passwords.set('x', { jobId: 'x', torn: true });
  const report = await runAtaErase(other.io, { method: 'ata-security-erase', serial: 'OTHER' });
  assert.equal(report.ok, true, report.error);
  // It is named, and not called this drive's.
  assert.equal(report.warnings.length, 1);
  assert.match(report.warnings[0], /x\.ata-password\. It is not known whether it belongs to this drive/);
});

test('a password file cut off while it was saved: nothing is sent', async () => {
  const b = bench();
  let sends = 0;
  const report = await run(b, wrap(b.io, {
    savePassword: async (real, entry) => { b.storage.passwords.set(entry.jobId, { jobId: entry.jobId, torn: true }); },
    send: async (real, ...a) => { sends++; return real(...a); },
  }));
  assert.equal(report.ok, false);
  assert.equal(sends, 0);
  assert.equal(b.host.offline, false);
});

test('a status of a job that already ended carries no claim and says what to do when it had failed', async () => {
  const b = bench();
  await run(b);
  const later = await recover(b, 'settle');
  assert.equal(claimFromResult({ method: 'ata-security-erase', result: later }).outcome, 'not-run');
  const c = bench({ sanitizeOutcome: 'fail' });
  await run(c, c.io, 'ata-sanitize-block');
  assert.deepEqual((await recover(c, 'settle')).nextActions, ['sanitize-again']);
});

test('SET PASSWORD and DISABLE PASSWORD get a short time limit, ERASE UNIT the drive estimate', async () => {
  const b = bench({ eraseWord89: 60 });
  const limits = [];
  await run(b, wrap(b.io, {
    send: async (real, name, block, limit) => { limits.push([name, limit]); return real(name, block, limit); },
    prepareThenErase: async (real, name, block, limit) => { limits.push([name, limit]); return { prepare: ABORT, unit: null }; },
  }));
  assert.deepEqual(limits, [['security-set-password', 60], ['security-erase-unit-normal', 14400], ['security-disable-password', 60]]);
});

test('an error is cleaned with the passwords already held when the password files cannot be read afterwards', async () => {
  const b = bench();
  let saved = null;
  let finds = 0;
  const io = wrap(b.io, {
    savePassword: async (real, entry, secret) => { saved = secret.reveal(); return real(entry, secret); },
    findPasswords: async (real, serial) => { if (++finds > 1) throw new Error('gone'); return real(serial); },
    listRecords: async (real, serial) => { if (saved) throw new Error(`boom ${saved}`); return real(serial); },
  });
  let thrown = null;
  let report = null;
  try { report = await recoverAtaDrive(io, { serial: SERIAL, action: 'settle' }); await run(b, io); report = await recoverAtaDrive(io, { serial: SERIAL, action: 'settle' }); } catch (e) { thrown = e; }
  const text = `${thrown?.message} ${thrown?.stack} ${JSON.stringify(report)}`;
  assert.equal(findPassword(text, saved), false);
});
