// SATA and SAS erase from the page's requests to the simulated drive: the job, the password, the certificate, what
// else reaches the disk while it runs, recovery, and the wrong-disk and no-key cases.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { passwordForms } from '../../src/ata/ata-secret.js';
import { recoverInterruptedJobs, familyOf, withoutTyped, HELD_TEXT } from '../../src/erase/erase-jobs.js';
import { confirmedDevice, filesText, openWindow, wiringBench } from '../kits/drive-wiring-test-kit.js';

const ATA = ['ata-security-erase', 'ata-security-erase-enhanced', 'ata-sanitize-block', 'ata-sanitize-crypto', 'ata-sanitize-overwrite'];
const SAS = ['scsi-sanitize-crypto', 'scsi-sanitize-block', 'scsi-sanitize-overwrite'];

// Everything the server, the console and the disk showed, searched for each password in every form.
function noPassword(passwords, ...texts) {
  const all = Buffer.from(texts.join('\n'), 'latin1');
  for (const p of passwords) for (const form of passwordForms(p)) assert.equal(all.includes(form), false, `the password is in an answer or a file: ${form.toString('latin1')}`);
}

function capture(t) {
  const lines = [];
  for (const name of ['log', 'error', 'warn', 'info']) t.mock.method(console, name, (...a) => { lines.push(a.map(String).join(' ')); });
  return lines;
}

for (const method of ATA) {
  test(`${method}: from the page to a certificate, the password only in its own answer`, async (t) => {
    const console_ = capture(t);
    const b = wiringBench(t, 'ata');
    const w = await openWindow(t, b.make());
    const r = await w.erase(method);
    assert.equal(r.status, 202, r.text);
    const { st, passwords } = await w.finish(r.json.jobId);
    assert.equal(st.state, 'passed', st.result?.error);
    const cert = (await w.send(`/api/erase/certificate?id=${r.json.jobId}&format=json`, 'erase')).json;
    assert.equal(cert.method.id, method);
    assert.equal(cert.experimental, 'Experimental: not yet proven on a real SATA drive');
    assert.equal(cert.sata.identifySerial, 'SIMSATA0001');
    const html = (await w.send(`/api/erase/certificate?id=${r.json.jobId}&format=html`, 'erase')).text;
    assert.match(html, /SATA/);
    await w.send('/api/erase/jobs', 'erase');
    const security = method.startsWith('ata-security');
    assert.equal(passwords.length > 0, security, 'only Security Erase sets a password');
    if (security) {
      assert.match(passwords[0].file, /passwords/);
      assert.equal((await w.password(r.json.jobId)).error, 'No password is held for this job.', 'wiped once the drive reads disabled');
      assert.equal(st.passwordKept, undefined);
    }
    noPassword(passwords.map((p) => p.password), ...w.seen, filesText(b.root), filesText(b.bench), console_.join('\n'), JSON.stringify(b.bench.live));
  });
}

for (const kind of ['sas', 'sas-win']) {
  for (const method of SAS) {
    test(`${method} (${kind}): from the page to a certificate`, async (t) => {
      const b = wiringBench(t, kind);
      const w = await openWindow(t, b.make());
      const r = await w.erase(method);
      assert.equal(r.status, 202, r.text);
      const { st } = await w.finish(r.json.jobId);
      assert.equal(st.state, 'passed', st.result?.error);
      const cert = (await w.send(`/api/erase/certificate?id=${r.json.jobId}&format=json`, 'erase')).json;
      assert.equal(cert.sas.identifySerial, 'SIMSAS0001');
      assert.equal(cert.sas.blockLength, 512);
      assert.equal(cert.sas.support, 'yes');
      assert.equal(cert.experimental, 'Experimental: not yet proven on a real SAS drive');
      assert.equal(b.calls.monitor, 0, 'no monitor beside a SAS job');
      assert.equal(b.bench.sim.sanitizeCommands, 1);
    });
  }
}

test('a window that never says it showed the password: nothing is set or erased, and the result says so', async (t) => {
  const b = wiringBench(t, 'ata', {}, { desk: { timeoutMs: 40 } });
  const w = await openWindow(t, b.make());
  const r = await w.erase('ata-security-erase');
  const { st } = await w.finish(r.json.jobId, { onPassword: 'ignore' });
  assert.equal(st.state === 'passed', false);
  assert.match(st.result.error, /did not show the password/);
  assert.deepEqual(b.bench.changes(), []);
});

test('while a SATA job runs, nothing else is sent to the disk', async (t) => {
  const b = wiringBench(t, 'ata');
  const w = await openWindow(t, b.make());
  const first = await w.look();
  const stream = await fetch(`${w.base}/api/monitor?device=${encodeURIComponent(first.device)}&snapshot=${first.snapshot}`, { headers: { 'X-Flash-Eraser-Request': 'monitor' } });
  assert.equal(stream.status, 200);
  const r = await w.erase('ata-security-erase');
  assert.equal(r.status, 202, r.text);
  await stream.text();
  assert.deepEqual(b.monitorStops, [first.device], 'the open monitor was ended before the job');
  // The job now waits for the window to show the password.
  for (let i = 0; i < 400 && !(await w.job(r.json.jobId)).passwordWaiting; i++) await new Promise((x) => { setTimeout(x, 5); });
  // The drive list stays fresh for the other disks: listing it on Linux sends no drive a command.
  const before = { ioctl: b.bench.kernel.calls.length, reads: b.calls.reads, monitor: b.calls.monitor };
  const list = await w.list();
  const q = `device=${encodeURIComponent(first.device)}&snapshot=${list.snapshotId}`;
  const answers = [];
  for (const [url, header] of [['/api/ata', 'ata'], ['/api/nvme', 'nvme'], ['/api/health', 'health'], ['/api/capabilities', 'capabilities'], ['/api/monitor', 'monitor'], ['/api/drive/holders', 'drive']]) {
    answers.push([url, (await w.send(`${url}?${q}`, header)).status]);
  }
  answers.push(['selftest', (await w.send(`/api/selftest?${q}&poll=1`, 'selftest')).status]);
  answers.push(['scan', (await w.send('/api/scan', 'scan', { body: { snapshot: list.snapshotId, device: first.device } })).status]);
  delete first.plan;
  answers.push(['second erase', (await w.send('/api/erase', 'erase', { body: { ...first, snapshot: list.snapshotId, method: 'ata-sanitize-block', confirm: 'ERASE' } })).status]);
  assert.deepEqual(answers.map(([, s]) => s), answers.map(() => 409), JSON.stringify(answers));
  assert.match((await w.send(`/api/health?${q}`, 'health')).json.error, /An erase is running/);
  assert.deepEqual({ ioctl: b.bench.kernel.calls.length, reads: b.calls.reads, monitor: b.calls.monitor }, before);
  assert.equal((await w.finish(r.json.jobId)).st.state, 'passed');
});

test('a drive another password locked: asked for it, unlocked with the typed one, which appears nowhere', async (t) => {
  const console_ = capture(t);
  for (const [field, value] of [['password', 'Typed-Pass-77'], ['passwordHex', Buffer.from('Typed-Pass-77').toString('hex')]]) {
    const b = wiringBench(t, 'ata', { security: { enabled: true, userPassword: 'Typed-Pass-77' } });
    b.bench.sim.powerCycle();
    const w = await openWindow(t, b.make());
    const read = await w.look();
    assert.equal(read.plan.ataSecurity.state, 'locked');
    const none = await w.recover('unlock-disable');
    assert.deepEqual((await w.finish(none.json.jobId)).st.result.nextActions, ['enter-password']);
    const r = await w.recover('unlock-disable', { [field]: value, identifier: 'user' });
    assert.equal(r.status, 202, r.text);
    const { st } = await w.finish(r.json.jobId);
    assert.equal(st.state, 'done', st.result?.error);
    assert.equal(b.bench.sim.state().security, 'SEC1');
    assert.equal(st.certificateReady, false, 'an unlock is not an erase');
    assert.equal(st.result.passwordRemoved, true, 'the page is told the lock it read is gone');
    await w.send('/api/erase/jobs', 'erase');
    noPassword(['Typed-Pass-77'], ...w.seen, filesText(b.root), filesText(b.bench), console_.join('\n'), JSON.stringify(b.bench.live));
  }
});

test('erase again from a locked drive needs ERASE, then erases with the typed password', async (t) => {
  const b = wiringBench(t, 'ata', { security: { enabled: true, userPassword: 'Typed-Pass-77' } });
    b.bench.sim.powerCycle();
  const w = await openWindow(t, b.make());
  assert.equal((await w.recover('erase-again', { method: 'ata-security-erase', password: 'Typed-Pass-77' })).status, 400);
  assert.deepEqual(b.bench.changes(), []);
  const r = await w.recover('erase-again', { method: 'ata-security-erase', password: 'Typed-Pass-77', confirm: 'ERASE' });
  assert.equal(r.status, 202, r.text);
  const { st } = await w.finish(r.json.jobId);
  // Refused reads leave no test blocks, so the erase has completed and was not checked.
  assert.deepEqual([st.state, st.result.ok, b.bench.sim.state().security, st.claim.outcome], ['not-checked', false, 'SEC1', 'not-checked'], JSON.stringify(st.result));
  assert.equal(st.certificateReady, true);
  noPassword(['Typed-Pass-77'], ...w.seen, filesText(b.root));
});

test('a body that is not JSON is not quoted back', async (t) => {
  const b = wiringBench(t, 'ata');
  const w = await openWindow(t, b.make());
  const r = await w.send('/api/erase/recover', 'erase', { body: '{"password":"Typed-Pass-77", nope' });
  assert.deepEqual([r.status, r.json], [400, { error: 'Invalid JSON.' }]);
});

// The server goes away in the middle of ERASE UNIT; the drive loses power; a new server reads the job from disk.
test('a power cut in the middle, then a new server: the job reads interrupted and recovery finishes it', async (t) => {
  const console_ = capture(t);
  const b = wiringBench(t, 'ata');
  const send = b.bench.deps.send;
  let cut = false;
  b.bench.deps.send = (args) => {
    if (args.calls.some((c) => c.afterClean)) { cut = true; return new Promise(() => {}); }
    return cut ? new Promise(() => {}) : send(args);
  };
  const w = await openWindow(t, b.make());
  const r = await w.erase('ata-security-erase');
  const id = r.json.jobId;
  const passwords = [];
  for (let i = 0; i < 800 && !cut; i++) {
    if ((await w.job(id)).passwordWaiting) { const s = await w.password(id); passwords.push(s.password); await w.send('/api/erase/secret', 'erase', { body: { id, shown: true, showing: s.showing } }); }
    await new Promise((x) => { setTimeout(x, 5); });
  }
  assert.equal(cut, true);
  b.bench.sim.powerCycle();
  b.bench.deps.send = send;
  b.bench.disk.exclusive = false;
  await recoverInterruptedJobs({ store: b.store, isAlive: () => false });
  const later = await openWindow(t, b.make());
  const jobs = (await later.send('/api/erase/jobs', 'erase')).json.jobs;
  const old = jobs.find((j) => j.id === id);
  assert.deepEqual([old.state, old.family, old.resolvedBy ?? null], ['interrupted', 'ata', null]);
  assert.match(old.note, /Recovery panel/);
  const read = await later.look();
  assert.equal(read.plan.ataSecurity.state, 'locked');
  const unlock = await later.recover('unlock-disable');
  assert.equal(unlock.status, 202, unlock.text);
  const done = await later.finish(unlock.json.jobId);
  assert.equal(done.st.state, 'done', JSON.stringify(done.st.result));
  assert.equal(b.bench.sim.state().security, 'SEC1', 'the saved password was used');
  const after = (await later.send('/api/erase/jobs', 'erase')).json.jobs.find((j) => j.id === id);
  assert.equal(after.resolvedBy, unlock.json.jobId);
  noPassword([...passwords, ...done.passwords.map((p) => p.password)], ...w.seen, ...later.seen, filesText(b.root), filesText(b.bench), console_.join('\n'));
});

test('without the window key another program gets no password and starts nothing', async (t) => {
  const b = wiringBench(t, 'ata');
  const w = await openWindow(t, b.make());
  const r = await w.erase('ata-security-erase');
  for (let i = 0; i < 400 && !(await w.job(r.json.jobId)).passwordWaiting; i++) await new Promise((x) => { setTimeout(x, 5); });
  for (const key of [null, 'ef56'.repeat(16)]) {
    for (const [url, body] of [['/api/erase/secret', { id: r.json.jobId }], ['/api/erase/secret', { id: r.json.jobId, shown: true, showing: 1 }], ['/api/erase/recover', { action: 'settle' }], ['/api/erase', { method: 'ata-sanitize-block', confirm: 'ERASE' }]]) {
      const a = await w.send(url, 'erase', { body, key });
      assert.equal(a.status, 403, url);
      assert.equal(a.json.password, undefined);
    }
  }
  assert.equal((await w.job(r.json.jobId)).passwordWaiting, true, 'no other program confirmed the showing');
  const s = await w.send('/api/erase/secret', 'erase', { body: { id: r.json.jobId } });
  assert.equal(s.headers.get('cache-control'), 'no-store');
  assert.equal((await w.finish(r.json.jobId)).st.state, 'passed');
});

test('the wrong disk: system, mounted, swapped and twin serial get nothing', async (t) => {
  const cases = [
    ['system disk', { system: true }],
    ['mounted', { volumes: [{ path: '/dev/sdb1', mountpoints: ['/mnt/x'], filesystem: 'ext4' }] }],
  ];
  for (const [name, over] of cases) {
    const b = wiringBench(t, 'ata', {}, { device: confirmedDevice(over) });
    const w = await openWindow(t, b.make());
    const r = await w.erase('ata-security-erase');
    if (r.status === 202) assert.notEqual((await w.finish(r.json.jobId)).st.state, 'passed', name);
    assert.deepEqual(b.bench.changes(), [], name);
  }
  const b = wiringBench(t, 'ata');
  const w = await openWindow(t, b.make());
  const shown = await w.look();
  delete shown.plan;
  const body = { ...shown, method: 'ata-security-erase', confirm: 'ERASE' };
  b.state.device = { ...b.state.device, serial: 'SWAPPED' };
  assert.equal((await w.send('/api/erase', 'erase', { body })).status, 409);
  b.state.device = b.bench.device;
  b.state.others = [{ ...b.bench.device, id: '/dev/sdc', path: '/dev/sdc' }];
  const twin = await w.list();
  assert.equal((await w.send('/api/erase', 'erase', { body: { ...body, snapshot: twin.snapshotId } })).status, 409);
  assert.deepEqual(b.bench.changes(), []);
});

test('a typed password is left out of free text only, the whole field', () => {
  const r = withoutTyped({ commandState: 'sent', nextActions: ['settle'], error: 'bad sent value', warnings: ['ok', 'it was sent'] }, 'sent');
  assert.deepEqual(r, { commandState: 'sent', nextActions: ['settle'], error: HELD_TEXT, warnings: ['ok', HELD_TEXT] });
});

test('which methods are a SATA or SAS job', () => {
  assert.deepEqual([...ATA, ...SAS].map(familyOf), [...ATA.map(() => 'ata'), ...SAS.map(() => 'scsi')]);
  assert.equal(familyOf('sanitize-block'), null);
  assert.ok(path.sep);
});

for (const [kind, method] of [['ata', 'ata-security-erase'], ['ata', 'ata-sanitize-block'], ['sas', 'scsi-sanitize-block'], ['sas-win', 'scsi-sanitize-block']]) {
  test(`${method} (${kind}): the view gets what the read-back read`, async (t) => {
    const b = wiringBench(t, kind);
    const w = await openWindow(t, b.make());
    const r = await w.erase(method);
    const { st } = await w.finish(r.json.jobId);
    assert.ok(st.result.verify.samples > 0 && st.result.verify.markersLeft === 0, JSON.stringify(st.result.verify));
  });
}

test('the certificate says disabled and not locked, and states ERASE UNIT once', async (t) => {
  const b = wiringBench(t, 'ata');
  const w = await openWindow(t, b.make());
  const r = await w.erase('ata-security-erase');
  await w.finish(r.json.jobId);
  const cert = (await w.send(`/api/erase/certificate?id=${r.json.jobId}&format=json`, 'erase')).json;
  assert.deepEqual(cert.sata.securityAfter, { enabled: false, locked: false });
  assert.equal(cert.claim.evidence.filter((x) => x.startsWith('ERASE UNIT completed')).length, 1, cert.claim.evidence.join(' | '));
});

test('after a job that found a failed sanitize, the plan opens sanitize on a drive with a password', async (t) => {
  const b = wiringBench(t, 'ata', { security: { enabled: true } });
  const w = await openWindow(t, b.make());
  await b.store.save({ id: '11111111-1111-1111-1111-111111111111', state: 'failed', startedAt: '2026-01-01T00:00:00.000Z', driveKey: 'ident:SIMSATA0001', result: { nextActions: ['sanitize-again'] } });
  const { plan } = await w.look();
  assert.equal(plan.ataSecurity.state, 'password-set');
  assert.equal(plan.methods.find((m) => m.method === 'ata-sanitize-block').available, true);
});
