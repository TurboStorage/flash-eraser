// Recovery after a job whose server went away, and the wrong-disk cases, on all four routes: SATA and SAS, Linux
// and Windows. The server, job runner, flows and layers are real; the drives are simulated.
import test from 'node:test';
import assert from 'node:assert/strict';
import { passwordForms } from '../../src/ata/ata-secret.js';
import { recoverInterruptedJobs } from '../../src/erase/erase-jobs.js';
import { confirmedDevice, filesText, openWindow, wiringBench } from '../kits/drive-wiring-test-kit.js';
import { skip } from '../kits/win-ata-test-kit.js';

const hang = () => new Promise(() => {});
const skipFor = (kind) => (kind === 'ata-win' ? skip : false);

function noPassword(passwords, ...texts) {
  const all = Buffer.from(texts.join('\n'), 'latin1');
  for (const p of passwords) for (const form of passwordForms(p)) assert.equal(all.includes(form), false, `the password is in an answer or a file: ${form.toString('latin1')}`);
}

// Starts an erase and lets it run until reached() says so, showing the password on the way; then the server is gone.
async function until(w, b, method, reached) {
  const r = await w.erase(method);
  assert.equal(r.status, 202, r.text);
  const id = r.json.jobId, passwords = [];
  for (let i = 0; i < 4000 && !reached(); i++) {
    if ((await w.job(id)).passwordWaiting) {
      const s = await w.password(id);
      passwords.push(s.password);
      await w.send('/api/erase/secret', 'erase', { body: { id, shown: true, showing: s.showing } });
    }
    await new Promise((x) => { setTimeout(x, 5); });
  }
  assert.ok(reached(), 'the job did not get there');
  b.cut();
  return { id, passwords };
}

// A new server over the same job records.
async function restart(t, b, id) {
  await recoverInterruptedJobs({ store: b.store, isAlive: () => false });
  const w = await openWindow(t, b.make());
  const old = (await w.send('/api/erase/jobs', 'erase')).json.jobs.find((j) => j.id === id);
  assert.deepEqual([old.state, old.resolvedBy ?? null], ['interrupted', null]);
  assert.match(old.note, /Recovery panel/);
  return w;
}

async function recover(w, action, over) {
  const r = await w.recover(action, over);
  assert.equal(r.status, 202, r.text);
  const done = await w.finish(r.json.jobId);
  return { id: r.json.jobId, ...done };
}

const resolvedBy = async (w, id) => (await w.send('/api/erase/jobs', 'erase')).json.jobs.find((j) => j.id === id).resolvedBy;

// A SANITIZE that was sent, then no server: the drive finishes by itself and "Check the drive" reads how it ended.
for (const kind of ['ata', 'ata-win', 'sas', 'sas-win']) {
  test(`${kind}: a job cut off during a sanitize is settled by a new server, with no second sanitize`, { skip: skipFor(kind) }, async (t) => {
    const b = wiringBench(t, kind);
    const sata = kind.startsWith('ata');
    const holder = kind === 'ata-win' ? b.bench.deps.io : b.bench.deps;
    const sanitizes = () => (sata ? b.bench.changes().filter((c) => c.regs?.command === 0xb4).length : b.bench.sim.sanitizeCommands);
    const wait = holder.wait;
    let held = false;
    let readings = 0;
    // SAS: the server goes once the run has a progress reading on record, which is what ties a later end to the job.
    holder.wait = (ms) => { if (!sanitizes() || (!sata && readings++ < 1)) return wait(ms); held = true; return hang(); };
    const w = await openWindow(t, b.make());
    const { id } = await until(w, b, sata ? 'ata-sanitize-block' : 'scsi-sanitize-block', () => held);
    holder.wait = wait;
    // Ending the old server releases the disk it held.
    b.bench.kill?.();
    if (b.bench.disk) b.bench.disk.exclusive = false;
    const later = await restart(t, b, id);
    const settled = await recover(later, 'settle');
    assert.ok(['passed', 'done'].includes(settled.st.state), `${settled.st.state} ${JSON.stringify(settled.st.result)}`);
    assert.equal(sanitizes(), 1);
    assert.equal(await resolvedBy(later, id), settled.id);
  });
}

// A Security Erase cut off with the password set: the drive comes back locked.
async function lockedByCut(t, kind) {
  const b = wiringBench(t, kind);
  let cut = false;
  if (kind === 'ata-win') b.bench.spoil.fault = (e) => { if (e.regs?.command !== 0xf4) return null; cut = true; return { silent: true }; };
  else {
    const send = b.bench.deps.send;
    b.bench.deps.send = (args) => {
      if (args.calls.some((c) => c.afterClean)) { cut = true; return hang(); }
      return cut ? hang() : send(args);
    };
    b.restore = () => { b.bench.deps.send = send; b.bench.disk.exclusive = false; };
  }
  const w = await openWindow(t, b.make());
  const { id, passwords } = await until(w, b, 'ata-security-erase', () => cut);
  if (kind === 'ata-win') { b.bench.spoil.fault = null; b.bench.kill(); } else b.restore();
  b.bench.sim.powerCycle();
  const later = await restart(t, b, id);
  assert.equal((await later.look()).plan.ataSecurity.state, 'locked');
  return { b, id, passwords, seen: w.seen, later };
}

const AFTER_CUT = [
  ['inspect', {}, 'SEC4'],
  ['settle', {}, 'SEC4'], // reads how it ended: the password is still set, so it names what to do
  ['unlock-disable', {}, 'SEC1'],
  ['erase-again', { method: 'ata-security-erase', confirm: 'ERASE' }, 'SEC1'],
];
for (const kind of ['ata', 'ata-win']) {
  for (const [action, over, security] of AFTER_CUT) {
    test(`${kind}: after a power cut, "${action}" uses the saved password and shows it nowhere else`, { skip: skipFor(kind) }, async (t) => {
      const { b, passwords, seen, later } = await lockedByCut(t, kind);
      const before = b.bench.sim.state().security, changes = b.bench.changes().length;
      const done = await recover(later, action, over);
      assert.equal(b.bench.sim.state().security, security, JSON.stringify(done.st.result));
      if (security === 'SEC4') {
        assert.equal(before, 'SEC4');
        assert.equal(b.bench.changes().length, changes, 'reading changes nothing');
      } else assert.notEqual(done.st.state, 'unknown', JSON.stringify(done.st.result));
      if (action === 'settle') assert.ok(done.st.result.nextActions.includes('unlock-disable'), JSON.stringify(done.st.result));
      noPassword([...passwords, ...done.passwords.map((p) => p.password)], ...seen, ...later.seen, filesText(b.root), filesText(b.bench));
    });
  }
}

// The disk the window showed is not the one the job may touch.
const inUse = {
  'ata system disk': ['ata', { device: confirmedDevice({ system: true }) }],
  'ata mounted': ['ata', { device: confirmedDevice({ volumes: [{ path: '/dev/sdb1', mountpoints: ['/mnt/x'], filesystem: 'ext4' }] }) }],
  'ata-win system disk': ['ata-win', { device: { system: true } }],
  'sas system disk': ['sas', { me: { children: [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', fstype: 'ext4', mountpoints: ['/'], children: [] }] } }],
  'sas mounted': ['sas', { me: { children: [{ name: 'sdb1', path: '/dev/sdb1', type: 'part', fstype: 'ext4', mountpoints: ['/mnt/x'], children: [] }] } }],
  'sas-win system disk': ['sas-win', { me: { system: true } }],
};
const methodFor = (kind) => (kind.startsWith('ata') ? 'ata-security-erase' : 'scsi-sanitize-block');
const actionsFor = (kind) => (kind.startsWith('ata') ? ['settle', 'unlock-disable', 'erase-again'] : ['settle']);

async function refusedOrNotPassed(w, answer, name) {
  if (answer.status === 202) assert.notEqual((await w.finish(answer.json.jobId)).st.state, 'passed', name);
  else assert.ok(answer.status >= 400, `${name}: ${answer.text}`);
}

for (const [name, [kind, setup]] of Object.entries(inUse)) {
  test(`${name}: neither an erase nor a recovery action changes it`, { skip: skipFor(kind) }, async (t) => {
    const b = wiringBench(t, kind, {}, setup);
    const w = await openWindow(t, b.make());
    await refusedOrNotPassed(w, await w.erase(methodFor(kind)), name);
    for (const action of actionsFor(kind)) await refusedOrNotPassed(w, await w.recover(action, { method: methodFor(kind), confirm: 'ERASE' }), `${name} ${action}`);
    assert.deepEqual(b.bench.changes(), []);
  });
}

for (const kind of ['ata', 'ata-win', 'sas', 'sas-win']) {
  test(`${kind}: a swapped disk and a second disk with the same serial are refused before any job`, { skip: skipFor(kind) }, async (t) => {
    const b = wiringBench(t, kind);
    const w = await openWindow(t, b.make());
    const { plan, ...shown } = await w.look();
    const own = b.state.device;
    const send = async (snapshot) => {
      const body = { ...shown, snapshot, method: methodFor(kind), confirm: 'ERASE' };
      assert.equal((await w.send('/api/erase', 'erase', { body })).status, 409);
      for (const action of actionsFor(kind)) assert.equal((await w.send('/api/erase/recover', 'erase', { body: { ...body, action } })).status, 409, action);
    };
    b.state.device = { ...own, serial: 'SWAPPED' };
    await send(shown.snapshot);
    b.state.device = own;
    b.state.others = [{ ...own, id: `${own.id}-2`, path: kind.endsWith('-win') ? '\\\\.\\PhysicalDrive4001' : '/dev/sdc' }];
    const twice = (await w.list()).snapshotId;
    // SAS disks that share a serial may be two paths or two units of one drive: the SAS layer reads them and decides.
    if (kind === 'sas') b.bench.state.others = [{ name: 'sdc', serial: own.serial }];
    if (kind === 'sas-win') b.bench.state.others = [{ number: 4001, serial: own.serial }];
    if (kind.startsWith('sas')) await refusedOrNotPassed(w, await w.send('/api/erase', 'erase', { body: { ...shown, snapshot: twice, method: methodFor(kind), confirm: 'ERASE' } }), 'twin serial');
    else await send(twice);
    assert.deepEqual(b.bench.changes(), []);
  });
}
