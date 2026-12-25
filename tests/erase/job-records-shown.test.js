// What a job's record names and keeps, and what the page shows of it. Stand-in executors and a fake page; no drive.
import { source } from '../kits/source.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { createJobRunner, recoverInterruptedJobs } from '../../src/erase/erase-jobs.js';
import { readFile, mkdtemp, mkdir, writeFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import { dataPath } from '../../src/server/app-data.js';
import { savedUnchecked } from '../../src/linux/linux-job-place.js';
import { ownerlessFs } from '../../src/server/app-data.js';
import { unitsText } from '../../src/scsi/scsi-sanitize-flow.js';
import { wiringBench, openWindow } from '../kits/drive-wiring-test-kit.js';
import { loadPanel, flush, textOf, findAll } from '../kits/ui-fixture.js';
import { winBench } from '../kits/scsi-layer-test-kit.js';
import { runScsi as runWindows } from '../../src/windows/win-scsi-io.js';
import { planErase } from '../../src/erase/erase-plan.js';
import { decodeAtaErase } from '../../src/ata/ata.js';
import { buildCertificate } from '../../src/erase/certificate.js';

const device = { id: 'disk-3', path: '\\\\.\\PhysicalDrive3', serial: 'SIM1', reportedUniqueId: 'U1', model: 'Simulated drive', size: 1e12, bus: 'NVMe' };
const storeOf = (saved = new Map()) => ({ saved, save: async (r) => { saved.set(r.id, structuredClone(r)); }, list: async () => [...saved.values()].map((r) => structuredClone(r)) });
const runnerFor = (methodId, executors, store, result = {}) => createJobRunner({
  platform: 'win32', isAdmin: async () => true, store, executors, runDir: () => 'C:\\run',
  query: async () => ({ tcg: { discovery: { features: [{ code: '0x0203', decoded: { baseComId: 2046 } }], ssc: ['Opal SSC 2.0'] } }, ...result }),
  plan: () => ({ methods: [{ method: methodId, label: methodId, available: true, blockers: [], assurance: 'purge' }] }),
});
const ended = async (runner, id) => { for (let i = 0; i < 300; i++) { const s = await runner.status(id); if (s.state !== 'running') return s; await new Promise((r) => { setTimeout(r, 5); }); } throw new Error('the job did not end'); };

test('a Windows job record names the saved-blocks file the executors write', async () => {
  for (const methodId of ['sanitize-block', 'win-format-user-data', 'tcg-revert-msid']) {
    let id = null;
    const stand = async (...args) => { id = args.map((a) => a?.backupId).find(Boolean); return { ok: false, sent: false, commandState: 'not-sent' }; };
    const store = storeOf();
    const runner = runnerFor(methodId, { sanitize: stand, format: stand, tcg: stand, sanitizeProgress: async () => null }, store);
    const started = await runner.start({ device, methodId, confirm: 'ERASE', expected: driveIdentity(device) });
    assert.ok(started.jobId, `${methodId}: ${JSON.stringify(started)}`);
    await ended(runner, started.jobId);
    assert.equal(id, started.jobId, methodId);
    assert.equal(store.saved.get(id).savedBlocks, path.join(dataPath('jobs'), `${id}.markers.json`), methodId);
  }
  for (const [file, line] of [['win-erase.js', "path.join(jobsDir ?? dataPath('jobs'), `${backupId}.markers.json`)"], ['win-format.js', '.markers.json'], ['win-tcg.js', '.markers.json']]) {
    const src = source(file);
    assert.ok(src.includes(line) && /dataPath\('jobs'\)|dataDir\('jobs'\)/.test(src), file);
  }
});

test('warnings reach the job answer and the record, for NVMe jobs too', async () => {
  const store = storeOf();
  const runner = runnerFor('sanitize-block', { sanitize: async () => ({ ok: false, sent: false, commandState: 'not-sent', warnings: ['A warning of this run.'] }), sanitizeProgress: async () => null }, store);
  const { jobId } = await runner.start({ device, methodId: 'sanitize-block', confirm: 'ERASE', expected: driveIdentity(device) });
  const st = await ended(runner, jobId);
  assert.deepEqual(st.result.warnings, ['A warning of this run.']);
  assert.deepEqual(store.saved.get(jobId).result.warnings, ['A warning of this run.']);
});

test('what resolving an earlier job saves holds only the fields the app records', async () => {
  const old = { id: '22222222-2222-2222-2222-222222222222', state: 'interrupted', family: 'ata', action: 'erase', driveKey: 'ident:SIM1', startedAt: '2026-01-01T00:00:00.000Z', note: 'kept', planted: 'x' };
  const store = storeOf(new Map([[old.id, old]]));
  const sata = { ...device, bus: 'sata', path: '/dev/sdz' };
  const runner = createJobRunner({ platform: 'linux', isAdmin: async () => true, store, query: async () => ({}), plan: () => ({ methods: [] }),
    executors: { ata: async () => ({ ok: true, sent: false, commandState: 'not-sent', nextActions: [] }) } });
  const r = await runner.recover({ device: sata, family: 'ata', action: 'settle', expected: driveIdentity(sata) });
  assert.ok(r.jobId, JSON.stringify(r));
  await ended(runner, r.jobId);
  const after = store.saved.get(old.id);
  assert.equal(after.resolvedBy, r.jobId);
  assert.equal(after.note, 'kept');
  assert.equal('planted' in after, false);
  const cut = { id: '33333333-3333-3333-3333-333333333333', state: 'running', driveKey: 'ident:SIM1', startedAt: old.startedAt, savedBlocks: '/x', planted: 'x' };
  const later = storeOf(new Map([[cut.id, cut]]));
  await recoverInterruptedJobs({ store: later, isAlive: () => false });
  assert.equal(later.saved.get(cut.id).state, 'interrupted');
  assert.equal(later.saved.get(cut.id).savedBlocks, '/x');
  assert.equal('planted' in later.saved.get(cut.id), false);
});

test('the page lists the warnings of a result and of an earlier job', async () => {
  const job = { id: 'j1', state: 'failed', label: 'Sanitize', result: { ok: false, error: 'stopped', warnings: ['A warning of this run.'] } };
  const p = await loadPanel('erase-ui.js', { fetch: (url) => (url.startsWith('/api/erase/job?') ? { body: job } : url === '/api/erase/jobs' ? { body: { jobs: [{ ...job, startedAt: 't', device: {} }] } } : { body: { enabled: true, guided: [] } }) });
  await p.ctx.window.flashEraserErase.watch('j1');
  await flush();
  assert.match(textOf(p.q('#erase-warnings')), /A warning of this run\./);
  assert.equal(p.q('#erase-warnings').hidden, false);
  assert.match(textOf(p.q('#erase-history-list')), /A warning of this run\./);
});

test('saved blocks on a file system without owners are noticed, by looking only', async (t) => {
  const appData = (await mkdtemp(path.join(tmpdir(), 'fe-saved-'))).replaceAll('\\', '/');
  t.after(() => rm(appData, { recursive: true, force: true }));
  await mkdir(`${appData}/ata-protected/originals`, { recursive: true });
  await writeFile(`${appData}/ata-protected/originals/a.json`, '{}');
  const before = (await readdir(appData, { recursive: true })).sort();
  assert.equal(savedUnchecked('ata-protected', { appData, ownerless: () => true }), true);
  assert.equal(savedUnchecked('sas-secure', { appData, ownerless: () => true }), false);
  assert.equal(savedUnchecked('ata-protected', { appData, ownerless: () => false }), false);
  assert.deepEqual((await readdir(appData, { recursive: true })).sort(), before);
  const source = await readFile(new URL('../../src/linux/linux-job-place.js', import.meta.url), 'utf8');
  assert.doesNotMatch(source.slice(source.indexOf('export function savedUnchecked'), source.indexOf('export const notCheckedText')), /jobPlace|mkdir|writable|keepsOwners/);
  const mounts = () => '1 0 8:1 / / rw - ext4 /dev/sda rw\n2 1 8:2 / /media/usb rw - exfat /dev/sdb rw\n';
  assert.equal(ownerlessFs('/media/usb/app/data', { mounts }), true);
  assert.equal(ownerlessFs('/opt/app/data', { mounts }), false);
});

for (const kind of ['ata', 'sas']) {
  test(`${kind}: a drive read through the server says when the saved blocks cannot be checked`, async (t) => {
    for (const flag of [true, false]) {
      const b = wiringBench(t, kind, {}, { server: () => ({ savedUncheckedOf: () => flag }) });
      const w = await openWindow(t, b.make());
      const list = await w.list();
      assert.equal((await w.read(list.devices[0].id, list.snapshotId)).ata.savedUnchecked, flag);
    }
  });
}

test('units that could not be read are said not to be kept from other jobs', () => {
  assert.match(unitsText({ unread: true, names: [] }), /Other jobs are not kept off units that could not be read/);
});

test('the Recovery panel says it wherever it shows, and blocks nothing', async () => {
  for (const [savedUnchecked_, said] of [[true, true], [false, false]]) {
    const p = await loadPanel('drive-ui.js', { fetch: () => ({ body: { jobs: [] } }) });
    Object.assign(p.ctx, { selected: { id: 'd', serial: 'S', path: 'disk' }, selectedCapabilities: { scsi: {}, savedUnchecked: savedUnchecked_, erasePlan: { methods: [{ method: 'scsi-sanitize-block' }] } } });
    p.ctx.window.flashEraserDrive.status({ family: 'scsi', state: 'unknown', result: { nextActions: ['settle'] } });
    await flush();
    assert.equal(/It may not be possible to check who wrote the saved blocks, because of the file system/.test(textOf(p.q('#recover-text'))), said);
    assert.match(textOf(p.q('#recover-buttons')), /Check the drive/);
  }
});

test('the panels open with no drive selected', async () => {
  for (const file of ['erase-ui.js', 'drive-ui.js']) {
    const p = await loadPanel(file, { globals: { selected: null, selectedCapabilities: null }, fetch: (url) => (url === '/api/erase/jobs' ? { body: { jobs: [] } } : { body: { enabled: true, guided: [] } }) });
    await flush();
    assert.ok(p, file);
  }
});

test('a layer notice reaches the live view of a SATA job', async () => {
  const sata = { ...device, bus: 'sata', path: '/dev/sdz' };
  let release;
  const held = new Promise((r) => { release = r; });
  const runner = createJobRunner({ platform: 'linux', isAdmin: async () => true, store: storeOf(), query: async () => ({}), plan: () => ({ methods: [{ method: 'ata-sanitize-block', label: 'b', available: true, blockers: [] }] }),
    executors: { ata: async ({ onLive }) => { onLive({ stage: 'check', at: new Date().toISOString(), data: { notice: 'The job files are kept elsewhere.' } }); await held; return { ok: false, sent: false, commandState: 'not-sent', nextActions: [] }; } } });
  const r = await runner.start({ device: sata, methodId: 'ata-sanitize-block', confirm: 'ERASE', expected: driveIdentity(sata) });
  assert.ok(r.jobId, JSON.stringify(r));
  assert.equal((await runner.status(r.jobId)).live.notice, 'The job files are kept elsewhere.');
  release();
  await ended(runner, r.jobId);
});

test('the status under the panel says each thing once', async () => {
  const job = { id: 'j1', state: 'unknown', label: 'Sanitize', claim: { banner: 'ERASE STATE UNKNOWN: the command may have run', tone: 'fail' }, result: { ok: false, diskOffline: null, result: 'ERASE STATE UNKNOWN: no status within the time limit.', warnings: ['Whether these disks are offline could not be read: disk 3.', 'Another warning.'] } };
  const p = await loadPanel('erase-ui.js', { fetch: (url) => (url.startsWith('/api/erase/job?') ? { body: job } : url === '/api/erase/jobs' ? { body: { jobs: [] } } : { body: { enabled: true, guided: [] } }) });
  await p.ctx.window.flashEraserErase.watch('j1');
  await flush();
  const status = p.q('#erase-status').textContent;
  assert.equal(status.match(/ERASE STATE UNKNOWN/g).length, 1, status);
  assert.match(status, /No status within the time limit/);
  assert.equal(textOf(p.q('#erase-warnings')).includes('offline could not be read'), false);
  assert.match(textOf(p.q('#erase-warnings')), /Another warning/);
});

const doubt = 'The password may be the one of job J1 of this app: that job did not end clearly. It is not tried by itself; choose Unlock and remove with that password for that job. Each wrong try counts.';
const instructions = `${doubt} The drive allows 5 wrong unlock tries, then takes no more until its power is cycled.`;
const doubted = { id: 'j2', family: 'ata', state: 'failed', result: { ok: false, result: doubt, instructions, passwordInDoubt: true, nextActions: ['unlock-disable', 'enter-password'], warnings: ['A password file of job J1 is kept, but it is not tried by itself.', 'Another warning.'] } };
const recovery = async () => {
  const d = await loadPanel('drive-ui.js', { fetch: () => ({ body: { jobs: [] } }) });
  Object.assign(d.ctx, { selected: { id: 'd', serial: 'S', path: 'disk' }, selectedCapabilities: { ataErase: {}, erasePlan: { methods: [], ataSecurity: { state: 'locked', text: 'Locked.' } } } });
  d.ctx.window.flashEraserDrive.status(doubted);
  await flush();
  return d;
};
const erasePanel = async (job, shown = true) => {
  const e = await loadPanel('erase-ui.js', { fetch: (url) => (url.startsWith('/api/erase/job?') ? { body: job } : url === '/api/erase/jobs' ? { body: { jobs: [] } } : { body: { enabled: true, guided: [] } }) });
  e.ctx.window.flashEraserDrive = { status() {}, shows: () => shown };
  await e.ctx.window.flashEraserErase.watch(job.id);
  await flush();
  return e;
};

test('the Recovery panel does not say a doubt a second time', async () => {
  assert.doesNotMatch(textOf((await recovery()).q('#recover-text')), /may or may not be the one/);
});
test('the Recovery panel says the number of tries once', async () => {
  assert.doesNotMatch((await recovery()).q('#recover-level').textContent, /wrong unlock tries/);
});
test('the status line does not repeat the instructions of the Recovery panel', async () => {
  const status = (await erasePanel(doubted)).q('#erase-status').textContent;
  assert.doesNotMatch(status, /may be the one of job/);
  assert.match(status, /Recovery panel above/);
});
test('a password file the instructions speak of is not warned about too', async () => {
  const list = textOf((await erasePanel(doubted)).q('#erase-warnings'));
  assert.doesNotMatch(list, /password file of job J1/);
  assert.match(list, /Another warning/);
});

const chart = async (st) => {
  const p = await loadPanel('erase-live-ui.js'), at = (s) => new Date(s * 1000).toISOString();
  p.ctx.window.flashEraserLive.render({ id: 'T', method: 'scsi-sanitize-block', state: 'failed', now: at(20), finishedAt: at(20), startedAt: at(0), live: { route: ['check', 'erase'], stages: [{ id: 'check', at: at(1) }, { id: 'erase', at: at(2) }], readings: [] }, ...st });
  return textOf(p.q('#erase-live'));
};
test('a command that was not sent is given no time', async () => {
  const text = await chart({ result: { commandState: 'not-sent' } });
  assert.match(text, /The erase command was not sent\./);
  assert.doesNotMatch(text, /the command took/);
});
test('a check of the drive is said to send no erase command', async () => {
  const text = await chart({ action: 'settle', result: { commandState: 'not-sent' } });
  assert.match(text, /This check sends no erase command\./);
});

const lostSanitize = async (t) => {
  let sent = false, lost = true;
  const b = winBench(t, { fault: (cdb) => { if (cdb[0] === 0x48) sent = true; return sent && lost && cdb[0] === 0x03 ? { win32: 1117 } : null; } });
  const first = await runWindows({ action: 'erase', method: 'scsi-sanitize-block', expected: b.expected, deps: b.deps });
  lost = false;
  return { b, first };
};
test('a disk left offline is named once, with a way back that does not contradict the instructions', async (t) => {
  const { first } = await lostSanitize(t);
  const warning = first.warnings.find((w) => w.startsWith('These disks are offline'));
  assert.equal(warning.match(/disk 3/g).length, 1, warning);
  assert.match(warning, /Check the drive/);
  assert.doesNotMatch(first.instructions, /stays offline/);
});
test('a check that brings a disk back says so', async (t) => {
  const { b } = await lostSanitize(t);
  const r = await runWindows({ action: 'settle', expected: b.expected, deps: b.deps });
  assert.deepEqual([...b.state.offline], []);
  assert.ok(r.warnings.includes('Online again: disk 3.'), r.warnings.join(' | '));
});
test('a sanitize of some units says so in one warning', async (t) => {
  const b = winBench(t, { options: { mlu: 2 }, others: [{ number: 4, serial: 'SIMSAS0002', uniqueId: '5000C500A1B2C3E0', unit: { target: '0:0:1', lun: 1 } }] });
  const look = await runWindows({ action: 'inspect', expected: b.expected, deps: b.deps });
  const r = await runWindows({ action: 'erase', method: 'scsi-sanitize-block', expected: { ...b.expected, otherUnits: look.units['scsi-sanitize-block'] }, deps: b.deps });
  assert.equal(r.warnings.filter((w) => /other logical units/.test(w)).length, 1, r.warnings.join(' | '));
});

test('the groups of routes stand as far apart as the panels', async () => {
  assert.match(await readFile(new URL('../../ui/style.css', import.meta.url), 'utf8'), /\.erase-routes\{display:grid;gap:12px/);
});
test('an overwrite of a SATA or SAS drive is not timed as an NVMe one', () => {
  const hours = (bus) => planErase({ device: { path: '/dev/x', bus, serial: 'S', size: 1e12, volumes: [] }, platform: 'linux' }).methods.find((m) => m.method === 'overwrite').standards.list[0].estimatedHours;
  assert.deepEqual([hours('nvme'), hours('sata'), hours('sas')], [0.2, 0.6, 0.6]);
});

const kept = { ...doubted, live: { notice: 'The job files are kept elsewhere.', stages: [], readings: [] }, result: { ...doubted.result, diskOffline: null, savedBlocksNote: 'The saved blocks are kept.' } };
test('pointing at the Recovery panel keeps what was added to the status line', async () => {
  const status = (await erasePanel(kept)).q('#erase-status').textContent;
  for (const part of [/Recovery panel above/, /The saved blocks are kept\./, /Whether the disks are offline is unknown\./, /The job files are kept elsewhere\./]) assert.match(status, part);
});
test('the status line does not point at a panel that does not show for this drive', async () => {
  const status = (await erasePanel(doubted, false)).q('#erase-status').textContent;
  assert.doesNotMatch(status, /Recovery panel above/);
  assert.match(status, /may be the one of job/);
});
test('the Recovery panel shows for the drive of the job only', async () => {
  const d = await recovery(), shows = (st) => d.ctx.window.flashEraserDrive.shows(st);
  assert.equal(shows({ serial: 'S' }), true);
  assert.equal(shows({ serial: 'OTHER', path: 'disk' }), false);
});

test('a job shows the drive under its shown name; the record keeps both and the certificate the listed one', async () => {
  const named = { ...device, model: 'NVMe sample SSD', shownModel: 'sample SSD' };
  const store = storeOf();
  const runner = runnerFor('sanitize-block', { sanitize: async () => ({ ok: false, sent: false, commandState: 'not-sent' }), sanitizeProgress: async () => null }, store);
  const r = await runner.start({ device: named, methodId: 'sanitize-block', confirm: 'ERASE', expected: driveIdentity(named) });
  assert.ok(r.jobId, JSON.stringify(r));
  assert.equal((await ended(runner, r.jobId)).drive, 'sample SSD');
  const saved = store.saved.get(r.jobId);
  assert.deepEqual([saved.device.model, saved.device.shownModel], ['NVMe sample SSD', 'sample SSD']);
  assert.equal(buildCertificate({ device: named, method: { method: 'sanitize-block', label: 'b' }, result: { ok: false, sent: false, commandState: 'not-sent' } }).drive.model, 'NVMe sample SSD');
  const p = await loadPanel('erase-ui.js', { fetch: (url) => (url === '/api/erase/jobs' ? { body: { jobs: [saved] } } : url.startsWith('/api/erase/job?') ? { body: { id: 'x', state: 'failed', result: { ok: false } } } : { body: { enabled: true, guided: [] } }) });
  await p.ctx.window.flashEraserErase.watch('x');
  await flush();
  const list = textOf(p.q('#erase-history-list'));
  assert.match(list, / sample SSD /);
  assert.doesNotMatch(list, /NVMe sample/);
});

test('a run on an NVMe drive does not mark the same route as tested on a SATA or SAS drive', () => {
  const row = (bus) => planErase({ device: { path: 'disk-3', bus, serial: 'S', size: 1e12, volumes: [] }, platform: 'win32' }).methods.find((m) => m.method === 'overwrite');
  assert.equal(row('NVMe').hardwareTested, true);
  for (const bus of ['SATA', 'SAS']) {
    assert.equal(row(bus).hardwareTested, false, bus);
    assert.match(row(bus).experimental, new RegExp(`not yet proven on a real ${bus} drive`), bus);
  }
});

test('a USB drive whose ATA IDENTIFY did not come through is not called tested on hardware', () => {
  for (const platform of ['win32', 'linux']) {
    const row = planErase({ device: { path: '/dev/sdb', bus: 'usb', serial: 'S', size: 1e12, volumes: [] }, platform }).methods.find((m) => m.method === 'overwrite');
    assert.equal(row.hardwareTested, false, platform);
    assert.match(row.experimental, /not yet proven/, platform);
  }
});

const sataPlan = (bus) => planErase({ device: { path: '/dev/sdb', bus, serial: 'S', size: 1e12, volumes: [] }, platform: 'linux', ...(bus === 'usb' ? { ataErase: decodeAtaErase(new Uint16Array(256)) } : {}) });
for (const [bus, name] of [['sata', 'SATA'], ['sas', 'SAS'], ['usb', 'SATA']]) {
  test(`${bus}: a TCG row says in one line that it cannot be sent, with no NVMe notes`, () => {
    for (const row of sataPlan(bus).methods.filter((m) => m.method.startsWith('tcg-'))) {
      const said = [...row.blockers, ...row.warnings, row.supportUnknown ?? '', row.experimental ?? '', row.hardwareNotice ?? ''].join(' ');
      assert.ok(said.includes(`Flash Eraser cannot send TCG Revert to a ${name} drive yet.`), said);
      assert.doesNotMatch(said, /NVMe|nvme|namespace|Identify Controller|Experimental|PSID printed/);
      assert.equal(/USB/.test(said), bus === 'usb', said);
      assert.equal(row.available, false);
    }
  });
}

const route = (method, available) => ({ method, label: method, available, blockers: available ? [] : ['No.'], warnings: [], deviceSupport: available });
const routes = async (methods, recovery) => {
  const p = await loadPanel('erase-ui.js', { globals: { selected: { id: 'd', serial: 'S', path: '/dev/sdb', model: 'M' }, selectedCapabilities: { erasePlan: { methods } } }, fetch: (url) => (url === '/api/erase/mode' ? { body: { enabled: true, guided: methods.map((m) => m.method) } } : { body: { jobs: [] } }) });
  p.q('#erase-recover').hidden = !recovery;
  p.fire('fe:plan'); await flush();
  return p;
};
test('the routes that can be started are listed first, in the order of the plan', async () => {
  const p = await routes([route('tcg-revert-msid', false), route('b', true), { ...route('c', false), deviceSupport: true }, route('d', true)], false);
  const order = findAll(p.q('#erase-routes'), (n) => n.tagName === 'INPUT').map((n) => n.value);
  assert.deepEqual(order, ['b', 'd', 'c', 'tcg-revert-msid']);
});
const blocked = (method, ...blockers) => ({ ...route(method, false), deviceSupport: true, blockers });
const pick = async (methods, recovery) => (await routes(methods, recovery)).q('#erase-pick').textContent;
test('with nothing to choose and a Recovery panel, the line points at the panel', async () => {
  assert.equal(await pick([blocked('a', 'Unlock it first.'), blocked('b', 'It takes no writes.')], true), 'No route can be started now. Use the Recovery panel above.');
  assert.match((await routes([route('a', true)], true)).q('#erase-pick').textContent, /Choose a route above/);
});
test('what stands in the way of every route the drive has is named, not the panel', async () => {
  const mounted = 'Unmount first: /dev/sdb1 on /mnt/data.';
  for (const recovery of [true, false]) assert.equal(await pick([blocked('a', mounted), route('tcg-revert-msid', false)], recovery), `No route can be started now. ${mounted}`);
});
test('a Recovery panel with nothing to press is not pointed at', async () => {
  const p = await routes([blocked('a', 'First.'), blocked('b', 'Second.')], true);
  p.q('#recover-buttons').hidden = true; p.q('#recover-again').hidden = true;
  p.fire('fe:plan'); await flush();
  assert.equal(p.q('#erase-pick').textContent, 'No route can be started now. The reasons are at the routes.');
});
test('a reason is given for all routes only when every supported route has it', async () => {
  assert.equal(await pick([blocked('a', 'Shared.', 'One.'), blocked('b', 'Shared.')], false), 'No route can be started now. Shared.');
  assert.equal(await pick([blocked('a', 'One.'), blocked('b', 'Two.')], false), 'No route can be started now. The reasons are at the routes.');
});
test('the Recovery panel does not send to choices of which none can be started', async () => {
  for (const available of [false, true]) {
    const d = await loadPanel('drive-ui.js', { fetch: () => ({ body: { jobs: [] } }) });
    Object.assign(d.ctx, { selected: { id: 'd', serial: 'S', path: 'disk' }, selectedCapabilities: { scsi: {}, erasePlan: { methods: [route('a', available)] } } });
    d.ctx.window.flashEraserDrive.status({ family: 'scsi', state: 'failed', result: { nextActions: ['run-again'] } });
    await flush();
    assert.equal(/choices below/.test(textOf(d.q('#recover-text'))), available);
  }
});
test('the line over the routes says the ones that can start come first', async () => {
  const page = await readFile(new URL('../../ui/index.html', import.meta.url), 'utf8');
  assert.match(page, /Routes that can start now come first, strongest first\./);
});

const lockedPanel = async (jobs, savedPassword = false) => {
  const d = await loadPanel('drive-ui.js', { fetch: () => ({ body: { jobs } }) });
  Object.assign(d.ctx, { selected: { id: 'd', serial: 'S', path: 'disk' }, selectedCapabilities: { ataErase: {}, savedPassword, erasePlan: { methods: [], ataSecurity: { state: 'locked', text: 'Locked.' } } } });
  d.ctx.window.flashEraserDrive.status({ family: 'ata', state: 'failed', result: { nextActions: [] } });
  await flush();
  return d;
};
test('erasing a drive locked by someone else is not called erasing again', async () => {
  const d = await lockedPanel([]);
  assert.equal(d.q('#recover-what').textContent, 'Erase with this password');
  assert.match(d.q('#recover-go').textContent, /^Erase \/dev\/sdb with this password: |^Erase disk with this password: |^Erase with this password$/);
  for (const known of [await lockedPanel([], true), await lockedPanel([{ family: 'ata', action: 'erase', device: { serial: 'S' }, state: 'failed' }])]) {
    assert.equal(known.q('#recover-what').textContent, 'Erase again');
    assert.match(known.q('#recover-go').textContent, /^Erase again/);
  }
  assert.match(await readFile(new URL('../../ui/index.html', import.meta.url), 'utf8'), /<span id="recover-what">Erase again<\/span> DESTROYS/);
});

test('earlier jobs are listed with local date and time', async () => {
  const startedAt = '2026-12-24T05:23:26.297Z';
  const p = await loadPanel('erase-ui.js', { fetch: (url) => (url === '/api/erase/jobs' ? { body: { jobs: [{ startedAt, label: 'L', state: 'failed' }] } } : url.startsWith('/api/erase/job?') ? { body: { id: 'x', state: 'failed', result: { ok: false } } } : { body: { enabled: true, guided: [] } }) });
  await p.ctx.window.flashEraserErase.watch('x');
  await flush();
  const list = textOf(p.q('#erase-history-list'));
  assert.ok(list.includes(new Date(startedAt).toLocaleString()), list);
  assert.doesNotMatch(list, /T05:23:26/);
});

for (const [name, saved, expected] of [['someone else', false, 'Erase with this password'], ['this app', true, 'Erase again']]) {
  test(`the job that erases a drive locked by ${name} is called "${expected}" in its view, status and history`, async (t) => {
    const b = wiringBench(t, 'ata', { security: { enabled: true, userPassword: 'Typed-Pass-77' } }, { server: () => ({ savedPasswordOf: async () => (saved ? [{ jobId: 'x', secret: { wipe() {} } }] : []) }) });
    b.bench.sim.powerCycle();
    const w = await openWindow(t, b.make());
    const r = await w.recover('erase-again', { method: 'ata-security-erase', password: 'Typed-Pass-77', confirm: 'ERASE' });
    assert.equal(r.status, 202, r.text);
    const { st } = await w.finish(r.json.jobId);
    assert.equal(st.label, expected);
    const listed = (await w.send('/api/erase/jobs', 'erase')).json.jobs.find((j) => j.id === r.json.jobId);
    assert.equal(listed.label, expected);
  });
}

test('a route of a locked SATA drive is in the way, not missing: it stays above the TCG rows', async () => {
  const p = await routes([route('tcg-psid-revert', false), route('ata-security-erase', false)], true);
  assert.deepEqual(findAll(p.q('#erase-routes'), (n) => n.tagName === 'INPUT').map((n) => n.value), ['ata-security-erase', 'tcg-psid-revert']);
});

test('after a job removed the password the panel does not go on calling the drive locked', async () => {
  for (const [action, result] of [['unlock-disable', { ok: false, passwordRemoved: true }], ['erase-again', { ok: true }]]) {
    const d = await lockedPanel([], true);
    d.ctx.window.flashEraserDrive.status({ id: 'r', family: 'ata', action, state: 'done', result: { ...result, nextActions: ['run-again'] } });
    await flush();
    assert.doesNotMatch(textOf(d.q('#recover-text')), /Locked\./, action);
    assert.match(textOf(d.q('#recover-text')), /read before this job removed its password/, action);
    assert.deepEqual(findAll(d.q('#recover-buttons'), (n) => n.tagName === 'BUTTON').map(textOf), ['Read again'], action);
    assert.equal(d.q('#recover-again').hidden, true, action);
    d.ctx.selectedCapabilities = { ...d.ctx.selectedCapabilities };
    d.fire('fe:plan'); await flush();
    assert.match(textOf(d.q('#recover-text')), /Locked\./, action);
  }
});

test('Linux names a mounted or held disk on every SATA and SAS route, as the job would refuse it', () => {
  const volumes = [{ path: '/dev/sdb1', mountpoints: ['/mnt/a'] }];
  for (const bus of ['sata', 'sas']) for (const [device, why] of [[{ volumes }, 'Unmount first: /dev/sdb1 on /mnt/a.'], [{ volumes: [], topology: { holders: ['dm-0'] } }, '/dev/sdb is held by dm-0 (device-mapper or md); stop it first.']]) {
    const plan = (platform) => planErase({ platform, device: { path: '/dev/sdb', bus, serial: 'S', size: 1e12, ...device }, ...(bus === 'sata' ? { ataErase: decodeAtaErase(new Uint16Array(256)) } : {}) });
    const rows = (p) => p.methods.filter((m) => /^(ata|scsi)-/.test(m.method));
    assert.ok(rows(plan('linux')).length, bus);
    for (const m of rows(plan('linux'))) { assert.ok(m.blockers.includes(why), `${m.method}: ${m.blockers}`); assert.equal(m.available, false); }
    // The Windows job locks and dismounts the volumes itself.
    for (const m of rows(plan('win32'))) assert.ok(!m.blockers.includes(why), m.method);
  }
});

test('a Recovery panel with "Read again" says why', async () => {
  for (const [result, words] of [[{ unitsChanged: true }, /list of disks changed since the confirmation\. Read again shows the list to confirm\./], [{ unitsChanged: false }, /Read again reads the drive as it is now\./]]) {
    const d = await loadPanel('drive-ui.js', { fetch: () => ({ body: { jobs: [] } }) });
    Object.assign(d.ctx, { selected: { id: 'd', serial: 'S', path: 'disk' }, selectedCapabilities: { scsi: {}, erasePlan: { methods: [route('a', true)] } } });
    d.ctx.window.flashEraserDrive.status({ family: 'scsi', action: 'erase', state: 'failed', result: { ...result, nextActions: ['read-again'] } });
    await flush();
    assert.match(textOf(d.q('#recover-text')), words);
  }
});
