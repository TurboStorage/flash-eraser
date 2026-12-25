import { driveIdentity, identifySerialOf } from '../../src/erase/erase-confirm.js';
import { createSession } from '../../src/server/session.js';
import { listenSafe } from '../../src/server/listen-safe.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createJobRunner, followSanitize, firstEntries } from '../../src/erase/erase-jobs.js';
import { checksumMatches } from '../../src/erase/certificate.js';
import { createServer } from '../../src/server/server.js';

const device = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', model: 'Test SSD 2TB', serial: '0000_0000_0000_0001.', size: 2000398934016, bus: 'NVMe' };
const info = { identifyController: { model: 'Test SSD 2TB  ', serial: 'SSDTEST0000000000001 ', firmware: 'TESTFW12' } };
const shown = (d, i = info) => ({ confirm: 'ERASE', expected: driveIdentity(d, identifySerialOf(i)) });
const plan = (available = ['overwrite', 'win-format-user-data']) => () => ({ methods: [
  { method: 'win-format-user-data', label: 'NVMe secure erase', assurance: 'purge', available: available.includes('win-format-user-data'), blockers: available.includes('win-format-user-data') ? [] : ['LBA format 1'] },
  { method: 'overwrite', label: 'Overwrite', assurance: 'clear', available: available.includes('overwrite'), blockers: [] },
  { method: 'sanitize-block', label: 'Sanitize block', assurance: 'purge', available: false, blockers: ['no SANICAP'] }] });
const tick = () => new Promise((r) => setTimeout(r, 10));

function runner(over = {}) {
  const calls = [];
  const r = createJobRunner({ platform: 'win32', query: async () => info, plan: plan(), isAdmin: async () => true, tmp: 'C:\\tmp', runDir: (id) => `C:\\ProgramData\\FlashEraser-run-${id}`, readText: async () => '{"phase":"write","written":5,"size":10}',
    executors: { overwrite: async (...a) => { calls.push(['overwrite', ...a]); return { sent: true, ok: true, verified: 'sample', mismatches: 0, steps: ['wrote'], result: 'ok' }; }, format: async (...a) => { calls.push(['format', ...a]); return { sent: true, ok: false, error: 'completion not clean' }; }, sanitize: async () => ({}) },
    operator: 'tester', host: 'pc', ...over });
  return { r, calls };
}

test('nothing starts without the word, or when the drive is not the one the window showed', async () => {
  const swapped = (over) => ({ ...shown(device).expected, ...over });
  for (const [name, req, why] of [
    ['no word', { ...shown(device), confirm: undefined }, /Not confirmed/], ['another word', { ...shown(device), confirm: 'erase' }, /Not confirmed/], ['the old typed text', { ...shown(device), confirm: 'Test SSD 2TB SSDTEST0000000000001' }, /Not confirmed/],
    ['no drive', { confirm: 'ERASE' }, /does not say which drive/], ['no serial', { confirm: 'ERASE', expected: { model: device.model } }, /cannot be told apart/],
    ['another listed serial', { confirm: 'ERASE', expected: swapped({ serial: 'OTHER' }) }, /different drive/], ['another serial in the drive', { confirm: 'ERASE', expected: swapped({ identifySerial: 'OTHER' }) }, /different drive/],
    ['serial of the drive not shown', { confirm: 'ERASE', expected: swapped({ identifySerial: null }) }, /Read the drive data first/],
    ['another size', { confirm: 'ERASE', expected: swapped({ size: 5 }) }, /size changed/], ['another disk number', { confirm: 'ERASE', expected: swapped({ path: '\\\\.\\PhysicalDrive2' }) }, /moved/]]) {
    const { r, calls } = runner(), res = await r.start({ device, methodId: 'overwrite', ...req }); await tick();
    assert.match(res.error ?? '', why, name); assert.ok([400, 409].includes(res.status), name); assert.equal(calls.length, 0, name); assert.equal(r.busy(), false, name);
  }
  const silent = runner({ query: async () => ({}) }), res = await silent.r.start({ device, methodId: 'overwrite', ...shown(device) });
  assert.match(res.error, /reports no serial now/); assert.equal(silent.calls.length, 0, 'the drive no longer answers with the serial it was shown with');
});
test('every executor gets the drive as it was shown', async () => {
  const { r, calls } = runner(); await r.start({ device, methodId: 'overwrite', ...shown(device) }); await tick();
  assert.deepEqual(calls[0][3].expected, shown(device).expected);
});
test('job runs only an available guided method, with exact confirmation, as administrator', async () => {
  const { r, calls } = runner();
  assert.match((await r.start({ device, methodId: 'format-user-data', ...shown(device) })).error, /not available as a guided job/);
  assert.match((await r.start({ device, methodId: 'sanitize-block', ...shown(device) })).error, /not available now: no SANICAP/);
  assert.match((await r.start({ device, methodId: 'overwrite', confirm: 'Test SSD 2TB' })).error, /Not confirmed/);
  const noAdmin = runner({ isAdmin: async () => false }).r;
  assert.equal((await noAdmin.start({ device, methodId: 'overwrite', ...shown(device) })).status, 403);
  assert.equal(calls.length, 0, 'nothing executed for refused jobs');
  const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device) });
  assert.ok(jobId);
  await tick();
  assert.equal(calls[0][0], 'overwrite'); assert.equal(calls[0][1], 1); assert.deepEqual(calls[0][2], { diskSerial: '0000_0000_0000_0001.' });
  assert.equal(calls[0][3].dryRun, false); assert.match(calls[0][3].progressPath, /^C:\\ProgramData\\FlashEraser-run-[0-9a-f-]{36}\\progress\.json$/, 'Windows progress goes to the admin-only run folder, never the user temp folder');
  const st = await r.status(jobId); assert.equal(st.state, 'passed'); assert.equal(st.certificateReady, true);
  const cert = JSON.parse(r.certificate(jobId).body);
  assert.equal(cert.outcome, 'logical-verified'); assert.equal(cert.operator, 'tester'); assert.equal(cert.claim.intended, 'Intended method class (planner): Clear'); assert.equal(cert.drive.firmware, 'TESTFW12');
  assert.equal(checksumMatches(cert), true);
  assert.match(r.certificate(jobId, 'html').body, /Logical erase verified \(sampled\)/);
});

test('a SATA job passes the IDENTIFY serial (sections.identify) to the executor as identifySerial, not undefined', async () => {
  const ataDevice = { ...device, bus: 'sata', path: '\\\\.\\PhysicalDrive3' };
  // An ATA observation has no identifyController; its IDENTIFY serial is in sections.identify (ata-query.js).
  const ataInfo = { sections: { identify: { status: 'reported', identify: { strings: { serial: { text: 'ATA-SERIAL-9' } } } } } };
  const calls = [];
  const r = createJobRunner({ platform: 'win32', query: async () => ataInfo, plan: () => ({ methods: [{ method: 'sanitize-block', label: 'Sanitize block', assurance: 'purge', available: true, blockers: [] }] }), isAdmin: async () => true, tmp: 'C:\\tmp', runDir: (id) => `C:\\ProgramData\\FlashEraser-run-${id}`, readText: async () => '{}', operator: 'tester', host: 'pc',
    executors: { sanitize: async (...a) => { calls.push(a); return { sent: true, ok: true }; } } });
  const start = await r.start({ device: ataDevice, methodId: 'sanitize-block', ...shown(ataDevice, ataInfo) });
  assert.ok(start.jobId, JSON.stringify(start));
  await tick();
  assert.equal(calls.length, 1);
  assert.equal(calls[0][2].identifySerial, 'ATA-SERIAL-9');
});

test('an executor error before anything was sent (real runWindowsFormat, a serial that cannot be passed safely) lands as not-started, not unknown', async () => {
  const { runWindowsFormat } = await import('../../src/windows/win-format.js');
  let started = false;
  const { r } = runner({ executors: { format: (disk, method, ids, o) => runWindowsFormat(disk, method, { ...ids, identifySerial: "x'\n" }, { ...o, execute: async () => { started = true; return { stdout: '{}' }; } }) } });
  const { jobId } = await r.start({ device, methodId: 'win-format-user-data', ...shown(device) });
  await tick(); await tick();
  const st = await r.status(jobId);
  assert.equal(started, false); assert.equal(st.state, 'not-started'); assert.equal(st.claim.outcome, 'not-started'); assert.match(st.claim.banner, /not started; the drive was not changed/);
  assert.equal(st.result.commandState, 'not-sent'); assert.equal(st.result.markersWritten, false); assert.match(st.result.error, /serial/);
});

test('job.state comes from the claim: passed only for logical-verified; status and record carry claim outcome and banner', async () => {
  const C = 'Test SSD 2TB SSDTEST0000000000001';
  const cases = [
    [{ sent: true, ok: true, verified: 'sample', mismatches: 0 }, 'passed', 'logical-verified', /Logical erase verified \(sampled\)/],
    [{ sent: true, ok: true, verified: 'full', mismatches: 0 }, 'passed', 'logical-verified', /every block read back/],
    [{ sent: true, ok: true }, 'not-checked', 'completed-unverified', /not verified/],
    [{ sent: true, ok: false, verified: 'sample', mismatches: 4 }, 'failed', 'failed', /ERASE FAILED/],
    [{ sent: null, ok: false, error: 'helper lost' }, 'unknown', 'unknown', /ERASE STATE UNKNOWN/],
    [{ sent: false, ok: false, error: 'lock refused' }, 'not-started', 'not-started', /Erase not started/],
    [{ ok: true }, 'unknown', 'unknown', /could not be classified|UNKNOWN/],
    [new Error('executor threw'), 'unknown', 'unknown', /ERASE STATE UNKNOWN/],
  ];
  for (const [res, state, outcome, banner] of cases) {
    const saved = [];
    const { r } = runner({ store: { save: async (rec) => { saved.push(structuredClone(rec)); }, list: async () => [] },
      executors: { overwrite: async () => { if (res instanceof Error) throw res; return res; } } });
    const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device) });
    await tick(); await tick();
    const st = await r.status(jobId), label = JSON.stringify(res instanceof Error ? res.message : res);
    assert.equal(st.state, state, label); assert.equal(st.claim.outcome, outcome, label); assert.match(st.claim.banner, banner, label); assert.ok(['ok', 'warn', 'fail'].includes(st.claim.tone));
    const rec = saved.at(-1);
    assert.equal(rec.state, state, label); assert.equal(rec.claim.outcome, outcome); assert.equal(rec.claim.banner, st.claim.banner);
    assert.equal(JSON.parse(r.certificate(jobId).body).claim.banner, st.claim.banner, 'one classifier: job, record and certificate agree');
    assert.equal(saved[0].claim, null, 'the intent record has no claim yet');
  }
  // A TCG run that wrote test blocks and could not restore them is "not started, but changed": failed, never not-started.
  const tcgInfo = { ...info, tcg: { discovery: { features: [{ code: '0x0203', decoded: { baseComId: 0x07fe } }], ssc: ['Opal SSC 2.0'] } } };
  const planT = () => ({ methods: [{ method: 'tcg-revert-msid', label: 'MSID revert', assurance: 'purge', available: true, blockers: [] }] });
  const t = createJobRunner({ platform: 'win32', query: async () => tcgInfo, plan: planT, isAdmin: async () => true, runDir: (id) => `C:\\ProgramData\\FlashEraser-run-${id}`, readText: async () => '{}',
    executors: { tcg: async () => ({ sent: false, commandState: 'not-sent', markersWritten: true, markersRestored: false, restoreError: 'x', ok: false }) } });
  const { jobId } = await t.start({ device, methodId: 'tcg-revert-msid', ...shown(device) }); await tick();
  const st = await t.status(jobId);
  assert.equal(st.state, 'failed'); assert.equal(st.claim.outcome, 'not-started-changed'); assert.match(st.claim.banner, /WAS CHANGED/);
});

test('a method that is unavailable only because support is not known says why (supportUnknown), and nothing runs', async () => {
  const p = () => ({ methods: [{ method: 'overwrite', label: 'Overwrite', assurance: 'clear', available: false, deviceSupport: null, supportUnknown: 'disk size not reported', blockers: [] }] });
  const { r, calls } = runner({ plan: p });
  const res = await r.start({ device, methodId: 'overwrite', ...shown(device) });
  assert.equal(res.status, 409); assert.match(res.error, /Method not available now: not known: disk size not reported/);
  await tick(); assert.equal(calls.length, 0);
});

test('a failed job gets a failing certificate; one job at a time', async () => {
  let release; const slow = new Promise((res) => { release = res; });
  const { r } = runner({ executors: { format: async () => { await slow; return { sent: true, ok: false, error: 'format: completion not clean' }; }, overwrite: async () => ({}), sanitize: async () => ({}) } });
  const a = await r.start({ device, methodId: 'win-format-user-data', ...shown(device) });
  assert.equal((await r.status(a.jobId)).state, 'running'); assert.equal((await r.status(a.jobId)).progress.written, 5);
  assert.equal((await r.start({ device, methodId: 'overwrite', ...shown(device) })).status, 409);
  release(); await tick();
  const st = await r.status(a.jobId); assert.equal(st.state, 'failed'); assert.match(st.result.error, /not clean/);
  assert.match(r.certificate(a.jobId, 'html').body, /ERASE FAILED/);
});

test('server: erase is off by default; on, it needs the header, a JSON POST and a fresh inventory', async () => {
  const off = createServer({ discoverDevices: async () => [device], platform: 'win32' });
  await listenSafe(off);
  const b1 = `http://127.0.0.1:${off.address().port}`, H = { 'X-Flash-Eraser-Request': 'erase' };
  try {
    assert.deepEqual(await (await fetch(`${b1}/api/erase/mode`, { headers: H })).json(), { enabled: false, guided: ['sanitize-crypto', 'sanitize-block', 'win-format-crypto', 'win-format-user-data', 'tcg-revert-msid', 'tcg-psid-revert', 'sanitize-overwrite', 'overwrite', 'ata-security-erase', 'ata-security-erase-enhanced', 'ata-sanitize-block', 'ata-sanitize-crypto', 'ata-sanitize-overwrite', 'scsi-sanitize-crypto', 'scsi-sanitize-block', 'scsi-sanitize-overwrite'], busy: false });
    assert.equal((await fetch(`${b1}/api/erase`, { method: 'POST', headers: { ...H, 'Content-Type': 'application/json' }, body: '{}' })).status, 403);
    assert.equal((await fetch(`${b1}/api/devices`, { method: 'POST' })).status, 405);
  } finally { off.close(); }
  const started = [];
  const stops = [], fake = { busy: () => false, stop: async (id) => { stops.push(id); return id === 'j1' ? { stopping: true } : { error: 'No such job.', status: 404 }; }, start: async (a) => { started.push(a); return { jobId: 'j1' }; }, status: async (id) => (id === 'j1' ? { id, state: 'running' } : null), certificate: (id, f) => (id === 'j1' ? { type: f === 'html' ? 'text/html; charset=utf-8' : 'application/json', body: 'C' } : null) };
  const on = createServer({ discoverDevices: async () => [device], platform: 'win32', allowErase: true, jobs: fake, session: createSession({ key: 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12' }) });
  await listenSafe(on);
  const b = `http://127.0.0.1:${on.address().port}`;
  try {
    assert.equal((await fetch(`${b}/api/erase`, { method: 'POST', headers: { ...H, 'Content-Type': 'application/json' }, body: '{}' })).status, 403, 'session key required');
    assert.equal((await fetch(`${b}/api/erase`, { method: 'POST', headers: { ...H, 'Content-Type': 'application/json', 'X-Flash-Eraser-Session': 'WRONG-00000' }, body: '{}' })).status, 403, 'wrong key');
    const HC = { ...H, 'X-Flash-Eraser-Session': 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12' };
    assert.equal((await (await fetch(`${b}/api/erase/mode`, { headers: H })).json()).enabled, true);
    assert.equal((await fetch(`${b}/api/erase/mode`)).status, 403, 'header required');
    const inv = await (await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    assert.equal((await fetch(`${b}/api/erase`, { method: 'POST', headers: HC, body: '{}' })).status, 415);
    assert.equal((await fetch(`${b}/api/erase`, { method: 'POST', headers: { ...HC, 'Content-Type': 'application/json' }, body: JSON.stringify({ snapshot: 'old', device: 'disk-1' }) })).status, 409);
    const ok = await fetch(`${b}/api/erase`, { method: 'POST', headers: { ...HC, 'Content-Type': 'application/json' }, body: JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1', method: 'overwrite', ...shown(device) }) });
    assert.equal(ok.status, 202); assert.deepEqual(started[0].expected, shown(device).expected); assert.equal(started[0].methodId, 'overwrite'); assert.equal(started[0].device.id, 'disk-1');
    assert.equal((await (await fetch(`${b}/api/erase/job?id=j1`, { headers: H })).json()).state, 'running');
    const stop = (id, headers, method = 'POST') => fetch(`${b}/api/erase/stop?id=${id}`, { method, headers });
    assert.equal((await stop('j1', H)).status, 403, 'stopping needs the session key'); assert.equal((await stop('j1', { ...H, 'X-Flash-Eraser-Session': 'WRONG-00001' })).status, 403);
    assert.equal((await stop('j1', { 'X-Flash-Eraser-Session': 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12' })).status, 403, 'and the header'); await stop('j1', HC, 'GET'); assert.deepEqual(stops, [], 'nothing reached the job');
    assert.deepEqual(await (await stop('j1', HC)).json(), { stopping: true }); assert.equal((await stop('zz', HC)).status, 404); assert.deepEqual(stops, ['j1', 'zz']);
    for (let i = 0; i < 40; i++) await stop('j1', { ...H, 'X-Flash-Eraser-Session': `00000-${String(i).padStart(5, '0')}` });
    assert.deepEqual(stops, ['j1', 'zz'], 'no wrong guess stops the job'); assert.equal((await stop('j1', HC)).status, 200, 'wrong guesses by another program do not take Stop away');
    const cert = await fetch(`${b}/api/erase/certificate?id=j1&format=html`, { headers: H });
    assert.match(cert.headers.get('content-disposition'), /certificate\.html/);
  } finally { on.close(); }
});

test('guided TCG: ComID from discovery, PSID required and passed to the executor, never kept in status or certificate', async () => {
  const tcgInfo = { ...info, tcg: { discovery: { features: [{ code: '0x0203', decoded: { baseComId: 0x07fe } }], ssc: ['Opal SSC 2.0'] } } };
  const calls = [];
  const planT = () => ({ methods: [{ method: 'tcg-psid-revert', label: 'PSID revert', assurance: 'purge', available: true, blockers: [] }, { method: 'tcg-revert-msid', label: 'MSID revert', assurance: 'purge', available: true, blockers: [] }] });
  const r = createJobRunner({ platform: 'win32', query: async () => tcgInfo, plan: planT, isAdmin: async () => true, tmp: '/tmp', runDir: (id) => `C:\\ProgramData\\FlashEraser-run-${id}`, readText: async () => '{}',
    executors: { tcg: async (...a) => { calls.push(a); return { sent: true, ok: true, steps: ['Revert completed (status SUCCESS)'], verify: { passed: true, samples: 67 } }; } } });
  const C = 'Test SSD 2TB SSDTEST0000000000001';
  assert.match((await r.start({ device, methodId: 'tcg-psid-revert', ...shown(device) })).error, /PSID printed on the drive label/);
  const { jobId } = await r.start({ device, methodId: 'tcg-psid-revert', ...shown(device), psid: ' SECRETPSID-0001 ' });
  await tick();
  assert.equal(calls[0][1].comId, 0x07fe); assert.equal(calls[0][1].flow, 'psid'); assert.equal(calls[0][1].psid, 'SECRETPSID-0001');
  assert.equal(calls[0][1].identifySerial, 'SSDTEST0000000000001'); assert.equal(calls[0][2].backupId, jobId, 'the job id names the saved-blocks file');
  const st = await r.status(jobId);
  assert.equal(st.state, 'passed');
  assert.ok(!JSON.stringify(st).includes('SECRETPSID') && !r.certificate(jobId).body.includes('SECRETPSID') && !r.certificate(jobId, 'html').body.includes('SECRETPSID'));
  const m = await r.start({ device, methodId: 'tcg-revert-msid', ...shown(device) }); await tick();
  assert.ok(m.jobId); assert.equal(calls[1][1].flow, 'msid'); assert.equal(calls[1][1].psid, null);
});

test('job conditions: sampled during the job and printed on the certificate', async () => {
  const { summarizeConditions } = await import('../../src/erase/erase-jobs.js');
  const ev = [{ kind: 'sample', temperatureC: 45, writeBps: 1e9, warningTempMinutes: 10, throttle1Seconds: 100, throttle2Seconds: 0 }, { kind: 'sample', temperatureC: 71, writeBps: 3e9, warningTempMinutes: 12, throttle1Seconds: 160, throttle2Seconds: 5 }];
  assert.deepEqual(summarizeConditions(ev, { warningC: 70, criticalC: 110 }), { samples: 2, tempMinC: 45, tempMaxC: 71, warningC: 70, criticalC: 110, minutesAboveWarning: 2, throttleSeconds: 65, writeAvgMBs: 2000, writePeakMBs: 3000 });
  assert.equal(summarizeConditions([]), null);
  let stopped = false, later;
  const mon = (d, { onEvent }) => { later = onEvent; onEvent({ kind: 'start', warningC: 70, criticalC: 110 }); ev.forEach((e) => onEvent(e)); return { stop() { stopped = true; } }; };
  const r = createJobRunner({ platform: 'win32', query: async () => info, plan: plan(), isAdmin: async () => true, tmp: '/tmp', runDir: (id) => `C:\\ProgramData\\FlashEraser-run-${id}`, readText: async () => '{}', monitor: mon,
    executors: { overwrite: async () => ({ sent: true, ok: true, verified: 'sample', mismatches: 0 }) } });
  const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device) });
  await tick();
  assert.equal(stopped, false, 'one more reading is wanted after the job');
  const before = await r.status(jobId); assert.equal(before.live.temperatureC, 71); assert.ok(Date.parse(before.live.temperatureAt) > 0);
  later({ kind: 'sample', temperatureC: null }); assert.equal(stopped, false); later({ kind: 'sample', temperatureC: 66 }); assert.equal(stopped, true, 'the reading after the job ends the sampler');
  assert.equal((await r.status(jobId)).live.temperatureC, 66);
  const cert = JSON.parse(r.certificate(jobId).body);
  assert.equal(cert.conditions.tempMaxC, 71); assert.equal(cert.conditions.throttleSeconds, 65);
  assert.match(r.certificate(jobId, 'html').body, /45 to 71 °C \(drive warning 70 °C, critical 110 °C\)/);
});

test('a job refused at the lock carries who holds the drive, on the page, in the record and on the certificate', async () => {
  const refused = { sent: false, ok: false, commandState: 'not-sent', markersWritten: false, error: 'lock failed: V: lock refused (in use): Access is denied' }; let asked;
  const go = async (explainHeld) => { const r = createJobRunner({ platform: 'win32', query: async () => info, plan: plan(), isAdmin: async () => true, tmp: '/tmp', runDir: (id) => `C:\\ProgramData\\FlashEraser-run-${id}`, readText: async () => '{}', explainHeld, executors: { overwrite: async () => refused } });
    const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device) }); await tick(); return { st: await r.status(jobId), cert: r.certificate(jobId)?.body ?? '' }; };
  const a = await go(async (x, disk) => { asked = disk; return { ...x, error: `${x.error}. The drive is held by WSL` }; });
  assert.ok(Number.isInteger(asked)); assert.match(a.st.result.error, /held by WSL/); assert.match(a.cert, /held by WSL/); assert.notEqual(a.st.state, 'passed');
  const b = await go(async () => { throw new Error('no probe'); }); assert.equal(b.st.result.error, refused.error, 'a failed look-up changes nothing'); assert.equal(b.st.state, a.st.state);
});

test('two starts at once: only one passes the checks; job records persist and a cut-off job reads as interrupted', async () => {
  const saved = new Map();
  const store = { save: async (rec) => { saved.set(rec.id, structuredClone(rec)); }, list: async () => [...saved.values(), { id: '00000000-0000-0000-0000-000000000000', state: 'running', startedAt: '2026-01-01T00:00:00Z' }] };
  let releaseAdmin; const gate = new Promise((res) => { releaseAdmin = res; });
  const { r, calls } = runner({ store, isAdmin: async () => { await gate; return true; } });
  const C = 'Test SSD 2TB SSDTEST0000000000001';
  const first = r.start({ device, methodId: 'overwrite', ...shown(device) });
  const second = await r.start({ device, methodId: 'overwrite', ...shown(device) });
  assert.equal(second.status, 409, 'second start refused while the first is still being checked');
  releaseAdmin(); const a = await first; assert.ok(a.jobId);
  await tick(); await tick();
  assert.equal(calls.length, 1);
  assert.equal(saved.get(a.jobId).state, 'passed'); assert.ok(saved.get(a.jobId).certificate, 'finished record carries the certificate');
  assert.equal(saved.get(a.jobId).device.serial, device.serial);
  const list = await r.list();
  assert.equal(list.find((x) => x.id === a.jobId).state, 'passed');
  const cut = list.find((x) => x.id === '00000000-0000-0000-0000-000000000000');
  assert.equal(cut.state, 'interrupted'); assert.match(cut.note, /server stopped/);
  assert.equal(r.busy(), false);
});

test('file job store round trip; real erase server has a session key and lists jobs behind the header', async () => {
  const { fileJobStore } = await import('../../src/erase/erase-jobs.js');
  const { mkdtemp, rm, writeFile: wf } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os'); const { join } = await import('node:path'); const { randomUUID } = await import('node:crypto');
  const dir = await mkdtemp(join(tmpdir(), 'fe-jobs-'));
  try {
    const store = fileJobStore(dir);
    assert.deepEqual(await fileJobStore(join(dir, 'missing')).list(), []);
    const id = randomUUID();
    await store.save({ id, state: 'running', startedAt: '2026-11-22T00:00:00Z' });
    await wf(join(dir, 'not-a-job.json'), '{}'); await wf(join(dir, `${randomUUID()}.json`), '{broken');
    assert.deepEqual((await store.list()).map((r) => r.id), [id], 'only uuid-named, parseable records');
    const server = createServer({ discoverDevices: async () => [device], platform: 'win32', allowErase: true, jobStore: store });
    assert.ok(server.session, 'an erase server has a session key');
    await listenSafe(server); // OS-assigned port, read back from the socket
    const { port } = server.address();
    assert.ok(Number.isInteger(port) && port > 0 && port < 65536, `OS-assigned port: ${port}`);
    const b = `http://127.0.0.1:${port}`;
    try {
      assert.equal((await fetch(`${b}/api/erase/jobs`)).status, 403, 'header required');
      const jobs = (await (await fetch(`${b}/api/erase/jobs`, { headers: { 'X-Flash-Eraser-Request': 'erase' } })).json()).jobs;
      assert.equal(jobs[0].id, id); assert.equal(jobs[0].state, 'interrupted');
    } finally { server.close(); }
    const off = createServer({ discoverDevices: async () => [device], platform: 'win32' });
    assert.equal(off.session, null, 'no key when erase is off');
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('overwrite standard: unknown refused, chosen one reaches the executor and the certificate', async () => {
  const { r, calls } = runner();
  const C = 'Test SSD 2TB SSDTEST0000000000001';
  assert.match((await r.start({ device, methodId: 'overwrite', ...shown(device), standard: 'made-up' })).error, /Unknown overwrite standard/);
  assert.equal(calls.length, 0);
  const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device), standard: 'dod-5220-22-m' });
  await tick(); await tick();
  assert.equal(calls[0][3].standard, 'dod-5220-22-m');
  const cert = JSON.parse(r.certificate(jobId, 'json').body);
  assert.equal(cert.method.standard.id, 'dod-5220-22-m'); assert.deepEqual(cert.method.standard.sequence, ['0x00', '0xFF', 'random']);
  assert.match(cert.method.label, /US DoD 5220\.22-M \(3 passes\)/); assert.match(cert.claim.intended, /Clear/);
  assert.match(r.certificate(jobId, 'html').body, /Overwrite standard/);
});

test('Windows overwrite refuses to start when the admin-only run folder cannot be made (no fallback to user temp)', async () => {
  const { r, calls } = runner({ runDir: () => { throw new Error('refusing: cannot create'); } });
  const res = await r.start({ device, methodId: 'overwrite', ...shown(device) });
  assert.match(res.error, /run folder/); assert.equal(res.status, 500);
  await tick(); assert.equal(calls.length, 0);
  assert.equal(r.busy(), false);
});

test('multi-drive: distinct drives run concurrently while a second job on the same drive returns 409', async () => {
  let rel1, rel2;
  const p1 = new Promise((res) => { rel1 = res; }), p2 = new Promise((res) => { rel2 = res; });
  const device2 = { id: 'disk-2', path: '\\\\.\\PhysicalDrive2', model: 'Test SSD 2TB', serial: '0000_0000_0000_0002.', size: 2000398934016, bus: 'NVMe' };
  const { r } = runner({ executors: { overwrite: async (disk) => { await (disk === 1 ? p1 : p2); return { sent: true, ok: true, verified: 'sample', mismatches: 0 }; } } });
  const C = 'Test SSD 2TB SSDTEST0000000000001';
  const j1 = await r.start({ device, methodId: 'overwrite', ...shown(device) });
  const j2 = await r.start({ device: device2, methodId: 'overwrite', ...shown(device2) });
  assert.ok(j1.jobId && j2.jobId && j1.jobId !== j2.jobId);
  assert.equal(r.busy(), true);
  assert.equal(r.busy(device), true);
  assert.equal(r.busy(device2), true);
  assert.equal((await r.start({ device, methodId: 'overwrite', ...shown(device) })).status, 409);
  rel1(); await tick();
  assert.equal((await r.status(j1.jobId)).state, 'passed');
  assert.equal(r.busy(device), false);
  assert.equal(r.busy(device2), true);
  rel2(); await tick();
  assert.equal((await r.status(j2.jobId)).state, 'passed');
  assert.equal(r.busy(), false);
});

test('a disk is keyed by its serial: a renumbered drive is still busy, a different drive that reuses the number is not', async () => {
  let rel;
  const p = new Promise((res) => { rel = res; });
  const { r } = runner({ executors: { overwrite: async () => { await p; return { sent: true, ok: true, verified: 'sample', mismatches: 0 }; } } });
  const C = 'Test SSD 2TB SSDTEST0000000000001';
  assert.ok((await r.start({ device, methodId: 'overwrite', ...shown(device) })).jobId);
  const renumbered = { ...device, id: 'disk-7', path: '\\\\.\\PhysicalDrive7' };
  assert.equal((await r.start({ device: renumbered, methodId: 'overwrite', ...shown(renumbered) })).status, 409, 'same serial, new number: refused as busy');
  assert.equal(r.busy(renumbered), true);
  const reused = { ...device, serial: '0000_0000_0000_0009.' };
  assert.ok((await r.start({ device: reused, methodId: 'overwrite', ...shown(reused) })).jobId, 'a different drive on the number disk-1 is not blocked');
  assert.equal(r.busy(reused), true);
  rel(); await tick(); await tick();
  assert.equal(r.busy(), false);
});

test('a drive with neither serial nor UniqueId is refused before any slot is taken', async () => {
  const { r } = runner();
  const bare = { id: 'disk-3', path: '\\\\.\\PhysicalDrive3', model: 'X' };
  assert.equal((await r.start({ device: bare, methodId: 'overwrite', ...shown(bare, {}) })).status, 409);
  assert.equal(r.busy(), false);
});

test('a throwing certificate builder releases the disk and leaves no unhandled rejection', async () => {
  const unhandled = [];
  const onUnhandled = (e) => unhandled.push(e);
  process.on('unhandledRejection', onUnhandled);
  try {
    const { r, calls } = runner({ certify: () => { throw new Error('certificate builder failed'); } });
    const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device) });
    for (let i = 0; i < 100 && r.busy(device); i++) await tick();
    assert.equal(calls[0][0], 'overwrite', 'the executor ran');
    assert.equal(r.busy(device), false, 'the disk is released');
    assert.equal(r.busy(), false);
    await tick(); await tick();
    assert.deepEqual(unhandled, [], 'no unhandled rejection');
    const st = await r.status(jobId);
    assert.equal(st.state, 'passed'); assert.equal(st.certificateReady, false);
  } finally { process.off('unhandledRejection', onUnhandled); }
});

test('server: a running erase holds only its own disk, so a second disk can start its own erase (per-disk busy)', async () => {
  const devB = { ...device, id: 'disk-2', path: device.path.replace('1', '2'), serial: '0000_0000_0000_0002.' };
  const busy = new Set();
  const fake = { busy: (d) => (d ? busy.has(d.id) : busy.size > 0), start: async (a) => { busy.add(a.device.id); return { jobId: `job-${a.device.id}`, expected: 'E' }; }, status: async () => null, certificate: () => null };
  const srv = createServer({ discoverDevices: async () => [device, devB], platform: 'win32', allowErase: true, jobs: fake, session: createSession({ key: 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12' }) });
  await listenSafe(srv);
  const b = `http://127.0.0.1:${srv.address().port}`;
  const H = { 'X-Flash-Eraser-Request': 'erase', 'X-Flash-Eraser-Session': 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12', 'Content-Type': 'application/json' };
  const inventory = async () => (await (await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json());
  const post = (snapshot, id) => fetch(`${b}/api/erase`, { method: 'POST', headers: H, body: JSON.stringify({ snapshot, device: id, method: 'overwrite', confirm: 'ERASE' }) });
  try {
    const inv = await inventory();
    assert.equal((await post(inv.snapshotId, 'disk-1')).status, 202);
    assert.equal((await post(inv.snapshotId, 'disk-2')).status, 202, 'disk-2 is not held by disk-1\'s running job');
    const during = await inventory();
    assert.equal(during.devices.find((d) => d.id === 'disk-1').leased, 'erase');
    assert.equal(during.devices.find((d) => d.id === 'disk-2').leased, 'erase');
    busy.delete('disk-1');
    const after = await inventory();
    assert.equal(after.devices.find((d) => d.id === 'disk-1').leased, null, 'disk-1 lease ends with its job');
    assert.equal(after.devices.find((d) => d.id === 'disk-2').leased, 'erase');
    assert.equal((await post(after.snapshotId, 'disk-1')).status, 202, 'disk-1 can run again once its job has ended');
  } finally { srv.close(); }
});

test('guided Format through SCSI SANITIZE: its own executor, a saved-blocks path in the record, never the Sanitize executor', async () => {
  const calls = [], saved = [];
  const { r } = runner({ plan: () => ({ methods: [{ method: 'win-format-user-data', label: 'Format', assurance: 'purge', available: true, blockers: [] }] }),
    store: { save: async (rec) => { saved.push(rec); }, list: async () => [] },
    executors: { format: async (...a) => { calls.push(a); return { sent: true, commandState: 'sent', ok: false, error: 'x' }; }, sanitize: async () => { throw new Error('wrong executor'); } } });
  const { jobId } = await r.start({ device, methodId: 'win-format-user-data', ...shown(device) });
  await tick();
  assert.equal(calls.length, 1); assert.equal(calls[0][0], 1); assert.equal(calls[0][1], 'win-format-user-data'); assert.equal(calls[0][3].dryRun, false); assert.equal(calls[0][3].backupId, jobId);
  assert.ok(saved[0].savedBlocks.endsWith(jobId + '.markers.json'));
});

test('followSanitize: reports the percentage, keeps the last number after a failed read, slows down after two minutes and stops with the job', async () => {
  const waits = [], seen = []; let n = 0;
  const reads = [{ running: true, percent: 12.5 }, null, { running: false, percent: null }];
  await followSanitize({ read: async () => { if (n === 1) { n++; throw new Error('read failed'); } return reads[n++] ?? { running: true, percent: 90 }; }, onProgress: (p) => seen.push(p), done: () => waits.length > 64, wait: async (ms) => { waits.push(ms); } });
  assert.equal(seen[0], 12.5);
  assert.equal(waits[0], 1000); assert.equal(waits[60], 2000); assert.equal(waits[61], 120000, 'after two minutes of short waits'); assert.equal(waits.at(-1), 120000);
});

test('saved blocks that could not be deleted are reported in the job status, the record and the certificate', async () => {
  const saved = [], note = 'The saved test blocks (data from before the erase) could not be deleted: X (EBUSY). Delete the file.';
  const id = { model: 'M', serial: 'I', oacs: {}, sanicap: {} };
  const r = createJobRunner({ platform: 'win32', query: async () => ({ identifyController: id }), isAdmin: async () => true, runDir: (x) => x, readText: async () => '{}', store: { save: async (x) => saved.push(JSON.parse(JSON.stringify(x))), list: async () => [] },
    plan: () => ({ methods: [{ method: 'sanitize-block', label: 'Sanitize block', available: true, blockers: [] }] }),
    executors: { sanitize: async () => ({ sent: true, commandState: 'sent', ok: true, savedBlocks: 'X', savedBlocksDeleted: false, savedBlocksNote: note, verify: { passed: true, expect: 'zeros', samples: 67, markersLeft: 0, signatures: [], samplesOff: 0 } }) } });
  const { jobId, error } = await r.start({ device: { path: '\\\\.\\PhysicalDrive1', model: 'M', serial: 'S' }, methodId: 'sanitize-block', confirm: 'ERASE', expected: { serial: 'S', identifySerial: 'I' } });
  assert.ok(jobId, error);
  let st; for (let i = 0; i < 100; i++) { st = await r.status(jobId); if (st.state !== 'running') break; await new Promise((x) => setTimeout(x, 10)); }
  assert.equal(st.result.savedBlocksNote, note); assert.equal(st.result.savedBlocksDeleted, false);
  await new Promise((x) => setTimeout(x, 20)); assert.equal(saved.at(-1).result.savedBlocksNote, note); assert.equal(saved.at(-1).savedBlocks !== null, true);
  assert.match(r.certificate(jobId, 'html').body, /NOT deleted\. The saved test blocks/);
});

test('stop: writes the stop file for a running Windows overwrite only, and says so; other routes and ended jobs refuse', async () => {
  let end; const files = [];
  const slow = () => new Promise((r) => { end = r; });
  const { r } = runner({ writeStop: async (f) => { files.push(f); }, executors: { overwrite: slow, format: slow } });
  const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device) }); await tick();
  assert.equal((await r.status(jobId)).canStop, true);
  assert.deepEqual(await r.stop(jobId), { stopping: true }); assert.match(files[0], /FlashEraser-run-[0-9a-f-]{36}\\stop$/); assert.equal((await r.status(jobId)).stopping, true);
  end({ sent: true, ok: false, stopped: 'write', passes: 1, passesDone: 0, error: 'stopped on request', result: 'stopped' }); await tick();
  const st = await r.status(jobId); assert.equal(st.state, 'failed'); assert.equal(st.result.stopped, 'write'); assert.equal(st.canStop, false); assert.equal((await r.stop(jobId)).status, 409);
  assert.equal((await r.stop('nope')).status, 404);
  const other = await r.start({ device, methodId: 'win-format-user-data', ...shown(device) }); await tick();
  assert.equal((await r.status(other.jobId)).canStop, false); assert.match((await r.stop(other.jobId)).error, /cannot be stopped/); assert.equal(files.length, 1);
  end({ sent: true, ok: false }); await tick();
});

test('a stage reported again during clean-up is not entered twice', () => {
  const got = [], enter = firstEntries((e) => got.push(e.stage));
  for (const stage of ['check', 'lock', 'mark', 'password', 'lock', 'password', 'finish']) enter({ stage });
  assert.deepEqual(got, ['check', 'lock', 'mark', 'password', 'finish']);
});

test('Linux TCG: the job record names the place this run uses for its saved blocks', async () => {
  const saved = [];
  const tcg = { discovery: { features: [{ code: '0x0203', decoded: { baseComId: 0x07fe } }] } };
  const { r } = runner({ platform: 'linux', query: async () => ({ ...info, tcg }), linuxSavedPath: (id) => `/var/lib/flash-eraser/tcg-secure/${id}.markers.json`, tmp: 'unused', makeDir: async () => {},
    plan: () => ({ methods: [{ method: 'tcg-revert-msid', label: 'TCG revert', assurance: 'purge', available: true, blockers: [] }] }),
    store: { save: async (rec) => { saved.push(rec); }, list: async () => [] },
    executors: { tcgLinux: async (serial, o) => ({ sent: true, commandState: 'sent', ok: false, error: 'x', savedBlocks: `/run/elsewhere/${o.jobId}.markers.json` }) } });
  const linux = { ...device, path: '/dev/nvme0n1', id: '/dev/nvme0n1' };
  const started = await r.start({ device: linux, methodId: 'tcg-revert-msid', ...shown(linux) });
  assert.ok(started.jobId, started.error);
  for (let i = 0; i < 40 && saved.at(-1)?.state === 'running'; i++) await tick();
  assert.equal(saved[0].savedBlocks, `/var/lib/flash-eraser/tcg-secure/${started.jobId}.markers.json`);
  assert.equal(saved.at(-1).savedBlocks, `/run/elsewhere/${started.jobId}.markers.json`);
});
