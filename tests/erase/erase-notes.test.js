// A Sanitize whose percentage stands still, the keep-powered line, and how the erase is named on screen. Fixtures only.
import { source } from '../kits/source.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { KEEP_POWERED, duration, progressWatch, reportedDone, sanitizeEstimate, stallAfterSeconds, withKeepPowered, withStall } from '../../src/erase/erase-notes.js';
import { claimFromResult } from '../../src/erase/assurance.js';
import { createJobRunner } from '../../src/erase/erase-jobs.js';
import { liveRecorder } from '../../src/windows/win-live.js';
import { summarize } from '../../src/windows/win-erase.js';
import { eraseWithWatch, main as eraseWin } from '../../tools/erase-win.mjs';
import { planErase } from '../../src/erase/erase-plan.js';
import { decodeIdentifyController, decodeIdentifyNamespace } from '../../src/drives/nvme-decode.js';
import { loadPanel, textOf, flush } from '../kits/ui-fixture.js';

const MIN = 60e3;

test('live view: a Linux job puts the saved blocks back after the read-back, not before it', async () => {
  const p = await loadPanel('erase-live-ui.js'), root = p.q('#erase-live'), at = (s) => new Date(s * 1000).toISOString();
  p.ctx.window.flashEraserLive.render({ id: 'T', method: 'tcg-psid-revert', state: 'failed', now: at(20), finishedAt: at(20), startedAt: at(0), result: { commandState: 'refused' }, live: { route: ['check', 'mark', 'erase', 'verify'], stages: ['check', 'mark', 'erase', 'verify', 'restore'].map((id, i) => ({ id, at: at(i + 1) })), readings: [] } });
  const text = textOf(root);
  assert.ok(text.indexOf('Read back') >= 0 && text.indexOf('Read back') < text.indexOf('Put back'), text);
});

test('the time a percentage may stand: five minutes, longer when the drive estimates longer, ten without an estimate', () => {
  assert.equal(stallAfterSeconds(5), 300); assert.equal(stallAfterSeconds(371), 371); assert.equal(stallAfterSeconds(7200), 7200);
  for (const none of [null, undefined, 0, NaN]) assert.equal(stallAfterSeconds(none), 600);
  const log = { estimatedSeconds: { cryptoErase: 1, blockErase: 2, overwrite: 3 } };
  assert.deepEqual([4, 2, 3, 1].map((a) => sanitizeEstimate(log, a)), [1, 2, 3, null]); assert.equal(sanitizeEstimate(null, 4), null);
  assert.deepEqual([12, 90, 754, 3700].map(duration), ['12 s', '1 min', '12 min', '1 h 1 min']);
});

test('a percentage that stands is reported with its time; a change starts over; time without readings does not count', () => {
  const w = progressWatch(60);
  for (let t = 0; t <= 8000; t += 2000) w.read(1, t);
  assert.equal(w.stall(), null, 'eight seconds at one value is normal');
  w.read(1, 299e3); assert.equal(w.stall(), null);
  w.read(1, 12 * MIN); const s = w.stall();
  assert.equal(s.percent, 1); assert.equal(s.seconds, 720); assert.match(s.text, /still reports the Sanitize as running.*stayed at 1% for 12 min\. Look for newer firmware from the drive's maker\./);
  assert.doesNotMatch(s.text, /fail|finish|complete/i);
  w.read(null, 90 * MIN); w.read(NaN, 91 * MIN); assert.equal(w.stall().seconds, 720, 'a failed read adds no time');
  w.read(2, 13 * MIN); assert.equal(w.stall(), null, 'it moved');
});

test('the start of a long standstill survives the limit on stored readings', () => {
  const r = liveRecorder({ estimate: 60 }), at = (s) => new Date(s * 1000).toISOString();
  r.reading(0, at(0));
  for (let i = 1; i <= 2600; i++) r.reading(1, at(i * 10));
  assert.equal(r.live.readings.length, 2000); assert.equal(r.stall().seconds, 2599 * 10);
});

// A Windows guided job on a clock the test moves. The executor ends when the test says so.
function windowsJob({ percent = () => 1 } = {}) {
  let clock = 0, end, sends = 0, waits = [];
  const sanitize = { statusCode: 0, estimatedSeconds: { blockErase: 60, cryptoErase: 60, overwrite: null } };
  const r = createJobRunner({ platform: 'win32', isAdmin: async () => true, now: () => new Date(clock), readText: async () => { throw Error('none'); }, operator: 't', host: 'h',
    query: async () => ({ identifyController: { model: 'M', serial: 'I', oacs: {}, sanicap: {} }, logs: { sanitize } }),
    plan: () => ({ methods: [{ method: 'sanitize-block', label: 'Sanitize: block erase', available: true, blockers: [] }] }),
    sanitizeWait: async (ms) => { waits.push(ms); clock += ms; await new Promise((x) => setImmediate(x)); if (clock > 20 * MIN) await new Promise(() => {}); },
    executors: { sanitize: async (disk, m, ids, { onLive }) => { sends++; onLive({ stage: 'erase', at: new Date(clock).toISOString(), data: null }); return new Promise((x) => { end = x; }); },
      sanitizeProgress: async () => ({ running: true, percent: percent(clock) }) } });
  return { r, waits, end: (x) => end(x), sends: () => sends, now: () => clock,
    start: async () => { const s = await r.start({ device: { path: '\\\\.\\PhysicalDrive1', model: 'M', serial: 'S' }, methodId: 'sanitize-block', confirm: 'ERASE', expected: { serial: 'S', identifySerial: 'I' } }); assert.ok(s.jobId, s.error); return s.jobId; } };
}
const settle = async (cond) => { for (let i = 0; i < 2000 && !(await cond()); i++) await new Promise((x) => setImmediate(x)); };

test('guided job: a Sanitize that stands still is named while it runs, sent once, read on the same schedule', async () => {
  const j = windowsJob(), id = await j.start();
  await settle(() => j.now() > 20 * MIN);
  const st = await j.r.status(id);
  assert.equal(st.state, 'running'); assert.match(st.live.stall.text, /stayed at 1% for \d+ min/); assert.ok(st.live.stall.seconds >= 300); assert.equal(st.keepPowered, null);
  assert.equal(j.sends(), 1); assert.deepEqual(j.waits.filter((ms) => ms !== 500).slice(0, 3), [1000, 2000, 2000]); assert.equal(j.waits.at(-1), 120000);
  j.end(summarize({ commandState: 'sent', sent: true, ok: false, timedOut: true, sanitizeFinal: 2, markersWritten: true }));
  await settle(async () => (await j.r.status(id)).state !== 'running');
  const over = await j.r.status(id);
  assert.equal(over.state, 'unknown'); assert.equal(over.claim.tone, 'warn'); assert.match(over.claim.banner, /still running/); assert.doesNotMatch(over.claim.banner, /fail|verified/i);
  assert.match(over.result.result, /still in progress at the time limit.*stayed at 1% for/); assert.equal(over.keepPowered, null); assert.equal(over.live.stall, null); assert.equal(j.sends(), 1);
  const cert = JSON.parse(j.r.certificate(id).body); assert.equal(cert.outcome, 'unknown'); assert.match(cert.claim.evidence.join(' '), /in progress.*unchanged at 1%/);
});

test('guided job: a Sanitize that moves is not remarked on, and a finished one says to keep the drive powered', async () => {
  const j = windowsJob({ percent: (t) => Math.floor(t / 20e3) }), id = await j.start();
  await settle(() => j.now() > 20 * MIN);
  assert.equal((await j.r.status(id)).live.stall, null);
  j.end({ commandState: 'sent', sent: true, ok: true, sanitizeFinal: 1, sanitizeState: 'completed successfully', verify: { passed: true, samples: 64, markersLeft: 0, signatures: [], samplesOff: 0, expect: 'zeros' } });
  await settle(async () => (await j.r.status(id)).state !== 'running');
  const st = await j.r.status(id); assert.equal(st.state, 'passed'); assert.equal(st.keepPowered, KEEP_POWERED); assert.match(KEEP_POWERED, /at least five minutes\. One drive worked on for 55 seconds/);
});

test('time limit, Windows and Linux: every view says still running, none says ended or finished', async () => {
  const j = windowsJob(), id = await j.start(); await settle(() => j.now() > 20 * MIN);
  j.end(summarize({ commandState: 'sent', sent: true, ok: false, timedOut: true, sanitizeFinal: 2, markersWritten: true }));
  await settle(async () => (await j.r.status(id)).state !== 'running');
  const st = await j.r.status(id); assert.equal(st.result.stillRunning, true);
  const [rec] = await j.r.list(); assert.equal(rec.result.stillRunning, true); assert.match(rec.certificate.claim.banner, /still running/);
  const cert = JSON.parse(j.r.certificate(id).body); assert.equal(cert.timeline.finished, null); assert.equal(cert.timeline.seconds, null); assert.equal(cert.timeline.stillRunningAt, st.finishedAt);
  const html = j.r.certificate(id, 'html').body; assert.match(html, /Finished<\/th><td>no; the Sanitize was still running/); assert.doesNotMatch(html, /Duration/);
  const at = (s) => new Date(s * 1000).toISOString();
  for (const route of [null, ['check', 'mark', 'erase', 'verify']]) {
    const p = await loadPanel('erase-live-ui.js'), root = p.q('#erase-live'), stages = [{ id: 'check', at: at(1) }, { id: 'erase', at: at(2) }, ...(route ? [] : [{ id: 'finish', at: at(900) }])];
    const view = { ...st, startedAt: at(0), finishedAt: at(901), now: at(901), live: { ...st.live, route, stages, readings: [{ at: at(3), percent: 1 }] } };
    p.ctx.window.flashEraserLive.render(view); const text = textOf(root);
    assert.match(text, /Still running/); assert.match(text, /● Erase/); assert.doesNotMatch(text, /Ended|Done|Finish|✔ Disk/);
    if (!route) assert.match(text, /– Disk left offline/);
    p.ctx.window.flashEraserLive.render({ ...view, id: 'K', result: { ...view.result, stillRunning: false } }); assert.match(textOf(root), /Ended/, 'any other end keeps its word');
  }
  let job = { ...st, claim: null, certificateReady: false };
  const panel = await loadPanel('erase-ui.js', { fetch: (url) => ({ body: url === '/api/erase/mode' ? { enabled: true, guided: [] } : url === '/api/erase/jobs' ? { jobs: [{ id, state: 'running' }] } : url.startsWith('/api/erase/job?') ? job : {} }) });
  await flush(); assert.match(panel.q('#erase-status').textContent, /^Still running in the drive/);
});

test('a Sanitize past the time limit is neither failed nor finished; a log that could not be read is unknown', () => {
  const running = summarize({ commandState: 'sent', sent: true, ok: false, timedOut: true, sanitizeFinal: 2 });
  assert.equal(running.stillRunning, true); assert.equal(claimFromResult({ method: 'sanitize-block', result: running }).outcome, 'unknown');
  const unread = summarize({ commandState: 'sent', sent: true, ok: false, timedOut: true, sanitizeFinal: null });
  assert.equal(unread.stillRunning, undefined); assert.match(unread.result, /could not be read/); assert.doesNotMatch(unread.result, /in progress/);
  assert.equal(claimFromResult({ method: 'sanitize-block', result: unread }).outcome, 'unknown');
  const stale = summarize({ commandState: 'sent', sent: true, ok: false, timedOut: true, sanitizeFinal: 2, polls: [{ at: 1, state: 2 }, { at: 9, error: 'x' }] });
  assert.equal(stale.stillRunning, undefined, 'an older reading says nothing about now'); assert.match(stale.result, /could not be read at the time limit/);
  assert.match(summarize({ commandState: 'sent', sent: true, ok: false, sanitizeFinal: 1, error: 'read failed' }).result, /^sanitize completed .*not verified: read failed/);
  const s = { percent: 1, seconds: 700, text: 'T.' };
  assert.match(withStall(running, s).result, /T\.$/); assert.equal(withStall({ ok: true, result: 'done' }, s).result, 'done'); assert.equal(withStall(null, s), null);
});

test('keep powered: after every erase that was reported done, and only then', () => {
  const sent = { commandState: 'sent', sent: true };
  for (const r of [{ ...sent, method: 'sanitize-block', sanitizeFinal: 1, ok: true }, { ...sent, sanitizeFinal: 4, ok: false, verify: { passed: false } }, { ...sent, sanitizeState: 'completed successfully', ok: true },
    { ...sent, method: 'win-format-user-data', ok: false, verify: { passed: false } }, { ...sent, tcgStatus: 0, ok: true }, { sent: true, passes: 3, passesDone: 3, ok: false }, { action: 'erase', sent: true, error: null }, { action: 'erase', sent: true, sanitizeFinal: { statusCode: 1 } }]) assert.equal(reportedDone(r), true, JSON.stringify(r));
  for (const r of [null, { dryRun: true }, { sent: false, commandState: 'not-sent' }, { commandState: 'refused', sent: true }, { commandState: 'unknown', sent: null }, { ...sent, sanitizeFinal: 3 }, { ...sent, sanitizeFinal: 2, timedOut: true }, { ...sent, stillRunning: true }, { ...sent, sanitizeFinal: 1, unconfirmed: true },
    { ...sent, method: 'sanitize-block' }, { sent: true, passes: 3, passesDone: 2 }, { sent: true, passes: 1, passesDone: 1, stopped: 'verify' }, { action: 'seed', sent: true }, { action: 'flush', sent: true }, { action: 'erase', sent: true, error: 'x' }]) assert.equal(reportedDone(r), false, JSON.stringify(r));
  assert.equal(withKeepPowered({ ...sent, sanitizeFinal: 1 }).keepPowered, KEEP_POWERED); assert.equal('keepPowered' in withKeepPowered({ sent: false }), false);
});

test('Windows command line: one line per standstill beside the blocked call, and --status says when to look for firmware', async () => {
  const notes = []; let clock = 0, end;
  const wait = async (ms) => { clock += ms; await new Promise((x) => setImmediate(x)); if (clock > 30 * MIN) { end?.(); await new Promise(() => {}); } };
  const r = await eraseWithWatch((onLive) => { onLive({ stage: 'erase' }); return new Promise((x) => { end = () => x({ stillRunning: true, result: 'limit.' }); }); },
    { read: async () => ({ running: true, percent: 1 }), estimate: 60, note: (t) => notes.push(t), now: () => clock, wait });
  assert.equal(notes.length, 1); assert.match(notes[0], /stayed at 1%/); assert.match(r.result, /^limit\. The drive still reports/);
  await assert.rejects(eraseWithWatch(async () => { throw Error('helper'); }, { read: async () => null }), /helper/);
  const status = await eraseWin(['--disk', '3', '--status'], { platform: 'win32', out: () => {}, deps: { discover: async () => [{ path: '\\\\.\\PhysicalDrive3', model: 'M', serial: 'S' }],
    query: async () => ({ identifyController: { model: 'M' }, logs: { sanitize: { statusCode: 2, lastCommandDword10: 4, estimatedSeconds: { cryptoErase: 480 } } } }) } });
  assert.match(status.advice, /same for more than 8 min: Look for newer firmware/);
});

test('keep powered is said as soon as the drive reports done, before the read-back ends; not after a failed Sanitize', () => {
  const at = new Date(0).toISOString();
  for (const [data, done] of [[{ state: 1 }, true], [{ state: 4 }, true], [{ state: 3 }, false], [null, true]]) { const r = liveRecorder(); r.event({ stage: 'erase', at }); assert.equal(r.done(), false); r.event({ stage: 'verify', at, data }); r.event({ stage: 'finish', at }); assert.equal(r.done(), done); }
});

test('live view: the standstill is shown in place of a time left, and goes away when the percentage moves', async () => {
  const p = await loadPanel('erase-live-ui.js'), root = p.q('#erase-live'), view = p.ctx.window.flashEraserLive, at = (s) => new Date(s * 1000).toISOString();
  const job = (stall, readings) => ({ id: 'J', state: 'running', method: 'sanitize-block', label: 'x', startedAt: at(0), now: at(900), finishedAt: null, progress: null, live: { size: 1e12, stages: [{ id: 'erase', at: at(1) }], readings, checks: null, stall } });
  view.render(job({ percent: 1, seconds: 800, text: 'STANDS STILL' }, [{ at: at(2), percent: 0 }, { at: at(10), percent: 1 }, { at: at(890), percent: 1 }]));
  assert.match(textOf(root), /STANDS STILL/); assert.doesNotMatch(textOf(root), /about .* left/);
  view.render(job(null, [{ at: at(2), percent: 0 }, { at: at(890), percent: 60 }])); assert.doesNotMatch(textOf(root), /STANDS STILL/); assert.match(textOf(root), /left/);
});

test('erase panel: the keep-powered line stands where "Do not unplug it" was', async () => {
  let job = { id: 'J', state: 'running', label: 'x', live: { stages: [{ id: 'erase', at: new Date().toISOString() }] } };
  const p = await loadPanel('erase-ui.js', { fetch: (url) => ({ body: url === '/api/erase/mode' ? { enabled: true, guided: [] } : url === '/api/erase/jobs' ? { jobs: [{ id: 'J', state: 'running' }] } : url.startsWith('/api/erase/job?') ? job : {} }) });
  await flush(); assert.match(p.q('#erase-stop-note').textContent, /Do not unplug/);
  const running = { ...job, keepPowered: KEEP_POWERED, live: { stages: [{ id: 'verify', at: new Date().toISOString() }] } };
  job = running; await p.intervals.at(-1).fn(); assert.equal(p.q('#erase-stop-row').hidden, false); assert.equal(p.q('#erase-stop-note').textContent, KEEP_POWERED);
  job = { ...running, canStop: true }; await p.intervals.at(-1).fn(); assert.equal(p.q('#erase-stop').hidden, false, 'an overwrite can still be stopped during its read-back');
  job = { ...job, canStop: false, state: 'passed', keepPowered: KEEP_POWERED, claim: { tone: 'ok', banner: 'B' }, result: { result: 'r' } }; await p.intervals.at(-1).fn();
  assert.equal(p.q('#erase-stop-row').hidden, false); assert.equal(p.q('#erase-stop-note').textContent, KEEP_POWERED); assert.equal(p.q('#erase-stop').hidden, true);
});

// The text a person reads for the erase never calls it a format. The command's real name (Format NVM) stays in the
// command itself; sector formats (LBA format) and file systems are other things.
const saysFormat = (t) => /\bformat/i.test(String(t).replace(/LBA formats?|plain formats|Format NVM/g, ''));
test('the erase is called NVMe secure erase in every route, reason and warning, on Windows and Linux', () => {
  const ic = Buffer.alloc(4096), ins = Buffer.alloc(4096); ic.writeUInt32LE(1, 516); ins.writeBigUInt64LE(1000n, 0); ins[130] = 9; let rows = 0;
  for (const oacs of [0, 2, 3]) for (const [fna, sanicap, state] of [[0, 0, 0], [4, 7, 3], [7, 2, 0]]) for (const platform of ['win32', 'linux']) {
    ic.writeUInt16LE(oacs, 256); ic[524] = fna; ic.writeUInt32LE(sanicap, 328);
    const p = planErase({ platform, osBuild: 26300, linuxControllerPath: '/dev/nvme0', identity: { result: 'match' }, sanitizeLog: { statusCode: state }, identifyController: decodeIdentifyController(ic), identifyNamespace: { ...decodeIdentifyNamespace(ins), writeProtected: true },
      tcg: { state: 'enabled-unlocked' }, device: { bus: 'nvme', path: platform === 'win32' ? '\\\\.\\PhysicalDrive3' : '/dev/nvme0n1', model: 'M', serial: 'S', size: 1e12, volumes: [] } });
    for (const m of p.methods) { rows++; for (const t of [m.label, m.scope, m.hardwareNotice, m.supportUnknown, ...m.blockers, ...m.warnings]) if (t) assert.ok(!saysFormat(t), `${m.method}: ${t}`); assert.doesNotMatch(m.label, /Format/); }
  }
  assert.ok(rows > 100);
});

test('no screen text takes a finished erase, zeros or an unchanged count as proof about the flash', () => {
  const files = ['app.js', 'assurance.js', 'encryption.js', 'erase-exec.js', 'erase-live-ui.js', 'erase-notes.js', 'erase-plan.js', 'erase-ui.js', 'format-options.js', 'index.html', 'media-scan.js', 'report.js', 'win-erase.js', 'win-format.js'];
  for (const f of files) assert.doesNotMatch(source(f), /flash (is )?empty|leave the flash|already blank|full proof|nothing was erased|proves the flash/i, f);
  const c = claimFromResult({ method: 'sanitize-block', result: { commandState: 'sent', sent: true, ok: true, sanitizeFinal: 1, verify: { passed: true, samples: 64, markersLeft: 0, signatures: [] } } });
  assert.equal(c.outcome, 'logical-verified'); assert.ok(c.missing.includes('state of the flash itself'));
});

test('live view: a read-back without positions says what was read', async () => {
  const p = await loadPanel('erase-live-ui.js'), at = (s) => new Date(s * 1000).toISOString();
  p.ctx.window.flashEraserLive.render({ id: 'R', method: 'ata-security-erase', state: 'passed', now: at(20), finishedAt: at(20), startedAt: at(0), result: { commandState: 'sent', verify: { markersLeft: 0, signatures: [], samples: 67, samplesOff: 0, dataSamples: 0, dataSurvived: 0 } }, live: { size: 1e9, route: ['check', 'erase', 'verify'], stages: ['check', 'erase', 'verify'].map((id, i) => ({ id, at: at(i + 1) })), readings: [] } });
  const text = textOf(p.q('#erase-live'));
  assert.match(text, /sampled blocks read: 67, not as expected: 0/);
  assert.doesNotMatch(text, /No read-back ran/);
});
