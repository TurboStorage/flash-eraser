// Live stage reports from the Windows erase scripts, and the view drawn from them. Fixtures only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { commandError, liveRecorder, parseChecks, parseLive, resultJson, runLive } from '../../src/windows/win-live.js';
import { loadPanel, textOf, findAll, flush } from '../kits/ui-fixture.js';

const line = (stage, s, data = null) => `@@${JSON.stringify({ stage, at: new Date(Date.UTC(2026, 0, 1, 0, 0, s)).toISOString(), data })}`;
const at = (s) => new Date(Date.UTC(2026, 0, 1, 0, 0, s)).toISOString();

test('stage lines are read, anything else is ignored, and the result is the JSON without them', () => {
  assert.equal(parseLive(line('erase', 5)).stage, 'erase');
  for (const bad of ['@@{', '@@{"stage":"other","at":"2026-01-01T00:00:00Z"}', '@@{"stage":"erase","at":"x"}', '{"ok":true}', null]) assert.equal(parseLive(bad), null);
  assert.deepEqual(resultJson(`${line('check', 0)}\r\n{"ok":true}\r\n${line('finish', 9)}\r\n`), { ok: true });
  assert.deepEqual(parseChecks('m:4096:1 s:8192:0 d:0:1 s:12288:2 s:1:3 junk x:1:1'), { m: [[4096, true]], s: [[8192, false], [12288, false, true]], d: [[0, true]] });
});

test('runLive passes each stage on as it arrives, also when a line comes in pieces; a failing listener changes nothing', async () => {
  const a = line('check', 0), code = `process.stdout.write(${JSON.stringify(a.slice(0, 9))}); setTimeout(() => process.stdout.write(${JSON.stringify(`${a.slice(9)}\n${line('lock', 1)}\n{"ok":true}`)}), 50)`;
  const seen = [], r = await runLive(promisify(execFile), process.execPath, ['-e', code], {}, (e) => { seen.push(e.stage); throw Error('listener'); });
  assert.deepEqual(seen, ['check', 'lock']); assert.deepEqual(r, { ok: true });
});

test('a stopped script is reported without its command line', async () => {
  const secret = 'function Long-Script { }';
  await assert.rejects(runLive(promisify(execFile), process.execPath, ['-e', `console.error('disk went away'); process.exit(3) // ${secret}`], {}), (e) => {
    assert.match(e.message, /stopped before it reported a result \(exit code 3\)\. disk went away/); assert.match(e.message, /may still be offline/); assert.ok(!e.message.includes(secret)); assert.equal(e.code, 3); return true;
  });
  assert.match(commandError(Object.assign(Error('Command failed: x'), { killed: true, signal: 'SIGTERM' })), /ended after its time limit/);
  assert.equal(commandError(Error('refused: other disk')), 'refused: other disk');
});

test('recorder: stages in order, one entry for a write with passes, 100% only when the drive reported completion', () => {
  const told = liveRecorder({});
  told.event({ stage: 'check', at: 'a', data: null }); told.event({ stage: 'check', at: 'b', data: { notice: 'where the files are' } });
  assert.deepEqual([told.live.notice, told.live.stages.length], ['where the files are', 1]);
  const r = liveRecorder({ size: 100 });
  for (const e of [['check', 0], ['write', 1, { pass: 1, passes: 2 }], ['write', 2, { pass: 2, passes: 2 }]]) r.event({ stage: e[0], at: at(e[1]), data: e[2] ?? null });
  assert.deepEqual(r.live.stages.map((s) => s.id), ['check', 'write']); assert.equal(r.live.pass.pass, 2);
  r.event({ stage: 'verify', at: at(3), data: { state: 3 } }); assert.equal(r.live.readings.length, 0, 'a failed sanitize is not 100%');
  r.event({ stage: 'verify', at: at(4), data: { state: 1 } }); assert.equal(r.live.readings.at(-1).percent, 100);
  r.event({ stage: 'checks', at: at(5), data: { list: 's:0:0', patternRequired: false } }); assert.equal(r.live.checks.patternRequired, false);
});

const job = (o) => ({ id: 'J', state: 'running', method: 'sanitize-block', label: 'Sanitize: block erase', drive: 'Fixture', startedAt: at(0), finishedAt: null, now: at(20), progress: null, ...o,
  live: { size: 512e9, stages: [], readings: [], checks: null, pass: null, temperatureC: null, readEveryMs: { short: 2000, slow: 120000, slowAfter: 120000 }, ...o.live } });
const stages = (...a) => a.map(([id, s]) => ({ id, at: at(s) }));

test('live view: sanitize shows the drive\'s own percentage and one dot per reading; without stages the plain bar stays', async () => {
  const p = await loadPanel('erase-live-ui.js'), root = p.q('#erase-live'), view = p.ctx.window.flashEraserLive;
  assert.equal(view.render({ ...job({ live: {} }), live: null }), false);
  assert.equal(view.render(job({ id: 'I', live: {} })), true); assert.match(textOf(root), /Getting ready/); assert.match(textOf(root), /Step 0 of 6/);
  const live = { stages: stages(['check', 1], ['lock', 2], ['mark', 3], ['erase', 4]), readings: [{ at: at(8), percent: 20 }, { at: at(18), percent: 70.4 }] };
  assert.equal(view.render(job({ live })), true);
  assert.match(textOf(root), /70%/); assert.match(textOf(root), /about \d+ s left/); assert.match(textOf(root), /Fixture/); assert.equal(findAll(root, (n) => n.tagName === 'CIRCLE').length, 2);
  view.render(job({ live: { ...live, readings: [] } })); assert.match(textOf(root), /Waiting for the first percentage/); assert.ok(!/\d% done/.test(textOf(root)));
  view.render(job({ method: 'win-format-user-data', live: { ...live, readings: [] } })); assert.match(textOf(root), /This route reports no percentage/);
});

test('live view: a route without a percentage still shows the temperature, when it was read, and the last report', async () => {
  const p = await loadPanel('erase-live-ui.js'), root = p.q('#erase-live'), view = p.ctx.window.flashEraserLive, clock = (s) => new Date(at(s)).toLocaleTimeString();
  const stats = () => findAll(root, (n) => n.tagName === 'DD').map((n) => n.textContent), live = { stages: stages(['check', 1], ['lock', 2], ['mark', 3], ['erase', 4]), temperatureC: 61.9, temperatureAt: at(3) };
  view.render(job({ method: 'win-format-user-data', now: at(6), live })); assert.deepEqual(stats().slice(2), ['62 °C', '', '2.0 s ago', '']);
  view.render(job({ method: 'win-format-user-data', now: at(30), live })); assert.deepEqual(stats().slice(2), ['62 °C', `at ${clock(3)}`, '26 s ago', '']);
  const done = { ...live, stages: [...live.stages, ...stages(['verify', 35], ['finish', 36])], temperatureC: 66, temperatureAt: at(39) };
  view.render(job({ method: 'win-format-user-data', state: 'passed', now: at(48), finishedAt: at(37), live: done })); assert.deepEqual(stats().slice(2), ['66 °C', `at ${clock(39)}`, clock(36), '']);
  view.render(job({ id: 'N', live: {} })); assert.deepEqual(stats().slice(2), ['—', '', '—', ''], 'nothing read yet');
});

test('live view: the read-back box agrees with the read-back step', async () => {
  const p = await loadPanel('erase-live-ui.js'), root = p.q('#erase-live'), view = p.ctx.window.flashEraserLive, upTo = stages(['check', 1], ['lock', 2], ['mark', 3], ['erase', 4]), back = [...upTo, ...stages(['verify', 16])], end = [...back, ...stages(['finish', 18])];
  const show = (o) => { view.render(job(o)); return textOf(root); };
  assert.match(show({ live: { stages: upTo } }), /Shown when the drive is read back/); assert.match(show({ live: { stages: back } }), /The drive is being read back/);
  const ran = show({ state: 'passed', finishedAt: at(20), live: { stages: end } }); assert.match(ran, /✔ Read back/); assert.match(ran, /The read-back ran, but gave no positions/); assert.doesNotMatch(ran, /No read-back ran/);
  const full = show({ state: 'passed', finishedAt: at(20), live: { stages: end, checks: { m: [[4096, true]], s: [[0, true]], d: [[8192, true]] } } }); assert.match(full, /✔ Read back/); assert.match(full, /✔ 1 of 1/); assert.doesNotMatch(full, /read-back ran/i);
  const none = show({ state: 'failed', finishedAt: at(9), live: { stages: [...upTo, ...stages(['finish', 8])] } }); assert.match(none, /– Read back not run/); assert.match(none, /No read-back ran/);
});

test('live view: a job that did not pass marks the step it stopped at; failed read-back blocks are counted', async () => {
  const p = await loadPanel('erase-live-ui.js'), root = p.q('#erase-live'), view = p.ctx.window.flashEraserLive;
  const checks = { m: [[4096, true], [8192, false]], s: [[0, false, true], [4096, true]], d: [], patternRequired: false, expect: 'zeros' };
  view.render(job({ state: 'failed', finishedAt: at(20), live: { stages: stages(['check', 1], ['lock', 2], ['mark', 3], ['erase', 4], ['verify', 16], ['finish', 18]), checks } }));
  assert.match(textOf(root), /✖ Read back/); assert.match(textOf(root), /✖ 1 of 2/); assert.match(textOf(root), /other bytes, allowed after a crypto erase/); assert.ok(!/Done/.test(textOf(root)));
  view.render(job({ id: 'K', state: 'unknown', method: 'overwrite', finishedAt: at(9), live: { stages: stages(['check', 1], ['lock', 2], ['write', 3]) } }));
  assert.match(textOf(root), /\? Write/); assert.match(textOf(root), /– Read back not run/);
  view.render(job({ id: 'L', state: 'failed', method: 'overwrite', finishedAt: at(9), result: { stopped: 'write', written: 256e9 }, live: { stages: stages(['check', 1], ['lock', 2], ['write', 3], ['finish', 8]) } }));
  assert.match(textOf(root), /Stopped/); assert.match(textOf(root), /■ Write/); assert.match(textOf(root), /256\.0 GB of 512\.0 GB written/);
});

test('live view: samples are called expected only where the pattern is known; other bytes are never ticked as right', async () => {
  const p = await loadPanel('erase-live-ui.js'), root = p.q('#erase-live'), view = p.ctx.window.flashEraserLive;
  const steps = stages(['check', 1], ['lock', 2], ['mark', 3], ['erase', 4], ['verify', 16], ['finish', 18]);
  const show = (checks) => { view.render(job({ id: `C${JSON.stringify(checks)}`, state: 'passed', finishedAt: at(20), live: { stages: steps, checks: { m: [], d: [], ...checks } } })); const svg = findAll(root, (n) => n.attrs?.['aria-label'] || n.attributes?.['aria-label']); return `${textOf(root)} ${svg.map((n) => n.attrs?.['aria-label'] ?? n.attributes?.['aria-label']).join(' ')}`; };
  const other = show({ s: [[0, false, true], [4096, false, true]], patternRequired: false, expect: 'zeros' });
  assert.match(other, /(?<!✔ )0 of 2/); assert.match(other, /other bytes, allowed after a crypto erase/); assert.doesNotMatch(other, /not as it should be|read as expected/);
  const any = show({ s: [[0, true]], expect: 'any' });
  assert.match(any, /only searched for the test block/); assert.doesNotMatch(any, /read as expected/);
  const bad = show({ s: [[0, false], [4096, false, true]], patternRequired: false, expect: 'zeros' });
  assert.match(bad, /✖ 0 of 2/); assert.match(bad, /not as it should be/);
});

test('live view: overwrite map counts written and read-back bytes across passes', async () => {
  const p = await loadPanel('erase-live-ui.js'), root = p.q('#erase-live'), view = p.ctx.window.flashEraserLive, cells = (c) => findAll(root, (n) => n.className === c).length;
  const live = (pass, ...more) => ({ size: 320e6, stages: stages(['check', 1], ['lock', 2], ['write', 3], ...more), pass: { pass, passes: 2 } });
  view.render(job({ method: 'overwrite', progress: { phase: 'write', pass: 1, passes: 2, written: 160e6, size: 320e6 }, live: live(1) }));
  assert.equal(cells('c1'), 160); assert.match(textOf(root), /25%/); assert.match(textOf(root), /pass 1 of 2/);
  view.render(job({ method: 'overwrite', now: at(30), progress: { phase: 'write', pass: 1, passes: 2, written: 320e6, size: 320e6 }, live: live(2) })); assert.equal(cells('c1'), 0, 'a new pass starts from an empty map');
  view.render(job({ method: 'overwrite', now: at(40), progress: { phase: 'verify', verified: 32e6, of: 320e6 }, live: live(2, ['verify', 35]) })); assert.equal(cells('c2'), 32); assert.equal(cells('c1'), 288);
});

test('erase panel: a page opened while a job runs picks it up; a lost answer is said, not hidden', async () => {
  let fail = false; const running = job({ id: 'J9', live: { stages: stages(['check', 1]) } });
  const p = await loadPanel('erase-ui.js', { globals: {}, fetch: (url) => (url === '/api/erase/mode' ? { body: { enabled: true, guided: [] } } : url === '/api/erase/jobs' ? { body: { jobs: [{ id: 'OLD', state: 'running', note: 'other process' }, { id: 'J9', state: 'running' }] } }
    : url.startsWith('/api/erase/job?') ? (fail ? { status: 500, body: {} } : { body: running }) : { body: {} }) });
  await flush();
  assert.ok(p.calls.some((c) => c.url === '/api/erase/job?id=J9')); assert.ok(!p.calls.some((c) => c.url === '/api/erase/job?id=OLD')); assert.equal(p.q('#erase-section').hidden, false);
  fail = true; await p.intervals.at(-1).fn(); assert.match(p.q('#erase-status').textContent, /No answer from Flash Eraser.*do not unplug the drive/);
  fail = false; await p.intervals.at(-1).fn(); assert.match(p.q('#erase-status').textContent, /Running/);
});

test('erase panel: Stop takes two clicks, posts once, and is absent for an erase that runs inside the drive', async () => {
  let running = { ...job({ id: 'J9', method: 'overwrite', live: { stages: stages(['check', 1], ['write', 2]) } }), canStop: true, stopping: false };
  const p = await loadPanel('erase-ui.js', { session: 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12', fetch: (url) => (url === '/api/erase/mode' ? { body: { enabled: true, guided: [] } } : url === '/api/erase/jobs' ? { body: { jobs: [{ id: 'J9', state: 'running' }] } } : url.startsWith('/api/erase/stop') ? { body: { stopping: true } } : url.startsWith('/api/erase/job?') ? { body: running } : { body: {} }) });
  await flush(); const posts = () => p.calls.filter((c) => c.url.startsWith('/api/erase/stop'));
  assert.equal(p.q('#erase-stop-row').hidden, false); assert.equal(p.q('#erase-stop').hidden, false);
  p.q('#erase-stop').click(); await flush(); assert.equal(posts().length, 0, 'the first click only asks');
  p.q('#erase-stop').click(); await flush(); assert.equal(posts().length, 1); assert.equal(posts()[0].opts.method, 'POST'); assert.equal(posts()[0].url, '/api/erase/stop?id=J9'); assert.equal(posts()[0].opts.headers['X-Flash-Eraser-Session'], 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12');
  running = { ...running, stopping: true }; await p.intervals.at(-1).fn(); assert.equal(p.q('#erase-stop').disabled, true); assert.match(p.q('#erase-stop-note').textContent, /Stopping/);
  running = { ...job({ id: 'J9', live: { stages: stages(['erase', 2]) } }), canStop: false, stopping: false }; await p.intervals.at(-1).fn();
  assert.equal(p.q('#erase-stop').hidden, true); assert.match(p.q('#erase-stop-note').textContent, /cannot be stopped\. Do not unplug/);
});

test('live view: a job that sends its own route (Linux) shows those steps only', async () => {
  const p = await loadPanel('erase-live-ui.js'), root = p.q('#erase-live'), view = p.ctx.window.flashEraserLive;
  view.render(job({ live: { route: ['check', 'mark', 'erase', 'verify'], stages: stages(['check', 1], ['mark', 2], ['erase', 3]), readEveryMs: null } }));
  assert.match(textOf(root), /Step 3 of 4/); assert.doesNotMatch(textOf(root), /Lock|Finish|offline/);
});

test('live view: a recovery job that ended well shows no step as failed', async () => {
  const p = await loadPanel('erase-live-ui.js'), root = p.q('#erase-live'), view = p.ctx.window.flashEraserLive;
  view.render(job({ id: 'R', method: 'ata-unlock-disable', state: 'done', finishedAt: at(5), result: { ok: false }, live: { route: ['check', 'lock', 'mark', 'password', 'erase', 'verify', 'finish'], stages: stages(['check', 1], ['lock', 2], ['password', 3], ['finish', 4]) } }));
  assert.match(textOf(root), /\u2714 Password/); assert.doesNotMatch(textOf(root), /\u2716/); assert.match(textOf(root), /Done/);
});
