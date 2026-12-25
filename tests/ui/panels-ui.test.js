// The browser panels (erase-ui, monitor-ui, tools-ui, scan-ui) run in node:vm on a fake DOM
// (ui-fixture.js): what they show, what they enable, and what they send to the local server.
import test from 'node:test';
import assert from 'node:assert/strict';
import { loadPanel, textOf, findAll, flush } from '../kits/ui-fixture.js';
import { readFile } from 'node:fs/promises';

const CODE = 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12';
const drive = { id: 'disk-1', model: 'Test SSD 2TB', serial: 'SER1', path: '\\\\.\\PhysicalDrive1', bus: 'NVMe', size: 2e12, volumes: [{ mountpoints: ['\\\\?\\Volume{1}\\', 'G:\\'] }] };
const std = (id, name, passes, sequence) => ({ id, name, origin: 'test origin', passes, sequence, note: null, estimatedHours: passes });
const plan = () => ({ recommended: 'overwrite', methods: [
  { method: 'sanitize-block', label: 'Sanitize block erase', assurance: 'purge', available: false, blockers: ['The drive reports no Sanitize.'], warnings: [] },
  { method: 'overwrite', label: 'Overwrite (verified)', assurance: 'clear', available: true, blockers: [], warnings: [],
    standards: { default: 'nist-800-88-clear', list: [std('nist-800-88-clear', 'NIST Clear', 1, ['random']), std('dod-5220-22-m', 'DoD 3-pass', 3, ['0x00', '0xFF', 'random']), std('bsi-vsitr', 'BSI VSITR', 7, ['0x00', '0xFF', '0x00', '0xFF', '0x00', '0xFF', '0xAA'])] } },
  { method: 'tcg-psid-revert', label: 'TCG PSID revert', assurance: 'purge', available: true, blockers: [], warnings: ['Needs the PSID from the label.'] },
] });
const caps = () => ({ identifyController: { model: 'Test SSD 2TB', serial: 'SER1', sanicap: { raw: 0 } }, erasePlan: plan() });
const radio = (p, method) => findAll(p.q('#erase-routes'), (n) => n.tagName === 'INPUT' && n.value === method)[0];

test('erase panel, erase off: routes shown as a dry run, blocked routes explained, nothing can start', async () => {
  const p = await loadPanel('erase-ui.js', { globals: { selected: drive, selectedCapabilities: caps() }, fetch: (url) => (url === '/api/erase/mode' ? { body: { enabled: false, guided: ['overwrite', 'tcg-psid-revert'] } } : { body: { jobs: [] } }) });
  p.fire('fe:plan');
  assert.match(p.q('#erase-mode').textContent, /Erase is off/);
  const text = textOf(p.q('#erase-routes'));
  assert.match(text, /Recommended: Overwrite/); assert.match(text, /✖ The drive reports no Sanitize/); assert.match(text, /erase is off in this session/);
  assert.equal(radio(p, 'overwrite').disabled, true); assert.equal(p.q('#erase-go').disabled, true); assert.equal(p.q('#erase-lock').hidden, true); assert.equal(p.q('#erase-word').disabled, true); assert.equal(p.q('#erase-slide').disabled, true);
  p.fire('fe:choose', 'tcg-psid-revert'); assert.match(p.q('#erase-status').textContent, /Erase is off in this session/);
});

test('erase panel groups hardware-tested routes and shows untested notices even when blocked', async () => {
  const p = caps();
  p.erasePlan.methods[0].hardwareTested = false; p.erasePlan.methods[0].hardwareNotice = 'Never run on hardware yet.';
  p.erasePlan.methods.push({ method: 'win-format-user-data', label: 'NVMe secure erase', assurance: 'purge', available: true, blockers: [], warnings: [], hardwareTested: true });
  const panel = await loadPanel('erase-ui.js', { globals: { selected: drive, selectedCapabilities: p }, fetch: () => ({ body: { enabled: false, guided: [] } }) });
  panel.fire('fe:plan');
  const groups = findAll(panel.q('#erase-routes'), (n) => n.tagName === 'SECTION');
  assert.equal(groups.length, 2); assert.match(textOf(groups[0]), /Tested on hardware.*NVMe secure erase/s);
  assert.match(textOf(groups[1]), /Experimental: not yet proven on a real drive.*Sanitize block erase.*Never run on hardware yet/s);
});

test('a drive listed with "NVMe " in front of its name is shown without it on the page and in the confirmation, and compared as listed', async () => {
  const listed = { ...drive, model: 'NVMe Test SSD 2TB', shownModel: 'Test SSD 2TB' }, c = { ...caps(), identifyController: { serial: 'SER1', sanicap: { raw: 0 } } };
  const p = await loadPanel('erase-ui.js', { globals: { selected: listed, selectedCapabilities: c }, session: CODE, fetch: (url, o) => (url === '/api/erase/mode' ? { body: { enabled: true, guided: ['overwrite'] } } : url === '/api/erase' && o.method === 'POST' ? { body: { jobId: 'J1' } } : { body: { jobs: [] } }) });
  p.fire('fe:plan'); await flush();
  assert.equal(p.q('#erase-title').textContent, 'Test SSD 2TB');
  const r = radio(p, 'overwrite'); r.checked = true; r.dispatchEvent({ type: 'change' });
  assert.equal(p.q('#erase-go').textContent, 'Erase Disk 1: Test SSD 2TB, serial SER1');
  assert.match(textOf(p.q('#erase-drive')), /^Disk 1 Test SSD 2TB Serial/);
  p.steps('erase'); p.q('#erase-go').click(); await flush();
  assert.equal(p.calls.find((x) => x.url === '/api/erase').body.expected.model, 'NVMe Test SSD 2TB');
});

test('erase panel, erase on: the word, then the slide, enable the button that names the drive; the job carries the chosen standard; progress and certificate', async () => {
  let job = { state: 'running', label: 'Overwrite (verified)', startedAt: new Date().toISOString(), progress: { phase: 'write', pass: 2, passes: 3, written: 50, size: 100 } };
  const p = await loadPanel('erase-ui.js', { globals: { selected: drive, selectedCapabilities: caps() }, session: CODE, fetch: (url, o) => {
    if (url === '/api/erase/mode') return { body: { enabled: true, guided: ['overwrite', 'tcg-psid-revert'] } };
    if (url === '/api/erase' && o.method === 'POST') return { body: { jobId: 'J1' } };
    if (url.startsWith('/api/erase/job?')) return { body: job };
    if (url.startsWith('/api/erase/certificate?id=J1&format=json')) return { body: { schema: 2, claim: { banner: 'Logical erase verified (sampled)', tone: 'ok' } } };
    return { body: { jobs: [{ startedAt: 't0', label: 'Overwrite (verified)', device: { model: 'SSD1', serial: 'SER1' }, state: 'passed' }] } };
  } });
  p.fire('fe:plan');
  const r = radio(p, 'overwrite'); assert.equal(r.disabled, false); r.dispatchEvent({ type: 'change' });
  const [sel, rb] = findAll(p.q('#erase-routes'), (n) => n.tagName === 'SELECT');
  assert.deepEqual(rb.options.map((o) => o.value), ['sample', 'full', 'capacity']);
  rb.value = 'capacity'; rb.dispatchEvent({ type: 'change' });
  sel.value = 'bsi-vsitr'; sel.dispatchEvent({ type: 'change' });
  const rb2 = findAll(p.q('#erase-routes'), (n) => n.tagName === 'SELECT')[1];
  assert.deepEqual(rb2.options.map((o) => o.value), ['sample', 'full'], 'no capacity check when the last pass is a pattern'); assert.equal(rb2.value, 'sample');
  assert.match(textOf(p.q('#erase-routes')), /needs a standard that ends with a random pass/);
  sel.value = 'dod-5220-22-m'; sel.dispatchEvent({ type: 'change' });
  rb2.value = 'capacity'; rb2.dispatchEvent({ type: 'change' });
  assert.match(textOf(p.q('#erase-routes')), /Passes: 0x00, 0xFF, random; the last pass is read back\. 3 full drive writes of wear/);
  const go = p.q('#erase-go');
  assert.equal(p.q('#erase-lock').hidden, false); assert.equal(go.textContent, 'Erase Disk 1: Test SSD 2TB, serial SER1');
  assert.equal(textOf(p.q('#erase-drive')), 'Disk 1 Test SSD 2TB Serial SER1 Size 2.00 TB Letters G:');
  assert.match(p.q('#erase-destroys').textContent, /DESTROYS ALL DATA on Disk 1 \(Test SSD 2TB, serial SER1\) with Overwrite/);
  assert.equal(p.q('#erase-slide').disabled, true, 'the slide waits for the word'); assert.equal(p.q('#erase-steps').textContent, 'Type ERASE to start.');
  for (const word of ['erase', ' ERASE', 'ERASE ', 'Test SSD 2TB SER1', '']) { p.steps('erase', { word }); assert.equal(go.disabled, true, `"${word}" must not enable the button`); }
  p.steps('erase', { slide: 99 }); assert.equal(go.disabled, true, 'not at the end'); assert.equal(p.q('#erase-steps').textContent, 'Slide to the end to continue.');
  const again = { steps: () => { p.steps('erase'); assert.equal(go.disabled, false); assert.equal(p.q('#erase-steps').textContent, 'Both steps done. Press the button to continue.'); }, cleared: (why) => { assert.equal(go.disabled, true, why); assert.equal(p.q('#erase-word').value, '', why); assert.equal(p.q('#erase-slide').value, '0', why); } };
  again.steps(); p.q('#erase-word').value = 'ERAS'; p.on('#erase-word', 'input'); p.q('#erase-word').value = 'ERASE'; p.on('#erase-word', 'input'); assert.equal(go.disabled, true, 'a changed word sends the slide back');
  again.steps(); r.dispatchEvent({ type: 'change' }); again.cleared('another method');
  again.steps(); sel.dispatchEvent({ type: 'change' }); again.cleared('another standard');
  rb2.value = 'capacity'; rb2.dispatchEvent({ type: 'change' }); again.steps(); rb2.dispatchEvent({ type: 'change' }); again.cleared('another read-back');
  again.steps(); p.fire('fe:plan'); again.cleared('the drive was read again');
  again.steps(); p.fire('fe:refresh'); again.cleared('the device list was refreshed');
  again.steps(); p.ctx.selected = { ...drive, id: 'disk-2', serial: 'SER2' }; p.fire('fe:select'); again.cleared('another drive'); p.ctx.selected = drive;
  radio(p, 'overwrite').dispatchEvent({ type: 'change' }); again.steps();
  p.q('#erase-go').click(); await flush();
  const post = p.calls.find((c) => c.url === '/api/erase');
  assert.deepEqual({ ...post.body }, { snapshot: 'snap-1', device: 'disk-1', method: 'overwrite', confirm: 'ERASE', expected: post.body.expected, standard: 'dod-5220-22-m', verify: 'capacity' });
  assert.deepEqual({ ...post.body.expected }, { model: drive.model, serial: 'SER1', uniqueId: null, identifySerial: 'SER1', size: 2e12, path: drive.path });
  assert.equal(post.opts.headers['X-Flash-Eraser-Session'], 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12'); assert.equal(post.opts.headers['X-Flash-Eraser-Request'], 'erase');
  assert.match(p.q('#erase-status').textContent, /Running: Overwrite \(verified\) · write pass 2 of 3 50%/);
  assert.equal(p.q('#erase-go').disabled, true, 'no second start while a job runs'); assert.equal(p.q('#erase-word').value, '');
  job = { state: 'passed', certificateReady: true, result: { result: 'overwrite complete' }, startedAt: job.startedAt, finishedAt: new Date().toISOString() };
  await p.intervals.at(-1).fn(); await flush();
  assert.equal(p.q('#erase-status').textContent, '✔ Logical erase verified (sampled) · overwrite complete', 'the banner is the certificate claim, not panel wording');
  assert.equal(p.q('#erase-cert-html').hidden, false); assert.equal(p.q('#erase-cert-html').dataset.job, 'J1'); assert.equal(p.q('#erase-progress').hidden, true);
  assert.match(textOf(p.q('#erase-history-list')), /Overwrite \(verified\) · SSD1 SER1 · passed/);
});

test('erase panel: a support question not answered shows "not known" beside real blockers; no claim without a certificate', async () => {
  const c = caps();
  c.erasePlan.methods.push({ method: 'tcg-revert-msid', label: 'TCG MSID revert', assurance: 'purge', available: false, deviceSupport: null, supportUnknown: 'Locking SP state not known', blockers: ['Erase is off.'], warnings: [] });
  c.erasePlan.methods.push({ method: 'tcg-psid-revert', label: 'TCG PSID only unknown', assurance: 'purge', available: false, deviceSupport: null, supportUnknown: 'Pyrite active data removal mechanism not known', blockers: [], warnings: [] });
  let job = { state: 'running', label: 'Overwrite (verified)' };
  const p = await loadPanel('erase-ui.js', { globals: { selected: drive, selectedCapabilities: c }, fetch: (url, o) => {
    if (url === '/api/erase/mode') return { body: { enabled: true, guided: ['overwrite'] } };
    if (url === '/api/erase' && o.method === 'POST') return { body: { jobId: 'J2' } };
    if (url.startsWith('/api/erase/job?')) return { body: job };
    if (url.startsWith('/api/erase/certificate?')) return { status: 404, body: {} };
    return { body: { jobs: [] } };
  } });
  p.fire('fe:plan');
  const text = textOf(p.q('#erase-routes'));
  assert.match(text, /✖ Erase is off\. \? Not known yet: Locking SP state not known/);
  assert.match(text, /\? Not known yet: Pyrite active data removal mechanism not known/);
  assert.ok(!/✖ Pyrite active/.test(text), 'unknown is not printed as a blocker');
  radio(p, 'overwrite').dispatchEvent({ type: 'change' });
  p.steps('erase'); p.q('#erase-go').click(); await flush();
  job = { state: 'passed', certificateReady: true, result: { result: 'done' } };
  await p.intervals.at(-1).fn(); await flush();
  assert.equal(p.q('#erase-status').textContent, 'Finished (passed): done', 'no certificate claim: neutral text, no "verified"');
});

test('erase panel: what the job says about its saved files is shown while it runs and with the result', async () => {
  let job = { state: 'running', label: 'TCG PSID revert', live: { stages: null, notice: 'The job files are kept in /var/lib/flash-eraser.' } };
  const c = caps();
  const p = await loadPanel('erase-ui.js', { globals: { selected: drive, selectedCapabilities: c }, fetch: (url, o) => {
    if (url === '/api/erase/mode') return { body: { enabled: true, guided: ['overwrite'] } };
    if (url === '/api/erase' && o.method === 'POST') return { body: { jobId: 'J3' } };
    if (url.startsWith('/api/erase/job?')) return { body: job };
    return { body: { jobs: [] } };
  } });
  p.fire('fe:plan');
  radio(p, 'overwrite').dispatchEvent({ type: 'change' });
  p.steps('erase'); p.q('#erase-go').click(); await flush();
  assert.match(p.q('#erase-status').textContent, /Running: .* · The job files are kept in \/var\/lib\/flash-eraser\./);
  job = { ...job, state: 'passed', result: { result: 'done' } };
  await p.intervals.at(-1).fn(); await flush();
  assert.equal(p.q('#erase-status').textContent, 'Finished (passed): done · The job files are kept in /var/lib/flash-eraser.');
});

test('erase panel: PSID revert needs a well-formed PSID before Start', async () => {
  const p = await loadPanel('erase-ui.js', { globals: { selected: drive, selectedCapabilities: caps() }, fetch: (url) => (url === '/api/erase/mode' ? { body: { enabled: true, guided: ['tcg-psid-revert'] } } : { body: { jobs: [] } }) });
  p.fire('fe:choose', 'tcg-psid-revert');
  assert.equal(p.q('#erase-psid-row').hidden, false); assert.match(textOf(p.q('#erase-routes')), /Needs the PSID from the label/);
  p.steps('erase'); p.q('#erase-psid').value = 'short'; p.on('#erase-psid', 'input'); assert.equal(p.q('#erase-go').disabled, true);
  p.q('#erase-psid').value = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ012345'; p.on('#erase-psid', 'input'); assert.equal(p.q('#erase-go').disabled, false);
  p.fire('fe:select'); assert.equal(p.q('#erase-word').value, ''); assert.equal(p.q('#erase-psid-row').hidden, true);
});

test('monitor panel: samples give tiles, limits, throttle time, table and CSV; the stream is parsed across chunk boundaries', async () => {
  const lines = ['{"kind":"start","tempSource":"SMART","speedSource":"PhysicalDisk","warningC":70,"criticalC":80}\n{"kind":"sam', 'ple","t":1000,"temperatureC":65,"writeBps":1000000000,"readBps":0,"throttle1Seconds":0,"throttle2Seconds":0}\n',
    '{"kind":"sample","t":3000,"temperatureC":72,"writeBps":3000000000,"readBps":5000000,"throttle1Seconds":2,"throttle2Seconds":1}\n'];
  const p = await loadPanel('monitor-ui.js', { globals: { selected: drive }, fetch: () => ({ stream: lines }) });
  const m = p.ctx.flashEraserMonitor;
  p.q('#monitor-interval').value = '1'; p.q('#monitor-start').click(); await flush();
  assert.equal(p.calls[0].url, '/api/monitor?device=disk-1&snapshot=snap-1&interval=1');
  assert.equal(m.samples().length, 2); assert.equal(m.meta().warningC, 70); assert.match(p.q('#monitor-status').textContent, /Stopped\. 2 samples/);
  const s = m.stats(); assert.equal(s.tempPeak, 72); assert.equal(s.throttleSec, 3); assert.equal(s.written, 3e9 * 2); assert.equal(s.writePeak, 3000);
  const tiles = textOf(p.q('#monitor-tiles'));
  assert.match(tiles, /72 °C/); assert.match(tiles, /⚠ Above warning/); assert.match(tiles, /▲ Throttled/); assert.match(tiles, /6\.0 GB/);
  assert.equal(p.q('#monitor-throttle-key').hidden, false, 'the throttle band is drawn'); assert.equal(p.q('#monitor-table tbody').children.length, 2);
  assert.equal(p.q('#monitor-start').disabled, false); assert.equal(p.q('#monitor-export').disabled, false);
  p.q('#monitor-export').click(); const csv = p.blobs.at(-1).text.split('\n');
  assert.match(csv[0], /^time_iso,temperature_c,write_mb_s/); assert.equal(csv.length, 3); assert.match(csv[2], /,72,3000\.0,5\.0,/);
  m.handle({ kind: 'sample', t: 4000, temperatureC: 81, writeBps: 0 }); assert.match(textOf(p.q('#monitor-tiles')), /⛔ At or above critical/);
  const bad = await loadPanel('monitor-ui.js', { globals: { selected: drive }, fetch: () => ({ status: 409, body: { error: 'snapshot expired' } }) });
  bad.q('#monitor-start').click(); await flush(); assert.match(bad.q('#monitor-status').textContent, /Monitor unavailable: snapshot expired/);
});

test('tools panel: state lines, PSID shortcut, drive control gating, holders and prepare requests, administrator read', async () => {
  const c = { ...caps(), identifyController: { model: 'Test SSD 2TB', serial: 'IDSER1', sanicap: { raw: 0 } }, trim: { state: 'active-working', summary: 'TRIM reaches the drive', facts: ['DisableDeleteNotify = 0'] },
    encryption: { encrypted: false, items: [{ layer: 'BitLocker', summary: 'off' }], notes: [] }, logs: {} };
  c.erasePlan.methods[2] = { ...c.erasePlan.methods[2], available: false, blockers: ['Block SID is set.'] };
  const opts = { platform: 'win32', actionsEnabled: true, filesystems: { ntfs: { note: 'Windows file system', maxLabel: 32, units: [0, 4096], compression: true }, exfat: { note: 'cross-platform', maxLabel: 15, units: [0] } }, styles: { GPT: 'modern', MBR: 'old' }, help: { unit: 'Unit help.', full: '', retrim: '', compression: '' } };
  const p = await loadPanel('tools-ui.js', { globals: { selected: drive, selectedCapabilities: c }, session: CODE, fetch: (url, o) => {
    if (url === '/api/drive/options') return { body: opts };
    if (url.startsWith('/api/drive/holders')) return { body: { ok: true, holders: [], steps: [] } };
    if (url === '/api/drive/action') return { body: { ok: true, steps: ['locked 1 volume', 'formatted'], letter: 'F', sizeBytes: 2e12 } };
    if (url.startsWith('/api/elevated')) return { body: { erasePlan: plan(), elevated: { reliability: { temperature: 40, powerOnHours: 12, wear: 1 } } } };
    return { body: {} };
  } });
  await flush(); p.fire('fe:plan');
  const state = textOf(p.q('#tools-state'));
  assert.match(state, /TRIM ✔ TRIM reaches the drive/); assert.match(state, /Not encrypted/); assert.match(state, /drive has no Sanitize/);
  assert.equal(p.q('#tool-psid').disabled, false); assert.match(p.q('#tool-psid').title, /Not available: Block SID is set/);
  assert.deepEqual(p.q('#dt-fs').options.map((o) => o.value), ['ntfs', 'exfat']); assert.equal(p.q('#dt-label').maxLength, 32);
  assert.match(p.q('#dt-explain').textContent, /ntfs: Windows file system Unit help/);
  assert.equal(p.q('#dt-eject').disabled, true, 'eject is for USB drives only'); assert.equal(p.q('#dt-go').disabled, true);
  assert.equal(p.q('#dt-lock').hidden, false); assert.match(textOf(p.q('#dt-drive')), /Serial IDSER1/, 'the serial the drive answers with, as in the erase panel');
  p.steps('dt', { slide: 50 }); assert.equal(p.q('#dt-go').disabled, true); p.steps('dt'); assert.equal(p.q('#dt-go').disabled, false);
  p.q('#dt-holders').click(); await flush();
  assert.match(textOf(p.q('#dt-result')), /What is using it ✔ done .*no program found running from it/);
  p.q('#dt-fs').value = 'exfat'; p.on('#dt-fs', 'change'); assert.equal(p.q('#dt-go').disabled, true, 'another option clears the steps'); p.q('#dt-label').value = 'DATA'; p.steps('dt');
  assert.equal(p.q('#dt-go').textContent, 'Format Disk 1 as exfat: Test SSD 2TB, serial IDSER1'); p.q('#dt-go').click(); await flush();
  const post = p.calls.find((x) => x.url === '/api/drive/action');
  assert.equal(post.body.action, 'prepare'); assert.equal(post.body.confirm, 'ERASE'); assert.equal(post.body.expected.serial, 'SER1'); assert.equal(post.body.expected.identifySerial, 'IDSER1'); assert.equal(post.body.opts.fs, 'exfat'); assert.equal(post.body.opts.label, 'DATA');
  assert.equal(post.opts.headers['X-Flash-Eraser-Session'], 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12');
  assert.match(textOf(p.q('#dt-result')), /Ready drive F: · 2000\.0 GB/); assert.equal(p.q('#dt-word').value, '');
  let planEvents = 0; p.document.addEventListener('fe:plan', () => planEvents++);
  p.q('#tool-elevated').click(); await flush();
  assert.match(p.q('#tools-status').textContent, /Administrator read done/); assert.equal(planEvents, 1); assert.match(textOf(p.q('#tools-state')), /Windows reliability counters temperature 40/);
  let chosen = null; p.document.addEventListener('fe:choose', (e) => { chosen = e.detail; }); p.q('#tool-psid').click(); assert.equal(chosen, 'tcg-psid-revert');
  const look = () => { p.on('#dt-word', 'input'); return p.q('#dt-lock').hidden; };
  p.ctx.selectedCapabilities = null; assert.equal(look(), true, 'NVMe: no steps before the drive has given its serial'); assert.match(p.q('#dt-pick').textContent, /Read the drive data first/); assert.equal(p.q('#dt-go').disabled, true);
  p.ctx.selected = { ...drive, bus: 'USB' }; assert.equal(look(), false); assert.match(textOf(p.q('#dt-drive')), /Serial SER1/, 'other buses use the listed serial');
  p.ctx.selected = { ...drive, bus: 'USB', serial: null }; assert.equal(look(), true); assert.match(p.q('#dt-pick').textContent, /no serial/);
  p.ctx.selected = { ...drive, system: true }; assert.equal(look(), true); assert.equal(p.q('#dt-go').disabled, true); assert.equal(p.q('#dt-prepare').hidden, true, 'no prepare on a system disk');
});

test('scan panel: modes set options, the request carries them, live data fills tiles and map, compare outlines changed regions', async () => {
  const modes = [{ id: 'fingerprint', name: 'Full read + fingerprint', threads: 8, samples: 0, hash: true, reread: false, expect: 'none', summary: 's', pros: ['p'], cons: ['c'] },
    { id: 'verify', name: 'Erase verification', threads: 8, samples: 0, hash: false, reread: false, expect: 'zeros', summary: 's', pros: [], cons: [] }];
  const G = 2 ** 30, live = (verified) => ({ verified, of: 2 * G, bad: 0, mismatch: 3, mbps: 4000, zero: 10, ff: 0, data: 30, buckets: [90, 9, 1, 0, 0, 0], lat: [10, 20, -1, -1], cbad: [0, 0, 0, 0], cmm: [0, 3, 0, 0], ct: [1, 4, 0, 0], tp: [[0, 3900], [G, 4100]] });
  let scan = { state: 'running', expect: 'zeros', startedAt: new Date().toISOString(), offset: 0, live: live(G) };
  const p = await loadPanel('scan-ui.js', { globals: { selected: drive }, fetch: (url, o) => {
    if (url === '/api/scan/modes') return { body: { modes } };
    if (url === '/api/scan' && o.method === 'POST') return { body: { id: 'S1', waitingFor: 'uac' } };
    if (url.startsWith('/api/scan?')) return { body: scan };
    return { body: {} };
  } });
  assert.equal(p.q('#scan-hash').checked, true); assert.equal(p.q('#scan-threads').value, '8'); assert.match(textOf(p.q('#scan-modes')), /Full read \+ fingerprint s ✔ p ✖ c/);
  const verifyRadio = findAll(p.q('#scan-modes'), (n) => n.tagName === 'INPUT' && n.value === 'verify')[0]; verifyRadio.dispatchEvent({ type: 'change' });
  assert.equal(p.q('#scan-expect').value, 'zeros'); assert.equal(p.q('#scan-hash').checked, false);
  p.q('#scan-expect').value = 'seed'; p.on('#scan-expect', 'change'); assert.equal(p.q('#scan-seed').hidden, false); assert.equal(p.q('#scan-pattern').hidden, true);
  p.q('#scan-seed').value = '12345'; p.q('#scan-chunk').value = '4';
  p.q('#scan-start').click(); await flush();
  const post = p.calls.find((c) => c.url === '/api/scan' && c.opts.method === 'POST').body;
  assert.equal(post.mode, 'verify'); assert.equal(post.expect, 'seed'); assert.equal(post.seed, '12345'); assert.equal(post.threads, 8); assert.equal(post.chunkMiB, 4);
  assert.equal(p.q('#scan-viz').hidden, false); assert.match(p.q('#scan-status').textContent, /Scanning: 50%/);
  const tiles = textOf(p.q('#scan-tiles'));
  assert.match(tiles, /1\.1 GB/); assert.match(tiles, /Content check 3 .*⚠ mismatches/); assert.match(tiles, /Unreadable sectors 0 ✔ none/); assert.match(tiles, /monitor unavailable/);
  assert.equal(p.q('#scan-map')._geom.n, 4); assert.match(textOf(p.q('#scan-hist')), /90 · 90\.0%/); assert.match(textOf(p.q('#scan-content')), /Data 75\.0%.*All zeros 25\.0%/);
  assert.equal(p.q('#scan-stop').disabled, false); assert.equal(p.q('#scan-report').disabled, true);
  scan = { ...scan, state: 'done', finishedAt: new Date().toISOString(), live: live(2 * G), result: { result: 'content check failed: 3 block(s)' }, regionHashes: ['aa', 'bb'], firstMismatches: [G + 4096] };
  await p.intervals.at(-1).fn(); await flush();
  assert.match(p.q('#scan-status').textContent, /content check failed/); assert.equal(p.q('#scan-report').disabled, false); assert.equal(p.q('#scan-stop').disabled, true);
  assert.match(textOf(p.q('#scan-lists')), /⚠ First content mismatches byte offset/);
  const file = (obj) => ({ _text: JSON.stringify(obj), text: async () => JSON.stringify(obj) });
  p.on('#scan-compare', 'change', { target: { files: [file({ finishedAt: 'yesterday', raw: { RegionHashes: ['aa', 'cc'], offset: 0 } })] } }); await flush();
  assert.match(p.q('#scan-compare-note').textContent, /1 of 2 regions changed since the saved scan \(yesterday\)/); assert.match(textOf(p.q('#scan-legend')), /changed since the saved scan/);
  p.on('#scan-compare', 'change', { target: { files: [file({ raw: { RegionHashes: ['aa'], offset: 0 } })] } }); await flush();
  assert.match(p.q('#scan-compare-note').textContent, /different span/);
  p.on('#scan-compare', 'change', { target: { files: [file({ finishedAt: 'x', raw: { RegionHashes: ['aa', 'bb'], offset: 0 } })] } }); await flush();
  assert.match(p.q('#scan-compare-note').textContent, /✔ Identical to the saved scan/);
});

const stResults = [
  { code: 'short', result: 'completed without error', powerOnHours: '12345', failingLba: null },
  { code: 'extended', result: 'failed segments', powerOnHours: '9999', failingLba: '123456789012345678', segment: 2 },
  { code: 'short', result: 'aborted by a Device Self-test command', powerOnHours: '12000', failingLba: null },
  { code: 'short', result: 'completed without error', powerOnHours: '11000', failingLba: null },
  { code: 'short', result: 'completed without error', powerOnHours: '10000', failingLba: null },
  { code: 'short', result: 'completed without error', powerOnHours: '100', failingLba: null },
];
const stStatus = (current, pct, extra = {}) => ({ platform: 'win32', log: { current, currentPercent: pct, results: stResults }, extendedMinutes: 12345,
  readiness: current === 'none' ? { canStart: true, reasons: [] } : { canStart: false, reasons: [`a ${current} self-test is already running (${pct}%)`] }, ...extra });

test('tools panel, self-test: status line, last 5 results with separators, button labels and gating, admin hint', async () => {
  const p = await loadPanel('tools-ui.js', { globals: { selected: drive, selectedCapabilities: caps() }, fetch: (url) => (url.startsWith('/api/selftest?') ? { body: stStatus('none', 0) } : { body: {} }) });
  assert.equal(p.q('#st-short').disabled, true, 'nothing enabled before the status is read');
  p.fire('fe:plan'); await flush();
  const get = p.calls.find((c) => c.url.startsWith('/api/selftest?'));
  assert.equal(get.url, '/api/selftest?device=disk-1&snapshot=snap-1'); assert.equal(get.opts.headers['X-Flash-Eraser-Request'], 'selftest');
  assert.equal(p.q('#st-status').textContent, 'No self-test running');
  assert.equal(p.q('#st-short').textContent, 'Short (about 2 minutes)'); assert.equal(p.q('#st-extended').textContent, 'Extended (about 12,345 minutes)');
  assert.equal(p.q('#st-short').disabled, false); assert.equal(p.q('#st-extended').disabled, false); assert.equal(p.q('#st-abort').disabled, true, 'abort only while a test runs');
  assert.match(p.q('#st-help').textContent, /one administrator prompt/); assert.match(p.q('#st-help').textContent, /does not change/);
  const rows = findAll(p.q('#st-results'), (n) => n.tagName === 'TR');
  assert.equal(rows.length, 6, 'header plus the last 5 results');
  assert.deepEqual(rows[0].children.map((c) => c.textContent), ['Type', 'Result', 'Power-on hours', 'Failing LBA']);
  assert.deepEqual(rows[1].children.map((c) => c.textContent), ['Short', 'Completed without error', '12,345', '—']);
  assert.deepEqual(rows[2].children.map((c) => c.textContent), ['Extended', 'Failed segments', '9999', '123,456,789,012,345,678'], '4 digits stay plain; a failing LBA past 2^53 keeps every digit');
  assert.equal(p.q('#st-results').className.includes('mtable') || findAll(p.q('#st-results'), (n) => n.tagName === 'TABLE' && n.className === 'mtable').length === 1, true);
  assert.equal(p.intervals.length, 0, 'no polling when no test runs');
});

test('tools panel, self-test: no Failing LBA column without one; cannot-start reason shown; not NVMe hides the block', async () => {
  const quiet = { ...stStatus('none', 0), log: { current: 'none', currentPercent: 0, results: [stResults[0]] }, readiness: { canStart: false, reasons: ['drive does not support Device Self-test (OACS bit 4)'] }, extendedMinutes: null };
  const p = await loadPanel('tools-ui.js', { globals: { selected: drive, selectedCapabilities: caps() }, fetch: (url) => (url.startsWith('/api/selftest?') ? { body: quiet } : { body: {} }) });
  p.fire('fe:plan'); await flush();
  const head = findAll(p.q('#st-results'), (n) => n.tagName === 'TR')[0];
  assert.deepEqual(head.children.map((c) => c.textContent), ['Type', 'Result', 'Power-on hours']);
  assert.equal(p.q('#st-extended').textContent, 'Extended');
  assert.equal(p.q('#st-short').disabled, true); assert.equal(p.q('#st-extended').disabled, true);
  assert.equal(p.q('#st-reason').textContent, 'Cannot start: drive does not support Device Self-test (OACS bit 4)'); assert.equal(p.q('#st-reason').hidden, false);
  const sata = await loadPanel('tools-ui.js', { globals: { selected: { ...drive, bus: 'SATA' }, selectedCapabilities: caps() } });
  sata.fire('fe:plan'); await flush();
  assert.equal(sata.q('#st-block').hidden, true); assert.ok(!sata.calls.some((c) => c.url.startsWith('/api/selftest')), 'no request for a non-NVMe drive');
});

test('tools panel, self-test: Short posts once through the UAC route, polls every 5 s while it runs, stops when it ends', async () => {
  let status = stStatus('none', 0);
  const p = await loadPanel('tools-ui.js', { globals: { selected: drive, selectedCapabilities: caps() }, fetch: (url, o) => {
    if (url === '/api/selftest' && o.method === 'POST') { status = stStatus('short', 0); return { body: { ok: true, kind: 'short', log: status.log } }; }
    if (url.startsWith('/api/selftest?')) return { body: status };
    return { body: {} };
  } });
  p.fire('fe:plan'); await flush();
  p.q('#st-short').click(); await flush();
  const post = p.calls.filter((c) => c.url === '/api/selftest');
  assert.equal(post.length, 1); assert.deepEqual({ ...post[0].body }, { snapshot: 'snap-1', device: 'disk-1', kind: 'short' }); assert.equal(post[0].opts.headers['X-Flash-Eraser-Request'], 'selftest');
  assert.equal(p.q('#st-note').textContent, 'Short self-test started.');
  assert.equal(p.q('#st-status').textContent, 'Short self-test running: 0% done');
  assert.equal(p.q('#st-short').disabled, true); assert.equal(p.q('#st-abort').disabled, false);
  assert.match(p.q('#st-reason').textContent, /already running/);
  assert.equal(p.intervals.length, 1); assert.equal(p.intervals[0].ms, 5000);
  status = stStatus('short', 40);
  await p.intervals[0].fn(); await flush();
  assert.equal(p.q('#st-status').textContent, 'Short self-test running: 40% done');
  assert.equal(p.intervals.length, 1, 'one poll timer, never a second');
  status = stStatus('none', 0);
  await p.intervals[0].fn(); await flush();
  assert.equal(p.q('#st-status').textContent, 'No self-test running'); assert.equal(p.q('#st-abort').disabled, true); assert.equal(p.q('#st-short').disabled, false);
  const n = p.calls.length; await p.intervals[0].fn(); await flush();
  assert.equal(p.calls.length, n, 'the poll stopped when the test ended');
});

test('tools panel, self-test: Abort while running; polling stops when the drive changes; a refused start is shown', async () => {
  let status = stStatus('extended', 7);
  const p = await loadPanel('tools-ui.js', { globals: { selected: drive, selectedCapabilities: caps() }, fetch: (url, o) => {
    if (url === '/api/selftest' && o.method === 'POST') return JSON.parse(o.body).kind === 'abort' ? { body: { ok: true, kind: 'abort', log: { ...status.log, current: 'none' } } } : { status: 409, body: { error: 'The administrator prompt was declined.' } };
    if (url.startsWith('/api/selftest?')) return { body: status };
    return { body: {} };
  } });
  p.fire('fe:plan'); await flush();
  assert.equal(p.q('#st-status').textContent, 'Extended self-test running: 7% done'); assert.equal(p.intervals.length, 1, 'a test already running is polled');
  p.fire('fe:select'); await flush();
  const n = p.calls.length; await p.intervals[0].fn(); await flush();
  assert.equal(p.calls.length, n, 'no poll after the drive changed');
  assert.equal(p.q('#st-abort').disabled, true, 'reset on a new selection');
  p.fire('fe:plan'); await flush();
  p.q('#st-abort').click(); await flush();
  assert.equal(p.calls.filter((c) => c.url === '/api/selftest').at(-1).body.kind, 'abort');
  assert.equal(p.q('#st-note').textContent, 'Self-test aborted.');
  status = stStatus('none', 0);
  p.ctx.selectedCapabilities = caps(); p.fire('fe:select'); p.fire('fe:plan'); await flush();
  p.q('#st-extended').click(); await flush();
  assert.equal(p.q('#st-note').textContent, 'Extended self-test not started: The administrator prompt was declined.');
  assert.equal(p.q('#st-extended').disabled, false, 'buttons come back after a refusal');
});

test('tools panel, self-test: a failed poll marks the status as not current and keeps polling until it recovers; a failed first read is retried', async () => {
  let reply = { body: stStatus('extended', 10) };
  const p = await loadPanel('tools-ui.js', { globals: { selected: drive, selectedCapabilities: caps() }, fetch: (url) => (url.startsWith('/api/selftest?') ? reply : { body: {} }) });
  p.fire('fe:plan'); await flush();
  reply = { status: 409, body: { error: 'Inventory expired; refresh first.' } };
  await p.intervals[0].fn(); await flush();
  assert.equal(p.q('#st-status').textContent, 'Extended self-test running: 10% done (not current: Inventory expired; refresh first.)');
  reply = { body: stStatus('extended', 55) };
  await p.intervals[0].fn(); await flush();
  assert.equal(p.q('#st-status').textContent, 'Extended self-test running: 55% done', 'the next poll recovers');
  const q2 = await loadPanel('tools-ui.js', { globals: { selected: drive, selectedCapabilities: caps() }, fetch: (url) => (url.startsWith('/api/selftest?') ? reply : { body: {} }) });
  reply = { status: 409, body: { error: 'Inventory expired; refresh first.' } };
  q2.fire('fe:plan'); await flush();
  assert.equal(q2.q('#st-status').textContent, 'Self-test status not read: Inventory expired; refresh first.'); assert.equal(q2.q('#st-short').disabled, true);
  reply = { body: stStatus('none', 0) };
  q2.fire('fe:plan'); await flush();
  assert.equal(q2.q('#st-status').textContent, 'No self-test running', 'the next drive-info load retries');
});

test('tools panel, self-test: ticks use the light poll (&poll=1) and keep readiness; when the test ends one full read refreshes it; a poll error is shown as not current', async () => {
  let pollLog = stStatus('extended', 10).log, full = stStatus('extended', 10), pollFail = false;
  const p = await loadPanel('tools-ui.js', { globals: { selected: drive, selectedCapabilities: caps() }, fetch: (url) => {
    if (url.startsWith('/api/selftest?') && url.endsWith('&poll=1')) return pollFail ? { status: 409, body: { error: 'Self-test status not confirmed for this drive; refresh inventory.' } } : { body: { platform: 'win32', poll: true, log: pollLog } };
    if (url.startsWith('/api/selftest?')) return { body: full };
    return { body: {} };
  } });
  p.fire('fe:plan'); await flush();
  const gets = () => p.calls.filter((c) => c.url.startsWith('/api/selftest?')).map((c) => c.url.endsWith('&poll=1') ? 'poll' : 'full');
  assert.deepEqual(gets(), ['full']);
  pollLog = stStatus('extended', 60).log; await p.intervals[0].fn(); await flush();
  assert.deepEqual(gets(), ['full', 'poll']); assert.equal(p.q('#st-status').textContent, 'Extended self-test running: 60% done');
  assert.match(p.q('#st-reason').textContent, /already running/, 'readiness kept from the full read');
  pollFail = true; await p.intervals[0].fn(); await flush();
  assert.match(p.q('#st-status').textContent, /60% done \(not current: .*refresh inventory/);
  pollFail = false; pollLog = stStatus('none', 0).log; full = stStatus('none', 0);
  await p.intervals[0].fn(); await flush();
  assert.deepEqual(gets().slice(-2), ['poll', 'full'], 'one full read after the test ended');
  assert.equal(p.q('#st-status').textContent, 'No self-test running'); assert.equal(p.q('#st-short').disabled, false);
});

// ---- Scan, self-test, administrator read and drive control: no steps; the session key goes along by itself ----
for (const [name, session] of [['elevated server', CODE], ['ordinary server', null]]) {
  test(`${name}: scan, administrator read, self-test and drive control start with one click`, async () => {
    const status = { body: stStatus('none', 0) };
    const scan = await loadPanel('scan-ui.js', { globals: { selected: drive }, session, fetch: (url, o) => (url === '/api/scan' && o.method === 'POST' ? { body: { id: 'S1', waitingFor: 'uac' } } : url.startsWith('/api/scan?') ? { body: { state: 'waiting' } } : { body: {} }) });
    scan.q('#scan-start').click(); await flush();
    const tools = await loadPanel('tools-ui.js', { globals: { selected: { ...drive, bus: 'NVMe' }, selectedCapabilities: caps() }, session, fetch: (url, o) => {
      if (url === '/api/drive/options') return { body: { platform: 'win32', elevated: Boolean(session), actionsEnabled: true, filesystems: {}, styles: {}, help: null } };
      if (url.startsWith('/api/elevated')) return { body: { erasePlan: plan(), elevated: {} } };
      if (url === '/api/selftest' && o.method === 'POST') return { body: { ok: true, kind: 'short' } };
      if (url.startsWith('/api/selftest?')) return status;
      return { body: { ok: true, steps: ['locked'] } };
    } });
    await flush(); tools.fire('fe:plan'); await flush();
    for (const b of ['#tool-elevated', '#st-short', '#dt-check']) { tools.q(b).click(); await flush(); }
    const sent = [...scan.calls, ...tools.calls].filter((c) => c.opts.method === 'POST' || c.url.startsWith('/api/elevated'));
    assert.deepEqual(sent.map((c) => c.url.split('?')[0]), ['/api/scan', '/api/elevated', '/api/selftest', '/api/drive/action']);
    for (const c of sent) { assert.equal(c.opts.headers['X-Flash-Eraser-Session'], session ?? undefined, c.url); assert.ok(!('confirm' in (c.body ?? {})), c.url); assert.ok(!JSON.stringify([c.url, c.body]).includes(CODE), 'the key is only in the header'); }
    assert.ok(!('X-Flash-Eraser-Session' in tools.calls.find((c) => c.url.startsWith('/api/selftest?')).opts.headers), 'a status read needs no key');
  });
}

// ---- Accessibility in the panel scripts ----
test('scan panel: the sector map has a text table (runs of equal cells merged) once the scan has ended', async () => {
  const G = 2 ** 30, live = { verified: 2 * G, of: 2 * G, bad: 1, mismatch: 3, mbps: 4000, zero: 10, ff: 0, data: 30, buckets: [3, 0, 0, 0, 0, 0], lat: [10, 12, 20, 9000, -1, -1], cbad: [0, 0, 0, 1, 0, 0], cmm: [0, 0, 3, 0, 0, 0], ct: [1, 1, 4, 4, 0, 0], tp: [] };
  let scan = { state: 'running', expect: 'zeros', startedAt: new Date().toISOString(), offset: 0, live };
  const p = await loadPanel('scan-ui.js', { globals: { selected: drive }, fetch: (url, o) => (url === '/api/scan' && o.method === 'POST' ? { body: { id: 'S1' } } : url.startsWith('/api/scan?') ? { body: scan } : { body: {} }) });
  p.q('#scan-start').click(); await flush();
  assert.equal(p.q('#scan-viz').getAttribute('aria-busy'), 'true', 'busy while the scan runs');
  assert.equal(findAll(p.q('#scan-map-table'), (n) => n.tagName === 'TR').length, 0, 'not rebuilt on every tick while running');
  scan = { ...scan, state: 'done', finishedAt: new Date().toISOString(), result: { result: 'done' } };
  await p.intervals.at(-1).fn(); await flush();
  assert.equal(p.q('#scan-viz').getAttribute('aria-busy'), 'false');
  const rows = findAll(p.q('#scan-map-table'), (n) => n.tagName === 'TR').map((r) => r.children.map((c) => c.textContent));
  assert.deepEqual(rows[0], ['Range (GB)', 'Map cells', 'Slowest read', 'Content', 'Unreadable sectors', 'Content mismatches']);
  assert.equal(rows.length, 1 + 4, 'cells 0-1 merge (same bucket and content); 2, 3 and the unread run 4-5 stay apart');
  assert.deepEqual(rows[1].slice(1), ['1–2', '1.2 ms', 'All zeros', '0', '0']);
  assert.deepEqual(rows[2].slice(1, 6), ['3', '2.0 ms', 'Data', '0', '3']);
  assert.deepEqual(rows[3].slice(1, 6), ['4', '900.0 ms', 'Data', '1', '0']);
  assert.deepEqual(rows[4].slice(1, 3), ['5–6', 'not read yet']);
  assert.match(rows[1][0], /^0\.0–0\.7$/);
});

test('monitor panel: chart labels carry the latest values for screen readers', async () => {
  const lines = ['{"kind":"start","warningC":70,"criticalC":80}\n{"kind":"sample","t":1000,"temperatureC":65,"writeBps":1000000000,"readBps":2000000}\n'];
  const p = await loadPanel('monitor-ui.js', { globals: { selected: drive }, fetch: () => ({ stream: lines }) });
  p.q('#monitor-start').click(); await flush();
  assert.match(p.q('#monitor-temp').getAttribute('aria-label'), /latest 65 °C.*peak 65 °C.*warning 70 °C.*critical 80 °C/);
  assert.match(p.q('#monitor-speed').getAttribute('aria-label'), /latest write 1,?000 MB\/s, read 2 MB\/s/);
});

// On screen: an unavailable ATA row shows its erase-time note under the blocker, visible
// (not inside a collapsed box), and its media class as the level pill.
test('erase panel: an unavailable row shows its erase-time note under the blocker and the class pill; no collapsed notes box', async () => {
  const p = caps();
  p.erasePlan.methods.push({ method: 'ata-security-erase', label: 'ATA Security Erase (normal)', assurance: 'clear', available: false, blockers: ['Security is frozen.'], warnings: ['Erase time (IDENTIFY word 89): more than 508 minutes.'], hardwareTested: false, hardwareNotice: 'Never run on hardware yet.' });
  p.erasePlan.methods.push({ method: 'ata-security-erase-enhanced', label: 'ATA Enhanced Security Erase', assurance: null, available: false, blockers: ['Security is frozen.'], warnings: ['Erase time (IDENTIFY word 90): not reported.'], hardwareTested: false, hardwareNotice: 'Never run on hardware yet.' });
  const panel = await loadPanel('erase-ui.js', { globals: { selected: drive, selectedCapabilities: p }, fetch: () => ({ body: { enabled: false, guided: [] } }) });
  panel.fire('fe:plan');
  const box = panel.q('#erase-routes');
  assert.match(textOf(box), /Security is frozen\. .*Erase time \(IDENTIFY word 89\): more than 508 minutes\./s);
  assert.match(textOf(box), /Erase time \(IDENTIFY word 90\): not reported\./);
  assert.equal(findAll(box, (n) => n.tagName === 'DETAILS').length, 0, 'the notes are not in a collapsed box');
  // Each row is a label; its own level pill is the em inside it (the overwrite row also carries a clear pill).
  const rowOf = (label) => findAll(box, (n) => n.tagName === 'LABEL' && textOf(n).includes(label))[0];
  const pillIn = (label) => findAll(rowOf(label), (n) => n.tagName === 'EM');
  assert.equal(pillIn('ATA Security Erase (normal)')[0].textContent, 'CLEAR');
  assert.equal(pillIn('ATA Enhanced Security Erase')[0].textContent, '—');
});

test('erase panel: the label stands on the confirmation line and beside a running job', async () => {
  const label = 'Experimental: not yet proven on a real drive';
  const c = caps();
  const overwrite = c.erasePlan.methods.find((m) => m.method === 'overwrite');
  overwrite.standards.capacityExperimental = label;
  for (const s of overwrite.standards.list) s.experimental = s.passes > 1 ? label : null;
  Object.assign(c.erasePlan.methods.find((m) => m.method === 'tcg-psid-revert'), { experimental: label, hardwareNotice: label });
  let job = { state: 'running', label: 'Overwrite (verified)', experimental: label };
  const p = await loadPanel('erase-ui.js', { globals: { selected: drive, selectedCapabilities: c }, fetch: (url, o) => {
    if (url === '/api/erase/mode') return { body: { enabled: true, guided: ['overwrite', 'tcg-psid-revert'] } };
    if (url === '/api/erase' && o.method === 'POST') return { body: { jobId: 'J3' } };
    if (url.startsWith('/api/erase/job?')) return { body: job };
    return { body: { jobs: [] } };
  } });
  p.fire('fe:plan');
  const expected = () => p.q('#erase-destroys').textContent;
  radio(p, 'overwrite').dispatchEvent({ type: 'change' });
  assert.ok(!expected().includes(label), 'one pass with a sampled read-back has run');
  const [sel, rb] = findAll(p.q('#erase-routes'), (n) => n.tagName === 'SELECT');
  rb.value = 'capacity'; rb.dispatchEvent({ type: 'change' });
  assert.ok(expected().includes(label), 'capacity check');
  rb.value = 'sample'; rb.dispatchEvent({ type: 'change' });
  sel.value = 'dod-5220-22-m'; sel.dispatchEvent({ type: 'change' });
  assert.ok(expected().includes(label), 'more passes');
  radio(p, 'tcg-psid-revert').dispatchEvent({ type: 'change' });
  assert.ok(expected().includes(label), 'labelled route');
  p.q('#erase-psid').value = 'ABCD1234EFGH'; p.on('#erase-psid', 'input'); p.steps('erase');
  p.q('#erase-go').click(); await flush();
  assert.match(p.q('#erase-status').textContent, /Running: Overwrite \(verified\).*Experimental: not yet proven on a real drive/);
});

test('the recommended line carries the experimental label of its route', async () => {
  const p = await loadPanel('erase-ui.js', { fetch: () => ({ body: { enabled: true, guided: ['scsi-sanitize-block'], jobs: [] } }) });
  p.ctx.selected = 'disk-1';
  p.ctx.selectedCapabilities = { erasePlan: { recommended: 'scsi-sanitize-block', methods: [{ method: 'scsi-sanitize-block', label: 'SCSI Sanitize: block erase', experimental: 'Experimental: not yet proven on a real SAS drive', available: true, blockers: [], warnings: [] }] } };
  p.fire('fe:plan');
  await flush();
  assert.match(textOf(p.q('#erase-routes')), /Recommended: SCSI Sanitize: block erase\. Experimental: not yet proven on a real SAS drive\./);
});

test('the Recovery panel says to start a new erase once', async () => {
  const p = await loadPanel('drive-ui.js', { fetch: () => ({ body: { jobs: [] } }) });
  Object.assign(p.ctx, { selected: { id: 'd', serial: 'S', path: '/dev/sdb' }, selectedCapabilities: { scsi: {}, erasePlan: { methods: [{ method: 'scsi-sanitize-block' }] } } });
  p.ctx.window.flashEraserDrive.status({ family: 'scsi', state: 'failed', result: { nextActions: ['run-again'], instructions: 'Nothing was erased. Start a new erase when ready.' } });
  await flush();
  assert.equal(textOf(p.q('#recover-text')).match(/new erase/g).length, 1, textOf(p.q('#recover-text')));
});

test('the Recovery panel carries the experimental label of the drive family', async () => {
  const p = await loadPanel('drive-ui.js', { fetch: () => ({ body: { jobs: [] } }) });
  Object.assign(p.ctx, { selected: { id: 'd', serial: 'S', path: '/dev/sdb' }, selectedCapabilities: { ataErase: {}, erasePlan: { ataSecurity: { state: 'locked', text: 'The drive is locked.' }, methods: [{ method: 'ata-security-erase', experimental: 'Experimental: not yet proven on a real SATA drive' }] } } });
  p.ctx.window.flashEraserDrive.render();
  assert.match(textOf(p.q('#recover-text')), /Experimental: not yet proven on a real SATA drive\./);
});

test('the Recovery panel says when the offline state of the disk is unknown', async () => {
  const p = await loadPanel('drive-ui.js', { fetch: () => ({ body: { jobs: [] } }) });
  Object.assign(p.ctx, { selected: { id: 'd', serial: 'S', path: 'disk' }, selectedCapabilities: { scsi: {}, erasePlan: { methods: [{ method: 'scsi-sanitize-block' }] } } });
  p.ctx.window.flashEraserDrive.status({ family: 'scsi', state: 'passed', result: { nextActions: [], diskOffline: null } });
  await flush();
  assert.match(textOf(p.q('#recover-text')), /Whether the disk is offline in this system could not be read/);
  assert.equal(p.q('#erase-recover').hidden, false);
});

test('tools panel on Linux: no Windows prompt is offered, and the drive control words fit both systems', async () => {
  const opts = { platform: 'linux', actionsEnabled: true, filesystems: { ext4: { note: 'Linux default', maxLabel: 16, blocks: [0] } }, styles: { gpt: 'modern' }, help: null };
  const p = await loadPanel('tools-ui.js', { globals: { selected: drive, selectedCapabilities: caps() }, session: CODE, fetch: (url) => ({ body: url === '/api/drive/options' ? opts : {} }) });
  await flush();
  for (const id of ['#tool-elevated', '#dt-check', '#dt-online']) assert.equal(p.q(id).hidden, true, id);
  assert.match(p.q('#tools-help').textContent, /sudo/); assert.equal(p.q('#dt-offline').textContent, 'Unmount');
  const html = await readFile(new URL('../../ui/index.html', import.meta.url), 'utf8');
  assert.doesNotMatch(/id="dt-help">([^<]*)</.exec(html)[1], /Windows|--allow-erase/);
});
