import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { loadPanel, flush } from '../kits/ui-fixture.js';
import { createServer } from '../../src/server/server.js';
import { listenSafe } from '../../src/server/listen-safe.js';

const NORMAL = { body: { platform: 'win32', elevated: false } };
async function open({ options = NORMAL, elevate = { body: { ok: true } } } = {}) {
  const seen = { windowClosed: 0 };
  const p = await loadPanel('admin-start.js', { globals: { close: () => { seen.windowClosed++; } }, fetch: (url) => (url === '/api/elevate' ? (typeof elevate === 'function' ? elevate() : elevate) : options) });
  return { p, seen, shown: () => p.q('#admin-start').open, posts: () => p.calls.filter((c) => c.opts.method === 'POST') };
}

test('start screen: shown only on Windows without administrator rights', async () => {
  assert.equal((await open()).shown(), true);
  assert.equal((await open({ options: { body: { platform: 'win32', elevated: true } } })).shown(), false);
  const linux = await open({ options: { body: { platform: 'linux', elevated: false } } });
  assert.equal(linux.shown(), false); assert.equal(linux.p.q('#enable-erase-btn').hidden, true, 'Linux has no Windows prompt to offer');
  assert.equal((await open({ options: { status: 403, body: {} } })).shown(), false, 'an unknown answer shows nothing');
});

test('start screen: continue closes the screen and starts nothing', async () => {
  const { p, seen, shown, posts } = await open();
  p.on('#admin-continue', 'click'); await flush();
  assert.equal(shown(), false); assert.equal(seen.windowClosed, 0); assert.equal(posts().length, 0);
});

test('start screen: the header button opens the same screen and starts nothing by itself', async () => {
  const { p, shown, posts } = await open();
  p.on('#admin-continue', 'click'); p.on('#enable-erase-btn', 'click'); await flush();
  assert.equal(shown(), true); assert.equal(posts().length, 0);
});

test('start screen: the window closes only after the second copy has opened', async () => {
  let answer; const { p, seen, posts } = await open({ elevate: () => new Promise((r) => { answer = r; }) });
  p.on('#admin-restart', 'click'); p.on('#admin-restart', 'click'); await flush();
  assert.equal(posts().length, 1, 'a second press starts nothing');
  assert.equal(posts()[0].url, '/api/elevate'); assert.equal(posts()[0].opts.headers['X-Flash-Eraser-Request'], 'elevate');
  assert.equal(seen.windowClosed, 0); assert.equal(p.q('#admin-continue').disabled, true);
  answer({ body: { ok: true, busy: false } }); await flush();
  assert.equal(seen.windowClosed, 1); assert.equal(p.q('#admin-restart').hidden, true); assert.equal(p.q('#enable-erase-btn').hidden, true);
});

test('start screen: Esc does nothing while Windows is asking', async () => {
  let answer; const { p, shown } = await open({ elevate: () => new Promise((r) => { answer = r; }) });
  let blocked = 0; const esc = { preventDefault: () => { blocked++; } };
  p.on('#admin-start', 'cancel', esc); assert.equal(blocked, 0);
  p.on('#admin-restart', 'click'); await flush();
  p.on('#admin-start', 'cancel', esc); assert.equal(blocked, 1);
  p.q('#admin-start').close(); p.on('#admin-start', 'close'); assert.equal(shown(), true);
  answer({ status: 403, body: { error: 'The administrator prompt was declined.' } }); await flush();
  p.on('#admin-start', 'cancel', esc); assert.equal(blocked, 1);
});

test('start screen: a refusal keeps the window, says why, and can be tried again', async () => {
  let n = 0; const { p, seen, posts } = await open({ elevate: () => (n++ ? { body: { ok: true } } : { status: 403, body: { error: 'The administrator prompt was declined.' } }) });
  p.on('#admin-restart', 'click'); await flush();
  assert.equal(seen.windowClosed, 0); assert.equal(p.q('#admin-restart').disabled, false); assert.equal(p.q('#admin-continue').disabled, false);
  assert.equal(p.q('#admin-status').textContent, 'The administrator prompt was declined.');
  p.on('#admin-restart', 'click'); await flush();
  assert.equal(posts().length, 2); assert.equal(seen.windowClosed, 1);
});

test('start screen: a job that started meanwhile keeps this window open', async () => {
  const { p, seen } = await open({ elevate: { body: { ok: true, busy: true } } });
  p.on('#admin-restart', 'click'); await flush();
  assert.equal(seen.windowClosed, 0); assert.match(p.q('#admin-status').textContent, /job is still running/);
});

test('after the restart: loading the page as administrator selects no drive and starts nothing', async () => {
  const routes = {
    '/api/drive/options': { platform: 'win32', elevated: true, actionsEnabled: true, filesystems: [], styles: [], help: {} },
    '/api/erase/mode': { enabled: true, guided: [], busy: false }, '/api/erase/history': { jobs: [] },
    '/api/devices': { devices: [{ id: 'd1', model: 'Fixture', serial: 'FIXTURE1', path: '\\\\.\\PhysicalDrive9', bus: 'NVMe', size: 1e12, system: false, boot: false }], observedAt: '2026-01-01T00:00:00.000Z', snapshotId: 's' },
  };
  const app = await loadPanel('app.js', { fetch: (url) => ({ body: routes[url.split('?')[0]] ?? {} }) }); await flush(20);
  assert.equal(app.q('#devices').children.length, 1);
  assert.deepEqual(app.calls.map((c) => c.url), ['/api/devices'], 'the only drive in the list is not opened or read by itself');
  assert.equal(app.q('#detail').textContent, 'Select a device after discovery');
  for (const file of ['admin-start.js', 'erase-ui.js', 'tools-ui.js', 'scan-ui.js']) {
    const p = await loadPanel(file, { fetch: (url) => ({ body: routes[url.split('?')[0]] ?? {} }) }); await flush(20);
    assert.deepEqual(p.calls.filter((c) => (c.opts.method ?? 'GET') !== 'GET').map((c) => c.url), [], `${file} sends nothing on load`);
    assert.equal(p.ctx.selected, null, `${file} selects nothing`);
  }
});

test('start screen: the page loads its script and the server and release list both carry it', async () => {
  const html = readFileSync(new URL('../../ui/index.html', import.meta.url), 'utf8');
  for (const id of ['admin-start', 'admin-restart', 'admin-continue', 'admin-status', 'enable-erase-btn']) assert.match(html, new RegExp(`id="${id}"`));
  const files = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')).files;
  assert.ok(files.includes('ui/admin-start.js') && files.includes('src/server/restart-admin.js'));
  const server = createServer({ platform: 'win32', restart: async () => ({ error: 'fixture' }) }); await listenSafe(server);
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const r = await fetch(`${base}/admin-start.js`); assert.equal(r.status, 200); assert.match(r.headers.get('content-type'), /javascript/); await r.text();
    const o = await (await fetch(`${base}/api/drive/options`, { headers: { 'X-Flash-Eraser-Request': 'drive' } })).json();
    assert.equal(o.platform, 'win32'); assert.equal(o.elevated, false);
  } finally { await new Promise((r) => server.close(r)); }
});
