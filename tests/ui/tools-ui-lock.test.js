import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// The Opal lock panel in tools-ui.js, run against a fake DOM (as tcg-ui.test.js does). The fetch stub records
// every request; the route's reply is set per test. No device is involved.
const DEVICE = { id: 'd1', path: '/dev/nvme1n1', model: 'TEST SSD', serial: 'SER123', bus: 'nvme' };
const flush = () => new Promise((r) => setTimeout(r, 0));

async function panel({ reply = null, options = { actionsEnabled: true, elevated: false, platform: 'linux' } } = {}) {
  const elements = new Map();
  const element = () => ({
    textContent: '', className: '', value: '', disabled: false, hidden: false, open: false, title: '', dataset: {},
    children: [], parentElement: { hidden: false, lastChild: { textContent: '' } },
    setAttribute(n, v) { this[n] = v; }, removeAttribute(n) { delete this[n]; }, append(...n) { this.children.push(...n); }, replaceChildren() { this.children = []; },
    addEventListener(n, fn) { this[n] = fn; },
  });
  const document = {
    querySelector(sel) { if (!elements.has(sel)) elements.set(sel, element()); return elements.get(sel); },
    createElement: element, addEventListener() {}, dispatchEvent() {},
  };
  const calls = [];
  let next = reply;
  const fetch = async (url, opts = {}) => {
    calls.push({ url, opts });
    if (url.startsWith('/api/drive/options')) return { ok: true, json: async () => options };
    return next;
  };
  const context = vm.createContext({ document, fetch, setTimeout, CustomEvent: class { constructor(t, o) { this.type = t; this.detail = o?.detail; } } });
  vm.runInContext(`var selected = ${JSON.stringify(DEVICE)}; var snapshotId = 'snap1'; var selectedCapabilities = null; function display(x) { return String(x); }`, context);
  context.flashEraserSession = { headers: async () => ({ 'X-Flash-Eraser-Session': 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12' }) }; context.window = context;
  vm.runInContext(await readFile(new URL('../../ui/confirm-ui.js', import.meta.url), 'utf8'), context);
  vm.runInContext(await readFile(new URL('../../ui/tools-ui.js', import.meta.url), 'utf8'), context);
  await flush(); await flush();
  // The DOM defaults from index.html (a fake element has no default value).
  document.querySelector('#lk-authority').value = 'Admin1';
  document.querySelector('#lk-range').value = '0';
  document.querySelector('#lk-hash').value = 'sedutil';
  return { elements, calls, set reply(v) { next = v; }, el: (s) => document.querySelector(s) };
}

const lockRequests = (p) => p.calls.filter((c) => c.url === '/api/drive/tcg-lock');

test('the Lock panel has the plain controls only: status, password, authority, range, hash, two buttons', async () => {
  const html = await readFile(new URL('../../ui/index.html', import.meta.url), 'utf8');
  const block = html.slice(html.indexOf('id="lock-tools"'), html.indexOf('id="lk-result"'));
  for (const id of ['lk-authority', 'lk-range', 'lk-password', 'lk-hash', 'lk-status', 'lk-read', 'lk-lock', 'lk-unlock']) {
    assert.ok(block.includes(`id="${id}"`), id);
  }
  assert.match(block, /id="lk-password" type="password"/);
  assert.match(block, /<option value="sedutil" selected>sedutil<\/option>/, 'sedutil is the default hash');
  assert.match(block, /<option value="none">none \(raw\)<\/option>/);
  assert.equal(/lk-confirm|LOCK <|UNLOCK </.test(block), false, 'no typed confirmation');
  assert.equal(/can't be read again|can.t recover|warning/i.test(block), false, 'no warning text');
});

test('lock sends the password once, with the session key header, and no confirmation', async () => {
  const p = await panel({ reply: { ok: true, json: async () => ({ action: 'lock', ok: true, ranges: [{ range: 0, readLocked: true, writeLocked: true }] }) } });
  p.el('#lk-password').value = 'pw-123';
  await p.el('#lk-lock').click();
  await flush();
  const [req] = lockRequests(p);
  assert.ok(req, 'one request to the lock route');
  assert.equal(req.opts.headers['X-Flash-Eraser-Session'], 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12');
  const body = JSON.parse(req.opts.body);
  assert.equal(body.action, 'lock');
  assert.equal(body.password, 'pw-123');
  assert.equal(body.hash, 'sedutil');
  assert.equal('confirm' in body, false, 'no typed confirmation is sent');
  assert.equal(p.el('#lk-password').value, '', 'the password field is cleared after the request');
  assert.ok(p.el('#lk-result').children.some((c) => c.children[0]?.textContent === 'Range 0' && c.children[1]?.textContent.startsWith('read locked yes')), 'the result shows the range state');
});

test('a refused request clears the password field too, and says so', async () => {
  const p = await panel({ reply: { ok: false, status: 409, json: async () => ({ error: 'holders not read' }) } });
  p.el('#lk-password').value = 'pw-123';
  await p.el('#lk-unlock').click();
  await flush();
  assert.equal(p.el('#lk-password').value, '');
  assert.match(p.el('#lk-status').textContent, /Not done: holders not read/);
});

test('status with no password sends an empty password and renders the Level 0 answer', async () => {
  const p = await panel({ reply: { ok: true, json: async () => ({ action: 'status', ok: true, discovery: { locked: false, lockingEnabled: true, mbrEnabled: false, mbrDone: false } }) } });
  await p.el('#lk-read').click();
  await flush();
  const body = JSON.parse(lockRequests(p)[0].opts.body);
  assert.equal(body.action, 'status');
  assert.equal(body.password, '');
  assert.ok(p.el('#lk-result').children.some((c) => c.children[0]?.textContent === 'Locking (Level 0)'));
});

test('the Lock and Unlock buttons follow the drive actions switch and a selected drive', async () => {
  const on = await panel();
  assert.equal(on.el('#lk-lock').disabled, false);
  assert.equal(on.el('#lk-unlock').disabled, false);
  const off = await panel({ options: { actionsEnabled: false, elevated: false, platform: 'linux' } });
  assert.equal(off.el('#lk-lock').disabled, true);
});

test('a lock that the drive does not enforce says so in the status line; nothing is called locked silently', async () => {
  const p = await panel({ reply: { ok: true, json: async () => ({ action: 'lock', ok: true, ranges: [{ range: 1, readLocked: true, writeLocked: true }], notEnforced: [1] }) } });
  p.el('#lk-password').value = 'pw-123';
  await p.el('#lk-lock').click();
  await flush();
  assert.match(p.el('#lk-status').textContent, /does not enforce range 1/);
});

