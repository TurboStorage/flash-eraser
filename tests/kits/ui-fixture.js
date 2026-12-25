// Test fixture (not shipped): a small fake DOM for running the browser panel scripts (erase-ui.js,
// monitor-ui.js, tools-ui.js, scan-ui.js) in node:vm. Elements are found by their exact selector
// string, created on first use; events, text, values, datasets and a no-op canvas are enough for what
// the panels do. app.js globals (selected, selectedCapabilities, snapshotId, display) are context
// properties the test sets. Not a test file itself (the name does not match node's test glob).
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

class Ev { constructor(type, init = {}) { this.type = type; this.detail = init.detail; this.target = null; } }

function makeElement(tag = 'div') {
  const listeners = {};
  const el = {
    tagName: String(tag).toUpperCase(), children: [], textContent: '', className: '', hidden: false, disabled: false, value: '', checked: false,
    type: '', name: '', id: '', htmlFor: '', title: '', dataset: {}, style: {}, attrs: {}, clientWidth: 600, width: 0, height: 0, files: null, parent: null,
    classList: { set: new Set(), add(c) { this.set.add(c); }, remove(c) { this.set.delete(c); }, contains(c) { return this.set.has(c); }, toggle(c, on) { if (on ?? !this.set.has(c)) this.set.add(c); else this.set.delete(c); } },
    viewBox: { baseVal: { width: 600 } },
    setAttribute(k, v) { this.attrs[k] = String(v); if (k === 'class') this.className = String(v); },
    getAttribute(k) { return this.attrs[k] ?? null; },
    removeAttribute(k) { delete this.attrs[k]; if (k === 'value') this.value = undefined; },
    addEventListener(type, fn) { (listeners[type] ||= []).push(fn); },
    dispatchEvent(ev) { ev.target ??= this; for (const fn of listeners[ev.type] ?? []) fn(ev); return true; },
    click() { return this.dispatchEvent(new Ev('click')); },
    // A <select> takes the value of its selected option, or of its first option (as in a browser).
    append(...nodes) { for (const n of nodes) { if (n && typeof n === 'object') { n.parent = this; if (n.tagName === 'OPTION' && (n.selected || !this.options.length)) this.value = n.value; } this.children.push(n); } },
    prepend(...nodes) { for (const n of nodes) if (n && typeof n === 'object') n.parent = this; this.children.unshift(...nodes); },
    replaceChildren(...nodes) { this.children = []; if (this.tagName === 'SELECT' || nodes.some((n) => n?.tagName === 'OPTION')) this.value = ''; this.append(...nodes); },
    remove() { if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this); },
    get options() { return this.children.filter((c) => c?.tagName === 'OPTION'); },
    get parentElement() { if (!this.parent) { this.parent = makeElement('label'); this.parent.children.push(this, makeElement('span')); } return this.parent; },
    get lastChild() { return this.children.at(-1) ?? null; },
    querySelector(sel) { const tag = sel.toUpperCase(); return walk(this).find((n) => n !== this && n.tagName === tag) ?? (this[`_q${sel}`] ||= makeElement(sel)); },
    querySelectorAll(sel) { const cls = sel.startsWith('.') ? sel.slice(1) : null; return walk(this).filter((n) => n !== this && (cls ? String(n.attrs?.class ?? n.className).split(' ').includes(cls) : n.tagName === sel.toUpperCase())); },
    getBoundingClientRect() { return { left: 0, top: 0, width: 600, height: 300 }; },
    scrollIntoView() {},
    open: false, showModal() { this.open = true; }, close() { this.open = false; },
    getContext() { return new Proxy({}, { get: (t, k) => (k in t ? t[k] : () => {}), set: (t, k, v) => { t[k] = v; return true; } }); },
    async text() { return this._text ?? ''; },
  };
  el.listeners = listeners;
  return el;
}
const walk = (n) => [n, ...(n.children ?? []).filter((c) => c && typeof c === 'object').flatMap(walk)];

// All text under a node, children included (strings appended directly count too).
export const textOf = (n) => (n == null ? '' : typeof n !== 'object' ? String(n) : [n.textContent, ...(n.children ?? []).map(textOf)].filter(Boolean).join(' '));
export const findAll = (root, pred) => walk(root).filter((n) => n && typeof n === 'object' && pred(n));

// fetch: a function (url, opts) => { status?, body? (JSON value), stream? (string chunks) }; every call is recorded.
// The panels' shared parts are there as on the page: the real confirm-ui.js, and a session whose key is session.
export async function loadPanel(file, { globals = {}, session = null, fetch: route = () => ({ body: {} }) } = {}) {
  const els = new Map(), docListeners = {}, winListeners = {}, calls = [], intervals = [], blobs = [], downloads = [];
  const q = (sel) => { if (!els.has(sel)) els.set(sel, makeElement('div')); return els.get(sel); };
  const document = {
    querySelector: q, createElement: (t) => makeElement(t), createElementNS: (ns, t) => makeElement(t),
    addEventListener(type, fn) { (docListeners[type] ||= []).push(fn); },
    dispatchEvent(ev) { for (const fn of docListeners[ev.type] ?? []) fn(ev); return true; },
  };
  const fetch = async (url, opts = {}) => {
    calls.push({ url, opts, body: opts.body ? JSON.parse(opts.body) : null });
    const r = (await route(url, opts)) ?? { body: {} }, status = r.status ?? 200;
    const chunks = (r.stream ?? []).map((s) => new TextEncoder().encode(s));
    return { ok: status < 400, status, json: async () => r.body ?? {}, blob: async () => ({ blob: r.body }),
      body: { getReader: () => ({ read: async () => (chunks.length ? { value: chunks.shift(), done: false } : { value: undefined, done: true }) }) } };
  };
  class BlobFixture { constructor(parts, o) { this.text = parts.join(''); this.type = o?.type; blobs.push(this); } }
  const ctx = {
    document, fetch, console, CustomEvent: Ev, AbortController, TextDecoder, TextEncoder, Blob: BlobFixture, Date, Math, JSON, Number, String, Object, Array, Set, Map, Promise, Error,
    URL: { createObjectURL: (b) => { downloads.push(b); return 'blob:fixture'; }, revokeObjectURL() {} },
    setTimeout: (fn) => { fn(); return 0; }, clearTimeout() {}, setInterval: (fn, ms) => { intervals.push({ fn, ms }); return intervals.length; }, clearInterval() {},
    encodeURIComponent, devicePixelRatio: 1,
    display: (s) => String(s ?? ''), capacity: (n) => `${(n / 1e12).toFixed(2)} TB`, selected: null, selectedCapabilities: null, snapshotId: 'snap-1', ...globals,
    addEventListener(type, fn) { (winListeners[type] ||= []).push(fn); },
  };
  ctx.window = ctx;
  vm.createContext(ctx);
  if (file !== 'session-ui.js') ctx.flashEraserSession = { headers: async () => (session ? { 'X-Flash-Eraser-Session': session } : {}) };
  if (/^(erase-ui|tools-ui|drive-ui)\.js$/.test(file)) vm.runInContext(await readFile(new URL('../../ui/confirm-ui.js', import.meta.url), 'utf8'), ctx, { filename: 'confirm-ui.js' });
  vm.runInContext(await readFile(new URL(`../../ui/${file}`, import.meta.url), 'utf8'), ctx, { filename: file });
  await flush();
  return { ctx, steps: (id, { word = 'ERASE', slide = 100 } = {}) => { const w = q(`#${id}-word`), s = q(`#${id}-slide`); w.value = word; w.dispatchEvent(new Ev('input')); s.value = String(slide); s.dispatchEvent(new Ev('input')); }, q, els, calls, intervals, blobs, downloads, document,
    leave: () => { for (const fn of winListeners.pagehide ?? []) fn(new Ev('pagehide')); },
    fire: (type, detail) => document.dispatchEvent(new Ev(type, { detail })),
    on: (sel, type, init = {}) => { const e = q(sel); return e.dispatchEvent(Object.assign(new Ev(type), init)); },
  };
}
export const flush = async (n = 5) => { for (let i = 0; i < n; i++) await new Promise((r) => setImmediate(r)); };
