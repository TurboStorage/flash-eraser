// The session key: who gets it, who does not, and what cannot be done without it. Mocks only: no drive, no
// prompt, no browser. The page file and the real server process run in a folder of their own.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, existsSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { randomBytes, webcrypto } from 'node:crypto';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { createSession, consoleGate, readWindowKey, writePageFile, pageAccess, pageCode, openInBrowser, KEY_RE, TICKET_MS, RESUME_MS } from '../../src/server/session.js';
import { createServer } from '../../src/server/server.js';
import { dataDir } from '../../src/server/app-data.js';
import { listenSafe } from '../../src/server/listen-safe.js';
import { driveIdentity, shownDrive, sameDrive } from '../../src/erase/erase-confirm.js';
import { shQuote } from '../../src/drives/identifiers.js';
import { loadPanel, flush } from '../kits/ui-fixture.js';

const KEY = 'ab12'.repeat(16), T = (c) => c.repeat(64);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

test('a key opens the session only when it is exactly the key', () => {
  const s = createSession({ key: KEY });
  assert.equal(s.ok(KEY), true);
  for (const bad of [undefined, null, '', KEY.slice(1), `${KEY}0`, KEY.toUpperCase(), ` ${KEY}`, [KEY], { toString: () => KEY }]) assert.equal(s.ok(bad), false);
  assert.throws(() => createSession({ key: 'ABCDE-12345' }), /bad session key/);
  const a = createSession(), b = createSession(); assert.equal(a.ok(KEY) || b.ok(KEY), false, 'a random key each time');
});

test('a ticket gives the key once, in time; a second use ends the session for everyone', async () => {
  let t = 0, reused = 0;
  const s = createSession({ key: KEY, now: () => t, onReuse: () => { reused++; } });
  assert.equal(await s.redeem(T('0')), null, 'an unknown ticket');
  const one = s.ticket(); assert.match(one, KEY_RE); assert.equal(await s.redeem(one), KEY); assert.equal(reused, 0);
  const late = s.ticket(); t += TICKET_MS + 1; assert.equal(await s.redeem(late), null, 'too old'); assert.equal(s.ok(KEY), true);
  assert.equal(await s.redeem(one), null); assert.equal(reused, 1); assert.equal(s.ok(KEY), false, 'the key that was given out is dead');
  const next = await s.redeem(s.ticket()); assert.match(next, KEY_RE); assert.notEqual(next, KEY); assert.equal(s.ok(next), true, 'a new page gets a new key');
});

test('a reload ticket works once and briefly; a flood of them pushes no used ticket out', async () => {
  let t = 0; const s = createSession({ key: KEY, now: () => t });
  assert.equal(s.resume(T('1')), true); assert.equal(s.resume(T('1')), false, 'known already'); assert.equal(await s.redeem(T('1')), KEY);
  assert.equal(s.resume(T('2')), true); t += RESUME_MS + 1; assert.equal(await s.redeem(T('2')), null, 'too old');
  for (const bad of ['', 'x', null, undefined, T('G')]) assert.equal(s.resume(bad), false);
  const used = s.ticket(); await s.redeem(used); let n = 0;
  for (let i = 0; i < 2000; i++) if (s.resume(i.toString(16).padStart(64, '0'))) n++;
  assert.ok(n < 1000, 'refused past the limit'); await s.redeem(used); assert.equal(s.ok(KEY), false, 'the second use is still seen');
});

test('with an approval, no key leaves before it, and a second use while it waits stops both', async () => {
  let answer; const s = createSession({ key: KEY, approve: () => new Promise((r) => { answer = r; }) });
  const first = s.redeem(s.ticket()); answer(false); assert.equal(await first, null, 'refused');
  const t = s.ticket(), thief = s.redeem(t), owner = s.redeem(t); answer(true);
  assert.deepEqual(await Promise.all([thief, owner]), [null, null]); assert.equal(s.ok(KEY), false);
});

test('the console: a yes is only for the page whose number it shows; an empty line never says yes', async () => {
  const said = []; let opened = 0; const g = consoleGate({ say: (s) => said.push(s), open: () => { opened++; }, address: () => 'http://127.0.0.1:5000/', waitMs: 40 });
  g.line(''); assert.equal(opened, 1, 'no page waits: a new page'); g.line('y'); assert.equal(opened, 1, 'a yes typed too early counts for nothing');
  const s = createSession({ key: KEY, approve: g.approve }), first = s.redeem(s.ticket(), '4821'); assert.match(said.at(-1), /number 4821.*address starts with http:\/\/127\.0\.0\.1:5000\//);
  assert.equal(await s.redeem(s.ticket(), '1111'), null, 'a second page while one waits is refused'); assert.equal(said.length, 1);
  g.line(''); assert.equal(await first, null, 'Enter alone refuses'); assert.equal(opened, 1, 'and opens nothing');
  const yes = s.redeem(s.ticket(), '0007'); g.line(' Y '); assert.equal(await yes, KEY);
  for (const bad of [undefined, null, '', '123', '12345', '12\n4', 'y']) assert.equal(await s.redeem(s.ticket(), bad), null, 'no number, no question');
  assert.equal(await s.redeem(s.ticket(), '2222'), null, 'no answer in time'); g.line('y'); assert.equal(opened, 1);
});

test('the launcher hands the key over stdin; anything else stops the start', async () => {
  const feed = (...parts) => { const s = new PassThrough(); for (const p of parts) s.write(p); return s; };
  assert.equal(await readWindowKey(feed(`${KEY}\r\n`)), KEY); assert.equal(await readWindowKey(feed(KEY.slice(0, 9), `${KEY.slice(9)}\n`)), KEY, 'in two parts');
  await assert.rejects(readWindowKey(feed('ABCDE-12345\n')), /no valid session key/); await assert.rejects(readWindowKey(feed('x'.repeat(300))), /no valid/);
  const closed = feed(); closed.end(); await assert.rejects(readWindowKey(closed), /no session key/); await assert.rejects(readWindowKey(feed(), { waitMs: 20 }), /no session key/);
});

test('the page file: a new private file every time, holding only a ticket', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-page-'));
  try {
    const a = writePageFile({ dir, url: 'http://127.0.0.1:5000', ticket: T('a'), env: {} }), b = writePageFile({ dir, url: 'http://127.0.0.1:5000', ticket: T('b'), env: {} });
    assert.notEqual(a, b); assert.match(readFileSync(a, 'utf8'), new RegExp(`http://127\\.0\\.0\\.1:5000/#ticket=${T('a')}"`));
    if (process.platform !== 'win32') assert.equal(statSync(a).mode & 0o777, 0o600);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the browser on Windows: an administrator server asks the desktop to open the page and starts no browser itself', async () => {
  const ran = [], start = () => { throw new Error('started with administrator rights'); };
  const run = async (cmd, args) => { ran.push([cmd, Buffer.from(args.at(-1), 'base64').toString('utf16le')]); };
  assert.equal(await openInBrowser("C:\\Kim's app\\open-1.html", { elevated: true, platform: 'win32', start, run }), true);
  assert.match(ran[0][0], /^C:\\Windows\\System32\\.*powershell\.exe$/); assert.match(ran[0][1], /FindWindowSW.*ShellExecute\('C:\\Kim''s app\\open-1\.html'/);
  assert.equal(await openInBrowser('x', { elevated: true, platform: 'win32', start, run: async () => { throw new Error('no desktop'); } }), false, 'then the console shows the path');
});

test('the browser: on Linux only with a desktop; never as root', async (t) => {
  const started = [], start = (cmd, args, o) => { started.push({ cmd, args, o }); return { on(ev, fn) { if (ev === 'spawn') setImmediate(fn); return this; }, unref() {} }; };
  assert.equal(await openInBrowser('f', { platform: 'linux', env: {}, start }), false); assert.equal(started.length, 0);
  const uid = process.getuid; t.after(() => { if (uid) process.getuid = uid; else delete process.getuid; });
  process.getuid = () => 1000; assert.equal(await openInBrowser('f', { platform: 'linux', env: { DISPLAY: ':0' }, start }), true); assert.deepEqual([started[0].cmd, started[0].args], ['xdg-open', ['f']]);
  process.getuid = () => 0; const run = async () => ({ stdout: 'kim:x:1000:1000::/home/kim:/bin/bash\n' });
  assert.equal(await openInBrowser('f', { platform: 'linux', env: { DISPLAY: ':0' }, start, run }), false, 'root without sudo'); assert.equal(started.length, 1);
  assert.equal(await openInBrowser('f', { platform: 'linux', env: { DISPLAY: ':0', SUDO_UID: '1000', SUDO_GID: '1000', SECRET: 'x' }, start, run }), true);
  assert.equal(started[1].o.uid, 1000); assert.equal(started[1].o.env.HOME, '/home/kim'); assert.equal('SECRET' in started[1].o.env, false);
});

const dev = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', serial: 'SER1', model: 'M', size: 1e12, bus: 'NVMe', reportedUniqueId: 'U1' };
async function elevatedServer(fn, over = {}) {
  const did = [], note = (what) => async () => { did.push(what); return { ok: true, jobId: 'j1', stopping: true }; };
  const jobs = { busy: () => false, list: async () => [{ id: 'j1', state: 'running' }], status: async () => ({ id: 'j1', state: 'running' }), certificate: () => null, start: note('erase'), stop: note('stop') };
  const server = createServer({ discoverDevices: async () => [dev], platform: 'win32', allowErase: true, isAdmin: true, jobs, session: createSession({ key: KEY }), nvmeQuery: async () => ({ identifyController: { model: 'M', serial: 'ID1' } }),
    driveTools: { holders: async () => ({ ok: true }), prep: note('prep'), eject: note('eject'), prepare: note('prepare') }, selfTestRunner: note('selftest'), scanRunner: note('scan'), elevatedRead: note('read'), restart: note('restart'), ...over });
  await listenSafe(server); const port = server.address().port;
  // A plain HTTP client, as any program on the PC could use: every header is its own choice.
  const ask = (method, url, headers = {}, body = null) => new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, method, path: url, headers }, (res) => { let text = ''; res.on('data', (d) => { text += d; }); res.on('end', () => resolve({ status: res.statusCode, text, headers: res.headers })); });
    r.on('error', reject); r.end(body);
  });
  try { await fn({ ask, did, port }); } finally { server.close(); }
}
const as = (kind, more = {}) => ({ 'X-Flash-Eraser-Request': kind, 'Content-Type': 'application/json', ...more });

test('another program on the PC finds the key nowhere and can neither start nor stop anything', async () => {
  await elevatedServer(async ({ ask, did }) => {
    const inv = JSON.parse((await ask('GET', '/api/devices', as('devices'))).text), q = `?device=disk-1&snapshot=${inv.snapshotId}`;
    const pages = ['/', ...[...readFileSync(path.join(root, 'ui', 'index.html'), 'utf8').matchAll(/(?:src|href)="(\/[^"]+)"/g)].map((m) => m[1])];
    const gets = [...pages.map((p) => [p, '']), ['/api/session', 'session'], ['/api/drive/options', 'drive'], ['/api/erase/mode', 'erase'], ['/api/erase/jobs', 'erase'], ['/api/erase/job?id=j1', 'erase'], ['/api/running', 'running'], ['/api/devices', 'devices'], [`/api/drive/holders${q}`, 'drive'], [`/api/elevated${q}`, 'elevated'], ['/api/nothing', 'session']];
    assert.ok(pages.length > 8);
    for (const [url, kind] of gets) { const r = await ask('GET', url, as(kind)); assert.ok(!(r.text + JSON.stringify(r.headers)).includes(KEY), `${url} shows the key`); }
    const expected = driveIdentity(dev, 'ID1'), body = (o) => JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1', confirm: 'ERASE', expected, ...o });
    const acts = [['/api/erase', 'erase', body({ method: 'overwrite' })], ['/api/erase/stop?id=j1', 'erase', ''], ['/api/drive/action', 'drive', body({ action: 'prepare', opts: { fs: 'NTFS' } })], ['/api/drive/action', 'drive', body({ action: 'offline' })],
      ['/api/drive/tcg-lock', 'drive', body({ action: 'unlock', password: 'x' })], ['/api/selftest', 'selftest', body({ kind: 'short' })], ['/api/scan', 'scan', body({ mode: 'fingerprint' })], ['/api/session', 'session', JSON.stringify({ ticket: T('1') })], ['/api/session/resume', 'session', JSON.stringify({ ticket: T('1') })]];
    for (const key of [undefined, '', T('0'), KEY.slice(0, 63), 'ABCDE-12345']) for (const [url, kind, b] of acts) {
      const r = await ask('POST', url, as(kind, key === undefined ? {} : { 'X-Flash-Eraser-Session': key }), b); assert.equal(r.status, 403, `${url} with ${String(key).slice(0, 8)}`);
    }
    assert.equal((await ask('GET', `/api/elevated${q}`, as('elevated'))).status, 403);
    assert.deepEqual(did, [], 'nothing was reached');
    // The same requests with the key: the gate is the key, not something else in the way.
    const K = { 'X-Flash-Eraser-Session': KEY };
    assert.equal((await ask('POST', '/api/erase', as('erase', K), acts[0][2])).status, 202); assert.equal((await ask('POST', '/api/erase/stop?id=j1', as('erase', K))).status, 200); assert.deepEqual(did, ['erase', 'stop']);
    assert.equal((await ask('POST', '/api/erase', as('erase', { ...K, 'Sec-Fetch-Site': 'cross-site' }), acts[0][2])).status, 403, 'nor from another site');
  });
});

test('a running scan stops only with the key', async () => {
  let finish; const run = new Promise((r) => { finish = r; });
  await elevatedServer(async ({ ask }) => {
    const inv = JSON.parse((await ask('GET', '/api/devices', as('devices'))).text), K = { 'X-Flash-Eraser-Session': KEY };
    const { id } = JSON.parse((await ask('POST', '/api/scan', as('scan', K), JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1', mode: 'fingerprint' }))).text); assert.ok(id);
    assert.equal((await ask('POST', `/api/scan/stop?id=${id}`, as('scan'))).status, 403); assert.equal((await ask('POST', `/api/scan/stop?id=${id}`, as('scan', K))).status, 200);
    finish({ ok: false, error: 'stopped' }); await flush();
  }, { scanRunner: () => run });
});

test('a request cannot use the command line form that compares one serial only', async () => {
  assert.equal(shownDrive(null), null); assert.match(sameDrive(shownDrive({ anySerial: 'SER1' }), driveIdentity(dev)), /No serial or unique ID/);
  await elevatedServer(async ({ ask, did }) => {
    const inv = JSON.parse((await ask('GET', '/api/devices', as('devices'))).text);
    const r = await ask('POST', '/api/drive/action', as('drive', { 'X-Flash-Eraser-Session': KEY }), JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1', action: 'prepare', opts: { fs: 'NTFS' }, confirm: 'ERASE', expected: { anySerial: 'SER1' } }));
    assert.equal(r.status, 409, r.text); assert.deepEqual(did, []);
  });
});

test('the Opal lock request reaches its route: with the key it is answered, not refused as a method', async () => {
  await elevatedServer(async ({ ask }) => {
    const inv = JSON.parse((await ask('GET', '/api/devices', as('devices'))).text);
    const r = await ask('POST', '/api/drive/tcg-lock', as('drive', { 'X-Flash-Eraser-Session': KEY }), JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1', action: 'none' }));
    assert.equal(r.status, 400); assert.match(r.text, /status, lock or unlock/);
  });
});

test('the page: one ticket gives the key; a second program with the same ticket ends the session', async () => {
  const session = createSession({ key: KEY });
  await elevatedServer(async ({ ask }) => {
    const post = async (url, ticket, more) => ask('POST', url, as('session', more), JSON.stringify({ ticket })), K = { 'X-Flash-Eraser-Session': KEY };
    const t = session.ticket(); assert.deepEqual(JSON.parse((await post('/api/session', t)).text), { key: KEY });
    assert.deepEqual(JSON.parse((await ask('GET', '/api/session', as('session', K))).text), { needed: true, ok: true });
    assert.equal((await post('/api/session/resume', T('7'), K)).status, 200); assert.equal(JSON.parse((await post('/api/session', T('7'))).text).key, KEY);
    assert.equal((await post('/api/session', t)).status, 403); assert.deepEqual(JSON.parse((await ask('GET', '/api/session', as('session', K))).text), { needed: true, ok: false });
    assert.equal((await ask('POST', '/api/session', { 'Content-Type': 'application/json' }, '{}')).status, 403, 'header required'); assert.equal((await ask('GET', '/api/session/resume', as('session'))).status, 405);
  }, { session });
});

// The page script: a fake window around the real session-ui.js.
async function page({ hash = '', stored = null, answers = [], s = { needed: true, ok: true }, claim = null, claimRun = T('1'), storage = true } = {}) {
  let reloads = 0; const store = new Map(stored ? [['flash-eraser-next-load', stored]] : []), replaced = [];
  const p = await loadPanel('session-ui.js', { globals: { TextEncoder, location: { hash, pathname: '/', reload: () => { reloads++; } }, history: { replaceState: (...a) => replaced.push(a[2]) }, crypto: webcrypto, Uint8Array, Uint32Array,
    sessionStorage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => { if (!storage) throw new Error('blocked'); store.set(k, v); }, removeItem: (k) => store.delete(k) } }, fetch: (url, o) => (claim && String(o.body).includes('"secret"') ? { body: { key: claim(), run: claimRun } } : o.method === 'POST' && url === '/api/session' ? answers.shift() ?? { status: 403, body: {} } : { body: url === '/api/session' ? s : {} }) });
  await flush(); return { p, store, replaced, reloads: () => reloads, key: async () => (await p.ctx.flashEraserSession.headers())['X-Flash-Eraser-Session'] };
}
test('page script: trades the ticket for the key, takes it out of the address, and stores neither', async () => {
  const x = await page({ hash: `#ticket=${T('a')}`, answers: [{ body: { key: KEY } }] });
  assert.equal(await x.key(), KEY); assert.deepEqual(x.replaced, ['/']); assert.equal(x.store.size, 0); assert.equal(x.p.q('#session-lost').hidden, true);
  assert.equal(x.p.calls[0].body.ticket, T('a')); assert.match(x.p.calls[0].body.check, /^\d{4}$/); assert.equal(x.p.q('#session-check').textContent, x.p.calls[0].body.check, 'the page shows the number it sent');
});
test('page script: leaving stores a new one-time ticket, never the key; the next load uses and removes it', async () => {
  const x = await page({ hash: `#ticket=${T('a')}`, answers: [{ body: { key: KEY } }] }); await x.key();
  x.p.leave(); await flush(); const left = x.store.get('flash-eraser-next-load'), sent = x.p.calls.at(-1);
  assert.match(left, KEY_RE); assert.notEqual(left, KEY); assert.equal(sent.url, '/api/session/resume'); assert.equal(sent.body.ticket, left); assert.equal(sent.opts.keepalive, true); assert.equal(sent.opts.headers['X-Flash-Eraser-Session'], KEY);
  const none = await page({ s: { needed: true, ok: false } }); none.p.leave(); assert.equal(none.store.size, 0, 'a page without the key leaves nothing');
  const again = await page({ stored: T('b'), answers: [{ status: 403, body: {} }, { body: { key: KEY } }] });
  assert.equal(await again.key(), KEY, 'asks again while the last page hands its ticket in'); assert.equal(again.store.size, 0);
});
test('page script: a page opened by hand says it cannot start anything; an ordinary session says nothing', async () => {
  const lost = await page({ s: { needed: true, ok: false } }); assert.equal(await lost.key(), undefined); assert.equal(lost.p.q('#session-lost').hidden, false); assert.equal(lost.p.calls.length, 1, 'no ticket: nothing is asked for');
  
  const app = await page({ s: { needed: true, ok: true } }); assert.equal(app.p.q('#session-lost').hidden, true, 'the app window: the launcher adds the key');
  const plain = await page({ s: { needed: false, ok: false } }); assert.equal(plain.p.q('#session-lost').hidden, true);
});

// The real process: what it prints and leaves on disk. --allow-erase without administrator rights: the runner itself
// refuses every erase, and no request is sent here that would start one.
async function realServer(args, feed, fn, { env = {}, terminal = false } = {}) {
  const cmd = [process.execPath, 'src/server/server.js', ...args], [exe, ...argv] = terminal ? ['script', '-qec', `exec ${cmd.map(shQuote).join(' ')}`, '/dev/null'] : cmd;
  const child = spawn(exe, argv, { cwd: root, stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, DISPLAY: '', WAYLAND_DISPLAY: '', ...env } });
  let out = ''; child.stdout.on('data', (d) => { out += d; }); child.stderr.on('data', (d) => { out += d; });
  const ended = new Promise((r) => child.on('exit', r)); if (feed != null) child.stdin.write(feed);
  try { for (let i = 0; i < 400 && !/Flash Eraser: http/.test(out) && child.exitCode === null; i++) await new Promise((r) => setTimeout(r, 50)); await fn({ out: () => out, url: /Flash Eraser: (http\S+)/.exec(out)?.[1], child, ended }); }
  finally { child.kill(); await ended; }
}
test('the app window: the server takes the key from stdin and never prints or stores it', async () => {
  dataDir('tmp');
  const before = new Set(readdirSync(path.join(root, 'data', 'tmp'), { withFileTypes: true }).map((e) => e.name));
  await realServer(['--allow-erase', '--window-key'], `${KEY}\n`, async ({ out, url }) => {
    assert.ok(url, out()); const get = async (headers) => (await fetch(`${url}/api/session`, { headers: { 'X-Flash-Eraser-Request': 'session', ...headers } })).json();
    assert.deepEqual(await get({}), { needed: true, ok: false }); assert.deepEqual(await get({ 'X-Flash-Eraser-Session': KEY }), { needed: true, ok: true });
    assert.ok(!out().includes(KEY)); assert.doesNotMatch(out(), /code|open-/i);
    for (const e of readdirSync(path.join(root, 'data', 'tmp'), { withFileTypes: true })) if (e.isFile() && !before.has(e.name)) assert.ok(!readFileSync(path.join(root, 'data', 'tmp', e.name), 'utf8').includes(KEY), e.name);
  });
  await realServer(['--allow-erase', '--window-key'], 'nonsense\n', async ({ out, ended }) => { assert.equal(await ended, 1); assert.match(out(), /no valid session key/); });
});
test('a server for a browser prints no key and no ticket, only where the page file is', { skip: process.platform === 'win32' ? 'on Windows this would open the browser' : process.getuid() === 0 ? 'root gives no page file here' : false }, async () => {
  await realServer(['--allow-erase'], null, async ({ out, url }) => {
    for (let i = 0; i < 100 && !/open-/.test(out()); i++) await new Promise((r) => setTimeout(r, 50));
    const file = /(\/[^\n']*open-[0-9a-f]{16}\.html)/.exec(out())?.[1]; assert.ok(file, out()); assert.doesNotMatch(out(), /[0-9a-f]{64}/);
    const ticket = /ticket=([0-9a-f]{64})/.exec(readFileSync(file, 'utf8'))[1];
    const r = await fetch(`${url}/api/session`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'session' }, body: JSON.stringify({ ticket }) }); assert.match((await r.json()).key, KEY_RE);
  });
});

test('who may open the page file, and when the console asks first', (t) => {
  const uid = process.getuid; t.after(() => { if (uid) process.getuid = uid; else delete process.getuid; }); const env = { SUDO_UID: '1000', SUDO_GID: '1000' };
  const no = { ask: false, byRoot: false };
  for (const terminal of [true, false]) assert.deepEqual(pageAccess({ platform: 'win32', env: {}, terminal }), { ...no, ask: true });
  process.getuid = () => 0;
  assert.deepEqual(pageAccess({ platform: 'linux', env, terminal: true }), { ask: true, byRoot: false });
  assert.deepEqual(pageAccess({ platform: 'linux', env, terminal: false }), { ...no, byRoot: true });
  for (const e of [{}, { SUDO_UID: '0', SUDO_GID: '0' }]) assert.deepEqual(pageAccess({ platform: 'linux', env: e, terminal: true }), { ...no, byRoot: true }, 'root itself');
  process.getuid = () => 1000; assert.deepEqual(pageAccess({ platform: 'linux', env, terminal: true }), no, 'not root');
});

// Under sudo the server is root and the page belongs to an ordinary user, whose other programs can read what the
// user can read. A real server runs here, as root, with the variables sudo sets and nothing on a drive.
const asRoot = { skip: process.platform === 'win32' || process.getuid() !== 0 ? 'needs root on Linux' : false }, SUDO = { SUDO_UID: '1000', SUDO_GID: '1000' };
const until = async (ok) => { for (let i = 0; i < 100 && !ok(); i++) await new Promise((r) => setTimeout(r, 50)); return ok(); };
const pageFile = async (out) => {
  const find = () => /\/[^\r\n']*open-[0-9a-f]{16}\.html/.exec(out())?.[0]; const file = await until(find); assert.ok(file, out());
  return { file, ticket: /ticket=([0-9a-f]{64})/.exec(readFileSync(file, 'utf8'))[1] };
};
const trade = async (url, ticket, check) => (await fetch(`${url}/api/session`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'session' }, body: JSON.stringify({ ticket, check }) })).json();
test('under sudo in a terminal: a program that reads the page file gets no key without a yes in that terminal', asRoot, async () => {
  await realServer(['--allow-erase'], null, async ({ out, url, child }) => {
    const first = await pageFile(out); assert.equal(statSync(first.file).uid, 1000, 'the user can open it');
    let got = null; const thief = trade(url, first.ticket, '4821').then((r) => { got = r; });
    await until(() => got || /number 4821/.test(out())); assert.equal(got?.key, undefined, 'no key before the yes'); assert.ok(new RegExp(`number 4821.*address starts with ${url}/,`).test(out()), out());
    child.stdin.write('\n'); await thief; assert.equal(got.key, undefined, 'Enter alone refuses');
    const shown = out().length; child.stdin.write('\n'); const second = await pageFile(() => out().slice(shown)); assert.notEqual(second.ticket, first.ticket);
    const owner = trade(url, second.ticket, '0007'); assert.ok(await until(() => /number 0007/.test(out())), out());
    child.stdin.write('y\n'); assert.match((await owner).key, KEY_RE); assert.doesNotMatch(out(), /[0-9a-f]{64}/);
  }, { env: SUDO, terminal: true });
});
for (const [name, more] of [['under sudo without a terminal', { env: SUDO }], ['root without sudo', { env: { SUDO_UID: '', SUDO_GID: '' }, terminal: true }]]) test(`${name}: a page is let in by a file only root can make, and what the command shows helps no other program`, asRoot, async () => {
  await realServer(['--allow-erase'], null, async ({ out, url }) => {
    assert.ok(await until(() => out().includes(`Open ${url} in your browser`)), out()); assert.ok(out().includes(`only if the browser's address starts with ${url}/`), out()); assert.doesNotMatch(out(), /open-[0-9a-f]|ticket|[0-9a-f]{64}/);
    const s = statSync('/run/flash-eraser'); assert.equal(s.uid, 0); assert.equal(s.mode & 0o777, 0o700);
    const post = async (body) => (await fetch(`${url}/api/session`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'session' }, body: JSON.stringify(body) })).json();
    const { run, ...rest } = await (await fetch(`${url}/api/session`, { headers: { 'X-Flash-Eraser-Request': 'session' } })).json(); assert.match(run, KEY_RE); assert.deepEqual(rest, { needed: true, ok: false });
    const secret = randomBytes(32).toString('hex'), code = pageCode(run, secret); assert.equal((await post({ secret })).key, null, 'not before root ran the command');
    writeFileSync(`/run/flash-eraser/yes-${code}`, '');
    for (const other of [code, code + code, randomBytes(32).toString('hex'), `../${code}`, null]) assert.equal((await post({ secret: other })).key, null, String(other));
    assert.match((await post({ secret })).key, KEY_RE); assert.equal(existsSync(`/run/flash-eraser/yes-${code}`), false); assert.equal((await post({ secret })).key, null, 'a yes counts once');
  }, more);
});
test('a server with a page file answers no secret', () => { const s = createSession({ key: KEY }); assert.equal(s.run, null); assert.equal(s.claim(T('a')), null); });
test('a yes for a page of an earlier server run lets nobody in', () => {
  const files = new Set(), start = () => createSession({ rootSaidYes: (c) => files.delete(c) }), a = start(), b = start();
  files.add(pageCode(a.run, T('a'))); assert.equal(b.claim(T('a')), null); assert.match(a.claim(T('a')), KEY_RE); assert.equal(a.claim(T('a')), null);
});
test('page script: a restarted server is said and gets the secret no more; a server that cannot let pages in says why; no storage, no reload', async () => {
  const x = await page({ s: { needed: true, ok: false, run: T('1') }, claim: () => null, claimRun: T('2') }), sent = () => x.p.calls.filter((c) => c.body?.secret).length;
  await until(() => /Reload this page/.test(x.p.q('#session-how').textContent)); assert.equal(sent(), 1); assert.equal(x.p.q('#session-command').hidden, true); await new Promise((d) => setTimeout(d, 1300)); assert.equal(sent(), 1);
  const bad = await page({ s: { needed: true, ok: false, problem: 'No folder.' } }); await bad.key(); assert.equal(bad.p.q('#session-how').textContent, 'No folder.');
  const bare = await page({ s: { needed: true, ok: false, run: T('1') }, claim: () => KEY, storage: false }); await until(() => bare.p.q('#session-lost').hidden); assert.equal(await bare.key(), KEY); assert.equal(bare.reloads(), 0);
});
test('page script: with no terminal to ask in, the page shows the command for its own secret, asks until root ran it, then loads again with the key', async () => {
  let asked = 0; const x = await page({ s: { needed: true, ok: false, run: T('1') }, claim: () => (++asked < 2 ? null : KEY) });
  await until(() => x.reloads()); const body = x.p.calls.filter((c) => c.body?.secret).map((c) => c.body.secret);
  assert.match(body[0], KEY_RE); assert.ok(body.every((b) => b === body[0])); assert.equal(x.p.q('#session-command').textContent, `sudo touch /run/flash-eraser/yes-${pageCode(T('1'), body[0])}`); assert.equal(x.p.q('#session-command').hidden, false);
  assert.ok(!x.p.q('#session-command').textContent.includes(body[0])); assert.equal(x.reloads(), 1); assert.equal(await x.key(), KEY);
});
