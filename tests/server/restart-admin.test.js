import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { randomUUID } from 'node:crypto';
import { restartAsAdmin, restartScript, reportOpened, openedFile } from '../../src/server/restart-admin.js';
import { psQuote, cleanServerEnv } from '../../src/server/elevated-paths.js';
import { createServer, createDiskLeases } from '../../src/server/server.js';
import { listenSafe } from '../../src/server/listen-safe.js';

// No test here starts anything as administrator: the starter is always a fixture.
const root = 'C:\\Flash Eraser';
const withDir = async (fn) => { const dir = mkdtempSync(path.join(tmpdir(), 'fe-restart-')); try { return await fn(dir); } finally { rmSync(dir, { recursive: true, force: true }); } };
const withServer = async (o, fn) => { const s = createServer(o); await listenSafe(s); try { return await fn(`http://127.0.0.1:${s.address().port}`, s); } finally { await new Promise((r) => s.close(r)); } };
const post = (base) => fetch(`${base}/api/elevate`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'elevate' } });

test('restart script: only --allow-erase and the restart id are passed; the launcher is preferred', () => {
  const id = randomUUID();
  const exe = restartScript({ root, id, exists: (p) => p.endsWith('flash-eraser.exe') });
  assert.match(exe, /-FilePath '[^']*flash-eraser\.exe'/); assert.ok(exe.includes(`-ArgumentList '--allow-erase --opened-id ${id}' `));
  const node = restartScript({ root, id, exists: () => false, node: 'C:\\n\\node.exe' });
  assert.match(node, /-FilePath 'C:\\Windows\\System32\\cmd\.exe'/); assert.ok(node.includes('set "NODE_OPTIONS=" &'), 'Node settings are cleared before Node starts');
  assert.ok(node.includes(`"C:\\n\\node.exe" "${path.join(root, 'src', 'server', 'server.js')}" "--allow-erase" "--opened-id" "${id}" "--open"`), 'the path to server.js is quoted, so a space does not split it');
});

test('the server keeps no variable that loads code, and sets the system ones itself', () => {
  const planted = { COR_ENABLE_PROFILING: '1', COR_PROFILER_PATH: 'C:\\x.dll', COMPLUS_Version: 'x', DOTNET_STARTUP_HOOKS: 'C:\\x.dll', NODE_OPTIONS: '-r x', OPENSSL_CONF: 'x', PSModulePath: 'C:\\x', Path: 'C:\\x', SystemRoot: 'C:\\x', ComSpec: 'C:\\x.exe', ProgramData: 'C:\\x' };
  const env = cleanServerEnv({ env: { ...planted, Port: '5001', USERPROFILE: 'C:\\Users\\kim', TEMP: 'C:\\t' }, exists: () => true });
  for (const v of Object.values(planted).filter((v) => v !== '1')) assert.ok(!Object.values(env).includes(v), v);
  assert.equal('COR_ENABLE_PROFILING' in env, false); assert.equal(env.SystemRoot, 'C:\\Windows'); assert.equal(env.PATH.split(';')[0], 'C:\\Windows\\System32'); assert.match(env.PSModulePath, /^C:\\Windows\\System32/);
  assert.equal(env.Port, '5001'); assert.equal(env.USERPROFILE, 'C:\\Users\\kim');
});

test('restart script: straight and curly quotes in a path stay inside the string', { skip: process.platform !== 'win32' }, () => {
  for (const s of ["C:\\Kim's app", 'C:\\Kim\u2019s app', "a\u2018b\u201ac\u201bd'; 'x"]) {
    const script = `[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(${psQuote(s)}))`;
    const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { encoding: 'utf8' });
    assert.equal(Buffer.from(out.trim(), 'base64').toString('utf8'), s);
  }
});

test('restart: done only once the second copy reports its page, and the report file is removed', () => withDir(async (dir) => {
  const id = randomUUID(); let settled = false;
  const p = restartAsAdmin({ root, id, dir, run: async () => {}, pollMs: 5, waitMs: 5000 }).then((r) => { settled = true; return r; });
  await new Promise((r) => setTimeout(r, 60)); assert.equal(settled, false);
  writeFileSync(openedFile(id, dir), '');
  assert.deepEqual(await p, { ok: true }); assert.deepEqual(readdirSync(dir), []);
}));

test('restart: No, another failure and a copy that never opens each say so', () => withDir(async (dir) => {
  const go = (run) => restartAsAdmin({ root, id: randomUUID(), dir, run, pollMs: 5, waitMs: 20 });
  assert.match((await go(async () => { throw Object.assign(new Error('x'), { stderr: 'The operation was canceled by the user.' }); })).error, /prompt was declined/);
  assert.match((await go(async () => { throw Object.assign(new Error('x'), { stderr: 'File not found\nat line 1' }); })).error, /did not start .*: File not found$/);
  assert.match((await go(async () => {})).error, /did not open/);
}));

test('second copy: reports the first page request only, and refuses a bad id', () => withDir(async (dir) => {
  const id = randomUUID(), file = openedFile(id, dir);
  const s = http.createServer((q, r) => r.end('ok')); reportOpened(s, id, { dir });
  assert.throws(() => reportOpened(s, '..\\x', { dir }), /bad restart id/);
  await listenSafe(s);
  try {
    const base = `http://127.0.0.1:${s.address().port}`;
    await (await fetch(`${base}/app.js`)).text(); assert.equal(existsSync(file), false);
    await (await fetch(`${base}/`)).text(); assert.equal(existsSync(file), true);
    rmSync(file); await (await fetch(`${base}/`)).text(); assert.equal(existsSync(file), false);
  } finally { await new Promise((r) => s.close(r)); }
}));

test('/api/elevate: one prompt at a time, the refusal reaches the page, and it can be tried again', async () => {
  let calls = 0, answer;
  await withServer({ platform: 'win32', restart: () => { calls++; return new Promise((r) => { answer = r; }); } }, async (base) => {
    const first = post(base); while (!answer) await new Promise((r) => setTimeout(r, 5));
    assert.equal((await post(base)).status, 409); assert.equal(calls, 1);
    answer({ error: 'The administrator prompt was declined.' });
    const r = await first; assert.equal(r.status, 403); assert.match((await r.json()).error, /declined/);
    answer = null; const again = post(base); while (!answer) await new Promise((r) => setTimeout(r, 5));
    answer({ ok: true }); assert.deepEqual(await (await again).json(), { ok: true, busy: false }); assert.equal(calls, 2);
  });
});

test('/api/elevate: a running job refuses the restart; Linux never starts one', async () => {
  let calls = 0, scanStarted, endScan; const started = new Promise((r) => { scanStarted = r; });
  const restart = async () => { calls++; return { ok: true }; };
  const drive = { id: 'd', path: '\\\\.\\PhysicalDrive9', serial: 'FIXTURE1', reportedUniqueId: 'u', model: 'Fixture', size: 1e9 };
  await withServer({ platform: 'win32', restart, discoverDevices: async () => [{ ...drive }], scanRunner: () => new Promise((r) => { endScan = () => r({ ok: true }); scanStarted(); }) }, async (base) => {
    const { snapshotId } = await (await fetch(`${base}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    const s = await fetch(`${base}/api/scan`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'scan', 'Content-Type': 'application/json' }, body: JSON.stringify({ snapshot: snapshotId, device: 'd', mode: 'quick' }) });
    assert.ok(s.ok, await s.text()); await started;
    const r = await post(base); assert.equal(r.status, 409); assert.match((await r.json()).error, /job is running/); assert.equal(calls, 0);
    const running = () => fetch(`${base}/api/running`, { headers: { 'X-Flash-Eraser-Request': 'running' } });
    assert.equal((await fetch(`${base}/api/running`)).status, 403);
    assert.equal(await (await running()).text(), '{"running":"scan"}', 'the launcher reads this exact text');
    endScan(); await new Promise((d) => setTimeout(d, 50));
    assert.equal(await (await running()).text(), '{"running":null}');
  });
  await withServer({ platform: 'linux', restart }, async (base) => { assert.equal((await post(base)).status, 400); assert.equal(calls, 0); });
});

test('disk leases: running() follows live leases only, and names an erase first', () => {
  const l = createDiskLeases(); assert.equal(l.running(), null);
  const a = l.acquire({ id: 'a' }, 'scan'); assert.equal(l.running(), 'scan');
  const b = l.acquire({ id: 'b' }, 'erase'); let on = true; b.holdWhile(() => on); assert.equal(l.running(), 'erase');
  on = false; assert.equal(l.running(), 'scan'); a.release(); assert.equal(l.running(), null);
});
