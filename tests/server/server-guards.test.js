import { createSession } from '../../src/server/session.js';
import { listenSafe } from '../../src/server/listen-safe.js';
// Server guards from the 2026-11-22 audit: one per-disk lease for erase, scan, drive actions and
// Self-test, the session key on elevated routes when the server is elevated, and the request header on GET /api/devices. Mocks only: no helper is launched
// and no command reaches a drive.
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer, createDiskLeases } from '../../src/server/server.js';

// Scans started here write their reports to this test-owned folder (never the app's data\scans); it
// is removed after every test in this file, when the detached scan runs have ended.
const SCAN_DIR = mkdtempSync(join(tmpdir(), 'fe-guards-scans-'));
after(() => rmSync(SCAN_DIR, { recursive: true, force: true }));

const CODE = 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12';
const dev = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', serial: 'SER1', model: 'M', size: 1e12, bus: 'NVMe', reportedUniqueId: 'U1' };
const dev2 = { id: 'disk-2', path: '\\\\.\\PhysicalDrive2', serial: 'SER2', model: 'M', size: 1e12, bus: 'NVMe', reportedUniqueId: 'U2' };
const idle = { current: 'none', currentPercent: 0, results: [] };
const info = { status: 'reported', identity: { result: 'match' }, identifyController: { model: 'M', serial: 'ID1', oacs: { deviceSelfTest: true, formatNvm: false, securitySendReceive: false }, sanicap: { cryptoErase: false, blockErase: false, overwrite: false }, fna: {}, selfTestMinutes: 30 }, logs: { selfTest: idle } };
const scanDone = { ok: true, offset: 0, length: 1, BytesRead: 1, Seconds: 1, ZeroBlocks: 1, FfBlocks: 0, DataBlocks: 0, MismatchBlocks: 0, UnreadableSectors: 0 };

// One controllable gate per operation kind: the first call of a kind waits until released.
function gates() {
  const g = {};
  for (const k of ['erase', 'scan', 'prepare', 'selftest']) {
    let release; const p = new Promise((r) => { release = r; });
    g[k] = { calls: 0, p, release, done: false };
  }
  g.releaseAll = () => { for (const k of ['erase', 'scan', 'prepare', 'selftest']) { g[k].done = true; g[k].release(); } };
  return g;
}

async function withServer(opts, fn) {
  const g = gates();
  let jobRunning = false;
  const jobs = { busy: () => jobRunning, list: async () => [], status: async () => null, certificate: () => null,
    start: async () => { g.erase.calls++; await g.erase.p; jobRunning = !g.erase.jobEnded; return { jobId: 'j1' }; } };
  g.endJob = () => { g.erase.jobEnded = true; jobRunning = false; };
  const server = createServer({ discoverDevices: async () => [dev, dev2], platform: 'win32', allowErase: true, session: createSession({ key: CODE }), jobs, nvmeQuery: async () => info, scanDir: SCAN_DIR,
    scanRunner: async () => { g.scan.calls++; await g.scan.p; return scanDone; },
    driveTools: { holders: async () => ({ ok: true }), prep: async () => ({ ok: true }), eject: async () => ({ ok: true }), prepare: async () => { g.prepare.calls++; await g.prepare.p; return { ok: true }; } },
    selfTestRunner: async (a) => { g.selftest.calls++; await g.selftest.p; return { ok: true, kind: a.kind, serial: a.serial, log: idle }; },
    ...opts });
  await listenSafe(server);
  const b = `http://127.0.0.1:${server.address().port}`;
  try {
    const inv = await (await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    const C = { 'X-Flash-Eraser-Session': CODE, 'Content-Type': 'application/json' };
    const send = (kind, device = 'disk-1', code = C) => {
      const steps = { confirm: 'ERASE', expected: driveIdentity(device === 'disk-1' ? dev : dev2, 'ID1') };
      const body = (o) => JSON.stringify({ snapshot: inv.snapshotId, device, ...o });
      if (kind === 'erase') return fetch(`${b}/api/erase`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'erase', ...code }, body: body({ method: 'overwrite', ...steps }) });
      if (kind === 'scan') return fetch(`${b}/api/scan`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'scan', ...code }, body: body({ mode: 'fingerprint' }) });
      if (kind === 'prepare') return fetch(`${b}/api/drive/action`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'drive', ...code }, body: body({ action: 'prepare', ...steps, opts: { fs: 'NTFS' } }) });
      if (kind === 'selftest') return fetch(`${b}/api/selftest`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'selftest', ...code }, body: body({ kind: 'short' }) });
      throw new Error(kind);
    };
    await fn({ b, inv, send, g, C, server });
  } finally { g.releaseAll(); server.close(); }
}
const until = async (cond) => { for (let i = 0; !cond() && i < 400; i++) await new Promise((r) => setTimeout(r, 5)); assert.ok(cond(), 'timed out'); };
const firstOf409 = (ps) => new Promise((resolve, reject) => { const t = setTimeout(() => reject(new Error('no 409 within 3 s')), 3000); ps.forEach((p) => p.then((r) => { if (r.status === 409) { clearTimeout(t); resolve(r); } }, () => {})); });

const KINDS = ['erase', 'scan', 'prepare', 'selftest'];
const PAIRS = KINDS.flatMap((a) => KINDS.map((c) => [a, c]));

test('two device actions fired at once on the same disk: one runs, the other gets 409 (every pair)', async () => {
  for (const [a, c] of PAIRS) {
    await withServer({}, async ({ send, g }) => {
      const p1 = send(a), p2 = send(c);
      const loser = await firstOf409([p1, p2]);
      const e = await loser.json(); assert.match(e.error, /already running on this disk/, `${a}+${c}`);
      g.releaseAll(); g.endJob();
      const statuses = (await Promise.all([p1, p2])).map((r) => r.status).sort();
      assert.equal(statuses.filter((s) => s === 409).length, 1, `${a}+${c}: ${statuses}`);
      assert.ok(statuses.some((s) => s >= 200 && s < 300), `${a}+${c}: ${statuses}`);
      const ran = KINDS.reduce((n, k) => n + g[k].calls, 0);
      assert.equal(ran, 1, `${a}+${c}: only one operation reached its runner`);
    });
  }
});

test('the lease is per disk; it is held for a running erase job and a running scan, and freed after', async () => {
  await withServer({}, async ({ send, g }) => {
    // Erase job on disk-1: the POST returns 202 but the job runs on; disk-1 stays leased.
    g.erase.release();
    assert.equal((await send('erase')).status, 202);
    assert.equal((await send('selftest')).status, 409, 'self-test while the erase job runs');
    assert.equal((await send('scan')).status, 409, 'scan while the erase job runs');
    // Another disk is free.
    g.selftest.release();
    assert.equal((await send('selftest', 'disk-2')).status, 200, 'other disk not blocked');
    g.endJob();
    g.scan.release();
    assert.equal((await send('scan')).status, 202, 'free once the job ended');
    await until(() => g.scan.calls === 1);
  });
  await withServer({}, async ({ send, g, b }) => {
    // A scan holds the lease until its detached run ends.
    const r = await send('scan'); assert.equal(r.status, 202); const { id } = await r.json();
    await until(() => g.scan.calls === 1);
    assert.equal((await send('prepare')).status, 409, 'prepare during a scan');
    assert.equal((await (await fetch(`${b}/api/scan/active`, { headers: { 'X-Flash-Eraser-Request': 'scan' } })).json()).id, id);
    g.scan.release();
    for (let i = 0; i < 100; i++) { const s = await (await fetch(`${b}/api/scan?id=${id}`, { headers: { 'X-Flash-Eraser-Request': 'scan' } })).json(); if (s.state !== 'waiting' && s.state !== 'running') break; await new Promise((x) => setTimeout(x, 5)); }
    g.prepare.release();
    assert.equal((await send('prepare')).status, 200, 'free after the scan');
    assert.equal((await (await fetch(`${b}/api/scan/active`, { headers: { 'X-Flash-Eraser-Request': 'scan' } })).json()).id, null);
  });
});

test('an erase start error and a throwing runner both free the lease', async () => {
  let n = 0;
  const jobs = { busy: () => false, list: async () => [], status: async () => null, certificate: () => null,
    start: async () => { n++; if (n === 1) return { error: 'Method not available now', status: 409 }; throw new Error('boom'); } };
  await withServer({ jobs }, async ({ send, g }) => {
    assert.equal((await send('erase')).status, 409);
    assert.equal((await send('erase')).status, 500);
    g.selftest.release();
    assert.equal((await send('selftest')).status, 200, 'lease freed after both errors');
  });
  await withServer({ scanRunner: async () => { throw new Error('scan exploded'); } }, async ({ send, b }) => {
    const r = await send('scan'); assert.equal(r.status, 202); const { id } = await r.json();
    for (let i = 0; i < 100; i++) { const s = await (await fetch(`${b}/api/scan?id=${id}`, { headers: { 'X-Flash-Eraser-Request': 'scan' } })).json(); if (s.state === 'failed') break; await new Promise((x) => setTimeout(x, 5)); }
    const again = await send('scan'); assert.equal(again.status, 202, 'freed after a failed scan');
  });
});

test('createDiskLeases keys by disk id, path and serial; release is idempotent; a hold-while check frees it lazily', () => {
  const L = createDiskLeases();
  const a = L.acquire(dev, 'scan'); assert.ok(!a.error);
  assert.match(L.acquire({ id: 'other', path: dev.path }, 'erase').error, /scan/, 'same path, different id');
  assert.match(L.acquire({ id: 'x', path: 'y', serial: ' ser1 ' }, 'erase').error, /scan/, 'same serial, any case');
  assert.ok(!L.acquire(dev2, 'erase').error, 'a different disk is free');
  a.release(); a.release();
  let busy = true; const e = L.acquire(dev, 'erase'); e.holdWhile(() => busy);
  assert.ok(L.acquire(dev, 'scan').error); busy = false;
  assert.ok(!L.acquire(dev, 'scan').error, 'freed once the job reports not busy');
  const t = createDiskLeases(); const x = t.acquire(dev, 'erase'); x.holdWhile(() => { throw new Error('?'); });
  assert.ok(t.acquire(dev, 'scan').error, 'a hold check that throws keeps the disk leased (fail closed)');
});

test('createDiskLeases holder(): the kind of a live lease on any of the disk identifiers, else null; ended holds read null; a throwing check reads held', () => {
  const L = createDiskLeases();
  assert.equal(L.holder(dev), null);
  const a = L.acquire(dev, 'scan');
  assert.equal(L.holder(dev), 'scan'); assert.equal(L.holder({ id: 'x', serial: ' ser1 ' }), 'scan', 'by serial, any case'); assert.equal(L.holder(dev2), null);
  a.release(); assert.equal(L.holder(dev), null);
  let busy = true; L.acquire(dev, 'erase').holdWhile(() => busy);
  assert.equal(L.holder(dev), 'erase'); busy = false; assert.equal(L.holder(dev), null, 'job ended: free');
  L.acquire(dev2, 'self-test').holdWhile(() => { throw new Error('?'); }); assert.equal(L.holder(dev2), 'self-test');
  assert.equal(L.holder({}), null, 'no identifier');
});

test('/api/devices: each entry reports leased (erase, scan, selftest, drive-action or null) from the disk leases', async () => {
  const leasedOf = async (b) => Object.fromEntries((await (await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json()).devices.map((d) => [d.id, d.leased]));
  await withServer({}, async ({ b, inv, send, g }) => {
    assert.deepEqual(inv.devices.map((d) => d.leased), [null, null], 'nothing in use');
    g.erase.release(); assert.equal((await send('erase')).status, 202);
    assert.deepEqual(await leasedOf(b), { 'disk-1': 'erase', 'disk-2': null });
    g.endJob(); assert.deepEqual(await leasedOf(b), { 'disk-1': null, 'disk-2': null }, 'freed when the job ends');
    const st = send('selftest', 'disk-2'); await until(() => g.selftest.calls === 1);
    assert.equal((await leasedOf(b))['disk-2'], 'selftest');
    g.selftest.release(); await st;
    const pr = send('prepare'); await until(() => g.prepare.calls === 1);
    assert.equal((await leasedOf(b))['disk-1'], 'drive-action');
    g.prepare.release(); await pr;
    const sc = await send('scan'); assert.equal(sc.status, 202); await until(() => g.scan.calls === 1);
    assert.equal((await leasedOf(b))['disk-1'], 'scan');
    g.scan.release(); const { id } = await sc.json();
    for (let i = 0; i < 100; i++) { const s = await (await fetch(`${b}/api/scan?id=${id}`, { headers: { 'X-Flash-Eraser-Request': 'scan' } })).json(); if (s.state !== 'waiting' && s.state !== 'running') break; await new Promise((x) => setTimeout(x, 5)); }
    assert.deepEqual(await leasedOf(b), { 'disk-1': null, 'disk-2': null });
  });
});

test('when the server is elevated, self-test, scan and administrator read need the session key (403 without it)', async () => {
  const elevatedRead = async () => ({ disk: 1, serial: 'SER1', tcg: null });
  for (const flags of [{ allowErase: false, isAdmin: true, jobs: null }, { allowErase: true, isAdmin: true }]) {
    await withServer({ ...flags, elevatedRead, session: createSession({ key: CODE }) }, async ({ send, g, b, inv, server }) => {
      assert.ok(server.session.ok(CODE), 'a key exists whenever the server is elevated');
      g.releaseAll();
      for (const k of ['scan', 'selftest']) {
        assert.equal((await send(k, 'disk-1', { 'Content-Type': 'application/json' })).status, 403, `${k} without the key`);
        assert.equal((await send(k, 'disk-1', { 'Content-Type': 'application/json', 'X-Flash-Eraser-Session': 'WRONG-00000' })).status, 403, `${k} wrong key`);
      }
      const url = `${b}/api/elevated?device=disk-1&snapshot=${inv.snapshotId}`;
      assert.equal((await fetch(url, { headers: { 'X-Flash-Eraser-Request': 'elevated' } })).status, 403, 'elevated read without the key');
      assert.equal((await fetch(url, { headers: { 'X-Flash-Eraser-Request': 'elevated', 'X-Flash-Eraser-Session': CODE } })).status, 200);
      assert.equal((await send('selftest')).status, 200);
      assert.equal((await send('scan', 'disk-2')).status, 202);
      // Read-only status routes stay open.
      assert.equal((await fetch(`${b}/api/selftest?device=disk-1&snapshot=${inv.snapshotId}`, { headers: { 'X-Flash-Eraser-Request': 'selftest' } })).status, 200);
      assert.equal((await fetch(`${b}/api/drive/options`, { headers: { 'X-Flash-Eraser-Request': 'drive' } })).status, 200);
    });
  }
  // Not elevated: these routes stay as they were (the UAC prompt is the consent).
  await withServer({ allowErase: false, isAdmin: false, jobs: null }, async ({ send, g, server }) => {
    assert.equal(server.session, null); g.releaseAll();
    assert.equal((await send('selftest', 'disk-1', { 'Content-Type': 'application/json' })).status, 200);
    assert.equal((await send('scan', 'disk-1', { 'Content-Type': 'application/json' })).status, 202);
  });
});

test('drive options say whether the server runs as administrator', async () => {
  await withServer({ allowErase: false, isAdmin: true, jobs: null }, async ({ b }) => {
    assert.equal((await (await fetch(`${b}/api/drive/options`, { headers: { 'X-Flash-Eraser-Request': 'drive' } })).json()).elevated, true);
  });
  await withServer({ allowErase: false, isAdmin: false, jobs: null }, async ({ b }) => {
    assert.equal((await (await fetch(`${b}/api/drive/options`, { headers: { 'X-Flash-Eraser-Request': 'drive' } })).json()).elevated, false);
  });
});

test('wrong keys never open a route and never lock the window out', async () => {
  await withServer({}, async ({ send, g }) => {
    g.releaseAll();
    const near = [undefined, '', ' ', CODE.slice(1), `${CODE}0`, CODE.toUpperCase(), `${CODE.slice(0, -1)}3`, 'x'.repeat(5000)];
    for (const k of KINDS) for (const bad of near) assert.equal((await send(k, 'disk-1', { 'Content-Type': 'application/json', ...(bad === undefined ? {} : { 'X-Flash-Eraser-Session': bad }) })).status, 403, `${k}: ${String(bad).slice(0, 12)}`);
    for (const k of KINDS) assert.equal(g[k].calls, 0, k);
    assert.equal((await send('selftest')).status, 200, 'the window still works after wrong guesses by another program');
  });
});

test('Linux prepare passes the serial checked here (Identify serial, else the OS serial) to prepareLinux as expectSerial', async () => {
  const lin = { id: 'nvme0n1', path: '/dev/nvme0n1', serial: 'OSSER9', model: 'M', size: 1e12, bus: 'nvme' };
  const usb = { id: 'sdb', path: '/dev/sdb', serial: 'USB7', model: 'Stick', size: 1e10, bus: 'usb' };
  const calls = [];
  const linuxTools = { holders: async () => ({ ok: true }), unmount: async () => ({ ok: true }), powerOff: async () => ({ ok: true }), prepare: async (t, o, x) => { calls.push({ t, x }); return { ok: true }; } };
  const server = createServer({ discoverDevices: async () => [lin, usb], platform: 'linux', linuxTools, allowErase: true, session: createSession({ key: CODE }), scanDir: SCAN_DIR,
    jobs: { busy: () => false, start: async () => ({}), status: async () => null, certificate: () => null }, nvmeQuery: async () => ({ identifyController: { model: 'M ', serial: ' ID9 ' } }) });
  await listenSafe(server);
  const b = `http://127.0.0.1:${server.address().port}`;
  try {
    const inv = await (await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    const act = (device, expected) => fetch(`${b}/api/drive/action`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'drive', 'Content-Type': 'application/json', 'X-Flash-Eraser-Session': CODE },
      body: JSON.stringify({ snapshot: inv.snapshotId, device, action: 'prepare', confirm: 'ERASE', expected, opts: { fs: 'ext4', table: 'GPT' } }) });
    assert.equal((await act('nvme0n1', driveIdentity(lin, 'ID9'))).status, 200);
    assert.deepEqual(calls.at(-1), { t: '/dev/nvme0n1', x: { expectSerial: 'ID9', expectSize: 1e12 } });
    assert.equal((await act('sdb', driveIdentity(usb))).status, 200);
    assert.deepEqual(calls.at(-1), { t: '/dev/sdb', x: { expectSerial: 'USB7', expectSize: 1e10 } });
    assert.equal((await act('nvme0n1', driveIdentity(lin))).status, 409, 'the OS serial is not accepted when Identify answered'); assert.equal(calls.length, 2);
  } finally { server.close(); }
});

test('GET /api/devices needs the request header and is refused cross-site', async () => {
  const server = createServer({ discoverDevices: async () => [dev], platform: 'win32' });
  await listenSafe(server);
  const b = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal((await fetch(`${b}/api/devices`)).status, 403);
    assert.equal((await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'health' } })).status, 403);
    assert.equal((await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices', 'Sec-Fetch-Site': 'cross-site' } })).status, 403);
    const ok = await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } });
    assert.equal(ok.status, 200); assert.ok((await ok.json()).snapshotId);
  } finally { server.close(); }
});
