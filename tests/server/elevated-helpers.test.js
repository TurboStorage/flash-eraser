import { listenSafe } from '../../src/server/listen-safe.js';
// Elevated helper results: the scan helper re-checks the serial, every helper echoes a
// one-time token, and the server ignores a result.json it cannot tie to its own launch or a run folder
// that existed before the launch. Mocks only: the UAC launch is replaced by a function that writes
// result.json into a temporary run base, removed after each test; nothing is read from a disk.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { checkRunResult, newRunToken, TOKEN_RE, runDirPath, launchLimits, staleLaunch, processStartedAt, SERVER_RE, UNTIL_RE } from '../../src/server/elevated-paths.js';
import { parseArgs as scanArgs, helperArgs as scanHelperArgs, main as scanMain } from '../../tools/scan-elevated.mjs';
import { parseArgs as readArgs, main as readMain } from '../../tools/elevated-read.mjs';
import { main as testMain } from '../../tools/selftest-elevated.mjs';
import { createServer } from '../../src/server/server.js';

const ID = '12345678-1234-1234-1234-123456789abc', TOKEN = '0123456789abcdef0123456789abcdef';
const dev = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', serial: 'SER1', model: 'M', size: 1e12, bus: 'NVMe', reportedUniqueId: 'U1' };
const LIMITS = ['--server', '1234:1700000000000', '--until', '4000000000000'];
const fresh = () => null;
const idle = { current: 'none', currentPercent: 0, results: [] };
const info = { status: 'reported', identity: { result: 'match' }, identifyController: { model: 'M', serial: 'ID1', oacs: { deviceSelfTest: true, formatNvm: false, securitySendReceive: false }, sanicap: { cryptoErase: false, blockErase: false, overwrite: false }, fna: {}, selfTestMinutes: 30 }, logs: { selfTest: idle } };
const scanRaw = { ok: true, offset: 0, length: 1, BytesRead: 1, Seconds: 1, ZeroBlocks: 1, FfBlocks: 0, DataBlocks: 0, MismatchBlocks: 0, UnreadableSectors: 0 };

test('checkRunResult accepts only the launch token, strips it, and never throws', () => {
  assert.match(newRunToken(), TOKEN_RE); assert.notEqual(newRunToken(), newRunToken());
  assert.deepEqual(checkRunResult(JSON.stringify({ ok: true, token: TOKEN }), TOKEN), { result: { ok: true } });
  for (const text of [JSON.stringify({ ok: true }), JSON.stringify({ ok: true, token: 'f'.repeat(32) }), JSON.stringify({ ok: true, token: 5 }), JSON.stringify([TOKEN]), 'null', '{', '', undefined]) {
    const r = checkRunResult(text, TOKEN); assert.ok(r.error && !r.result, String(text));
  }
  assert.ok(checkRunResult(JSON.stringify({ token: '' }), '').error, 'an empty expected token never matches');
});

test('scan helper arguments need a safe serial and a token; helperArgs round-trips', () => {
  const base = ['--disk', '1', '--id', ID, '--stop-dir', 'C:\\app\\data\\scans', ...LIMITS];
  assert.throws(() => scanArgs([...base, '--token', TOKEN]), /--serial/);
  assert.throws(() => scanArgs([...base, '--serial', 'A"B', '--token', TOKEN]), /--serial/);
  assert.throws(() => scanArgs([...base, '--serial', 'SER1']), /--token/);
  const a = scanHelperArgs({ script: 'C:\\app\\tools\\scan-elevated.mjs', disk: 1, id: ID, stopDir: 'C:\\app\\data\\scans', opts: { expect: 'seed', seed: 7n }, serial: 'SER1', token: TOKEN, server: LIMITS[1], until: LIMITS[3] });
  const p = scanArgs(a.slice(1));
  assert.equal(p.serial, 'SER1'); assert.equal(p.token, TOKEN); assert.equal(p.opts.seed, 7n);
  assert.throws(() => scanHelperArgs({ script: 'x', disk: 1, id: ID, stopDir: 'C:\\s', opts: {}, serial: null, token: TOKEN }), /--serial/);
});

function scanDeps(devices) {
  const calls = { scanned: 0, written: [] };
  return { calls, deps: { stale: fresh, held: async () => [], makeRunDir: () => 'C:\\run', lockEnv: () => {}, discover: async () => devices, scan: async () => { calls.scanned++; return { raw: scanRaw }; }, write: (f, t) => calls.written.push(JSON.parse(t)) } };
}
const scanArgv = ['--disk', '1', '--id', ID, '--stop-dir', 'C:\\app\\data\\scans', '--serial', 'SER1', '--token', TOKEN, ...LIMITS];

test('the scan helper re-discovers the disk and reads nothing unless the serial matches exactly once', async () => {
  const ok = scanDeps([dev]); const r = await scanMain(scanArgv, { deps: ok.deps });
  assert.equal(ok.calls.scanned, 1); assert.equal(r.ok, true); assert.equal(r.serial, 'SER1'); assert.equal(r.token, TOKEN); assert.deepEqual(ok.calls.written[0], r);
  for (const [devices, re] of [[[{ ...dev, serial: 'OTHER' }], /reports serial "OTHER"/], [[], /not found/], [[dev, { ...dev, id: 'disk-2', path: '\\\\.\\PhysicalDrive2' }], /more than one/], [[{ ...dev, serial: 'ser1' }], /expected "SER1"/]]) {
    const d = scanDeps(devices); const x = await scanMain(scanArgv, { deps: d.deps });
    assert.equal(d.calls.scanned, 0, String(re)); assert.equal(x.ok, false); assert.match(x.error, re); assert.equal(x.token, TOKEN); assert.equal(d.calls.written.length, 1);
  }
});

test('the administrator read helper needs a token and echoes it', async () => {
  assert.throws(() => readArgs(['--disk', '1', '--id', ID]), /--token/);
  assert.throws(() => readArgs(['--disk', '1', '--id', ID, '--token', 'nothex']), /--token/);
  assert.throws(() => readArgs(['--disk', '1', '--id', ID, '--token', TOKEN]), /--server/);
  assert.throws(() => readArgs(['--disk', '1', '--id', ID, '--token', TOKEN, ...LIMITS.slice(0, 2)]), /--until/);
  assert.deepEqual(readArgs(['--disk', '1', '--id', ID, '--token', TOKEN, ...LIMITS]), { disk: 1, id: ID, token: TOKEN, server: LIMITS[1], until: LIMITS[3] });
  const written = [], asked = [], scripts = [];
  const r = await readMain(['--disk', '1', '--id', ID, '--token', TOKEN, ...LIMITS], { deps: { stale: fresh, makeRunDir: () => 'C:\\run', lockEnv: () => {}, discover: async (o) => { asked.push(o); return [{ ...dev, bus: 'SATA' }]; }, execute: async (file, args) => { scripts.push(args.at(-1)); return { stdout: '{"bitlocker":[],"reliability":null}' }; }, write: (f, t) => written.push(JSON.parse(t)) } });
  assert.equal(r.token, TOKEN); assert.equal(written[0].token, TOKEN); assert.equal(written[0].serial, 'SER1');
  assert.deepEqual(asked, [{ only: [1] }], 'only its own disk is listed');
  assert.match(scripts.join(), /Get-PhysicalDisk -DeviceNumber 1;/); assert.doesNotMatch(scripts.join(), /Get-PhysicalDisk \|/);
});

test('a helper does not begin after its time, or when the server that asked is gone', () => {
  const at = 1700000000000, limits = { server: `1234:${at}`, until: String(at + 1000) };
  assert.equal(staleLaunch(limits, { now: () => at, startedAt: () => at + 900 }), null);
  assert.match(staleLaunch(limits, { now: () => at + 1001, startedAt: () => at }), /too late/);
  assert.match(staleLaunch(limits, { now: () => at, startedAt: () => null }), /server that asked for this is gone/);
  assert.match(staleLaunch(limits, { now: () => at, startedAt: () => at + 60000 }), /gone/, 'the process id now belongs to another process');
  const mine = launchLimits(5000);
  const clock = Date.now;
  Date.now = () => clock() + 3600000;
  try { assert.equal(launchLimits(5000).server, mine.server, 'a corrected clock does not change who asked'); } finally { Date.now = clock; }
  assert.match(mine.server, SERVER_RE); assert.match(mine.until, UNTIL_RE); assert.equal(Number(mine.server.split(':')[0]), process.pid);
  assert.equal(processStartedAt(7, { execute: () => '2026-01-02T03:04:05.0000000Z\r\n' }), Date.parse('2026-01-02T03:04:05Z'));
  assert.equal(processStartedAt(7, { execute: () => { throw new Error('no such process'); } }), null);
});

test('the start time read for a running process matches what the server reports', { skip: process.platform !== 'win32' }, () => {
  assert.equal(staleLaunch(launchLimits(60000)), null);
});

test('each of the three helpers stops before it lists a drive when its launch is stale', async () => {
  const listed = [], written = [];
  const deps = { stale: () => 'the server is gone', makeRunDir: () => 'C:\\run', lockEnv: () => {}, checkClean: () => {}, discover: async () => { listed.push(1); return [dev]; }, write: (f, t) => written.push(JSON.parse(t)) };
  const common = ['--disk', '1', '--id', ID, '--token', TOKEN, ...LIMITS];
  await readMain(common, { deps });
  await scanMain([...common, '--stop-dir', 'C:\\app\\data\\scans', '--serial', 'SER1'], { deps });
  await testMain([...common, '--kind', 'short', '--serial', 'SER1'], { deps });
  assert.equal(listed.length, 0);
  assert.deepEqual(written.map((w) => w.error), Array(3).fill('the server is gone'));
});

// ---- server side, with a fake UAC launch writing into a temporary run base ----
async function withServer(opts, fn) {
  const base = await mkdtemp(path.join(tmpdir(), 'fe-runs-'));
  const launches = [];
  let behave = (a) => ({ ...scanRaw, serial: a.serial, token: a.token });
  const elevatedLaunch = async (nodeArgs) => {
    const get = (k) => nodeArgs[nodeArgs.indexOf(k) + 1];
    const a = { script: path.basename(nodeArgs[0]), id: get('--id'), token: get('--token'), serial: nodeArgs.includes('--serial') ? get('--serial') : null, server: get('--server'), until: get('--until') };
    launches.push(a);
    const out = behave(a);
    if (out === undefined) return;
    const dir = runDirPath(a.id, base); await mkdir(dir); await writeFile(path.join(dir, 'result.json'), typeof out === 'string' ? out : JSON.stringify(out));
  };
  // helperStopDir: the scan helper's argv needs a Windows drive path (its parser refuses anything else), so the
  // simulated Windows server gets one here; the real temp folder (scanDir) is still used for every file the test reads.
  const server = createServer({ discoverDevices: async () => [dev], platform: 'win32', nvmeQuery: async () => info, scanDir: base, runsDir: base, helperStopDir: 'C:\\app\\data\\scans', elevatedLaunch, ...opts });
  await listenSafe(server);
  const b = `http://127.0.0.1:${server.address().port}`;
  try {
    const inv = await (await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    const scan = async () => {
      const r = await fetch(`${b}/api/scan`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'scan', 'Content-Type': 'application/json' }, body: JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1', mode: 'fingerprint' }) });
      if (r.status !== 202) return { status: r.status, body: await r.json() };
      const { id } = await r.json();
      for (let i = 0; i < 200; i++) { const s = await (await fetch(`${b}/api/scan?id=${id}`, { headers: { 'X-Flash-Eraser-Request': 'scan' } })).json(); if (!['waiting', 'running'].includes(s.state)) return { status: 202, id, state: s, report: s.finishedAt ? await (await fetch(`${b}/api/scan/report?id=${id}`, { headers: { 'X-Flash-Eraser-Request': 'scan' } })).json() : null }; await new Promise((x) => setTimeout(x, 5)); }
      throw new Error('scan did not finish');
    };
    await fn({ b, inv, scan, launches, base, setBehave: (f) => { behave = f; } });
  } finally { server.close(); await rm(base, { recursive: true, force: true }); }
}

test('server scan: passes --serial and --token, accepts the echoed result, removes the run folder', async () => {
  await withServer({}, async ({ scan, launches, base }) => {
    const r = await scan();
    assert.equal(r.state.state, 'done'); assert.equal(launches.length, 1);
    assert.equal(launches[0].server, launchLimits(0).server); assert.ok(Number(launches[0].until) > Date.now() + 24 * 3600 * 1000);
    assert.equal(launches[0].script, 'scan-elevated.mjs'); assert.equal(launches[0].serial, 'SER1'); assert.match(launches[0].token, TOKEN_RE);
    assert.equal(r.report.raw.token, undefined, 'the token is not kept in the report'); assert.equal(r.report.raw.serial, 'SER1');
    assert.deepEqual((await readdir(base)).filter((f) => f.startsWith('FlashEraser-run-')), [], 'run folder removed');
  });
});

test('server scan: a result without the launch token, or not JSON, is ignored', async () => {
  for (const out of [(a) => ({ ...scanRaw, serial: a.serial }), (a) => ({ ...scanRaw, serial: a.serial, token: 'f'.repeat(32) }), () => 'not json']) {
    await withServer({}, async ({ scan, setBehave }) => {
      setBehave(out);
      const r = await scan();
      assert.equal(r.state.state, 'failed'); assert.match(r.report.raw.error, /not written by this administrator run|not valid JSON/);
    });
  }
});

test('server scan: a result that reports another serial is discarded; an unsafe serial is refused before the launch', async () => {
  await withServer({}, async ({ scan, setBehave }) => {
    setBehave((a) => ({ ...scanRaw, serial: 'OTHER', token: a.token }));
    const r = await scan(); assert.equal(r.state.state, 'failed'); assert.match(r.report.raw.error, /different drive/);
  });
  for (const serial of [null, '', 'A"B', 'A%X%']) {
    await withServer({ discoverDevices: async () => [{ ...dev, serial }] }, async ({ scan, launches }) => {
      const r = await scan(); assert.equal(r.status, 400, String(serial)); assert.equal(launches.length, 0);
    });
  }
});

test('server: a run folder that exists before the launch is refused and the helper is not started', async () => {
  const FIXED = '87654321-4321-4321-4321-cba987654321';
  await withServer({ newRunId: () => FIXED }, async ({ scan, launches, base }) => {
    const dir = runDirPath(FIXED, base); await mkdir(dir); await writeFile(path.join(dir, 'result.json'), JSON.stringify({ ...scanRaw, serial: 'SER1' }));
    const r = await scan();
    assert.equal(r.state.state, 'failed'); assert.match(r.report.raw.error, /existed before/); assert.equal(launches.length, 0);
  });
});

test('server: self-test and administrator read results need the token too', async () => {
  await withServer({}, async ({ b, inv, launches, setBehave }) => {
    const st = (body) => fetch(`${b}/api/selftest`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'selftest', 'Content-Type': 'application/json' }, body: JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1', kind: 'short', ...body }) });
    setBehave((a) => ({ ok: true, kind: 'short', serial: 'SER1', log: idle, token: a.token }));
    const ok = await st(); assert.equal(ok.status, 200); const d = await ok.json(); assert.equal(d.ok, true); assert.equal(d.token, undefined);
    assert.equal(launches.at(-1).server, launchLimits(0).server); assert.match(launches.at(-1).until, UNTIL_RE);
    assert.equal(launches.at(-1).script, 'selftest-elevated.mjs'); assert.match(launches.at(-1).token, TOKEN_RE);
    setBehave(() => ({ ok: true, kind: 'short', serial: 'SER1', log: idle }));
    const bad = await st(); assert.equal(bad.status, 409); assert.match((await bad.json()).error, /not written by this administrator run/);
    const rd = () => fetch(`${b}/api/elevated?device=disk-1&snapshot=${inv.snapshotId}`, { headers: { 'X-Flash-Eraser-Request': 'elevated' } });
    setBehave((a) => ({ disk: 1, serial: 'SER1', tcg: null, token: a.token }));
    const good = await rd(); assert.equal(good.status, 200); assert.equal((await good.json()).elevated.token, undefined);
    assert.equal(launches.at(-1).script, 'elevated-read.mjs'); assert.equal(launches.at(-1).server, launchLimits(0).server);
    assert.ok(Number(launches.at(-1).until) <= Date.now() + 180000, 'the read may not begin after its launch gave up');
    setBehave(() => ({ disk: 1, serial: 'SER1', tcg: null, token: TOKEN }));
    const forged = await rd(); assert.equal(forged.status, 409); assert.match((await forged.json()).error, /not written by this administrator run/);
    setBehave(() => undefined);
    const none = await rd(); assert.equal(none.status, 409); assert.match((await none.json()).error, /no result/);
  });
});

// Fix 6: a UAC launch that times out may still start the helper later (the prompt can stay open), so
// the disk lease is kept until result.json appears or helperLateMs passes; a declined prompt frees it.
test('server self-test: after a launch timeout the disk stays leased until the late result appears or the wait ends; a decline frees it at once', async () => {
  let base = null, launches = 0, writeLate = null;
  const timeoutErr = () => Object.assign(new Error('Command failed: powershell.exe'), { killed: true, signal: 'SIGTERM', code: null });
  const writeResult = async (nodeArgs) => { const get = (k) => nodeArgs[nodeArgs.indexOf(k) + 1]; const dir = runDirPath(get('--id'), base); await mkdir(dir); await writeFile(path.join(dir, 'result.json'), JSON.stringify({ ok: true, kind: 'short', serial: 'SER1', log: idle, token: get('--token') })); };
  let mode = 'timeout';
  const elevatedLaunch = async (nodeArgs) => {
    launches++;
    if (mode === 'timeout') { writeLate = () => writeResult(nodeArgs); throw timeoutErr(); }
    if (mode === 'decline') throw Object.assign(new Error('The operation was canceled by the user.'), { stderr: 'The operation was canceled by the user.' });
    await writeResult(nodeArgs);
  };
  const waitFree = async (st) => { for (let i = 0; i < 300; i++) { const r = await st(); const d = await r.json(); if (!/already running/.test(d.error ?? '')) return { r, d }; await new Promise((x) => setTimeout(x, 10)); } throw new Error('lease never released'); };
  await withServer({ elevatedLaunch, helperLateMs: 60000, helperPollMs: 10 }, async ({ b, inv, base: runBase }) => {
    base = runBase;
    const st = () => fetch(`${b}/api/selftest`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'selftest', 'Content-Type': 'application/json' }, body: JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1', kind: 'short' }) });
    const first = await st(); assert.equal(first.status, 409); assert.match((await first.json()).error, /stays reserved until the helper writes its result or 1 minute/);
    const second = await st(); assert.equal(second.status, 409); assert.match((await second.json()).error, /already running/, 'still leased after the 409');
    assert.equal(launches, 1);
    await writeLate();
    mode = 'ok';
    const { r } = await waitFree(st); assert.equal(r.status, 200, 'free once the late result appeared'); assert.equal(launches, 2);
    assert.deepEqual((await readdir(base)).filter((f) => f.startsWith('FlashEraser-run-')), [], 'late run folder removed once read');
    mode = 'decline';
    const d1 = await st(); assert.equal(d1.status, 409); assert.match((await d1.json()).error, /declined/);
    const d2 = await st(); assert.match((await d2.json()).error, /declined/, 'a declined prompt holds nothing'); assert.equal(launches, 4);
    // The administrator read takes no lease: its timeout text promises no reservation.
    mode = 'timeout';
    const rd = await fetch(`${b}/api/elevated?device=disk-1&snapshot=${inv.snapshotId}`, { headers: { 'X-Flash-Eraser-Request': 'elevated' } });
    assert.equal(rd.status, 409); const re = (await rd.json()).error; assert.match(re, /timed out. Approving it now reads nothing/); assert.doesNotMatch(re, /reserved/);
    await assert.rejects(writeLate(), /EEXIST/); // the run path is taken: a helper approved now cannot start
  });
  // No result ever: the lease ends when the wait ends.
  mode = 'timeout'; launches = 0;
  await withServer({ elevatedLaunch, helperLateMs: 150, helperPollMs: 10 }, async ({ b, inv, base: runBase }) => {
    base = runBase;
    const st = () => fetch(`${b}/api/selftest`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'selftest', 'Content-Type': 'application/json' }, body: JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1', kind: 'short' }) });
    assert.equal((await st()).status, 409);
    assert.match((await (await st()).json()).error, /already running/);
    mode = 'ok';
    const { r } = await waitFree(st); assert.equal(r.status, 200); assert.equal(launches, 2);
  });
});

test('the administrator read leaves alone a disk that an erase job has marked as at work', async () => {
  const run = async (held) => {
    const asked = [], looked = [];
    const r = await readMain(['--disk', '1', '--id', ID, '--token', TOKEN, ...LIMITS], { deps: { stale: fresh, makeRunDir: () => 'C:\\run', lockEnv: () => {}, write: () => {},
      held: async (numbers) => { looked.push(numbers); return held(); }, discover: async () => { asked.push('list'); return [{ ...dev, bus: 'SATA' }]; }, execute: async () => { asked.push('read'); return { stdout: '{"bitlocker":[],"reliability":null}' }; } } });
    assert.deepEqual(looked, [[1]]);
    return { r, asked };
  };
  const busy = await run(() => [1]);
  assert.deepEqual(busy.asked, []);
  assert.equal(busy.r.atWork, true);
  assert.equal(busy.r.error, 'another Flash Eraser job is at work on disk 1; nothing was sent to it');
  // A mark that cannot be looked at changes nothing.
  for (const held of [() => [], () => { throw new Error('no PowerShell'); }]) assert.deepEqual((await run(held)).asked, ['list', 'read']);
});
