import { createSession } from '../../src/server/session.js';
import { listenSafe } from '../../src/server/listen-safe.js';
// Drive self-test from the browser: the elevated helper (tools/selftest-elevated.mjs) and the
// /api/selftest routes. Mocks only: no helper is launched, no command reaches a drive.
import test from 'node:test';
import assert from 'node:assert/strict';
import { parseArgs, main, helperArgs, SERIAL_RE } from '../../tools/selftest-elevated.mjs';
import { elevatedCmdLine } from '../../src/server/elevated-paths.js';
import { createServer } from '../../src/server/server.js';

const ID = '12345678-1234-1234-1234-123456789abc', TOKEN = '0123456789abcdef0123456789abcdef';
const LIMITS = ['--server', '1234:1700000000000', '--until', '4000000000000'];
const limits = { server: LIMITS[1], until: LIMITS[3] };
const argv = (o = {}) => ['--disk', '1', '--id', ID, '--kind', 'short', '--serial', 'SER 1_A.2', '--token', TOKEN, ...LIMITS, ...Object.entries(o).flat()];
const dev = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', serial: 'SER 1_A.2', model: 'SSD1', size: 2e12, bus: 'NVMe', reportedUniqueId: 'U1' };
const idle = { current: 'none', currentPercent: 0, results: [{ code: 'short', result: 'completed without error', powerOnHours: '12345', failingLba: null, segment: null }] };
const running = { current: 'short', currentPercent: 40, results: [] };
const info = (log = idle, extra = {}) => ({ status: 'reported', identity: { result: 'match', field: 'serial' }, identifyController: { oacs: { deviceSelfTest: true }, selfTestMinutes: 30 }, logs: { selfTest: log }, ...extra });

function helperDeps({ devices = [dev], infos = [info(), info(running)], send = { ok: true, returnStatus: 1, command: 'nvme.self-test.short: admin 0x14' } } = {}) {
  const calls = { sent: [], written: [], queried: [], order: [] };
  let qi = 0;
  return { calls, deps: {
    stale: () => null,
    held: async () => [],
    checkClean: () => calls.order.push('clean'), makeRunDir: (id) => { calls.order.push('dir'); return `C:\\ProgramData\\FlashEraser-run-${id}`; }, lockEnv: () => calls.order.push('env'),
    discover: async () => devices, query: async (d, o) => { calls.queried.push(o); return infos[Math.min(qi++, infos.length - 1)]; },
    send: async (t, c, o) => { calls.sent.push({ t, c, o }); if (send instanceof Error) throw send; return send; },
    write: (file, text) => calls.written.push({ file, r: JSON.parse(text) }) } };
}

test('self-test helper: arguments are validated strictly (each flag once, nothing extra, safe serial, known kind)', () => {
  assert.deepEqual(parseArgs(argv()), { disk: 1, id: ID, kind: 'short', serial: 'SER 1_A.2', token: TOKEN, ...limits });
  assert.equal(parseArgs(['--kind', 'abort', '--token', TOKEN, '--serial', 'X', '--id', ID, '--disk', '0', ...LIMITS]).kind, 'abort', 'any order');
  const bad = [
    [['--disk', '1', '--id', ID, '--kind', 'short'], /--serial/],
    [argv({ '--execute': 'yes' }), /unknown|argument/],
    [[...argv(), '--disk', '2'], /twice|once/],
    [argv().map((v) => (v === 'short' ? 'long' : v)), /--kind/],
    [argv().map((v) => (v === '1' ? '-1' : v)), /--disk/],
    [argv().map((v) => (v === '1' ? '1.5' : v)), /--disk/],
    [argv().map((v) => (v === ID ? '..\\..\\Windows' : v)), /--id/],
    [argv().map((v) => (v === 'SER 1_A.2' ? 'A"B' : v)), /--serial/],
    [argv().map((v) => (v === 'SER 1_A.2' ? 'A%PATH%' : v)), /--serial/],
    [argv().map((v) => (v === 'SER 1_A.2' ? 'AB\\' : v)), /--serial/],
    [argv().map((v) => (v === 'SER 1_A.2' ? 'AB ' : v)), /--serial/],
    [argv().map((v) => (v === 'SER 1_A.2' ? 'A\u201dB' : v)), /--serial/],
    [argv().map((v) => (v === 'SER 1_A.2' ? '' : v)), /--serial/],
    [[...argv().slice(0, 7)], /--serial/],
    [argv().slice(0, 8), /--token/],
    [argv().slice(0, 11), /--server/],
    [argv().slice(0, 13), /--until/],
    [argv().map((v) => (v === TOKEN ? 'xyz' : v)), /--token/],
  ];
  for (const [a, re] of bad) assert.throws(() => parseArgs(a), re, a.join(' '));
  assert.ok(SERIAL_RE.test('SSDTEST0000000000001') && SERIAL_RE.test('1234_5678_9ABC_DEF0.') && !SERIAL_RE.test('x'.repeat(65)));
});

test('self-test helper: the launch argv round-trips through the parser and passes the elevated launch check', () => {
  const a = helperArgs({ script: 'C:\\app\\tools\\selftest-elevated.mjs', disk: 1, id: ID, kind: 'extended', serial: 'SER 1_A.2', token: TOKEN, ...limits });
  assert.deepEqual(a, ['C:\\app\\tools\\selftest-elevated.mjs', '--disk', '1', '--id', ID, '--kind', 'extended', '--serial', 'SER 1_A.2', '--token', TOKEN, ...LIMITS]);
  assert.deepEqual(parseArgs(a.slice(1)), { disk: 1, id: ID, kind: 'extended', serial: 'SER 1_A.2', token: TOKEN, ...limits });
  assert.match(elevatedCmdLine('C:\\node\\node.exe', a), /"--serial" "SER 1_A\.2" "--token" "[0-9a-f]{32}" "--server" "1234:1700000000000" "--until" "4000000000000""$/);
  assert.throws(() => helperArgs({ script: 'C:\\s.mjs', disk: 1, id: ID, kind: 'short', serial: 'A"B', token: TOKEN }), /--serial/);
  assert.throws(() => helperArgs({ script: 'C:\\s.mjs', disk: 1, id: ID, kind: 'short', serial: 'AB' }), /--token/);
});

test('self-test helper: sends the self-test to the matching NVMe disk and writes the result with the re-read log', async () => {
  const { calls, deps } = helperDeps();
  const r = await main(argv(), { deps });
  assert.deepEqual(calls.order, ['clean', 'dir', 'env'], 'clean Node check, then the admin-only run folder, then the locked environment');
  assert.equal(calls.sent.length, 1);
  assert.deepEqual(calls.sent[0].t, { platform: 'win32', diskNumber: 1 });
  assert.equal(calls.sent[0].c.opcode, 0x14); assert.equal(calls.sent[0].c.cdw10, 1); assert.equal(calls.sent[0].o.dryRun, false);
  assert.ok(calls.queried.every((o) => o.platform === 'win32' && o.tcg === false), 'no TCG read: only Identify and logs');
  assert.equal(calls.written.length, 1); assert.equal(calls.written[0].file, `C:\\ProgramData\\FlashEraser-run-${ID}\\result.json`);
  const w = calls.written[0].r;
  assert.equal(w.ok, true); assert.equal(w.kind, 'short'); assert.equal(w.error, null); assert.equal(w.returnStatus, 1); assert.deepEqual(w.log, running, 'the log read after sending');
  assert.equal(w.token, TOKEN, 'the one-time token is echoed');
  assert.deepEqual(r, w);
});

test('self-test helper: refusals write the reason and send nothing', async () => {
  const cases = [
    [{ devices: [{ ...dev, serial: 'OTHER' }] }, argv(), /serial/],
    [{ devices: [] }, argv(), /not found/],
    [{ devices: [dev, { ...dev, id: 'disk-2', path: '\\\\.\\PhysicalDrive2' }] }, argv(), /more than one/],
    [{ devices: [{ ...dev, bus: 'SATA' }] }, argv(), /NVMe/],
    [{ infos: [{ status: 'unavailable', reason: 'could not open the disk' }] }, argv(), /unavailable/],
    [{ infos: [info(idle, { identity: { result: 'mismatch' } })] }, argv(), /Identify/],
    [{ infos: [info(running)] }, argv(), /already running/],
    [{ infos: [info(idle, { identifyController: { oacs: { deviceSelfTest: false } } })] }, argv(), /does not support/],
    [{ infos: [info(idle, { logs: { selfTest: idle, sanitize: { statusCode: 2 } } })] }, argv().map((v) => (v === 'short' ? 'extended' : v)), /sanitize/],
  ];
  for (const [opts, a, re] of cases) {
    const { calls, deps } = helperDeps(opts);
    const r = await main(a, { deps });
    assert.equal(calls.sent.length, 0, `nothing sent: ${re}`);
    assert.equal(r.ok, false); assert.match(r.error, re); assert.equal(calls.written.length, 1); assert.match(calls.written[0].r.error, re);
  }
});

test('self-test helper: abort needs no readiness; a failed or throwing send is reported, never retried', async () => {
  const ab = helperDeps({ infos: [info(running), info(idle)] });
  const r = await main(argv().map((v) => (v === 'short' ? 'abort' : v)), { deps: ab.deps });
  assert.equal(ab.calls.sent[0].c.cdw10, 0xf); assert.equal(r.ok, true); assert.equal(r.log.current, 'none');
  const refused = helperDeps({ send: { ok: false, error: 'The request is not supported.', returnStatus: 0 } });
  const f = await main(argv(), { deps: refused.deps });
  assert.equal(f.ok, false); assert.equal(f.returnStatus, 0); assert.match(f.error, /not supported/); assert.equal(refused.calls.sent.length, 1);
  const threw = helperDeps({ send: new Error('powershell exited') });
  const t = await main(argv(), { deps: threw.deps });
  assert.equal(t.ok, false); assert.match(t.error, /powershell exited/); assert.equal(threw.calls.written.length, 1);
});

test('self-test helper: bad arguments or a dirty Node stop before any folder or file is made', async () => {
  const { calls, deps } = helperDeps();
  await assert.rejects(main(argv().map((v) => (v === 'short' ? 'format' : v)), { deps }), /--kind/);
  await assert.rejects(main(argv(), { deps: { ...deps, checkClean: () => { throw new Error('refusing: elevated helper started with NODE_OPTIONS'); } } }), /NODE_OPTIONS/);
  assert.equal(calls.written.length, 0); assert.ok(!calls.order.includes('dir')); assert.equal(calls.sent.length, 0);
});

// ---- /api/selftest ----
async function withServer(opts, fn) {
  const server = createServer({ discoverDevices: async () => [dev], platform: 'win32', ...opts });
  await listenSafe(server);
  const b = `http://127.0.0.1:${server.address().port}`;
  try {
    const inv = await (await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    const H = { 'X-Flash-Eraser-Request': 'selftest' };
    const get = (h = H, q = `device=disk-1&snapshot=${inv.snapshotId}`) => fetch(`${b}/api/selftest?${q}`, { headers: h });
    const post = (body, h = H) => fetch(`${b}/api/selftest`, { method: 'POST', headers: { ...h, 'Content-Type': 'application/json' }, body: JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1', ...body }) });
    await fn({ get, post, b, inv });
  } finally { server.close(); }
}
const noRunner = () => { throw new Error('the runner must not be called'); };

test('GET /api/selftest: header-gated, snapshot-checked, NVMe only; returns log, summary, readiness and extended minutes without TCG', async () => {
  const seen = [];
  await withServer({ nvmeQuery: async (d, o) => { seen.push(o); return info(running); }, selfTestRunner: noRunner }, async ({ get }) => {
    assert.equal((await get({})).status, 403);
    assert.equal((await get({ 'X-Flash-Eraser-Request': 'elevated' })).status, 403);
    assert.equal((await get(undefined, 'device=disk-1&snapshot=nope')).status, 409);
    const r = await get(); assert.equal(r.status, 200);
    const d = await r.json();
    assert.deepEqual(d.log, running); assert.match(d.summary, /Running: short, 40% done/);
    assert.equal(d.readiness.canStart, false); assert.match(d.readiness.reasons[0], /already running/); assert.equal(d.extendedMinutes, 30); assert.equal(d.platform, 'win32');
    assert.deepEqual(seen.map((o) => o.tcg), [false]);
  });
  await withServer({ discoverDevices: async () => [{ ...dev, bus: 'SATA' }], nvmeQuery: async () => info() }, async ({ get }) => assert.equal((await get()).status, 400));
  await withServer({ nvmeQuery: async () => ({ status: 'unavailable', reason: 'could not open the disk' }) }, async ({ get }) => {
    const d = await (await get()).json(); assert.equal(d.log, null); assert.equal(d.readiness.canStart, false); assert.match(d.error, /could not open/);
  });
});

test('POST /api/selftest (Windows): header, JSON, known kinds; the injected UAC runner gets disk, kind and serial; works without --allow-erase', async () => {
  const runs = [];
  const selfTestRunner = async (a) => { runs.push(a); return { ok: true, kind: a.kind, disk: a.disk, serial: dev.serial, error: null, returnStatus: 1, log: running }; };
  await withServer({ nvmeQuery: async () => info(), selfTestRunner }, async ({ post, b }) => {
    assert.equal((await post({ kind: 'short' }, {})).status, 403);
    assert.equal((await fetch(`${b}/api/selftest`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'selftest', 'Content-Type': 'text/plain' }, body: '{}' })).status, 415);
    for (const kind of ['format', 'long', '', 1, null, 'SHORT', 'constructor']) assert.equal((await post({ kind })).status, 400, `kind ${kind}`);
    assert.equal((await post({ kind: 'short', snapshot: 'stale' })).status, 409);
    assert.equal(runs.length, 0);
    const r = await post({ kind: 'short' }); assert.equal(r.status, 200);
    const d = await r.json();
    assert.deepEqual(runs, [{ disk: 1, kind: 'short', serial: 'SER 1_A.2' }]);
    assert.equal(d.ok, true); assert.equal(d.kind, 'short'); assert.equal(d.returnStatus, 1); assert.deepEqual(d.log, running); assert.match(d.summary, /Running: short/);
  });
});

test('POST /api/selftest: one request per disk at a time (409 while the prompt is open), and not during an erase job on that disk', async () => {
  let release; const gate = new Promise((r) => { release = r; }); let calls = 0;
  const selfTestRunner = async (a) => { calls++; await gate; return { ok: true, kind: a.kind, serial: dev.serial, log: running }; };
  await withServer({ nvmeQuery: async () => info(), selfTestRunner }, async ({ post }) => {
    const first = post({ kind: 'short' });
    for (let i = 0; calls === 0 && i < 400; i++) await new Promise((r) => setTimeout(r, 5));
    assert.equal(calls, 1, 'the first request reached the runner');
    const second = await post({ kind: 'extended' }); assert.equal(second.status, 409); assert.match((await second.json()).error, /already/);
    release(); assert.equal((await first).status, 200);
    assert.equal((await post({ kind: 'short' })).status, 200, 'free again afterwards'); assert.equal(calls, 2);
  });
  // The erase job holds the disk lease for as long as the runner reports busy.
  const jobs = { busy: () => true, start: async () => ({ jobId: 'j1' }), status: async () => null, certificate: () => null };
  await withServer({ nvmeQuery: async () => info(), selfTestRunner: noRunner, allowErase: true, session: createSession({ key: 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12' }), jobs }, async ({ post, b, inv }) => {
    const C = { 'X-Flash-Eraser-Session': 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12' };
    const e = await fetch(`${b}/api/erase`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'erase', 'Content-Type': 'application/json', ...C }, body: JSON.stringify({ snapshot: inv.snapshotId, device: 'disk-1', method: 'overwrite', confirm: 'ERASE' }) });
    assert.equal(e.status, 202);
    const r = await post({ kind: 'short' }, { 'X-Flash-Eraser-Request': 'selftest', ...C }); assert.equal(r.status, 409); assert.match((await r.json()).error, /erase/);
  });
});

test('POST /api/selftest: refuses before the prompt when not ready, when nothing runs to abort, or when the serial cannot be passed safely', async () => {
  await withServer({ nvmeQuery: async () => info(running), selfTestRunner: noRunner }, async ({ post }) => {
    const r = await post({ kind: 'extended' }); assert.equal(r.status, 409); assert.match((await r.json()).error, /already running/);
  });
  await withServer({ nvmeQuery: async () => info(idle), selfTestRunner: noRunner }, async ({ post }) => {
    const r = await post({ kind: 'abort' }); assert.equal(r.status, 409); assert.match((await r.json()).error, /No self-test is running/);
  });
  for (const serial of ['A"B', 'A%X%', 'AB\\', '', null]) {
    await withServer({ discoverDevices: async () => [{ ...dev, serial }], nvmeQuery: async () => info(), selfTestRunner: noRunner }, async ({ post }) => {
      assert.equal((await post({ kind: 'short' })).status, 400, `serial ${serial}`);
    });
  }
});

test('POST /api/selftest: a declined prompt, a refusal or a different drive in the result is reported as not done', async () => {
  await withServer({ nvmeQuery: async () => info(), selfTestRunner: async () => ({ error: 'The administrator prompt was declined.' }) }, async ({ post }) => {
    const r = await post({ kind: 'short' }); assert.equal(r.status, 409); assert.match((await r.json()).error, /declined/);
  });
  await withServer({ nvmeQuery: async () => info(), selfTestRunner: async () => ({ ok: false, kind: 'short', serial: dev.serial, error: 'refusing: cannot start: a sanitize is in progress', log: idle }) }, async ({ post }) => {
    const r = await post({ kind: 'short' }); assert.equal(r.status, 409);
    const d = await r.json(); assert.equal(d.ok, false); assert.match(d.error, /sanitize/); assert.deepEqual(d.log, idle);
  });
  await withServer({ nvmeQuery: async () => info(), selfTestRunner: async () => ({ ok: true, kind: 'short', serial: 'OTHER' }) }, async ({ post }) => {
    const r = await post({ kind: 'short' }); assert.equal(r.status, 409); assert.match((await r.json()).error, /different drive/);
  });
});

test('POST /api/selftest (Linux): 403 asking for sudo unless root; as root it sends directly to the resolved controller and re-reads the log', async () => {
  const ldev = { ...dev, path: '/dev/nvme0n1' };
  const sent = [];
  const selfTestSend = async (t, c, o) => { sent.push({ t, c, o }); return { ok: true, command: 'nvme.self-test.short' }; };
  let q = 0;
  const base = { discoverDevices: async () => [ldev], platform: 'linux', nvmeQuery: async () => (q++ ? info(running) : info()), selfTestRunner: noRunner, selfTestSend, resolveController: async (p) => (p === '/dev/nvme0n1' ? '/dev/nvme0' : null), scanRunner: async () => ({}) };
  await withServer({ ...base, isRoot: () => false }, async ({ post }) => {
    const r = await post({ kind: 'short' }); assert.equal(r.status, 403); assert.match((await r.json()).error, /run Flash Eraser with sudo/); assert.equal(sent.length, 0);
  });
  q = 0;
  await withServer({ ...base, isRoot: () => true }, async ({ post }) => {
    const d = await (await post({ kind: 'short' })).json();
    assert.equal(sent.length, 1); assert.deepEqual(sent[0].t, { platform: 'linux', controller: '/dev/nvme0' }); assert.equal(sent[0].c.cdw10, 1); assert.equal(sent[0].o.dryRun, false);
    assert.equal(d.ok, true); assert.deepEqual(d.log, running);
  });
  q = 0;
  await withServer({ ...base, isRoot: () => true, resolveController: async () => null }, async ({ post }) => {
    assert.equal((await post({ kind: 'short' })).status, 400); assert.equal(sent.length, 1);
  });
});

test('GET /api/selftest?poll=1: light read only (no discover, no full query), identity-checked, and it outlives the 30-minute snapshot while POST does not', async () => {
  let t = 1_000_000, discovers = 0;
  const polls = [];
  let pollResult = { status: 'reported', identity: { result: 'match', field: 'eui64' }, log: running };
  await withServer({ now: () => t, discoverDevices: async () => { discovers++; return [dev]; }, nvmeQuery: async () => { throw new Error('the full query must not run for a poll'); },
    selfTestPoll: async (d, o) => { polls.push({ d, o }); return pollResult; }, selfTestRunner: noRunner }, async ({ get, post, inv }) => {
    const before = discovers, q = `device=disk-1&snapshot=${inv.snapshotId}&poll=1`;
    assert.equal((await get(undefined, 'device=disk-1&snapshot=nope&poll=1')).status, 409, 'unknown snapshot');
    assert.equal((await get(undefined, `device=disk-9&snapshot=${inv.snapshotId}&poll=1`)).status, 409, 'device not in the snapshot');
    const ok = await get(undefined, q);
    assert.equal(ok.status, 200); const d = await ok.json();
    assert.deepEqual(d.log, running); assert.equal(d.poll, true); assert.match(d.summary, /Running: short, 40% done/);
    assert.equal(discovers, before, 'no discover for a poll'); assert.equal(polls.at(-1).d.path, dev.path); assert.equal(polls.at(-1).o.platform, 'win32');
    // 31 minutes later: the poll still answers; the full read and POST say refresh.
    t += 31 * 60 * 1000;
    assert.equal((await get(undefined, q)).status, 200);
    assert.equal((await get()).status, 409);
    assert.equal((await post({ kind: 'abort' })).status, 409);
    // A different drive behind the same disk number, no identity answer, or no read: refuse.
    for (const r of [{ status: 'reported', identity: { result: 'mismatch' }, log: running }, { status: 'reported', identity: { result: 'unknown' }, log: running }, { status: 'unavailable', reason: 'could not open the disk' }]) {
      pollResult = r; const res = await get(undefined, q); assert.equal(res.status, 409, JSON.stringify(r)); assert.match((await res.json()).error, /refresh/i);
    }
    // After a day even the poll needs a fresh inventory.
    pollResult = { status: 'reported', identity: { result: 'match' }, log: running };
    t += 24 * 60 * 60 * 1000;
    assert.equal((await get(undefined, q)).status, 409);
    assert.equal(discovers, before);
  });
});
