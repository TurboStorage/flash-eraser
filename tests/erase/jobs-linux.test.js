// Guided overwrite on Linux and the read-back choice (erase-jobs.js, linux-overwrite.js runLinuxOverwrite).
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createJobRunner, GUIDED } from '../../src/erase/erase-jobs.js';
import { runLinuxOverwrite } from '../../src/linux/linux-overwrite.js';
import { planErase } from '../../src/erase/erase-plan.js';

const device = { kernelDeviceNumber: '259:1', id: '/dev/sdy', path: '/dev/sdy', model: 'M', serial: 'SER9', size: 8 << 20, bus: 'usb', volumes: [], topology: { holders: [] } };
const shown = (d) => ({ confirm: 'ERASE', expected: driveIdentity(d) });
const plan = () => ({ methods: [{ method: 'overwrite', label: 'Overwrite', assurance: 'clear', available: true, blockers: [] }] });
const tick = () => new Promise((r) => setTimeout(r, 10));

function linuxRunner(over = {}) {
  const calls = [];
  // The fake reports a read-back as linux-overwrite.js does (verified, mismatches, capacity): a job passes
  // only with a logically verified result (erase-jobs.js jobStateOf). makeDir is a no-op so the test
  // creates no folder (on Windows '/tmp' would be made at the root of the current drive).
  const r = createJobRunner({ platform: 'linux', query: async () => ({}), plan, isAdmin: async () => true, tmp: '/tmp', makeDir: async () => {}, readText: async () => '{}',
    executors: { overwriteLinux: async (...a) => { calls.push(a); const cap = a[1].verify === 'capacity';
      return { sent: true, ok: true, result: 'overwrite complete', steps: [], verified: cap ? 'pass 3 (random): every block, capacity check' : 'pass 1 (zeros): first and last 64 MiB, 64 random 4 KiB blocks', mismatches: 0, ...(cap ? { capacity: { ok: true } } : {}) }; } }, operator: 't', host: 'h', ...over });
  return { r, calls };
}

test('Linux offers Sanitize, Format NVM, TCG revert and overwrite as guided jobs', () => {
  assert.deepEqual(GUIDED.linux, ['sanitize-crypto', 'sanitize-block', 'format-crypto', 'format-user-data', 'tcg-revert-msid', 'tcg-psid-revert', 'sanitize-overwrite', 'overwrite', 'ata-security-erase', 'ata-security-erase-enhanced', 'ata-sanitize-block', 'ata-sanitize-crypto', 'ata-sanitize-overwrite', 'scsi-sanitize-crypto', 'scsi-sanitize-block', 'scsi-sanitize-overwrite']); assert.ok(GUIDED.win32.includes('overwrite'));
});

test('Linux overwrite job: by serial, chosen standard and read-back; capacity needs a random last pass; bad read-back refused', async () => {
  const { r, calls } = linuxRunner();
  assert.match((await r.start({ device, methodId: 'overwrite', ...shown(device), verify: 'bogus' })).error, /Read-back must be/);
  assert.match((await r.start({ device, methodId: 'overwrite', ...shown(device), standard: 'bsi-vsitr', verify: 'capacity' })).error, /last pass is random/);
  assert.equal((await r.start({ device, methodId: 'overwrite', ...shown(device), standard: 'zeros' })).error, undefined);
  await tick();
  const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device), standard: 'dod-5220-22-m', verify: 'capacity' });
  await tick();
  assert.equal(calls[0][0], 'SER9'); assert.equal(calls[0][1].standard, 'zeros'); assert.equal(calls[0][1].verify, 'sample', 'sampled read-back by default');
  const { onLive, shouldStop, progressPath, expected, ...chosen } = calls[1][1]; assert.deepEqual(expected, shown(device).expected);
  assert.deepEqual(chosen, { standard: 'dod-5220-22-m', verify: 'capacity' });
  assert.equal(typeof onLive, 'function'); assert.equal(shouldStop(), false);
  assert.match(calls[1][1].progressPath, /flash-eraser-job-/);
  const st = await r.status(jobId); assert.equal(st.state, 'passed'); assert.match(st.label, /DoD 5220\.22-M \(3 passes\), capacity check/);
  assert.equal(st.claim.outcome, 'logical-verified'); assert.match(st.claim.banner, /every block read back/);
  const noRoot = linuxRunner({ isAdmin: async () => false });
  assert.equal((await noRoot.r.start({ device, methodId: 'overwrite', ...shown(device) })).status, 403);
});

test('runLinuxOverwrite: preview, then the run on the drive that was shown; progress file written; result line', async () => {
  const mem = Buffer.alloc(8 << 20), writes = [];
  const fh = { stat: async () => ({ rdev: 0x10301n }), write: async (b, o, n, pos) => { b.copy(mem, pos, o, o + n); return { bytesWritten: n }; }, read: async (b, o, n, pos) => { mem.copy(b, o, pos, pos + n); return { bytesRead: n }; }, sync: async () => {}, close: async () => {} };
  const deps = { discover: async () => [device], open: async () => fh, exec: async () => ({}), isRoot: () => true, seed: 3n, writeFile: async (p, t) => { writes.push([p, JSON.parse(t)]); } };
  const r = await runLinuxOverwrite('SER9', { expected: shown(device).expected, standard: 'nist-800-88-clear', verify: 'full', progressPath: '/tmp/p.json', deps });
  assert.equal(r.ok, true, r.error); assert.match(r.result, /overwrite complete \(NIST SP 800-88 \(1 pass, random\)\): 1 pass\(es\) over 0\.0 GB/);
  assert.ok(writes.length >= 1 && writes[0][0] === '/tmp/p.json' && writes[0][1].phase === 'write');
  const refused = await runLinuxOverwrite('SER9', { expected: shown(device).expected, deps: { ...deps, discover: async () => [{ ...device, system: true }] } });
  assert.equal(refused.ok, false); assert.match(refused.result, /not started: system or boot disk/);
  const missing = await runLinuxOverwrite('NOPE', { deps });
  const before = writes.length; for (const expected of [undefined, { ...shown(device).expected, serial: 'SER8' }, { ...shown(device).expected, size: 5 }]) await assert.rejects(runLinuxOverwrite('SER9', { expected, progressPath: '/tmp/p.json', deps: { ...deps, open: async () => { throw new Error('opened'); } } }), /drive/); assert.equal(writes.length, before, 'another drive under the serial: refused before the exclusive open');
  assert.match(missing.result, /not started: serial NOPE: found 0 drives/);
  // Clear in the result's assurance string only for a run whose every pass was written and read back.
  assert.match(r.assurance, /No method class: every pass was written/);
  for (const x of [refused, missing]) { assert.doesNotMatch(x.assurance, /\bClear\b/); assert.match(x.assurance, /No method class/); }
});

test('real runLinuxOverwrite results (sampled, full, capacity) map to job state passed through the claim', async () => {
  const { jobStateOf } = await import('../../src/erase/erase-jobs.js'), { claimFromResult } = await import('../../src/erase/assurance.js');
  for (const [verify, standard, banner] of [['sample', 'zeros', /\(sampled\)/], ['full', 'zeros', /every block read back/], ['capacity', 'dod-5220-22-m', /every block read back/]]) {
    const mem = Buffer.alloc(8 << 20);
    const fh = { stat: async () => ({ rdev: 0x10301n }), write: async (b, o, n, pos) => { b.copy(mem, pos, o, o + n); return { bytesWritten: n }; }, read: async (b, o, n, pos) => { mem.copy(b, o, pos, pos + n); return { bytesRead: n }; }, sync: async () => {}, close: async () => {} };
    // Capacity: the scan engine is stubbed with a clean whole-device scan (capacity-linux.test.js runs the real one).
    const scan = async (t, opts) => ({ length: opts.length, MismatchBlocks: 0, FirstMismatches: [], CellMismatch: [0], UnreadableSectors: 0, UnreadableChunks: 0, FirstUnreadable: -1, StopReason: null, Seconds: 0, BytesRead: opts.length });
    const result = await runLinuxOverwrite('SER9', { expected: shown(device).expected, standard, verify, deps: { discover: async () => [device], open: async () => fh, exec: async () => ({}), isRoot: () => true, seed: 5n, scan } });
    assert.equal(result.ok, true, `${verify}: ${result.error}`);
    const claim = claimFromResult({ method: 'overwrite', result, planEvidence: { assurance: 'clear' } });
    assert.equal(claim.outcome, 'logical-verified', `${verify}: ${JSON.stringify({ verified: result.verified, mismatches: result.mismatches, capacity: result.capacity?.ok })}`);
    assert.match(claim.banner, banner, verify); assert.equal(jobStateOf(claim), 'passed', verify);
  }
});

test('runLinuxOverwrite writes progress by exclusive create and rename, never through an existing path', async () => {
  const { mkdtemp, readFile, rm, readdir } = await import('node:fs/promises'), { tmpdir } = await import('node:os'), path = await import('node:path');
  const dir = await mkdtemp(path.join(tmpdir(), 'fe-prog-')), target = path.join(dir, 'p.json');
  const mem = Buffer.alloc(8 << 20);
  const fh = { stat: async () => ({ rdev: 0x10301n }), write: async (b, o, n, pos) => { b.copy(mem, pos, o, o + n); return { bytesWritten: n }; }, read: async (b, o, n, pos) => { mem.copy(b, o, pos, pos + n); return { bytesRead: n }; }, sync: async () => {}, close: async () => {} };
  try {
    const r = await runLinuxOverwrite('SER9', { expected: shown(device).expected, progressPath: target, deps: { discover: async () => [device], open: async () => fh, exec: async () => ({}), isRoot: () => true, seed: 1n } });
    assert.equal(r.ok, true, r.error);
    for (let i = 0; i < 40 && !(await readdir(dir)).includes('p.json'); i++) await new Promise((res) => setTimeout(res, 50)); // the progress write is not awaited
    assert.equal(JSON.parse(await readFile(target, 'utf8')).phase, 'write');
    assert.deepEqual(await readdir(dir), ['p.json'], 'no temp file left behind');
  } finally { await rm(dir, { recursive: true, force: true }); }
});

// Stop for the Linux overwrite, on an in-memory disk. stopWhen(event) flips the flag from inside the run.
async function stoppable(stopWhen, { verify = 'sample', standard = 'zeros' } = {}) {
  const { claimFromResult } = await import('../../src/erase/assurance.js');
  const size = 8 << 20, mem = Buffer.alloc(size, 0x5a), seen = { writes: 0, reads: 0, syncs: 0 };
  let stop = false;
  const check = (e) => { if (stopWhen(e, seen)) stop = true; };
  const fh = { stat: async () => ({ rdev: 0x10301n }), write: async (b, o, n, pos) => { b.copy(mem, pos, o, o + n); seen.writes++; check('write'); return { bytesWritten: n }; }, read: async (b, o, n, pos) => { mem.copy(b, o, pos, pos + n); seen.reads++; check('read'); return { bytesRead: n }; }, sync: async () => { seen.syncs++; }, close: async () => {} };
  const result = await runLinuxOverwrite('SER9', { expected: shown(device).expected, standard, verify, onLive: (e) => check(e.stage), shouldStop: () => stop, deps: { discover: async () => [device], open: async () => fh, exec: async () => ({}), isRoot: () => true, seed: 5n, random: () => 0.5 } });
  return { result, mem, seen, claim: claimFromResult({ method: 'overwrite', result, planEvidence: { assurance: 'clear' } }) };
}

test('stop before the first write: nothing is written', async () => {
  const { result, seen, mem, claim } = await stoppable((e) => e === 'check');
  assert.equal(result.stopped, 'before'); assert.equal(result.sent, false); assert.equal(seen.writes, 0); assert.ok(mem.every((v) => v === 0x5a));
  assert.equal(claim.outcome, 'not-started'); assert.match(result.result, /before anything was written/);
});

test('stop during the write: ends after the chunk, records how far it got, and is never complete', async () => {
  for (const verify of ['sample', 'capacity']) {
    const { result, mem, seen, claim } = await stoppable((e) => e === 'write', { verify, standard: verify === 'capacity' ? 'nist-800-88-clear' : 'zeros' });
    assert.equal(result.stopped, 'write', verify); assert.equal(result.written, 4 << 20); assert.equal(result.ok, false); assert.ok(seen.syncs >= 1);
    assert.equal(result.verified, undefined); assert.equal(result.capacity, undefined); assert.equal(result.writeFailedAt, undefined); assert.equal(seen.reads, 0);
    assert.ok(mem.subarray(4 << 20).every((v) => v === 0x5a), 'the rest is untouched');
    assert.equal(claim.outcome, 'failed'); assert.match(claim.banner, /STOPPED/); assert.match(result.result, /in pass 1 of 1 after 0\.0 GB; the rest of the drive still holds its old data/);
  }
});

test('stop between passes: the finished pass is counted', async () => {
  const { result, claim } = await stoppable((e, s) => e === 'write' && s.writes === 2, { standard: 'dod-5220-22-m' });
  assert.equal(result.stopped, 'write'); assert.equal(result.passesDone, 1); assert.match(result.result, /in pass 2 of 3 .*earlier passes covered the whole drive/); assert.match(claim.banner, /STOPPED/);
});

test('stop during the read-back (before it, sampled, full): no read-back claim', async () => {
  for (const [name, verify, when] of [['after the last write', 'sample', (e, s) => e === 'write' && s.writes === 2], ['sampled', 'sample', (e) => e === 'read'], ['full', 'full', (e) => e === 'read']]) {
    const { result, claim } = await stoppable(when, { verify });
    assert.equal(result.stopped, 'verify', name); assert.equal(result.ok, false); assert.equal(result.verified, undefined); assert.equal(result.passesDone, 1);
    assert.equal(claim.outcome, 'failed', name); assert.match(claim.banner, /STOPPED/); assert.match(result.result, /during the read-back: 1 pass\(es\) written/);
    assert.match(result.assurance, /No method class/);
  }
});

test('stop during the capacity scan: the scan is told to stop and there is no verdict', async () => {
  let stop = false, told = null;
  const size = 8 << 20, fh = { stat: async () => ({ rdev: 0x10301n }), write: async (buf, o, n) => ({ bytesWritten: n }), read: async (buf, o, n) => ({ bytesRead: n }), sync: async () => {}, close: async () => {} };
  const scan = async (target, opts) => { stop = true; told = opts.shouldStop(); return { Stopped: true, StopReason: null, Seconds: 1, length: size }; };
  const result = await runLinuxOverwrite('SER9', { expected: shown(device).expected, standard: 'nist-800-88-clear', verify: 'capacity', shouldStop: () => stop, deps: { discover: async () => [device], open: async () => fh, exec: async () => ({}), isRoot: () => true, seed: 5n, scan } });
  assert.equal(told, true); assert.equal(result.stopped, 'verify'); assert.equal(result.capacity, undefined); assert.equal(result.verified, undefined); assert.equal(result.ok, false);
});

test('the Linux media scan engine stops on shouldStop', async (t) => {
  const { runLinuxScan } = await import('../../src/linux/linux-scan.js'), { mkdtemp, writeFile, rm } = await import('node:fs/promises'), { tmpdir } = await import('node:os'), path = await import('node:path');
  const dir = await mkdtemp(path.join(tmpdir(), 'fe-stop-'));
  try {
    const file = path.join(dir, 'img'); await writeFile(file, Buffer.alloc(8 << 20));
    const r = await runLinuxScan(file, { shouldStop: () => true, hash: false, threads: 2 });
    if (r.error) return t.skip(r.error);
    assert.equal(r.Stopped, true);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('a stop asked before the scan starts never starts the scan helper', async () => {
  const { runLinuxScan } = await import('../../src/linux/linux-scan.js'), { mkdtemp, writeFile, rm } = await import('node:fs/promises'), { tmpdir } = await import('node:os'), path = await import('node:path');
  const dir = await mkdtemp(path.join(tmpdir(), 'fe-stop-')); let started = 0;
  try {
    const file = path.join(dir, 'img'); await writeFile(file, Buffer.alloc(8 << 20));
    const r = await runLinuxScan(file, { shouldStop: () => true, hash: false, threads: 2, nativeSpawn: () => { started++; return null; } });
    assert.equal(started, 0); assert.equal(r.Stopped, true); assert.equal(r.BytesRead, 0); assert.equal(r.Sha256, null);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('the overwrite job can be stopped; the job ends failed with the stop recorded; a Sanitize job cannot', async () => {
  let release; const gate = new Promise((r) => { release = r; });
  const { r } = linuxRunner({ plan: () => ({ methods: ['overwrite', 'sanitize-block'].map((method) => ({ method, label: method, available: true, blockers: [] })) }),
    executors: { overwriteLinux: async (s, o) => { await gate; assert.equal(o.shouldStop(), true); return { sent: true, ok: false, stopped: 'write', written: 4096, result: 'stopped on request in pass 1' }; }, eraseLinux: async () => { await gate; return { sent: false, ok: false }; } },
    writeStop: async () => { throw new Error('a Linux job writes no stop file'); } });
  const { jobId } = await r.start({ device, methodId: 'overwrite', ...shown(device) });
  assert.equal((await r.status(jobId)).canStop, true);
  const other = await r.start({ device: { ...device, serial: 'SER8', path: '/dev/sdx' }, methodId: 'sanitize-block', ...shown({ ...device, serial: 'SER8', path: '/dev/sdx' }) });
  assert.equal((await r.status(other.jobId)).canStop, false); assert.equal((await r.stop(other.jobId)).status, 409);
  assert.deepEqual(await r.stop(jobId), { stopping: true }); assert.equal((await r.status(jobId)).stopping, true);
  release(); await tick();
  const st = await r.status(jobId);
  assert.equal(st.state, 'failed'); assert.equal(st.result.stopped, 'write'); assert.equal(st.result.written, 4096); assert.match(st.claim.banner, /STOPPED/); assert.equal(st.canStop, false);
});

test('a stop during the capacity check keeps the write failure in the result text', async () => {
  let stop = false, writes = 0;
  const fh = { stat: async () => ({ rdev: 0x10301n }), write: async (b, o, n) => { if (++writes === 17) throw Object.assign(new Error('x'), { code: 'EIO' }); return { bytesWritten: n }; }, read: async (b, o, n) => ({ bytesRead: n }), sync: async () => {}, close: async () => {} };
  const scan = async () => { stop = true; return { Stopped: true, StopReason: null, Seconds: 1 }; };
  const r = await runLinuxOverwrite('SER9', { expected: { serial: 'SER9' }, standard: 'nist-800-88-clear', verify: 'capacity', shouldStop: () => stop, deps: { discover: async () => [{ ...device, size: 80 << 20 }], open: async () => fh, exec: async () => ({}), isRoot: () => true, seed: 5n, scan } });
  assert.equal(r.stopped, 'verify'); assert.match(r.result, /writes had failed after/);
});

test('the native scan engine is ended mid-scan when a stop is asked for', async () => {
  const { runLinuxScanDirect } = await import('../../src/linux/linux-scan.js'), { EventEmitter } = await import('node:events'), { PassThrough } = await import('node:stream');
  const child = Object.assign(new EventEmitter(), { stdout: new PassThrough(), killed: false });
  child.kill = () => { child.killed = true; setImmediate(() => child.emit('close')); };
  let stop = false; setTimeout(() => { stop = true; }, 20);
  const r = await runLinuxScanDirect(child, { size: 8 << 20, sector: 512 }, { shouldStop: () => stop, hash: false });
  assert.equal(child.killed, true); assert.equal(r.Stopped, true); assert.equal(r.StopReason, null);
});

// What each system offers for a drive that can do everything, from the planner and the guided list together.
function offered(platform) {
  const device = { path: platform === 'win32' ? '//./PhysicalDrive3'.replaceAll('/', String.fromCharCode(92)) : '/dev/nvme0n1', model: 'Fixture', serial: 'S', bus: 'NVMe', size: 16 * 1024 * 1024, system: false, boot: false, volumes: [], topology: { holders: [] } };
  const tcg = { state: 'enabled-unlocked', discovery: { ssc: ['Opal SSC 2.0'], locking: { lockingEnabled: true }, blockSid: { sidValueEqualsMsid: true, sidAuthenticationBlocked: false }, features: [{ code: '0x0203', decoded: { baseComId: 0x07fe } }] } };
  const names = new Set();
  // Two controllers, because the Windows driver builds a secure erase only where the matching Sanitize action is absent.
  for (const sanitize of [true, false]) {
    const identifyController = { model: 'Fixture', serial: 'S', firmware: 'TESTFW12', vendorId: 0x1987, namespaces: 1, cmic: 0, sanicap: { raw: sanitize ? 7 : 0, cryptoErase: sanitize, blockErase: sanitize, overwrite: sanitize }, oacs: { formatNvm: true, securitySendReceive: true, deviceSelfTest: false }, fna: { cryptoEraseSupported: true } };
    const identifyNamespace = { currentFormat: 0, formats: [{ index: 0, metadataBytes: 0 }], protectionInformation: 0 };
    const plan = planErase({ platform, osBuild: 26300, device, identifyController, identifyNamespace, identity: { result: 'match' }, tcg, linuxControllerPath: '/dev/nvme0', exclusive: { exclusive: true }, nvmeCli: { major: 2 } });
    for (const m of plan.methods) if (m.available && GUIDED[platform].includes(m.method)) names.add(m.method);
  }
  return names;
}

test('Windows and Linux offer the same guided routes, except where a named reason stops one', () => {
  const WINDOWS_ONLY = {
    'win-format-user-data': 'The translation belongs to the Windows NVMe driver; Linux sends format-user-data.',
    'win-format-crypto': 'The translation belongs to the Windows NVMe driver; Linux sends format-crypto.',
  };
  const LINUX_ONLY = {
    'format-user-data': 'Full Windows refuses a direct Format NVM outside WinPE.',
    'format-crypto': 'Full Windows refuses a direct Format NVM outside WinPE.',
    'sanitize-overwrite': 'Full Windows refuses Sanitize overwrite outside WinPE.',
  };
  const win = offered('win32'), linux = offered('linux');
  assert.deepEqual([...win].filter((m) => !linux.has(m)).sort(), Object.keys(WINDOWS_ONLY).sort());
  assert.deepEqual([...linux].filter((m) => !win.has(m)).sort(), Object.keys(LINUX_ONLY).sort());
});
