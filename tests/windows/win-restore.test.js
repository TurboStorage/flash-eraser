import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, existsSync, readFileSync, mkdirSync, rmSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path, { join } from 'node:path';
import { findSavedBlocks, savedBlocksAdvice, restoreScript, summarizeRestore } from '../../src/windows/win-restore.js';
import { main, parseArgs } from '../../tools/erase-win.mjs';
import { runPowerShell, tempJobs, fixtureScript, COUNTERS_PS, parseTwo, discoveryHex, ADMIN_ACL_FIXTURE_PS, testScriptOpts } from '../kits/ps-fixture.js';

const JOB = '0a1b2c3d-1111-2222-3333-444455556666', OTHER = '0a1b2c3d-1111-2222-3333-777788889999';
const MB = 1024 * 1024, SIZE = 16 * MB, OFFS = [MB, 8 * MB, 15 * MB];
const block = (v) => Buffer.alloc(4096, v).toString('base64');
function record(over = {}) {
  return { disk: 3, serial: 'fixture', size: SIZE, nonce: JOB, jobId: JOB, method: 'sanitize-block', identifySerial: 'I', createdAt: '2026-11-22T10:00:00.000Z',
    before: { sstatRaw: 257, sos: 1, gde: 1, nde: 0, scdw10: 0 }, lockingBefore: null, blocks: OFFS.map((offset, i) => ({ offset, data: block(0x10 + i) })), ...over };
}

test('findSavedBlocks: normalized serial match, armed reading attached, malformed and foreign files skipped', () => {
  const jobs = tempJobs();
  try {
    writeFileSync(join(jobs.dir, `${JOB}.markers.json`), '\ufeff' + JSON.stringify(record({ serial: 'AB_12.' })));
    writeFileSync(join(jobs.dir, `${JOB}.armed.json`), JSON.stringify({ jobId: JOB, armed: { sos: 1, gde: 0, nde: 0, scdw10: 0 } }));
    writeFileSync(join(jobs.dir, `${OTHER}.markers.json`), JSON.stringify(record({ serial: 'someone else', jobId: OTHER, nonce: OTHER })));
    writeFileSync(join(jobs.dir, '0a1b2c3d-1111-2222-3333-aaaaaaaaaaaa.markers.json'), '{not json');
    writeFileSync(join(jobs.dir, '0a1b2c3d-1111-2222-3333-bbbbbbbbbbbb.markers.json'), JSON.stringify(record({ serial: 'ab12', blocks: [] })));
    writeFileSync(join(jobs.dir, 'notes.markers.json'), JSON.stringify(record({ serial: 'ab12' })));
    const found = findSavedBlocks({ dir: jobs.dir, serial: 'ab 12' });
    assert.deepEqual(found.map((j) => j.jobId), [JOB]);
    assert.equal(found[0].method, 'sanitize-block'); assert.deepEqual(found[0].armed, { sos: 1, gde: 0, nde: 0, scdw10: 0 }); assert.deepEqual(found[0].offsets, OFFS);
    assert.deepEqual(findSavedBlocks({ dir: join(jobs.dir, 'missing'), serial: 'ab12' }), []);
    assert.deepEqual(findSavedBlocks({ dir: jobs.dir, serial: '' }), []);
  } finally { jobs.done(); }
});

test('status advice: running -> do not restore; ran -> do not restore; unchanged -> the restore command; never "safe"', () => {
  const job = { jobId: JOB, method: 'sanitize-block', path: 'C:\\j.markers.json', armed: { sos: 1, gde: 0, nde: 0, scdw10: 0 } };
  assert.match(savedBlocksAdvice(job, { statusCode: 2 }, 3, 'S'), /A sanitize is running\. Do not restore/);
  assert.match(savedBlocksAdvice(job, { statusCode: 1, lastCommandDword10: 2, globalDataErased: true }, 3, 'S'), /The sanitize ran .*do not restore/);
  assert.match(savedBlocksAdvice(job, { statusCode: 1, lastCommandDword10: 0, globalDataErased: true }, 3, 'S'), /The sanitize ran/, 'GDE now 1 after an armed 0');
  const same = savedBlocksAdvice(job, { statusCode: 1, lastCommandDword10: 0, globalDataErased: false }, 3, 'S');
  assert.match(same, /Nothing appears to have run/); assert.match(same, new RegExp(`--disk 3 --restore-markers ${JOB} --serial S --execute --confirm ERASE`));
  assert.match(savedBlocksAdvice(job, null, 3, 'S'), /not known/);
  assert.match(savedBlocksAdvice({ ...job, armed: null, before: null }, { statusCode: 1, lastCommandDword10: 0, globalDataErased: false }, 3, 'S'), /holds no Sanitize Status log reading.*will refuse/, 'no reading: not known');
  assert.match(savedBlocksAdvice(job, { statusCode: 3, lastCommandDword10: 0, globalDataErased: false }, 3, 'S'), /changed since the job \(state 3\)\. Do not restore/, 'state differs, same SCDW10');
  assert.match(savedBlocksAdvice({ ...job, armed: null, before: { sos: 1, scdw10: 0, gde: 1 } }, { statusCode: 1, lastCommandDword10: 0, globalDataErased: true }, 3, 'S'), /The sanitize ran/, 'no armed reading and GDE now 1');
  assert.match(savedBlocksAdvice({ ...job, armed: null, before: { sos: 1, scdw10: 0, gde: 1 } }, { statusCode: 1, lastCommandDword10: 0, globalDataErased: false }, 3, 'S'), /Nothing appears to have run/);
  assert.match(savedBlocksAdvice({ ...job, method: 'win-format-user-data', armed: null }, null, 3, 'S'), /Not read by --status\. The restore reads the 3 marker blocks first.*--restore-markers/);
  assert.match(savedBlocksAdvice({ ...job, method: 'tcg-psid-revert', armed: null }, { statusCode: 1 }, 3, 'S'), /TCG Locking feature/);
  for (const s of [{ statusCode: 2 }, { statusCode: 1, lastCommandDword10: 0 }, null]) assert.doesNotMatch(savedBlocksAdvice(job, s, 3, 'S'), /\bsafe\b/i);
});

test('restore script: identity first, lock/offline before the evidence, evidence before any write, guarded inputs', () => {
  const s = restoreScript(3, { diskSerial: 'S', identifySerial: 'I', jobId: JOB, file: `C:\\d\\${JOB}.markers.json` });
  const at = (k, from = 0) => { const i = s.indexOf(k, from); assert.ok(i >= 0, `missing ${k}`); return i; };
  const ident = at('Get-Disk -Number 3'), dup = at('reported by more than one disk'), idf = at('identity mismatch: Identify'), size = at('differs from the recorded'), lock = at('[FlashEraserPrep]::LockAll'),
    off = at('SetOffline(3, $true)'), nc = at('$nc = [ordered]'), gate = at('if (-not $nc.ok)'), write = at('[FlashEraserVerify]::Write(');
  assert.ok(ident < dup && dup < idf && idf < size && size < lock && lock < off && off < nc && nc < gate && gate < write);
  assert.equal(s.split('[FlashEraserVerify]::Write(').length - 1, 1);
  assert.ok(at('[IO.File]::Delete($file)') > write, 'the saved file is deleted only after the writes');
  assert.match(s, /\$logCheck = \(\$o\.method -like 'sanitize-\*'\)/);
  assert.throws(() => restoreScript(3, { diskSerial: 'S', identifySerial: 'I', jobId: 'nope', file: 'x' }), /job id/);
  assert.throws(() => restoreScript(3, { diskSerial: 'S', identifySerial: 'I', jobId: JOB, file: `C:\\d\\${OTHER}.markers.json` }), /saved-blocks file/);
  assert.match(summarizeRestore({ ok: false, written: 0, error: 'refusing: x' }).result, /^Nothing was written: refusing: x/);
  assert.match(summarizeRestore({ ok: false, written: 2, error: 'w' }).result, /FAILED after 2 of 3 .*left offline/);
});

test('CLI parse: --restore-markers needs a job UUID; --execute needs --confirm; not with --status', () => {
  assert.equal(parseArgs(['--disk', '3', '--restore-markers', JOB]).restoreMarkers, JOB);
  assert.throws(() => parseArgs(['--disk', '3', '--restore-markers', '../x']), /job id/);
  assert.throws(() => parseArgs(['--disk', '3', '--restore-markers']), /job id/);
  assert.throws(() => parseArgs(['--disk', '3', '--restore-markers', JOB, '--execute']), /--confirm/);
  assert.throws(() => parseArgs(['--disk', '3', '--restore-markers', JOB, '--status']), /separate/);
  assert.throws(() => parseArgs(['--disk', '3', '--route', 'scsi', '--method', 'sanitize-overwrite']), /sanitize-block and sanitize-crypto only/);
  assert.throws(() => parseArgs(['--disk', '3', '--route', 'ata']), /--route/);
  assert.equal(parseArgs(['--disk', '3', '--route', 'scsi']).route, 'scsi');
});

const dev = { path: '\\\\.\\PhysicalDrive3', model: 'M', serial: 'fixture', offline: true };
const info = { identifyController: { model: 'M ', serial: 'I ' }, logs: { sanitize: { statusCode: 1, lastCommandDword10: 0, globalDataErased: false } } };
test('CLI: --status lists the saved blocks for the serial; --restore-markers previews, confirms exactly, refuses ambiguity', async () => {
  const jobs = tempJobs();
  try {
    writeFileSync(join(jobs.dir, `${JOB}.markers.json`), JSON.stringify(record()));
    writeFileSync(join(jobs.dir, `${JOB}.armed.json`), JSON.stringify({ jobId: JOB, armed: { sos: 1, gde: 0, nde: 0, scdw10: 0 } }));
    const restores = [];
    const deps = { jobsDir: jobs.dir, manifestBase: join(jobs.dir, 'manifests'), discover: async () => [dev], query: async (_d, o) => { assert.equal(o.tcg, false); return info; }, run: async () => { throw new Error('no erase'); }, restore: async (disk, ids, o) => { restores.push({ disk, ids, o }); return { ok: true, written: 3, result: 'restored' }; } };
    const st = await main(['--disk', '3', '--status'], { platform: 'win32', out: () => {}, deps });
    assert.equal(st.savedBlocks.length, 1); assert.equal(st.savedBlocks[0].jobId, JOB); assert.match(st.savedBlocks[0].next, /Nothing appears to have run/); assert.match(st.savedBlocksNote, /clear text/);
    const amb = await main(['--disk', '3', '--status'], { platform: 'win32', out: () => {}, deps: { ...deps, discover: async () => [dev, { ...dev, path: '\\\\.\\PhysicalDrive4' }] } });
    assert.equal(amb.action, 'status', '--status is still allowed with a duplicate identity');
    await assert.rejects(main(['--disk', '3', '--restore-markers', JOB], { platform: 'win32', out: () => {}, deps: { ...deps, discover: async () => [dev, { ...dev, path: '\\\\.\\PhysicalDrive4' }] } }), /more than one disk/);
    // No manifest for this job: the preview is refused (it predates manifests or its manifest is missing).
    const p = await main(['--disk', '3', '--restore-markers', JOB], { platform: 'win32', out: () => {}, deps });
    assert.equal(p.action, 'restore-preview'); assert.ok(p.blockers.some((b) => /predates manifests or its manifest is missing/.test(b)), p.blockers.join('; ')); assert.equal(p.confirmWith, 'ERASE'); assert.equal(restores.length, 0);
    // With a manifest in place for the job: the preview is clear and the confirmed restore runs (the elevated script checks the manifest itself).
    mkdirSync(join(jobs.dir, 'manifests', JOB), { recursive: true }); writeFileSync(join(jobs.dir, 'manifests', JOB, 'manifest.json'), '{}');
    // With the old-job flag and its typed confirmation: the preview is clear and the confirmed restore runs as an old job, logged as such.
    const pf = await main(['--disk', '3', '--restore-markers', JOB], { platform: 'win32', out: () => {}, deps });
    assert.deepEqual(pf.blockers, []); assert.ok(pf.checks.some((c) => /Sanitize Status log must equal/.test(c))); assert.equal(restores.length, 0);
    await assert.rejects(main(['--disk', '3', '--restore-markers', JOB, '--serial', 'X', '--execute', '--confirm', 'ERASE'], { platform: 'win32', out: () => {}, deps }), /not this drive/); assert.equal(restores.length, 0);
    const r = await main(['--disk', '3', '--restore-markers', JOB, '--serial', 'I', '--execute', '--confirm', 'ERASE'], { platform: 'win32', out: () => {}, deps });
    assert.equal(r.ok, true); assert.equal(restores.length, 1); assert.equal(restores[0].o.jobId, JOB); assert.equal(restores[0].o.file, join(jobs.dir, `${JOB}.markers.json`)); assert.deepEqual(restores[0].ids, { diskSerial: 'fixture', identifySerial: 'I' });
    assert.equal(path.basename(restores[0].o.manifestFile), 'manifest.json'); assert.equal(path.basename(path.dirname(restores[0].o.manifestFile)), JOB);
    const none = await main(['--disk', '3', '--restore-markers', OTHER, '--serial', 'I', '--execute', '--confirm', 'ERASE'], { platform: 'win32', out: () => {}, deps });
    assert.equal(none.restored, false); assert.match(none.refused.join(), /no saved-blocks file/); assert.equal(restores.length, 1);
  } finally { jobs.done(); }
});

// The real restore PowerShell against in-memory fakes.
// Manifest: by default the matching manifest is written; manifest: null writes none (old job).
function matchingManifest(rec) {
  return { jobId: JOB, serial: rec.serial, size: rec.size, offsets: rec.blocks.map((b) => b.offset), sha256: rec.blocks.map((b) => createHash('sha256').update(Buffer.from(b.data, 'base64')).digest('hex')) };
}
function runRestoreFixture({ rec = record(), armed = { sos: 1, gde: 0, nde: 0, scdw10: 0 }, logs = '1,0', online = true, setup = '', seed = OFFS, jobRecord = null, manifest = undefined } = {}) {
  const jobs = tempJobs();
  const manifestFile = join(jobs.dir, 'manifests', JOB, 'manifest.json');
  const manifestBody = manifest === undefined ? matchingManifest(rec) : manifest;
  if (manifestBody) { mkdirSync(join(jobs.dir, 'manifests', JOB), { recursive: true }); writeFileSync(manifestFile, JSON.stringify(manifestBody)); }
  try {
    const file = join(jobs.dir, `${JOB}.markers.json`);
    writeFileSync(file, JSON.stringify(rec));
    if (jobRecord != null) writeFileSync(join(jobs.dir, `${JOB}.json`), typeof jobRecord === 'string' ? jobRecord : JSON.stringify(jobRecord));
    if (armed) writeFileSync(join(jobs.dir, `${JOB}.armed.json`), JSON.stringify({ jobId: JOB, armed }));
    const s = restoreScript(3, { diskSerial: 'S', identifySerial: 'I', jobId: JOB, file, manifestFile, settleSeconds: 0 });
    const seedPs = seed.map((o) => `[FlashEraserVerify]::Seed(${o}, [FlashEraserVerify]::Marker('${JOB}', ${o}))`).join('; ');
    const ps = fixtureScript(s, { start: 'try {\n  $norm =', setup: `${ADMIN_ACL_FIXTURE_PS}\n[FlashEraserPrep]::Offline = $${!online}; [FlashEraserNvme]::SetLogs('${logs}'); ${seedPs}\n${setup}`, after: COUNTERS_PS });
    const { result, counters } = parseTwo(runPowerShell(ps));
    return { result, counters, fileLeft: existsSync(file), record: existsSync(join(jobs.dir, `${JOB}.restored.json`)) ? JSON.parse(readFileSync(join(jobs.dir, `${JOB}.restored.json`), 'utf8')) : null };
  } finally { jobs.done(); }
}
const skip = process.platform !== 'win32';

test('restore fixture: online disk is locked and taken offline before the evidence; evidence ok -> 3 writes, read back, online, file deleted', { skip }, () => {
  const { result, counters, fileLeft, record: rec } = runRestoreFixture();
  assert.equal(result.ok, true, result.error); assert.equal(result.written, 3); assert.equal(result.markersRestored, true); assert.equal(result.nowOffline, false);
  assert.deepEqual(counters.prep, ['lock', 'dismount', 'offline', 'sole', 'sole', 'unlock', 'online']);
  assert.deepEqual(counters.writeLog, OFFS); assert.equal(fileLeft, false); assert.equal(rec.jobId, JOB); assert.ok(!JSON.stringify(rec).includes(block(0x10)), 'the record keeps readings, not data');
});
test('restore fixture: a refused lock -> nothing written, the disk stays as it was', { skip }, () => {
  const { result, counters, fileLeft } = runRestoreFixture({ setup: "[FlashEraserPrep]::LockError = 'volume busy'" });
  assert.equal(result.ok, false); assert.match(result.error, /a program holds a volume .*Nothing was written/); assert.equal(counters.writes, 0);
  assert.ok(!counters.prep.includes('offline')); assert.equal(result.nowOffline, false); assert.equal(fileLeft, true);
});
test('restore fixture: another program has the disk open -> nothing written, the saved blocks stay, also on a disk offline at the start', { skip }, () => {
  for (const online of [true, false]) {
    const { result, counters, fileLeft } = runRestoreFixture({ online, setup: "[FlashEraserPrep]::InUse = 'another program has the disk open'" });
    assert.equal(result.ok, false); assert.match(result.error, /another program has the disk open.*Nothing was written/); assert.equal(counters.writes, 0);
    assert.equal(fileLeft, true); assert.equal(result.nowOffline, !online);
  }
});
test('restore fixture: a marker no longer intact -> refused, 0 writes, back to the starting state (online)', { skip }, () => {
  const { result, counters, fileLeft } = runRestoreFixture({ seed: OFFS.slice(0, 2) });
  assert.equal(result.ok, false); assert.match(result.error, /does not show that nothing ran .*marker at 15728640/); assert.equal(counters.writes, 0);
  assert.deepEqual(counters.prep, ['lock', 'dismount', 'offline', 'sole', 'unlock', 'online']); assert.equal(fileLeft, true);
});
test('restore fixture: Sanitize log changed since the armed reading -> refused, 0 writes; disk offline at start stays offline', { skip }, () => {
  const { result, counters } = runRestoreFixture({ logs: '257,2', online: false });
  assert.equal(result.ok, false); assert.match(result.error, /scdw10 changed/); assert.equal(counters.writes, 0); assert.equal(result.nowOffline, true);
  assert.ok(!counters.prep.includes('online') && !counters.prep.includes('lock'));
});
test('restore fixture: no armed reading -> the before reading with GDE/NDE 0 stands in', { skip }, () => {
  assert.equal(runRestoreFixture({ armed: null, logs: '1,0' }).result.ok, true);
  const g = runRestoreFixture({ armed: null, logs: '257,0' });
  assert.equal(g.result.ok, false); assert.match(g.result.error, /gde changed/);
});
test('restore fixture: TCG job needs the Locking byte unchanged; NVMe secure erase job needs only the markers', { skip }, () => {
  const tcg = record({ method: 'tcg-psid-revert', before: null, lockingBefore: { raw: 7, lockingEnabled: true } });
  assert.equal(runRestoreFixture({ rec: tcg, armed: null, setup: `[FlashEraserSec]::Discovery = '${discoveryHex(7)}'` }).result.ok, true);
  const changed = runRestoreFixture({ rec: tcg, armed: null, setup: `[FlashEraserSec]::Discovery = '${discoveryHex(1)}'` });
  assert.equal(changed.result.ok, false); assert.match(changed.result.error, /Locking feature byte changed: 7 at the job, 1 now/); assert.equal(changed.counters.writes, 0);
  for (const method of ['win-format-user-data', 'win-format-crypto']) assert.equal(runRestoreFixture({ rec: record({ method, before: null }), armed: null, setup: "[FlashEraserNvme]::FailLogs = '1,2,3,4,5,6'" }).result.ok, true, `${method}: no log read needed`);
});
test('restore fixture: size, serial or job id differing from the record -> refused before the disk is touched', { skip }, () => {
  for (const rec of [record({ size: SIZE * 2 }), record({ serial: 'other' }), record({ jobId: OTHER })]) {
    const { result, counters } = runRestoreFixture({ rec });
    assert.equal(result.ok, false); assert.match(result.error, /refusing/); assert.deepEqual(counters.prep, ['unlock']); assert.equal(counters.writes, 0);
  }
});

// The guided job store (erase-jobs.js fileJobStore) keeps data\jobs\<id>.json next to the saved blocks.
test('jobRecordBlocker: a record that says running, or cannot be read, refuses; no record (a CLI job) or a finished one does not', async () => {
  const { jobRecordBlocker } = await import('../../src/windows/win-restore.js');
  const jobs = tempJobs();
  try {
    assert.equal(jobRecordBlocker({ dir: jobs.dir, jobId: JOB }), null, 'no record');
    writeFileSync(join(jobs.dir, `${JOB}.json`), JSON.stringify({ id: JOB, state: 'failed' }));
    assert.equal(jobRecordBlocker({ dir: jobs.dir, jobId: JOB }), null, 'finished');
    writeFileSync(join(jobs.dir, `${JOB}.json`), JSON.stringify({ id: JOB, state: 'running' }));
    assert.match(jobRecordBlocker({ dir: jobs.dir, jobId: JOB }), /says this job is still running/);
    writeFileSync(join(jobs.dir, `${JOB}.json`), '{not json');
    assert.match(jobRecordBlocker({ dir: jobs.dir, jobId: JOB }), /job record .* could not be read/);
  } finally { jobs.done(); }
});
test('jobRecordBlocker: a record the server marked interrupted does not block; a running one says how a stale record is cleared', async () => {
  const { jobRecordBlocker } = await import('../../src/windows/win-restore.js');
  const jobs = tempJobs();
  try {
    writeFileSync(join(jobs.dir, `${JOB}.json`), JSON.stringify({ id: JOB, state: 'interrupted', interrupted: { commandState: 'unknown' } }));
    assert.equal(jobRecordBlocker({ dir: jobs.dir, jobId: JOB }), null);
    writeFileSync(join(jobs.dir, `${JOB}.json`), JSON.stringify({ id: JOB, state: 'running', owner: { pid: 4242 } }));
    assert.match(jobRecordBlocker({ dir: jobs.dir, jobId: JOB }), /pid 4242.*start Flash Eraser again/);
  } finally { jobs.done(); }
});

test('CLI --restore-markers: refused while the job record says running; the helper is not started', async () => {
  const jobs = tempJobs();
  try {
    writeFileSync(join(jobs.dir, `${JOB}.markers.json`), JSON.stringify(record()));
    writeFileSync(join(jobs.dir, `${JOB}.json`), JSON.stringify({ id: JOB, state: 'running' }));
    let restores = 0;
    const deps = { jobsDir: jobs.dir, manifestBase: join(jobs.dir, "manifests"), discover: async () => [dev], query: async () => info, run: async () => { throw new Error('no erase'); }, restore: async () => { restores++; return { ok: true }; } };
    const p = await main(['--disk', '3', '--restore-markers', JOB], { platform: 'win32', out: () => {}, deps });
    assert.ok(p.blockers.some((b) => /still running/.test(b)), p.blockers.join('; '));
    const r = await main(['--disk', '3', '--restore-markers', JOB, '--serial', 'I', '--execute', '--confirm', 'ERASE'], { platform: 'win32', out: () => {}, deps });
    assert.equal(r.restored, false); assert.equal(restores, 0);
  } finally { jobs.done(); }
});

test('CLI --restore-markers with a stale record: refused before the server-start recovery, proceeds after it; a live owner keeps it refused', async () => {
  const { fileJobStore, recoverInterruptedJobs } = await import('../../src/erase/erase-jobs.js');
  for (const ownerLive of [false, true]) {
    const jobs = tempJobs();
    try {
      writeFileSync(join(jobs.dir, `${JOB}.markers.json`), JSON.stringify(record()));
      writeFileSync(join(jobs.dir, `${JOB}.json`), JSON.stringify({ id: JOB, state: 'running', method: 'sanitize-block', savedBlocks: join(jobs.dir, `${JOB}.markers.json`), owner: { pid: 4242, instance: 'x', startedAt: 't' } }));
      let restores = 0;
      mkdirSync(join(jobs.dir, 'manifests', JOB), { recursive: true }); writeFileSync(join(jobs.dir, 'manifests', JOB, 'manifest.json'), '{}');
      const deps = { jobsDir: jobs.dir, manifestBase: join(jobs.dir, "manifests"), discover: async () => [dev], query: async () => info, run: async () => { throw new Error('no erase'); }, restore: async () => { restores++; return { ok: true }; } };
      const before = await main(['--disk', '3', '--restore-markers', JOB], { platform: 'win32', out: () => {}, deps });
      assert.ok(before.blockers.some((b) => /still running/.test(b)), 'before recovery');
      await recoverInterruptedJobs({ store: fileJobStore(jobs.dir), isAlive: () => ownerLive });
      const after = await main(['--disk', '3', '--restore-markers', JOB, '--serial', 'I', '--execute', '--confirm', 'ERASE'], { platform: 'win32', out: () => {}, deps });
      if (ownerLive) { assert.ok(after.blockers.some((b) => /still running/.test(b))); assert.equal(restores, 0, 'live server job: helper not started'); }
      else { assert.deepEqual(after.blockers, []); assert.equal(restores, 1, 'stale record cleared: the restore helper (mocked) runs its own evidence checks'); }
    } finally { jobs.done(); }
  }
});

test('restore fixture: the job record says running (or is unreadable) -> refused before lock or offline, 0 writes', { skip }, () => {
  for (const [jobRecord, re] of [[{ id: JOB, state: 'running' }, /says this job is still running/], ['{not json', /job record .* could not be read/]]) {
    const { result, counters, fileLeft } = runRestoreFixture({ jobRecord });
    assert.equal(result.ok, false); assert.match(result.error, re); assert.equal(counters.writes, 0);
    assert.deepEqual(counters.prep, ['unlock'], 'no lock, dismount or offline'); assert.equal(fileLeft, true);
  }
  assert.equal(runRestoreFixture({ jobRecord: { id: JOB, state: 'unknown' } }).result.ok, true, 'a finished job may be restored');
});

test('the TCG helper is launched by file, so its command line stays short with a long data\\jobs path', async () => {
  const { argvLength, COMMAND_LINE_LIMIT } = await import('../../src/windows/win-erase.js');
  const { windowsTcgTransport } = await import('../../src/windows/win-tcg.js');
  const jobs = tempJobs();
  try {
    let argv = null;
    const dir = `C:\\${'Long Folder Name '.repeat(12)}\\Flash Eraser\\data\\jobs`;
    await assert.rejects(windowsTcgTransport(3, 'S'.repeat(40), { identifySerial: 'I'.repeat(20), nonce: JOB, backupPath: join(dir, `${JOB}.markers.json`), scriptOpts: testScriptOpts(jobs.dir),
      spawnFn: (exe, args) => { argv = [exe, ...args]; throw new Error('not started'); } }), /not started/);
    assert.ok(argvLength(argv) < COMMAND_LINE_LIMIT, String(argvLength(argv)));
  } finally { jobs.done(); }
});

// The three offsets are recomputed from the disk size (the same rule as markPs: 1 MiB, the middle
// 4 KiB-aligned block, size - 1 MiB) and must match the record exactly, in order; every block must be 4096 bytes.
// Both are checked before the lock, the offline step and any write.
test('restore: a planted record whose offset does not match the recomputed marker offsets is refused before anything is written', { skip }, () => {
  const planted = record({ blocks: OFFS.map((offset, i) => ({ offset: i === 1 ? 9 * MB : offset, data: block(0x10 + i) })) });
  const { result, counters } = runRestoreFixture({ rec: planted });
  assert.equal(result.ok, false); assert.match(result.error, /refusing: saved block offsets do not match this disk size/);
  assert.equal(counters.writes, 0); assert.deepEqual(counters.prep, ['unlock'], 'refused before the lock and the offline step');
});
test('restore: the record offsets must be the recomputed ones in order (swapped offsets refused)', { skip }, () => {
  const swapped = record({ blocks: [OFFS[1], OFFS[0], OFFS[2]].map((offset, i) => ({ offset, data: block(0x10 + i) })) });
  const { result, counters } = runRestoreFixture({ rec: swapped });
  assert.equal(result.ok, false); assert.match(result.error, /do not match this disk size/); assert.equal(counters.writes, 0);
});
test('restore: a block that is not 4096 bytes is refused before the first write, not after earlier blocks were written', { skip }, () => {
  const short = record({ blocks: OFFS.map((offset, i) => ({ offset, data: i === 2 ? Buffer.alloc(4095, 0x12).toString('base64') : block(0x10 + i) })) });
  const { result, counters } = runRestoreFixture({ rec: short });
  assert.equal(result.ok, false); assert.match(result.error, /is not 4096 bytes/); assert.equal(counters.writes, 0, 'no block written first');
});
test('restore script: the offset and data checks come before the lock and before any block write (text order)', () => {
  const s = restoreScript(3, { diskSerial: 'S', identifySerial: 'I', jobId: JOB, file: join('C:\\x', `${JOB}.markers.json`) });
  const offsetCheck = s.indexOf('do not match this disk size'), lock = s.indexOf('[FlashEraserPrep]::LockAll('), firstWrite = s.indexOf('[FlashEraserVerify]::Write(3, [long]$b.offset');
  const dataCheck = s.indexOf('is not 4096 bytes');
  assert.ok(offsetCheck > 0 && lock > offsetCheck, 'offsets checked before the lock');
  assert.ok(dataCheck > 0 && dataCheck < firstWrite && firstWrite > 0, 'every block size checked before the first write');
  assert.match(s, /\$mMid = \[long\]\(\[math\]::Floor\(\[long\]\$d\.Size \/ 2 \/ 4096\) \* 4096\)/, 'the middle offset is recomputed as in markPs');
});

// Second part: the record must match the manifest the elevated erase wrote before its markers
// (offsets and the SHA-256 of every block). A job with no valid manifest is refused (see the tests below).
test('restore: a matching manifest restores (offsets and every block hash equal)', { skip }, () => {
  const { result, counters } = runRestoreFixture({ rec: record() });
  assert.equal(result.ok, true); assert.equal(result.manifest, 'matched'); assert.deepEqual(counters.writeLog, OFFS);
});
test('restore: tampered block data (changed after the erase) is refused before anything is written', { skip }, () => {
  const rec = record(); const manifest = matchingManifest(rec);
  rec.blocks[1].data = block(0x99);
  const { result, counters } = runRestoreFixture({ rec, manifest });
  assert.equal(result.ok, false); assert.match(result.error, /does not match the restore manifest hash/);
  assert.equal(counters.writes, 0); assert.deepEqual(counters.prep, ['unlock'], 'refused before the lock and the offline step');
});
test('restore script: the manifest checks come before the lock (text order)', () => {
  const s = restoreScript(3, { diskSerial: 'S', identifySerial: 'I', jobId: JOB, file: join('C:\\x', `${JOB}.markers.json`), manifestFile: join('C:\\x', JOB, 'manifest.json') });
  const lock = s.indexOf('[FlashEraserPrep]::LockAll(');
  assert.ok(s.indexOf('does not match the restore manifest hash') < lock && s.indexOf('no restore manifest for this job') < lock);
});

// Before a manifest is trusted, its base folder, job folder and file must not be reparse
// points, must be owned by Administrators or SYSTEM, and must grant no write, append or delete to a non-admin principal.
const aclOverride = (owner, aces) => `function Get-Acl { param($LiteralPath) [pscustomobject]@{ Owner = '${owner}'; Access = @(${aces.map((a) => `[pscustomobject]@{ IdentityReference = '${a.who}'; AccessControlType = 'Allow'; FileSystemRights = ${a.rights} }`).join(', ')}) } }`;
test('restore: a manifest folder owned by a standard user is refused before anything is written', { skip }, () => {
  const { result, counters } = runRestoreFixture({ rec: record(), setup: aclOverride('BUILTIN\\Users', [{ who: 'NT AUTHORITY\\Authenticated Users', rights: 0x120089 }]) });
  assert.equal(result.ok, false); assert.match(result.error, /owner S-1-5-32-545 is not Administrators or SYSTEM/);
  assert.equal(counters.writes, 0); assert.deepEqual(counters.prep, ['unlock']);
});
test('restore: a write grant to Users on the manifest folder or file is refused before anything is written', { skip }, () => {
  const { result, counters } = runRestoreFixture({ rec: record(), setup: aclOverride('BUILTIN\\Administrators', [{ who: 'BUILTIN\\Users', rights: 0x2 }]) });
  assert.equal(result.ok, false); assert.match(result.error, /can write, append or delete/);
  assert.equal(counters.writes, 0); assert.deepEqual(counters.prep, ['unlock']);
});
test('restore: a reparse point (link or junction) in the manifest path is refused before anything is written', { skip }, () => {
  const { result, counters } = runRestoreFixture({ rec: record(), setup: 'function Get-Item { param($LiteralPath, [switch]$Force) [pscustomobject]@{ Attributes = [IO.FileAttributes]::ReparsePoint } }' });
  assert.equal(result.ok, false); assert.match(result.error, /reparse point \(link or junction\)/);
  assert.equal(counters.writes, 0); assert.deepEqual(counters.prep, ['unlock']);
});

// The manifest is read through one pinned handle (FePinned), and no second path resolution.
test('restore script: the manifest is read through one pinned handle', () => {
  const t = restoreScript(3, { diskSerial: 'S', identifySerial: 'I', jobId: JOB, file: join('C:\\x', `${JOB}.markers.json`), manifestFile: join('C:\\x', 'manifests', JOB, 'manifest.json'), settleSeconds: 0 });
  assert.match(t, /Read-PinnedText \$mfFile/);
  assert.ok(!/ReadAllText\(\$mfFile\)/.test(t), 'no second resolution by path');
  assert.match(t, /Add-Type -TypeDefinition @'[\s\S]*FePinned/);
});

// A job with no valid protected manifest is never restored by this app.
test('restore: a job with no manifest is refused before anything is written (it predates manifests or its manifest is missing)', { skip }, () => {
  const { result, counters } = runRestoreFixture({ rec: record(), manifest: null });
  assert.equal(result.ok, false); assert.match(result.error, /predates manifests or its manifest is missing/);
  assert.equal(counters.writes, 0);
});
test('restore: a user-owned data folder with a protected manifest base still restores (owner checks are on the base, job folder and file)', { skip }, () => {
  const setup = String.raw`function Get-Acl { param($LiteralPath) [pscustomobject]@{ Owner = $(if ($LiteralPath -match 'flash-eraser-jobs-[^\\]+$') { 'BUILTIN\Users' } else { 'BUILTIN\Administrators' }); Access = @() } }`;
  const { result } = runRestoreFixture({ rec: record(), setup });
  assert.equal(result.ok, true); assert.equal(result.manifest, 'matched');
});

// The old-job exemption is gone: its flags are unknown arguments, and a job with no valid manifest is refused.
test('CLI parse: the old-job flags are removed (unknown arguments)', () => {
  assert.throws(() => parseArgs(['--disk', '3', '--restore-markers', JOB, '--old-job-no-manifest']), /unknown argument/);
  assert.throws(() => parseArgs(['--disk', '3', '--restore-markers', JOB, '--confirm-no-manifest', `no manifest ${JOB}`]), /unknown argument/);
});

// The owner and DACL are checked through the same handle the manifest is read from.
// A file whose owner changed between the path checks and the read is refused by the read itself (the fixture's
// fake FePinned raises the same refusal the native helper gives).
test('restore: a manifest whose owner is a standard user at read time is refused before anything is written', { skip }, () => {
  const { result, counters } = runRestoreFixture({ rec: record(), setup: "[FePinned]::RefuseAs = 'owner S-1-5-21-1-2-3-1001 is not Administrators or SYSTEM'" });
  assert.equal(result.ok, false); assert.match(result.error, /owner S-1-5-21-1-2-3-1001 is not Administrators or SYSTEM/);
  assert.equal(counters.writes, 0);
});
// A manifest moved over from another job (admin-owned, so it passes the handle checks) is refused by its own jobId.
test('restore: a manifest that belongs to another job is refused before anything is written', { skip }, () => {
  const rec = record();
  const { result, counters } = runRestoreFixture({ rec, manifest: { ...matchingManifest(rec), jobId: OTHER } });
  assert.equal(result.ok, false); assert.match(result.error, /belongs to another job/);
  assert.equal(counters.writes, 0);
});
test('restore: a manifest for another drive (serial) is refused before anything is written', { skip }, () => {
  const rec = record();
  const { result, counters } = runRestoreFixture({ rec, manifest: { ...matchingManifest(rec), serial: 'OTHER-DRIVE' } });
  assert.equal(result.ok, false); assert.match(result.error, /serial differs from this disk/);
  assert.equal(counters.writes, 0);
});

test('restore: the blocks are written on a handle that was checked after the offline step', { skip }, () => {
  const good = runRestoreFixture();
  assert.equal(good.result.ok, true, good.result.error); assert.equal(good.counters.heldWrites, 3);
  const swapped = runRestoreFixture({ setup: "[FlashEraserPrep]::Bad = 'serial'; [FlashEraserPrep]::AfterReads = 2" });
  assert.equal(swapped.counters.writes, 0); assert.match(swapped.result.error, /open handle reports another serial/); assert.equal(swapped.fileLeft, true);
  assert.equal(swapped.result.nowOffline, true, 'the number may name another drive now: it is not brought online');
  const system = runRestoreFixture({ setup: "[FlashEraserPrep]::Bad = 'sysnull'; [FlashEraserPrep]::SerialReads = 0; [FlashEraserPrep]::AfterReads = 2" });
  assert.equal(system.counters.writes, 0); assert.match(system.result.error, /does not say whether/);
});
