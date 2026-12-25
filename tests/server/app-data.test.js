import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, mkdir, symlink, writeFile, utimes, readdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ensureDir, dataDir, dataPath, sweepData, useAppTemp, DATA_DIRS, APP_ROOT, DATA_ROOT } from '../../src/server/app-data.js';

test('the data folder sits inside the app folder and has only the six known parts (scripts: protected per-run folders, win-script-file.js; manifests: restore manifests, win-manifest.js)', () => {
  assert.equal(DATA_ROOT, join(APP_ROOT, 'data'));
  assert.deepEqual([...DATA_DIRS], ['jobs', 'runs', 'scans', 'scripts', 'manifests', 'tmp']);
  assert.throws(() => dataPath('../x'), /unknown data folder/);
});

test('ensureDir creates level by level, refuses a junction or file at any level and anything outside the app folder', async () => {
  const top = await mkdtemp(join(tmpdir(), 'fe-appdata-'));
  try {
    const d = join(top, 'data', 'runs');
    assert.equal(ensureDir(d, top), d); assert.ok(existsSync(d));
    assert.equal(ensureDir(d, top), d, 'an existing plain folder is fine');
    const other = join(top, 'elsewhere'); await mkdir(other);
    await symlink(other, join(top, 'data', 'scans'), 'junction');
    assert.throws(() => ensureDir(join(top, 'data', 'scans', 'x'), top), /link, junction/);
    assert.ok(!existsSync(join(other, 'x')), 'nothing created through the junction');
    await writeFile(join(top, 'data', 'tmp'), 'not a folder');
    assert.throws(() => ensureDir(join(top, 'data', 'tmp'), top), /link, junction or file/);
    assert.throws(() => ensureDir(join(tmpdir(), 'x'), top), /outside/);
    // Permission problems name the data folder, not the disk.
    assert.throws(() => ensureDir(join(top, 'data', 'jobs'), top, { mkdir: () => { throw Object.assign(new Error('denied'), { code: 'EACCES' }); } }), (e) => e.code === 'EDATAFOLDER' && /cannot write its data folder/.test(e.message));
    assert.throws(() => dataDir('jobs', { root: join(top, 'nope', 'data'), top: join(top, 'nope2') }), /outside/);
  } finally { await rm(top, { recursive: true, force: true }); }
});

test('sweepData removes only old leftovers in runs, scans and tmp, and never job records', async () => {
  const root = await mkdtemp(join(tmpdir(), 'fe-sweep-'));
  try {
    for (const n of DATA_DIRS) await mkdir(join(root, n));
    const old = new Date(Date.now() - 9 * 24 * 3600 * 1000);
    await mkdir(join(root, 'runs', 'FlashEraser-run-old')); await writeFile(join(root, 'runs', 'FlashEraser-run-old', 'result.json'), '{}');
    await utimes(join(root, 'runs', 'FlashEraser-run-old'), old, old);
    await mkdir(join(root, 'runs', 'FlashEraser-run-new'));
    await writeFile(join(root, 'scans', 'old.stop'), 'stop'); await utimes(join(root, 'scans', 'old.stop'), old, old);
    await writeFile(join(root, 'tmp', 'fresh.json'), '{}'); for (const w of ['webview2', 'webview2-admin']) { await mkdir(join(root, 'tmp', w)); await utimes(join(root, 'tmp', w), old, old); }
    await writeFile(join(root, 'jobs', 'a.json'), '{}'); await utimes(join(root, 'jobs', 'a.json'), old, old);
    const r = sweepData({ root });
    assert.equal(r.removed.length, 2); assert.deepEqual(r.failed, []);
    assert.deepEqual(await readdir(join(root, 'runs')), ['FlashEraser-run-new']);
    assert.deepEqual(await readdir(join(root, 'scans')), []);
    assert.deepEqual(await readdir(join(root, 'tmp')), ['fresh.json', 'webview2', 'webview2-admin'], 'the browser folder of an open window is kept');
    assert.deepEqual(await readdir(join(root, 'jobs')), ['a.json']);
    assert.deepEqual(sweepData({ root: join(root, 'missing') }), { removed: [], failed: [] });
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('cliTemp: Windows tools point TEMP at data\\tmp at start-up; Linux tools leave TEMP alone', async () => {
  const { cliTemp } = await import('../../src/server/app-data.js');
  const calls = [];
  assert.equal(cliTemp({ platform: 'win32', env: {}, useTemp: ({ env }) => { calls.push(env); return 'X'; } }), 'X');
  assert.equal(calls.length, 1);
  assert.match(calls[0].PSModulePath, /WindowsPowerShell/); assert.doesNotMatch(calls[0].PSModulePath, /PowerShell.7/i);
  assert.equal(cliTemp({ platform: 'linux', env: {}, useTemp: () => { throw new Error('must not run'); } }), null);
});

test('every command-line tool (not the elevated helpers, which get their own TEMP) calls cliTemp before main, and only in its entry guard', async () => {
  const { readdirSync, readFileSync } = await import('node:fs');
  const elevated = new Set(['release.mjs', 'package.mjs', 'elevated-read.mjs', 'scan-elevated.mjs', 'selftest-elevated.mjs']);
  for (const f of readdirSync(new URL('../../tools/', import.meta.url))) {
    if (!f.endsWith('.mjs') || elevated.has(f)) continue;
    const src = readFileSync(new URL(`../../tools/${f}`, import.meta.url), 'utf8');
    const guard = src.indexOf('if (process.argv[1] && import.meta.url.endsWith(');
    assert.ok(guard > 0, `${f}: entry guard`);
    const body = src.slice(guard);
    assert.ok(body.indexOf('cliTemp()') > 0 && body.indexOf('cliTemp()') < body.indexOf('main(process.argv'), `${f}: cliTemp() runs before main in the guard`);
    assert.equal(src.slice(0, guard).includes('cliTemp()'), false, `${f}: never on import`);
  }
});

test('a swept folder that is a link loses nothing: what it leads to is not the app\'s', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'fe-sweeplink-'));
  try {
    const root = join(dir, 'data'), outside = join(dir, 'outside'), victim = join(outside, 'old.txt');
    await mkdir(root); await mkdir(outside); await writeFile(victim, 'x');
    const old = new Date(Date.now() - 9 * 24 * 3600 * 1000);
    await utimes(victim, old, old);
    await symlink(outside, join(root, 'scans'), 'junction');
    const r = sweepData({ root });
    assert.equal(existsSync(victim), true);
    assert.deepEqual(r.removed, []);
    assert.equal(r.failed.length, 1);
    assert.match(r.failed[0], /link/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('on Linux the temporary folder of the server and its child tools is left alone', () => {
  const env = {};
  useAppTemp({ env, platform: 'linux' });
  assert.deepEqual(env, {});
  useAppTemp({ env, platform: 'win32' });
  assert.equal(env.TMPDIR, env.TEMP);
  assert.equal(env.TMP, dataPath('tmp'));
});
