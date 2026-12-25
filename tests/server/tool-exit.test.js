// What the command-line tools end with, and how the app names them.
import test from 'node:test';
import assert from 'node:assert/strict';
import { statSync } from 'node:fs';
import path from 'node:path';
import { failed as erase } from '../../tools/erase.mjs';
import { failed as overwrite } from '../../tools/overwrite-linux.mjs';
import { failed as tcg } from '../../tools/tcg-erase.mjs';
import { failed as ata } from '../../tools/erase-ata.mjs';
import { failed as scanWin } from '../../tools/scan-win.mjs';
import { failed as scanLinux } from '../../tools/scan-linux.mjs';
import { failed as manage } from '../../tools/tcg-manage.mjs';
import { failed as prep } from '../../tools/prep-disk.mjs';
import { failed as prepare } from '../../tools/prepare-linux.mjs';
import { failed as selftest } from '../../tools/selftest.mjs';
import { failed as eraseWin } from '../../tools/erase-win.mjs';
import { failed as overwriteWin } from '../../tools/overwrite-win.mjs';
import { failed as tcgWin } from '../../tools/tcg-erase-win.mjs';
import { failed as sas } from '../../tools/erase-sas.mjs';
import { failed as surface } from '../../tools/surface-scan.mjs';
import { toolCommand } from '../../src/server/tool-command.js';
import { onOwnerlessAppFs } from '../../src/server/app-data.js';
import { readRepo, TOOLS } from '../kits/source.js';

const check = (failed, bad, good) => {
  for (const r of bad) assert.equal(failed(r), true, JSON.stringify(r));
  for (const r of good) assert.equal(failed(r), false, JSON.stringify(r));
};

test('NVMe on Linux: 1 after a refusal, an error, a failed or unknown sanitize, missing markers or a check that did not pass', () => {
  check(erase, [
    { action: 'erase', sent: false, refused: ['mounted'] }, { action: 'erase', sent: true, error: 'x' }, { action: 'erase', sanitizeFinal: { statusCode: 3 } }, { action: 'erase', sanitizeFinal: { statusCode: 0 } },
    { action: 'erase', sanitizeFinal: { statusCode: 1 }, unconfirmed: true }, { action: 'erase', timedOut: true }, { action: 'erase', sent: true, error: null }, { action: 'erase', sanitizeFinal: { statusCode: 4 }, readBack: { result: 'not checked: x' } }, { action: 'wait', unread: true }, { action: 'wait', sanitizeFinal: { statusCode: 3 } }, { action: 'wait', sanitize: { statusCode: 3 } }, { action: 'wait', sanitize: { error: 'x' } },
    { action: 'seed', result: 'markers NOT all read back', flush: 'flushed' }, { action: 'seed', result: 'markers in place', flush: 'flush failed: x' }, { action: 'flush', flush: 'flush failed: x' },
    { action: 'verify', result: 'fail: marker still present' }, { action: 'verify', result: 'not checked: no block was read' }, { action: 'verify', result: 'sanitize in progress (5%); run wait' },
  ], [
    { action: 'preview', blockers: ['x'] }, { action: 'erase', dryRun: true }, { action: 'erase', sent: true, error: null, readBack: { result: 'pass' } }, { action: 'erase', sanitizeFinal: { statusCode: 4 }, unconfirmed: false, readBack: { result: 'pass' } }, { action: 'wait', sanitize: null }, { action: 'wait', sanitize: { statusCode: 0 } },
    { action: 'seed', result: 'markers in place', flush: 'flushed' }, { action: 'flush', flush: 'flushed' }, { action: 'verify', result: 'pass' },
  ]);
});

test('the Windows tools end like the Linux ones: 0 only for a completed and checked run or a preview that could run', () => {
  const ends = [{ sent: false, refused: ['system disk'] }, { sent: false, refused: ['x'], ok: undefined }, { sent: false, ok: false, error: 'lock refused' }, { sent: true, ok: false, stopped: 'write' }, { sent: null, ok: false }, { sent: true, ok: false, stillRunning: true }, { sent: true, ok: false, readBackGap: 'none' }, { sent: true }, {}];
  for (const f of [eraseWin, overwriteWin, tcgWin, overwrite, tcg]) check(f, ends, [{ dryRun: true }, { sent: true, ok: true }]);
  check(eraseWin, [{ action: 'restore-markers', restored: false, refused: ['x'] }, { action: 'restore-preview', refused: ['x'] }, { action: 'restore-markers', ok: false }], [{ action: 'status', sanitize: null }, { action: 'restore-preview', blockers: [] }, { action: 'restore-markers', ok: true }]);
  assert.equal(overwriteWin([{ id: 'zeros' }]), false);
});

test('SATA and SAS on both systems: refused, failed, partly checked and not checked all end with 1', () => {
  const m = 'ata-sanitize-block';
  check(ata, [{ method: m, ok: false, sent: false, error: null }, { method: m, ok: false, sent: true, readBackGap: 'none', error: null }, { method: m, ok: false, sent: true, readBackGap: 'partial', error: null }, { method: m, ok: false, stillRunning: true }, { ok: false, error: 'refused' }, { preview: true, drive: { error: 'x' } },
    { method: m, statusOnly: true, concluded: { ok: false } }, { method: m, statusOnly: true, concluded: { ok: true, gap: 'none' } }],
  [{ preview: true, drive: { error: null } }, { method: m, ok: true, sent: true }, { method: m, ok: false, error: null, passwordRemoved: true }, { method: m, statusOnly: true, concluded: { ok: true, gap: null } }]);
  for (const r of [{ ok: false, error: 'refused' }, { ok: false, readBackGap: 'none', error: null }, { ok: false, readBackGap: 'partial', error: null }]) assert.equal(sas(r, true), true);
  assert.equal(sas({ ok: true }, true), false); assert.equal(sas({ ok: false, error: null }, false), false); assert.equal(sas({ ok: false, error: 'not read' }, false), true);
});

test('the other tools: 1 unless the run is known to be right; previews end with 0', () => {
  check(overwrite, [{ ok: false }, { sent: false, refused: ['x'] }, {}], [{ dryRun: true }, { ok: true }, [{ id: 'zeros' }]]);
  check(tcg, [{ ok: false }, { refused: ['x'] }], [{ dryRun: true }, { ok: true }, { jobs: [] }]);
  check(ata, [{ method: 'ata-security-erase', sent: true, ok: false, error: null }, { error: 'x', ok: false }, { removed: false }], [{ dryRun: true }, { method: null, ok: false, error: null, result: 'read' }, { removed: true }, { method: 'ata-security-erase', sent: true, ok: true }]);
  for (const f of [scanWin, scanLinux]) check(f, [{ ok: false }, {}], [{ ok: true }]);
  check(manage, [{ refused: ['x'], sent: false }, { sent: null, ok: false }], [{ dryRun: true, refused: [] }, { sent: true, ok: true }]);
  check(prep, [{ ok: false }, {}], [{ dryRun: true }, { ok: true }]);
  check(prepare, [{ ok: false }, {}], [{ preview: true }, { ok: true }]);
  check(selftest, [{ ok: false }], [{ dryRun: true }, { status: null }, { ok: true }]);
  check(surface, [{ status: 'stopped', identityAfter: 'unchanged' }, { status: 'complete-with-errors', identityAfter: 'unchanged' }, { status: 'complete', identityAfter: 'CHANGED OR MISSING - result not trustworthy' }], [{ status: 'complete', identityAfter: 'unchanged' }]);
});

test('every tool that can erase or check sets its exit code from the result', () => {
  const files = TOOLS.filter((f) => /\/(erase|overwrite|tcg|scan|surface|prep|selftest)[a-z-]*\.mjs$/.test(f) && !/elevated/.test(f));
  assert.ok(files.length >= 16, `${files.length}`);
  for (const f of files) assert.match(readRepo(f), /process\.argv\.slice\(2\)\)\.then\(\(r\) => \{.*if \(failed\(r[^;]*\)\) process\.exitCode = 1;/, f);
});

test('a printed command starts the included Node.js where there is one', () => {
  const at = (platform, there) => toolCommand('erase-win.mjs', { platform, appRoot: 'R', exists: () => there });
  assert.equal(at('win32', true), 'node\u005cnode.exe tools/erase-win.mjs'); assert.equal(at('win32', false), 'node tools/erase-win.mjs'); assert.equal(at('linux', true), './node/bin/node tools/erase-win.mjs');
  assert.equal(toolCommand('tcg-erase.mjs', { root: true, platform: 'linux', exists: () => true }), 'sudo ./node/bin/node tools/tcg-erase.mjs');
});

test('the app\'s own code is found where it is, so files on a disk without owners are accepted', () => {
  const seen = [], st = { dev: 7, uid: 1000, mode: 0o100777 };
  const mounts = () => '20 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 20 8:2 / /media/stick rw shared:1 - exfat /dev/sdb1 rw\n';
  assert.equal(onOwnerlessAppFs(st, { appRoot: '/media/stick/app', mounts, stat: (p) => { seen.push(p.replaceAll('\u005c', '/')); return st; } }), true);
  assert.deepEqual(seen, ['/media/stick/app/src/server/app-data.js']);
  assert.ok(statSync(path.join(import.meta.dirname, '..', '..', ...seen[0].split('/').slice(4))).isFile());
});
