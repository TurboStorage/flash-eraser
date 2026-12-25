// Windows route scripts never run by path. Each script sits in its own folder under data\scripts
// (created with ADMIN_ONLY_SDDL, elevated-paths.js: no Users ACE). PowerShell gets a fixed -Command loader, not
// -File: the loader opens the file through one handle (FePinned, win-manifest.js: FileShare.Read, owner and DACL
// through the handle, final path equal to the expected path), compares the SHA-256 of the bytes it read with the
// hash Node computed when it wrote the file, and only then runs [ScriptBlock]::Create on that text. The folder and
// the file are removed when the run ends.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { writeScriptFile, removeScriptFile, runScriptFile, scriptLoader, PS_LOADER_ARGS, LOADER_MAX_CHARS } from '../../src/windows/win-script-file.js';
import { ADMIN_ONLY_SDDL, BASE_SDDL } from '../../src/server/elevated-paths.js';
import { dataPath } from '../../src/server/app-data.js';
import { windowsPowershellPath } from '../../src/drives/devices.js';
import { runPowerShell, loaderFile } from '../kits/ps-fixture.js';
import { argvLength } from '../../src/windows/win-erase.js';

const isWindows = process.platform === 'win32';
// Test stand-in for createProtectedDir: a plain exclusive mkdir that records the descriptor it was asked for.
const plainCreate = (calls = []) => (dir, sddl) => { calls.push({ dir, sddl }); mkdirSync(dir); };
const sha256Of = (text) => createHash('sha256').update(Buffer.from('﻿' + text, 'utf8')).digest('hex');
// A temp folder for this test only (never data\ or the app folder). done() removes it.
function tmpScripts() {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-sf-'));
  return { dir, base: path.join(dir, 'scripts'), done: () => rmSync(dir, { recursive: true, force: true }) };
}
const me = () => runPowerShell('[Security.Principal.WindowsIdentity]::GetCurrent().User.Value').trim();
// Runs a loader exactly as the app launches it: powershell.exe with the loader as the -Command argument.
function runLoader(loader) {
  const r = spawnSync(windowsPowershellPath(), [...PS_LOADER_ARGS, loader], { encoding: 'utf8', timeout: 120000, windowsHide: true });
  return { status: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
}
// The temp file inherits a temp folder that grants other SIDs write. Give the test file a clean DACL first, as
// win-manifest.test.js does, so a refusal in these tests comes from the check under test and nothing else.
function cleanAcl(file) { execFileSync('icacls.exe', [file, '/inheritance:r', '/grant:r', `*${me()}:(F)`], { windowsHide: true }); }
// A directory junction (mklink /J needs no elevation; it is not a device).
function junction(link, target) { execFileSync('cmd.exe', ['/d', '/c', 'mklink', '/J', link, target], { windowsHide: true }); }

// Writes the script into the test's own folder with a plain create; returns the { file, sha256 } record.
function stage(t, text) { return writeScriptFile(text, { base: t.base, top: t.dir, create: plainCreate() }); }

test('a script is written as a .ps1 file with a BOM and the same text, in its own folder; the hash is of the bytes written', () => {
  const t = tmpScripts();
  try {
    const { file, sha256 } = stage(t, '$x = 1\n');
    assert.match(path.basename(file), /^script-[0-9a-f-]{36}\.ps1$/);
    assert.equal(path.dirname(path.dirname(file)), t.base, 'the file is in a per-run folder inside base');
    assert.match(path.basename(path.dirname(file)), /^[0-9a-f-]{36}$/, 'the per-run folder is named by a UUID');
    assert.equal(readFileSync(file, 'utf8'), '﻿$x = 1\n');
    assert.equal(sha256, sha256Of('$x = 1\n'), 'the hash Node records is the SHA-256 of the BOM and the text');
    removeScriptFile({ file, sha256 }); assert.equal(existsSync(file), false); assert.equal(existsSync(path.dirname(file)), false);
  } finally { t.done(); }
});

test('the per-run folder is created through the protected-folder helper with the admin-only descriptor, and the file is inside it', () => {
  const t = tmpScripts();
  try {
    const calls = [];
    const written = writeScriptFile('$x = 2', { base: t.base, top: t.dir, create: plainCreate(calls) });
    assert.equal(calls.length, 2); assert.deepEqual(calls[0], { dir: t.base, sddl: ADMIN_ONLY_SDDL }, 'data\\scripts itself is admin-only');
    assert.equal(calls[1].sddl, ADMIN_ONLY_SDDL, 'the per-run folder is admin-only too');
    assert.equal(path.dirname(written.file), calls[1].dir, 'the script is written into the protected folder that was created');
    removeScriptFile(written);
  } finally { t.done(); }
});

test('an existing data\\scripts is not recreated, and a junction at data\\scripts is refused before anything is written', { skip: !isWindows }, () => {
  const t = tmpScripts();
  try {
    const real = path.join(t.dir, 'real'); mkdirSync(real);
    junction(t.base, real);
    const calls = [];
    assert.throws(() => writeScriptFile('$x = 5', { base: t.base, top: t.dir, create: plainCreate(calls) }), /link, junction or file/);
    assert.equal(calls.length, 0, 'nothing created through the link');
    assert.deepEqual(readdirSync(real), [], 'nothing written through the link');
  } finally { t.done(); }
});

test('by default the folder is data\\scripts\\<uuid> (not data\\tmp, TEMP, ProgramData or the profile), created admin-only', () => {
  const calls = [];
  const written = writeScriptFile('$x = 3', { create: plainCreate(calls) });
  try {
    assert.equal(path.dirname(path.dirname(written.file)), dataPath('scripts'));
    assert.equal(calls.at(-1).dir, path.dirname(written.file)); assert.equal(calls.at(-1).sddl, ADMIN_ONLY_SDDL);
  } finally { removeScriptFile(written); }
  assert.equal(existsSync(path.dirname(written.file)), false);
});

test('the admin-only descriptor grants Administrators and SYSTEM only (no Users, Authenticated Users or Everyone ACE)', () => {
  assert.match(ADMIN_ONLY_SDDL, /\(A;OICI;FA;;;BA\)/); assert.match(ADMIN_ONLY_SDDL, /\(A;OICI;FA;;;SY\)/);
  assert.doesNotMatch(ADMIN_ONLY_SDDL, /;;;(BU|AU|WD)\)/);
  assert.notEqual(ADMIN_ONLY_SDDL, BASE_SDDL, 'a different descriptor from the run-result folders (which Users may read)');
});

test('an existing folder at the per-run path is refused: nothing is written or adopted', () => {
  const t = tmpScripts();
  try {
    const failing = (dir) => { if (dir === t.base) return mkdirSync(dir); const e = new Error('already exists'); e.code = 'EEXIST'; throw e; };
    assert.throws(() => writeScriptFile('$x = 4', { base: t.base, top: t.dir, create: failing }), /already exists/);
    assert.deepEqual(readdirSync(t.base), []);
  } finally { t.done(); }
});

test('the loader is a fixed -Command text that names the file by base64 and carries the hash; it never names a path to run by -File', () => {
  const file = path.join(dataPath('scripts'), '01234567-89ab-cdef-0123-456789abcdef', 'script-01234567-89ab-cdef-0123-456789abcdef.ps1');
  const loader = scriptLoader({ file, sha256: 'a'.repeat(64) });
  assert.equal(loaderFile(loader), file, 'the path is carried as base64 (no quoting problems)');
  assert.ok(loader.includes('a'.repeat(64)), 'the hash computed in Node is on the command line');
  assert.match(loader, /\[ScriptBlock\]::Create/);
  assert.doesNotMatch(loader, /-File/);
  assert.throws(() => scriptLoader({ file, sha256: 'not-a-hash' }), RangeError, 'a hash that is not 64 hex digits is refused');
});

test('the loader stays well under the command-line limit (the script itself is not on the line)', () => {
  const file = path.join(dataPath('scripts'), '01234567-89ab-cdef-0123-456789abcdef', 'script-01234567-89ab-cdef-0123-456789abcdef.ps1');
  const loader = scriptLoader({ file, sha256: 'a'.repeat(64) });
  const n = argvLength([windowsPowershellPath(), ...PS_LOADER_ARGS, loader]);
  assert.ok(n < LOADER_MAX_CHARS, `loader launch line is ${n} characters, limit for the loader ${LOADER_MAX_CHARS} (CreateProcess limit 32767)`);
});

test('runScriptFile: the process gets the loader; the file exists during the run and is gone after it', async () => {
  const t = tmpScripts();
  try {
    let seen;
    const exec = async (exe, args) => {
      const f = loaderFile(args.at(-1));
      seen = { args: args.slice(0, -1), file: f, exists: existsSync(f), text: readFileSync(f, 'utf8'), loader: args.at(-1) };
      return { stdout: '{}' };
    };
    const r = await runScriptFile('X', exec, { timeout: 1 }, { base: t.base, top: t.dir, create: plainCreate() });
    assert.deepEqual(r, { stdout: '{}' }); assert.deepEqual(seen.args, [...PS_LOADER_ARGS]);
    assert.equal(seen.exists, true); assert.equal(seen.text, '﻿X');
    assert.ok(seen.loader.includes(sha256Of('X')), 'the loader carries the hash of the text');
    assert.equal(existsSync(seen.file), false); assert.equal(existsSync(path.dirname(seen.file)), false);
  } finally { t.done(); }
});

test('runScriptFile removes the file and its folder even when the run throws', async () => {
  const t = tmpScripts();
  try {
    let file;
    await assert.rejects(runScriptFile('X', async (exe, args) => { file = loaderFile(args.at(-1)); throw new Error('spawn failed'); }, {}, { base: t.base, top: t.dir, create: plainCreate() }), /spawn failed/);
    assert.equal(existsSync(file), false); assert.equal(existsSync(path.dirname(file)), false);
  } finally { t.done(); }
});

// Native loader runs. Each one runs the real loader through powershell.exe. A marker file shows whether the script ran.
test('the loader runs the script that was written (owner, DACL, final path and hash all pass through one handle)', { skip: !isWindows }, () => {
  const t = tmpScripts();
  try {
    const marker = path.join(t.dir, 'ran.txt');
    const written = stage(t, `[IO.File]::WriteAllText('${marker}', 'ran')`);
    cleanAcl(written.file);
    const r = runLoader(scriptLoader(written, { testOwnerSid: me() }));
    assert.equal(r.status, 0, r.out);
    assert.equal(readFileSync(marker, 'utf8'), 'ran');
  } finally { t.done(); }
});

test('a script swapped after it was written (different hash) is refused and never run', { skip: !isWindows }, () => {
  const t = tmpScripts();
  try {
    const marker = path.join(t.dir, 'ran.txt');
    const written = stage(t, `[IO.File]::WriteAllText('${marker}', 'original')`);
    cleanAcl(written.file);
    const loader = scriptLoader(written, { testOwnerSid: me() });
    writeFileSync(written.file, '﻿' + `[IO.File]::WriteAllText('${marker}', 'SWAPPED')`, 'utf8');
    const r = runLoader(loader);
    assert.notEqual(r.status, 0, r.out);
    assert.match(r.out, /hash differs/);
    assert.equal(existsSync(marker), false, 'the swapped script did not run');
  } finally { t.done(); }
});

test('a script file owned by a standard user is refused and never run', { skip: !isWindows }, () => {
  const t = tmpScripts();
  try {
    const marker = path.join(t.dir, 'ran.txt');
    const written = stage(t, `[IO.File]::WriteAllText('${marker}', 'ran')`);
    cleanAcl(written.file);
    const r = runLoader(scriptLoader(written)); // no test seam: only Administrators and SYSTEM are trusted owners
    assert.notEqual(r.status, 0, r.out);
    assert.match(r.out, /is\s+not\s+Administrators\s+or\s+SYSTEM/); // PowerShell wraps long messages
    assert.equal(existsSync(marker), false);
  } finally { t.done(); }
});

test('a script reached through a moved path is refused: the final path is not the expected path', { skip: !isWindows }, () => {
  const t = tmpScripts();
  try {
    const marker = path.join(t.dir, 'ran.txt');
    const written = stage(t, `[IO.File]::WriteAllText('${marker}', 'ran')`);
    cleanAcl(written.file);
    const link = path.join(t.dir, 'link'); junction(link, path.dirname(written.file));
    const r = runLoader(scriptLoader({ file: path.join(link, path.basename(written.file)), sha256: written.sha256 }, { testOwnerSid: me() }));
    assert.notEqual(r.status, 0, r.out);
    assert.match(r.out, /final path differs from the expected path/);
    assert.equal(existsSync(marker), false);
  } finally { t.done(); }
});

test('a script file moved away after it was written is refused: nothing is run from the old path', { skip: !isWindows }, () => {
  const t = tmpScripts();
  try {
    const marker = path.join(t.dir, 'ran.txt');
    const written = stage(t, `[IO.File]::WriteAllText('${marker}', 'ran')`);
    cleanAcl(written.file);
    const loader = scriptLoader(written, { testOwnerSid: me() });
    renameSync(written.file, `${written.file}.moved`);
    const r = runLoader(loader);
    assert.notEqual(r.status, 0, r.out);
    assert.equal(existsSync(marker), false);
  } finally { t.done(); }
});
