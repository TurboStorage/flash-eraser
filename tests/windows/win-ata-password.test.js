// The Windows password file on real files in a temporary folder. Without administrator rights the test user stands
// in as the trusted owner (testOwnerSid); the descriptor is read back from the open handle.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { createPasswordFile, readPasswordFile, passwordFileScript, SECRET_FILE_CSHARP } from '../../src/windows/win-ata-password.js';
import { Secret } from '../../src/ata/ata-secret.js';
import { findPassword } from '../kits/ata-erase-search-kit.js';
import { runPowerShell } from '../kits/ps-fixture.js';

const skip = process.platform !== 'win32' ? 'needs Windows security descriptors' : false;
const PW = 'Abcd2345Wxyz6789';
const entry = { jobId: 'job-1', serial: 'S1', method: 'ata-security-erase', createdAt: '2026-01-01T00:00:00Z', driveModel: 'Some SSD', driveSize: 512110190592 };
let sid = null;
const me = () => (sid ??= runPowerShell('[Security.Principal.WindowsIdentity]::GetCurrent().User.Value').trim());
const icacls = (...args) => execFileSync('icacls.exe', args, { windowsHide: true });

function folder() {
  const top = mkdtempSync(path.join(tmpdir(), 'fe-pwf-'));
  const dir = path.join(top, 'jobs');
  mkdirSync(dir);
  icacls(dir, '/inheritance:r', '/grant:r', `*${me()}:(OI)(CI)(F)`);
  return { top, dir, file: path.join(dir, 'job.ata-password'), done: () => rmSync(top, { recursive: true, force: true }) };
}
const seen = [];
const options = () => ({ testOwnerSid: me(), run: (script, input) => { seen.push(script); return runPowerShell(script, { input }); } });
const create = (file, o = options()) => createPasswordFile(file, entry, new Secret(PW), o);

test('the helper script holds no password and the request goes over standard input', () => {
  assert.equal(findPassword(passwordFileScript(), PW), false);
  assert.match(passwordFileScript(), /\[Console\]::In\.ReadLine\(\)/);
  assert.match(SECRET_FILE_CSHARP, /O:BAG:BAD:P\(A;;FA;;;BA\)\(A;;FA;;;SY\)/);
  const create = SECRET_FILE_CSHARP.slice(SECRET_FILE_CSHARP.indexOf('public static void Create('), SECRET_FILE_CSHARP.indexOf('static SafeFileHandle Existing'));
  assert.ok(create.indexOf('Check(h') > create.indexOf('CreateFileW(') && create.indexOf('Check(h') < create.indexOf('fs.Write('), 'checked through the handle before the first byte');
});

test('the file is created with no inherited entry, its descriptor read back from the handle, and reads back', { skip }, () => {
  const t = folder();
  try {
    seen.length = 0;
    create(t.file);
    const sddl = runPowerShell(`Add-Type -TypeDefinition @'\n${SECRET_FILE_CSHARP}\n'@\n[FeSecretFile]::Describe('${t.file}')`).trim();
    assert.match(sddl, new RegExp(`^O:(${me()}|[A-Z]{2})D:P(AI)?\\(A;;FA;;;(BA|SY|[A-Z]{2}|${me()})\\)`), sddl);
    assert.equal((sddl.match(/\(A;/g) ?? []).length, 3, sddl);
    assert.doesNotMatch(sddl, /;ID;/);
    const got = readPasswordFile(t.file, options());
    assert.equal(got.secret.reveal(), PW);
    assert.equal(got.jobId, 'job-1');
    for (const script of seen) assert.equal(findPassword(script, PW), false);
  } finally { t.done(); }
});

test('without the test owner nothing is created: the test user is not an administrator here', { skip }, () => {
  const t = folder();
  try {
    assert.throws(() => create(t.file, { run: options().run }), /./);
    assert.equal(existsSync(t.file), false);
  } finally { t.done(); }
});

test('an existing file is refused and left as it was', { skip }, () => {
  const t = folder();
  try {
    writeFileSync(t.file, 'mine');
    assert.throws(() => create(t.file), /exists/i);
    assert.equal(readFileSync(t.file, 'utf8'), 'mine');
  } finally { t.done(); }
});

test('a file with inherited entries, an extra reader, a second name or another owner is refused', { skip }, () => {
  const t = folder();
  try {
    writeFileSync(t.file, '{"jobId":"x","password":"y"}');
    assert.throws(() => readPasswordFile(t.file, options()), /inherited/);
    rmSync(t.file);
    create(t.file);
    icacls(t.file, '/grant', '*S-1-1-0:(R)');
    assert.throws(() => readPasswordFile(t.file, options()), /extra entry for S-1-1-0/);
    icacls(t.file, '/remove', '*S-1-1-0');
    assert.equal(readPasswordFile(t.file, options()).secret.reveal(), PW);
    const second = path.join(t.dir, 'second');
    linkSync(t.file, second);
    assert.throws(() => readPasswordFile(t.file, options()), /more than one name/);
    rmSync(second);
    // The file's own owner check, without the folder check in front of it.
    const out = runPowerShell(`Add-Type -TypeDefinition @'\n${SECRET_FILE_CSHARP}\n'@\ntry { [void][FeSecretFile]::Read('${t.file}', 'S-1-5-21-1-2-3-1001'); 'read' } catch { $_.Exception.Message }`);
    assert.match(out, new RegExp(`password file refused: owner ${me()} is not Administrators or SYSTEM`), out);
  } finally { t.done(); }
});

test('a junction, as the file or as the folder, is refused', { skip }, () => {
  const t = folder();
  try {
    const target = path.join(t.top, 'target');
    mkdirSync(target);
    icacls(target, '/inheritance:r', '/grant:r', `*${me()}:(OI)(CI)(F)`);
    const link = path.join(t.top, 'linked');
    execFileSync('cmd.exe', ['/d', '/c', 'mklink', '/J', link, target], { windowsHide: true });
    assert.throws(() => create(path.join(link, 'job.ata-password')), /final path differs/);
    assert.equal(existsSync(path.join(target, 'job.ata-password')), false);
    execFileSync('cmd.exe', ['/d', '/c', 'mklink', '/J', t.file, target], { windowsHide: true });
    assert.throws(() => create(t.file));
    assert.throws(() => readPasswordFile(t.file, options()));
  } finally { t.done(); }
});

test('reading back: nothing the helper writes to its output holds the password, in any form', { skip }, () => {
  const t = folder();
  try {
    create(t.file);
    const answers = [];
    const run = (script, input) => { const out = runPowerShell(script, { input }); answers.push(out); return out; };
    assert.equal(readPasswordFile(t.file, { testOwnerSid: me(), run }).secret.reveal(), PW);
    assert.equal(readPasswordFile(t.file, { testOwnerSid: me(), run }).secret.reveal(), PW);
    for (const out of answers) assert.equal(findPassword(out, PW), false);
    assert.notEqual(answers[0], answers[1], 'a fresh pad each time');
    // The file decoded from the answer alone is not the file.
    assert.equal(findPassword(Buffer.from(answers[0].trim().slice(3), 'base64'), PW), false);
    // A pad shorter than the file is refused.
    const short = runPowerShell(passwordFileScript(), { input: `read ${Buffer.from(t.file).toString('base64')} ${Buffer.alloc(8).toString('base64')} ${me()}\n` });
    assert.match(short, /^ERR .*pad is shorter/);
  } finally { t.done(); }
});

// The production owner and permissions need an administrator: run this test from an elevated prompt.
const elevated = () => runPowerShell('([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)').trim() === 'True';
const notElevated = skip || (elevated() ? false : 'needs administrator rights to create a file owned by Administrators');
test('the production file is owned by Administrators with exactly Administrators and SYSTEM', { skip: notElevated }, () => {
  const t = folder();
  try {
    icacls(t.dir, '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)(F)', '*S-1-5-18:(OI)(CI)(F)');
    execFileSync('icacls.exe', [t.dir, '/setowner', '*S-1-5-32-544'], { windowsHide: true });
    const run = (script, input) => runPowerShell(script, { input });
    createPasswordFile(t.file, entry, new Secret(PW), { run });
    const sddl = runPowerShell(`Add-Type -TypeDefinition @'\n${SECRET_FILE_CSHARP}\n'@\n[FeSecretFile]::Describe('${t.file}')`).trim();
    assert.equal(sddl, 'O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)');
    assert.equal(readPasswordFile(t.file, { run }).secret.reveal(), PW);
  } finally { t.done(); }
});
