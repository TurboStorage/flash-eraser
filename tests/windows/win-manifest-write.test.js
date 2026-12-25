// Erase side: the manifest is written through the job folder's handle. These tests run the real
// PowerShell (FePinned.OpenFolderPinned and CheckOwnerAndPath, win-manifest.js) on temp folders the test owns. The
// path-based Get-Item and Get-Acl are stubbed with ADMIN_ACL_FIXTURE_PS, so a refusal here comes from the handle check.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { mkdirSync, mkdtempSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { PINNED_ADD_TYPE_PS, MANIFEST_FOLDER_PS, MANIFEST_WRITE_PS, MANIFEST_NAME } from '../../src/windows/win-manifest.js';
import { runPowerShell, ADMIN_ACL_FIXTURE_PS } from '../kits/ps-fixture.js';
import { markPs } from '../../src/windows/win-verify.js';

const isWindows = process.platform === 'win32';
const JOB = '01234567-89ab-cdef-0123-456789abcdef';
const me = () => runPowerShell('[Security.Principal.WindowsIdentity]::GetCurrent().User.Value').trim();
// A temp top folder with the job folder inside; the job folder is cleaned to the current user only (inherited grants removed).
function tempJob() {
  const top = mkdtempSync(path.join(tmpdir(), 'fe-mw-'));
  const dir = path.join(top, 'manifests', JOB);
  mkdirSync(dir, { recursive: true });
  return { top, dir, file: path.join(dir, MANIFEST_NAME), done: () => rmSync(top, { recursive: true, force: true }) };
}
const cleanFolder = (dir, sid) => execFileSync('icacls.exe', [dir, '/inheritance:r', '/grant:r', `*${sid}:(OI)(CI)(F)`], { windowsHide: true });
// Runs Write-ManifestPinned with a test owner seam (the current user) or without one (production shape: $null).
function writeManifest(file, { seam = true } = {}) {
  return runPowerShell(`${PINNED_ADD_TYPE_PS}\n${ADMIN_ACL_FIXTURE_PS}\n${MANIFEST_FOLDER_PS}\n${MANIFEST_WRITE_PS}\ntry { Write-ManifestPinned '${file}' ([Text.Encoding]::UTF8.GetBytes('{"ok":true}')) ${seam ? `'${me()}'` : '$null'}; 'written' } catch { 'refused: ' + $_.Exception.Message }`);
}

test('the manifest is written through the job folder handle, and the new file is re-checked (owner and final path)', { skip: !isWindows }, () => {
  const t = tempJob();
  try {
    cleanFolder(t.dir, me());
    const out = writeManifest(t.file);
    assert.match(out, /written/, out);
    assert.equal(readFileSync(t.file, 'utf8'), '{"ok":true}');
  } finally { t.done(); }
});

test('a job folder that is a junction is refused by its final path, read through the handle, before any manifest is created', { skip: !isWindows }, () => {
  const t = tempJob();
  try {
    const target = path.join(t.top, 'target'); mkdirSync(target);
    cleanFolder(target, me());
    const link = path.join(t.top, 'linked-job');
    execFileSync('cmd.exe', ['/d', '/c', 'mklink', '/J', link, target], { windowsHide: true });
    const out = writeManifest(path.join(link, MANIFEST_NAME));
    assert.match(out, /refused: .*final path differs from the expected path/, out);
    assert.equal(existsSync(path.join(target, MANIFEST_NAME)), false, 'nothing was written through the junction');
  } finally { t.done(); }
});

test('a job folder owned by a standard user is refused through its handle: no manifest is created', { skip: !isWindows }, () => {
  const t = tempJob();
  try {
    cleanFolder(t.dir, me());
    const out = writeManifest(t.file, { seam: false }); // no trusted test owner: the current user is not Administrators or SYSTEM
    assert.match(out, /refused: .*is not Administrators or SYSTEM/, out);
    assert.equal(existsSync(t.file), false);
  } finally { t.done(); }
});

test('a job folder with a write grant to a non-admin principal is refused through its handle', { skip: !isWindows }, () => {
  const t = tempJob();
  try {
    cleanFolder(t.dir, me());
    execFileSync('icacls.exe', [t.dir, '/grant', '*S-1-1-0:(W)'], { windowsHide: true });
    const out = writeManifest(t.file);
    assert.match(out, /refused: .*S-1-1-0 can write, append or delete/, out);
    assert.equal(existsSync(t.file), false);
  } finally { t.done(); }
});

test('while the job folder handle is open the folder cannot be renamed (no FILE_SHARE_DELETE)', { skip: !isWindows }, () => {
  const t = tempJob();
  try {
    cleanFolder(t.dir, me());
    const moved = `${t.dir}-moved`;
    const out = runPowerShell(`${PINNED_ADD_TYPE_PS}\n${ADMIN_ACL_FIXTURE_PS}\n${MANIFEST_FOLDER_PS}\n$h = [FePinned]::OpenFolderPinned('${t.dir}', '${me()}')\ntry { [IO.Directory]::Move('${t.dir}', '${moved}'); 'moved' } catch { 'blocked' } finally { $h.Dispose() }`);
    assert.equal(out.trim(), 'blocked');
    assert.equal(existsSync(t.dir), true);
  } finally { t.done(); }
});

test('markPs writes the restore manifest only through Write-ManifestPinned, before the saved-blocks file is created', () => {
  const s = markPs(1, '01234567-89ab-cdef-0123-456789abcdef', 'C:\\x\\backup.json', { manifestPath: 'C:\\x\\manifests\\j\\manifest.json' });
  const call = s.indexOf('Write-ManifestPinned $mfPath');
  assert.ok(call > 0, 'markPs calls Write-ManifestPinned');
  const def = s.indexOf('function Write-ManifestPinned'), open = s.indexOf('Open($mfPath');
  assert.ok(def > 0 && open > def && open < call, 'the manifest path is opened only inside the helper, which markPs calls');
  assert.ok(s.indexOf('[IO.File]::Open($backupPath') > call, 'the saved-blocks file comes after the manifest');
  assert.match(MANIFEST_WRITE_PS, /OpenFolderPinned[\s\S]*CreateNew[\s\S]*CheckOwnerAndPath/, 'folder handle open, then CreateNew, then the file re-check');
});
