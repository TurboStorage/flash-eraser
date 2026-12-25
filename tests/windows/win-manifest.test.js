// Restore manifests (win-manifest.js): one protected folder per job, created with
// READ_ONLY_FOR_USERS_SDDL, holding manifest.json (offsets and SHA-256 of the three original blocks).
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { mkdirSync, mkdtempSync, rmSync, readFileSync, existsSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { manifestPathFor, ensureManifestDir, discardSavedBlocks, MANIFEST_NAME, MANIFEST_FOLDER_PS, PINNED_ADD_TYPE_PS } from '../../src/windows/win-manifest.js';
import { ADMIN_ACL_FIXTURE_PS } from '../kits/ps-fixture.js';

// The data\ folder needs no Administrators owner (a standard user cannot create one, and a
// swapped data\manifests fails the owner check on the base). A reparse point on data\ is refused.
import { runPowerShell } from '../kits/ps-fixture.js';
import { execFileSync } from 'node:child_process';
import { READ_ONLY_FOR_USERS_SDDL, ADMIN_ONLY_SDDL } from '../../src/server/elevated-paths.js';
import { dataPath } from '../../src/server/app-data.js';

const JOB = '0a1b2c3d-1111-2222-3333-444455556666';

test('READ_ONLY_FOR_USERS_SDDL: Administrators and SYSTEM full control, Authenticated Users read only, no write ACE for users', () => {
  assert.match(READ_ONLY_FOR_USERS_SDDL, /\(A;OICI;FA;;;BA\)/); assert.match(READ_ONLY_FOR_USERS_SDDL, /\(A;OICI;FA;;;SY\)/);
  assert.match(READ_ONLY_FOR_USERS_SDDL, /\(A;OICI;FR;;;AU\)/);
  assert.doesNotMatch(READ_ONLY_FOR_USERS_SDDL, /\(A;[^)]*;(FA|FW|GA|GW|0x[0-9a-fA-F]+);;;(AU|BU|WD)\)/);
  assert.notEqual(READ_ONLY_FOR_USERS_SDDL, ADMIN_ONLY_SDDL);
});

test('the manifest is data\\manifests\\<job id>\\manifest.json (not data\\jobs, not TEMP)', () => {
  assert.equal(manifestPathFor(JOB), path.join(dataPath('manifests'), JOB, MANIFEST_NAME));
  assert.throws(() => manifestPathFor('../x'), /job id/);
});

// A temp folder stands in for the app folder; the manifests folder is created inside it (never the real data folder).
function tempTop() { const top = mkdtempSync(path.join(tmpdir(), 'fe-mf-')); return { top, base: path.join(top, 'manifests'), done: () => rmSync(top, { recursive: true, force: true }) }; }

test('ensureManifestDir creates the job folder through createProtectedDir with the read-only-for-users descriptor', () => {
  const t = tempTop();
  try {
    const calls = [];
    const file = ensureManifestDir(JOB, { base: t.base, top: t.top, create: (dir, sddl) => { calls.push({ dir, sddl }); mkdirSync(dir); } });
    assert.deepEqual(calls, [{ dir: t.base, sddl: READ_ONLY_FOR_USERS_SDDL }, { dir: path.join(t.base, JOB), sddl: READ_ONLY_FOR_USERS_SDDL }]);
    assert.equal(file, path.join(t.base, JOB, MANIFEST_NAME));
  } finally { t.done(); }
});

test('ensureManifestDir refuses when the folder already exists (create fails; nothing adopted)', () => {
  const t = tempTop();
  try {
    assert.throws(() => ensureManifestDir(JOB, { base: t.base, top: t.top, create: () => { throw new Error('already exists'); } }), /already exists/);
  } finally { t.done(); }
});

// Each refusal is tested on the pure ACL rule with fake ACE rows, the reparse
// rule on a real junction (creating a junction needs no elevation), and the fixtures in win-restore.test.js.
const ADMIN = 'S-1-5-32-544', SYSTEM = 'S-1-5-18', USERS = 'S-1-5-32-545', AU = 'S-1-5-11', EVERYONE = 'S-1-1-0';
const acl = (owner, aces) => runPowerShell(`${MANIFEST_FOLDER_PS}\n$r = Get-ManifestAclProblem '${owner}' @(${aces.map((a) => `[pscustomobject]@{ Sid = '${a.sid}'; Type = '${a.type ?? 'Allow'}'; Rights = ${a.rights} }`).join(', ')})\n"[" + $r + "]"`);
test('ACL: an owner that is not Administrators or SYSTEM is refused; SYSTEM and Administrators owners pass', { skip: process.platform === 'win32' ? false : 'win32 only' }, () => {
  assert.match(acl(USERS, []), /owner S-1-5-32-545 is not Administrators or SYSTEM/);
  assert.equal(acl(SYSTEM, []).trim(), '[]'); assert.equal(acl(ADMIN, []).trim(), '[]');
});
test('ACL: a write, append or delete grant to a non-admin principal is refused (each right)', { skip: process.platform === 'win32' ? false : 'win32 only' }, () => {
  for (const [label, rights] of [['WriteData', 0x2], ['AppendData', 0x4], ['WriteEA', 0x10], ['DeleteSubdirectoriesAndFiles', 0x40], ['WriteAttributes', 0x100], ['Delete', 0x10000], ['ChangePermissions', 0x40000], ['TakeOwnership', 0x80000], ['GenericWrite', 0x40000000], ['GenericAll', 0x10000000]]) {
    assert.match(acl(ADMIN, [{ sid: USERS, rights }]), /can write, append or delete/, label);
  }
  assert.match(acl(ADMIN, [{ sid: EVERYONE, rights: 0x4 }]), /S-1-1-0 can write/);
});
test('ACL: Authenticated Users read only (0x120089), an admin full grant, and a deny ACE pass', { skip: process.platform === 'win32' ? false : 'win32 only' }, () => {
  assert.equal(acl(ADMIN, [{ sid: AU, rights: 0x120089 }, { sid: ADMIN, rights: 0x1f01ff }, { sid: SYSTEM, rights: 0x1f01ff }]).trim(), '[]');
  assert.equal(acl(ADMIN, [{ sid: USERS, rights: 0x2, type: 'Deny' }]).trim(), '[]');
});
test('reparse: a junction in the manifest path is refused (real junction, no elevation)', { skip: process.platform === 'win32' ? false : 'win32 only' }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-mf-link-'));
  try {
    const target = path.join(dir, 'target'), link = path.join(dir, 'link');
    mkdirSync(target);
    execFileSync('cmd.exe', ['/d', '/c', 'mklink', '/J', link, target], { windowsHide: true });
    const out = runPowerShell(`${MANIFEST_FOLDER_PS}\n"[" + (Get-ManifestPathProblem '${link}') + "]"`);
    assert.match(out, /reparse point \(link or junction\)/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
// data\ needs no Administrators owner. A standard user cannot create an
// Administrators-owned folder, so a swapped data\manifests fails the owner check on the base; a junction on data\ is refused.
test('Test-ManifestFolders: a user-owned data folder with a protected base passes (owner and ACL checks stay on the base, job folder and file)', { skip: process.platform === 'win32' ? false : 'win32 only' }, () => {
  const t = tempTop();
  try {
    mkdirSync(path.join(t.base, JOB), { recursive: true });
    const out = runPowerShell(`${ADMIN_ACL_FIXTURE_PS}\n${MANIFEST_FOLDER_PS}\nfunction Get-Acl { param($LiteralPath) [pscustomobject]@{ Owner = $(if ($LiteralPath -eq '${t.top}') { 'BUILTIN\\Users' } else { 'BUILTIN\\Administrators' }); Access = @() } }\n"[" + (Test-ManifestFolders '${path.join(t.base, JOB)}' '${path.join(t.base, JOB, MANIFEST_NAME)}') + "]"`);
    assert.equal(out.trim(), '[]');
  } finally { t.done(); }
});
test('Test-ManifestFolders: a data folder that is a junction is refused (reparse point), whatever its owner', { skip: process.platform === 'win32' ? false : 'win32 only' }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-mf-datalink-'));
  try {
    const real = path.join(dir, 'real'), link = path.join(dir, 'data');
    mkdirSync(path.join(real, 'manifests', JOB), { recursive: true });
    execFileSync('cmd.exe', ['/d', '/c', 'mklink', '/J', link, real], { windowsHide: true });
    const out = runPowerShell(`${MANIFEST_FOLDER_PS}\n"[" + (Test-ManifestFolders '${path.join(link, 'manifests', JOB)}' '${path.join(link, 'manifests', JOB, MANIFEST_NAME)}') + "]"`);
    assert.match(out, /reparse point \(link or junction\): .*data/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the job folder check: base folder is a protected folder created for the data\\manifests path', () => {
  const t = tempTop();
  try {
    const calls = [];
    ensureManifestDir(JOB, { base: t.base, top: t.top, create: (dir, sddl) => { calls.push({ dir, sddl }); mkdirSync(dir, { recursive: true }); } });
    assert.deepEqual(calls.map((c) => c.dir), [t.base, path.join(t.base, JOB)]);
    assert.ok(calls.every((c) => c.sddl === READ_ONLY_FOR_USERS_SDDL));
  } finally { t.done(); }
});

// FePinned checks owner and DACL through the same
// handle it reads, and refuses a file whose final path differs. Tests run non-elevated: the temp files are user-owned.
test('pinned read: a user-owned file is refused by the owner check (read through the handle, not by path)', { skip: process.platform === 'win32' ? false : 'win32 only' }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-mf-pin-'));
  try {
    const f = path.join(dir, MANIFEST_NAME); writeFileSync(f, '{"ok":true}');
    const out = runPowerShell(`${PINNED_ADD_TYPE_PS}\ntry { [Text.Encoding]::UTF8.GetString([FePinned]::ReadPinned('${f}', 1024)) } catch { 'refused: ' + $_.Exception.Message }`);
    assert.match(out, /refused: .*owner S-1-5-21-[0-9-]+ is not Administrators or SYSTEM/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
test('pinned read: a trusted owner reads cleanly; a write grant to Everyone on the same handle is refused', { skip: process.platform === 'win32' ? false : 'win32 only' }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-mf-pin-'));
  try {
    const f = path.join(dir, MANIFEST_NAME); writeFileSync(f, '{"ok":true}');
    const out = runPowerShell(`${PINNED_ADD_TYPE_PS}
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& icacls.exe '${f}' /inheritance:r /grant:r ("*" + $me + ":(F)") | Out-Null
[Text.Encoding]::UTF8.GetString([FePinned]::ReadPinnedOwnedBy('${f}', 1024, $me))
& icacls.exe '${f}' /grant '*S-1-1-0:(W)' | Out-Null
try { [FePinned]::ReadPinnedOwnedBy('${f}', 1024, $me) | Out-Null; 'granted: read' } catch { 'granted: ' + $_.Exception.Message }`);
    assert.match(out, /\{"ok":true\}/);
    assert.match(out, /granted: .*S-1-1-0 can write, append or delete/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
test('pinned read: a junction in the path is refused by the final-path check (after the owner check, on the handle)', { skip: process.platform === 'win32' ? false : 'win32 only' }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-mf-pin-'));
  try {
    const target = path.join(dir, 'target'), link = path.join(dir, 'link');
    mkdirSync(target);
    writeFileSync(path.join(target, MANIFEST_NAME), '{"ok":true}');
    execFileSync('cmd.exe', ['/d', '/c', 'mklink', '/J', link, target], { windowsHide: true });
    const out = runPowerShell(`${PINNED_ADD_TYPE_PS}\n$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value\n& icacls.exe '${path.join(target, MANIFEST_NAME)}' /inheritance:r /grant:r ("*" + $me + ":(F)") | Out-Null\ntry { [FePinned]::ReadPinnedOwnedBy('${path.join(link, MANIFEST_NAME)}', 1024, $me) | Out-Null; 'read' } catch { 'refused: ' + $_.Exception.Message }`);
    assert.match(out, /refused: .*final path differs from the expected path/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('discardSavedBlocks: deletes the saved data only after a sent, confirmed and verified erase; a failed delete is reported', () => {
  const good = { commandState: 'sent', ok: true, verify: { passed: true }, savedBlocks: 'C:\\j\\x.markers.json' };
  const gone = []; const rm = (f) => gone.push(f);
  const r = discardSavedBlocks(good, 'C:\\m\\x\\manifest.json', { rm });
  assert.equal(r.savedBlocks, null); assert.equal(r.savedBlocksDeleted, true); assert.equal(r.ok, true);
  assert.deepEqual(gone.slice(0, 2), ['C:\\j\\x.markers.json', 'C:\\j\\x.armed.json']); assert.equal(gone.length, 3);
  for (const bad of [{ commandState: 'unknown' }, { commandState: 'refused' }, { ok: false }, { verify: { passed: false } }, { verify: undefined }, { savedBlocks: null }]) {
    const seen = []; const x = { ...good, ...bad };
    assert.equal(discardSavedBlocks(x, 'm', { rm: (f) => seen.push(f) }), x); assert.deepEqual(seen, []);
  }
  let n = 0; const late = discardSavedBlocks(good, null, { rm: () => { if (++n < 3) throw Object.assign(new Error('busy'), { code: 'EBUSY' }); }, pause: () => {} });
  assert.equal(late.savedBlocksDeleted, true, 'a file held for a moment is retried');
  const f = discardSavedBlocks(good, null, { rm: () => { throw Object.assign(new Error('busy'), { code: 'EBUSY' }); }, pause: () => {} });
  assert.equal(f.ok, true); assert.equal(f.savedBlocks, good.savedBlocks); assert.equal(f.savedBlocksDeleted, false); assert.match(f.savedBlocksNote, /could not be deleted.*EBUSY/);
});
