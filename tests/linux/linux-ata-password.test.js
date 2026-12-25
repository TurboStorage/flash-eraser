// The Linux password file on real files in a temporary folder. The expected owner is the test user.
import test from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, linkSync, mkdtempSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createPasswordFile, readPasswordFile, deletePasswordFile } from '../../src/linux/linux-ata-password.js';
import { holdFolder } from '../../src/linux/linux-held-folder.js';
import { Secret } from '../../src/ata/ata-secret.js';

const skip = process.platform !== 'linux' ? 'needs Linux file modes, owners and O_NOFOLLOW' : false;
const uid = process.getuid?.() ?? 0;
const entry = { jobId: 'job-1', serial: 'S1', method: 'ata-security-erase', createdAt: '2026-01-01T00:00:00Z' };
const make = () => {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), 'fe-pw-')));
  return { dir, file: path.join(dir, 'job.ata-password'), done: () => rmSync(dir, { recursive: true, force: true }) };
};
// The module takes a held folder and a name; these keep the tests in terms of the file.
const on = (file, body) => {
  const dir = path.dirname(file);
  const folder = holdFolder(dir, { top: path.dirname(dir), uid });
  try { return body(folder, path.basename(file)); } finally { folder.close(); }
};
const create = (file, o = { uid }) => on(file, (folder, name) => createPasswordFile(folder, name, entry, new Secret('Abcd2345'), o));
const read = (file, o) => on(file, (folder, name) => readPasswordFile(folder, name, o));
const remove = (file) => on(file, (folder, name) => deletePasswordFile(folder, name));

test('the file is created 0600 with the expected owner, read back and deleted', { skip }, () => {
  const t = make();
  try {
    create(t.file);
    assert.equal(statSync(t.file).mode & 0o7777, 0o600);
    assert.equal(statSync(t.file).uid, uid);
    const got = read(t.file, { uid });
    assert.equal(got.secret.reveal(), 'Abcd2345');
    assert.equal(got.jobId, 'job-1');
    remove(t.file);
    assert.equal(existsSync(t.file), false);
  } finally { t.done(); }
});

test('an existing file is refused and left as it was', { skip }, () => {
  const t = make();
  try {
    writeFileSync(t.file, 'mine');
    assert.throws(() => create(t.file), { code: 'EEXIST' });
    assert.equal(readFileSync(t.file, 'utf8'), 'mine');
  } finally { t.done(); }
});

test('a symbolic link and a second name are refused', { skip }, () => {
  const t = make();
  try {
    const target = path.join(t.dir, 'target');
    symlinkSync(target, t.file);
    assert.throws(() => create(t.file));
    assert.equal(existsSync(target), false);
    rmSync(t.file);
    create(target);
    symlinkSync(target, t.file);
    assert.throws(() => read(t.file, { uid }));
    rmSync(t.file);
    linkSync(target, t.file);
    assert.throws(() => read(t.file, { uid }), /more than one name/);
  } finally { t.done(); }
});

test('wrong permissions, another owner and a folder others can write are refused', { skip }, () => {
  const t = make();
  try {
    create(t.file);
    chmodSync(t.file, 0o640);
    assert.throws(() => read(t.file, { uid }), /0600/);
    chmodSync(t.file, 0o600);
    // The folder check passes (folderUid), so these two refusals are the file's own.
    assert.throws(() => read(t.file, { uid: uid + 1, folderUid: uid }), /: it has another owner/);
    assert.throws(() => create(path.join(t.dir, 'other'), { uid: uid + 1, folderUid: uid }), /: it has another owner/);
    assert.equal(existsSync(path.join(t.dir, 'other')), false);
    chmodSync(t.dir, 0o777);
    assert.throws(() => create(path.join(t.dir, 'other')), /is not a folder that only root can open\. Rename it and keep it/);
    assert.equal(existsSync(path.join(t.dir, 'other')), false);
  } finally { t.done(); }
});
