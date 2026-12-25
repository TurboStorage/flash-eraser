// The SATA password file on Linux: root only. It is created with its mode in the same call (O_CREAT, O_EXCL,
// O_NOFOLLOW, 0600), and owner, mode and link count are checked through the open handle before the first byte is
// written and before the first byte is read. Anything unexpected refuses. The password is never in an error.
// folder is a held folder (linux-held-folder.js) and name a file in it: nothing here goes by a path.
import { Secret } from '../ata/ata-secret.js';

const MAX_BYTES = 4096;

const refuse = (why) => new Error(`password file refused: ${why}`);

// The folder must belong to the expected owner and take no writes from others.
function checkFolder(folder, uid) {
  const s = folder.stat();
  if (s.uid !== uid) throw refuse('its folder has another owner');
  if (s.mode & 0o022) throw refuse('its folder can be written by others');
}

function checkFile(fs, fd, uid) {
  const s = fs.fstatSync(fd);
  if (!s.isFile()) throw refuse('not a regular file');
  if (s.uid !== uid) throw refuse('it has another owner');
  if ((s.mode & 0o7777) !== 0o600) throw refuse('its permissions are not 0600');
  if (s.nlink !== 1) throw refuse('it has more than one name');
  return s;
}

// entry { jobId, serial, method, createdAt, driveModel?, driveSize?, order? }; secret a Secret. uid and folderUid (the folder's owner) are parameters for tests; the app leaves them at 0.
export function createPasswordFile(folder, name, entry, secret, { uid = 0, folderUid = uid } = {}) {
  const { fs } = folder;
  const { O_WRONLY, O_CREAT, O_EXCL, O_NOFOLLOW } = fs.constants;
  checkFolder(folder, folderUid);
  const fd = folder.open(name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600);
  const bytes = Buffer.from(JSON.stringify({ jobId: entry.jobId, serial: entry.serial, method: entry.method, createdAt: entry.createdAt, driveModel: entry.driveModel, driveSize: entry.driveSize, order: entry.order, password: secret.reveal() }), 'utf8');
  let done = false;
  try {
    checkFile(fs, fd, uid);
    let at = 0;
    while (at < bytes.length) at += fs.writeSync(fd, bytes, at, bytes.length - at);
    fs.fsyncSync(fd);
    done = true;
  } finally {
    bytes.fill(0);
    fs.closeSync(fd);
    if (!done) folder.unlink(name);
  }
  folder.sync();
}

// anyOwner: for a file system that keeps no owners and modes; only that it is a plain file is checked then.
export function readPasswordFile(folder, name, { uid = 0, folderUid = uid, anyOwner = false } = {}) {
  const { fs } = folder;
  const { O_RDONLY, O_NOFOLLOW, O_NONBLOCK } = fs.constants;
  if (!anyOwner) checkFolder(folder, folderUid);
  const fd = folder.open(name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  const bytes = Buffer.alloc(MAX_BYTES + 1);
  try {
    if (!anyOwner) checkFile(fs, fd, uid);
    else { const s = fs.fstatSync(fd); if (!s.isFile() || s.nlink !== 1) throw refuse('not a plain file'); }
    let at = 0;
    for (;;) {
      const n = fs.readSync(fd, bytes, at, bytes.length - at, at);
      if (n === 0) break;
      at += n;
      if (at > MAX_BYTES) throw refuse('it is too large');
    }
    let v;
    try { v = JSON.parse(bytes.toString('utf8', 0, at)); } catch { throw refuse('it does not parse'); }
    if (typeof v?.password !== 'string' || typeof v.jobId !== 'string') throw refuse('it holds no password entry');
    const { password, ...entry } = v;
    return { ...entry, secret: new Secret(password) };
  } finally {
    bytes.fill(0);
    fs.closeSync(fd);
  }
}

export function deletePasswordFile(folder, name) {
  folder.unlink(name);
  folder.sync();
}
