// What a Windows SATA job keeps on the PC: job records, the saved test blocks and the password files, all in one
// folder that only Administrators and SYSTEM can open (data\ata-secure, apart from the other data folders, so a data
// folder made earlier by a standard user does not matter). Records and saved blocks are replaced atomically and
// flushed. Password files are made and read by win-ata-password.js only.
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { APP_ROOT, DATA_ROOT, ensureDir } from '../server/app-data.js';
import { createProtectedDir, ADMIN_ONLY_SDDL } from '../server/elevated-paths.js';
import { createPasswordFile, readPasswordFile } from './win-ata-password.js';

export const ATA_JOB_DIR = path.join(DATA_ROOT, 'ata-secure');
const PASSWORD_EXT = '.ata-password';
const KEY_RE = /^[A-Za-z0-9-]{1,80}$/;

// Creates the folder when it is missing. An existing one must be a plain folder; who may open it is checked by the
// drive helper through the folder's handle.
export function ensureJobFolder({ dir = ATA_JOB_DIR, top = APP_ROOT, create = createProtectedDir } = {}) {
  ensureDir(path.dirname(dir), top);
  if (!existsSync(dir)) create(dir, ADMIN_ONLY_SDDL);
  else ensureDir(dir, top);
  return dir;
}

function replaceFile(file, value) {
  const tmp = `${file}.tmp`;
  rmSync(tmp, { force: true });
  const fd = openSync(tmp, 'wx');
  // writeFileSync writes all of it, however many writes that takes.
  try { writeFileSync(fd, JSON.stringify(value)); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(tmp, file);
}

export function createWinAtaStore({ dir = ATA_JOB_DIR, passwords = { create: createPasswordFile, read: readPasswordFile } } = {}) {
  const fileOf = (key, ext) => {
    if (!KEY_RE.test(String(key))) throw new RangeError('job id');
    return path.join(dir, `${key}${ext}`);
  };
  const named = (ext) => readdirSync(dir).filter((n) => n.endsWith(ext)).map((n) => n.slice(0, -ext.length)).filter((k) => KEY_RE.test(k));
  const warnings = [];
  // null for a file that cannot be read as a record; it is left in place and named.
  const readRecord = (key) => {
    const file = fileOf(key, '.record.json');
    try {
      const r = JSON.parse(readFileSync(file, 'utf8'));
      if (typeof r?.record?.serial !== 'string' || !Number.isFinite(r.order)) throw new Error('not a record');
      return r;
    } catch {
      const text = `A job record cannot be read and is left in place: ${file}`;
      if (!warnings.includes(text)) warnings.push(text);
      return null;
    }
  };
  const records = () => named('.record.json').map(readRecord).filter(Boolean);
  const passwordFile = (jobId) => fileOf(jobId, PASSWORD_EXT);
  return {
    passwordFile,
    warnings,
    async savePassword(entry, secret) { passwords.create(passwordFile(entry.jobId), entry, secret); },
    async findPasswords(serial) {
      const found = [];
      for (const jobId of named(PASSWORD_EXT)) {
        let entry;
        try { entry = passwords.read(passwordFile(jobId)); } catch { found.push({ jobId, unreadable: true }); continue; }
        if (entry.serial === serial && entry.jobId === jobId) found.push(entry);
        else entry.secret.wipe();
      }
      // In the order the jobs were made (the counter of their records), not by the clock.
      const order = new Map(records().map((r) => [r.record.jobId, r.order]));
      return found.sort((a, b) => (order.get(a.jobId) ?? 0) - (order.get(b.jobId) ?? 0));
    },
    async deletePassword(jobId) { rmSync(passwordFile(jobId), { force: true }); },
    async saveOriginals(key, blocks) { replaceFile(fileOf(key, '.blocks.json'), blocks); },
    async readOriginals(key) { return JSON.parse(readFileSync(fileOf(key, '.blocks.json'), 'utf8')); },
    async deleteOriginals(key) { rmSync(fileOf(key, '.blocks.json'), { force: true }); },
    // order keeps the records listed oldest first; a replaced record keeps its place.
    async writeRecord(record) {
      const file = fileOf(record.jobId, '.record.json');
      const order = (existsSync(file) ? readRecord(record.jobId)?.order : null)
        ?? records().reduce((n, r) => Math.max(n, r.order), 0) + 1;
      replaceFile(file, { order, record });
    },
    async listRecords(serial) {
      return records().filter((r) => r.record.serial === serial).sort((a, b) => a.order - b.order).map((r) => r.record);
    },
  };
}
