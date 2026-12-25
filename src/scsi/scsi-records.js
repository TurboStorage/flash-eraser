// The SAS job records on disk: one file per job, replaced atomically and flushed. A record holds three blocks of the
// drive's data until its job passes or puts them back, so the folder is for administrators or root only; making the
// folder is the system layer's part.
import { createHash } from 'node:crypto';
import * as nodeFs from 'node:fs';
import path from 'node:path';
import { DATA_ROOT } from '../server/app-data.js';
import { readFrom, replaceFile } from '../linux/linux-held-folder.js';

// Its own folder below data, so that a data folder made earlier by a standard user does not matter.
export const RECORD_DIR = path.join(DATA_ROOT, 'sas-secure');

// Files are found by the drive's serial number, so another drive's damaged file does not stop a job.
const drivePrefix = (serial) => createHash('sha256').update(String(serial)).digest('hex').slice(0, 32);
const JOB_ID = /^[0-9a-f-]{36}$/i;
// A designator ('naa.5000…') and the unique ID Windows lists for the same disk compare equal.
export const designatorKey = (d) => String(d).slice(String(d).indexOf('.') + 1).replace(/[\s._-]/g, '').toUpperCase();

// The number of a record's copy: a safe whole number of 0 or more. A file without one, or with anything else, is 0.
export const revisionOf = (record) => (Number.isSafeInteger(record?.revision) && record.revision >= 0 ? record.revision : 0);

// A folder that is used by its path (Windows: the system layer's helper holds it by handle meanwhile).
export function byPath(dir, fs = nodeFs) {
  return {
    fs,
    open: (name, flags, mode) => fs.openSync(path.join(dir, name), flags, mode),
    rename: (from, to) => fs.renameSync(path.join(dir, from), path.join(dir, to)),
    unlink: (name) => fs.unlinkSync(path.join(dir, name)),
    list: () => fs.readdirSync(dir),
    // Windows has no flush of a folder.
    sync() {
      if (process.platform === 'win32') return;
      const fd = fs.openSync(dir, 'r');
      try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    },
  };
}

// prepare() makes the folder; check() throws when it is not one only administrators or root can open. prepare runs
// before the first save, check before an existing folder is read, trust(stats) on each file that is read.
// hold({ create }), Linux, takes the place of prepare and check: it returns the folder checked and held open
// (linux-held-folder.js), which is used until close(). notes receives one warning when the real path stops leading to it.
// Returns the record() call of the flow's interface, with close().
export function fileRecords({ dir = RECORD_DIR, prepare = null, check = null, trust = null, hold = null, notes = null } = {}) {
  let ready = false, held = null, warned = false;
  const folder = (create) => (hold ? (held ??= hold({ create })) : byPath(dir));
  const look = () => {
    if (!held || warned || held.atRealPath()) return;
    warned = true;
    notes?.push(`The job records are not in ${dir}: that folder was replaced while the job ran. They, and the drive's saved blocks, are in the folder that stood there when the job started. Look for it under another name or place, and keep it.`);
  };
  const record = async (request) => {
    if (request.op === 'save') {
      const { record: value } = request;
      if (!JOB_ID.test(value.jobId)) throw new RangeError('jobId');
      if (!ready) { await prepare?.(dir); ready = true; }
      const to = folder(true), name = `${drivePrefix(value.serial)}-${value.jobId}.json`;
      // Of two copies of one job the higher revision is the later one.
      let had = 0;
      try { had = revisionOf(JSON.parse(readFrom(to, name, trust))); } catch { /* none here that can be read */ }
      replaceFile(to, name, JSON.stringify({ ...value, revision: Math.min(Math.max(had, revisionOf(value)) + 1, Number.MAX_SAFE_INTEGER) }));
      look();
      return null;
    }
    // The copy an earlier run left in this folder, once the record is saved elsewhere: removed, or with scrub replaced by
    // the record as it is now. Returns its path, or null where there was none.
    if (request.op === 'remove') {
      const { record: value } = request;
      if (!JOB_ID.test(value.jobId)) throw new RangeError('jobId');
      const name = `${drivePrefix(value.serial)}-${value.jobId}.json`;
      let from;
      try {
        from = folder(false);
        if (!from.list().includes(name)) return null;
      } catch (e) {
        if (e.code === 'ENOENT') return null;
        throw e;
      }
      try {
        if (request.scrub) replaceFile(from, name, JSON.stringify(value));
        else { from.unlink(name); from.sync(); }
      } catch (e) { throw Object.assign(new Error(`the earlier job record ${path.join(dir, name)} is left there and could not be removed: ${e.message}`), { code: 'ELEFT' }); }
      return path.join(dir, name);
    }
    if (request.op !== 'list') throw new RangeError('unknown record request');
    const wanted = request.designators ? new Set(request.designators.map(designatorKey)) : null;
    let from, names;
    try {
      from = folder(false);
      names = from.list();
    } catch (e) {
      if (e.code === 'ENOENT') return [];
      throw e;
    }
    // A record can make blocks be written back, so one from a folder that others can write is not believed.
    await check?.(dir);
    look();
    // By designator: the records of other logical units, whatever serial they have. A file that cannot be read does
    // not stop the search.
    if (wanted) {
      return names.filter((n) => n.endsWith('.json')).flatMap((n) => {
        try {
          const record = JSON.parse(readFrom(from, n, trust));
          return JOB_ID.test(record.jobId) && record.designator && wanted.has(designatorKey(record.designator)) ? [record] : [];
        } catch { return []; }
      });
    }
    const prefix = drivePrefix(request.serial);
    return names.filter((n) => n.startsWith(`${prefix}-`) && n.endsWith('.json')).map((n) => {
      try {
        const value = JSON.parse(readFrom(from, n, trust));
        if (value.serial !== request.serial || !JOB_ID.test(value.jobId)) throw new Error('it is not a record of this drive');
        return value;
      } catch (e) { throw new Error(`the job record ${path.join(dir, n)} of this drive cannot be read: ${e.message}`); }
    }).sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
  };
  record.close = () => {
    held?.close();
    held = null;
  };
  return record;
}
