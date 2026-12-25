// What a SATA erase job keeps on Linux: job records, saved blocks and password files, in a folder only root can
// open. The folder is apart from the folders a normal user may own: data/ata-protected, created when missing, or
// where linux-job-place.js puts it when that file system keeps no owners. Earlier files are looked for in both.
// It and its subfolders are checked once and held open (linux-held-folder.js) until close(), and everything is done
// through them: a folder put in their place gets nothing. Records and saved blocks are replaced atomically.
import * as nodeFs from 'node:fs';
import path from 'node:path';
import { APP_ROOT, DATA_ROOT, ensureDir } from '../server/app-data.js';
import { holdFolder, plainFile, readFrom, replaceFile, rootOnlyFile } from './linux-held-folder.js';
import { jobPlace, notCheckedText } from './linux-job-place.js';
import { createPasswordFile, readPasswordFile, deletePasswordFile } from './linux-ata-password.js';

export const PROTECTED_ROOT = path.join(DATA_ROOT, 'ata-protected');
const SUBFOLDERS = ['records', 'originals', 'passwords'];
const KEY = /^[A-Za-z0-9-]{1,80}$/;
const PASSWORD_SUFFIX = '.ata-password';

export const movedText = (root) => `The job files are not in ${root}: that folder was replaced while the job ran. They are in the folder that stood there when the job started. Look for it under another name or place, and keep it.`;

// Every dependency is a parameter for tests. root: a fixed folder; without it, place() says where (linux-job-place.js).
// top: the folder below which no level of root may be a link.
export function createLinuxAtaStore({
  root: fixed = null, top = APP_ROOT, fs = nodeFs, trustFile = rootOnlyFile,
  place = () => jobPlace({ fs }),
  passwords = { createPasswordFile, readPasswordFile, deletePasswordFile },
  // data itself is made the usual way, so that it stays the user's.
  makeParent = () => {},
} = {}) {
  const warnings = [];
  let held = null, others = [], chosen = null;

  const warn = (text) => { if (!warnings.includes(text)) warnings.push(text); };
  const choose = () => {
    if (chosen) return chosen;
    if (fixed) return (chosen = { root: fixed, top, others: [], notice: null });
    const p = place();
    const rootIn = (base) => path.join(base, 'ata-protected');
    return (chosen = { root: rootIn(p.base), top: p.top, notice: p.notice, hidden: p.hidden ?? null, others: p.others.map((o) => ({ root: rootIn(o.base), top: o.top, keeps: o.keeps })) });
  };
  const close = () => {
    const all = [held, ...others];
    held = null;
    others = [];
    for (const set of all) for (const folder of Object.values(set ?? {})) folder?.close?.();
  };
  // The folders of an earlier run elsewhere; one that is missing or refused is left out.
  const openOther = ({ root, top, keeps }) => {
    const got = {};
    let base = null;
    try {
      if (keeps) base = holdFolder(root, { top, fs });
      for (const name of SUBFOLDERS) {
        try { got[name] = keeps ? base.sub(name) : holdFolder(path.join(root, name), { top, fs, rootOnly: false }); }
        catch (e) { if (e.code !== 'ENOENT') throw e; }
      }
    } catch (e) {
      if (e.code !== 'ENOENT') warn(`The job files in ${root} are not used: ${e.message}`);
    }
    if (base) got.base = base;
    Object.defineProperties(got, { root: { value: root }, keeps: { value: keeps } });
    return got;
  };
  const folders = () => {
    if (held) return held;
    const where = choose();
    makeParent();
    const got = {};
    try {
      got.root = holdFolder(where.root, { top: where.top, fs, create: true });
      for (const name of SUBFOLDERS) got[name] = got.root.sub(name, { create: true });
    } catch (e) {
      for (const folder of Object.values(got)) folder.close();
      throw e;
    }
    held = got;
    others = where.others.map(openOther);
    if (where.notice) warn(where.notice);
    return held;
  };
  // Every folder of one kind, this run's first.
  const sources = (kind) => {
    const own = folders()[kind];
    return [{ folder: own, root: choose().root, keeps: true }, ...others.filter((o) => o[kind]).map((o) => ({ folder: o[kind], root: o.root, keeps: o.keeps }))];
  };
  const trustOf = (source) => (source.keeps ? trustFile : (s) => { plainFile(s); warn(notCheckedText(source.root)); });
  // Whether the real path no longer leads to what is held; says so once.
  const movedAway = () => {
    if (!held || Object.values(held).every((f) => f.atRealPath())) return false;
    warn(movedText(choose().root));
    return true;
  };

  const file = (key, suffix) => {
    if (typeof key !== 'string' || !KEY.test(key)) throw new RangeError('not a job key');
    return `${key}${suffix}`;
  };
  const keys = (folder, suffix) => folder.list().filter((f) => f.endsWith(suffix)).map((f) => f.slice(0, -suffix.length)).filter((k) => KEY.test(k));
  const write = (kind, key, value) => {
    replaceFile(folders()[kind], file(key, '.json'), JSON.stringify(value));
    movedAway();
  };
  // Removed in every place; one that cannot be changed elsewhere is named.
  const remove = (kind, name, unlink) => {
    for (const [i, source] of sources(kind).entries()) {
      try { unlink(source.folder, name); } catch (e) {
        if (i === 0) throw e;
        warn(`${path.join(source.root, kind, name)} could not be removed (${e.code ?? e.message}).`);
      }
    }
  };
  const byTime = (a, b) => String(a.createdAt).localeCompare(String(b.createdAt));
  // Each record file holds { order, revision, record }: order, not the clock, lists the records oldest first, and of
  // two copies of one job in different folders the higher revision is the later one. A revision that is not a whole
  // number of 0 or more counts as 0, and a file that holds the record alone as order 0. A copy from a folder whose
  // owners cannot be checked never outranks a checked one.
  const records = () => {
    const out = new Map();
    for (const source of sources('records')) {
      for (const key of keys(source.folder, '.json')) {
        try {
          const v = JSON.parse(readFrom(source.folder, `${key}.json`, trustOf(source)));
          const revision = Number.isSafeInteger(v.revision) && v.revision >= 0 ? v.revision : 0;
          const got = { key, checked: source.keeps !== false, revision, ...(v.record ? { order: v.order, record: v.record } : { order: 0, record: v }) };
          const had = out.get(key);
          if (!had || (got.checked !== had.checked ? got.checked : got.revision > had.revision)) out.set(key, got);
        } catch {
          warn(`A job record cannot be read and is left in place: ${path.join(source.root, 'records', `${key}.json`)}`);
        }
      }
    }
    return [...out.values()];
  };
  const readPassword = (source, jobId) => passwords.readPasswordFile(source.folder, `${jobId}${PASSWORD_SUFFIX}`, source.keeps ? {} : { anyOwner: true });
  // The path shown to the user: where the file of the job is, else where it would be made.
  const passwordFile = (jobId) => {
    const name = file(jobId, PASSWORD_SUFFIX);
    const found = held ? sources('passwords').find((s) => { try { s.folder.lstat(name); return true; } catch { return false; } }) : null;
    return path.join(found?.root ?? choose().root, 'passwords', name);
  };

  return {
    prepare: () => { folders(); },
    get root() { return choose().root; },
    get notice() { return chosen?.notice ?? null; },
    // Said with a result when earlier files may lie where they cannot be seen.
    get hidden() { return chosen?.hidden ?? null; },
    close, warnings, passwordFile, movedAway,
    async writeRecord(record) {
      // A replaced record keeps its place.
      const all = records();
      const had = all.find((r) => r.key === record.jobId);
      const order = had?.order ?? all.reduce((n, r) => Math.max(n, r.order), 0) + 1;
      write('records', record.jobId, { order, revision: (had?.revision ?? 0) + 1, record });
    },
    async listRecords(serial) {
      // Unchecked records go first, so that a planted one is never taken as the latest job while a checked one exists.
      return records().filter((r) => r.record.serial === serial).sort((a, b) => a.checked - b.checked || a.order - b.order || byTime(a.record, b.record)).map((r) => r.record);
    },
    async saveOriginals(key, blocks) { write('originals', key, blocks); },
    async readOriginals(key) {
      const name = file(key, '.json');
      let missing = null;
      for (const source of sources('originals')) {
        try { return JSON.parse(readFrom(source.folder, name, trustOf(source))); } catch (e) {
          if (e.code !== 'ENOENT') throw e;
          missing ??= e;
        }
      }
      throw missing;
    },
    async deleteOriginals(key) {
      remove('originals', file(key, '.json'), (folder, name) => { folder.unlink(name); folder.sync(); });
    },
    // Refused when the user could not find the file after a restart: nothing has been sent for this password yet.
    async savePassword(entry, secret) {
      const folder = folders().passwords;
      if (movedAway()) throw Object.assign(new Error(movedText(choose().root)), { code: 'EFOLDERMOVED' });
      // order, not the clock, lists the passwords oldest first.
      let order = 1;
      for (const source of sources('passwords')) {
        for (const jobId of keys(source.folder, PASSWORD_SUFFIX)) {
          try {
            const p = readPassword(source, jobId);
            p.secret.wipe();
            order = Math.max(order, (p.order ?? 0) + 1);
          } catch { /* named by findPasswords */ }
        }
      }
      passwords.createPasswordFile(folder, file(entry.jobId, PASSWORD_SUFFIX), { ...entry, order }, secret);
    },
    // A file that cannot be read or is refused is named by its job, and left where it is.
    async findPasswords(serial) {
      const out = [], seen = new Set(), unchecked = new Set();
      for (const source of sources('passwords')) {
        for (const jobId of keys(source.folder, PASSWORD_SUFFIX)) {
          if (seen.has(jobId)) continue;
          seen.add(jobId);
          let p;
          try { p = readPassword(source, jobId); } catch { out.push({ jobId, unreadable: true }); continue; }
          if (!source.keeps) warn(notCheckedText(source.root));
          if (!source.keeps) unchecked.add(p);
          if (p.serial === serial) out.push(p);
          else p.secret.wipe();
        }
      }
      return out.sort((a, b) => unchecked.has(b) - unchecked.has(a) || (a.order ?? 0) - (b.order ?? 0) || byTime(a, b));
    },
    async deletePassword(jobId) {
      remove('passwords', file(jobId, PASSWORD_SUFFIX), (folder, name) => passwords.deletePasswordFile(folder, name));
    },
  };
}
