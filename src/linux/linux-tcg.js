// Linux transport for TCG sessions (nvme-cli security-send / security-recv, protocol 01h, SPSP =
// ComID) and the TCG Revert erase on Linux. Not run on a real drive (experimental.js). nvme runs through
// `sudo -n /usr/sbin/nvme` when node is not root (a sudo policy that allows nvme only), like
// erase-exec.js. A Revert of the Admin SP wipes the whole drive (every namespace) and resets all
// TCG settings (Opal 2.30 5.1.2.2), so it goes through the same controller-wide gate as Sanitize
// (erase-exec.js controllerScopeBlockers): node itself must be root, CMIC bit 1 refuses,
// every active namespace must be in the inventory and unused, and namespaces that exist but are not
// Attached refuse.
// The PSID (or an Opal password, tcg-manage.mjs) goes only into the StartSession bytes, which are
// piped to nvme-cli's stdin (nvme-cli 2.0 and later read the payload from stdin when --file is not
// given and fail on a short read: sec_send, read in 2.0, 2.1, 2.8, 2.16, 3.0, 3.1, 3.2 and 3.3). nvme-cli 1.x cannot
// (1.16 opens --file "" first and fails), and it takes the payload length from the file's size, so a pipe would send zeros. There the
// bytes go to a private file in /dev/shm (checked to be tmpfs; mode 0600, new file only, deleted at once). tmpfs
// pages can be swapped to a swap device, and a process killed before the delete leaves the file until the next boot.
// Never printed or logged.
//
// The Revert run (tcgEraseLinux with execute), in this order:
//   1. Level 0 Discovery Locking feature byte 0 from inspect, kept raw (lockingBefore). Refused
//      before anything is written unless it says Locking is enabled, when nvme-cli is below 2.0 or its
//      version is unreadable, or when inspect's root exclusive-open probe found a namespace busy.
//   2. Read the 3 marker blocks and save them to data/tcg-secure/<job>.markers.json (a folder only root can open,
//      held open for the run; new file, 0600, fsync) before anything is written.
//   3. Write a marker carrying this job's id to each, flush, read them back. nvme-cli 2.x opens the
//      namespace with O_EXCL for a write (submit_io, open_exclusive) and not for a read, so the writes
//      must come before the hold below and after it is released; reads may run inside it.
//   4. Hold O_EXCL on every namespace of the controller (EBUSY if anything uses one).
//   5. Revert. The transport's sends and receives are recorded and classified as on Windows
//      (win-tcg.js classifyRevert): not-sent, rejected, sent, unknown.
//   6. Still inside the hold, reads only: sent -> read back markers, LBA 0/1/last and samples;
//      not-sent or rejected -> markers intact and Locking byte unchanged; unknown -> read-only record.
//      Rejected and shown unchanged: then EndSession in the Revert's session (security-send
//      goes to the controller node, so the hold does not block it).
//   7. Release the hold.
//   8. not-sent, or rejected with the drive shown unchanged: write the saved blocks back and read them
//      back. Unknown never writes. A failure before the Revert restores the blocks it wrote.
// Result fields match runWindowsTcgRevert (commandState, markersWritten, markersRestored, savedBlocks,
// lockingBefore, lockingAfter, tcgStatus, sessionClosedByTPer, verify, ok, result). Linux has no
// offline state: an unknown result says not to mount or write until the drive is read again.

import { CONFIRM_WORD, sameDrive, driveIdentity } from '../erase/erase-confirm.js';
import { writeFile, unlink, mkdtemp, rmdir, statfs } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { APP_ROOT, DATA_ROOT, dataDir, ensureDir } from '../server/app-data.js';
import { holdFolder, plainFile, readFrom, rootOnlyFile } from './linux-held-folder.js';
import { jobPlace, notCheckedText } from './linux-job-place.js';
import { shQuote } from '../drives/identifiers.js';
import path from 'node:path';
import { inspect, nvmeRunner, controllerScopeBlockers, holdExclusive, markerLbas, sampleLbas, readArgs, writeArgs, flushArgs, nvmeCliMajor } from '../erase/erase-exec.js';
import { linuxInUse } from '../erase/target-prep.js';
import { readBackPassed } from '../erase/read-back.js';
import { stripNvmeCliBanner, decodeLevel0 } from '../tcg/tcg.js';
import { tcgRevert, baseComId, FLOWS, PSID_RE } from '../tcg/tcg-erase.js';
import { classifyRevert, recordingTransport } from '../windows/win-tcg.js';
import { withVerify } from '../windows/win-verify.js';
import { discardSavedBlocks } from '../windows/win-manifest.js';
import { jobRecordBlocker } from '../windows/win-restore.js';
import { experimentalNotice } from '../erase/experimental.js';
import { chooseMark } from './linux-at-work.js';
import { nvmeChange } from './linux-recheck.js';
import { pinDevices } from './linux-pin.js';
import { discover } from '../drives/devices.js';
import { toolCommand } from '../server/tool-command.js';

export { nvmeCliMajor };
export const sendArgs = (controller, comId, len, file = null) => ['security-send', controller, '--secp=1', `--spsp=${comId}`, `--tl=${len}`, ...(file ? [`--file=${file}`] : [])];
// nvme-cli reads stdin with one read(): only a payload that fits in one atomic pipe write (PIPE_BUF,
// 4096 bytes; libuv may use a socketpair, where one small write is still read whole in practice) is
// expected to arrive whole. A short read would make nvme-cli send a zero-padded payload, which the TCG
// layer then rejects; it cannot pass as success.
export const STDIN_MAX = 4096;
export const recvArgs = (controller, comId, size = 2048) => ['security-recv', controller, '--secp=1', `--spsp=${comId}`, `--size=${size}`, `--al=${size}`, '-b'];

// Where nvme-cli 1.x payload files go. TMPFS_MAGIC: linux/magic.h.
export const MEMORY_DIR = '/dev/shm';
export const TMPFS_MAGIC = 0x01021994;
export function linuxTcgTransport(controller, nvme, { fsOps = { writeFile, unlink, mkdtemp, rmdir, statfs }, forceFile = false } = {}) {
  if (!/^\/dev\/nvme\d+$/.test(controller || '')) throw new Error('controller not resolved');
  let stdinOk = null; // asked once per transport
  const canPipe = async () => {
    if (forceFile) return false;
    if (stdinOk === null) { try { stdinOk = nvmeCliMajor((await nvme(['version'])).toString('latin1')) >= 2; } catch { stdinOk = false; } }
    return stdinOk;
  };
  return {
    send: async (comId, buf) => {
      if (buf.length <= STDIN_MAX && await canPipe()) { await nvme(sendArgs(controller, comId, buf.length), { input: buf }); return; }
      if (Number((await fsOps.statfs(MEMORY_DIR)).type) !== TMPFS_MAGIC) throw new Error(`${MEMORY_DIR} is not a memory file system, so there is no safe place for the file this TCG command is sent from`);
      const d = await fsOps.mkdtemp(`${MEMORY_DIR}/fe-tcg-`), f = `${d}/send.bin`;
      try { await fsOps.writeFile(f, buf, { mode: 0o600, flag: 'wx' }); await nvme(sendArgs(controller, comId, buf.length, f)); }
      finally { await fsOps.unlink(f).catch(() => {}); await fsOps.rmdir(d).catch(() => {}); }
    },
    recv: async (comId) => stripNvmeCliBanner(await nvme(recvArgs(controller, comId)), 2048),
  };
}

// Locking feature (0002h) byte 0 kept raw: bit 1 LockingEnabled, bit 2 Locked (same shape as the
// Windows helper's lockingBefore). raw null when the feature is missing.
export function lockingFrom(discovery) {
  const f = (discovery?.features ?? []).find((x) => x.code === '0x0002');
  const raw = typeof f?.rawHex === 'string' && /^[0-9a-f]{2}/i.test(f.rawHex) ? parseInt(f.rawHex.slice(0, 2), 16) : null;
  return raw == null ? { raw: null, lockingEnabled: null, locked: null } : { raw, lockingEnabled: (raw & 2) !== 0, locked: (raw & 4) !== 0 };
}
// Level 0 Discovery (protocol 01h, ComID 0001h), reads only.
export async function readLocking(controller, nvme) {
  const d = decodeLevel0(stripNvmeCliBanner(await nvme(['security-recv', controller, '--secp=1', '--spsp=1', '--size=2048', '--al=2048', '-b']), 2048));
  if (d.error) throw new Error(`Level 0 Discovery: ${d.error}`);
  return lockingFrom(d);
}

// Marker block for this run: the job id makes it distinct from any earlier run's markers.
export function tcgMarker(jobId, lba, size) {
  const unit = Buffer.from(`FLASH-ERASER-MARKER ${jobId} ${lba} `, 'ascii'), b = Buffer.alloc(size);
  for (let o = 0; o < size; o += unit.length) unit.copy(b, o, 0, Math.min(unit.length, size - o));
  return b;
}
const JOB_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const firstLine = (e) => String(e?.stderr || e?.message || e).trim().split('\n')[0];
const norm = (s) => String(s ?? '').replace(/[\s._-]/g, '').toUpperCase();

// Block I/O on the namespace through nvme-cli. A short read is an error, never a padded block.
function blockIo(st, nvme) {
  const size = st.format.lbaBytes;
  const read = async (lba) => {
    const raw = await nvme(readArgs(st, lba));
    if (!Buffer.isBuffer(raw) || raw.length < size) throw new Error(`short read at LBA ${lba} (${raw?.length ?? 0} of ${size} bytes)`);
    return Buffer.from(raw.subarray(0, size)); // nvme-cli prints a status line after the data
  };
  const write = (lba, data) => nvme(writeArgs(st, lba), { input: data }); // on stdin, never through a file
  return { read, write, flush: () => nvme(flushArgs(st)) };
}

// Reads only. GPT header "EFI PART" at LBA 1 or the last LBA, MBR 55AA at LBA 0.
async function readBackCheck(io, jobId, markers, total) {
  const v = { passed: false, markersLeft: 0, signatures: [], samplesOff: 0, samples: 0, expect: 'any', readErrors: [] };
  const tag = Buffer.from(`FLASH-ERASER-MARKER ${jobId} `, 'ascii');
  const planned = sampleLbas(total);
  for (const lba of planned) {
    let data; try { data = await io.read(lba); } catch (e) { v.readErrors.push(`LBA ${lba}: ${firstLine(e)}`); continue; }
    v.samples++;
    if (markers.includes(lba)) { if (data.equals(tcgMarker(jobId, lba, data.length))) v.markersLeft++; }
    else if (data.includes(tag)) v.samplesOff++;
    if ((lba === 1 || lba === total - 1) && data.subarray(0, 8).toString('latin1') === 'EFI PART') v.signatures.push(`GPT header at LBA ${lba}`);
    if (lba === 0 && data.length >= 512 && data[510] === 0x55 && data[511] === 0xaa) v.signatures.push('MBR signature at LBA 0');
  }
  if (v.readErrors.length) v.error = `read errors: ${v.readErrors.join('; ')}`;
  else if (!v.samples || !markers.every((lba) => planned.includes(lba))) v.error = 'not checked: no block, or not every test block, was read';
  v.passed = readBackPassed(v, planned.length);
  return v;
}

// Reads only: every marker reads back as written and the Locking byte equals the one read before.
async function verifyUnchanged(io, st, nvme, jobId, markers, lockingBefore) {
  const reasons = [], blocks = [];
  for (const lba of markers) {
    let intact = false; try { intact = (await io.read(lba)).equals(tcgMarker(jobId, lba, st.format.lbaBytes)); } catch (e) { reasons.push(`marker at LBA ${lba} not readable (${firstLine(e)})`); }
    blocks.push({ lba, intact }); if (!intact && !reasons.some((r) => r.includes(`LBA ${lba} `))) reasons.push(`marker at LBA ${lba} no longer reads back as written`);
  }
  let lockingAfter = null;
  try { lockingAfter = await readLocking(st.controller, nvme); } catch (e) { reasons.push(`Level 0 Discovery not read after the attempt (${firstLine(e)})`); }
  if (lockingAfter && (lockingBefore?.raw == null || lockingAfter.raw !== lockingBefore.raw)) reasons.push(`Locking feature byte changed (${lockingBefore?.raw ?? 'unread'} -> ${lockingAfter.raw ?? 'missing'})`);
  return { unchanged: reasons.length === 0, reasons, blocks, lockingAfter };
}

// Writes the saved originals back (only the blocks given), flushes, reads each back. Per block: whether
// the write returned success and whether it reads back as saved.
// changedNow: why the drive under this name must no longer be written, or null. Asked before the first write.
async function restoreBlocks(io, originals, lbas, changedNow) {
  const errors = [], blocks = lbas.map((lba) => ({ lba, written: false, readBack: false }));
  const changed = await changedNow();
  if (changed) return { ok: false, error: changed, written: 0, blocks };
  for (const b of blocks) { try { await io.write(b.lba, originals.get(b.lba)); b.written = true; } catch (e) { errors.push(`write LBA ${b.lba}: ${firstLine(e)}`); } }
  try { await io.flush(); } catch (e) { errors.push(`flush: ${firstLine(e)}`); }
  for (const b of blocks) { try { b.readBack = (await io.read(b.lba)).equals(originals.get(b.lba)); if (!b.readBack) errors.push(`LBA ${b.lba} does not read back as saved`); } catch (e) { errors.push(`read LBA ${b.lba}: ${firstLine(e)}`); } }
  const written = blocks.filter((b) => b.written).length;
  return errors.length ? { ok: false, error: errors.join('; '), written, blocks } : { ok: true, error: null, written, blocks };
}

// The saved blocks are the drive's data and can be written back to it: they are kept in a folder only root can open,
// checked once and held open (linux-held-folder.js). Files of earlier runs in data/jobs are still used. Either way a
// file is believed only when root alone controls it. deps.savedDir, holdSaved, holdJobs, folderOptions and trustSaved
// are for tests.
export const TCG_SAVED_DIR = path.join(DATA_ROOT, 'tcg-secure');
export const tcgSavedPath = (jobId, dir = TCG_SAVED_DIR) => path.join(dir, `${jobId}.markers.json`);
const savedDirOf = (deps) => deps.place.dir;
// The file a run started now would save its blocks to.
export const tcgSavedPathHere = (jobId) => tcgSavedPath(jobId, placeOf({}).dir);
// Where this call keeps and looks for saved blocks (linux-job-place.js); deps.savedDir is for tests.
function placeOf(deps) {
  if (deps.savedDir) return { dir: deps.savedDir, others: [], appKeeps: true, notice: null };
  const p = jobPlace(deps.placeOptions);
  const inBase = (base) => path.join(base, 'tcg-secure');
  return { dir: inBase(p.base), top: p.top, appKeeps: p.appKeeps, appForeign: p.appForeign, notice: p.notice, others: p.others.map((o) => ({ dir: inBase(o.base), top: o.top, keeps: o.keeps })) };
}
// The mark of this job on every namespace the Revert or the restore reaches.
const markOf = (deps, st) => chooseMark('tcg', deps)([st.device, ...(st.peers ?? [])].map((d) => ({ path: d.path, serial: st.id?.serial })));
const withPlace = (options) => ({ ...options, deps: { ...options.deps, place: placeOf(options.deps ?? {}) } });
// keeps false: a file system without owners, where a plain file is accepted and warn() is told.
const trustSaved = (deps, keeps, dir, warn) => (deps.trustSaved !== undefined ? deps.trustSaved : keeps ? (st) => rootOnlyFile(st) : (st) => { plainFile(st); warn?.(notCheckedText(dir)); });
// Only for a plain file whose owner or mode is wrong; never for a link or anything else. The folder may be another
// account's, which can swap any name in it at any time, so the copy to be checked is made and kept in a folder of
// root's own, without following a link, and moved back from there.
const CHECK_DIR = '/root/flash-eraser-check';
const OWN_FILE = (file, e, target) => {
  if (e?.code !== 'ENOTROOTONLY') return '';
  const copy = `${CHECK_DIR}/${path.basename(file)}`;
  const make = `umask 077 && mkdir -p ${CHECK_DIR} && dd if=${shQuote(file)} iflag=nofollow of=${shQuote(copy)} conv=excl`;
  return ` Nothing in this file shows who wrote it, and looking at it cannot tell either. Restoring it would write the three blocks it holds to ${target}. It can be trusted only if nobody but you and root could write to ${path.dirname(file)} since the job; only you can know that. If it is so and you decide to use it, give it to root: sudo sh -c ${shQuote(make)} && sudo mv -T ${shQuote(copy)} ${shQuote(file)}. If not, do not use it.`;
};
// Where a restore on this drive writes.
const restoreTarget = (st) => {
  let lbas = null; try { lbas = markerLbas(Number(st.ns?.sizeBlocks ?? st.ns?.nsze)); } catch { /* size not reported */ }
  return `${lbas ? `LBA ${lbas.join(', ')} of ` : ''}${st.device.path}`;
};

// open collects what has to be closed when the call ends. Returns null for a folder that is not there.
function savedFolder(deps, open, create, { dir, top, keeps = true } = deps.place) {
  if (create && dir === TCG_SAVED_DIR) ensureDir(DATA_ROOT, APP_ROOT);
  try {
    const folder = deps.holdSaved ? deps.holdSaved(dir, { create }) : holdFolder(dir, { ...(top ? { top } : {}), ...deps.folderOptions, create, rootOnly: keeps });
    open.push(folder);
    return folder;
  } catch (e) {
    if (!create && e.code === 'ENOENT') return null;
    throw e;
  }
}

// Every saved-blocks file: those of this run's root-only folder first, then those of the other places and of
// data/jobs with other names. problems receives a folder that is refused.
function savedFiles(deps, open, problems) {
  const out = [], jobsDir = deps.jobsDir ?? dataDir('jobs');
  const add = (dir, folder, keeps) => {
    let names = [];
    try { names = folder.list(); } catch (e) { if (e.code !== 'ENOENT') problems.push(`${dir} could not be listed (${firstLine(e)})`); }
    for (const name of names) if (!out.some((f) => f.name === name)) out.push({ dir, name, folder, keeps });
  };
  for (const source of [deps.place, ...deps.place.others]) {
    try { const folder = savedFolder(deps, open, false, source); if (folder) add(source.dir, folder, source.keeps ?? true); }
    catch (e) { problems.push(firstLine(e)); }
  }
  // data/jobs can belong to another account: it is opened once and everything goes through that descriptor, so a folder
  // put in its place meanwhile is neither read nor deleted in.
  // Not read at all where another account's mount stands there.
  if (!deps.place.appForeign) try {
    const folder = deps.holdJobs ? deps.holdJobs(jobsDir) : holdFolder(jobsDir, { ...deps.folderOptions, rootOnly: false });
    open.push(folder);
    add(jobsDir, folder, deps.place.appKeeps);
  } catch (e) { if (e.code !== 'ENOENT') problems.push(firstLine(e)); }
  return out;
}

// New file only: never over or through what is there.
function saveNew(folder, name, record) {
  const { fs } = folder;
  const fd = folder.open(name, 'wx', 0o600);
  let done = false;
  try {
    try { fs.writeFileSync(fd, JSON.stringify(record)); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    folder.sync();
    done = true;
  } finally { if (!done) folder.unlink(name); }
}

const closeAll = async (open) => { for (const held of open) await held.close?.(); };
// A read handle on every namespace, kept until the run ends (linux-pin.js), and the drive read again against it.
async function pinned(st, nvme, deps, open) {
  const pin = await pinDevices([st.device, ...(st.peers ?? [])].map((d) => d.path), { openFile: deps.openFile });
  open.push({ close: () => pin.release() });
  return () => nvmeChange(st, nvme, { discoverDevices: deps.discover ?? discover, link: deps.link, pin });
}

const PSID_HINT = ' If the PSID was mistyped, check the label; drives limit PSID tries until a power cycle.';
export function revertTextLinux(r) {
  const err = r.error ?? 'refused';
  const where = `at LBA ${(r.markers ?? []).join(', ') || '?'}`;
  const notRestored = `Three test blocks (${where}) were overwritten and could NOT be restored${r.restoreError ? ` (${r.restoreError})` : ''}. Saved originals: ${r.savedBlocks ?? 'unavailable'}.`;
  const status = `${toolCommand('tcg-erase.mjs', { root: true })} --serial ${shQuote(r.serial)} --status`;
  const thenRestore = r.jobId && r.savedBlocks ? `, then --restore-markers ${r.jobId} if it shows nothing changed (saved originals: ${r.savedBlocks})` : '';
  if (r.commandState === 'sent') return 'Revert completed (status SUCCESS)';
  if (r.commandState === 'unknown') return `Revert state UNKNOWN: ${err}. The drive may or may not have removed its data. Nothing more was written. Do not mount or write to ${r.device} until its state is read: ${status}${thenRestore}.`;
  if (r.commandState === 'refused') return `The drive refused the Revert (${r.tcgStatusName ?? err}) and the test blocks still read back unchanged; ${r.markersRestored ? 'they were written back and read back.' : `but writing them back failed. ${notRestored}`}`;
  // One try-limit hint (as win-tcg.js revertText): only when the StartSession error does not carry one.
  const hint = r.psidRefused && !/power cycle/i.test(err) ? PSID_HINT : '';
  if (r.markersWritten === false) return `Revert not sent (${err}). Nothing was written to the drive.${hint}`;
  if (r.markersRestored) return `Revert not sent (${err}). Three test blocks (${where}) were written before the attempt and have been written back and read back; the drive holds its original data.${hint}`;
  return `Revert not sent (${err}). ${notRestored} Read the drive before using it: ${status}${thenRestore}.${hint}`;
}

export const TCG_STEPS = (flow) => [
  'Re-read the drive by serial: Identify, namespaces (active, and allocated when namespaces can exist unattached), in-use checks on every namespace of the controller',
  'Keep the Level 0 Discovery Locking feature byte read now (lockingBefore)',
  'Read the 3 marker blocks and save them to data/tcg-secure/<job>.markers.json (root only)',
  'Write a marker carrying the job id to each, flush, read them back (before the hold: nvme write opens the namespace exclusively)',
  'Hold an exclusive open (O_EXCL) on every namespace of the controller',
  flow === 'psid' ? 'StartSession(Admin SP, PSID)' : 'read MSID, StartSession(Admin SP, SID with MSID)',
  'Revert(Admin SP)',
  'Inside the hold, reads only: completed -> markers, partition signatures and samples; not sent or refused -> markers intact and Locking byte unchanged',
  'Refused and shown unchanged: end the Revert session (EndSession)',
  'Release the hold',
  'Not sent, or refused with nothing changed: write the 3 saved blocks back and read them back. State unknown: nothing is written',
];

export async function tcgEraseLinux(serial, request = {}) {
  const open = [], options = withPlace(request);
  try {
    const r = await eraseRun(serial, options, open);
    if (!r.savedBlocks || !open.some((folder) => folder.atRealPath?.() === false)) return r;
    const note = `The saved blocks are not at ${r.savedBlocks}: that folder was replaced while the job ran. They are in the folder that stood there when the job started. Look for it under another name or place, and keep it.`;
    return { ...r, savedBlocksNote: [r.savedBlocksNote, note].filter(Boolean).join(' '), ...(r.result ? { result: `${r.result} ${note}` } : {}) };
  } finally { await closeAll(open); }
}

async function eraseRun(serial, { flow, psid = null, execute = false, expected = null, deps = {} } = {}, open) {
  if (!FLOWS.includes(flow)) throw new RangeError('flow: psid | msid');
  const root = deps.root ?? process.getuid?.() === 0;
  const nvme = deps.nvme ?? nvmeRunner({ root });
  const st = await (deps.inspect ?? inspect)(serial, { nvme, root, discoverDevices: deps.discover, link: deps.link, openFile: deps.openFile });
  const methodId = flow === 'psid' ? 'tcg-psid-revert' : 'tcg-revert-msid';
  const m = st.plan.methods.find((x) => x.method === methodId);
  const blockers = [...(m?.blockers ?? [`unknown method ${methodId}`])];
  if (m && m.deviceSupport !== true && !blockers.length) blockers.push(`TCG support not established${m.supportUnknown ? `: not known: ${m.supportUnknown}` : ''}`);
  blockers.push(...controllerScopeBlockers(st, { root, what: 'TCG Revert' }));
  for (const b of linuxInUse(st.device).blockers) blockers.push(`${st.device.path}: ${b}`);
  if (st.identity?.result !== 'match') blockers.push(`Identify data not tied to the inventory entry (${st.identity?.result ?? 'not read'})`);
  if (!Number.isInteger(st.format?.lbaBytes) || st.format.lbaBytes < 512) blockers.push('current LBA format not found in Identify Namespace');
  if (st.format?.metadataBytes) blockers.push('namespace uses metadata; the test blocks handle plain formats only');
  if (Array.isArray(st.activeNamespaces) && !st.activeNamespaces.includes(st.namespaceId)) blockers.push(`namespace ${st.namespaceId} is not in the controller's active namespace list`);
  const total = Number(st.ns?.sizeBlocks ?? st.ns?.nsze);
  let markers = null; try { markers = markerLbas(total); } catch { blockers.push('namespace size not reported or too small for the test blocks'); }
  const holdPaths = (st.peers ?? []).map((p) => p.path);
  if (!holdPaths.includes(st.device.path)) blockers.push(`${st.device.path} is not among the namespaces found on the controller; the exclusive hold would not cover it`);
  const lockingBefore = lockingFrom(st.tcg?.discovery);
  if (lockingBefore.raw == null) blockers.push('Level 0 Discovery Locking feature not read; whether the Revert changed anything could not be checked');
  // C2, enforced where the Revert is sent: this run's own Discovery read must say Locking is enabled
  // (Opal 2.30 5.1.2.2; tcg-erase.js tcgEraseSupport). Refused before the test blocks are written.
  else if (lockingBefore.lockingEnabled !== true) blockers.push(`Locking is not enabled (Locking feature byte 0x${lockingBefore.raw.toString(16).padStart(2, '0')}); a Revert removes no user data on this drive`);
  // The test-block writes rely on nvme-cli 2.x opening the namespace exclusively (1.x does not),
  // so a held namespace refuses the write instead of taking it.
  const cli = st.nvmeCli;
  if (!Number.isInteger(cli?.major)) blockers.push(`nvme-cli version not read${cli?.error ? ` (${cli.error})` : ''}; the test-block writes rely on nvme-cli 2.0 or later opening the namespace exclusively.`);
  else if (cli.major < 2) blockers.push(`nvme-cli ${cli.version ?? cli.major} does not open the namespace exclusively for writes (added in 2.0); the test blocks could be written to a namespace in use. Update nvme-cli.`);
  // The root exclusive-open probe in inspect(): a busy namespace refuses before the test blocks (the
  // hold below covers a namespace taken after the probe).
  if (st.exclusive?.exclusive === false) blockers.push(`Exclusive open refused: ${st.exclusive.reason}.`);
  const comId = baseComId(st.tcg?.discovery);
  const preview = { device: st.device.path, controller: st.controller, firmware: st.id.firmware?.trim() ?? null, model: st.id.model.trim(), serial: st.id.serial.trim(), method: methodId, assurance: m?.assurance ?? null, comId,
    tcg: { state: st.tcg?.state, ssc: st.tcg?.discovery?.ssc ?? null }, blockers: [...new Set(blockers)], warnings: m?.warnings ?? [], confirmWith: CONFIRM_WORD,
    holdExclusive: holdPaths, markers, lockingBefore, steps: TCG_STEPS(flow) };
  if (deps.place.notice) preview.warnings = [...(preview.warnings ?? []), deps.place.notice];
  if (preview.blockers.length) return { ...preview, sent: false, commandState: 'not-sent', markersWritten: false, markersRestored: false, refused: preview.blockers };
  if (!execute) return { ...preview, dryRun: true };
  const mark = markOf(deps, st);
  open.push({ close: () => mark.release() });
  if (mark.warning) preview.warnings = [...(preview.warnings ?? []), mark.warning];
  { const why = sameDrive(expected, driveIdentity(st.device, st.id.serial)); if (why) throw new Error(why); }
  // Checked here, not first inside the hold: a PSID that cannot be valid must not cost any write.
  if (flow === 'psid' && !(typeof psid === 'string' && PSID_RE.test(psid))) throw new Error('PSID required: 8 to 64 printable characters as printed on the drive label');

  const jobId = deps.jobId ?? randomUUID();
  if (!JOB_RE.test(jobId)) throw new RangeError('job id');
  const savedBlocks = tcgSavedPath(jobId, savedDirOf(deps));
  const io = blockIo(st, nvme);
  const base = { ...preview, dryRun: false, jobId, savedBlocks, sent: false, commandState: 'not-sent', markersWritten: false, markersRestored: false, ok: false };
  const { notice } = deps.place;
  const changedNow = await pinned(st, nvme, deps, open);
  const done = (r) => ({ ...r, result: [revertTextLinux(r), notice ? `Saved blocks: ${savedDirOf(deps)}.` : null].filter(Boolean).join(' ') });

  // Said before the first write: where the saved blocks will be, when that is not the app's own folder.
  if (notice) deps.notice?.(notice);
  // 2. Originals first: nothing is written until they are on disk.
  const originals = new Map();
  const savedName = path.basename(savedBlocks);
  let saved = null;
  try {
    for (const lba of markers) originals.set(lba, await io.read(lba));
    saved = savedFolder(deps, open, true);
    saveNew(saved, savedName, { platform: 'linux', jobId, nonce: jobId, method: methodId, device: st.device.path, controller: st.controller, namespace: st.namespaceId,
      model: preview.model, serial: preview.serial, lbaBytes: st.format.lbaBytes, totalBlocks: total, createdAt: new Date().toISOString(), lockingBefore,
      blocks: markers.map((lba) => ({ lba, data: originals.get(lba).toString('base64') })) });
  } catch (e) {
    return done({ ...base, savedBlocks: null, error: `saving the original blocks failed (${firstLine(e)})` });
  }
  // 3. Seed, on the drive read again. markersWritten is set before the first write; a failure restores the attempted blocks.
  const moved = await changedNow();
  if (moved) {
    try { saved.unlink(savedName); saved.sync(); } catch { return done({ ...base, error: moved, refused: [moved] }); }
    return done({ ...base, savedBlocks: null, error: moved, refused: [moved] });
  }
  const attempted = [];
  try {
    for (const lba of markers) { attempted.push(lba); await io.write(lba, tcgMarker(jobId, lba, st.format.lbaBytes)); }
    await io.flush();
    for (const lba of markers) if (!(await io.read(lba)).equals(tcgMarker(jobId, lba, st.format.lbaBytes))) throw new Error(`marker read-back failed at LBA ${lba}`);
  } catch (e) {
    const rs = await restoreBlocks(io, originals, attempted, changedNow);
    return done({ ...base, markersWritten: true, markersRestored: rs.ok, restoreError: rs.error, error: `writing the test blocks failed (${firstLine(e)})` });
  }
  // 4. Hold every namespace. Refused: nothing was sent; put the blocks back.
  const hold = await holdExclusive(holdPaths, { openFile: deps.openFile });
  if (!hold.ok) {
    const rs = await restoreBlocks(io, originals, markers, changedNow);
    return done({ ...base, markersWritten: true, markersRestored: rs.ok, restoreError: rs.error, error: `exclusive open of ${hold.path} failed: ${hold.reason}`, refused: [`exclusive open of ${hold.path} failed: ${hold.reason}`] });
  }
  // The drive read again inside the hold, right before the Revert.
  const gone = await changedNow();
  if (gone) {
    await hold.release();
    const rs = await restoreBlocks(io, originals, markers, changedNow);
    return done({ ...base, markersWritten: true, markersRestored: rs.ok, restoreError: rs.error, heldExclusive: hold.paths, error: gone, refused: [gone] });
  }
  // 5-7. Revert and the reads that judge it, inside the hold.
  const events = [];
  let flowError = null, flowResult = null, c, verify = null, readBack = null, nothingChanged = null, lockingAfter = null, sessionEnd = {};
  try {
    try {
      const t = (deps.transport ?? linuxTcgTransport)(st.controller, nvme);
      // endSessionOnRefusal: see the EndSession step below; classifyRevert pins the Revert frame.
      flowResult = await tcgRevert({ transport: recordingTransport(t, events), comId, flow, psid, endSessionOnRefusal: true });
    } catch (e) { flowError = e; }
    try { c = classifyRevert({ flowError, events }); }
    catch (e) { c = (flowError ? flowError.revertSent === true : true) ? { state: 'unknown', cause: `the Revert answer could not be classified (${firstLine(e)})` } : { state: 'not-sent', cause: flowError.message }; }
    if (c.state === 'sent') {
      verify = await readBackCheck(io, jobId, markers, total).catch((e) => ({ passed: false, error: firstLine(e), markersLeft: 0, signatures: [], samplesOff: 0, samples: 0, expect: 'any' }));
      lockingAfter = await readLocking(st.controller, nvme).catch(() => null);
    } else if (c.state === 'not-sent' || c.state === 'rejected') {
      nothingChanged = await verifyUnchanged(io, st, nvme, jobId, markers, lockingBefore);
      lockingAfter = nothingChanged.lockingAfter;
      // Refused and shown unchanged: end the Revert's session after that read-only check, still inside
      // the hold and before the restore writes (tcg-erase.js tcgRevert comment). Never throws; recorded
      // only. Not sent when the drive could not be shown unchanged (state unknown: nothing more is sent).
      if (c.state === 'rejected' && nothingChanged.unchanged && typeof flowError?.endSession === 'function') {
        const se = await flowError.endSession().catch((e) => ({ sent: false, error: firstLine(e) }));
        sessionEnd = { sessionEnded: se.sent === true, sessionEndError: se.error ?? null };
      }
    } else {
      readBack = await readBackCheck(io, jobId, markers, total).catch((e) => ({ passed: false, error: firstLine(e) }));
      lockingAfter = await readLocking(st.controller, nvme).catch(() => null);
    }
  } catch (e) {
    // Anything unexpected once the hold is taken: the Revert may have gone out, so nothing is written.
    c = { state: 'unknown', cause: `stopped after the hold was taken (${firstLine(e)})` };
  } finally { await hold.release(); }

  const common = { ...base, markersWritten: true, heldExclusive: hold.paths, steps: flowResult?.steps ?? [], lockingAfter, tcgStatus: c.tcgStatus ?? null, tcgStatusName: c.tcgStatusName ?? null, sessionClosedByTPer: c.closed === true };
  const psidRefused = flow === 'psid' && c.state === 'not-sent' && /StartSession refused|NOT_AUTHORIZED/.test(String(c.cause));
  // Deleted through the held folder, so that it is this run's file that goes.
  const remove = (file) => { try { saved.unlink(path.basename(file)); saved.sync(); } catch (e) { if (e.code !== 'ENOENT') throw e; } };
  const discard = deps.discard ?? ((r) => discardSavedBlocks(r, null, { rm: remove }));
  if (c.state === 'sent') return done(discard(withVerify({ ...common, sent: true, commandState: 'sent', ok: true, verify })));
  if (c.state === 'not-sent' || c.state === 'rejected') {
    const error = c.state === 'rejected' ? `the drive refused the Revert (${c.tcgStatusName})` : c.cause;
    const why = nothingChanged.reasons.join('; ') || 'no reason recorded';
    if (nothingChanged.unchanged) {
      const rs = await restoreBlocks(io, originals, markers, changedNow);
      return done({ ...common, commandState: c.state === 'rejected' ? 'refused' : 'not-sent', markersRestored: rs.ok, restoreError: rs.error, nothingChanged, error, psidRefused, ...sessionEnd });
    }
    if (c.state === 'rejected') return done({ ...common, sent: null, commandState: 'unknown', nothingChanged, error: `${error}, but the drive could not be shown unchanged (${why})` });
    return done({ ...common, nothingChanged, restoreError: `the drive could not be shown unchanged (${why}), so nothing was written back`, error, psidRefused });
  }
  return done({ ...common, sent: null, commandState: 'unknown', readBack, error: c.cause });
}

// The guided job (erase-jobs.js; the server runs as root): the run above under the job's id, so the saved blocks,
// --status and --restore-markers all name the same job, with live stages from what actually went to the drive. The
// result has the fields the job runner and certificate.js read. Never throws.
export async function runLinuxTcgRevert(serial, { flow, psid = null, expected = null, jobId = null, onLive = null, deps = {} } = {}) {
  const root = deps.root ?? process.getuid?.() === 0, inner = deps.nvme ?? nvmeRunner({ root });
  const live = (stage) => { try { onLive?.({ stage, at: new Date().toISOString(), data: null }); } catch { /* the view must not affect the erase */ } };
  let wrote = false, sending = false, reading = false, last = null;
  const stage = (id) => { if (last !== id) { last = id; live(id); } };
  const nvme = async (args, options) => {
    if (args[0] === 'write') { wrote = true; stage(reading ? 'restore' : 'mark'); }
    if (args[0] === 'security-send') { sending = true; if (!reading) stage('erase'); }
    if (args[0] === 'read' && sending) { reading = true; if (last !== 'restore') stage('verify'); }
    return inner(args, options);
  };
  // A transport given by the caller (tests) is watched the same way.
  const given = deps.transport;
  const transport = given ? (...a) => { const t = given(...a); return { send: async (c, d) => { sending = true; if (!reading) stage('erase'); return t.send(c, d); }, recv: (c) => t.recv(c) }; } : undefined;
  const method = flow === 'psid' ? 'tcg-psid-revert' : 'tcg-revert-msid';
  stage('check');
  const notice = (text) => { try { onLive?.({ stage: 'check', at: new Date().toISOString(), data: { notice: text } }); } catch { /* the view must not affect the erase */ } };
  let r;
  try { r = await tcgEraseLinux(serial, { flow, psid, execute: true, expected, deps: { notice, ...deps, root, nvme, ...(transport ? { transport } : {}), ...(jobId ? { jobId } : {}) } }); }
  catch (e) {
    const why = firstLine(e);
    const state = sending ? 'unknown' : 'not-sent';
    return { method, ok: false, sent: sending ? null : false, commandState: state, markersWritten: wrote, markersRestored: false, error: why,
      result: sending ? `Revert state UNKNOWN: ${why}. Read the drive before any other step.` : `Revert not sent (${why}).${wrote ? ' Test blocks were written; see the saved blocks of this job.' : ' Nothing was written to the drive.'}` };
  }
  const command = `TCG Revert of the Admin SP through nvme security-send/security-recv on ${r.controller}, protocol 01h, ComID ${r.comId}`;
  const out = { ...r, method, command, identifySerial: r.serial, ok: r.ok === true };
  if (!r.refused || r.result) return out;
  const why = r.refused.join(' ');
  return { ...out, error: why, result: `Revert not sent (${why}). Nothing was written to the drive.` };
}

// Read only: for every saved Linux TCG job of this serial, what the marker blocks and the Locking byte
// read now. Writes nothing and sends no TCG method.
export async function tcgStatusLinux(serial, request = {}) {
  const { deps } = withPlace(request);
  const root = deps.root ?? process.getuid?.() === 0;
  const nvme = deps.nvme ?? nvmeRunner({ root });
  const st = await (deps.inspect ?? inspect)(serial, { nvme, root, discoverDevices: deps.discover, link: deps.link });
  const io = blockIo(st, nvme);
  let lockingNow = null, lockingError = null;
  try { lockingNow = await readLocking(st.controller, nvme); } catch (e) { lockingError = firstLine(e); }
  const jobs = [], problems = [], open = [];
  try {
    for (const { dir, name, folder, keeps } of savedFiles(deps, open, problems)) {
      const mm = /^(.{36})\.markers\.json$/.exec(name);
      if (!mm || !JOB_RE.test(mm[1])) continue;
      let j; try { j = JSON.parse(readFrom(folder, name, trustSaved(deps, keeps, dir, (w) => { if (!problems.includes(w)) problems.push(w); }))); }
      catch (e) {
      problems.push(e instanceof SyntaxError ? `${path.join(dir, name)} does not parse and was not used. It can hold data from before the erase.` : `${path.join(dir, name)} was not used (${firstLine(e)}).${OWN_FILE(path.join(dir, name), e, restoreTarget(st))}`);
      continue;
    }
      if (j?.platform !== 'linux' || norm(j.serial) !== norm(st.id.serial) || !Array.isArray(j.blocks) || j.blocks.length !== 3 || j.lbaBytes !== st.format?.lbaBytes) continue;
      let markersIntact = 0, originalsBack = 0; const readErrors = [];
      for (const b of j.blocks) {
        try { const d = await io.read(b.lba); if (d.equals(tcgMarker(mm[1], b.lba, d.length))) markersIntact++; else if (d.equals(Buffer.from(String(b.data), 'base64'))) originalsBack++; }
        catch (e) { readErrors.push(`LBA ${b.lba}: ${firstLine(e)}`); }
      }
      const lockingUnchanged = lockingNow?.raw != null && j.lockingBefore?.raw != null ? lockingNow.raw === j.lockingBefore.raw : null;
      const file = path.join(dir, name), unchanged = !readErrors.length && markersIntact === 3 && lockingUnchanged === true;
      const restoreCommand = unchanged ? restoreCommandFor(st.id.serial.trim(), mm[1]) : null;
      const next = readErrors.length ? `Blocks could not be read (${readErrors.join('; ')}); nothing can be said about this job. Saved originals: ${file}.`
        : originalsBack === 3 ? `The 3 blocks hold the saved originals again; the saved file ${file} is no longer needed.`
        // Every block is either this job's marker or its saved original, Locking unchanged: a restore that
        // stopped part-way. --restore-markers needs all 3 markers, so it refuses this job.
        : originalsBack > 0 && markersIntact + originalsBack === 3 && lockingUnchanged === true ? `A restore stopped part-way: ${originalsBack} of 3 blocks hold the saved originals and ${markersIntact} still hold this job's marker; the Locking byte is unchanged. --restore-markers refuses a part-restored job; the saved file ${file} keeps the originals for recovery by hand.`
        : unchanged ? `All 3 markers still read back as written and the Locking byte is unchanged: no Revert or other erase appears to have acted on the drive since the job. The saved originals (${file}) have not been written back. To put back the 3 blocks (the restore checks this again first): ${restoreCommand}`
        : `Markers intact: ${markersIntact} of 3; Locking byte ${lockingUnchanged === true ? 'unchanged' : lockingUnchanged === false ? 'changed' : 'not compared'}. The drive has changed since the job; the saved blocks in ${file} are pre-erase data, do not write them back.`;
      jobs.push({ jobId: mm[1], path: file, method: j.method ?? null, createdAt: j.createdAt ?? null, lbas: j.blocks.map((b) => b.lba), markersIntact, originalsBack, readErrors, lockingBefore: j.lockingBefore ?? null, lockingUnchanged, restoreCommand, next });
    }
  } finally { closeAll(open); }
  const note = [jobs.length ? 'Saved-blocks files hold user data in clear text.' : 'No saved Linux TCG job for this serial.', ...problems].join(' ');
  return { device: st.device.path, serial: st.id.serial.trim(), lockingNow, lockingError, jobs, note };
}

function restoreCommandFor(serial, jobId) {
  return `${toolCommand('tcg-erase.mjs', { root: true })} --serial ${shQuote(serial)} --restore-markers ${shQuote(jobId)} --execute --confirm ${CONFIRM_WORD}`;
}

// The saved-blocks file is input from disk: every field the restore relies on is checked against the
// drive as read now. The LBAs are recomputed from the namespace size, never taken from the file alone.
const SAVED_FIELDS = new Set(['platform', 'jobId', 'nonce', 'method', 'device', 'controller', 'namespace', 'model', 'serial', 'lbaBytes', 'totalBlocks', 'createdAt', 'lockingBefore', 'blocks']);
function savedRecordBlockers(j, fileId, st, total) {
  const out = [];
  if (!j || typeof j !== 'object') return ['the saved-blocks file holds no record'];
  // Only what saving the blocks writes: a file rewritten from another one (a job record) is not taken for it.
  if (Object.keys(j).some((k) => !SAVED_FIELDS.has(k))) out.push('the file is not a saved-blocks file: it holds other fields');
  if (j.platform !== 'linux') out.push(`the saved-blocks file is not from a Linux run (${j.platform ?? 'no platform'})`);
  if (j.jobId !== fileId || j.nonce !== fileId) out.push('the saved-blocks file does not belong to this job (job id inside differs from its name)');
  if (norm(j.serial) !== norm(st.id.serial)) out.push(`the saved blocks belong to serial ${String(j.serial ?? '').trim() || '(none)'}, not ${st.id.serial.trim()}`);
  if (!String(j.method ?? '').startsWith('tcg-')) out.push(`the saved-blocks file is not a TCG job (method ${j.method ?? 'none'})`);
  if (!Number.isInteger(j.lockingBefore?.raw) || j.lockingBefore.raw < 0 || j.lockingBefore.raw > 255) out.push('the saved-blocks file holds no Locking feature reading, so an unchanged drive cannot be shown');
  if (j.namespace !== st.namespaceId) out.push(`the saved blocks are from namespace ${j.namespace}, this is namespace ${st.namespaceId}`);
  if (j.lbaBytes !== st.format?.lbaBytes) out.push(`block size ${st.format?.lbaBytes} now differs from the recorded ${j.lbaBytes}`);
  if (j.totalBlocks !== total) out.push(`namespace size ${total} blocks now differs from the recorded ${j.totalBlocks}`);
  let want = null; try { want = markerLbas(total); } catch { out.push('namespace size not reported or too small for the test blocks'); }
  if (!Array.isArray(j.blocks) || j.blocks.length !== 3) out.push('the saved-blocks file does not hold 3 blocks');
  else {
    if (want && j.blocks.some((b, i) => b?.lba !== want[i])) out.push(`the saved blocks are not the marker blocks of this namespace (LBA ${want?.join(', ')})`);
    for (const b of j.blocks) {
      const ok = typeof b?.data === 'string' && /^[A-Za-z0-9+/]*={0,2}$/.test(b.data) && Buffer.from(b.data, 'base64').length === st.format?.lbaBytes;
      if (!ok) out.push(`saved block at LBA ${b?.lba} is not ${st.format?.lbaBytes} bytes`);
    }
  }
  return out;
}

export const RESTORE_CHECKS = [
  'Re-read the drive by serial (refused when the serial is reported by more than one drive): Identify, namespaces, in-use checks on every namespace of the controller',
  'Load data/tcg-secure/<job>.markers.json (or data/jobs/, for an earlier run), only if root alone controls it: job id, serial, namespace, block size, namespace size and the 3 marker LBAs must match the drive now',
  'The guided job record (data/jobs/<job>.json), if there is one, must not say running',
  'Hold an exclusive open (O_EXCL) on every namespace of the controller',
  'Inside the hold, reads only: all 3 markers must read back as written and the Level 0 Discovery Locking byte must equal the one saved before the markers',
  'Release the hold (nvme write opens the namespace exclusively itself)',
  'Only then write the 3 saved blocks back, flush, read them back; record <job>.restored.json (readings only) and delete the saved-blocks file',
];

export function restoreTextLinux(r) {
  if (r.ok) return `The 3 saved blocks were written back and read back; record: ${r.recordFile}. The saved-blocks file was deleted.`;
  if (r.markersRestored) return `The 3 saved blocks were written back and read back, but ${r.error}. The saved-blocks file was kept: ${r.file}.`;
  if (r.written > 0) return `Restore FAILED after ${r.written} of 3 blocks were written (${r.error}). The saved-blocks file was kept: ${r.file}. Do not mount or write to ${r.device} until it is read again.`;
  return `Nothing was written: ${r.error ?? (r.refused ?? []).join('; ')}`;
}

// Puts back the 3 blocks a Linux TCG run saved, for a run that ended unknown or could not write them
// back. Preview by default (reads Identify and the file, no block read, no hold); execute needs root and
// the drive it is meant for (expected). Writes only after the nothing-changed check passes now, read inside an
// Exclusive hold on every namespace; the writes follow the release, like the run's own restore.
export async function tcgRestoreLinux(serial, request = {}) {
  const open = [], options = withPlace(request);
  try { return await restoreRun(serial, options, open); } finally { await closeAll(open); }
}

async function restoreRun(serial, { jobId, execute = false, expected = null, deps = {} }, open) {
  if (typeof jobId !== 'string' || !JOB_RE.test(jobId)) throw new RangeError('job id');
  const root = deps.root ?? process.getuid?.() === 0;
  const nvme = deps.nvme ?? nvmeRunner({ root });
  // inspect() finds the drive by serial and throws when more than one drive reports it (findBySerial).
  const st = await (deps.inspect ?? inspect)(serial, { nvme, root, discoverDevices: deps.discover, link: deps.link, openFile: deps.openFile });
  const dir = deps.jobsDir ?? dataDir('jobs');
  const blockers = [];
  if (!root) blockers.push('the restore needs this tool itself running as root: it holds an exclusive open on every namespace while it checks the drive (start it with sudo)');
  if (st.id?.cmic & 2) blockers.push('controller reports more than one controller in its subsystem (CMIC bit 1); another host may be using the namespace where this tool cannot see or hold it');
  const peers = st.peers ?? [], holdPaths = peers.map((p) => p.path);
  if (!Array.isArray(st.activeNamespaces)) blockers.push('active namespace list not read (nvme list-ns)');
  else if (st.activeNamespaces.length !== peers.length) blockers.push(`controller has ${st.activeNamespaces.length} active namespace(s) but ${peers.length} found in the OS inventory; the hold would not cover every namespace`);
  for (const p of peers.filter((p) => p.path !== st.device.path)) for (const b of linuxInUse(p).blockers) blockers.push(`${p.path}: ${b}`);
  for (const b of linuxInUse(st.device).blockers) blockers.push(`${st.device.path}: ${b}`);
  if (!holdPaths.includes(st.device.path)) blockers.push(`${st.device.path} is not among the namespaces found on the controller; the exclusive hold would not cover it`);
  if (st.identity?.result !== 'match') blockers.push(`Identify data not tied to the inventory entry (${st.identity?.result ?? 'not read'})`);
  if (!Number.isInteger(st.format?.lbaBytes) || st.format.lbaBytes < 512) blockers.push('current LBA format not found in Identify Namespace');
  if (st.format?.metadataBytes) blockers.push('namespace uses metadata; the test blocks handle plain formats only');
  const cli = st.nvmeCli;
  if (!Number.isInteger(cli?.major)) blockers.push(`nvme-cli version not read${cli?.error ? ` (${cli.error})` : ''}; the restore writes rely on nvme-cli 2.0 or later opening the namespace exclusively.`);
  else if (cli.major < 2) blockers.push(`nvme-cli ${cli.version ?? cli.major} does not open the namespace exclusively for writes (added in 2.0); the blocks could be written to a namespace in use. Update nvme-cli.`);
  if (st.exclusive?.exclusive === false) blockers.push(`Exclusive open refused: ${st.exclusive.reason}.`);
  const running = jobRecordBlocker({ dir, jobId: jobId.toLowerCase(), ...(deps.readFileSync ? { readFile: deps.readFileSync } : {}) });
  if (running) blockers.push(running);
  // The saved-blocks file, by name (case of the id as given does not matter).
  const problems = [];
  const found = savedFiles(deps, open, problems).find((f) => f.name.toLowerCase() === `${jobId.toLowerCase()}.markers.json`);
  const name = found?.name;
  const file = found ? path.join(found.dir, name) : null, fileId = name ? name.slice(0, 36) : null;
  const total = Number(st.ns?.sizeBlocks ?? st.ns?.nsze);
  let rec = null;
  const warnings = [];
  if (!file) blockers.push(`no saved-blocks file for job ${jobId} in ${savedDirOf(deps)} or ${dir}`, ...problems);
  else {
    try { rec = JSON.parse(readFrom(found.folder, name, trustSaved(deps, found.keeps, found.dir, (w) => warnings.push(w)))); } catch (e) { blockers.push(`the saved-blocks file ${file} could not be read (${e instanceof SyntaxError ? 'not JSON' : firstLine(e)}).${OWN_FILE(file, e, restoreTarget(st))}`); }
    if (rec !== null) blockers.push(...savedRecordBlockers(rec, fileId, st, total));
  }
  let lbas = null; try { lbas = markerLbas(total); } catch { lbas = null; }
  const preview = { experimental: experimentalNotice('nvme'), action: execute ? 'restore-markers' : 'restore-preview', device: st.device.path, controller: st.controller, model: st.id.model.trim(), serial: st.id.serial.trim(), jobId, file,
    method: rec?.method ?? null, warnings, lbas, holdExclusive: holdPaths, checks: RESTORE_CHECKS, blockers: [...new Set(blockers)], confirmWith: CONFIRM_WORD };
  const done = (r) => ({ ...r, result: restoreTextLinux(r) });
  if (preview.blockers.length) return done({ ...preview, written: 0, markersRestored: false, ok: false, refused: preview.blockers });
  if (!execute) return preview;
  const mark = markOf(deps, st);
  open.push({ close: () => mark.release() });
  if (mark.warning) warnings.push(mark.warning);
  { const why = sameDrive(expected, driveIdentity(st.device, st.id.serial)); if (why) throw new Error(why); }

  const originals = new Map(rec.blocks.map((b) => [b.lba, Buffer.from(b.data, 'base64')]));
  const io = blockIo(st, nvme);
  const changedNow = await pinned(st, nvme, deps, open);
  const base = { ...preview, written: 0, markersRestored: false, ok: false };
  const hold = await holdExclusive(holdPaths, { openFile: deps.openFile });
  if (!hold.ok) { const why = `exclusive open of ${hold.path} failed: ${hold.reason}`; return done({ ...base, error: why, refused: [why] }); }
  // Reads only inside the hold. Anything unexpected counts as "not shown unchanged": nothing is written.
  let nc;
  try { nc = await verifyUnchanged(io, st, nvme, fileId, lbas, rec.lockingBefore); }
  catch (e) { nc = { unchanged: false, reasons: [`check stopped (${firstLine(e)})`], blocks: [], lockingAfter: null }; }
  finally { await hold.release(); }
  const evidence = { unchanged: nc.unchanged, reasons: nc.reasons, blocks: nc.blocks, lockingBefore: rec.lockingBefore, lockingAfter: nc.lockingAfter ?? null };
  if (!nc.unchanged) return done({ ...base, heldExclusive: hold.paths, evidence, error: `the drive does not show that nothing ran since the job (${nc.reasons.join('; ') || 'no reason recorded'}); the saved blocks were not written back` });

  const rs = await restoreBlocks(io, originals, lbas, changedNow);
  const r = { ...base, heldExclusive: hold.paths, evidence, written: rs.written, blocks: rs.blocks.map(({ lba, readBack }) => ({ lba, readBack })), markersRestored: rs.ok };
  if (!rs.ok) return done({ ...r, error: rs.error });
  // Readings only (no block data), new file only, then the saved originals (user data) are deleted.
  const recordName = `${fileId}.restored.json`, recordFile = path.join(savedDirOf(deps), recordName);
  try { saveNew(savedFolder(deps, open, true), recordName, { platform: 'linux', jobId: fileId, restoredAt: new Date().toISOString(), device: st.device.path, serial: preview.serial, method: rec.method, evidence, blocks: r.blocks }); }
  catch (e) { return done({ ...r, error: `the restore record ${recordFile} was not written (${firstLine(e)})` }); }
  try { found.folder.unlink(name); found.folder.sync(); } catch (e) { return done({ ...r, recordFile, error: `the saved-blocks file could not be deleted (${firstLine(e)})` }); }
  return done({ ...r, ok: true, recordFile });
}
