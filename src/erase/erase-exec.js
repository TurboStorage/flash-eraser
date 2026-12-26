// NVMe erase executor, Linux: Format NVM (SES 1/2) and Sanitize (block / crypto erase).
// Steps are separate calls so a person can stop between them:
//   preview  read only: find the drive by serial, run every check, print the exact commands.
//   seed     test only, writes: put a known marker pattern in three blocks (1.5 KB at 512 B), so the
//            verify step can prove the erase changed the data. Only for sacrificial drives.
//   erase    destructive: re-check everything, then nvme format --ses=1 (or 2) on one namespace,
//            or nvme sanitize on the whole controller followed by sanitize-log polling.
//   wait     read only: poll the Sanitize Status log until a running sanitize ends (resume
//            after an interrupted erase; never re-sends the command).
//   flush    no data change: nvme flush, so markers in the volatile write cache reach the flash
//            (seed also flushes by itself).
//   verify   read only: drive still answers, partitions gone, sample blocks no longer hold the
//            marker and read as the erased pattern the drive reports (DLFEAT: zeros or ones).
// Limit: a Format on an FTL drive may only unmap blocks. Reading the erased pattern proves the
// data is gone from the logical view; it does not prove the NAND cells were erased.
// Every writing step needs execute=true and the drive it is meant for (expected, erase-confirm.js).
// Commands go through nvme-cli; when not root, through `sudo -n /usr/sbin/nvme` (a test machine's
// sudo policy allows nvme without a password, not node). The exclusive-open check (target-prep.js)
// needs root or read access to the block device (usually the "disk" group). The writing steps (seed,
// erase) need that read access: they keep a read handle on the namespace over the command (linux-pin.js).
// Sanitize is different: nvme-cli 2.16 sanitize_cmd opens the controller with parse_and_open
// (O_RDONLY, no O_EXCL) and has no warning pause, so nothing in nvme-cli or the kernel stops a
// sanitize while a namespace is mounted. The executor therefore runs Sanitize only when node
// itself can open every namespace on the controller with O_EXCL (EBUSY if anything holds one):
// it keeps those handles open while the command runs and while it polls, then closes them.
// When that open is not permitted, Sanitize is refused. Sanitize erases every namespace of the
// controller, so every active namespace must be in the inventory and pass the in-use checks;
// a controller shared with other controllers (CMIC bit 1) is refused.
// Multi-namespace drives: Format is refused when more than one namespace is active (FNA can
// widen a format to all namespaces; not handled yet).
// Namespaces that exist but are not attached to this controller: Sanitize acts on all
// user-data media in the NVM subsystem (NVMe Base 2.4 8.1.27, Figure 770), and a Format with
// SENS or FNS = 1 on every namespace that exists (Figure 194). "nvme list-ns" lists only the active
// namespaces (CNS 02h), so when NN > 1 and Namespace Management is supported (OACS bit 3) the
// allocated list (CNS 10h, "list-ns --all") must be readable and equal to it.
// nvme-cli version: Format opens the namespace with O_EXCL only from nvme-cli 2.0 on
// (open_exclusive; 1.x opens it plainly; read in nvme-cli source v1.9-v1.16, v2.0-v2.16, v3.2,
// 2026-11-22, facts only). Format is refused when the version is unreadable or below 2.0.

import { CONFIRM_WORD, sameDrive, driveIdentity } from './erase-confirm.js';
import { execFile, spawn } from 'node:child_process';
import { closeSync, existsSync, mkdtempSync, openSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';
import { open as openFileDefault, constants as fsc } from 'node:fs/promises';
import { discover } from '../drives/devices.js';
import { decodeIdentifyController, decodeIdentifyNamespace, decodeSmartLog, decodeSanitizeStatusLog, decodeSelfTestLog } from '../drives/nvme-decode.js';
import { resolveLinuxController, checkIdentity } from '../drives/nvme-query.js';
import { planErase, linuxController } from './erase-plan.js';
import { linuxInUse, linuxExclusiveOpen } from './target-prep.js';
import { openAlone, otherUsers } from '../linux/linux-other-users.js';
import { queryTcg } from '../tcg/tcg.js';
import { KEEP_POWERED, progressWatch, sanitizeEstimate, withKeepPowered, withStall } from './erase-notes.js';
import { chooseMark } from '../linux/linux-at-work.js';
import { nvmeChange } from '../linux/linux-recheck.js';
import { pinDevices } from '../linux/linux-pin.js';
const run = promisify(execFile);

export const NVME = '/usr/sbin/nvme';
const norm = s => String(s ?? '').replace(/[\s._-]/g, '').toUpperCase();
// One line for a failed command, never empty (callers test it). The runner reads stderr as a Buffer, and an empty
// Buffer is truthy, so it is turned into text first. An "NVMe status" line wins over a warning printed before it.
const errText = (e) => {
  const lines = (String(e?.stderr ?? '').trim() || String(e?.message ?? e).trim() || 'the command failed').split('\n');
  return (lines.find((l) => /NVMe status/i.test(l)) ?? lines[0]).trim();
};

// Runs nvme-cli, through sudo -n when not root. Returns stdout as a Buffer.
// input: bytes for nvme-cli's stdin (linux-tcg.js sends TCG payloads this way, so a PSID or password
// never lands in a file). Written with one end() call; the caller keeps it within one pipe write.
// One read() of a pipe or socket returns at least this much of one write; above it the read may be short, and nvme-cli
// does not notice.
export const PIPE_MAX = 4096;
// Runs exe with data as a regular file for its stdin, so one read() gets all of it. The file is made in a new folder
// only this account can open and is removed before the program starts: only the open descriptor is left.
export function runWithFileInput(exe, argv, { data, timeout, maxBuffer = 4 * 1024 * 1024 } = {}) {
  const dir = mkdtempSync(path.join(existsSync('/dev/shm') ? '/dev/shm' : tmpdir(), 'fe-blk-')), file = path.join(dir, 'data');
  let fd;
  try {
    writeFileSync(file, data, { flag: 'wx', mode: 0o600 });
    fd = openSync(file, 'r');
  } finally {
    try { unlinkSync(file); } catch { /* not made */ }
    rmdirSync(dir);
  }
  return new Promise((resolve, reject) => {
    const out = [], err = [];
    let size = 0;
    const child = spawn(exe, argv, { stdio: [fd, 'pipe', 'pipe'], timeout });
    closeSync(fd);
    child.stdout.on('data', (d) => { size += d.length; if (size <= maxBuffer) out.push(d); });
    child.stderr.on('data', (d) => { if (err.length < 64) err.push(d); });
    child.on('error', reject);
    child.on('close', (code, signal) => {
      if (code === 0 && size <= maxBuffer) return resolve({ stdout: Buffer.concat(out) });
      reject(Object.assign(new Error(`Command failed: ${exe} ${argv.join(' ')}`), { code, signal, killed: child.killed, stdout: Buffer.concat(out), stderr: Buffer.concat(err) }));
    });
  });
}

export function nvmeRunner({ execute = run, executeFile = runWithFileInput, root = process.getuid?.() === 0 } = {}) {
  return async (args, { timeout = 30000, maxBuffer = 4 * 1024 * 1024, input = null } = {}) => {
    const [exe, argv] = root ? [NVME, args] : ['sudo', ['-n', NVME, ...args]];
    if (input && input.length > PIPE_MAX) return Buffer.from((await executeFile(exe, argv, { data: input, timeout, maxBuffer })).stdout);
    // Refuse before starting anything: nvme-cli waiting on a stdin that never comes (or reading EOF)
    // would send a zero-filled payload.
    if (input && execute !== run && execute.stdinCapable !== true) throw new Error('nvme runner cannot write to stdin');
    const p = execute(exe, argv, { timeout, encoding: 'buffer', maxBuffer });
    if (input) {
      const stdin = p.child?.stdin;
      if (!stdin) { p.child?.kill?.(); p.catch(() => {}); throw new Error('nvme runner cannot write to stdin'); }
      stdin.on('error', () => {}); // nvme exiting early (EPIPE) is reported by its exit status, not a crash
      stdin.end(input);
    }
    const { stdout } = await p;
    return Buffer.from(stdout);
  };
}

export function findBySerial(devices, serial) {
  const hits = devices.filter(d => norm(d.serial) && norm(d.serial) === norm(serial));
  if (hits.length !== 1) throw new Error(`serial ${serial}: found ${hits.length} drives, need exactly one`);
  return hits[0];
}

// Erase methods this executor can send.
export const METHODS = Object.freeze({
  'format-user-data': { kind: 'format', ses: 1 },
  'format-crypto': { kind: 'format', ses: 2 },
  'sanitize-block': { kind: 'sanitize', sanact: 2 },
  'sanitize-crypto': { kind: 'sanitize', sanact: 4 },
  'sanitize-overwrite': { kind: 'sanitize', sanact: 3 },
});
export function methodFor({ method = null, ses = 1 } = {}) {
  const id = method ?? (ses === 2 ? 'format-crypto' : 'format-user-data');
  if (!METHODS[id]) throw new RangeError(`method: ${Object.keys(METHODS).join(' | ')}`);
  return id;
}

// "nvme list-ns <ctrl>" prints one "[   0]:0x1" line per active namespace (checked with nvme-cli 2.16).
export function parseNamespaceList(text) {
  const ids = [...String(text).matchAll(/\[\s*\d+\]:0x([0-9a-f]+)/gi)].map(m => parseInt(m[1], 16));
  return ids.filter(n => n > 0);
}

// "nvme version 2.8 (git 2.8)" -> 2; anything unreadable -> null.
export const nvmeCliMajor = (out) => { const m = /nvme version (\d+)\.(\d+)/.exec(String(out ?? '')); return m ? Number(m[1]) : null; };

// What: the command named in the text. Empty or unreadable lists never count as equal.
export function namespaceScopeBlockers(state, what) {
  const id = state.id ?? {}, nn = id.namespaces;
  if (!Number.isInteger(nn) || nn < 1) return [`number of namespaces (NN) not reported; ${what} acts on every namespace that exists`];
  if (nn === 1 || id.oacs?.namespaceManagement !== true) return [];
  const active = state.activeNamespaces, allocated = state.allocatedNamespaces;
  if (!Array.isArray(allocated) || !allocated.length) return [`allocated namespace list not read${state.allocatedError ? ` (${state.allocatedError})` : ''}; ${what} erases namespaces not attached to this controller`];
  if (!Array.isArray(active)) return []; // reported by the active-list blocker
  const extra = allocated.filter(n => !active.includes(n)), missing = active.filter(n => !allocated.includes(n));
  if (extra.length) return [`namespace(s) ${extra.join(', ')} exist but are not attached here; ${what} would erase them`];
  if (missing.length) return [`allocated namespace list (${allocated.join(', ')}) does not include the active namespace(s) ${missing.join(', ')}; ${what} scope cannot be established`];
  return [];
}

// CMIC bit 1: the subsystem has more than one controller, so a namespace may be in use through another
// controller or host where this tool cannot see or hold it. Used by every command that reaches beyond
// this namespace (Sanitize, TCG Revert, a Format with an FNA all-namespace bit).
export const cmicBlocker = (state, what) => (state.id?.cmic & 2 ? `controller reports more than one controller in its subsystem (CMIC bit 1); another controller or host may be using a namespace that ${what} would erase` : null);

// Controller-wide commands (Sanitize, TCG Revert): checks shared by both executors.
// Sanitize needs the exclusive open itself, not root: an account that may open the block devices can hold them.
export function controllerScopeBlockers(state, { root, what }) {
  const blockers = [];
  const canHold = root || (what === 'Sanitize' && state.exclusive?.exclusive === true);
  if (!canHold) blockers.push(what === 'Sanitize'
    ? `Sanitize needs an exclusive open on every namespace while it runs (nvme sanitize has no such check), and this account did not get one${state.exclusive?.reason ? ` (${state.exclusive.reason})` : ''}: start this tool with sudo`
    : `${what} needs this tool itself running as root: it must hold an exclusive open on every namespace while the command runs (start it with sudo)`);
  const cmic = cmicBlocker(state, what); if (cmic) blockers.push(cmic);
  const active = state.activeNamespaces, peers = state.peers ?? [];
  if (!Array.isArray(active)) blockers.push('active namespace list not read (nvme list-ns)');
  else if (active.length !== peers.length) blockers.push(`controller has ${active.length} active namespace(s) but ${peers.length} found in the OS inventory; ${what} would erase the unlisted ones`);
  for (const p of peers.filter(p => p.path !== state.device?.path)) {
    if (p.system === true || p.boot === true) blockers.push(`${p.path} on the same controller is the system or boot disk`);
    if (p.swap === true) blockers.push(`${p.path} on the same controller has active swap`);
    blockers.push(...linuxInUse(p).blockers.map(b => `${p.path}: ${b}`));
  }
  blockers.push(...namespaceScopeBlockers(state, what));
  return blockers;
}

// Marker blocks (the only blocks the seed step writes): three, start / middle / end, kept
// clear of the partition tables (LBA 0-33 and the last 33 blocks hold MBR and GPT copies).
export function markerLbas(totalBlocks) {
  if (!Number.isSafeInteger(totalBlocks) || totalBlocks < 16384) throw new RangeError('namespace size');
  return [4096, Math.floor(totalBlocks / 2), totalBlocks - 2048];
}
// Blocks read before and after (reads only): the markers plus the partition-table blocks and
// a few more spread through the namespace.
export function sampleLbas(totalBlocks) {
  const last = totalBlocks - 1;
  return [...new Set([0, 1, ...markerLbas(totalBlocks), Math.floor(totalBlocks / 4), Math.floor(totalBlocks * 3 / 4), last])].sort((a, b) => a - b);
}

// Marker for one block: repeated SHA-256 of serial + LBA. Recomputable at verify time.
export function marker(serial, lba, size) {
  const unit = createHash('sha256').update(`flash-eraser-marker:${norm(serial)}:${lba}`).digest();
  const b = Buffer.alloc(size);
  for (let o = 0; o < size; o += unit.length) unit.copy(b, o);
  return b;
}

// Everything the drive and OS report, read only. Used before every writing step.
export async function inspect(serial, { nvme, discoverDevices = discover, link, openFile } = {}) {
  const devices = await discoverDevices();
  const device = findBySerial(devices, serial);
  if (String(device.bus).toLowerCase() !== 'nvme') throw new Error(`${device.path}: not reported as NVMe`);
  const ns = linuxController(device.path);
  if (!ns) throw new Error(`${device.path}: not an NVMe namespace path`);
  const controller = await resolveLinuxController(device.path, link ? { link } : {});
  if (!controller) throw new Error(`${device.path}: controller not resolved through sysfs`);
  const id = decodeIdentifyController(await nvme(['id-ctrl', controller, '-b']));
  const nsData = decodeIdentifyNamespace(await nvme(['id-ns', device.path, '-b']));
  const identity = checkIdentity(device, id, nsData);
  const format = nsData.formats?.find(f => f.inUse) ?? null;
  const lbaf = format?.index ?? null;
  // TCG locking state (Security Receive only); a locked range blocks the erase.
  const tcg = await queryTcg(device, { platform: 'linux', identifyController: id, controller, execute: async (exe, args, o) => ({ stdout: await nvme(args, o) }) });
  // Active namespaces on this controller (Identify CNS 02h). Unknown blocks every erase.
  let activeNamespaces = null;
  try { activeNamespaces = parseNamespaceList(await nvme(['list-ns', controller])); if (!activeNamespaces.length) activeNamespaces = null; } catch { activeNamespaces = null; }
  // Allocated namespaces (Identify CNS 10h), only where namespaces can exist unattached.
  let allocatedNamespaces = null, allocatedError = null;
  if (id.namespaces > 1 && id.oacs.namespaceManagement) {
    try { allocatedNamespaces = parseNamespaceList(await nvme(['list-ns', controller, '--all'])); if (!allocatedNamespaces.length) { allocatedNamespaces = null; allocatedError = 'empty list'; } }
    catch (e) { allocatedError = errText(e); }
  }
  // nvme-cli version. Reading it changes nothing.
  let nvmeCli = { version: null, major: null };
  try { const v = (await nvme(['version'])).toString('latin1'); nvmeCli = { version: v.split('\n')[0].trim().slice(0, 80), major: nvmeCliMajor(v) }; } catch (e) { nvmeCli = { version: null, major: null, error: errText(e) }; }
  // Sanitize Status log, only when the controller reports a Sanitize action (reading it on
  // drives without Sanitize returns an error).
  let sanitizeLog = null;
  if (id.sanicap.raw & 7) {
    try { sanitizeLog = decodeSanitizeStatusLog(await nvme(sanitizeLogArgs({ controller }))); }
    catch (e) { sanitizeLog = { error: errText(e) }; }
  }
  // Device Self-test log (06h), only when the controller reports Device Self-test (OACS bit 4):
  // a running self-test blocks the erase (Format and Sanitize would abort it).
  let selfTestLog = null;
  if (id.oacs.deviceSelfTest) {
    try { selfTestLog = decodeSelfTestLog(await nvme(['get-log', controller, '--log-id=6', '--log-len=564', '--rae', '-b'])); }
    catch (e) { selfTestLog = { error: errText(e) }; }
  }
  // Every inventory namespace on the same controller (Sanitize erases all of them).
  const peers = [];
  for (const d of devices) {
    if (String(d.bus).toLowerCase() !== 'nvme' || !linuxController(d.path)) continue;
    const c = await resolveLinuxController(d.path, link ? { link } : {});
    if (c === controller) peers.push(d);
  }
  // Open-and-release O_EXCL check on every namespace of the controller (reads and writes nothing).
  // An account that may not open the devices gets "unknown", and the inventory checks stand in.
  const results = [];
  for (const p of peers.length ? peers : [device]) results.push({ path: p.path, ...(await linuxExclusiveOpen(p.path, openFile ? { openFile } : {})) });
  const busy = results.find(r => r.exclusive === false), unknown = results.find(r => r.exclusive !== true);
  const exclusive = busy ? { exclusive: false, reason: `${busy.path}: ${busy.reason}` } : unknown ? { exclusive: null, reason: `${unknown.path}: ${unknown.reason}` } : { exclusive: true, reason: 'no other user holds any namespace on the controller' };
  const plan = planErase({ platform: 'linux', device, identifyController: id, identifyNamespace: nsData, sanitizeLog: sanitizeLog?.error ? null : sanitizeLog, selfTestLog: selfTestLog?.error ? null : selfTestLog, identity, linuxControllerPath: controller, tcg, exclusive, nvmeCli });
  return { device, controller, namespaceId: ns.namespace, id, ns: nsData, identity, format, lbaf, tcg, plan, use: linuxInUse(device), activeNamespaces, allocatedNamespaces, allocatedError, nvmeCli, exclusive, sanitizeLog, selfTestLog, peers };
}

// Blockers that stop any writing step. Warnings are shown but do not stop it.
export function gate(state, method = 'format-user-data', { root = process.getuid?.() === 0 } = {}) {
  const blockers = [];
  const kind = METHODS[method]?.kind;
  const m = state.plan.methods.find(x => x.method === method);
  if (!m) blockers.push(`unknown method ${method}`);
  else {
    if (m.deviceSupport !== true) blockers.push(`drive does not support ${method}`);
    // The exclusive-open warning is expected here (see header); every other blocker counts.
    blockers.push(...m.blockers);
  }
  if (state.identity.result !== 'match') blockers.push(`Identify data not tied to the inventory entry (${state.identity.result})`);
  if (!state.format || !Number.isInteger(state.lbaf) || state.lbaf < 0) blockers.push('current LBA format not found in Identify Namespace');
  if (state.format?.metadataBytes) blockers.push('namespace uses metadata; this executor handles plain formats only');
  const active = state.activeNamespaces;
  if (!Array.isArray(active)) blockers.push('active namespace list not read (nvme list-ns)');
  else if (!active.includes(state.namespaceId)) blockers.push(`namespace ${state.namespaceId} is not in the controller's active namespace list`);
  if (kind === 'format' && Array.isArray(active) && active.length > 1) blockers.push(`controller has ${active.length} active namespaces; NVMe secure erase on multi-namespace drives is not handled yet (FNA can widen it to all of them)`);
  if (kind === 'format') {
    const cli = state.nvmeCli;
    if (!Number.isInteger(cli?.major)) blockers.push(`nvme-cli version not read${cli?.error ? ` (${cli.error})` : ''}; NVMe secure erase relies on nvme-cli 2.0 or later opening the namespace exclusively`);
    else if (cli.major < 2) blockers.push(`nvme-cli ${cli.version ?? cli.major} does not open the namespace exclusively for NVMe secure erase (added in 2.0); a mounted or held namespace would not be refused. Update nvme-cli.`);
    // FNA bit 0 (format) or bit 1 (secure erase) applies to all namespaces: this Format always sets SES.
    // Then it reaches namespaces this tool cannot hold, so a shared subsystem (CMIC bit 1) refuses too.
    if (state.id.fna?.formatAllNamespaces || state.id.fna?.secureEraseAllNamespaces) {
      blockers.push(...namespaceScopeBlockers(state, 'NVMe secure erase'));
      const cmic = cmicBlocker(state, 'NVMe secure erase'); if (cmic) blockers.push(cmic);
    }
  }
  if (kind === 'sanitize') {
    blockers.push(...controllerScopeBlockers(state, { root, what: 'Sanitize' }));
    if (state.sanitizeLog?.error) blockers.push(`Sanitize Status log not readable (${state.sanitizeLog.error}); progress could not be tracked`);
    else if (!state.sanitizeLog) blockers.push('Sanitize Status log not read');
  }
  return [...new Set(blockers)];
}

// Throws unless the drive just read is the one the run is meant for.
function requireGo(state, { execute, expected }) {
  if (!execute) return false;
  const why = sameDrive(expected, driveIdentity(state.device, state.id.serial));
  if (why) throw new Error(why);
  return true;
}

export function sanitizeArgs(state, sanact) {
  if (![2, 3, 4].includes(sanact)) throw new RangeError('sanact');
  // Overwrite: one pass of the all-zero pattern, which the read-back then looks for.
  return ['sanitize', state.controller, `--sanact=${sanact}`, ...(sanact === 3 ? ['--owpass=1', '--ovrpat=0'] : [])];
}
// Log reads keep pending asynchronous events (RAE set, LSP 0): read-only means no state change.
// nvme-cli smart-log / sanitize-log do not set RAE by default, so both go through get-log --rae.
export const sanitizeLogArgs = state => ['get-log', state.controller, '--log-id=129', '--log-len=512', '--rae', '-b'];
export const smartLogArgs = state => ['get-log', state.controller, '--log-id=2', '--log-len=512', '--rae', '-b'];

// Opens every path with O_EXCL and keeps the handles. All or nothing.
// A window that looks whether a marked disk is held opens it for an instant, so a hold that fails as busy is tried
// once more after a short moment. Only the opening is repeated, never a command.
export async function openedAgain(open, ms = 500) {
  try { return await open(); }
  catch (e) {
    if (e.code !== 'EBUSY') throw e;
    await new Promise((resolve) => setTimeout(resolve, ms));
    return open();
  }
}

// A caller with its own opener for a real disk passes others: otherUsers.
export async function holdExclusive(paths, { openFile = openFileDefault, others = openFile === openFileDefault ? otherUsers : () => [] } = {}) {
  const handles = [];
  for (const p of paths) {
    try { handles.push(await openedAgain(() => openAlone(p, () => openFile(p, fsc.O_RDONLY | fsc.O_EXCL), others))); }
    catch (e) {
      for (const h of handles) await h.close?.().catch(() => {});
      return { ok: false, path: p, reason: e.by ? `open in ${e.by}` : e.code === 'EBUSY' ? 'busy (mounted, held by dm/md/ZFS, or opened exclusively elsewhere)' : `${e.code || 'error'}: ${String(e.message).split('\n')[0]}` };
    }
  }
  return { ok: true, paths: [...paths], release: async () => { for (const h of handles) await h.close?.().catch(() => {}); } };
}

// Time limit for polling: three times the drive's own estimate plus ten minutes, capped at
// 48 hours; 24 hours when the drive gives no estimate.
export function sanitizeTimeoutMs(log, sanact) {
  const est = sanitizeEstimate(log, sanact);
  return Number.isFinite(est) && est > 0 ? Math.min((est * 3 + 600) * 1000, 48 * 3600e3) : 24 * 3600e3;
}

// Polls the Sanitize Status log until the state leaves "in progress" (or the time limit): every 2 s in the
// first minute, because many drives finish within seconds, then every 10 s.
// seenInProgress: whether any poll saw "in progress". A fast sanitize can finish before the
// first poll, so not seeing it is normal when the state changed; when the state also equals
// the one read before the command, the log may still show an earlier sanitize (unconfirmed).
export async function pollSanitize(state, nvme, { sleep = ms => new Promise(r => setTimeout(r, ms)), now = Date.now, intervalMs = 10000, timeoutMs = 24 * 3600e3, onPoll = null, onStall = null, estimate = null, before = null } = {}) {
  const t0 = now(), polls = [], watch = progressWatch(estimate);
  let last = null, stalledAt = null, seenInProgress = before?.statusCode === 2;
  const done = extra => ({ final: last, polls, seconds: (now() - t0) / 1000, seenInProgress, unconfirmed: !!last && last.statusCode !== 2 && !seenInProgress && before != null && last.statusCode === before.statusCode && last.lastCommandDword10 === before.lastCommandDword10, ...extra });
  for (;;) {
    let log = null;
    try { log = decodeSanitizeStatusLog(await nvme(sanitizeLogArgs(state))); }
    catch (e) { polls.push({ atSeconds: (now() - t0) / 1000, error: errText(e) }); }
    if (log) {
      last = log;
      polls.push({ atSeconds: (now() - t0) / 1000, status: log.status, progressPercent: log.progressPercent });
      onPoll?.(log);
      if (log.statusCode !== 2) return done({});
      seenInProgress = true; watch.read(log.progressPercent, now());
      const stall = watch.stall();
      if (stall && stalledAt !== stall.percent) onStall?.(stall); // once per standstill
      stalledAt = stall?.percent ?? null;
    }
    if (now() - t0 >= timeoutMs) return done({ timedOut: true, unread: !log, stall: watch.stall() }); // unread: the last read failed, so an older "in progress" says nothing about now
    await sleep(now() - t0 < 60000 ? Math.min(intervalMs, 2000) : intervalMs);
  }
}
const LOG_UNREAD = 'the Sanitize Status log could not be read at the time limit';
export const sanitizeOutcome = (log, poll = {}) => !log ? 'sanitize state unknown (log not read)'
  : poll.unconfirmed ? `unconfirmed: the log still shows the state from before the command (${log.status}) and "in progress" was never seen; it may be an earlier sanitize's result. Run verify`
  : log.statusCode === 1 || log.statusCode === 4 ? `sanitize completed (${log.status}); globalDataErased=${log.globalDataErased}; run verify`
  : log.statusCode === 3 ? 'sanitize FAILED: the controller may stay in restricted mode until a sanitize completes'
  : log.statusCode === 2 ? 'sanitize still in progress; run wait' : `sanitize state: ${log.status}`;

export function formatArgs(state, ses) {
  if (![1, 2].includes(ses)) throw new RangeError('ses');
  // No --force: in nvme-cli 2.16 --force also drops O_EXCL (open_exclusive), and we want nvme,
  // running as root, to open the namespace exclusively and refuse with EBUSY if anything holds
  // it. The price is nvme-cli's 10-second warning pause before it sends.
  return ['format', state.device.path, `--namespace-id=${state.namespaceId}`, `--lbaf=${state.lbaf}`, `--ses=${ses}`, '--timeout=900000'];
}
export const readArgs = (state, lba) => ['read', state.device.path, `--start-block=${lba}`, '--block-count=0', `--data-size=${state.format.lbaBytes}`];
export const flushArgs = state => ['flush', state.device.path, `--namespace-id=${state.namespaceId}`];
// No --data: nvme-cli then reads the block from its stdin (submit_io, read in 1.16, 2.0, 2.8, 2.16 and 3.3), so
// what root writes to a drive is never in a file that another user could change first.
export const writeArgs = (state, lba) => ['write', state.device.path, `--start-block=${lba}`, '--block-count=0', `--data-size=${state.format.lbaBytes}`];

const totalBlocks = state => Number(state.ns.sizeBlocks ?? state.ns.nsze);

export async function readSamples(state, nvme) {
  const size = state.format.lbaBytes;
  const out = [];
  for (const lba of sampleLbas(totalBlocks(state))) {
    const raw = await nvme(readArgs(state, lba));
    if (!Buffer.isBuffer(raw) || raw.length < size) throw new Error(`short read at LBA ${lba} (${raw?.length ?? 0} of ${size} bytes)`);
    // nvme-cli prints a status line after the data on stdout; keep the first block.
    out.push({ lba, data: raw.subarray(0, size) });
  }
  return out;
}

// DLFEAT: what a deallocated block reads as. Only zeros or ones give a pattern to check against.
export const erasedByte = deallocatedReads => deallocatedReads === 'zeroes' ? 0 : deallocatedReads === 'ones' ? 0xff : null;

export function judge(serial, samples, expected = 0) {
  return samples.map(({ lba, data }) => {
    const m = marker(serial, lba, data.length), all = (byte) => data.length > 0 && data.every(b => b === byte);
    return { lba, zero: all(0), mbrSignature: data.length >= 512 && data[510] === 0x55 && data[511] === 0xaa, erasedPattern: expected == null ? null : all(expected), marker: data.length > 0 && data.equals(m), first16: data.subarray(0, 16).toString('hex') };
  });
}

// SMART / Health summary for before/after comparison (controller-wide).
export async function smartSummary(state, nvme) {
  try {
    const l = decodeSmartLog(await nvme(smartLogArgs(state)));
    return { criticalWarning: l.criticalWarning.raw, availableSparePercent: l.availableSparePercent, percentageUsed: l.percentageUsed, dataReadUnits: l.dataRead.units, dataWrittenUnits: l.dataWritten.units,
      hostWriteCommands: l.hostWriteCommands, powerCycles: l.powerCycles, unsafeShutdowns: l.unsafeShutdowns, mediaErrors: l.mediaErrors, errorLogEntries: l.errorLogEntries, temperatureC: l.temperature?.celsius ?? null };
  } catch (e) { return { error: errText(e) }; }
}

// verify's rule. Pass: no marker left, partitions gone, and every sample reads as the erased
// pattern the drive reports. Without a reported pattern the result can only be "changed".
// Partition table as stored on the drive (not the kernel's cached view): GPT header signature
// "EFI PART" at LBA 1 or the last LBA, or an MBR boot signature 55AA at LBA 0 bytes 510-511.
export function partitionTableOnDisk(samples, lastLba) {
  const gpt = '4546492050415254';
  const hits = samples.filter(s => (s.lba === 1 || s.lba === lastLba) && s.first16.startsWith(gpt)).map(s => `GPT header at LBA ${s.lba}`);
  const mbr = samples.find(s => s.lba === 0 && s.mbrSignature);
  if (mbr) hits.push('MBR signature at LBA 0');
  return hits;
}

export function verdict(samples, partitions, expected) {
  if (!samples.length) return 'not checked: no block was read';
  if (samples.some(s => s.marker)) return 'fail: marker still present';
  if (partitions.length) return `check: markers gone but a partition table remains (${partitions.join(', ')})`;
  if (expected == null) return 'changed: markers gone, partitions gone; drive does not report what erased blocks read as';
  return samples.every(s => s.erasedPattern) ? 'pass' : 'check: markers gone but some blocks do not read as the erased pattern';
}

// One step. Returns a report object; never throws past a writing command without saying so.
export const ACTIONS = Object.freeze(['preview', 'seed', 'flush', 'erase', 'wait', 'verify']);

// Log 06h read again right before a send (after the exclusive hold for Sanitize). Returns the
// refusal text, or null. A running self-test refuses; a log that cannot be read on a controller that reports
// Device Self-test (OACS bit 4) refuses too: unknown is not none (NVMe Base 2.4 section 5.2.13.1.7).
async function selfTestBeforeSend(state, nvme) {
  if (!state.id?.oacs?.deviceSelfTest) return null;
  let log;
  try { log = decodeSelfTestLog(await nvme(['get-log', state.controller, '--log-id=6', '--log-len=564', '--rae', '-b'])); }
  catch (e) { return `self-test log 06h not read before the send (${errText(e)}); nothing was sent`; }
  if (log.current && log.current !== 'none') return `${log.current} self-test is running (${log.currentPercent ?? '?'}%); nothing was sent`;
  return null;
}

export async function step(action, serial, options = {}) {
  // Read handles a writing step keeps open until its command has ended.
  const pins = [];
  try { return await oneStep(action, serial, options, pins); } finally { for (const pin of pins) await pin.release(); }
}
async function oneStep(action, serial, { execute = false, expected: target = null, ses = 1, method = null, deps = {} }, pins) {
  if (!ACTIONS.includes(action)) throw new Error(`action: ${ACTIONS.join(' | ')}`);
  const methodId = methodFor({ method, ses });
  const m = METHODS[methodId];
  const root = deps.root ?? process.getuid?.() === 0;
  const nvme = deps.nvme ?? nvmeRunner({ root });
  const state = await inspect(serial, { nvme, discoverDevices: deps.discover, link: deps.link, openFile: deps.openFile });
  // seed and flush write only to this namespace, so the root requirement for Sanitize applies
  // to erase (and is shown in preview).
  const blockers = gate(state, methodId, { root: ['erase', 'preview'].includes(action) ? root : true });
  const san = state.sanitizeLog && !state.sanitizeLog.error ? state.sanitizeLog : null;
  const base = { action, method: methodId, at: new Date().toISOString(), device: { path: state.device.path, model: state.id.model, serial: state.id.serial, firmware: state.id.firmware, controller: state.controller, namespace: state.namespaceId },
    format: state.format, lbaf: state.lbaf, identity: state.identity.result, tcg: state.tcg ? { state: state.tcg.state, summary: state.tcg.summary } : null, blockers,
    deallocatedReads: state.ns.deallocatedReads, activeNamespaces: state.activeNamespaces, namespacesOnController: state.peers.map(p => p.path),
    sanitize: state.sanitizeLog ?? null,
    warnings: (state.plan.methods.find(x => x.method === methodId)?.warnings ?? []).map(w => /^Exclusive-use check not done/.test(w) ? (m.kind === 'sanitize' ? 'Exclusive opens are taken on every namespace of the controller right before the command and held until it ends.' : 'Exclusive open not checked (this account may not open the device). Writing needs read access to the device: start this tool with sudo.') : w), samples: sampleLbas(totalBlocks(state)), markers: markerLbas(totalBlocks(state)) };

  // Overwrite writes zeros, so zeros are expected whatever the drive says a deallocated block reads as.
  const deallocated = erasedByte(state.ns.deallocatedReads);
  const expected = m.sanact === 3 ? 0 : deallocated;
  const eraseCommand = m.kind === 'sanitize' ? sanitizeArgs(state, m.sanact) : formatArgs(state, m.ses);
  // While a sanitize runs, the drive aborts reads; report and point to wait.
  if (san?.statusCode === 2 && ['preview', 'verify'].includes(action)) return { ...base, result: `sanitize in progress (${san.progressPercent ?? '?'}%); run wait` };
  if (action === 'preview') {
    const current = judge(state.id.serial, await readSamples(state, nvme), expected);
    return { ...base, current, smart: await smartSummary(state, nvme), wouldSend: { seed: base.markers.map(l => `nvme ${writeArgs(state, l).join(' ')} (marker block on stdin)`), flush: `nvme ${flushArgs(state).join(' ')}`, erase: `nvme ${eraseCommand.join(' ')}`, ...(m.kind === 'sanitize' ? { then: `nvme ${sanitizeLogArgs(state).join(' ')} every 2 s (every 10 s after the first minute) until it leaves "in progress"`, holdExclusive: state.peers.map(p => p.path) } : {}) }, confirmWith: CONFIRM_WORD };
  }
  if (action === 'wait') {
    if (!san) return { ...base, result: state.sanitizeLog?.error ? `Sanitize Status log not readable: ${state.sanitizeLog.error}` : 'drive reports no Sanitize support; nothing to wait for' };
    if (san.statusCode !== 2) return { ...base, result: sanitizeOutcome(san) };
    const r = await pollSanitize(state, nvme, { sleep: deps.sleep, now: deps.now, intervalMs: deps.intervalMs, timeoutMs: sanitizeTimeoutMs(san, [3, 4].includes(san.lastCommandDword10 & 7) ? san.lastCommandDword10 & 7 : 2), onPoll: deps.onPoll, onStall: deps.onStall, estimate: sanitizeEstimate(san, san.lastCommandDword10 & 7), before: san });
    return withStall({ ...base, stillRunning: r.timedOut === true && !r.unread && r.final?.statusCode === 2, unread: r.unread ?? false, ...([1, 4].includes(r.final?.statusCode) ? { keepPowered: KEEP_POWERED } : {}), sent: false, polls: r.polls, seconds: r.seconds, timedOut: r.timedOut ?? false, sanitizeFinal: r.final, result: r.unread ? `${LOG_UNREAD}; run wait again` : r.timedOut ? 'still in progress at the time limit; run wait again.' : sanitizeOutcome(r.final) }, r.stall);
  }
  if (action === 'verify') {
    const read = await readSamples(state, nvme);
    // After an overwrite the drive may also have deallocated every block: all samples then read as its deallocated
    // byte. One pattern for all of them; a mix of the two is not a pass.
    const expectedByte = m.sanact === 3 && deallocated != null && read.length > 0 && read.every(s => s.data.every(b => b === deallocated)) ? deallocated : expected;
    const samples = judge(state.id.serial, read, expectedByte);
    const partitions = partitionTableOnDisk(samples, totalBlocks(state) - 1);
    const kernelPartitions = (state.device.volumes || []).filter(v => v.type === 'part').map(v => v.path);
    let result = verdict(samples, partitions, expectedByte);
    if (san?.statusCode === 3) result = `fail: the last sanitize failed (${result})`;
    return { ...base, expectedByte, partitions, kernelPartitions, kernelNote: kernelPartitions.length && !partitions.length ? 'the kernel still lists old partitions; they go after a rescan or reboot' : null, samples, smart: await smartSummary(state, nvme), result };
  }
  if (blockers.length) return { ...base, sent: false, refused: blockers };
  if (!requireGo(state, { execute, expected: target })) return { ...base, sent: false, dryRun: true };

  // Serial, model, size and system use read again right before anything is written or erased.
  let pin = null;
  if (action !== 'flush') { pin = await pinDevices([state.device.path, ...state.peers.map(p => p.path)], { openFile: deps.openFile }); pins.push(pin); }
  const changedNow = () => nvmeChange(state, nvme, { discoverDevices: deps.discover ?? discover, link: deps.link, pin });
  const flush = async () => { try { await nvme(flushArgs(state)); return 'flushed'; } catch (e) { return `flush failed: ${errText(e)}`; } };
  if (action === 'flush') return { ...base, sent: true, flush: await flush() };
  if (action === 'seed') {
    const changed = await changedNow();
    if (changed) return { ...base, sent: false, refused: [changed] };
    const written = [];
    try {
      for (const lba of base.markers) {
        await nvme(writeArgs(state, lba), { input: marker(state.id.serial, lba, state.format.lbaBytes) });
        written.push(lba);
      }
    } catch (e) { return { ...base, sent: true, written, error: errText(e) }; }
    const flushed = await flush();
    const check = judge(state.id.serial, await readSamples(state, nvme), expected);
    return { ...base, sent: true, written, flush: flushed, readBack: check, result: base.markers.length > 0 && check.filter(s => base.markers.includes(s.lba) && s.marker).length === base.markers.length ? 'markers in place' : 'markers NOT all read back' };
  }

  // erase
  const before = judge(state.id.serial, await readSamples(state, nvme), expected);
  const smartBefore = await smartSummary(state, nvme);
  const command = `nvme ${eraseCommand.join(' ')}`;
  if (m.kind === 'format') {
    const refusedNow = await selfTestBeforeSend(state, nvme) ?? await changedNow();
    if (refusedNow) return { ...base, sent: false, refused: [refusedNow] };
    const t0 = Date.now();
    let error = null;
    try { await nvme(eraseCommand, { timeout: 960000 }); } catch (e) { error = errText(e); }
    const seconds = (Date.now() - t0) / 1000;
    return withKeepPowered({ ...base, sent: true, command, seconds, markersBefore: before.filter(s => s.marker).length, smartBefore, smartAfter: await smartSummary(state, nvme), error, result: error ? 'the NVMe secure erase returned an error; run verify' : 'NVMe secure erase completed; run verify' });
  }
  // Sanitize: hold an exclusive open on every namespace of the controller, send, poll, release.
  const hold = await holdExclusive(state.peers.map(p => p.path), { openFile: deps.openFile });
  if (!hold.ok) return { ...base, sent: false, refused: [`exclusive open of ${hold.path} failed: ${hold.reason}`] };
  try {
    const refusedNow = await selfTestBeforeSend(state, nvme) ?? await changedNow();
    if (refusedNow) return { ...base, sent: false, refused: [refusedNow], heldExclusive: hold.paths };
    let error = null;
    try { await nvme(eraseCommand, { timeout: 60000 }); } catch (e) { error = errText(e); }
    if (error) return { ...base, sent: true, command, error, heldExclusive: hold.paths, result: 'the sanitize command returned an error; run wait to read its state' };
    const r = await pollSanitize(state, nvme, { sleep: deps.sleep, now: deps.now, intervalMs: deps.intervalMs, timeoutMs: sanitizeTimeoutMs(san, m.sanact), onPoll: deps.onPoll, onStall: deps.onStall, estimate: sanitizeEstimate(san, m.sanact), before: san });
    return withKeepPowered(withStall({ ...base, stillRunning: r.timedOut === true && !r.unread && r.final?.statusCode === 2, unread: r.unread ?? false, sent: true, command, heldExclusive: hold.paths, markersBefore: before.filter(s => s.marker).length, smartBefore, polls: r.polls, seconds: r.seconds, timedOut: r.timedOut ?? false, sanitizeFinal: r.final,
      smartAfter: r.final?.statusCode === 2 ? null : await smartSummary(state, nvme), result: r.unread ? `${LOG_UNREAD}; run wait` : r.timedOut ? 'sanitize still in progress at the time limit; run wait.' : sanitizeOutcome(r.final, r), seenInProgress: r.seenInProgress, unconfirmed: r.unconfirmed }, r.stall));
  } finally { await hold.release(); }
}

// One guided job over step() (erase-jobs.js): preview, seed the three marker blocks, erase, verify. The result is the
// shape assurance.js reads. ok is true only when the erase completed, the drive's state for it is certain and verify
// returned 'pass'. commandState: 'not-sent' the command never went out, 'refused' the drive answered it with an error
// status and the markers were read back unchanged, 'sent' it ran to a known end, 'unknown' it may have run.
// The marker blocks are not saved first, so a job that stops after seeding says which blocks it overwrote.
// Never throws: a throw from any step is turned into the result, with what had already been written or sent.
// expected: the drive as the window showed it, checked again by every step before it writes. onLive gets stage events (win-live.js shape); onReading gets
// the drive's own Sanitize percentage.
export async function runLinuxErase(serial, methodId, options = {}) {
  // Held from the first write until the job ends, whichever way it ends.
  const held = [];
  try { return await eraseMarked(serial, methodId, options, held); } finally { for (const mark of held) mark.release(); }
}
async function eraseMarked(serial, methodId, { expected: target = null, onLive = null, onReading = null, deps = {} }, held) {
  const m = METHODS[methodId];
  if (!m) throw new RangeError(`method: ${Object.keys(METHODS).join(' | ')}`);
  const root = deps.root ?? process.getuid?.() === 0, inner = deps.nvme ?? nvmeRunner({ root });
  const live = (stage, data = null) => { try { onLive?.({ stage, at: new Date().toISOString(), data }); } catch { /* the view must not affect the erase */ } };
  // What actually went to the drive, seen at the runner: a step that throws cannot hide a write or an erase command.
  let wrote = false, written = 0, issued = false;
  const nvme = async (args, options) => {
    if (args[0] === 'write') wrote = true;
    if (args[0] === 'sanitize' || args[0] === 'format') { issued = true; live('erase'); }
    const out = await inner(args, options);
    if (args[0] === 'write') written++;
    return out;
  };
  const onPoll = (log) => { if (log.statusCode === 2 && Number.isFinite(log.progressPercent)) { try { onReading?.(Math.min(log.progressPercent, 100)); } catch { /* view only */ } } };
  const call = (action, extra = {}) => step(action, serial, { method: methodId, ...extra, deps: { ...deps, root, nvme, onPoll } });
  const o = { method: methodId, ok: false, sent: false, commandState: 'not-sent', markersWritten: false, identifySerial: null, firmware: null, command: null, steps: [], warnings: [], error: null, result: null };
  let markers = [];
  const overwritten = () => (!wrote ? 'Nothing was written to the drive.' : `${written === markers.length ? 'Three marker blocks on the drive were overwritten' : 'Up to three marker blocks on the drive may have been overwritten'} (LBA ${markers.join(', ')}); no copy of them was saved, so they are not restored.`);
  const notStarted = (reason, commandState = 'not-sent') => ({ ...o, commandState, sent: commandState === 'refused', markersWritten: wrote,
    ...(wrote ? { markersRestored: false, restoreError: 'no saved copy of the marker blocks' } : {}), error: reason, result: `erase not started: ${reason}. ${overwritten()}` });
  const unknown = (reason) => ({ ...o, sent: true, commandState: 'unknown', markersWritten: wrote, error: reason,
    result: `erase state unknown: ${reason}. The command may have run or may still be running. Read the drive again before any other step.` });

  live('check');
  let preview;
  try { preview = await call('preview'); } catch (e) { return notStarted(errText(e)); }
  o.identifySerial = preview.device.serial?.trim() ?? null; o.firmware = preview.device.firmware?.trim() ?? null; o.warnings = preview.warnings ?? [];
  if (preview.blockers.length || !preview.confirmWith) return notStarted(preview.blockers.join(' ') || preview.result || 'the drive could not be checked');
  markers = preview.markers;
  o.steps.push('drive checked');
  const mark = chooseMark('nvme', deps)([preview.device.path, ...(preview.namespacesOnController ?? [])].map((p) => ({ path: p, serial: o.identifySerial })));
  held.push(mark);
  if (mark.warning) o.warnings = [...o.warnings, mark.warning];

  live('mark');
  let seeded;
  try { seeded = await call('seed', { execute: true, expected: target }); } catch (e) { return notStarted(errText(e)); }
  if (!seeded.sent) return notStarted(seeded.refused?.join(' ') ?? 'the marker blocks were not written');
  if (seeded.error) return notStarted(`writing the marker blocks failed: ${seeded.error}`);
  if (seeded.result !== 'markers in place') return notStarted('the marker blocks did not all read back');
  if (seeded.flush !== 'flushed') return notStarted(`the marker blocks could not be flushed (${seeded.flush})`);
  o.steps.push(`marker blocks written, flushed and read back (LBA ${markers.join(', ')})`);

  let erased;
  try { erased = await call('erase', { execute: true, expected: target }); } catch (e) { return issued ? unknown(errText(e)) : notStarted(errText(e)); }
  if (!erased.sent) return notStarted(erased.refused?.join(' ') ?? 'the erase was not sent');
  o.command = erased.command;
  o.steps.push(`sent: ${erased.command}`);
  if (erased.error) {
    // An NVMe status is the drive's answer to the command; anything else (a time limit, a lost process) is not.
    if (/NVMe status/i.test(erased.error)) {
      const check = await call('verify').catch(() => null);
      if (check?.samples?.filter((s) => markers.includes(s.lba) && s.marker).length === markers.length) {
        o.steps.push('the drive returned an error status; the marker blocks still read back');
        return { ...notStarted(`the drive refused the command: ${erased.error}`, 'refused'), command: erased.command, steps: o.steps };
      }
    }
    return { ...unknown(`the erase command failed: ${erased.error}`), command: erased.command, steps: o.steps };
  }
  o.sent = true; o.commandState = 'sent'; o.markersWritten = true;
  let finalState = null;
  if (m.kind === 'sanitize') {
    const final = erased.sanitizeFinal;
    finalState = final?.statusCode ?? null;
    if (final) Object.assign(o, { sanitizeState: final.status, globalDataErased: final.globalDataErased });
    const doubt = !final ? 'the Sanitize Status log was not read' : erased.unread ? LOG_UNREAD : erased.timedOut || finalState === 2 ? 'the sanitize was still in progress at the time limit'
      : erased.unconfirmed ? `unconfirmed: the Sanitize Status log still shows the state from before the command (${final.status})` : ![1, 3, 4].includes(finalState) ? `the drive reports "${final.status}"` : null;
    if (doubt) return { ...unknown(doubt), stillRunning: erased.stillRunning === true, command: erased.command, steps: o.steps, sanitizeState: o.sanitizeState, globalDataErased: o.globalDataErased };
    if (finalState === 3) return { ...o, error: 'the drive reports that the sanitize failed', result: 'sanitize FAILED: the controller may stay in restricted mode until a sanitize completes' };
  }
  o.steps.push(m.kind === 'sanitize' ? `drive reports: ${o.sanitizeState}` : 'format command completed');

  live('verify', finalState == null ? null : { state: finalState });
  const done = m.kind === 'sanitize' ? 'sanitize completed' : 'NVMe secure erase completed';
  const notRead = (reason) => ({ ...o, verify: { passed: false, error: reason }, error: reason, result: `${done}, but it was not verified: ${reason}` });
  let v;
  try { v = await call('verify'); } catch (e) { return notRead(errText(e)); }
  if (!v.samples?.length) return notRead(v.result);
  const bytes = v.format.lbaBytes;
  const expected = v.expectedByte;
  const list = v.samples.map((s) => `${markers.includes(s.lba) ? 'm' : 's'}:${s.lba * bytes}:${(markers.includes(s.lba) || expected == null ? !s.marker : s.erasedPattern) ? 1 : 0}`).join(' ');
  live('checks', { list, patternRequired: expected != null, expect: expected === 0 ? 'zeros' : expected === 0xff ? 'ones' : 'any' });
  const passed = v.result === 'pass';
  o.verify = { passed, markersLeft: v.samples.filter((s) => s.marker).length, signatures: v.partitions, samples: v.samples.length, samplesOff: v.samples.filter((s) => s.erasedPattern === false).length,
    expect: expected === 0 ? 'zeros' : expected === 0xff ? 'ones' : 'any', ...(passed ? {} : { error: v.result }) };
  o.steps.push(`read-back: ${v.result}`);
  if (v.kernelNote) o.warnings = [...o.warnings, v.kernelNote];
  return { ...o, ok: passed, error: passed ? null : v.result, result: passed ? `${done}; read-back passed: the marker blocks and partition tables are gone and ${v.samples.length} sampled blocks read as ${o.verify.expect}` : `${done}, read-back ${v.result}` };
}
