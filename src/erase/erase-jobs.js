// Guided erase jobs for the local UI. Off unless the server was started with --allow-erase.
// One job at a time. Before running, it re-reads the drive (Identify through nvme-query.js),
// re-plans (erase-plan.js), and runs only a method the fresh plan marks available, with the
// finished steps (the word ERASE) and only while the drive is still the one the window showed
// (erase-confirm.js sameDrive). The executors repeat their own identity and safety checks
// in their own process. Each job ends with an erase certificate (certificate.js).
//
// Guided routes: Windows Sanitize (block/crypto/overwrite), NVMe secure erase through SCSI SANITIZE
// (Format NVM), TCG revert, overwrite; Linux Sanitize (block/crypto/overwrite) and Format NVM through erase-exec.js, TCG
// revert through linux-tcg.js, and overwrite (the server itself runs as root: sudo sh start-linux.sh --allow-erase; only
// tools/erase.mjs runs a Sanitize without root). Overwrite takes a read-back choice: sampled, every block,
// or the capacity check (capacity-check.js; needs a standard whose last pass is random).
export const OVERWRITE_VERIFY = Object.freeze(['sample', 'full', 'capacity']);

import { confirmError, sameDrive, driveIdentity, identifySerialOf } from './erase-confirm.js';
import { getStandard, DEFAULT_STANDARD, standardSummary } from './overwrite-standards.js';
import { randomUUID } from 'node:crypto';
import { writeFile as writeFileFs, readdir, mkdir, rm, rename } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { buildCertificate, certificateHtml } from './certificate.js';
import { VERSION } from '../server/version.js';
import { claimFromResult } from './assurance.js';
import { baseComId, PSID_RE } from '../tcg/tcg-erase.js';
import { makeRunDir, removeRunDir } from '../server/elevated-paths.js';
import { dataPath, dataDir, holdDir, readPlain } from '../server/app-data.js';
import { commandError, liveRecorder } from '../windows/win-live.js';
import { shQuote } from '../drives/identifiers.js';
import { tcgSavedPathHere } from '../linux/linux-tcg.js';
import { KEEP_POWERED, reportedDone, sanitizeEstimate, SANACT, withStall } from './erase-notes.js';
import { createSecretDesk } from '../server/secret-desk.js';
import { passwordForms } from '../ata/ata-secret.js';
import { toolCommand } from '../server/tool-command.js';

// SATA and SAS drives: while one of these runs, the app sends nothing else to the disk.
const SATA_METHODS = Object.freeze(['ata-security-erase', 'ata-security-erase-enhanced', 'ata-sanitize-block', 'ata-sanitize-crypto', 'ata-sanitize-overwrite']);
const SAS_METHODS = Object.freeze(['scsi-sanitize-crypto', 'scsi-sanitize-block', 'scsi-sanitize-overwrite']);
export const familyOf = (methodId) => (SATA_METHODS.includes(methodId) ? 'ata' : SAS_METHODS.includes(methodId) ? 'scsi' : null);
export const RECOVERY_ACTIONS = Object.freeze({ ata: Object.freeze(['inspect', 'settle', 'unlock-disable', 'erase-again']), scsi: Object.freeze(['inspect', 'settle']) });
const RECOVERY_LABEL = Object.freeze({ inspect: 'Read the drive again', settle: 'Check the drive', 'unlock-disable': 'Unlock and remove the password', 'erase-again': 'Erase again' });
export const NOT_SHOWN_TEXT = 'The window did not show the password within 60 seconds, so no password was set and no erase command was sent.';
// The stages of a job in the order the view draws them.
const ROUTES = Object.freeze({ security: ['check', 'lock', 'mark', 'password', 'erase', 'verify', 'finish'], sanitize: ['check', 'lock', 'mark', 'erase', 'verify', 'finish'] });

export const GUIDED = Object.freeze({ win32: ['sanitize-crypto', 'sanitize-block', 'win-format-crypto', 'win-format-user-data', 'tcg-revert-msid', 'tcg-psid-revert', 'sanitize-overwrite', 'overwrite', ...SATA_METHODS, ...SAS_METHODS], linux: ['sanitize-crypto', 'sanitize-block', 'format-crypto', 'format-user-data', 'tcg-revert-msid', 'tcg-psid-revert', 'sanitize-overwrite', 'overwrite', ...SATA_METHODS, ...SAS_METHODS] });

const AFTER_READING_MS = 10_000;

// Summary of monitor samples taken during a job (monitor.js events).
export function summarizeConditions(samples, thresholds = {}) {
  const s = samples.filter((x) => x.kind === 'sample');
  if (!s.length) return null;
  const temps = s.map((x) => x.temperatureC).filter((v) => v != null), writes = s.map((x) => x.writeBps).filter((v) => v != null);
  const d = (k) => (s[0][k] != null && s.at(-1)[k] != null ? s.at(-1)[k] - s[0][k] : null);
  return { samples: s.length, tempMinC: temps.length ? Math.min(...temps) : null, tempMaxC: temps.length ? Math.max(...temps) : null, warningC: thresholds.warningC ?? null, criticalC: thresholds.criticalC ?? null,
    minutesAboveWarning: d('warningTempMinutes'), throttleSeconds: d('throttle1Seconds') == null ? null : d('throttle1Seconds') + (d('throttle2Seconds') ?? 0),
    writeAvgMBs: writes.length ? Math.round(writes.reduce((a, b) => a + b, 0) / writes.length / 1e6) : null, writePeakMBs: writes.length ? Math.round(Math.max(...writes) / 1e6) : null };
}

// Job records on disk: written before the command (intent) and after (result + certificate), so a
// server restart mid-job leaves an "interrupted" record instead of nothing.
export function fileJobStore(dir = dataPath('jobs')) {
  // The app's own data folder is created level by level with no link at any level (app-data.js); a
  // record is written to a new temporary file and renamed into place, so a planted link is replaced,
  // never written through.
  const prepare = async () => { if (dir === dataPath('jobs')) dataDir('jobs'); else await mkdir(dir, { recursive: true }); };
  return {
    dir,
    save: async (rec) => {
      await prepare();
      // Written through the held folder, so that a folder swapped meanwhile gets nothing.
      const folder = holdDir(dir);
      try {
        const file = folder.at(`${rec.id}.json`), tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
        await writeFileFs(tmp, JSON.stringify(rec, null, 2), { flag: 'wx', mode: 0o600 });
        try { await rename(tmp, file); } catch (e) { await rm(tmp, { force: true }); throw e; }
      } finally { folder.close(); }
    },
    list: async () => { try { const out = []; for (const f of (await readdir(dir)).filter((x) => /^[0-9a-f-]{36}\.json$/.test(x))) { try {
      // A hard-linked backup of the app folder gives honest records a second name.
      const rec = JSON.parse(readPlain(path.join(dir, f), null, { manyNames: true }));
      // save() names the file after rec.id, so a record that names another file is not one of ours.
      if (`${rec.id}.json` === f) out.push(rec);
    } catch { /* skip unreadable */ } } return out; } catch { return []; } },
  };
}
// Liveness of a job record's owner. Every record carries the stamp of the process that wrote it:
// pid, a random id for this process (instance) and when it started. At server start a record still
// "running" is marked "interrupted" only when its owner is gone, so a second server on the same data
// folder never flips the record of a first server whose job really runs, and the CLI restore
// (win-restore.js jobRecordBlocker, which refuses on "running") keeps refusing while that job runs.
// Signal 0 (process.kill(pid, 0)) only asks whether the pid exists (Windows: OpenProcess plus
// GetExitCodeProcess in libuv). Fail closed: EPERM, any other error and a malformed stamp count as
// alive. A reused pid also counts as alive, so the record keeps refusing until that unrelated process
// exits (safe, not convenient). The one exception is our own pid under another instance id: pids are
// unique among live processes, so that owner has ended. A record with no stamp at all was written by
// an older version, which marked nothing; it is treated as ended (the bug this fixes).
// Not covered: a dead server pid does not prove its elevated PowerShell child has ended; for that the
// restore's own marker and Sanitize-log evidence checks are the guard.
export const PROCESS_OWNER = Object.freeze({ pid: process.pid, instance: randomUUID(), startedAt: new Date(Date.now() - Math.round(process.uptime() * 1000)).toISOString() });
export function ownerAlive(owner, { self = PROCESS_OWNER, kill = (pid, sig) => process.kill(pid, sig) } = {}) {
  if (owner == null) return false;
  if (typeof owner !== 'object') return true;
  if (typeof owner.instance === 'string' && owner.instance === self.instance) return true;
  if (!Number.isSafeInteger(owner.pid) || owner.pid <= 0) return true;
  if (owner.pid === self.pid) return typeof owner.instance !== 'string';
  try { kill(owner.pid, 0); return true; } catch (e) { return e?.code !== 'ESRCH'; }
}
const STOPPED_NOTE = 'The server stopped while this job ran. Read the drive again to learn its state (for Sanitize: erase-win --status on Windows, tools/erase.mjs --action wait on Linux).';
// A Linux TCG job has its own read and restore commands, under the job's id (linux-tcg.js).
const DRIVE_NOTE = 'The server stopped while this job ran. Read the drive again, then use the Recovery panel: "Check the drive" says what state the drive is in and finishes the job.';
function stoppedNote(rec) {
  if (rec?.family) return DRIVE_NOTE;
  if (!String(rec?.method ?? '').startsWith('tcg-') || !String(rec?.device?.path ?? '').startsWith('/dev/')) return STOPPED_NOTE;
  // The serial is what the drive reports and the line is meant to be pasted into a shell: both values are quoted.
  const serial = shQuote(String(rec.device.serial ?? '<serial>').trim());
  return `The server stopped while this job ran. Read the drive again: ${toolCommand('tcg-erase.mjs', { root: true })} --serial ${serial} --status. If it shows nothing changed, ${toolCommand('tcg-erase.mjs', { root: true })} --serial ${serial} --restore-markers ${shQuote(rec.id)} previews putting the test blocks back; the preview gives the confirmation to add with --execute --confirm.`;
}
// The steps a Linux job goes through, for the live view (the Windows list is the view's own).
const LINUX_ROUTE = Object.freeze({ overwrite: ['check', 'write', 'verify'], erase: ['check', 'mark', 'erase', 'verify'] });
// Server start (server.js main, before it listens): every record still "running" whose owner is gone
// becomes "interrupted", with why, when, and that the command state is unknown. The stored record is
// spread, so ids, savedBlocks, device and owner stay as they were. Never throws; per-record failures
// are returned for the server window.
export async function recoverInterruptedJobs({ store, isAlive = ownerAlive, now = () => new Date() } = {}) {
  const out = { interrupted: [], kept: [], failed: [] };
  let recs; try { recs = await store.list(); } catch (e) { out.failed.push({ id: null, error: e?.message ?? String(e) }); return out; }
  for (const rec of recs) {
    if (rec?.state !== 'running') continue;
    let alive; try { alive = isAlive(rec.owner); } catch { alive = true; }
    if (alive) { out.kept.push(rec.id); continue; }
    const who = rec.owner == null ? 'The record has no owner stamp (written by an older version) and no process here ran it' : `The Flash Eraser process that ran this job (pid ${rec.owner.pid}) was no longer running`;
    const next = { ...appFields(rec), state: 'interrupted', note: stoppedNote(rec),
      interrupted: { at: now().toISOString(), commandState: 'unknown', detectedByPid: process.pid, reason: `${who} when the server started. It is not known whether the command reached the drive or finished.` } };
    try { await store.save(next); out.interrupted.push(rec.id); } catch (e) { out.failed.push({ id: rec.id, error: e?.message ?? String(e) }); }
  }
  return out;
}

// Job state from the claim (assurance.js claimFromResult is the only classifier): passed
// only for a logical-verified result; unknown, not-started, partly-checked and not-checked as such, and a completed erase
// without a read-back as not-checked; everything else (failed, not started but the drive changed) is failed.
const STATE_OF = { 'logical-verified': 'passed', unknown: 'unknown', 'not-started': 'not-started', 'partly-checked': 'partly-checked', 'not-checked': 'not-checked', 'completed-unverified': 'not-checked' };
export const jobStateOf = (claim) => STATE_OF[claim?.outcome] ?? 'failed';
const claimSummary = (c) => (c ? { outcome: c.outcome, banner: c.banner, tone: c.tone } : null);

// The label of the job's route: what the run itself recorded (it may find a driver or firmware the plan did not), else
// the plan's.
const labelOf = (job) => job.result?.experimental || job.method?.experimental || null;
// A PSID never leaves the job: whatever an executor or its error repeats of it, as typed or in hex, is replaced before
// the result is kept, recorded, shown or put on a certificate.
// A password someone typed for a recovery. The layers already keep it out of what they return; this covers the text an
// error or a drive could repeat. Only free text is looked at, so that a short password cannot change a state, a method
// or a next action, and a text that holds it is replaced whole, so that nothing marks where it stood.
const FREE_TEXT = new Set(['error', 'result', 'instructions', 'warnings', 'steps', 'notice', 'protocolNote', 'readBackNote', 'restoreError', 'onlineError']);
export const HELD_TEXT = 'Text left out: it repeated the typed password.';
export function withoutTyped(result, password) {
  // A short password is not searched for: it is part of ordinary words. The layers mark each match they hide, and
  // the places of those marks would show it, so a marked text goes whole.
  const forms = password.length < 4 ? [] : passwordForms(password).map((b) => b.toString('latin1'));
  const clean = (v) => (typeof v === 'string' ? (v.includes('[hidden]') || forms.some((f) => v.includes(f)) ? HELD_TEXT : v) : Array.isArray(v) ? v.map(clean) : v);
  return Object.fromEntries(Object.entries(result).map(([k, v]) => [k, FREE_TEXT.has(k) ? clean(v) : v]));
}
function withoutSecret(value, secret, mark = '[PSID]') {
  if (!secret) return value;
  const hex = Buffer.from(secret, 'ascii').toString('hex');
  const forms = [secret, hex, hex.toUpperCase()];
  const walk = (v) => (typeof v === 'string' ? forms.reduce((t, f) => t.split(f).join(mark), v)
    : Array.isArray(v) ? v.map(walk) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)])) : v);
  return walk(value);
}
// What the record keeps about a SATA or SAS job beside the common fields.
const driveFields = (job) => (job.family ? { family: job.family, action: job.action, flowJobId: job.flowJobId ?? null, methodId: job.method?.method ?? null, resolvedBy: job.resolvedBy ?? null,
  driveKey: job.driveKey } : {});
const record = (job) => ({ ...driveFields(job), id: job.id, state: job.state, method: job.methodId, label: job.method?.label ?? null, assurance: job.method?.assurance ?? null, claim: job.claim ?? null,
  experimental: labelOf(job),
  device: { model: job.device.model ?? null, shownModel: job.device.shownModel ?? null, serial: job.device.serial ?? null, path: job.device.path ?? null }, startedAt: job.startedAt, finishedAt: job.finishedAt,
  savedBlocks: job.savedBlocks ?? null, recordSaveError: job.recordSaveError ?? null, certificateError: job.certificateError ?? null, owner: job.owner ?? null,
  result: job.result ? { ...(job.result.unitsChanged === true ? { unitsChanged: true } : {}), ok: job.result.ok ?? null, stopped: job.result.stopped ?? null, stillRunning: job.result.stillRunning === true, sent: job.result.sent ?? null, commandState: job.result.commandState ?? null, markersWritten: job.result.markersWritten ?? null, markersRestored: job.result.markersRestored ?? null, savedBlocks: job.result.savedBlocks ?? null, savedBlocksDeleted: job.result.savedBlocksDeleted ?? null, savedBlocksNote: job.result.savedBlocksNote ?? null, result: job.result.result ?? null, error: job.result.error ?? null, warnings: job.result.warnings ?? [], ...(job.family ? { nextActions: job.result.nextActions ?? [], instructions: job.result.instructions ?? '', ...driveStates(job.result) } : {}) } : null, certificate: job.certificate ?? null });

// With a drive family, so that the fields of a SATA or SAS job, which recovery needs, are among them.
const RECORD_FIELDS = Object.freeze(Object.keys(record({ device: {}, family: 'ata' })));
// Only the fields this app records, taken from a stored record before it is saved again: the file is another
// account's to write, and what root saves from it must not be able to pass for anything else (linux-tcg.js saved blocks).
const appFields = (rec) => Object.fromEntries([...RECORD_FIELDS, 'note', 'interrupted', 'resolvedBy'].filter((k) => Object.hasOwn(rec, k)).map((k) => [k, rec[k]]));

// Live progress of a Windows sanitize: the executor's own call returns only when the drive has finished, so a second,
// read-only query follows it. It starts when the command goes out (ready). Short waits first; after two minutes one read
// every two minutes, because polling can slow a sanitize (NVMe Base 8.1.27). Ends with the erase; a failed read leaves
// the last number in place. onProgress gets the drive's own percentage, never an estimate.
export const SANITIZE_READ_MS = Object.freeze({ short: 2000, slow: 120000, slowAfter: 120000 });
export async function followSanitize({ read, onProgress, done, ready = () => true, wait = (ms) => new Promise((r) => { const t = setTimeout(r, ms); t.unref?.(); }), idleMs = 500, firstMs = 1000, shortMs = SANITIZE_READ_MS.short, slowMs = SANITIZE_READ_MS.slow, slowAfterMs = SANITIZE_READ_MS.slowAfter }) {
  while (!ready()) { await wait(idleMs); if (done()) return; }
  let waited = 0, next = firstMs;
  while (true) {
    await wait(next); waited += next;
    if (done()) return;
    const p = await read().catch(() => null);
    if (done()) return;
    if (p?.running && Number.isFinite(p.percent)) onProgress(Math.min(p.percent, 100));
    next = waited >= slowAfterMs ? slowMs : shortMs;
  }
}

// Passes on each stage the first time it is reported. A layer may repeat an earlier step's call while it cleans up,
// and that must not move the view's stopping point back to that step.
export function firstEntries(pass) {
  const seen = new Set();
  return (e) => { if (seen.has(e.stage)) return; seen.add(e.stage); pass(e); };
}

// What a SATA or SAS result says about the disk and the password, kept with the job. passwordInDoubt: the flow offers
// the saved password of its job next to typing one, so it is used only when the user asks for it.
export function driveStates(result) {
  const next = result?.nextActions ?? [];
  // null: the layer could not read whether the disks are offline.
  return { diskOffline: result?.diskOffline === null ? null : result?.diskOffline === true, passwordMayBeSet: result?.passwordMayBeSet === true, passwordInDoubt: next.includes('unlock-disable') && next.includes('enter-password') };
}

// Whether a result says what state the drive is in. A refusal or a failure carries an error and names nothing to do
// next, or only to look again; a reading that found nothing to do carries neither.
export function drivesStateRead(result) {
  if (!result) return false;
  const next = result.nextActions ?? [];
  return next.some((a) => !['read-again', 'wait', 'settle'].includes(a)) || (!next.length && !result.error);
}

export function createJobRunner({ platform = process.platform, executors, query, plan, isAdmin, monitor = null, explainHeld = null, store = null, now = () => new Date(), tmp = dataPath('tmp'), runDir = makeRunDir, removeRun = removeRunDir, removeFile = (f) => rm(f, { force: true }), writeStop = (f) => writeFileFs(f, 'stop', { flag: 'wx' }), makeDir = async (d) => { if (d === dataPath('tmp')) dataDir('tmp'); else await mkdir(d, { recursive: true }); }, readText = async (p) => readPlain(p), linuxSavedPath = tcgSavedPathHere, operator = os.userInfo?.().username ?? null, host = os.hostname?.() ?? null, toolVersion = VERSION, sanitizeWait, owner = PROCESS_OWNER, isOwnerAlive = ownerAlive, certify = buildCertificate, desk = createSecretDesk(), passwordFileOf = () => null, busy = () => null }) {
  const jobs = new Map();
  const activeDisks = new Map();
  const startingDisks = new Set();
  // A job is keyed by the drive's serial (its UniqueId when it reports no serial), never by the disk number:
  // numbers move on hot-plug and can be reused by another drive. A drive with neither key is refused in start().
  const diskKey = (d) => { const s = String(d?.serial || d?.reportedUniqueId || '').trim().toUpperCase(); return s ? `ident:${s}` : ''; };
  // Rejects when the record cannot be written; the callers decide (intent: refuse; final: report).
  const persist = async (job) => { if (store) await store.save(record(job)); };

  // The per-disk slot is taken before any await, so two requests on the same disk cannot both pass
  // the checks, while distinct drives can run concurrently.
  async function start(req) {
    const key = diskKey(req?.device);
    if (!key) return { error: 'The drive reports no serial or UniqueId; refusing.', status: 409 };
    if (activeDisks.has(key) || startingDisks.has(key)) return { error: 'An erase job is already running or starting on this disk.', status: 409 };
    startingDisks.add(key);
    try { return await startChecked(req, key); } finally { startingDisks.delete(key); }
  }
  async function startChecked({ device, methodId, confirm, expected = null, psid = null, standard = null, verify = null, claim = null }, key) {
    { const why = confirmError(confirm); if (why) return { error: why, status: 400 }; }
    const std = methodId === 'overwrite' ? getStandard(standard ?? DEFAULT_STANDARD) : null;
    if (methodId === 'overwrite' && !std) return { error: 'Unknown overwrite standard.', status: 400 };
    const readBack = methodId === 'overwrite' ? verify ?? 'sample' : null;
    if (methodId === 'overwrite' && !OVERWRITE_VERIFY.includes(readBack)) return { error: 'Read-back must be sample, full or capacity.', status: 400 };
    if (readBack === 'capacity' && !std.passes.at(-1).random) return { error: 'The capacity check needs a standard whose last pass is random.', status: 400 };
    if (!GUIDED[platform]?.includes(methodId)) return { error: `Method ${methodId} is not available as a guided job on this platform.`, status: 400 };
    const m = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device.path || '');
    if (platform === 'win32' && !m) return { error: 'Windows disk number not reported.', status: 400 };
    if (!(await isAdmin())) return { error: platform === 'linux' ? 'Erase needs root. Start Flash Eraser with: sudo sh start-linux.sh --allow-erase.' : 'Erase needs an administrator. Start Flash Eraser as administrator with --allow-erase.', status: 403 };
    { const taken = busy(device); if (taken) return { error: taken, status: 409 }; }
    const info = await query(device, methodId);
    const fresh = plan(device, info);
    const method = fresh.methods.find((x) => x.method === methodId);
    if (!method?.available) return { error: `Method not available now: ${[...(method?.blockers ?? ['unknown method']), ...(method?.supportUnknown ? [`not known: ${method.supportUnknown}`] : [])].join(' ')}`, status: 409, selfTestRunning: fresh.selfTestRunning ?? null };
    const readNow = driveIdentity(device, identifySerialOf(info)), changed = sameDrive(expected, readNow);
    if (changed) return { error: changed, status: 409 };
    if (readNow.identifySerial && !expected.identifySerial) return { error: 'Read the drive data first, so the serial the drive answers with is shown.', status: 409 };
    const family = familyOf(methodId);
    if (family) return launchDrive({ device, key, family, action: 'erase', method, info, expected, claim });
    const comId = methodId.startsWith('tcg-') ? baseComId(info.tcg?.discovery) : null;
    if (methodId.startsWith('tcg-') && comId == null) return { error: 'No TCG base ComID in Level 0 Discovery.', status: 409 };
    if (methodId === 'tcg-psid-revert' && !(typeof psid === 'string' && PSID_RE.test(psid.trim()))) return { error: 'Type the PSID printed on the drive label (8 to 64 characters).', status: 400 };
    const id = randomUUID(), disk = m ? Number(m[1]) : null;
    // Progress: the Windows overwrite writes it from the elevated server with File.WriteAllText, which
    // follows links. The user's %TEMP% is writable without elevation, so a planted link there could turn
    // that write into an overwrite of any file. On Windows it goes to a new admin-only run folder
    // (elevated-paths.js, created atomically), never the temp folder. Linux writes by exclusive create
    // and rename (linux-overwrite.js).
    let progressPath = null, stopPath = null;
    if (platform === 'win32') {
      // The run folder is a Windows path (C:\ProgramData\...): join it with the Windows separator on every host.
      if (methodId === 'overwrite') { try { const run = runDir(id); progressPath = path.win32.join(run, 'progress.json'); stopPath = path.win32.join(run, 'stop'); } catch (e) { return { error: `Could not create the admin-only run folder: ${e.message}`, status: 500 }; } }
    } else { try { await makeDir(tmp); } catch (e) { return { error: `Could not create the app's data folder: ${e.message}`, status: 500 }; } progressPath = path.join(tmp, `flash-eraser-job-${id}.json`); }
    const RB = { sample: 'sampled read-back', full: 'every block read back', capacity: 'capacity check' };
    const extra = std && (std.passes.length > 1 ? method.standards?.list.find((x) => x.id === std.id)?.experimental : readBack === 'capacity' ? method.standards?.capacityExperimental : null);
    const job = { id, state: 'running', methodId, method: std ? { ...method, ...(extra ? { experimental: extra } : {}), label: `${method.label}: ${std.name}, ${RB[readBack]}`, standard: standardSummary(std, { sizeBytes: device.size ?? null }), verify: readBack } : method, device, startedAt: now().toISOString(), finishedAt: null, progressPath, stopPath, stoppable: methodId === 'overwrite', stopping: false, result: null, certificate: null, owner: { ...owner } };
    if (platform === 'win32' && (methodId.startsWith('win-format-') || methodId.startsWith('sanitize-') || methodId.startsWith('tcg-'))) job.savedBlocks = path.join(dataPath('jobs'), `${id}.markers.json`);
    if (platform === 'linux' && methodId.startsWith('tcg-')) { try { job.savedBlocks = linuxSavedPath(id); } catch (e) { return { error: `Refusing to start: the folder for the saved blocks cannot be used (${e.message}).`, status: 500 }; } }
    // Intent record before the command: without it a crash mid-job leaves no "interrupted" record,
    // so a job whose record cannot be written does not start. The slot is still held by `starting`.
    try { await persist(job); } catch (e) {
      if (platform === 'win32' && progressPath) { try { removeRun(id); } catch { /* swept at a later server start */ } }
      return { error: `Refusing to start: the job record could not be written (${e.message}). Check that the app's data\\jobs folder is writable.`, status: 500 };
    }
    jobs.set(id, job); activeDisks.set(key, job);
    const samples = []; let thresholds = {}, mon = null;
    const stopMonitor = () => { try { mon?.stop(); } catch { /* sampler already gone */ } };
    if (monitor) { try { mon = monitor(device, { platform, intervalMs: 2000, onEvent: (e) => { if (e.kind === 'start') thresholds = e; else if (e.kind === 'sample') { samples.push(e); if (e.temperatureC != null) { job.temperatureC = e.temperatureC; job.temperatureAt = now().getTime(); if (job.finishedAt) stopMonitor(); } if (samples.length > 20000) samples.shift(); } } }); } catch { mon = null; } }
    // Every executor gets the drive as shown (expected). The Windows ones compare diskSerial and identifySerial, equal
    // to it here, and its model and size inside their own script before the first block is written.
    const diskSerial = device.serial || device.reportedUniqueId;
    const identifySerial = readNow.identifySerial ?? undefined;
    const runIt = methodId === 'overwrite' && platform === 'linux' ? () => executors.overwriteLinux(device.serial, { expected, standard: std.id, verify: readBack, progressPath, onLive, shouldStop: () => job.stopping })
      : platform === 'linux' && methodId.startsWith('tcg-') ? () => executors.tcgLinux(device.serial, { expected, flow: methodId === 'tcg-psid-revert' ? 'psid' : 'msid', psid: methodId === 'tcg-psid-revert' ? psid.trim() : null, jobId: id, onLive })
      : platform === 'linux' ? () => executors.eraseLinux(device.serial, methodId, { expected, onLive, onReading })
      : methodId === 'overwrite' ? () => executors.overwrite(disk, { diskSerial }, { dryRun: false, expected, progressPath, stopPath, standard: std.id, verify: readBack, onLive })
      : methodId.startsWith('win-format-') ? () => executors.format(disk, methodId, { diskSerial, identifySerial }, { dryRun: false, expected, backupId: id, onLive })
      : methodId.startsWith('tcg-') ? () => executors.tcg(disk, { diskSerial, identifySerial, comId, flow: methodId === 'tcg-psid-revert' ? 'psid' : 'msid', psid: methodId === 'tcg-psid-revert' ? psid.trim() : null }, { dryRun: false, expected, backupId: id })
      : () => executors.sanitize(disk, methodId, { diskSerial, identifySerial }, { dryRun: false, expected, backupId: id, onLive });
    const rec = liveRecorder({ size: device.size ?? null, estimate: sanitizeEstimate(info.logs?.sanitize, SANACT[methodId]) }), onLive = (e) => rec.event(e);
    const onReading = (pct) => { rec.reading(pct, now().toISOString()); job.drivePercent = pct; };
    // TCG Revert reports no stages: the page shows its plain progress bar for it.
    if (platform === 'linux') rec.live.route = LINUX_ROUTE[methodId === 'overwrite' ? 'overwrite' : 'erase'];
    job.live = (platform === 'win32' && !methodId.startsWith('tcg-')) || platform === 'linux' ? rec.live : null;
    // Only while the drive works on the command: the percentages stop with that stage.
    job.eraseDone = () => rec.done();
    job.stall = () => (rec.stage() === 'erase' ? rec.stall() : null);
    let sanitizeEnded = false;
    if (platform === 'win32' && methodId.startsWith('sanitize-') && executors.sanitizeProgress && identifySerial) {
      followSanitize({ read: async () => executors.sanitizeProgress(disk, identifySerial), onProgress: onReading, ready: () => rec.stage() === 'erase', done: () => sanitizeEnded || ['verify', 'restore', 'finish'].includes(rec.stage()), ...(sanitizeWait ? { wait: sanitizeWait } : {}) }).catch(() => {});
    }
    // Completion. The disk is released in finally, so no failure below (a throwing certificate builder
    // included) leaves it busy; the .catch keeps any failure from becoming an unhandled rejection.
    (async () => {
      try {
        let result;
        try { result = await runIt(); } catch (e) { result = { sent: null, ok: false, error: commandError(e) }; }
        sanitizeEnded = true;
        // One more temperature for the page after the job; the certificate keeps the ones taken during it.
        setTimeout(stopMonitor, AFTER_READING_MS).unref?.();
        job.conditions = summarizeConditions(samples, thresholds);
        result = withStall(result, rec.stall());
        if (methodId === 'tcg-psid-revert') result = withoutSecret(result, psid.trim());
        // Refused at the lock: say which program holds the drive (Windows, win-holders.js).
        if (explainHeld && platform === 'win32') { try { result = await explainHeld(result, disk); } catch { /* the refusal stands without a name */ } }
        job.result = result; job.finishedAt = now().toISOString();
        if (platform === 'linux' && result?.savedBlocks) job.savedBlocks = result.savedBlocks;
        if (result?.savedBlocksDeleted === true) job.savedBlocks = null; // nothing is left to put back
        // Same inputs as the certificate's claim (certificate.js buildCertificate), so job, record and certificate agree.
        job.claim = claimSummary(claimFromResult({ method: job.method?.method ?? job.methodId, result, planEvidence: job.method }));
        job.state = jobStateOf(job.claim);
        job.elapsedSeconds = Math.round((Date.parse(job.finishedAt) - Date.parse(job.startedAt)) / 1000);
        try { job.certificate = certify({ job, device: { ...device, firmware: info.identifyController?.firmware ?? device.firmware }, method: job.method, result, operator, host, toolVersion, now, conditions: job.conditions }); }
        catch (e) { job.certificate = null; job.certificateError = `The certificate could not be built: ${e.message}. The record and the drive's state are unchanged by this.`; }
        try { await persist(job); } catch (e) { job.recordSaveError = `The final job record was not saved: ${e.message}. Download the certificate now; after a restart this job will read as interrupted.`; }
      } catch (e) {
        job.recordSaveError = job.recordSaveError ?? `The job did not complete its bookkeeping: ${e.message}. Read the drive again before any new run.`;
      } finally {
        activeDisks.delete(key);
        // The progress file was only for the live view: remove it (Windows: the whole run folder).
        if (progressPath) { try { if (platform === 'win32') removeRun(id); else await removeFile(progressPath); } catch { /* swept at a later server start (app-data.js sweepData) */ } }
      }
    })().catch((e) => { job.recordSaveError = job.recordSaveError ?? `Job completion failed: ${e?.message ?? e}`; });
    return { jobId: id };
  }

  // A SATA or SAS job: an erase, or one recovery action. The layer reads the drive again and compares it with what the
  // window showed; the app sends nothing else to this disk until the job ends.
  async function launchDrive({ device, key, family, action, method, info, expected, operatorPassword = null, earlier = null, claim = null, label = null }) {
    // The other logical units a SAS job reaches, or may reach: this method's for an erase, any method's for a recovery.
    // Units the system could not identify are not among them: other jobs are not kept off those.
    const reach = family === 'scsi' ? Object.entries(info?.scsiErase?.units ?? {}).filter(([id]) => action !== 'erase' || id === method.method).flatMap(([, u]) => u.at ?? []) : [];
    if (reach.length && claim) { const why = await claim([...new Set(reach)]); if (why) return { error: why, status: 409 }; }
    const id = randomUUID();
    const job = { id, state: 'running', family, action, driveKey: key, methodId: action === 'erase' ? method.method : `${family}-${action}`, method: action === 'erase' ? method : { method: method?.method ?? null, label: label ?? RECOVERY_LABEL[action], assurance: null, warnings: [] },
      device, startedAt: now().toISOString(), finishedAt: null, progressPath: null, stopPath: null, stoppable: false, stopping: false, result: null, certificate: null, owner: { ...owner },
      flowJobId: family === 'scsi' ? id : earlier?.flowJobId ?? null };
    if (action !== 'erase' && family === 'scsi') job.flowJobId = earlier?.flowJobId ?? null;
    try { await persist(job); } catch (e) { return { error: `Refusing to start: the job record could not be written (${e.message}). Check that the app's data\\jobs folder is writable.`, status: 500 }; }
    jobs.set(id, job); activeDisks.set(key, job);
    const rec = liveRecorder({ size: device.size ?? null });
    rec.live.route = ROUTES[method?.method?.startsWith('ata-security') ? 'security' : 'sanitize'];
    const enter = firstEntries((e) => rec.event({ stage: e.stage, at: e.at, data: null }));
    const onLive = (e) => {
      if (e.data?.percent != null) onReading(e.data.percent);
      if (e.data?.notice) rec.live.notice = e.data.notice;
      enter(e);
    };
    const onReading = (pct) => { rec.reading(pct, now().toISOString()); job.drivePercent = pct; };
    job.live = action === 'inspect' ? null : rec.live;
    job.eraseDone = () => rec.done();
    job.stall = () => (rec.stage() === 'erase' ? rec.stall() : null);
    // The layer's job id is on record before the password can be set, so an interrupted job can be found by it.
    // Once the window has confirmed the password, the layer may have set it: from then on it is always shown.
    let given = false;
    const onSecret = async (flowJobId, text) => {
      job.flowJobId = flowJobId;
      try { await persist(job); } catch (e) {
        // A recovery shows a password the drive already holds: that must not depend on this record either.
        const refuse = action === 'erase' && !given;
        job.recordSaveError = `The job record could not be written (${desk.clean(String(e.message))}). ${refuse ? 'No password was set.' : 'The drive may hold the password that is shown here.'}`;
        if (refuse) return false;
      }
      const seen = await desk.offer(id, key, text, passwordFileOf(flowJobId));
      given ||= seen === true;
      return seen;
    };
    const request = { action, expected, onLive, shouldStop: () => job.stopping };
    const runIt = family === 'scsi'
      ? () => executors.scsi({ ...request, ...(action === 'erase' ? { method: method.method, jobId: id } : {}) })
      : () => executors.ata({ ...request, onSecret, ...(action === 'erase' || action === 'erase-again' ? { method: method.method } : {}), ...(action === 'erase' ? { jobId: id } : {}),
        // Unlock and erase again name no job: the layer then takes the newest password saved for the drive. A password in
        // doubt is never taken that way, so the job it was offered for is named.
        ...((action === 'settle' || (action === 'unlock-disable' && !operatorPassword && earlier?.result?.passwordInDoubt)) && earlier?.flowJobId ? { jobId: earlier.flowJobId } : {}), ...(operatorPassword ? { operatorPassword } : {}) });
    (async () => {
      try {
        let result;
        try { result = await runIt(); } catch (e) { result = { sent: null, ok: false, error: commandError(e) }; }
        if (desk.missed(id) && result.commandState !== 'sent') result = { ...result, ok: false, error: `${NOT_SHOWN_TEXT}${result.error ? ` ${result.error}` : ''}`, result: NOT_SHOWN_TEXT };
        result = desk.clean(result);
        if (family === 'ata' && result.jobId) job.flowJobId = result.jobId;
        if (operatorPassword) result = withoutTyped(result, operatorPassword.secret.reveal());
        job.result = result; job.finishedAt = now().toISOString();
        await conclude(job, result, info, expected);
        // A read that shows security disabled: a password held for this drive is of no more use.
        if (family === 'ata' && ((result.securityAfter?.enabled ?? result.security?.enabled) === false || result.passwordFile?.state === 'removed') && !result.passwordMayBeSet) desk.wipeDrive(key);
        try { await persist(job); } catch (e) { job.recordSaveError = `The final job record was not saved: ${e.message}. Download the certificate now; after a restart this job will read as interrupted.`; }
        await resolveEarlier(job, result);
      } catch (e) {
        job.recordSaveError = job.recordSaveError ?? `The job did not complete its bookkeeping: ${desk.clean(String(e.message))}. Read the drive again before any new run.`;
        if (job.state === 'running') job.state = 'unknown';
      } finally {
        operatorPassword?.secret.wipe();
        activeDisks.delete(key);
      }
    })().catch((e) => { job.recordSaveError = job.recordSaveError ?? `Job completion failed: ${e?.message ?? e}`; });
    return { jobId: id };
  }

  // The claim, the job state and the certificate. A read, an unlock and a status of an already ended job make no claim
  // about an erase and get no certificate.
  async function conclude(job, result, info, expected) {
    const erased = job.action === 'erase' || job.action === 'erase-again' || (job.action === 'settle' && result.sent === true && result.statusOnly !== true);
    if (!erased) {
      const done = result.ok === true || !result.error;
      job.state = done ? 'done' : result.commandState === 'unknown' ? 'unknown' : 'failed';
      return;
    }
    const methodId = result.method ?? job.method.method;
    const known = familyOf(methodId) ? methodId : job.method.method;
    const planned = job.action === 'erase' ? job.method : { ...plannedRow(job, info, known), method: known };
    job.claim = claimSummary(claimFromResult({ method: known, result, planEvidence: planned }));
    job.state = jobStateOf(job.claim);
    job.elapsedSeconds = Math.round((Date.parse(job.finishedAt) - Date.parse(job.startedAt)) / 1000);
    try {
      job.certificate = certify({ job: { ...job, methodId: known }, device: { ...job.device, identifySerial: expected.identifySerial ?? null, firmware: result.firmware ?? job.device.firmware }, method: planned, result, operator, host, toolVersion, now, conditions: null, readBefore: info });
    } catch (e) { job.certificate = null; job.certificateError = `The certificate could not be built: ${e.message}. The record and the drive's state are unchanged by this.`; }
  }

  // The plan row of the method a recovery concludes, for its label, scope and class.
  function plannedRow(job, info, methodId) {
    try { const row = plan(job.device, info).methods.find((x) => x.method === methodId); if (row) return row; } catch { /* the drive may not plan in this state */ }
    return { label: methodId, assurance: null, warnings: [] };
  }

  // Interrupted records of this drive are settled once a recovery has read the drive and leaves nothing to check.
  async function resolveEarlier(job, result) {
    if (!store || job.action === 'inspect' || result.stillRunning || (result.nextActions ?? []).some((a) => a === 'settle' || a === 'wait' || a === 'read-again')) return;
    if (!['passed', 'done', 'partly-checked', 'not-checked'].includes(job.state) && job.action !== 'settle') return;
    // A settle that was refused or failed did not read the drive.
    if (job.action === 'settle' && !drivesStateRead(result)) return;
    for (const r of await store.list()) {
      if (r.id === job.id || r.resolvedBy || r.driveKey !== job.driveKey) continue;
      if (r.state === 'interrupted' || r.state === 'unknown' || (r.state === 'running' && !jobs.has(r.id) && !isOwnerAlive(r.owner))) await store.save({ ...appFields(r), state: r.state === 'running' ? 'interrupted' : r.state, resolvedBy: job.id });
    }
  }

  // One recovery action. It is not gated on the plan's availability (a locked drive is blocked there); the word ERASE
  // is needed only for the action that erases.
  // savedPassword: this app holds a password it saved for the drive.
  async function recover({ device, family, action, methodId = null, confirm = null, expected = null, operatorPassword = null, jobId = null, claim = null, savedPassword = false }) {
    const key = diskKey(device);
    if (!key) return { error: 'The drive reports no serial or UniqueId; refusing.', status: 409 };
    if (!RECOVERY_ACTIONS[family]?.includes(action)) return { error: 'This recovery action does not apply to this drive.', status: 400 };
    if (action === 'erase-again') {
      const why = confirmError(confirm); if (why) return { error: why, status: 400 };
      if (!['ata-security-erase', 'ata-security-erase-enhanced'].includes(methodId)) return { error: 'Erase again needs an ATA Security Erase method.', status: 400 };
    }
    if (platform === 'win32' && !/^\\\\\.\\PhysicalDrive(\d+)$/.test(device.path || '')) return { error: 'Windows disk number not reported.', status: 400 };
    if (activeDisks.has(key) || startingDisks.has(key)) return { error: 'An erase job is already running or starting on this disk.', status: 409 };
    startingDisks.add(key);
    try {
      if (!(await isAdmin())) return { error: 'This needs an administrator (Windows) or root (Linux): start Flash Eraser with --allow-erase.', status: 403 };
      const taken = busy(device);
      if (taken) return { error: taken, status: 409 };
      const info = await query(device);
      const readNow = driveIdentity(device, identifySerialOf(info)), changed = sameDrive(expected, readNow);
      if (changed) return { error: changed, status: 409 };
      if (readNow.identifySerial && !expected.identifySerial) return { error: 'Read the drive data first, so the serial the drive answers with is shown.', status: 409 };
      // The app's job being recovered: the one named, else the newest of this drive that is not settled.
      const known = store ? await store.list() : [];
      const mine = known.filter((r) => r.driveKey === key && !r.resolvedBy && r.family === family && r.action !== 'inspect').sort((a, b) => String(b.startedAt).localeCompare(String(a.startedAt)));
      const earlier = mine.find((r) => r.id === jobId) ?? mine[0] ?? null;
      const method = methodId ? { method: methodId } : earlier?.methodId ? { method: earlier.methodId } : null;
      // "Again" is for a drive this app has erased, or holds a password of. Another one is erased with its password.
      const first = action === 'erase-again' && !savedPassword && !known.some((r) => r.driveKey === key && r.family && r.action === 'erase');
      return await launchDrive({ device, key, family, action, method, info, expected, operatorPassword, earlier, claim, ...(first ? { label: 'Erase with this password' } : {}) });
    } finally { startingDisks.delete(key); }
  }

  // The password the window shows, and its word that it has shown it.
  const secret = (id) => desk.read(id);
  const secretShown = (id, showing) => desk.shown(id, showing);

  // Only an overwrite can be stopped, between chunks. The Windows script looks for the stop file, then unlocks the
  // volumes and brings the disk online itself; the Linux overwrite runs in this process and reads job.stopping, so no
  // file another local program could create ends it. A sanitize, Format or Revert runs inside the drive to its end.
  const canStop = (job) => job.state === 'running' && job.stoppable && job.live?.stages.at(-1)?.id !== 'finish';
  async function stop(id) {
    const job = jobs.get(id);
    if (!job) return { error: 'No such job.', status: 404 };
    if (!canStop(job)) return { error: job.state === 'running' ? 'This erase cannot be stopped; it ends on its own.' : 'This job has already ended.', status: 409 };
    try { if (job.stopPath) await writeStop(job.stopPath); } catch (e) { if (e.code !== 'EEXIST') return { error: `The stop request could not be written: ${e.message}`, status: 500 }; }
    job.stopping = true; return { stopping: true };
  }

  async function status(id) {
    const job = jobs.get(id);
    if (!job) return null;
    let progress = null;
    if (job.state === 'running' && job.drivePercent != null) progress = { phase: 'erasing inside the drive', written: job.drivePercent, size: 100 };
    else if (job.state === 'running') { try { progress = JSON.parse(await readText(job.progressPath)); } catch { progress = null; } }
    const state = job.family && activeDisks.get(job.driveKey) === job ? 'running' : job.state; // until its records are written
    return { ...(job.family ? { family: job.family, action: job.action, ...desk.status(job.id), security: job.result?.securityAfter ?? job.result?.security ?? null } : {}), id: job.id, state, method: job.methodId, label: job.method.label, experimental: labelOf(job), drive: job.device.shownModel || job.device.model || null, serial: job.device.serial ?? null, path: job.device.path ?? null, assurance: job.method.assurance, claim: job.claim ?? null, startedAt: job.startedAt, finishedAt: job.finishedAt, progress, now: now().toISOString(), keepPowered: (job.state === 'running' ? job.eraseDone() && !job.stopping : reportedDone(job.result)) ? KEEP_POWERED : null, live: job.live ? { ...job.live, stall: job.state === 'running' ? job.stall() : null, temperatureC: job.temperatureC ?? null, temperatureAt: job.temperatureAt ? new Date(job.temperatureAt).toISOString() : null, fullReadBack: job.method.verify != null && job.method.verify !== 'sample', readEveryMs: platform === 'win32' ? SANITIZE_READ_MS : null } : null, canStop: canStop(job), stopping: job.stopping,
      result: job.result ? { ...(job.result.unitsChanged === true ? { unitsChanged: true } : {}), ok: job.result.ok, stopped: job.result.stopped ?? null, stillRunning: job.result.stillRunning === true, written: job.result.written ?? null, commandState: job.result.commandState ?? null, markersWritten: job.result.markersWritten ?? null, savedBlocks: job.result.savedBlocks ?? null, savedBlocksDeleted: job.result.savedBlocksDeleted ?? null, savedBlocksNote: job.result.savedBlocksNote ?? null, result: job.result.result ?? null, error: job.result.error ?? null, warnings: job.result.warnings ?? [], ...(job.family ? { nextActions: job.result.nextActions ?? [], instructions: job.result.instructions ?? '', verify: job.result.verify ?? null, ...driveStates(job.result), passwordRemoved: job.result.passwordRemoved === true, notice: job.result.notice ?? null } : {}) } : null, certificateReady: Boolean(job.certificate), certificateError: job.certificateError ?? null, recordSaveError: job.recordSaveError ?? null };
  }
  function certificate(id, format = 'json') {
    const c = jobs.get(id)?.certificate; if (!c) return null;
    return format === 'html' ? { type: 'text/html; charset=utf-8', body: certificateHtml(c) } : { type: 'application/json', body: JSON.stringify(c, null, 2) };
  }
  // Persisted jobs not known to this runner: a record still "running" whose owner is gone was cut off
  // by a restart (ownerAlive); one whose owner may still run is shown as running.
  async function list() {
    const disk = store ? await store.list() : [];
    const mem = new Set(jobs.keys());
    const alive = (o) => { try { return isOwnerAlive(o); } catch { return true; } };
    const old = disk.filter((r) => !mem.has(r.id)).map((r) => (r.state !== 'running' ? r
      : alive(r.owner) ? { ...r, note: `Started by another Flash Eraser process (pid ${r.owner?.pid ?? '?'}) that may still be running: that pid is in use or could not be checked.` }
      : { ...r, state: 'interrupted', note: stoppedNote(r) }));
    return [...[...jobs.values()].map(record), ...old].sort((a, b) => String(b.startedAt).localeCompare(String(a.startedAt)));
  }
  // Whether the newest job of this drive that read its state left it with a failed sanitize.
  async function sanitizeFailed(device) {
    const key = diskKey(device);
    if (!key) return false;
    // A job that was refused, or still has to look, says nothing about the drive's state.
    const last = (await list()).find((r) => r.driveKey === key && drivesStateRead(r.result));
    return last?.result.nextActions?.includes('sanitize-again') === true;
  }
  return { start, recover, sanitizeFailed, secret, secretShown, stop, status, certificate, list, busy: (device = null) => (device ? activeDisks.has(diskKey(device)) || startingDisks.has(diskKey(device)) : activeDisks.size > 0 || startingDisks.size > 0) };
}

// Windows: is this process elevated? (S-1-5-32-544 in the token, via whoami /groups is avoided;
// a PowerShell principal check is reliable and read only.)
export async function windowsIsAdmin(execute) {
  try {
    const { stdout } = await execute('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'], { timeout: 15000, windowsHide: true });
    return String(stdout).trim() === 'True';
  } catch { return false; }
}
