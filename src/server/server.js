import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { discover, assessment, inventoryWarnings } from '../drives/devices.js';
import { queryLinuxHealth, queryWindowsHealth, queryWindowsTemp } from '../drives/health.js';
import { createServiceClient } from './service-client.js';
import { queryLinuxNvmeCapabilities } from '../drives/capabilities.js';
import { queryNvme, querySelfTestPoll, querySanitizeProgress, resolveLinuxController } from '../drives/nvme-query.js';
import { sendAdmin } from '../drives/passthru.js';
import { selfTestCommand, selfTestReadiness, describeSelfTestLog, SELF_TEST_CODES } from '../drives/selftest.js';
import { helperArgs as selfTestHelperArgs, SERIAL_RE as SELF_TEST_SERIAL_RE } from '../../tools/selftest-elevated.mjs';
import { planErase } from '../erase/erase-plan.js';
import { linuxExclusiveOpen } from '../erase/target-prep.js';
import { queryOsInfo } from './os-info.js';
import { queryAtaDrive, bindAtaReader, ataPlanInputs } from '../ata/ata-query.js';
import { readSasDrive, readUsbAta } from '../drives/drive-read.js';
import { runScsi as runScsiWindows } from '../windows/win-scsi-io.js';
import { runScsi as runScsiLinux } from '../linux/linux-scsi-io.js';
import { runAta as runAtaWindows } from '../windows/win-ata-run.js';
import { runAta as runAtaLinux } from '../linux/linux-ata-run.js';
import { createWinAtaStore } from '../windows/win-ata-store.js';
import { createLinuxAtaStore } from '../linux/linux-ata-store.js';
import { Secret } from '../ata/ata-secret.js';
import { openWindowsAtaSession } from '../windows/win-ata.js';
import { readLinuxAtaRead, readLinuxAtaRegs } from '../linux/linux-ata-read.js';
import { busFamily } from '../ata/ata.js';
import { controllerModelFromPci } from '../drives/controller-id.js';
import { hardwareView, SPEC_LABELS } from '../drives/controller-specs.js';
import { observeIdentity } from '../drives/identity.js';
import { sameReportedIdentifier } from '../drives/identifiers.js';
import { listenSafe } from './listen-safe.js';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { randomUUID } from 'node:crypto';
import { startMonitor } from '../drives/monitor.js';
import { queryTrim } from '../drives/trim.js';
import { assessEncryption } from '../drives/encryption.js';
import { readFile as readFileFs, unlink } from 'node:fs/promises';
import { createJobRunner, windowsIsAdmin, GUIDED, fileJobStore, recoverInterruptedJobs, familyOf } from '../erase/erase-jobs.js';
import { runOverwrite } from '../windows/win-overwrite.js';
import { runLinuxOverwrite } from '../linux/linux-overwrite.js';
import { runLinuxErase } from '../erase/erase-exec.js';
import { runLinuxTcgRevert } from '../linux/linux-tcg.js';
import { summarizeScan, runScan, MODES, getMode } from '../scan/media-scan.js';
import { runHolders, runEject, runPrepare, validatePrepare, FILESYSTEMS, STYLES } from '../drives/drive-tools.js';
import { OPTION_HELP, LINUX_FS, TABLES, validateFormat } from '../drives/format-options.js';
import { holdersLinux, unmountLinux, powerOffLinux, prepareLinux, DISK_RE as LINUX_DISK_RE } from '../linux/linux-drive.js';
import { runLinuxScan } from '../linux/linux-scan.js';
import { runWindowsPrep } from '../windows/win-prep.js';
import { explainHeld } from '../windows/win-holders.js';
import { shownDrive, confirmError, sameDrive, driveIdentity, identifySerialOf } from '../erase/erase-confirm.js';
import { savedUnchecked } from '../linux/linux-job-place.js';
import { createSession, consoleGate, pageAccess, readWindowKey, writePageFile, rootApproval, openInBrowser, SESSION_HEADER, TICKET_MS } from './session.js';
import { encodeKnown } from '../drives/helper-disks.js';
import { scanPaths, elevatedScanPaths, helperArgs as scanHelperArgs } from '../../tools/scan-elevated.mjs';
import { runDirPath, removeRunDir, cleanServerEnv, elevatedStartPs, newRunToken, checkRunResult, launchLimits, SERIAL_RE } from './elevated-paths.js';
import { existsSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { dataDir, ensureDir, useAppTemp, sweepData, sweepPayloads, holdDir, readPlain, WINDOW_FOLDERS } from './app-data.js';
import { restartAsAdmin, reportOpened } from './restart-admin.js';
import { writeFile as writeFileFs } from 'node:fs/promises';
import { runWindowsErase, defaultRoute } from '../windows/win-erase.js';
import { readNvmeStack } from '../windows/win-stack.js';
import { runWindowsFormat } from '../windows/win-format.js';
import { runWindowsTcgRevert } from '../windows/win-tcg.js';
import { handleTcgLock } from '../tcg/tcg-lock-route.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { atWorkRefusal, busyForErase, lookEach, watchAtWork } from '../linux/linux-at-work.js';
// Drive decoders give sector counts as BigInt, which JSON cannot carry: they go out as digits.
const wholeNumbers = (key, value) => (typeof value === 'bigint' ? String(value) : value);
const MONITOR_MAX_MS = 12 * 3600 * 1000;
// Every request re-reads the drives and re-checks identity (sameReportedTarget), so the snapshot
// only has to prove the page saw the same drive recently.
const SNAPSHOT_MAX_MS = 30 * 60 * 1000;
const CLOCK_STEP_MS = 60 * 1000;
// A self-test status poll may use an older snapshot (an extended test can outlast 30 minutes):
// it is read only and re-checks the drive's identity on every read.
const SELF_TEST_POLL_MAX_MS = 24 * 60 * 60 * 1000;
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const POSTS = ['/api/erase', '/api/erase/secret', '/api/erase/recover', '/api/erase/stop', '/api/scan', '/api/scan/stop', '/api/drive/action', '/api/drive/tcg-lock', '/api/selftest', '/api/elevate', '/api/session', '/api/session/resume'];
const staticFiles = new Map([['/', ['index.html','text/html; charset=utf-8']], ['/session-ui.js',['session-ui.js','text/javascript; charset=utf-8']], ['/confirm-ui.js',['confirm-ui.js','text/javascript; charset=utf-8']], ['/flash-eraser.ico',['flash-eraser.ico','image/x-icon']], ['/app.js',['app.js','text/javascript; charset=utf-8']], ['/style.css',['style.css','text/css; charset=utf-8']], ['/glossary.js',['glossary.js','text/javascript; charset=utf-8']], ['/monitor-ui.js',['monitor-ui.js','text/javascript; charset=utf-8']], ['/erase-ui.js',['erase-ui.js','text/javascript; charset=utf-8']], ['/drive-ui.js',['drive-ui.js','text/javascript; charset=utf-8']], ['/erase-live-ui.js',['erase-live-ui.js','text/javascript; charset=utf-8']], ['/tools-ui.js',['tools-ui.js','text/javascript; charset=utf-8']], ['/scan-ui.js',['scan-ui.js','text/javascript; charset=utf-8']], ['/admin-start.js',['admin-start.js','text/javascript; charset=utf-8']]]);
// sasDecides: the request goes to the SAS layer, which reads each disk's designator and address.
function sameReportedTarget(before, devices, sasDecides = false) {
  const matches = devices.filter(d => d.id && d.id === before.id);
  if (matches.length !== 1) return false;
  const device = matches[0];
  const same = ['id', 'path', 'serial', 'reportedUniqueId', 'model', 'size'].every(key => device[key] === before[key]);
  const conflicts = devices.filter(d => sameReportedIdentifier(device.serial, d.serial) || sameReportedIdentifier(device.reportedUniqueId, d.reportedUniqueId));
  // SAS disks can share these: two paths to one drive, or the logical units of one.
  const sas = sasDecides && conflicts.length > 1 && conflicts.every(d => busFamily(d.bus) === 'scsi' && d.reportedUniqueId);
  return Boolean(same && (device.serial || device.reportedUniqueId) && (conflicts.length === 1 || sas));
}
// One lease per disk for everything that uses the disk for a long time or changes it: erase jobs,
// Media scans, drive actions (offline, online, eject, prepare) and self-test commands.
// A lease is keyed by every identifier the inventory reports for the disk (id, path, serial, unique
// id; identifiers compared trimmed and upper case as in identifiers.js), so the same disk under a
// moved number or a second entry with the same serial still collides. acquire() checks and takes all
// keys in one synchronous step; callers take it before their first await after the snapshot lookup,
// so two requests cannot both pass. holdWhile(fn) keeps the lease past the request (an erase job runs
// on after its 202) until fn() returns false; a check that throws keeps the disk leased.
export function createDiskLeases() {
  const held = new Map();
  const live = (l) => { if (!l || l.released) return false; if (!l.until) return true; try { return Boolean(l.until()); } catch { return true; } };
  const keysOf = (d) => [d?.id && `id:${d.id}`, d?.path && `path:${d.path}`, ...[d?.serial, d?.reportedUniqueId].filter((v) => typeof v === 'string' && v.trim()).map((v) => `ident:${v.trim().toUpperCase()}`)].filter(Boolean);
  function acquire(device, kind) {
    const keys = keysOf(device);
    if (!keys.length) return { error: 'The disk reports no identifier to lock it by.' };
    // Drop every ended lease first: an erase job that ended while no request looked at its disk.
    for (const [k, l] of held) if (!live(l)) held.delete(k);
    for (const k of keys) { const l = held.get(k); if (l) return { error: `Another operation (${l.kind}) is already running on this disk; try again after it ends.`, holder: l.kind }; }
    const lease = { kind, released: false, until: null,
      release() { if (lease.released) return; lease.released = true; for (const k of keys) if (held.get(k) === lease) held.delete(k); },
      holdWhile(fn) { lease.until = fn; },
      // The same lease over one more disk; it ends, and is quiet, with the rest of it.
      extend(other) {
        const more = keysOf(other);
        for (const k of more) { const l = held.get(k); if (l !== lease && live(l)) return { error: `Another operation (${l.kind}) is already running on`, holder: l.kind }; }
        for (const k of more) if (held.get(k) !== lease) { held.set(k, lease); keys.push(k); }
        return lease;
      } };
    for (const k of keys) held.set(k, lease);
    return lease;
  }
  // Read only, for the device list's "In use" badge: the kind of the live lease on any of the disk's
  // identifiers, else null. Changes nothing (ended leases are dropped by the next acquire).
  function holder(device) {
    for (const k of keysOf(device)) { const l = held.get(k); if (live(l)) return l.kind; }
    return null;
  }
  // The kind of a live lease on any disk, an erase first, else null.
  function running() { const kinds = [...held.values()].filter(live).map((l) => l.kind); return kinds.includes('erase') ? 'erase' : kinds[0] ?? null; }
  // A SATA or SAS job sends its disk commands alone: while its lease is marked quiet, nothing else is sent there.
  const quiet = (device) => keysOf(device).some((k) => { const l = held.get(k); return live(l) && l.quiet === true; });
  const anyQuiet = () => [...held.values()].some((l) => live(l) && l.quiet === true);
  const sameDisk = (a, b) => { const keys = keysOf(b); return keysOf(a).some((k) => keys.includes(k)); };
  return { acquire, holder, running, quiet, anyQuiet, sameDisk };
}
// The lease kinds as the device list reports them (GET /api/devices `leased`).
const LEASED_AS = { erase: 'erase', scan: 'scan', 'self-test': 'selftest', 'drive action': 'drive-action' };
// Prepare for use can work on an image file instead of the disk only on Linux.
export const prepareImageRefusal = (platform, argv) => (platform === 'win32' && argv.some((a) => a === '--prepare-image' || a.startsWith('--prepare-image='))
  ? '--prepare-image is not available on Windows: prepare for use always works on the selected disk. Start Flash Eraser without it.' : null);

// The image file of --prepare-image, written with a space or with =; null without the option.
export function prepareImageArg(argv) {
  const joined = argv.find((a) => a.startsWith('--prepare-image='));
  if (joined) return joined.slice('--prepare-image='.length);
  const at = argv.indexOf('--prepare-image');
  return at > 0 ? argv[at + 1] : null;
}

export function createServer({ discoverDevices = discover, linuxHealth = queryLinuxHealth, windowsHealth = queryWindowsHealth, windowsTemp = queryWindowsTemp, linuxCapabilities = queryLinuxNvmeCapabilities, nvmeQuery = queryNvme, osInfo = queryOsInfo, exclusiveCheck = linuxExclusiveOpen, platform = process.platform, now = Date.now, monitor = startMonitor, allowErase = false, jobs = null, trimQuery = queryTrim, ataWindowsOpen = openWindowsAtaSession, ataLinuxRead = readLinuxAtaRead, elevatedRead = null, session: sessionStore = null, jobStore = null, scanRunner = null, scanImage = null, scanDir = null, driveTools = null, linuxTools = null, prepareImage = null, selfTestRunner = null, selfTestSend = sendAdmin, selfTestPoll = querySelfTestPoll, isRoot = () => process.getuid?.() === 0, resolveController = resolveLinuxController, isAdmin = false, elevatedLaunch = null, runsDir = null, newRunId = randomUUID, helperLateMs = 15 * 60 * 1000, helperPollMs = 2000, helperStopDir = null, serviceClient = null, eraseExecutors = null, restart = restartAsAdmin, nvmeStack = null, sasRead = readSasDrive, usbAtaRead = readUsbAta, adminCheck = null, secretDesk = null, passwordFileOf = null, ataRead = null, savedPasswordOf = null, ataRun = null, silenceMs = 5000, savedUncheckedOf = null, atWork = null, openExclusive = null, closeExclusive = undefined } = {}) {
  if (platform === 'win32' && prepareImage) throw new Error(prepareImageRefusal(platform, ['--prepare-image']));
  // The age of a drive list. The clock of the system can be set back while a list is shown, so the age comes from a clock
  // that only goes forward. That one can stand still while the computer sleeps, so the system clock counts as well, and
  // more than a small step back of it ends the list.
  const steady = now === Date.now ? () => performance.now() : now;
  const expired = (list, max = SNAPSHOT_MAX_MS) => {
    if (!list) return true;
    const age = steady() - list.taken, byClock = now() - list.timestamp;
    return !(age >= 0 && age <= max && byClock >= -CLOCK_STEP_MS && byClock <= max);
  };
  const QUIET_TEXT = 'An erase is running on this disk, so nothing else is sent to it. Try again when it ends.';
  // While a SATA or SAS job runs, its disk is left out of the listing and shown as it was last read; every other disk
  // is read fresh. own: the disk a job's layer is about to check, which it must read.
  let lastDevices = null;
  const listing = new Set();
  const diskNumber = (d) => { const m = /PhysicalDrive(\d+)$/.exec(d?.path || ''); return m ? Number(m[1]) : null; };
  const listDevices = async (own = null) => {
    const quiet = (lastDevices ?? []).filter((d) => leases.quiet(d) && !(own && leases.sameDisk(d, own)));
    const skip = quiet.map(diskNumber).filter((n) => n !== null);
    const entry = { skip, run: Promise.resolve().then(() => discoverDevices(skip.length ? { skip } : undefined)) };
    listing.add(entry);
    let fresh;
    try { fresh = await entry.run; } finally { listing.delete(entry); }
    lastDevices = quiet.length ? [...fresh.filter((d) => !quiet.some((q) => leases.sameDisk(d, q))), ...quiet] : fresh;
    return lastDevices;
  };
  // Linux drive tools; prepareImage (dev only, --prepare-image) sends prepare to an image file instead of the disk.
  const lt = { holders: holdersLinux, unmount: unmountLinux, powerOff: powerOffLinux, prepare: prepareLinux, ...(linuxTools ?? {}) };
  const dt = { holders: runHolders, prep: (disk, action, serial) => runWindowsPrep(disk, action, serial, { dryRun: false }), eject: runEject, prepare: runPrepare, ...(driveTools ?? {}) };
  const leases = createDiskLeases();
  // Linux: a job of another process (a second window, the command line). Its mark is looked at, never the drive.
  const otherJob = atWork ?? (platform === 'linux' && discoverDevices === discover ? (device) => atWorkRefusal(device, { listed: lastDevices ?? [] }) : () => null);
  // An exclusive open is tried only on a real disk, or with the opener a test brings.
  const tryOpen = openExclusive ?? (platform === 'linux' && discoverDevices === discover && !atWork ? openSync : null);
  const quietText = (device) => (leases.quiet(device) ? QUIET_TEXT : otherJob(device));
  const leasesQuiet = () => leases.anyQuiet();
  // Reads and monitor streams that are talking to a disk: a SATA or SAS job waits for them to end before it starts.
  const reading = new Set(), monitors = new Set();
  const track = async (device, fn, what = 'A read') => {
    const entry = { device, what, done: null };
    reading.add(entry);
    try { entry.done = fn(); return await entry.done; } finally { reading.delete(entry); }
  };
  // Waits until nothing is reading the disk. Returns null, or why the job must not start: an erase starts when the
  // button is pressed or not at all, never once something unattended happens to end.
  const silence = async (device) => {
    for (const m of monitors) if (leases.sameDisk(m.device, device)) m.finish();
    // Only the Windows listing asks the disks; lsblk reads what the kernel already holds.
    const number = diskNumber(device);
    const listings = () => (platform === 'win32' ? [...listing].filter((l) => !l.skip.includes(number)).map((l) => ({ what: 'A listing of the drives', done: l.run })) : []);
    const end = Date.now() + silenceMs;
    for (;;) {
      const busy = [...listings(), ...[...reading].filter((r) => leases.sameDisk(r.device, device))];
      if (!busy.length) return null;
      const left = end - Date.now();
      if (left <= 0) return `${busy[0].what} of this disk has not ended, so nothing was sent. Wait for it to end, then press again.`;
      let timer;
      await Promise.race([Promise.allSettled(busy.map((b) => b.done)), new Promise((done) => { timer = setTimeout(done, left); })]);
      clearTimeout(timer);
    }
  };
  // A SAS erase can reach other logical units of the drive. The job's lease takes them in, quiet like the drive itself,
  // before the job starts; at: their names as the drive layer lists them ('disk N' on Windows, the path on Linux).
  const holdUnits = (lease) => async (at) => {
    const units = at.map((name) => {
      const path = /^disk (\d+)$/.test(name) ? `\\\\.\\PhysicalDrive${name.slice(5)}` : name;
      return { name, device: (lastDevices ?? []).find((d) => d.path === path) ?? { path } };
    });
    for (const u of units) {
      const taken = lease.extend(u.device);
      if (taken.error) return `${taken.error} another logical unit of this drive (${u.name}), which this erase reaches. Nothing was sent; try again after it ends.`;
    }
    for (const u of units) { const stillRead = await silence(u.device); if (stillRead) return stillRead; }
    return null;
  };
  let restarting = false;
  // Media scan (read only). Default: tools/scan-elevated.mjs through a UAC prompt. scanImage (dev
  // only, --scan-image) scans an image file instead, without elevation, so the UI can be exercised.
  if (scanImage) scanImage = path.resolve(scanImage);
  // Linux: scan progress / stop files live in a private folder (mkdtemp: unpredictable name, mode 0700),
  // never directly in the shared /tmp (the server may run as root).
  // Scan progress, result and stop files go to the scans folder in the app's data folder (app-data.js)
  // and are deleted when the scan ends.
  const scanFolder = () => scanDir ?? dataDir('scans');
  // Elevated helpers (UAC): run folders in data\runs (runsDir: tests only), started through
  // elevatedStartPs (elevatedLaunch: tests only; it receives the node argv). helperStopDir (tests only): the
  // drive-letter stop folder put in the scan helper's argv in place of scanDir.
  const runDir = (id) => (runsDir ? runDirPath(id, runsDir) : runDirPath(id));
  const ensureRuns = () => { if (!runsDir) dataDir('runs'); };
  const dropRun = (id) => { const r = runsDir ? removeRunDir(id, { base: runsDir }) : removeRunDir(id); if (!r.removed) console.log(`Could not remove ${r.dir}: ${r.error}`); };
  const launch = elevatedLaunch ?? (async (nodeArgs, { timeout }) => { await promisify(execFile)('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', elevatedStartPs(process.execPath, nodeArgs)], { timeout, windowsHide: true }); });
  const launchError = (e, what) => (/cancel/i.test(String(e?.stderr || e?.message)) ? 'The administrator prompt was declined.' : `${what}: ${String(e?.stderr || e?.message).split('\n')[0]}`);
  // Result.json is used only when this launch wrote it. The run id is fresh and its folder
  // must not exist before the launch (the helper's atomic create refuses it too); the helper gets a
  // one-time random token on its command line and must echo it in result.json, so a result planted
  // by a process that never saw this launch is rejected. The token is on the helper's command line,
  // which another process of the same user may be able to read while the helper runs: it is a
  // freshness check, not proof against that user. The admin-only run folder (elevated-paths.js) is
  // the stronger guard.
  // Fix 6: when the launch wrapper times out (not a declined prompt), the UAC prompt may still be open
  // and the helper may start later and act on the disk. The failure then carries a non-enumerable
  // `late` promise that settles when the run folder's result.json appears (the folder is then removed)
  // or helperLateMs passes; a route that holds a disk lease keeps it until then.
  const lateMinutes = () => Math.max(1, Math.round(helperLateMs / 60000));
  const waitLate = (id, dir) => new Promise((resolve) => {
    const t0 = now();
    const tick = () => {
      if (existsSync(path.join(dir, 'result.json'))) { dropRun(id); return resolve('result'); }
      if (now() - t0 >= helperLateMs) return resolve('timeout');
      setTimeout(tick, helperPollMs).unref?.();
    };
    tick();
  });
  // The helper makes its run folder before it touches a disk, and refuses a path that exists. Taking the path first
  // means that an approval given later reads nothing. False when the helper already made it: it is running.
  const takeRunPath = (dir) => { try { writeFileSync(dir, '', { flag: 'wx' }); return true; } catch { return false; } };
  async function runHelper({ id = newRunId(), nodeArgs, timeout, what, fail, revokeLate = false }) {
    ensureRuns();
    const token = newRunToken(), dir = runDir(id);
    if (existsSync(dir)) return fail(`Refusing: the run folder ${dir} existed before the administrator helper started.`);
    // The latest the helper may begin: while this launch waits, and after it as long as the disk is kept for it.
    const limits = launchLimits(timeout + (revokeLate ? 0 : helperLateMs));
    try { await launch(nodeArgs(id, token, limits), { timeout }); } catch (e) {
      const declined = /cancel/i.test(String(e?.stderr || e?.message));
      const timedOut = !declined && (e?.killed === true || e?.signal != null || e?.code === 'ETIMEDOUT');
      if (!timedOut) return fail(launchError(e, what));
      if (revokeLate && takeRunPath(dir)) return fail(`${launchError(e, what)} The administrator prompt timed out. Approving it now reads nothing; try again.`);
      const r = fail(`${launchError(e, what)} The administrator prompt timed out and may still be open.`);
      if (r && typeof r === 'object') Object.defineProperty(r, 'late', { value: waitLate(id, dir), enumerable: false });
      return r;
    }
    // The run folder is deleted only once its result has been read: if only the wrapper failed, the
    // helper may still be running (a later server start sweeps what is left).
    let text; try { text = await readFileFs(path.join(dir, 'result.json'), 'utf8'); } catch { return fail(`${what}: no result.`); }
    dropRun(id);
    const c = checkRunResult(text, token);
    return c.error ? fail(c.error) : c.result;
  }
  // The drives as last listed, with the ones at work marked, for a helper that lists drives itself (helper-disks.js).
  const knownDrives = () => encodeKnown(lastDevices, (d) => leases.quiet(d));
  const runScanJob = scanRunner ?? (async ({ disk, devicePath, id, opts, serial, shouldStop = null }) => {
    if (platform === 'linux') { const p = scanPaths(scanFolder(), id); try { return await runLinuxScan(scanImage ?? devicePath, { ...opts, progressPath: p.progress, stopPath: p.stop, shouldStop }); } catch (e) { return { ok: false, error: e.code === 'EACCES' ? 'Reading the disk needs root: start Flash Eraser with sudo.' : e.message }; } }
    if (scanImage) { const p = scanPaths(scanFolder(), id); const r = await runScan({ file: scanImage }, { ...opts, progressPath: p.progress, stopPath: p.stop }); await writeFileFs(p.out, JSON.stringify(r.raw)); return r.raw; }
    const fail = (error) => ({ ok: false, error });
    const r = await runHelper({ id, timeout: 7 * 24 * 3600 * 1000, what: 'Scan failed', fail,
      nodeArgs: (runId, token, limits) => scanHelperArgs({ script: path.join(root, 'tools', 'scan-elevated.mjs'), disk, id: runId, stopDir: helperStopDir ?? scanFolder(), opts, serial, token, ...limits, known: knownDrives() }) });
    // The helper re-discovers the disk and refuses another serial; the server checks the
    // serial it reports too, so a verify scan is never credited to a different drive.
    if (r?.ok === true && r.serial !== serial) return fail(`The scan helper read a different drive (serial ${JSON.stringify(r.serial ?? null)}); result discarded.`);
    return r;
  });
  const scans = new Map(), activeScans = new Set();
  // Session key (session.js): an elevated server (administrator, root, or --allow-erase; erase-jobs.js refuses an
  // erase otherwise) starts or stops nothing for a program that does not have it. It also guards the scan, the
  // self-test and the administrator read: started from an elevated server they may show no UAC prompt.
  const elevated = Boolean(allowErase || isAdmin);
  const session = elevated ? sessionStore ?? createSession() : null;
  const NO_SESSION = 'This request did not come from the Flash Eraser window.';
  const sessionError = (req) => (session?.ok(req.headers[SESSION_HEADER]) ? null : NO_SESSION);
  const elevatedError = (req) => (elevated ? sessionError(req) : null);
  // Elevated read: a fixed read-only script started through a UAC prompt the user approves.
  const runElevated = elevatedRead ?? ((diskNumber) => runHelper({ revokeLate: true, timeout: 180000, what: 'Elevated read failed', fail: (error) => ({ error }),
    nodeArgs: (runId, token, limits) => [path.join(root, 'tools', 'elevated-read.mjs'), '--disk', String(diskNumber), '--id', runId, '--token', token, '--server', limits.server, '--until', limits.until] }));
  // Drive self-test (NVMe 14h): changes no user data, so it works without --allow-erase, but sending
  // the command needs administrator: one UAC prompt for tools/selftest-elevated.mjs on Windows (it
  // re-checks disk, serial, bus and readiness itself), root on Linux. Status reads are unprivileged.
  const runSelfTest = selfTestRunner ?? (({ disk, kind, serial }) => runHelper({ timeout: 180000, what: 'Self-test helper failed', fail: (error) => ({ error }),
    nodeArgs: (runId, token, limits) => selfTestHelperArgs({ script: path.join(root, 'tools', 'selftest-elevated.mjs'), disk, id: runId, kind, serial, token, ...limits, known: knownDrives() }) }));
  let selfTestReadBusy = false;
  let healthBusy = false, monitorBusy = false;
  // The Windows NVMe driver of a disk (win-stack.js), read for the plan's labels. Null when there is no reader or no
  // disk number; the plan then says the version was not read.
  const driverOf = async (device) => {
    const m = platform === 'win32' && nvmeStack && String(device.bus).toLowerCase() === 'nvme' ? /PhysicalDrive(\d+)$/.exec(device.path || '') : null;
    try { return m ? await nvmeStack(Number(m[1])) : null; } catch { return null; }
  };
  // One ATA query for every caller (the kind=ata endpoint, the job runner's query and the elevated plan).
  // each: a page read, which looks for another job's mark before every command. A job's own reads bring none.
  const queryAta = async (device, each = null) => {
    if (ataRead) return ataRead(device, each);
    const ataDisk = busFamily(device.bus) === 'ata';
    const driverService = platform === 'win32' && ataDisk ? (await osInfo(device, { platform }))?.controller?.driver?.service ?? null : null;
    return ataDisk ? queryAtaDrive(device, { platform, ...bindAtaReader(device, { platform, windowsOpen: ataWindowsOpen, linuxRead: each ? each.wrap(ataLinuxRead) : ataLinuxRead, ...(each ? { linuxRegs: each.wrap(readLinuxAtaRegs) } : {}), driverService }) }) : { status: 'unavailable', reason: 'not a SATA or ATA disk' };
  };
  // What the plan of a drive is built from, the same for the page, the job runner and the elevated read. SATA: the ATA
  // query. SAS: the drive's own serial, medium and sanitize support. USB: IDENTIFY through the adapter when it passes;
  // null when the drive is none of these, so that the NVMe reads go on as before.
  const readDrive = async (device, each = null) => {
    if (busFamily(device.bus) === 'ata') return withLastSanitize(device, await queryAta(device, each));
    if (busFamily(device.bus) === 'scsi') return sasRead(device, { platform, ...(each && platform === 'linux' ? { deps: { look: each.look } } : {}) });
    if (String(device.bus).toLowerCase() === 'usb') { const usb = await usbAtaRead(device, { platform }); if (usb?.status === 'reported') return withLastSanitize(device, usb); }
    return null;
  };
  const withLastSanitize = async (device, info) => ((await runner?.sanitizeFailed?.(device)) ? { ...info, ataSanitizeFailed: true } : info);
  // Whether a password file of this app exists for the drive: a read of the app's own folder, nothing sent to the disk.
  const hasSavedPassword = async (serial) => {
    if (!allowErase || !serial) return false;
    try {
      const found = await (savedPasswordOf ?? ((s) => (platform === 'linux' ? createLinuxAtaStore() : createWinAtaStore()).findPasswords(s)))(serial);
      for (const p of found) p.secret?.wipe();
      return found.some((p) => p.secret);
    } catch { return false; }
  };
  const unchecked = (kind) => (savedUncheckedOf ?? ((k) => platform === 'linux' && allowErase && savedUnchecked(k)))(kind);
  const drivePlan = (device, info, extra = {}) => planErase({ platform, osBuild: null, device, ...ataPlanInputs(info), scsiErase: info?.scsiErase ?? null, ataSanitizeFailed: info?.ataSanitizeFailed === true, ...extra });
  // TCG discovery the last administrator read returned for a drive: a job's own read may not be able to get it, and
  // the page offers a Revert from it. Used for starting a TCG method only, so a lock state that has since changed
  // does not reach another route.
  const elevatedTcg = new Map();
  const tcgKey = (device) => `${device.serial}|${device.reportedUniqueId}|${device.size}`;
  const withElevatedTcg = (device, info) => (info.tcg?.discovery && !info.tcg.discovery.error ? info : elevatedTcg.has(tcgKey(device)) ? { ...info, tcg: elevatedTcg.get(tcgKey(device)) } : info);
  // Erase jobs exist only when the server was started with --allow-erase (see erase-jobs.js).
  const runner = !allowErase ? null : jobs ?? createJobRunner({ platform,
    executors: { overwrite: runOverwrite, overwriteLinux: runLinuxOverwrite, eraseLinux: runLinuxErase, tcgLinux: runLinuxTcgRevert, ata: (r) => (ataRun ?? (platform === 'linux' ? runAtaLinux : runAtaWindows))({ ...r, deps: { discover: () => listDevices(r.expected) } }), scsi: platform === 'linux' ? runScsiLinux : runScsiWindows, sanitize: async (disk, method, ids, o) => runWindowsErase(disk, method, ids, { ...o, route: defaultRoute(method, (await readNvmeStack(disk)).stack) }), sanitizeProgress: querySanitizeProgress, format: runWindowsFormat, tcg: runWindowsTcgRevert, ...(eraseExecutors ?? {}) },
    // Linux Sanitize and Format are planned with the controller path and the same exclusive-open check as the page's plan.
    query: async (device, methodId) => (await readDrive(device)) ?? (platform !== 'linux' ? nvmeQuery(device, { platform }).then(async (info) => (String(methodId).startsWith('tcg-') ? withElevatedTcg : (_, i) => i)(device, { ...info, nvmeDriver: await driverOf(device) }))
      : nvmeQuery(device, { platform }).then(async (info) => ({ ...info, exclusive: await exclusiveCheck(device.path) }))),
    plan: (device, info) => planErase({ platform, osBuild: info.osBuild ?? null, device, identifyController: info.identifyController ?? null, identifyNamespace: info.identifyNamespace ?? null, sanitizeLog: info.logs?.sanitize ?? null, selfTestLog: info.logs?.selfTest ?? null, firmwareLog: info.logs?.firmware ?? null, identity: info.identity ?? null, linuxControllerPath: info.controller ?? null, tcg: info.tcg ?? null, exclusive: info.exclusive ?? null, nvmeDriver: info.nvmeDriver ?? null, ...ataPlanInputs(info), scsiErase: info.scsiErase ?? null, ataSanitizeFailed: info.ataSanitizeFailed === true }),
    monitor, explainHeld,
    busy: (device) => (tryOpen ? busyForErase(device, { check: otherJob, open: tryOpen, ...(closeExclusive ? { close: closeExclusive } : {}) }) : null),
    ...(secretDesk ? { desk: secretDesk } : {}),
    passwordFileOf: passwordFileOf ?? ((jobId) => { try { return (platform === 'linux' ? createLinuxAtaStore() : createWinAtaStore()).passwordFile(jobId); } catch { return null; } }),
    store: jobStore ?? fileJobStore(),
    isAdmin: adminCheck ?? (() => (platform === 'win32' ? windowsIsAdmin(promisify(execFile)) : Promise.resolve(isRoot()))) });
  const snapshots = new Map();
  const server = http.createServer(async (req,res) => {
    res.setHeader('X-Content-Type-Options','nosniff');
    res.setHeader('Content-Security-Policy',"default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
    res.setHeader('Cache-Control','no-store');
    // Accept only the exact loopback authority printed by this server. In particular,
    // reject a foreign hostname resolving to loopback (DNS rebinding).
    const port = req.socket.localPort;
    if (req.headers.host !== `127.0.0.1:${port}`) { res.writeHead(403); return res.end(); }
    let url;
    try { url = new URL(req.url, 'http://localhost'); }
    catch { res.writeHead(400); return res.end(); }
    // POST is accepted only on the paths in POSTS; everything else is GET.
    if (req.method !== 'GET' && !(req.method === 'POST' && POSTS.includes(url.pathname))) { res.writeHead(405); return res.end(); }
    try {
      if (url.pathname === '/api/session' || url.pathname === '/api/session/resume') {
        // GET: does this page need the key, and does it have it? POST: trade a one-time ticket for the key, or
        // leave one for this page's next load (session.js).
        const json = (code, o) => { res.writeHead(code, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(o)); };
        if (req.headers['x-flash-eraser-request'] !== 'session' || req.headers['sec-fetch-site'] === 'cross-site') { res.writeHead(403); return res.end(); }
        if (req.method === 'GET') return url.pathname === '/api/session' ? json(200, { needed: elevated, ok: elevated && !sessionError(req), ...(elevated && session?.run ? { run: session.run } : {}), ...(elevated && session?.problem ? { problem: session.problem } : {}) }) : json(405, { error: 'POST only.' });
        if (!elevated) return json(404, { error: 'This session needs no key.' });
        let raw = ''; for await (const chunk of req) { raw += chunk; if (raw.length > 1024) return json(413, { error: 'Body too large.' }); }
        let ticket, check, secret; try { ({ ticket, check, secret } = JSON.parse(raw) ?? {}); } catch { return json(400, { error: 'Invalid JSON.' }); }
        if (url.pathname === '/api/session/resume') { const se = sessionError(req); return se ? json(403, { error: se }) : json(session.resume(ticket) ? 200 : 400, {}); }
        if (secret !== undefined) return json(200, { key: session.claim(secret), run: session.run }); // no key until root says yes
        const key = await session.redeem(ticket, check);
        return key ? json(200, { key }) : json(403, { error: 'This page address was already used or is too old.' });
      }
      if (url.pathname === '/api/elevate') {
        if (req.headers['x-flash-eraser-request'] !== 'elevate' || req.headers['sec-fetch-site'] === 'cross-site') { res.writeHead(403); return res.end(); }
        const sendJson = (code, o) => { res.writeHead(code, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(o)); };
        if (platform !== 'win32') return sendJson(400, { error: 'UAC elevation is Windows-only; start Flash Eraser with sudo --allow-erase on Linux.' });
        // Closing this window stops its server, so the restart is refused while a job runs here.
        const busy = () => leases.running() != null || Boolean(runner?.busy());
        if (busy()) return sendJson(409, { error: 'A job is running in this window. Stop it or let it end first.' });
        if (restarting) return sendJson(409, { error: 'Windows is already asking. Answer its prompt first.' });
        restarting = true;
        try {
          const r = await restart({ root, id: randomUUID() });
          return r.ok ? sendJson(200, { ok: true, busy: busy() }) : sendJson(403, { error: r.error });
        } finally { restarting = false; }
      }
      // The launcher asks this before it closes its window: closing stops this server.
      if (url.pathname === '/api/running') {
        if (req.headers['x-flash-eraser-request'] !== 'running' || req.headers['sec-fetch-site'] === 'cross-site') { res.writeHead(403); return res.end(); }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ running: leases.running() ?? (runner?.busy() ? 'erase' : null) }));
      }
      if (url.pathname === '/api/service/status') {
        if (req.headers['x-flash-eraser-request'] !== 'service' || req.headers['sec-fetch-site'] === 'cross-site') { res.writeHead(403); return res.end(); }
        const client = serviceClient ?? createServiceClient({ platform });
        const status = await client.ping();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify(status));
      }
      if (url.pathname === '/api/devices') {
        // The same custom header as the other routes, so a cross-site GET cannot fill the
        // snapshot cache and push the page's snapshot out ("Inventory expired").
        if (req.headers['x-flash-eraser-request'] !== 'devices' || req.headers['sec-fetch-site'] === 'cross-site') { res.writeHead(403); return res.end(); }
        const devices = await listDevices(); const warnings = inventoryWarnings(devices); const timestamp = now(); const observedAt = new Date(timestamp).toISOString();
        const snapshotId = randomUUID(); snapshots.set(snapshotId, { timestamp, taken: steady(), devices });
        while (snapshots.size > 16) snapshots.delete(snapshots.keys().next().value);
        // `leased`: which long operation holds the disk right now (createDiskLeases holder), for the
        // "In use" badge; added to the response only, never to the stored snapshot.
        const leasedOf = (d) => { const k = leases.holder(d); return k == null ? (otherJob(d) ? 'erase' : null) : LEASED_AS[k] ?? k; };
        res.writeHead(200, {'Content-Type':'application/json'}); return res.end(JSON.stringify({snapshotId, observedAt, devices: devices.map((d, i) => ({ ...d, warnings: warnings[i], leased: leasedOf(d), ...(d.source ? {identityObservation:observeIdentity(d, observedAt)} : {}) })), assessments: devices.map(assessment)}));
      }
      if (url.pathname === '/api/health' || url.pathname === '/api/capabilities' || url.pathname === '/api/nvme' || url.pathname === '/api/ata') {
        // Health reads can wake devices. A custom header blocks cross-site simple
        // requests; this remains a local preview, not an authentication boundary.
        const kind = url.pathname === '/api/health' ? 'health' : url.pathname === '/api/nvme' ? 'nvme' : url.pathname === '/api/ata' ? 'ata' : 'capabilities';
        if (req.headers['x-flash-eraser-request'] !== kind || req.headers['sec-fetch-site'] === 'cross-site') { res.writeHead(403); return res.end(); }
        if (healthBusy) { res.writeHead(429, {'Content-Type':'application/json'}); return res.end(JSON.stringify({error:'A device query is already running.'})); }
        healthBusy = true;
        try {
          const id = url.searchParams.get('device');
          const snapshot = snapshots.get(url.searchParams.get('snapshot'));
          if (expired(snapshot)) { res.writeHead(409, {'Content-Type':'application/json'}); return res.end(JSON.stringify({error:'Inventory expired; refresh before querying health.'})); }
          const original = snapshot.devices.filter(d => d.id && d.id === id);
          const devices = await listDevices(); const matches = devices.filter(d => d.id && d.id === id);
          if (original.length !== 1 || matches.length !== 1) { res.writeHead(404, {'Content-Type':'application/json'}); return res.end(JSON.stringify({error:'Device not found or ambiguous.'})); }
          const device = matches[0];
          const before = original[0];
          const sasPlan = (kind === 'ata' || kind === 'capabilities') && busFamily(before.bus) === 'scsi';
          if (!sameReportedTarget(before, devices, sasPlan)) { res.writeHead(409, {'Content-Type':'application/json'}); return res.end(JSON.stringify({error:'Device identity changed or is ambiguous; refresh inventory.'})); }
          const busy = quietText(device);
          if (busy) { res.writeHead(409, {'Content-Type':'application/json'}); return res.end(JSON.stringify({error: busy})); }
          let observation;
          // An erase another job starts while this read runs is met by one command of it at most.
          const each = lookEach(() => quietText(device));
          await track(device, async () => {
          if (kind === 'health') {
            observation = platform === 'linux' ? await linuxHealth(device.path) : await windowsHealth(device.reportedUniqueId);
            // Windows reliability counters need administrator; the NVMe SMART log and StorageDeviceTemperatureProperty do not.
            if (platform === 'win32' && observation?.status !== 'reported' && String(device.bus).toLowerCase() === 'nvme') {
              const n = await nvmeQuery(device, { platform }); const sm = n.logs?.smart;
              if (sm) observation = { status: 'reported', source: 'NVMe SMART / Health log (read without administrator)', temperatureCelsius: sm.temperature?.celsius ?? null, powerOnHours: sm.powerOnHours ?? null, wearPercent: sm.percentageUsed ?? null,
                mediaErrors: sm.mediaErrors ?? null, unsafeShutdowns: sm.unsafeShutdowns ?? null, criticalWarning: sm.criticalWarning?.raw ?? null, notice: 'Windows storage reliability counters need administrator, so these values come from the drive\'s own SMART log.' };
            }
            if (platform === 'win32' && observation?.status !== 'reported') {
              const t = await windowsTemp(device.path, { platform });
              if (t?.status === 'reported') observation = t;
            }
          }
          else if (kind === 'capabilities') observation = platform === 'linux' ? await linuxCapabilities(device.path) : {status:'unavailable',reason:'unsupported-platform',source:'NVMe inquiry'};
          else if (kind === 'ata' || busFamily(device.bus) === 'ata' || busFamily(device.bus) === 'scsi' || (String(device.bus).toLowerCase() === 'usb' && (observation = await readDrive(device, each)))) {
            // Read-only SATA data (IDENTIFY, SMART data and thresholds on SSDs, GPL log directory), SAS identification
            // and sanitize support, or IDENTIFY through a USB adapter, with the erase plan built from it. Windows gates
            // the SATA reads on the disk's controller driver from os-info; Linux on sysfs. Nothing is written.
            observation ??= (await readDrive(device, each)) ?? await queryAta(device, each);
            observation = { ...observation, erasePlan: drivePlan(device, observation) };
            if (observation.ataErase !== undefined) observation.savedPassword = await hasSavedPassword(identifySerialOf(observation));
            if (observation.ataErase !== undefined || observation.scsi) observation.savedUnchecked = unchecked(observation.scsi ? 'sas-secure' : 'ata-protected');
          }
          else {
            // Read-only Identify/log collection plus a dry-run erase plan. Nothing is executed.
            // probe=1 also reads unlisted vendor log IDs C0h-FFh (Get Log Page only).
            const info = await nvmeQuery(device, { platform, probeVendorLogs: url.searchParams.get('probe') === '1' });
            info.os = await osInfo(device, { platform, controllerPath: info.controller ?? null });
            if (info.controllerInfo && info.os?.controller?.pci && !info.storageDriver?.hidesDrive) info.controllerInfo.pci = controllerModelFromPci(info.os.controller.pci);
            if (info.status === 'reported') info.hardware = { ...hardwareView({ nvme: info, os: info.os, model: info.controllerInfo?.pci?.model ?? null }), specLabels: SPEC_LABELS };
            try { info.trim = await trimQuery(device, { platform, identifyController: info.identifyController ?? null, identifyNamespace: info.identifyNamespace ?? null }); } catch (e) { info.trim = { state: 'unknown', summary: e.message, facts: [] }; }
            info.encryption = assessEncryption({ tcg: info.tcg ?? null, bitlocker: null, device });
            observation = { ...info, erasePlan: planErase({ platform, osBuild: info.osBuild ?? null, device, identifyController: info.identifyController ?? null, identifyNamespace: info.identifyNamespace ?? null, sanitizeLog: info.logs?.sanitize ?? null, selfTestLog: info.logs?.selfTest ?? null, firmwareLog: info.logs?.firmware ?? null, identity: info.identity ?? null, linuxControllerPath: info.controller ?? null, tcg: info.tcg ?? null, exclusive: platform === 'linux' ? await exclusiveCheck(device.path) : null, nvmeDriver: await driverOf(device) }) };
          }
          });
          if (each.why) { res.writeHead(409, {'Content-Type':'application/json'}); return res.end(JSON.stringify({error: each.why})); }
          if (!sameReportedTarget(before, await listDevices(), sasPlan)) { res.writeHead(409, {'Content-Type':'application/json'}); return res.end(JSON.stringify({error:'Device identity changed during the query; result discarded.'})); }
          res.writeHead(200, {'Content-Type':'application/json'}); return res.end(JSON.stringify({[kind]:observation}, wholeNumbers));
        } finally { healthBusy = false; }
      }
      if (url.pathname.startsWith('/api/erase')) {
        const json = (code, o) => { res.writeHead(code, {'Content-Type':'application/json'}); return res.end(JSON.stringify(o)); };
        if (req.headers['x-flash-eraser-request'] !== 'erase' || req.headers['sec-fetch-site'] === 'cross-site') { res.writeHead(403); return res.end(); }
        if (url.pathname === '/api/erase/mode') return json(200, { enabled: Boolean(runner), guided: GUIDED[platform] ?? [], busy: runner?.busy() ?? false });
        if (!runner) return json(403, { error: 'Erase is turned off. Start Flash Eraser as administrator with --allow-erase to enable guided erase.' });
        if (url.pathname === '/api/erase/jobs') return json(200, { jobs: runner.list ? await runner.list() : [] });
        if (url.pathname === '/api/erase/job') { const st = await runner.status(url.searchParams.get('id')); return st ? json(200, st) : json(404, { error: 'No such job.' }); }
        // Stopping needs the session key too: job ids are listed without it, so another local program could end the job.
        if (url.pathname === '/api/erase/stop' && req.method === 'POST') { const se = sessionError(req); if (se) return json(403, { error: se }); const r = await runner.stop(url.searchParams.get('id')); return json(r.error ? r.status : 200, r.error ? { error: r.error } : r); }
        if (url.pathname === '/api/erase/certificate') {
          const c = runner.certificate(url.searchParams.get('id'), url.searchParams.get('format') === 'html' ? 'html' : 'json');
          if (!c) return json(404, { error: 'Certificate not ready.' });
          const ext = c.type.startsWith('text/html') ? 'html' : 'json';
          res.writeHead(200, {'Content-Type': c.type, 'Content-Disposition': 'attachment; filename="flash-eraser-certificate.' + ext + '"'}); return res.end(c.body);
        }
        if ((url.pathname === '/api/erase/secret' || url.pathname === '/api/erase/recover') && req.method === 'POST') {
          { const se = sessionError(req); if (se) return json(403, { error: se }); }
          if (!/^application\/json\b/.test(req.headers['content-type'] || '')) return json(415, { error: 'JSON body required.' });
          let raw = ''; for await (const chunk of req) { raw += chunk; if (raw.length > 4096) return json(413, { error: 'Body too large.' }); }
          // The parser's own message can quote the body, which can hold a password: it is not passed on.
          let body; try { body = JSON.parse(raw); } catch { return json(400, { error: 'Invalid JSON.' }); }
          raw = '';
          if (!body || typeof body !== 'object') return json(400, { error: 'Invalid JSON.' });
          if (url.pathname === '/api/erase/secret') {
            const id = String(body.id ?? '');
            if (body.shown === true) return runner.secretShown?.(id, body.showing) ? json(200, { ok: true }) : json(409, { error: 'The job is not waiting for this password.' });
            const s = runner.secret?.(id);
            return s ? json(200, s) : json(404, { error: 'No password is held for this job.' });
          }
          // A typed password leaves the body at once and is only held as a Secret from here on.
          const typed = body.password, hex = body.passwordHex;
          delete body.password; delete body.passwordHex;
          let operatorPassword = null;
          if (body.action === 'unlock-disable' || body.action === 'erase-again') {
            const identifier = body.identifier === 'master' ? 'master' : 'user';
            if (typeof hex === 'string' && hex !== '') {
              const clean = hex.replace(/\s+/g, '');
              if (!/^([0-9a-fA-F]{2}){1,32}$/.test(clean)) return json(400, { error: 'The password in hex is 1 to 32 bytes, two digits each.' });
              operatorPassword = { identifier, secret: new Secret(Buffer.from(clean, 'hex')), bytes: true };
            } else if (typeof typed === 'string' && typed !== '') {
              if (!/^[\x20-\x7e]{1,32}$/.test(typed)) return json(400, { error: 'A typed password is 1 to 32 plain characters. Give other bytes in hex.' });
              operatorPassword = { identifier, secret: new Secret(typed) };
            }
          }
          let kept = false, lease = null;
          try {
            const snapshot = snapshots.get(body.snapshot);
            if (expired(snapshot)) return json(409, { error: 'Inventory expired; refresh first.' });
            const original = snapshot.devices.filter(d => d.id && d.id === body.device);
            if (original.length !== 1) return json(409, { error: 'Device not found, ambiguous or changed; refresh inventory.' });
            lease = leases.acquire(original[0], 'erase'); if (lease.error) return json(409, { error: lease.error });
            const devices = await listDevices();
            if (!sameReportedTarget(original[0], devices, busFamily(original[0].bus) === 'scsi')) return json(409, { error: 'Device not found, ambiguous or changed; refresh inventory.' });
            const device = devices.find(d => d.id === body.device);
            const family = busFamily(device.bus) === 'scsi' ? 'scsi' : busFamily(device.bus) === 'ata' || String(device.bus).toLowerCase() === 'usb' ? 'ata' : null;
            if (!family) return json(400, { error: 'Recovery is for SATA and SAS drives.' });
            lease.quiet = true;
            const stillRead = await silence(device);
            if (stillRead) return json(409, { error: stillRead });
            const r = await runner.recover({ claim: holdUnits(lease), savedPassword: family === 'ata' && await hasSavedPassword(device.serial), device, family, action: String(body.action ?? ''), methodId: typeof body.method === 'string' ? body.method : null, jobId: typeof body.jobId === 'string' ? body.jobId : null, confirm: body.confirm ?? null, expected: shownDrive(body.expected), operatorPassword });
            if (r.error) return json(r.status ?? 400, r);
            lease.holdWhile(() => runner.busy(device)); kept = true;
            return json(202, r);
          } finally { if (!kept) { operatorPassword?.secret.wipe(); if (lease && !lease.error) lease.release(); } }
        }
        if (url.pathname === '/api/erase' && req.method === 'POST') {
          { const se = sessionError(req); if (se) return json(403, { error: se }); }
          if (!/^application\/json\b/.test(req.headers['content-type'] || '')) return json(415, { error: 'JSON body required.' });
          let raw = ''; for await (const chunk of req) { raw += chunk; if (raw.length > 4096) return json(413, { error: 'Body too large.' }); }
          let body; try { body = JSON.parse(raw); } catch { return json(400, { error: 'Invalid JSON.' }); }
          const snapshot = snapshots.get(body?.snapshot);
          if (expired(snapshot)) return json(409, { error: 'Inventory expired; refresh before erasing.' });
          const original = snapshot.devices.filter(d => d.id && d.id === body.device);
          if (original.length !== 1) return json(409, { error: 'Device not found, ambiguous or changed; refresh inventory.' });
          { const ce = confirmError(body.confirm); if (ce) return json(400, { error: ce }); }
          // Disk lease: checked and taken with no await in between, kept while the job runs.
          const lease = leases.acquire(original[0], 'erase'); if (lease.error) return json(409, { error: lease.error });
          let kept = false;
          try {
            const devices = await listDevices();
            if (!sameReportedTarget(original[0], devices, familyOf(String(body.method ?? '')) === 'scsi')) return json(409, { error: 'Device not found, ambiguous or changed; refresh inventory.' });
            const startedDevice = devices.find(d => d.id === body.device);
            // A SATA or SAS job: close what reads this disk now, and let nothing new reach it.
            if (familyOf(String(body.method ?? ''))) {
              lease.quiet = true;
              const stillRead = await silence(startedDevice);
              if (stillRead) return json(409, { error: stillRead });
            }
            const r = await runner.start({ claim: holdUnits(lease), device: startedDevice, methodId: String(body.method ?? ''), confirm: body.confirm, expected: shownDrive(body.expected), psid: typeof body.psid === 'string' ? body.psid : null, standard: typeof body.standard === 'string' ? body.standard : null, verify: typeof body.verify === 'string' ? body.verify : null });
            if (r.error) return json(r.status ?? 400, r);
            // Keep this disk's lease while this disk's job runs. The runner's busy check is per drive, so
            // another drive's job does not hold this one and this one does not block the others.
            lease.holdWhile(() => runner.busy(startedDevice)); kept = true;
            return json(202, r);
          } finally { if (!kept) lease.release(); }
        }
        return json(404, { error: 'Unknown erase endpoint.' });
      }
      if (url.pathname === '/api/elevated') {
        const json = (code, o) => { res.writeHead(code, {'Content-Type':'application/json'}); return res.end(JSON.stringify(o)); };
        if (req.headers['x-flash-eraser-request'] !== 'elevated' || req.headers['sec-fetch-site'] === 'cross-site') { res.writeHead(403); return res.end(); }
        if (platform !== 'win32') return json(400, { error: 'The administrator read is for Windows; on Linux run the tools with sudo.' });
        { const se = elevatedError(req); if (se) return json(403, { error: se }); }
        const snapshot = snapshots.get(url.searchParams.get('snapshot')), id = url.searchParams.get('device');
        if (expired(snapshot)) return json(409, { error: 'Inventory expired; refresh first.' });
        const original = snapshot.devices.filter(d => d.id && d.id === id), devices = await listDevices();
        if (original.length !== 1 || !sameReportedTarget(original[0], devices)) return json(409, { error: 'Device not found, ambiguous or changed; refresh inventory.' });
        const device = devices.find(d => d.id === id), m = /PhysicalDrive(\d+)$/.exec(device.path || '');
        if (!m) return json(400, { error: 'Windows disk number not reported.' });
        if (leases.quiet(device)) return json(409, { error: QUIET_TEXT });
        // No SATA or SAS job starts while this read has not ended (silence), the prompt included.
        return await track(device, async () => {
        const r = await runElevated(Number(m[1]));
        // A helper that was still running when its launch timed out has not ended its read.
        if (r.late) track(device, () => r.late, 'The administrator read').catch(() => {});
        // Nothing more is read for the plan of a disk another job is erasing.
        if (r.atWork) return json(409, { error: r.error });
        if (r.error && !r.disk) return json(409, r);
        if (r.serial && device.serial && r.serial !== device.serial) return json(409, { error: 'The elevated read saw a different drive; refresh inventory.' });
        // A job that claimed the disk while the prompt was open: nothing more is read for the plan.
        if (leases.quiet(device)) return json(409, { error: QUIET_TEXT });
        if (r.tcg?.discovery && !r.tcg.discovery.error && device.serial) elevatedTcg.set(tcgKey(device), r.tcg);
        else elevatedTcg.delete(tcgKey(device));
        let plan = null;
        if (String(device.bus).toLowerCase() === 'nvme') { const info = await nvmeQuery(device, { platform }); plan = planErase({ platform, osBuild: info.osBuild ?? null, device, identifyController: info.identifyController ?? null, identifyNamespace: info.identifyNamespace ?? null, sanitizeLog: info.logs?.sanitize ?? null, selfTestLog: info.logs?.selfTest ?? null, firmwareLog: info.logs?.firmware ?? null, identity: info.identity ?? null, tcg: r.tcg ?? null, nvmeDriver: await driverOf(device) }); }
        else { const info = await readDrive(device); if (info) plan = drivePlan(device, info, { tcg: r.tcg ?? null }); }
        return json(200, { elevated: r, encryption: assessEncryption({ tcg: r.tcg ?? null, bitlocker: r.bitlocker ?? null, device }), erasePlan: plan });
        }, 'The administrator read (answer or close the Windows prompt)');
      }
      if (url.pathname === '/api/selftest') {
        // GET: self-test log 06h, readiness and the extended-test estimate (read only, unprivileged).
        // POST {snapshot, device, kind}: start short / extended, or abort; one request at a time.
        const json = (code, o) => { res.writeHead(code, {'Content-Type':'application/json'}); return res.end(JSON.stringify(o)); };
        if (req.headers['x-flash-eraser-request'] !== 'selftest' || req.headers['sec-fetch-site'] === 'cross-site') { res.writeHead(403); return res.end(); }
        if (!['win32', 'linux'].includes(platform)) return json(400, { error: 'The drive self-test runs on Windows and Linux.' });
        const post = req.method === 'POST';
        let body = {};
        if (post) {
          if (!/^application\/json\b/.test(req.headers['content-type'] || '')) return json(415, { error: 'JSON body required.' });
          let raw = ''; for await (const chunk of req) { raw += chunk; if (raw.length > 4096) return json(413, { error: 'Body too large.' }); }
          try { body = JSON.parse(raw); } catch { return json(400, { error: 'Invalid JSON.' }); }
          if (!body || typeof body !== 'object') return json(400, { error: 'Invalid JSON.' });
        }
        const kind = post && typeof body.kind === 'string' && Object.hasOwn(SELF_TEST_CODES, body.kind) ? body.kind : null;
        if (post && !kind) return json(400, { error: 'kind must be short, extended or abort.' });
        if (post && platform === 'linux' && !isRoot()) return json(403, { error: 'Sending a self-test needs root: run Flash Eraser with sudo.' });
        if (post) { const se = elevatedError(req); if (se) return json(403, { error: se }); }
        if (!post && selfTestReadBusy) return json(429, { error: 'A self-test status read is already running.' });
        // Busy checks and the lease / flag set happen with no await in between.
        let lease = null, heldLate = false;
        if (post) {
          const snap = snapshots.get(body.snapshot);
          if (expired(snap)) return json(409, { error: 'Inventory expired; refresh first.' });
          const entry = snap.devices.filter(d => d.id && d.id === body.device);
          if (entry.length !== 1) return json(409, { error: 'Device not found, ambiguous or changed; refresh inventory.' });
          lease = leases.acquire(entry[0], 'self-test'); if (lease.error) return json(409, { error: lease.error });
        } else selfTestReadBusy = true;
        try {
          const snapshot = snapshots.get(post ? body.snapshot : url.searchParams.get('snapshot')), id = post ? body.device : url.searchParams.get('device');
          if (!post && url.searchParams.get('poll') === '1') {
            // Poll (GET ...&poll=1): the light read only (Identify + log 06h, no discover, no full
            // query, no TCG). Allowed past the 30-minute snapshot only while the drive at that path
            // still answers with an identity that matches the snapshot entry.
            if (expired(snapshot, SELF_TEST_POLL_MAX_MS)) return json(409, { error: 'Inventory expired; refresh first.' });
            const entry = snapshot.devices.filter(d => d.id && d.id === id);
            if (entry.length !== 1) return json(409, { error: 'Device not found or ambiguous; refresh inventory.' });
            const busy = quietText(entry[0]);
            if (busy) return json(409, { error: busy });
            if (String(entry[0].bus).toLowerCase() !== 'nvme') return json(400, { error: 'The self-test is for NVMe drives.' });
            let p; try { p = await selfTestPoll(entry[0], { platform }); } catch (e) { p = { status: 'unavailable', reason: e.message }; }
            if (p?.identity?.result === 'mismatch') return json(409, { error: 'A different drive answered at this disk; refresh inventory.' });
            if (p?.status !== 'reported' || p.identity?.result !== 'match') return json(409, { error: `Self-test status not confirmed for this drive (${p?.status !== 'reported' ? p?.reason ?? 'not read' : 'identity not matched'}); refresh inventory.` });
            return json(200, { platform, poll: true, log: p.log, summary: describeSelfTestLog(p.log) });
          }
          if (expired(snapshot)) return json(409, { error: 'Inventory expired; refresh first.' });
          const original = snapshot.devices.filter(d => d.id && d.id === id), devices = await listDevices();
          if (original.length !== 1 || !sameReportedTarget(original[0], devices)) return json(409, { error: 'Device not found, ambiguous or changed; refresh inventory.' });
          const device = devices.find(d => d.id === id);
          const busy = quietText(device);
          if (busy) return json(409, { error: busy });
          if (String(device.bus).toLowerCase() !== 'nvme') return json(400, { error: 'The self-test is for NVMe drives.' });
          const info = await nvmeQuery(device, { platform, tcg: false });
          const reported = info?.status === 'reported', log = reported ? info.logs?.selfTest ?? null : null;
          const readiness = selfTestReadiness({ identifyController: reported ? info.identifyController ?? null : null, selfTestLog: log, sanitizeLog: reported ? info.logs?.sanitize ?? null : null });
          if (!post) return json(200, { platform, log, summary: describeSelfTestLog(log), readiness, extendedMinutes: readiness.extendedMinutes, ...(reported ? {} : { error: info?.reason ?? 'drive data unavailable' }) });
          if (info?.identity?.result === 'mismatch') return json(409, { error: 'The drive\'s Identify serial does not match the inventory; refresh inventory.' });
          if (kind !== 'abort' && !readiness.canStart) return json(409, { error: `Cannot start: ${readiness.reasons.join('; ')}.`, readiness });
          if (kind === 'abort' && log?.current === 'none') return json(409, { error: 'No self-test is running.' });
          let r;
          if (platform === 'linux') {
            const controller = await resolveController(device.path);
            if (!controller) return json(400, { error: 'NVMe controller not resolved for this drive.' });
            let s; try { s = await selfTestSend({ platform: 'linux', controller }, selfTestCommand(kind), { dryRun: false }); } catch (e) { s = { ok: false, error: e.message }; }
            r = { ok: s?.ok === true, kind, error: s?.ok === true ? null : s?.error || 'the command failed', returnStatus: s?.returnStatus ?? null, command: s?.command ?? null, log: null };
            try { r.log = (await nvmeQuery(device, { platform, tcg: false }))?.logs?.selfTest ?? null; } catch { r.log = null; }
          } else {
            const m = /PhysicalDrive(\d+)$/.exec(device.path || '');
            if (!m) return json(400, { error: 'Windows disk number not reported.' });
            if (!device.serial) return json(400, { error: 'The disk reports no serial, so the administrator helper cannot check it is the same drive.' });
            if (typeof device.serial !== 'string' || !SELF_TEST_SERIAL_RE.test(device.serial)) return json(400, { error: 'This disk\'s serial has characters the administrator launch cannot pass safely; use tools/selftest.mjs in an administrator terminal.' });
            r = await runSelfTest({ disk: Number(m[1]), kind, serial: device.serial });
            // A timed-out launch (runHelper `late`): keep the lease until the helper's result appears or
            // the wait ends, so nothing else starts on this disk while a late helper may send.
            if (r?.late && typeof r.late.then === 'function') {
              let ended = false; r.late.then(() => { ended = true; }, () => { ended = true; }); lease.holdWhile(() => !ended); heldLate = true;
              r = { ...r, error: `${r.error ?? ''} The disk stays reserved until the helper writes its result or ${lateMinutes()} minute${lateMinutes() === 1 ? '' : 's'} pass.`.trim() };
            }
            if (!r || (r.error && !r.kind)) return json(409, { error: r?.error ?? 'The self-test helper produced no result.' });
            if (r.serial && r.serial !== device.serial) return json(409, { error: 'The self-test helper saw a different drive; refresh inventory.' });
          }
          return json(r.ok === true ? 200 : 409, { ...r, summary: describeSelfTestLog(r.log ?? null) });
        } finally { if (post) { if (!heldLate) lease.release(); } else selfTestReadBusy = false; }
      }
      if (url.pathname.startsWith('/api/drive/')) {
        // Drive tools: what is using a drive (read only, any session); offline / online / eject /
        // prepare need an administrator session (--allow-erase) and the session key; prepare also needs
        // the finished steps and the drive as shown (erase-confirm.js), because it destroys what is on the disk.
        const json = (code, o) => { res.writeHead(code, {'Content-Type':'application/json'}); return res.end(JSON.stringify(o)); };
        if (req.headers['x-flash-eraser-request'] !== 'drive' || req.headers['sec-fetch-site'] === 'cross-site') { res.writeHead(403); return res.end(); }
        const linux = platform === 'linux';
        if (!['win32', 'linux'].includes(platform)) return json(400, { error: 'Drive tools run on Windows and Linux.' });
        if (url.pathname === '/api/drive/options') return json(200, { platform, filesystems: linux ? LINUX_FS : FILESYSTEMS, styles: linux ? TABLES : STYLES, help: OPTION_HELP, actionsEnabled: Boolean(runner), prepareImage: Boolean(prepareImage), elevated });
        let body = {};
        if (req.method === 'POST') {
          if (!/^application\/json\b/.test(req.headers['content-type'] || '')) return json(415, { error: 'JSON body required.' });
          let raw = ''; for await (const chunk of req) { raw += chunk; if (raw.length > 4096) return json(413, { error: 'Body too large.' }); }
          try { body = JSON.parse(raw); } catch { return json(400, { error: 'Invalid JSON.' }); }
          if (!body || typeof body !== 'object') return json(400, { error: 'Invalid JSON.' });
        }
        const snapId = req.method === 'POST' ? body.snapshot : url.searchParams.get('snapshot'), devId = req.method === 'POST' ? body.device : url.searchParams.get('device');
        const snapshot = snapshots.get(snapId);
        if (expired(snapshot)) return json(409, { error: 'Inventory expired; refresh first.' });
        const original = snapshot.devices.filter(d => d.id && d.id === devId);
        if (original.length !== 1) return json(409, { error: 'Device not found, ambiguous or changed; refresh inventory.' });
        // Drive actions: admin session and session key first, then the disk lease, checked and taken
        // with no await in between and released when the action returns.
        let lease = null;
        // Opal lock, unlock and status (tcg-lock-route.js) take the same gates as a drive action.
        if (url.pathname === '/api/drive/action' || url.pathname === '/api/drive/tcg-lock') {
          if (!runner) return json(403, { error: 'Drive actions need an administrator session: start Flash Eraser as administrator with --allow-erase.' });
          const se = sessionError(req); if (se) return json(403, { error: se });
          lease = leases.acquire(original[0], 'drive action'); if (lease.error) return json(409, { error: lease.error });
        }
        try {
        const devices = await listDevices();
        if (!sameReportedTarget(original[0], devices)) return json(409, { error: 'Device not found, ambiguous or changed; refresh inventory.' });
        const device = devices.find(d => d.id === devId), m = /PhysicalDrive(\d+)$/.exec(device.path || '');
        if (!linux && !m) return json(400, { error: 'Windows disk number not reported.' });
        if (linux && !LINUX_DISK_RE.test(device.path || '')) return json(400, { error: 'Not a whole-disk device path.' });
        const disk = m ? Number(m[1]) : null, serial = device.serial || device.reportedUniqueId;
        if (leases.quiet(device)) return json(409, { error: QUIET_TEXT });
        // Another process's job is left alone by reads; only the look at who uses the disk is one here.
        const busy = url.pathname === '/api/drive/holders' ? otherJob(device) : null;
        if (busy) return json(409, { error: busy });
        if (url.pathname === '/api/drive/holders') { try { return json(200, linux ? await lt.holders(device.path) : await dt.holders(disk)); } catch (e) { return json(200, { ok: false, error: e.message }); } }
        if (url.pathname === '/api/drive/tcg-lock') {
          if (req.method !== 'POST') return json(405, { error: 'POST only.' });
          const ident = (await Promise.resolve().then(() => nvmeQuery(device, { platform })).catch(() => null))?.identifyController ?? null;
          const holdersOf = (path) => (linux ? lt.holders(path) : dt.holders(disk));
          const reidentify = async () => (await nvmeQuery(device, { platform })).identifyController;
          const r = await handleTcgLock({ body, device, platform, identifyController: ident, resolveController, holdersOf, listed: devices, relist: listDevices, reidentify, openFile: lt.openFile });
          return json(r.status, r.body);
        }
        if (url.pathname !== '/api/drive/action') return json(404, { error: 'Unknown drive endpoint.' });
        if (!serial) return json(400, { error: 'The disk reports no serial or unique ID.' });
        const action = String(body.action ?? '');
        if (!['check', 'offline', 'online', 'eject', 'prepare'].includes(action)) return json(400, { error: 'Unknown action.' });
        if (linux && ['check', 'online'].includes(action)) return json(400, { error: 'On Linux: unmount, power off or prepare.' });
        let opts = null, expectSerial = null, confirmed = null;
        if (action === 'prepare') {
          const ce = confirmError(body.confirm); if (ce) return json(400, { error: ce });
          // An NVMe drive is asked for its own serial again; the drive must still be the one the window showed.
          const ident = String(device.bus).toLowerCase() === 'nvme' ? await Promise.resolve().then(() => nvmeQuery(device, { platform })).catch(() => null) : null;
          const shown = shownDrive(body.expected), now = driveIdentity(device, identifySerialOf(ident)), why = sameDrive(shown, now);
          confirmed = shown;
          if (why) return json(409, { error: why });
          if (now.identifySerial && !shown.identifySerial) return json(409, { error: 'Read the drive data first, so the serial the drive answers with is shown.' });
          // Linux: prepareLinux re-reads the disk's serial (lsblk) right before its first write and refuses
          // unless it equals the serial checked here, as tools/prepare-linux.mjs does. For NVMe the OS
          // serial is the controller's Identify serial, so the two compare (normalized). Its existing
          // duplicate-serial refusal also refuses a drive with several namespaces (they all report the
          // controller serial); lsblk serials cannot tell sibling namespaces from different drives, so
          // that case stays refused there (linux-drive.js) rather than being relaxed here.
          expectSerial = now.identifySerial ?? serial;
          try { opts = linux ? validateFormat('linux', { ...(body.opts ?? {}), table: body.opts?.table ?? body.opts?.style ?? 'GPT', discard: body.opts?.retrim ?? body.opts?.discard ?? true }, device.size ?? null) : validatePrepare(body.opts ?? {}, device.size ?? null); } catch (e) { return json(400, { error: e.message }); }
        }
        try {
          if (linux) {
            const t = device.path;
            const listed = { serial: device.serial ?? null, uniqueId: device.reportedUniqueId ?? null };
            const r = action === 'offline' ? await lt.unmount(t, { expect: listed }) : action === 'eject' ? await lt.powerOff(t, { expect: listed }) : await lt.prepare(prepareImage ?? t, opts, { expectSerial, ...(device.size ? { expectSize: device.size } : {}) });
            return json(200, { action, ...r, ...(prepareImage && action === 'prepare' ? { note: `DEV: prepared the image ${prepareImage}, not the disk` } : {}) });
          }
          const r = action === 'check' ? await dt.prep(disk, 'check', serial) : action === 'offline' ? await dt.prep(disk, 'prepare', serial) : action === 'online' ? await dt.prep(disk, 'online', serial)
            : action === 'eject' ? await dt.eject(disk, serial) : await dt.prepare(disk, serial, opts, { expected: confirmed });
          return json(200, { action, ...r });
        } catch (e) { return json(200, { action, ok: false, error: e.message }); }
        } finally { lease?.release(); }
      }
      if (url.pathname.startsWith('/api/scan')) {
        const json = (code, o) => { res.writeHead(code, {'Content-Type':'application/json'}); return res.end(JSON.stringify(o)); };
        if (req.headers['x-flash-eraser-request'] !== 'scan' || req.headers['sec-fetch-site'] === 'cross-site') { res.writeHead(403); return res.end(); }
        if (!['win32', 'linux'].includes(platform) && !scanRunner) return json(400, { error: 'The media scan runs on Windows and Linux.' });
        const job = scans.get(url.searchParams.get('id') ?? '');
        if (url.pathname === '/api/scan' && req.method === 'POST') {
          { const se = elevatedError(req); if (se) return json(403, { error: se }); }
          if (!/^application\/json\b/.test(req.headers['content-type'] || '')) return json(415, { error: 'JSON body required.' });
          let raw = ''; for await (const chunk of req) { raw += chunk; if (raw.length > 4096) return json(413, { error: 'Body too large.' }); }
          let body; try { body = JSON.parse(raw); } catch { return json(400, { error: 'Invalid JSON.' }); }
          if (!body || typeof body !== 'object') return json(400, { error: 'Invalid JSON.' });
          const snapshot = snapshots.get(body.snapshot), timestamp = now();
          if (expired(snapshot)) return json(409, { error: 'Inventory expired; refresh first.' });
          const original = snapshot.devices.filter(d => d.id && d.id === body.device);
          if (original.length !== 1) return json(409, { error: 'Device not found, ambiguous or changed; refresh inventory.' });
          // Disk lease: checked and taken with no await in between, kept until the scan ends.
          const lease = leases.acquire(original[0], 'scan'); if (lease.error) return json(409, { error: lease.error });
          let handed = false;
          try {
          const devices = await listDevices();
          if (!sameReportedTarget(original[0], devices)) return json(409, { error: 'Device not found, ambiguous or changed; refresh inventory.' });
          const device = devices.find(d => d.id === body.device), m = /PhysicalDrive(\d+)$/.exec(device.path || '');
          const linuxPath = platform === 'linux' && LINUX_DISK_RE.test(device.path || '') ? device.path : null;
          if (!m && !linuxPath && !scanImage) return json(400, { error: 'Disk path not reported.' });
          const busyScan = otherJob(device);
          if (busyScan) return json(409, { error: busyScan });
          const elevatedScan = !(scanImage || scanRunner || platform === 'linux');
          // The elevated helper re-checks this serial after the UAC prompt, so it must pass the launch.
          if (elevatedScan && (typeof device.serial !== 'string' || !SERIAL_RE.test(device.serial))) return json(400, { error: 'The disk reports no serial, or one the administrator launch cannot pass safely, so the scan helper cannot check it is the same drive; use tools/scan-win.mjs in an administrator terminal.' });
          const mode = getMode(body.mode) ?? getMode('fingerprint');
          const expect = ['none', 'zeros', 'ones', 'pattern', 'seed'].includes(body.expect) ? body.expect : mode.expect;
          const pick = (v, ok, dflt) => (ok(v) ? v : dflt);
          const opts = { mode: mode.id, expect, hash: pick(body.hash, (v) => typeof v === 'boolean', mode.hash),
            threads: pick(body.threads, (v) => [1, 2, 4, 8, 16, 32].includes(v), mode.threads), samples: pick(body.samples, (v) => Number.isInteger(v) && v >= 0 && v <= 100000, mode.samples),
            reread: pick(body.reread, (v) => typeof v === 'boolean', mode.reread), chunkMiB: pick(body.chunkMiB, (v) => [1, 4, 16].includes(v), 4) };
          if (opts.mode === 'verify' && expect === 'none') return json(400, { error: 'Erase verification needs the expected content.' });
          if (expect === 'pattern') { if (!/^([0-9a-fA-F]{2}){1,16}$/.test(String(body.pattern ?? ''))) return json(400, { error: 'Pattern: 1 to 16 hex bytes, e.g. FF or AA55.' }); opts.pattern = String(body.pattern).match(/../g).map((h) => parseInt(h, 16)); }
          if (expect === 'seed') { if (!/^\d{1,20}$/.test(String(body.seed ?? '')) || BigInt(body.seed) >= 1n << 64n) return json(400, { error: 'Seed: the overwrite job\'s scanSeed number.' }); opts.seed = BigInt(body.seed); }
          const id = newRunId(), p = elevatedScan ? elevatedScanPaths(scanFolder(), id, runsDir ?? undefined) : scanPaths(scanFolder(), id);
          const s = { id, state: 'waiting', mode: opts.mode, options: { threads: opts.threads, samples: opts.samples, reread: opts.reread, hash: opts.hash, chunkMiB: opts.chunkMiB }, device: { id: device.id, model: device.model ?? null, serial: device.serial ?? null, path: device.path ?? null, size: device.size ?? null }, expect, image: Boolean(scanImage), startedAt: new Date(timestamp).toISOString(), finishedAt: null, result: null, paths: p };
          scans.set(id, s); activeScans.add(s); handed = true;
          (async () => {
            try {
              // A scan reads for long: a job another process starts meanwhile ends it.
              const watch = watchAtWork(device, otherJob);
              let r; try { r = await runScanJob({ disk: m ? Number(m[1]) : null, devicePath: linuxPath, id, opts, serial: device.serial ?? null, shouldStop: watch.shouldStop }); } catch (e) { r = { ok: false, error: e.message }; }
              if (watch.why && r?.ok) Object.assign(r, { Stopped: true, AtWork: watch.why });
              s.raw = r; s.finishedAt = new Date().toISOString();
              try { s.result = summarizeScan(r); } catch (e) { s.result = { result: `scan summary failed: ${e.message}` }; }
              if (r?.ProgressError) s.result = { ...s.result, result: [s.result?.result, r.ProgressError].filter(Boolean).join(' ') };
              s.state = !r?.ok ? 'failed' : r.Stopped ? 'stopped' : 'done';
            } finally {
              if (s.state === 'waiting' || s.state === 'running') s.state = 'failed';
              activeScans.delete(s); lease.release();
              // The result is kept in memory (and in the report download); the files were only for the live view.
              for (const f of elevatedScan ? [p.stop] : [p.stop, p.progress, p.out]) unlink(f).catch(() => {});
            }
          })();
          return json(202, { id, waitingFor: scanImage || platform === 'linux' ? null : 'administrator prompt (UAC)' });
          } finally { if (!handed) lease.release(); }
        }
        if (url.pathname === '/api/scan/active') return json(200, { id: [...activeScans].at(-1)?.id ?? null });
        if (url.pathname === '/api/scan/modes') return json(200, { modes: MODES });
        if (!job) return json(404, { error: 'No such scan.' });
        if (url.pathname === '/api/scan/stop' && req.method === 'POST') { const se = elevatedError(req); if (se) return json(403, { error: se }); if (job.state === 'waiting' || job.state === 'running') await writeFileFs(job.paths.stop, 'stop', { flag: 'wx' }).catch((e) => { if (e.code !== 'EEXIST') throw e; }); return json(200, { stopping: true }); }
        if (url.pathname === '/api/scan/report') { if (!job.raw) return json(404, { error: 'Not finished.' }); res.writeHead(200, {'Content-Type':'application/json', 'Content-Disposition':'attachment; filename="flash-eraser-scan.json"'}); return res.end(JSON.stringify({ device: job.device, startedAt: job.startedAt, finishedAt: job.finishedAt, summary: job.result, raw: job.raw })); }
        if (url.pathname === '/api/scan') {
          let progress = null;
          if (!job.raw) { try { progress = JSON.parse(readPlain(job.paths.progress)); if (job.state === 'waiting') job.state = 'running'; } catch { progress = null; } }
          const r = job.raw;
          const live = r ? { phase: 'done', verified: r.BytesRead ?? 0, of: r.length ?? r.BytesRead ?? 0, bad: r.UnreadableSectors ?? 0, mismatch: r.MismatchBlocks ?? 0, zero: r.ZeroBlocks ?? 0, ff: r.FfBlocks ?? 0, data: r.DataBlocks ?? 0, buckets: r.Buckets ?? [], lat: r.CellLatency ?? [], cbad: r.CellBad ?? [], cmm: r.CellMismatch ?? [], ct: r.CellContent ?? [], tp: r.Throughput ?? [], mbps: r.Seconds > 0 ? (r.BytesRead / 1e6) / r.Seconds : 0 } : progress;
          return json(200, { id: job.id, state: job.state, mode: job.mode, options: job.options, device: job.device, expect: job.expect, image: job.image, startedAt: job.startedAt, finishedAt: job.finishedAt, offset: r?.offset ?? 0, regionGiB: 1, regionHashes: r?.RegionHashes ?? null, sha256: r?.Sha256 ?? null, slowest: r?.Slowest ?? null, badSectors: r?.BadSectors ?? null, firstMismatches: r?.FirstMismatches ?? null, result: job.result, live });
        }
        return json(404, { error: 'Unknown scan endpoint.' });
      }
      if (url.pathname === '/api/monitor') {
        // Live temperature and throughput for one disk (monitor.js), streamed as NDJSON. Read only.
        if (req.headers['x-flash-eraser-request'] !== 'monitor' || req.headers['sec-fetch-site'] === 'cross-site') { res.writeHead(403); return res.end(); }
        if (monitorBusy) { res.writeHead(429, {'Content-Type':'application/json'}); return res.end(JSON.stringify({error:'A monitor is already running.'})); }
        const id = url.searchParams.get('device'), snapshot = snapshots.get(url.searchParams.get('snapshot'));
        const interval = Number(url.searchParams.get('interval') ?? 1000);
        if (expired(snapshot)) { res.writeHead(409, {'Content-Type':'application/json'}); return res.end(JSON.stringify({error:'Inventory expired; refresh before monitoring.'})); }
        const original = snapshot.devices.filter(d => d.id && d.id === id);
        const devices = await listDevices();
        if (original.length !== 1 || !sameReportedTarget(original[0], devices)) { res.writeHead(409, {'Content-Type':'application/json'}); return res.end(JSON.stringify({error:'Device not found, ambiguous or changed; refresh inventory.'})); }
        const device = devices.find(d => d.id === id);
        const busy = quietText(device);
        if (busy) { res.writeHead(409, {'Content-Type':'application/json'}); return res.end(JSON.stringify({ error: busy })); }
        monitorBusy = true;
        let m = null, done = false;
        const open = { device, finish: null };
        monitors.add(open);
        const finish = () => { if (done) return; done = true; monitors.delete(open); monitorBusy = false; clearTimeout(cap); clearInterval(watch); try { m?.stop(); } catch { /* already gone */ } if (!res.writableEnded) res.end(); };
        open.finish = finish;
        // A job another process starts while the monitor runs ends it.
        const watch = setInterval(() => { const why = otherJob(device); if (why && !done) { res.write(JSON.stringify({ kind: 'error', error: why }) + '\n'); finish(); } }, 1000);
        watch.unref?.();
        const cap = setTimeout(() => { if (!res.writableEnded) res.write(JSON.stringify({ kind: 'end', reason: 'time limit' }) + '\n'); finish(); }, MONITOR_MAX_MS);
        req.on('close', finish);
        res.writeHead(200, {'Content-Type':'application/x-ndjson'});
        try {
          m = monitor(device, { platform, intervalMs: interval, onEvent: (e) => { if (!done) res.write(JSON.stringify(e) + '\n'); if (e.kind === 'end') finish(); } });
        } catch (e) { res.write(JSON.stringify({ kind: 'error', error: e.message }) + '\n'); finish(); }
        return;
      }
      const file = staticFiles.get(url.pathname);
      if (!file) { res.writeHead(404); return res.end(); }
      const data = await readFile(path.join(root,'ui',file[0])); res.writeHead(200, {'Content-Type':file[1]}); return res.end(data);
    } catch (e) { res.writeHead(500, {'Content-Type':'application/json'}); res.end(JSON.stringify({error: e.message})); }
  });
  server.session = session;
  return server;
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  { const why = prepareImageRefusal(process.platform, process.argv); if (why) { console.log(why); process.exit(1); } }
  if (process.platform === 'win32') cleanServerEnv();
  const imgAt = process.argv.indexOf('--scan-image'); const scanImage = imgAt > 0 ? path.resolve(process.argv[imgAt + 1]) : null;
  const imageArg = prepareImageArg(process.argv); const prepareImage = imageArg === null ? null : path.resolve(imageArg);
  // App data stays in the app folder: PowerShell compiles in data/tmp, and leftovers from a crash are swept.
  // The elevated helpers pass the app folder on a command line: quotes, $, `, % and ^ cannot pass safely.
  if (process.platform === 'win32' && !/^[A-Za-z]:\\[^\0"'`$%^]*$/.test(root)) console.log('Warning: the app folder path has a character (quote, $, `, % or ^) or is a network path; administrator steps (scan, self-test, drive read) will refuse to start. Move Flash Eraser to a plain local folder.');
  // The launcher keeps its window's browser files in these two; a link in their place stops the start.
  try { const tmp = useAppTemp(); if (process.platform === 'win32') for (const w of WINDOW_FOLDERS) ensureDir(path.join(tmp, w), path.dirname(tmp)); const sw = sweepData(); if (process.getuid?.() === 0) sweepPayloads(); if (sw.removed.length) console.log(`Removed ${sw.removed.length} leftover file(s) from the data folder.`); for (const f of sw.failed) console.log(`Could not remove ${f}`); }
  catch (e) { console.log(e.message); process.exit(1); }
  // Job records a stopped server left "running" become "interrupted" before this server listens (only
  // when the process stamped in the record is gone: erase-jobs.js ownerAlive), so the CLI restore
  // (win-restore.js jobRecordBlocker) and --status are no longer blocked by a dead job. Here, not in
  // createServer: tests build servers on the real data folder and must not rewrite its records.
  { const rc = await recoverInterruptedJobs({ store: fileJobStore() });
    for (const j of rc.interrupted) console.log(`Job ${j} was cut off by a server stop; its record now reads interrupted (whether the command reached the drive is not known).`);
    for (const j of rc.kept) console.log(`Job ${j} was started by a process whose pid is still in use or could not be checked (another Flash Eraser, or a program that reused the pid); its record stays running until that process exits.`);
    for (const f of rc.failed) console.log(`Could not update job record ${f.id ?? '(list)'}: ${f.error}`); }
  // Elevated (administrator on Windows, root on Linux): the session key then guards scan, self-test
  // and the administrator read as well; without --allow-erase erase itself stays off.
  let isAdmin = false;
  try { isAdmin = process.platform === 'win32' ? await windowsIsAdmin(promisify(execFile)) : process.getuid?.() === 0; } catch { isAdmin = false; }
  // The launcher's window adds the key it chose to its own requests; every other page needs a ticket.
  const inWindow = process.argv.includes('--window-key');
  let session = null;
  if (inWindow) { try { session = createSession({ key: await readWindowKey() }); } catch (e) { console.log(e.message); process.exit(1); } }
  let openPage = () => {}, address = '';
  const gate = consoleGate({ say: (s) => console.log(s), open: () => openPage(), address: () => address });
  const access = pageAccess(), approve = access.ask ? (check) => (process.stdin.isTTY ? gate.approve(check) : false) : undefined;
  let rootSaidYes = null, problem = null;
  if (!inWindow && access.byRoot) { try { rootSaidYes = rootApproval(); } catch (e) { problem = `No page can be let in here: ${e.message}. Start Flash Eraser with sudo in a terminal instead.`; } }
  if (!inWindow) session = createSession({ approve, rootSaidYes, onReuse: () => console.log(`A page address was used twice, so every open page lost its rights. If that was not you, another program tried to use it.${access.byRoot ? ' Reload the page to let it in again.' : ' Press Enter to open a new page.'}`) });
  if (problem) session.problem = problem;
  const server = createServer({ session, allowErase: process.argv.includes('--allow-erase'), isAdmin, scanImage, prepareImage, nvmeStack: readNvmeStack });
  { const at = process.argv.indexOf('--opened-id'); if (at > 0) try { reportOpened(server, process.argv[at + 1]); } catch (e) { console.log(e.message); } }
  if (prepareImage) console.log(`DEV: prepare-for-use formats the image file ${prepareImage}, not a disk.`);
  if (scanImage) console.log(`DEV: media scans read the image file ${scanImage}, not a disk.`);
  // With PORT unset the OS picks the port, and a Fetch bad port would make the page fail to load (listen-safe.js), so
  // listenSafe retries it before anything is printed. An explicit PORT is used as given.
  const onListening = () => {
    const url = `http://127.0.0.1:${server.address().port}`;
    console.log(`Flash Eraser: ${url}`);
    if (process.argv.includes('--allow-erase')) console.log('ERASE ENABLED.');
    if (inWindow) return;
    address = `${url}/`;
    if (!server.session) { if (process.argv.includes('--open')) openInBrowser(url).catch(() => {}); return; }
    // Root with no terminal to ask in, or with no user to give a page file to: the page shows the command for root.
    if (access.byRoot) {
      console.log(problem ?? `Open ${url} in your browser. The page shows one command for root; it lets that page erase and change drives. Run it only if the browser's address starts with ${address}`);
      openInBrowser(url, { elevated: true }).catch(() => {}); return;
    }
    // An elevated server in a browser: only a page opened through the page file can start or stop anything.
    let file = null;
    const drop = () => { if (file) { try { rmSync(file, { force: true }); } catch { /* swept at a later start */ } file = null; } };
    const open = async () => {
      drop();
      try { file = writePageFile({ dir: dataDir('tmp'), url, ticket: server.session.ticket() }); } catch (e) { return console.log(`The page file could not be written: ${e.message}`); }
      const mine = file; setTimeout(() => { if (file === mine) drop(); }, TICKET_MS).unref();
      const opened = await openInBrowser(file, { elevated: true }).catch(() => false);
      console.log(`${opened ? 'Opening Flash Eraser in your browser. If no page opens, open' : 'Open'} this file in your browser within 2 minutes: ${file}`);
      if (process.stdin.isTTY) console.log('It works once. Press Enter here to open a new page.');
    };
    process.on('exit', drop);
    if (process.stdin.isTTY) { openPage = open; createInterface({ input: process.stdin }).on('line', gate.line); }
    open();
  };
  const explicitPort = Number(process.env.PORT) || 0;
  if (explicitPort) server.listen(explicitPort, '127.0.0.1', onListening);
  else {
    try { await listenSafe(server); } catch (e) { console.log(e.message); process.exit(1); }
    onListening();
  }
}
