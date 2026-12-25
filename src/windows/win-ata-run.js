// runAta for Windows: finds the drive, checks it is the one the window showed, opens the helper for it
// (win-ata-io.js) and hands the drive interface to ata-erase-flow.js. Every erase decision is in the flow.
// Needs an administrator. A password leaves only through onSecret.
import { discover } from '../drives/devices.js';
import { sameDrive, driveIdentity } from '../erase/erase-confirm.js';
import { decodeAtaIdentify } from '../ata/ata.js';
import { windowsIdentityAmbiguous } from '../drives/identifiers.js';
import { SERIAL_RE } from './win-prep.js';
import { Secret, scrub } from '../ata/ata-secret.js';
import { runAtaErase, inspectAtaDrive, recoverAtaDrive, forgetAtaPassword, METHODS, EXPERIMENTAL } from '../ata/ata-erase-flow.js';
import { ataHelperScript, openWindowsAtaHelper, createWinAtaIo, WINDOWS_NOTE, USB_NOTE } from './win-ata-io.js';
import { createWinAtaStore, ensureJobFolder } from './win-ata-store.js';

export const ATA_ACTIONS = Object.freeze(['inspect', 'erase', 'settle', 'unlock-disable', 'erase-again', 'forget']);

// The actions that change the drive.
const CHANGING = Object.freeze(['erase', 'settle', 'unlock-disable', 'erase-again']);

const trim = (v) => String(v ?? '').trim();

// The drive of the inventory that expected (or, for a read, the given entry) points at.
function findDrive(devices, want, readOnly) {
  const matches = devices.filter((d) => d.path === want?.path);
  if (matches.length !== 1) return { why: `The drive was not found at ${want?.path ?? 'its path'}. Refresh the device list.` };
  const device = matches[0];
  if (windowsIdentityAmbiguous(device, devices)) return { why: 'More than one disk reports this serial number or unique ID, so the drive cannot be told apart. Disconnect the other one.' };
  if (!readOnly && (device.system || device.boot)) return { why: 'This is the system or boot disk. Erase it from another system or from boot media.' };
  if (!readOnly && (device.system !== false || device.boot !== false)) return { why: 'Windows does not say whether this is the system or boot disk, so it is refused.' };
  if (/raid/i.test(device.bus ?? '')) return { why: 'The disk is behind a RAID controller, which does not pass ATA commands through. Connect the drive to a SATA port.' };
  return { device };
}

// Stage reports for the app window, derived from the calls the flow makes. Facts only.
function staged(io, onLive, sentOut) {
  let stage = null, erased = false;
  const at = (id) => {
    if (!onLive || stage === id) return;
    stage = id;
    try { onLive({ stage: id, at: new Date().toISOString(), data: null }); } catch { /* the view must not affect the erase */ }
  };
  const before = (name, pick) => (...args) => { const id = pick(...args); if (id) at(id); return io[name](...args); };
  at('check');
  return {
    ...io,
    takeOffline: before('takeOffline', () => 'lock'),
    saveOriginals: before('saveOriginals', () => 'mark'),
    savePassword: before('savePassword', () => 'password'),
    send: before('send', (name) => { sentOut.any = true; if (!name.startsWith('sanitize-')) return 'password'; erased = true; return 'erase'; }),
    prepareThenErase: before('prepareThenErase', () => { sentOut.any = true; erased = true; return 'erase'; }),
    readBlocks: before('readBlocks', () => (erased ? 'verify' : null)),
    writeBlocks: before('writeBlocks', () => (stage === 'mark' ? null : 'restore')),
    bringOnline: before('bringOnline', () => 'finish'),
  };
}

const refused = (action, method, why, extra = {}) => (action === 'forget' ? { removed: false, reason: why } : {
  dryRun: false, method, command: method, ok: false, sent: false, commandState: 'not-sent', label: EXPERIMENTAL, experimental: EXPERIMENTAL, stopped: null,
  stillRunning: false, markersWritten: false, markersRestored: false, savedBlocks: null,
  error: why, result: why, instructions: '', nextActions: [], steps: [], warnings: [], passwordMayBeSet: false, ...extra,
});

const HELD_TEXT = 'The drive may hold the password that was shown. To erase or unlock it on Linux, type that password there.';

// Puts what Windows answered to the Security or Sanitize commands it did not carry out into the report, and into the
// error and result of a job that did not succeed. It calls a command rejected only for an error of SYSTEM_REFUSALS
// whose outcome is not in doubt; then the same command run again here meets the same answer, so it is not offered.
// Anything else (a timeout, a device error) may have run, and the actions stay as the flow gave them.
function withWindowsErrors(report, errors) {
  if (!errors.length) return report;
  const doubt = report.commandState === 'unknown' || report.steps.some((s) => s.endsWith(': unknown'));
  const rejected = !doubt && errors.every((e) => e.rejection);
  const sentence = (m) => (/[.!?]$/.test(String(m).trim()) ? String(m).trim() : `${String(m).trim()}.`);
  const said = errors.map((e) => (rejected ? `Windows rejected ${e.command} with error ${e.code}: ${sentence(e.message)}`
    : `${e.command} returned Windows error ${e.code}: ${sentence(e.message)} Whether it ran is not known from that.`)).join(' ');
  const text = `${said}${rejected ? ` ${WINDOWS_NOTE}` : ''}${report.passwordMayBeSet ? ` ${HELD_TEXT}` : ''}`;
  report.windowsErrors = errors;
  report.warnings.push(text);
  if (report.ok || report.readBackGap != null) return report;
  report.error = report.error ? `${report.error} ${text}` : `${report.result} ${text}`;
  report.result = report.result ? `${report.result} ${text}` : text;
  if (rejected) report.nextActions = report.nextActions.filter((a) => !['run-again', 'sanitize-again', 'erase-again'].includes(a));
  return report;
}

const AFTER_UNKNOWN = 'A command had gone to the drive.';

// action: inspect | erase | settle | unlock-disable | erase-again | forget.
// expected: { model, serial, identifySerial, uniqueId, size, path } as the window showed the drive (erase-confirm.js);
// required for every action but inspect, which may name the drive by its inventory entry (device) instead.
// onSecret(jobId, text) -> true once the app window has the password. Without it no password is set.
// deps: discover, openHelper, ensureFolder, store, platformNote (test seams).
export async function runAta({ action = 'erase', device = null, method = null, expected = null, jobId = null, operatorPassword = null, onSecret = null, onLive = null, shouldStop = null, deps = {} } = {}) {
  if (!ATA_ACTIONS.includes(action)) throw new RangeError('unknown action');
  if (action === 'erase' && !METHODS[method]) throw new RangeError('unknown ATA erase method');
  const no = (why, extra) => refused(action, method, why, extra);
  const want = expected ?? (action === 'inspect' && device ? driveIdentity(device) : null);
  if (!want) return no(sameDrive(null, {}));

  // A typed password that cannot be used is answered here, before any drive or helper is touched.
  if (operatorPassword && !(operatorPassword.secret instanceof Secret)) {
    try { new Secret(String(operatorPassword.secret ?? '')).wipe(); } catch (e) { return no(`${e.message} Nothing was sent.`); }
  }

  const devices = await (deps.discover ?? discover)();
  // inspect reads; forget reads and removes this app's own file. Neither changes the drive.
  const reads = action === 'inspect' || action === 'forget';
  const found = findDrive(devices, want, reads);
  if (!found.device) return no(found.why);
  const drive = found.device;
  // The inventory does not carry the drive's own serial; it is compared on what the helper reads.
  const listed = sameDrive(want, driveIdentity(drive), { notRead: ['identifySerial'] });
  if (listed) return no(listed);
  const number = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(drive.path ?? '');
  const serial = trim(drive.serial) || trim(drive.reportedUniqueId);
  if (!number || !SERIAL_RE.test(serial)) return no('The system lists no serial number or unique ID for this drive, so it cannot be told apart.');

  let session, folder;
  try {
    folder = (deps.ensureFolder ?? ensureJobFolder)();
    session = await (deps.openHelper ?? openWindowsAtaHelper)((deps.helperScript ?? ataHelperScript)({ disk: Number(number[1]), serial, folder, readOnly: reads }));
  } catch (e) { return no(`${e.message} Nothing was sent.`); }

  const sentOut = { any: false };
  // A typed password may arrive as text; it is held as a Secret and overwritten when the job ends.
  let typed = null;
  if (operatorPassword && !(operatorPassword.secret instanceof Secret)) {
    typed = new Secret(String(operatorPassword.secret ?? ''));
    operatorPassword = { ...operatorPassword, secret: typed };
  }
  let store = null;
  try {
    store = deps.store ?? createWinAtaStore({ dir: folder });
    const info = session.info;
    // Read again through the handle this job keeps: the serial here is what the drive itself answered.
    const answered = info.identify ? decodeAtaIdentify(Buffer.from(info.identify, 'base64')).strings.serial.text : null;
    const identifySerial = trim(answered) || null;
    const readNow = { model: info.model || null, serial: info.serial || null, identifySerial, uniqueId: info.uniqueId || null, size: info.size || null, path: info.path || null };
    const differs = sameDrive(want, readNow);
    if (differs) return no(`${differs} Nothing was sent.`);
    if (!identifySerial) return no('The drive answered IDENTIFY without a serial number. Nothing was sent.');
    // With no serial of the drive's own in what was shown, what it answers now must be the listed one.
    if (CHANGING.includes(action) && !trim(want.identifySerial) && identifySerial.toUpperCase() !== trim(want.serial).toUpperCase()) {
      return no(`The drive answers with serial ${identifySerial}, and that serial was not shown. Read the drive, then confirm it again. Nothing was sent.`);
    }

    // A disk that was offline before any job of this app for it stays offline.
    const earlier = await store.listRecords(identifySerial);
    const leaveOffline = info.wasOffline === true && !earlier.some((r) => r.diskOffline || !r.finished);
    const showPassword = async (id, secret) => (onSecret ? (await onSecret(id, secret.reveal())) === true : false);
    const made = createWinAtaIo({ session, store, showPassword, leaveOffline, ...(deps.io ?? {}) });
    const io = staged(made.io, onLive, sentOut);
    if (CHANGING.includes(action) && shouldStop?.()) return no('Stopped on request before anything was sent.', { stopped: 'before' });

    const serialOf = { serial: identifySerial };
    if (action === 'forget') return await forgetAtaPassword(io, { ...serialOf, jobId });
    const report = action === 'inspect' ? await inspectAtaDrive(io, serialOf)
      : action === 'erase' ? await runAtaErase(io, { ...serialOf, method })
        : await recoverAtaDrive(io, { ...serialOf, action, operatorPassword, method, jobId });
    if (/^usb$/i.test(info.busType ?? '') && ['erase', 'erase-again'].includes(action)) report.warnings.unshift(USB_NOTE);
    report.warnings.push(...(store.warnings ?? []).filter((w) => !report.warnings.includes(w)));
    if (report.diskOffline === true) report.warnings.push('The disk is offline in Windows. That is not kept over a restart of the PC.');
    if (made.refusals.length) {
      // The helper's check on its own handle held a command back: say why.
      const why = [...new Set(made.refusals)].join(' ');
      report.warnings.push(why);
      if (!report.ok && report.readBackGap == null) report.error = `${report.error ?? report.result} ${why}`;
    }
    return withWindowsErrors(Object.assign(report, {
      dryRun: false, disk: Number(number[1]), command: report.method, firmware: drive.firmware ?? null, stopped: null,
      experimental: EXPERIMENTAL, stillRunning: report.stillRunning === true, markersWritten: report.markersWritten ?? false,
      markersRestored: report.markersRestored ?? false, savedBlocks: report.savedBlocks ?? null,
      savedBlocksDeleted: report.markersWritten === true && report.savedBlocks === null,
    }), made.windowsErrors);
  } catch (e) {
    // The flow removes passwords from what it throws; a typed one is removed here as well.
    const text = scrub(e?.message ?? e, operatorPassword?.secret instanceof Secret ? [operatorPassword.secret] : []);
    if (!sentOut.any) return no(text);
    return no(`ERASE STATE UNKNOWN: ${text}. ${AFTER_UNKNOWN}`, { sent: true, commandState: 'unknown', nextActions: ['settle'] });
  } finally {
    typed?.wipe();
    await session.close();
  }
}
