// SATA erase and recovery on Linux: the checks of this system, then ata-erase-flow.js over linux-ata-io.js.
// expected { model, serial, identifySerial, uniqueId, size, path } is what the window showed; the drive is read again here
// and compared (erase-confirm.js sameDrive) before anything that changes it.
// The app runs as root (sudo sh start-linux.sh --allow-erase); without root nothing is opened or sent.
import { execFile } from 'node:child_process';
import { realpath } from 'node:fs/promises';
import { promisify } from 'node:util';
import { discover as discoverDevices } from '../drives/devices.js';
import { linuxInUse, MEMBER_SIGNATURES } from '../erase/target-prep.js';
import { sameDrive, driveIdentity } from '../erase/erase-confirm.js';
import { decodeAtaIdentify } from '../ata/ata.js';
import { classifyAtaResult } from '../ata/ata-status.js';
import { Secret, scrub } from '../ata/ata-secret.js';
import { runAtaErase, recoverAtaDrive, inspectAtaDrive, forgetAtaPassword, METHODS, EXPERIMENTAL } from '../ata/ata-erase-flow.js';
import { createLinuxAtaIo } from './linux-ata-io.js';
import { createLinuxAtaStore, movedText } from './linux-ata-store.js';
import { keepAwake } from './linux-ata-awake.js';
import { chooseCheck, chooseMark, lookEach } from './linux-at-work.js';
import { sendInWorker } from './linux-ata-spawn.js';

const run = promisify(execFile);
export const ATA_ACTIONS = Object.freeze(['inspect', 'erase', 'settle', 'unlock-disable', 'erase-again', 'forget']);
// The actions that change the drive: they hold the disk and refuse a system or in-use disk.
export const CHANGING = Object.freeze(['erase', 'settle', 'unlock-disable', 'erase-again']);
const POOL_SIGNATURES = ['linux_raid_member', 'LVM2_member', 'zfs_member', 'bcache', 'ceph_bluestore', 'VMFS_volume_member'];

export const USB_WARNING = 'This drive is behind a USB adapter. The adapter may reset during a long command and leave the drive locked with the password that was shown. A SATA port avoids that.';
export const NO_MOUNT_WARNING = 'Do not mount or write to this disk until it has been read again.';

const norm = (s) => String(s ?? '').replace(/[\s._-]/g, '').toUpperCase();
const clean = (s) => String(s ?? '').trim();

// Whether the kernel's own ATA layer serves the disk: its sysfs path then runs through an ataN port. Behind a SAS or
// USB adapter the SCSI commands are translated elsewhere.
export async function isLibata(devicePath, { resolve = realpath } = {}) {
  try { return /\/ata\d+\//.test(await resolve(`/sys/block/${devicePath.slice('/dev/'.length)}/device`)); } catch { return false; }
}

// The inventory entry to compare with what was shown: the one with the listed serial, else the unique identifier,
// else what stands at the path, so that the reason can name what changed. Throws with the reason.
export function findTarget(devices, expected) {
  const all = (key, value) => (norm(value) ? devices.filter((d) => norm(d[key]) === norm(value)) : []);
  let hits = all('serial', expected?.serial);
  if (!hits.length) hits = all('reportedUniqueId', expected?.uniqueId);
  if (hits.length > 1) throw new Error(`${hits.length} drives report the same serial number or unique identifier (${hits.map((d) => d.path).join(', ')}); they cannot be told apart. Disconnect all but one.`);
  const d = hits[0] ?? devices.find((x) => x.path === expected?.path) ?? null;
  const why = sameDrive(expected, d && driveIdentity(d), { notRead: ['identifySerial'] });
  if (why) throw new Error(why);
  for (const [key, name] of [['serial', 'serial number'], ['reportedUniqueId', 'unique identifier']]) {
    const twin = all(key, d[key]).find((x) => x !== d);
    if (twin) throw new Error(`${twin.path} reports the same ${name} as ${d.path}; they cannot be told apart. Disconnect one.`);
  }
  if (!/^\/dev\/sd[a-z]{1,3}$/.test(d.path)) throw new Error(`${d.path} is not a SATA disk (/dev/sdX). NVMe drives have their own erase methods.`);
  return d;
}

// What IDENTIFY DEVICE answers on an open drive: { id } when the command ended cleanly with a whole, usable block,
// else { why }.
async function readDrive(io) {
  const o = await io.identify();
  if (classifyAtaResult(o).state !== 'sent' || o.data?.length !== 512) return { why: 'IDENTIFY DEVICE did not end cleanly with 512 bytes' };
  const id = decodeAtaIdentify(o.data);
  if (id.blank) return { why: 'IDENTIFY DEVICE returned no data' };
  if (id.checksum === 'bad') return { why: 'IDENTIFY DEVICE has a wrong checksum' };
  return { id };
}

// The serial the drive at devicePath answers with: a string, null when it reports none, undefined when not read.
export async function readIdentifySerial(devicePath, deps = {}) {
  const io = createLinuxAtaIo({ devicePath, store: null, showPassword: null, ...pick(deps) });
  try {
    await io.open({ readOnly: true });
    const { id } = await readDrive(io);
    return id ? clean(id.strings.serial.text) || null : undefined;
  } catch { return undefined; } finally {
    try { await io.close(); } catch { /* the process closes what is left */ }
  }
}

const pick = (deps) => Object.fromEntries(['send', 'openFile', 'others', 'flush', 'now', 'wait'].filter((k) => deps[k]).map((k) => [k, deps[k]]));

// Why this disk must not be changed now. Empty: nothing stands in the way.
export function targetBlockers(d) {
  const out = [];
  if (d.system === true || d.boot === true) out.push('This is the system or boot disk. Start Linux from another disk or a live USB stick, then erase this one.');
  if (d.swap === true) out.push('Swap is active on this disk; run swapoff first.');
  out.push(...linuxInUse(d).blockers);
  for (const v of d.volumes ?? []) {
    if (POOL_SIGNATURES.includes(v.filesystem)) out.push(`${v.path} carries a ${MEMBER_SIGNATURES[v.filesystem]} signature. Remove the disk from its array or pool, then clear the signature (wipefs -a ${v.path}).`);
  }
  return [...new Set(out)];
}

const COMMANDS = Object.freeze({
  'ata-security-erase': 'ATA SECURITY ERASE UNIT (F4h), normal',
  'ata-security-erase-enhanced': 'ATA SECURITY ERASE UNIT (F4h), enhanced',
  'ata-sanitize-block': 'ATA SANITIZE BLOCK ERASE EXT (B4h/0012h)',
  'ata-sanitize-crypto': 'ATA SANITIZE CRYPTO SCRAMBLE EXT (B4h/0011h)',
  'ata-sanitize-overwrite': 'ATA SANITIZE OVERWRITE EXT (B4h/0014h)',
});

const refused = (action, error) => (action === 'forget' ? { removed: false, reason: error }
  : { ok: false, sent: false, commandState: 'not-sent', markersWritten: false, markersRestored: false, stopped: null, stillRunning: false, savedBlocks: null, experimental: EXPERIMENTAL, error, result: error, steps: [], warnings: [], nextActions: [] });

// deps (all for tests): platform, uid, discover, store, send, openFile, flush, rereadTable, keepAwake, now, wait.
export async function runAta({ action, expected = null, method = null, jobId = null, operatorPassword = null, onSecret = null, onLive = null, shouldStop = null, deps = {} } = {}) {
  if (!ATA_ACTIONS.includes(action)) throw new RangeError(`action is one of ${ATA_ACTIONS.join(', ')}`);
  const platform = deps.platform ?? process.platform;
  const uid = deps.uid ?? process.getuid?.();
  if (platform !== 'linux') return refused(action, 'This is the Linux route of the SATA erase.');
  if (uid !== 0) return refused(action, 'SATA erase needs root. Start Flash Eraser with: sudo sh start-linux.sh --allow-erase. Nothing was sent.');
  const changing = CHANGING.includes(action);
  if ((action === 'erase' || action === 'erase-again') && !METHODS[method]) return refused(action, 'No SATA erase method was chosen. Nothing was sent.');

  let stage = null;
  const live = (next, data = null) => {
    if (next === stage && data === null) return;
    stage = next;
    try { onLive?.({ stage: next, at: new Date().toISOString(), data }); } catch { /* the view must not affect the erase */ }
  };
  const showPassword = async (id, secret) => (onSecret ? (await onSecret(id, secret.reveal())) === true : false);

  live('check');
  let listed = [];
  const read = async () => findTarget(listed = await (deps.discover ?? discoverDevices)(), expected);
  let target;
  try { target = await read(); } catch (e) { return refused(action, `${e.message} Nothing was sent.`); }
  if (!changing) {
    const busy = chooseCheck('sata', deps)(target, { listed });
    if (busy) return refused(action, busy);
  }
  if (changing) {
    const blockers = targetBlockers(target);
    if (blockers.length) return refused(action, `${blockers.join(' ')} Nothing was sent.`);
    if (shouldStop?.()) return { ...refused(action, 'Stopped on request before anything was sent.'), stopped: 'before' };
  }

  const usb = String(target.bus ?? '').toLowerCase() === 'usb';
  const store = deps.store ?? createLinuxAtaStore();
  let typed = null, awake = null, io = null, result = null, mark = null;
  // A read of several commands looks for another job's mark before each one, so an erase started meanwhile meets one.
  const each = action === 'inspect' ? lookEach(() => chooseCheck('sata', deps)(target, { listed })) : null;
  const warnings = [];
  try {
    // Held from before the first command until the job ends.
    if (changing) mark = chooseMark('sata', deps)([target, { serial: expected?.identifySerial }]);
    if (mark?.warning) warnings.push(mark.warning);
    store.prepare();
    // Said before anything is sent: where the password will be, when that is not the app's own folder.
    if (store.notice) live('check', { notice: store.notice });
    io = createLinuxAtaIo({
      devicePath: target.path, store, showPassword, onStage: live,
      ...pick(deps),
      ...(each ? { send: each.wrap(deps.send ?? sendInWorker) } : {}),
    });
    await io.open({ readOnly: !changing });
    if (changing) await io.takeOffline();
    // Read again now that the device is open and held: a drive put in its place since the first reading is seen here,
    // and one put there later cannot answer through the descriptors opened above.
    try { target = await read(); } catch (e) { return refused(action, `${e.message} Nothing was sent.`); }
    if (changing) {
      const blockers = targetBlockers(target);
      if (blockers.length) return refused(action, `${blockers.join(' ')} Nothing was sent.`);
    }

    // The drive's own serial, read through the descriptor just opened. What is destroyed must have answered with the
    // one that was shown; an action that changes nothing goes on without it, so that it can show the saved password.
    const answer = await readDrive(io);
    const id = answer.id ?? null;
    if (changing && !id) return refused(action, `The drive's own serial number could not be read: ${answer.why}.${usb ? ' The adapter drops these commands: connect the drive to a SATA port.' : ''} Nothing was sent.`);
    const own = id ? clean(id.strings.serial.text) || null : undefined;
    const different = sameDrive(expected, driveIdentity(target, own ?? null), own === undefined ? { notRead: ['identifySerial'] } : {});
    if (different) return refused(action, `${different} Nothing was sent.`);
    if (changing && !clean(expected.identifySerial) && norm(own) !== norm(target.serial)) {
      return refused(action, `The window did not show the drive's own serial number (${own ?? 'none'}). Read the drive list again. Nothing was sent.`);
    }
    // The flow compares IDENTIFY with the drive's own text of its serial, which the system may list in another form.
    const driveSerial = own ?? (clean(expected.identifySerial) || clean(target.serial));
    const firmware = (id && clean(id.strings.firmware.text)) || (target.firmware ?? null);
    const full = id !== null;
    // A kernel setting for the length of the job, and only for a job that may change the drive or has to read an abort.
    if (await (deps.isLibata ?? isLibata)(target.path)) await io.useDescriptorSense();
    if (changing && usb && !(full && id.checksum === 'ok')) {
      return refused(action, 'The USB adapter does not pass a full ATA IDENTIFY with a valid checksum, so it drops these commands. Connect the drive to a SATA port. Nothing was sent.');
    }

    if (changing) {
      awake = await (deps.keepAwake ?? keepAwake)();
      if (awake.warning) warnings.push(awake.warning);
      if (usb) warnings.push(USB_WARNING);
    }

    if (operatorPassword) {
      const given = operatorPassword.secret;
      typed = given instanceof Secret ? null : new Secret(String(given ?? ''));
      operatorPassword = { ...operatorPassword, secret: typed ?? given };
    }

    if (action === 'inspect') result = await inspectAtaDrive(io, { serial: driveSerial });
    else if (action === 'forget') result = await forgetAtaPassword(io, { serial: driveSerial, jobId });
    else if (action === 'erase') result = await runAtaErase(io, { method, serial: driveSerial });
    else result = await recoverAtaDrive(io, { serial: driveSerial, action, operatorPassword, method, jobId });
    if (each?.why) return refused(action, each.why);
    // Looked at once more, so that a folder replaced late is reported beside the path of the password file.
    const moved = store.movedAway();
    if (action === 'forget') return store.warnings.length ? { ...result, warnings: [...new Set([...(result.warnings ?? []), ...store.warnings])] } : result;

    result = {
      ...result, stopped: null, stillRunning: result.stillRunning === true, firmware, experimental: EXPERIMENTAL,
      markersWritten: result.markersWritten ?? false, markersRestored: result.markersRestored ?? false, savedBlocks: result.savedBlocks ?? null,
      command: COMMANDS[result.method] ? `${COMMANDS[result.method]}, SG_IO ATA PASS-THROUGH (16)` : null,
      warnings: [...new Set([...warnings, ...result.warnings, ...store.warnings])],
    };
    if (moved && !result.sent && !result.ok) result.error = [result.error, movedText(store.root)].filter(Boolean).join(' ');
    if (store.notice) Object.assign(result, { jobFiles: store.root, result: [result.result, `Job files: ${store.root}.`, store.hidden].filter(Boolean).join(' ') });
    // The saved blocks are pre-erase data: a successful erase removes them.
    const erased = result.ok || result.readBackGap != null;
    if (erased && result.markersWritten) result.savedBlocksDeleted = result.savedBlocks === null;
    if (result.diskOffline || result.stillRunning || (result.sent && result.commandState === 'unknown')) result.warnings.push(NO_MOUNT_WARNING);

    // The hold ends first: the kernel does not reread the table of a claimed disk.
    await io.bringOnline();
    // Only the hold kept the disk away from the system, and it has ended.
    result.diskOffline = false;
    if (erased && result.sent) {
      try { await (deps.rereadTable ?? ((p) => run('blockdev', ['--rereadpt', p], { timeout: 60_000 })))(target.path); }
      catch { result.warnings.push('The kernel did not reread the partition table; it may still list the old partitions until the drive is reconnected or the PC restarted.'); }
    }
    return result;
  } catch (e) {
    // The flow removes passwords from what it throws; a typed one is removed here as well.
    const text = scrub(e?.message ?? e, operatorPassword?.secret instanceof Secret ? [operatorPassword.secret] : []);
    store.movedAway();
    const failed = (r) => (store.warnings.length ? { ...r, warnings: [...new Set([...(r.warnings ?? []), ...store.warnings])] } : r);
    // The hold ends below, so the disk is not left offline.
    if (result) return failed({ ...result, diskOffline: false, warnings: [...result.warnings, `After the job: ${text}`] });
    if (io?.mayHaveChanged()) {
      return failed({ ...refused(action, `ERASE STATE UNKNOWN: ${text}. A command had gone to the drive.`), sent: true, commandState: 'unknown', warnings: [NO_MOUNT_WARNING], nextActions: ['settle'] });
    }
    return failed(refused(action, text));
  } finally {
    live('finish');
    awake?.release();
    try { await io?.close(); } catch { /* the process closes what is left */ }
    try { store.close(); } catch { /* the process closes what is left */ }
    typed?.wipe();
    // Last: closing the drive still sends to it.
    mark?.release();
  }
}
