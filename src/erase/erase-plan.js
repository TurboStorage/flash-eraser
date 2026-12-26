// Dry-run NVMe erase planner. Given what the OS and the controller reported, it
// lists each NVMe erase method, whether this device and this OS path can run it,
// what blocks it, and the exact command that WOULD be sent. It never executes.

import { STANDARDS, DEFAULT_STANDARD, standardSummary } from './overwrite-standards.js';
import { shQuote } from '../drives/identifiers.js';
import { experimentalNotice } from './experimental.js';
import { linuxInUse } from './target-prep.js';
import { tcgEraseSupport, baseComId } from '../tcg/tcg-erase.js';
import { busFamily, ATA_METHODS, SCSI_METHODS, ataSupport, ataSecurityState, WINDOWS_METHOD_NOTES, ataAssurance, eraseTimeText, hiddenAreaWarning } from '../ata/ata.js';
import { translatedFormatSupport, TRANSLATED_FORMAT_METHODS, STORNVME_BRANCH, analysedStornvme } from '../windows/windows-erase-transports.js';
import { unitsText } from '../scsi/scsi-sanitize-flow.js';
import { toolCommand } from '../server/tool-command.js';

export const PLAN_VERSION = 1;
// Only the exact routes recorded as verified in docs/HARDWARE-VALIDATION.md. Every other route is selectable all the same,
// with the experimental label.
export const HARDWARE_TESTED = Object.freeze({ win32: Object.freeze(['win-format-user-data', 'sanitize-block', 'sanitize-crypto', 'overwrite']), linux: Object.freeze(['format-user-data', 'format-crypto', 'sanitize-block', 'sanitize-crypto']) });
// Tested routes: the notice says which part never ran.
export const HARDWARE_PARTLY_TESTED = Object.freeze({ win32: Object.freeze({ 'sanitize-block': 'Ran on three drive models from the command line, and on one of them as a guided job, on the standard Windows NVMe driver. The native NVMe driver and a sanitize that fails or loses power have never been run.', 'sanitize-crypto': 'Ran on one drive model on the standard Windows NVMe driver. The native NVMe driver and a sanitize that fails or loses power have never been run.', overwrite: 'One pass with every block read back ran on one drive model. The capacity check and the standards with more passes have never run on a drive.', 'win-format-user-data': 'Ran on one drive model, from the command line and as a guided job, including the restore of the 3 test blocks after an interrupted run. The write-back after a refused command has never run on a drive.' }), linux: Object.freeze({ 'sanitize-block': 'Ran on one drive model from the command line and as a guided job. A sanitize that fails or loses power has never been run.', 'sanitize-crypto': 'Ran on one drive model from the command line and as a guided job. A sanitize that fails or loses power has never been run.' }) });

// Windows paths (Microsoft Learn, "StorNVMe command set support",
// "IOCTL_STORAGE_REINITIALIZE_MEDIA"), checked 2026-11-21:
// - Format NVM through IOCTL_STORAGE_PROTOCOL_COMMAND is WinPE only.
// - Sanitize through IOCTL_STORAGE_PROTOCOL_COMMAND: the table (row 84h, ms.date 2024-12-20) lists Windows 11 and
//   Windows Server 2022, but storport.sys 10.0.26100.10248 refuses it outside WinPE (win-erase.js).
// - SCSI SANITIZE (48h) through IOCTL_SCSI_PASS_THROUGH: translated by StorNVMe to NVMe Sanitize, block and
//   crypto erase only ("StorNVMe SCSI translation support"). This is the route the plan shows.
//   On a drive without that Sanitize action StorNVMe builds a Format NVM from the same command (win-format.js; read
//   from stornvme.sys, not documented by Microsoft). The win-format rows are that route.
// - IOCTL_STORAGE_REINITIALIZE_MEDIA offloads a sanitize (crypto erase by default),
//   data disks only in regular Windows. ntddstor.h (SDK 10.0.26100.0, line 5901) has no NTDDI guard for
//   STORAGE_REINITIALIZE_MEDIA, so the gate is Windows Server 2022 (build 20348); the same gate as win-erase.js.
export const WIN_SANITIZE_BUILD = 20348;
export const WIN_REINIT_STRUCT_BUILD = 20348;

// Strongest first; the first available method is recommended. assurance: the intended NIST SP 800-88
// level before any run (a result's class comes from assurance.js claimFromResult). Labels say what a
// route does, never a result. TCG rows: the level is emitted only when Locking is enabled (tcgSupport via
// tcg-erase.js tcgEraseSupport; Opal 2.30 5.1.2.2); otherwise the row is unsupported and its level null.
const METHODS = [
  { id: 'sanitize-crypto', kind: 'sanitize', label: 'Sanitize: crypto erase', sanact: 4, assurance: 'purge' },
  { id: 'sanitize-block', kind: 'sanitize', label: 'Sanitize: block erase', sanact: 2, assurance: 'purge' },
  { id: 'format-crypto', kind: 'format', label: 'NVMe secure erase: crypto', ses: 2, assurance: 'purge' },
  { id: 'format-user-data', kind: 'format', label: 'NVMe secure erase: user data', ses: 1, assurance: 'purge' },
  { id: 'win-format-crypto', kind: 'winformat', label: 'NVMe secure erase: crypto, through the Windows driver', assurance: 'purge' },
  { id: 'win-format-user-data', kind: 'winformat', label: 'NVMe secure erase: user data, through the Windows driver', assurance: 'purge' },
  { id: 'tcg-revert-msid', kind: 'tcg', flow: 'msid', label: 'TCG Revert (self-encrypting drive, owner never set)', assurance: 'purge' },
  { id: 'tcg-psid-revert', kind: 'tcg', flow: 'psid', label: 'TCG PSID revert (self-encrypting drive, PSID from the label)', assurance: 'purge' },
  { id: 'sanitize-overwrite', kind: 'sanitize', label: 'Sanitize: overwrite', sanact: 3, assurance: 'purge' },
  { id: 'overwrite', kind: 'overwrite', label: 'Overwrite every block once, then read back (any drive)', assurance: 'clear' },
];

// The label family of a drive (experimental.js).
const labelFamily = (bus) => (busFamily(bus) === 'ata' ? 'sata' : busFamily(bus) === 'scsi' ? 'sas' : 'nvme');
// What the Windows NVMe driver that was read (win-stack.js readNvmeStack) makes untried for a route, or null.
function untriedDriver(kind, nvmeDriver) {
  const d = nvmeDriver?.driver;
  if (kind === 'sanitize' && nvmeDriver?.stack === 'native') return 'the native NVMe driver (nvmedisk) has not run with this route';
  if (kind !== 'winformat' || !Number.isInteger(d?.build)) return null;
  if (analysedStornvme(d)) return null;
  return `stornvme.sys major ${d.major}, build ${d.build}, revision ${d.revision} was not analysed for this route (analysed: ${STORNVME_BRANCH.text})`;
}
// The label of a drive, by the family of its bus.
export const driveLabel = (bus) => experimentalNotice(labelFamily(bus));
const isNvmeBus = bus => String(bus || '').toLowerCase() === 'nvme';
// /dev/nvme0n1 -> /dev/nvme0 ; returns null for anything else.
export function linuxController(path) {
  const m = typeof path === 'string' && /^\/dev\/(nvme\d+)n(\d+)$/.exec(path);
  return m ? { controller: `/dev/${m[1]}`, namespace: Number(m[2]) } : null;
}

function tcgSupport(method, id, tcg) {
  if (!id) return { supported: null, reason: 'Identify Controller not read' };
  if (!id.oacs.securitySendReceive) return { supported: false, reason: 'drive has no Security Send/Receive (no TCG)' };
  const disc = tcg?.discovery;
  if (!disc || disc.error) return { supported: null, reason: `TCG discovery not read (${tcg?.summary ?? 'needs administrator'})` };
  const e = tcgEraseSupport(disc);
  // An unread Locking state or Pyrite active mechanism is "not known" (supportUnknown), not a blocker.
  if (e.erases === null) return { supported: null, reason: e.why };
  if (e.erases !== true) return { supported: false, reason: e.why };
  if (baseComId(disc) == null) return { supported: false, reason: 'no base ComID in Level 0 Discovery' };
  if (method.flow === 'msid') {
    if (disc.blockSid?.sidAuthenticationBlocked) return { supported: false, reason: 'Block SID is active (the PC firmware blocked the owner authority at boot); a power cycle clears it unless the firmware sends it again. Use PSID revert instead.' };
    if (disc.blockSid?.sidValueEqualsMsid === false) return { supported: false, reason: 'the drive has an owner password (SID differs from MSID); use PSID revert' };
    if (disc.blockSid?.sidValueEqualsMsid !== true) return { supported: null, reason: 'whether the owner password is still the default (MSID) is not reported' };
  }
  return { supported: true, how: e.how };
}
function deviceSupport(method, id, device, ns, tcg) {
  if (method.kind === 'tcg') return tcgSupport(method, id, tcg);
  if (method.kind === 'overwrite') {
    if (!(device.size > 0)) return { supported: null, reason: 'disk size not reported' };
    return device.readOnly === true ? { supported: false, reason: 'the disk is read-only' } : { supported: true };
  }
  if (!id) return { supported: null, reason: 'Identify Controller not read' };
  if (method.kind === 'winformat') return translatedFormatSupport(method.id, { device, identifyController: id, identifyNamespace: ns });
  if (method.kind === 'sanitize') {
    const key = { 4: 'cryptoErase', 2: 'blockErase', 3: 'overwrite' }[method.sanact];
    return id.sanicap[key] ? { supported: true } : { supported: false, reason: `controller does not report Sanitize ${key} (SANICAP)` };
  }
  if (!id.oacs.formatNvm) return { supported: false, reason: 'controller does not report NVMe secure erase (OACS bit 1)' };
  if (method.ses === 2 && !id.fna.cryptoEraseSupported) return { supported: false, reason: 'controller does not report NVMe secure erase with crypto erase (FNA bit 2)' };
  return { supported: true };
}

function mountedVolumes(device) {
  return (device.volumes || []).flatMap(v => (v.mountpoints || []).map(m => ({ volume: v.path, mount: m })));
}

// Device self-test (log 06h, decodeSelfTestLog): the blocker text when a self-test is running, else
// null. Shared by the planner and the stand-alone tools that do not go through it, so the rule and
// its wording are the same everywhere.
export function selfTestRunning(selfTestLog) {
  if (!selfTestLog?.current || selfTestLog.current === 'none') return null;
  return `A ${selfTestLog.current} self-test is running (${selfTestLog.currentPercent ?? '?'}%). Wait for it to finish, or stop it with Abort in the Tools panel, then plan the erase again.`;
}
// Device Self-test log 06h (NVMe Base 2.4 section 5.2.13.1.7, Figure 218): a drive that reports Device Self-test and whose log
// cannot be read is refused by the planner and by every executor (unknown is not "none").
export const SELF_TEST_UNREAD = 'The self-test log was not read, so a running self-test could not be ruled out; the erase would abort it.';
// Self-test state of an NVMe drive for the tools that do not go through the planner (poll is
// nvme-query.js querySelfTestPoll, injected): a blocker when a
// test is running, a warning when the log could not be read, nothing for other buses.
export async function selfTestCheck(device, poll, platform) {
  if (String(device?.bus || '').toLowerCase() !== 'nvme') return {};
  let r; try { r = await poll(device, { platform }); } catch (e) { r = { status: 'unavailable', reason: e.message }; }
  const unread = (why) => ({ blocker: `The self-test log was not read (${why}), so a running self-test could not be ruled out.` });
  if (r?.status !== 'reported') return unread(r?.reason ?? 'no answer');
  if (r.identity?.result === 'mismatch') return { blocker: "The drive that answered the self-test read does not match the inventory entry (disk numbers may have changed). Refusing: list the drives again." };
  if (r.identity?.result !== 'match') return unread('the answer could not be tied to the inventory entry');
  return { blocker: selfTestRunning(r.log) };
}

// Support for one SAS method from REPORT SUPPORTED OPERATION CODES: scsiErase.support[id] is 'yes', 'no' or 'unknown'.
function scsiSupport(fm, scsiErase) {
  const s = scsiErase?.support?.[fm.id];
  if (s === 'yes') return { supported: true };
  if (s === 'no') return { supported: false, reason: 'The drive reports that it does not support this action.' };
  return { supported: null, reason: 'Whether the drive supports this action is not known: it was not read, or the drive does not report it' };
}


// The methods a normal Windows system is expected to refuse (WINDOWS_METHOD_NOTES says why).
const WINDOWS_PE_ONLY = ['ata-security-erase', 'ata-security-erase-enhanced', 'ata-sanitize-crypto'];

// The app's own record can be out of date (another program may have run a sanitize since), so it blocks nothing.
const FAILED_SANITIZE_WARNING = 'The last sanitize of this drive that this app recorded failed. While that stands the drive refuses this; run a sanitize first.';

// Why the drive's password or sanitize state stops an ATA route the drive reports, or null: what ata-erase-flow.js
// does with each state. Security Erase states are part of ataSupport.
function ataStateBlocker(id, security, sanitizeFailed) {
  if (!id.startsWith('ata-sanitize-')) return null;
  if (security?.locked) return 'The drive is locked with a password. Unlock it in the Recovery panel first.';
  if (!security?.enabled || sanitizeFailed) return null;
  return security.frozen ? 'The drive has a password and is frozen. Cut and restore its power, then unlock it in the Recovery panel first.'
    : 'The drive has a password set. Unlock it and remove the password in the Recovery panel first.';
}

// SATA and SAS: the strongest route the drive reports and this system can run, experimental or not. A route Windows
// is expected to refuse comes after those that are expected to run; then the class, then a route proven on hardware,
// then the order of the list.
const methodClass = (m) => m.assurance ?? (/^tcg-/.test(m.method) || m.method === 'overwrite' ? METHODS.find((x) => x.id === m.method)?.assurance : null) ?? null;

export function strongestRoute(methods, platform, classOf = methodClass) {
  const CLASS = { purge: 2, clear: 1 };
  const key = (m) => [platform === 'win32' && WINDOWS_PE_ONLY.includes(m.method) ? 0 : 1, CLASS[classOf(m)] ?? 0, m.hardwareTested ? 1 : 0];
  return methods.filter((m) => m.available && m.deviceSupport !== null)
    .sort((a, b) => { const x = key(a), y = key(b); return y[0] - x[0] || y[1] - x[1] || y[2] - x[2]; })[0]?.method ?? null;
}

export function planErase({ platform, osBuild = null, device, identifyController = null, identifyNamespace = null, sanitizeLog = null, selfTestLog = null, firmwareLog = null, identity = null, linuxControllerPath = null, tcg = null, exclusive = null, ataErase = null, nvmeCli = null, hiddenArea = null, nvmeDriver = null, scsiErase = null, ataSanitizeFailed = false, pci = null }) {
  if (!device || typeof device !== 'object') throw new TypeError('device required');
  const common = [], commonWarnings = [], nvmeOnly = [];
  // On an ATA drive the hidden-area check (native max and DCO max) decides the overwrite Clear class.
  // Not read is the default: the reads are not built yet, so the class is withheld, never assumed.
  // A SATA drive behind a USB adapter is an ATA drive once its IDENTIFY came through.
  const family = busFamily(device.bus) === 'other' && ataErase ? 'ata' : busFamily(device.bus);
  // Behind any other connection (a USB adapter that passes no ATA data, a RAID controller) nobody can read it either.
  const ataHidden = family === 'ata' ? (hiddenArea ?? { checked: false, sectors: null, reason: 'native max and DCO max are not read' })
    : family === 'other' ? { checked: false, sectors: null, reason: `not readable through this connection (${device.bus ?? 'unknown'})` }
      : family === 'scsi' ? { checked: false, sectors: null, reason: 'not looked for on a SAS connection' } : null;
  if (!isNvmeBus(device.bus)) nvmeOnly.push(`Reported bus is "${device.bus ?? 'unknown'}", not NVMe. USB/Thunderbolt bridge pass-through is not supported yet.`);
  if (device.system === true || device.boot === true) common.push('This is the running system or boot disk. Erase it from a bootable environment instead.');
  else if (platform === 'win32' && (device.system !== false || device.boot !== false)) common.push('Windows does not say whether this is the system or boot disk, so it is refused. Restart the PC, then refresh.');
  // Partition types as Get-Partition names them.
  if (platform === 'win32' && (device.volumes || []).some((v) => ['LDM', 'LDM Metadata', 'LDM Data'].includes(v.type))) common.push('This is a dynamic disk: part of a volume that can span other disks, so it is refused. If its data is not needed, delete its volumes and convert it to basic in Disk Management, then refresh.');
  if (device.swap === true || device.pageFile === true) common.push(`A page file or swap is active on this disk.${platform === 'win32' ? ' Move the page file to another drive (System Properties, Performance, Virtual memory), restart the PC, then refresh.' : ''}`);
  else if (platform === 'win32' ? device.pageFile === null : device.swapUnread === true) commonWarnings.push(`Could not check whether a ${platform === 'win32' ? 'page file' : 'swap file or partition'} is active on this disk.`);
  if (device.readOnly === true) common.push('The OS reports the disk as read-only.');
  if (sanitizeLog?.statusCode === 2) common.push(`A sanitize is already in progress (${sanitizeLog.progressPercent ?? '?'}%). Wait for it to finish.`);
  // Device self-test (log 06h): Format NVM and Sanitize abort a running self-test, and an overwrite
  // or TCG revert would race it. Refuse until it ends or is aborted.
  const selfTest = selfTestRunning(selfTestLog);
  if (selfTest) common.push(selfTest);
  else if (identifyController?.oacs?.deviceSelfTest && !selfTestLog?.current) common.push(SELF_TEST_UNREAD); // unknown is not "none"
  if (!identifyController) commonWarnings.push('Identify Controller was not read, so device support is unknown.');
  // Firmware Slot log 03h, AFI. NVMe Base: a controller aborts Sanitize while a firmware activation is pending a reset.
  if (firmwareLog?.nextResetSlot && firmwareLog.activeSlot && firmwareLog.nextResetSlot !== firmwareLog.activeSlot) commonWarnings.push(`New firmware is waiting for a restart (slot ${firmwareLog.activeSlot} runs now, slot ${firmwareLog.nextResetSlot} after the restart). The drive can refuse Sanitize until then: restart the PC first.`);
  if (identifyNamespace?.writeProtected === true) commonWarnings.push('The namespace reports write protection. The drive refuses NVMe secure erase and Sanitize while it is on.');
  if (identity?.result === 'mismatch') common.push("The drive's serial/EUI-64/NGUID does not match the inventory entry. Refusing: the data may belong to a different drive.");
  else if (identifyController && identity?.result !== 'match') commonWarnings.push('Identify data could not be tied to the inventory entry (identifiers missing).');
  // TCG locking (tcg.js). Locked is a blocker; enabled, shadow MBR or unknown is a warning. Never assume unlocked.
  const PSID = 'Recovery if an erase is refused: PSID revert with the PSID printed on the drive label (destroys all data and resets locking).';
  if (identifyController?.oacs.securitySendReceive) {
    const st = tcg?.state ?? 'unknown';
    if (st === 'locked') common.push('TCG locking: a range is locked. Unlock it with the owner password first. Without the password, a PSID revert with the PSID printed on the drive label resets locking and destroys all data.');
    else if (st === 'enabled-unlocked') commonWarnings.push(`TCG locking is enabled (nothing locked right now). Ranges can re-lock after a power cycle or reset, and some drives refuse NVMe secure erase and Sanitize while locking is on. ${PSID}`);
    else if (st === 'unknown') commonWarnings.push(`TCG locking state unknown (${tcg?.summary ?? 'not read'}). A locked range can make erase commands fail. ${PSID}`);
    if (tcg?.discovery?.locking?.mbrEnabled && !tcg.discovery.locking.mbrDone) commonWarnings.push('Shadow MBR is active: the drive shows a pre-boot authentication image instead of the real start of the disk.');
  }
  // Identify UNVMCAP (bytes 296-311): capacity not assigned to any namespace. A namespace Format
  // or a host overwrite never reaches it; Sanitize and TCG Revert act on the whole drive.
  let unallocated = 0n;
  try { unallocated = BigInt(identifyController?.unallocatedCapacityBytes ?? 0); } catch { unallocated = 0n; }
  const outsideNs = unallocated > 0n ? `${(Number(unallocated) / 1e9).toFixed(1)} GB of this drive's capacity is not assigned to any namespace (UNVMCAP). This route does not touch it; Sanitize and TCG Revert cover the whole drive.` : null;
  // NN (Identify byte 516) is the most namespaces the controller supports, not how many exist.
  if (identifyController && identifyController.namespaces > 1) commonWarnings.push(`Controller supports up to ${identifyController.namespaces} namespaces (NN); Sanitize and TCG Revert erase every namespace that exists on the drive.`);
  const sanitizeFailed = sanitizeLog?.statusCode === 3;
  if (sanitizeFailed) commonWarnings.push('The last sanitize failed; the controller may be in restricted mode until a sanitize completes successfully.');
  const mounts = mountedVolumes(device);
  const untried = new Set();

  const methods = METHODS.map(method => {
    // TCG Revert goes over NVMe only: on a SATA or SAS drive the row says so and carries nothing about NVMe.
    if (method.kind === 'tcg' && (family === 'ata' || family === 'scsi')) {
      const why = `Flash Eraser cannot send TCG Revert to a ${family === 'ata' ? 'SATA' : 'SAS'} drive yet.`;
      const usb = String(device.bus ?? '').toLowerCase() === 'usb' ? ['USB/Thunderbolt bridge pass-through is not supported yet.'] : [];
      return { method: method.id, label: method.label, assurance: null, hardwareTested: false, hardwareNotice: null, deviceSupport: false, available: false, blockers: [...common, why, ...usb], warnings: [], scope: null, dryRunCommand: null };
    }
    const support = deviceSupport(method, identifyController, device, identifyNamespace, tcg);
    // Identify Controller is an NVMe reading: its absence says nothing about a SATA or SAS drive.
    const blockers = [...common, ...(method.kind === 'overwrite' ? [] : nvmeOnly)], warnings = commonWarnings.filter((w) => !(['ata', 'scsi'].includes(family) && w.startsWith('Identify Controller was not read')));
    // A route that has not run carries the label (experimental.js): no recorded run of the method, or a firmware, LBA
    // format or driver that has not run with it (untried). Labelled routes are selectable; an untried one is never recommended.
    const label = experimentalNotice(family === 'ata' ? 'sata' : labelFamily(device.bus));
    const detail = platform === 'win32' ? untriedDriver(method.kind, nvmeDriver) : null;
    const perDrive = support.experimental ?? (detail ? `${label}: ${detail}.` : null);
    if (perDrive) untried.add(method.id);
    // Every recorded run was on an NVMe drive: none of them says anything about a SATA or SAS drive.
    const listed = isNvmeBus(device.bus) && HARDWARE_TESTED[platform]?.includes(method.id) === true;
    const experimental = perDrive ?? (listed ? null : label);
    const hardwareTested = listed && !perDrive;
    const hardwareNotice = experimental ?? HARDWARE_PARTLY_TESTED[platform]?.[method.id] ?? null;
    if (hardwareNotice) warnings.push(hardwareNotice);
    if (support.note) warnings.push(support.note);
    if (platform === 'win32' && method.kind === 'winformat' && !Number.isInteger(nvmeDriver?.driver?.build)) warnings.push('The Windows NVMe driver version was not read, so whether it is the analysed one is not known here; the run reads it and labels a build that was not analysed.');
    if (support.supported === false) blockers.push(support.reason);
    let command = null, scope = null;
    if (['format', 'winformat'].includes(method.kind) && sanitizeFailed) blockers.push('NVMe secure erase is refused while a failed sanitize is outstanding; run a sanitize.');
    if (outsideNs && ['format', 'winformat', 'overwrite'].includes(method.kind)) warnings.push(outsideNs);
    if (ataHidden && method.kind === 'overwrite' && !ataHidden.checked) warnings.push(hiddenAreaWarning(ataHidden));
    if (method.id === 'sanitize-overwrite') warnings.push('Overwrite sanitize is slow and adds wear; prefer crypto or block erase when available.');
    if (method.kind === 'overwrite') warnings.push((ataHidden && !(ataHidden.checked && ataHidden.sectors === 0) ? 'Not NIST SP 800-88 Purge' : 'NIST SP 800-88 Clear, not Purge') + ': one pass over the logical blocks does not reach over-provisioned, retired or remapped flash. Where the drive offers a Purge route, that one is stronger. Takes as long as writing the whole drive once and adds one full drive write of wear.');

    if (method.kind === 'tcg' && support.how) warnings.push(`Revert of the Admin SP: ${support.how}. It also resets every TCG setting (locking ranges, passwords) to factory state.`);
    if (method.id === 'tcg-psid-revert') warnings.push('Needs the PSID printed on the drive label (typed by the operator; never stored or logged).');
    if (platform === 'win32' && method.kind === 'tcg') {
      const disk = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device.path || '');
      if (!disk) blockers.push('Windows disk number not reported.');
      command = disk ? `${toolCommand('tcg-erase-win.mjs')} --disk ${disk[1]} --flow ${method.flow} (SECURITY PROTOCOL OUT/IN 01h, ComID ${baseComId(tcg?.discovery) ?? '?'}; StartSession, Revert Admin SP)` : null;
      scope = 'whole drive (all locking ranges and namespaces)';
      warnings.push('Before the command, every volume is locked, dismounted, and the disk is taken offline until reboot.');
      // A Revert acts on the whole drive (Opal 2.30 5.1.2.2) but only this disk goes offline. The
      // planner has no namespace lists (the helper reads them), so NN > 1 is refused here.
      if (identifyController && !(identifyController.namespaces === 1)) blockers.push(`TCG Revert erases every namespace; only this disk would be offline. The controller supports ${identifyController.namespaces ?? 'an unreported number of'} namespaces (NN), and the namespace lists are not read at plan time.`);
    } else if (platform === 'linux' && method.kind === 'tcg') {
      const use = linuxInUse(device);
      blockers.push(...use.blockers); warnings.push(...use.warnings, 'Requires root (start with: sudo sh start-linux.sh --allow-erase). Runs through nvme security-send/recv. Every namespace on the controller must be unmounted and unheld; the 3 test blocks are saved and written first, then the tool holds an exclusive open on every namespace while the Revert runs.');
      // The test blocks are written before the hold: a namespace the root probe found busy refuses
      // here, before any write (the same rule as the Format/Sanitize rows below).
      if (exclusive?.exclusive === false) blockers.push(`Exclusive open refused: ${exclusive.reason}.`);
      // The marker writes rely on nvme-cli 2.x opening the namespace exclusively (1.x does not).
      // Not provided (no version read for this plan): a warning; the executor reads it and refuses.
      if (nvmeCli == null) warnings.push('nvme-cli version not checked here; the TCG erase reads it as root and refuses below 2.0.');
      else if (!Number.isInteger(nvmeCli.major)) blockers.push(`nvme-cli version not read${nvmeCli.error ? ` (${nvmeCli.error})` : ''}; the test-block writes rely on nvme-cli 2.0 or later opening the namespace exclusively.`);
      else if (nvmeCli.major < 2) blockers.push(`nvme-cli ${nvmeCli.version ?? nvmeCli.major} does not open the namespace exclusively for writes (added in 2.0); the test blocks could be written to a namespace in use. Update nvme-cli.`);
      command = device.serial ? `${toolCommand('tcg-erase.mjs')} --serial ${shQuote(device.serial)} --flow ${method.flow} (nvme security-send/recv, protocol 01h, ComID ${baseComId(tcg?.discovery) ?? '?'})` : null;
      if (!device.serial) blockers.push('The disk reports no serial; the Linux TCG erase finds drives by serial.');
      scope = 'whole drive (all locking ranges and namespaces)';
    } else if (platform === 'win32' && method.kind === 'overwrite') {
      if (device.clustered === true) blockers.push('Disk is a cluster disk; remove it from the cluster first.');
      if (device.poolMember === true) blockers.push('Disk is a Storage Spaces pool member; remove it from the pool first.');
      const disk = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device.path || '');
      if (!disk) blockers.push('Windows disk number not reported.');
      warnings.push(device.offline === true ? 'Disk is already offline.' : 'Before the command, every volume is locked (refused if any program has files open), dismounted, and the disk is taken offline until reboot.');
      command = disk ? `${toolCommand('overwrite-win.mjs')} --disk ${disk[1]}` : null;
      scope = 'whole disk (every logical block)';
    } else if (platform === 'linux' && method.kind === 'winformat') {
      blockers.push('Windows-only route; on Linux use NVMe secure erase: user data.');
    } else if (platform === 'linux' && method.kind === 'overwrite') {
      const use = linuxInUse(device);
      blockers.push(...use.blockers); warnings.push(...use.warnings, 'Requires root (start with: sudo sh start-linux.sh --allow-erase); the device is claimed exclusively (O_EXCL) for the whole run.');
      command = device.serial ? `${toolCommand('overwrite-linux.mjs', { root: true })} --serial ${shQuote(device.serial)}` : null;
      if (!device.serial) blockers.push('The disk reports no serial; the Linux overwrite finds drives by serial.');
      scope = 'whole disk (every logical block)';
    } else if (platform === 'win32') {
      if (device.clustered === true) blockers.push('Disk is a cluster disk; remove it from the cluster first.');
      if (device.poolMember === true) blockers.push('Disk is a Storage Spaces pool member; remove it from the pool first.');
      const vols = (device.volumes || []).filter(v => (v.mountpoints || []).some(m => /^\\\\\?\\Volume\{/.test(m)));
      warnings.push(device.offline === true ? 'Disk is already offline.' : `Before the command, ${vols.length} volume(s) are locked (refused if any program has files open), dismounted, and the disk is taken offline until reboot. Check now without changing anything: ${toolCommand('prep-disk.mjs')} --disk N --action check --execute --confirm-serial <serial> (administrator).`);
      const disk = /^\\\\\.\\PhysicalDrive(\d+)$/.exec(device.path || '');
      const target = disk ? `\\\\.\\PhysicalDrive${disk[1]}` : '(unknown disk)';
      if (!disk) blockers.push('Windows disk number not reported.');
      // StorNVMe accepts Format NVM via PROTOCOL_COMMAND in WinPE only.
      if (method.kind === 'format') blockers.push('Windows refuses this command when sent directly (WinPE only). Use Sanitize, NVMe secure erase through the Windows driver (drives without Sanitize), or a boot environment / Linux.');
      else if (method.kind === 'winformat') {
        const t = TRANSLATED_FORMAT_METHODS[method.id];
        if (osBuild == null || osBuild < WIN_SANITIZE_BUILD) blockers.push(osBuild == null ? 'Windows build not reported.' : `Windows build ${osBuild} is not supported by this route (it needs Windows 11).`);
        else command = `DeviceIoControl(${target}, IOCTL_SCSI_PASS_THROUGH, SCSI SANITIZE 48h service action ${t.ses === 1 ? '02h' : '03h'}); without that Sanitize action StorNVMe sends Format NVM 80h, SES=${t.ses}, at LBA format ${support.lbaf ?? '?'} (sector size unchanged)`;
        warnings.push(`${t.ses === 1 ? 'Microsoft does not document this translation; a driver trace on one drive showed the command it sends.' : 'Microsoft does not document this translation; driver traces on one drive showed the command it sends, with a driver setting this app does not use.'} The run refuses any driver other than stornvme.sys, before anything is written; the translation was read from stornvme.sys ${STORNVME_BRANCH.text}.`);
      } else if (osBuild != null && osBuild >= WIN_SANITIZE_BUILD) {
        // No automatic fallback: a refused command is never retried through another path in the same run.
        if (method.sanact === 3) blockers.push('Full Windows blocks Sanitize overwrite (WinPE only). Use Sanitize block erase, or a boot environment / Linux.');
        else command = `DeviceIoControl(${target}, IOCTL_SCSI_PASS_THROUGH, SCSI SANITIZE 48h service action ${method.sanact === 2 ? '02h (block erase)' : '03h (crypto erase)'}, translated by StorNVMe to NVMe Sanitize SANACT=${method.sanact})`;
        // REINITIALIZE_MEDIA (build 20348 or later) is the route on the native NVMe stack (win-stack.js). The stack is read when the run starts.
        if (method.sanact !== 3 && osBuild >= WIN_REINIT_STRUCT_BUILD) warnings.push('On the native NVMe driver (nvmedisk, optional in Windows Server 2025) the run uses IOCTL_STORAGE_REINITIALIZE_MEDIA instead, because that driver refuses SCSI SANITIZE.');
      } else blockers.push(osBuild == null ? 'Windows build not reported.' : `Windows build ${osBuild} has no in-OS path for this method (Sanitize needs Windows 11).`);
      scope = method.kind === 'sanitize' ? 'whole controller (all namespaces)' : method.kind === 'winformat' ? 'namespace 1 (the only one)' : null;
    } else if (platform === 'linux') {
      const ns = linuxController(device.path);
      const loc = ns && linuxControllerPath ? { controller: linuxControllerPath, namespace: ns.namespace } : null;
      if (!ns) blockers.push('Not a /dev/nvmeXnY namespace path.');
      else if (!loc) blockers.push('Controller node not resolved through sysfs.');
      const use = linuxInUse(device);
      blockers.push(...use.blockers); warnings.push(...use.warnings);
      if (exclusive?.exclusive === false) blockers.push(`Exclusive open refused: ${exclusive.reason}.`);
      else if (exclusive?.exclusive !== true) warnings.push(`Exclusive-use check not done (${exclusive?.reason ?? 'not run'}); it runs again as root right before any command.`);
      if (loc && method.kind === 'sanitize') {
        command = `nvme sanitize ${loc.controller} --sanact=${method.sanact}${method.sanact === 3 ? ' --owpass=1 --ovrpat=0' : ''}`;
        scope = 'whole controller (all namespaces)';
      } else if (loc) {
        // FNA bit 0: format applies to all namespaces; bit 1: secure erase applies to all.
        const all = identifyController ? identifyController.fna.formatAllNamespaces || identifyController.fna.secureEraseAllNamespaces : null;
        command = `nvme format ${device.path} --ses=${method.ses} --namespace-id=${loc.namespace}`;
        scope = all ? 'all namespaces (FNA)' : all === false ? `namespace ${loc.namespace}` : 'unknown (Identify not read)';
      }
      warnings.push('Requires root (CAP_SYS_ADMIN).');
    } else blockers.push('Unsupported platform.');

    // Only one pass with a sampled or full read-back has run: more passes and the capacity check are labelled.
    const standards = method.kind === 'overwrite' ? { default: DEFAULT_STANDARD, capacityExperimental: label, list: STANDARDS.map((s) => ({ ...standardSummary(s, { sizeBytes: device.size ?? null, mbPerSecond: /nvme/i.test(device.bus ?? '') ? 1500 : 500 }), experimental: s.passes.length > 1 ? label : null })) } : undefined;
    // A TCG Revert removes user data only when Locking is enabled, so its intended level is shown
    // only when support is established (true); unsupported or not known -> no level.
    const assuranceBase = method.kind === 'tcg' && support.supported !== true ? null : method.assurance;
    // ATA overwrite: Clear only when the hidden-area check ran and found no hidden sectors.
    const hiddenRow = ataHidden && method.kind === 'overwrite' ? ataHidden : null;
    const assurance = hiddenRow && !(hiddenRow.checked && hiddenRow.sectors === 0) ? null : assuranceBase;
    return { method: method.id, label: method.label, assurance, ...(hiddenRow ? { hiddenArea: hiddenRow } : {}), hardwareTested, hardwareNotice, ...(experimental ? { experimental } : {}), ...(standards ? { standards } : {}), deviceSupport: support.supported, ...(support.supported === null && support.reason ? { supportUnknown: support.reason } : {}), available: blockers.length === 0 && support.supported === true, blockers, warnings: [...new Set(warnings)], scope, dryRunCommand: command };
  });
  // SATA and SAS drives: their own command families replace the NVMe-only rows. They are selectable as soon as the
  // drive reports support, with the experimental label. The run reads the drive again and decides on that reading.
  const security = family === 'ata' ? ataSecurityState(ataErase, { platform }) : null;
  if (family === 'ata' || family === 'scsi') {
    const keep = methods.filter((m) => !['sanitize', 'format', 'winformat'].includes(METHODS.find((x) => x.id === m.method)?.kind));
    const rows = (family === 'ata' ? ATA_METHODS : SCSI_METHODS).map((fm) => {
      const sup = family === 'ata' ? ataSupport(fm, ataErase, { platform }) : scsiSupport(fm, scsiErase);
      const blockers = [...common];
      if (sup.supported === false) blockers.push(sup.reason);
      else if (family === 'ata') { const why = ataStateBlocker(fm.id, ataErase?.security, ataSanitizeFailed); if (why) blockers.push(why); }
      // Every ATA decision needs the drive's IDENTIFY; a SAS drive that reports no support page answers the command itself.
      if (sup.supported === null && family === 'ata') blockers.push(`${sup.reason}, so what this drive supports is not known. Read the drive again.`);
      const experimental = experimentalNotice(family === 'ata' ? 'sata' : 'sas');
      const hardwareNotice = experimental;
      // Identify Controller is an NVMe reading.
      const warnings = [...commonWarnings.filter((w) => !w.startsWith('Identify Controller was not read')), hardwareNotice];
      if (sup.supported === null && family === 'scsi') warnings.push(`${sup.reason}. A drive without this action refuses the command.`);
      if (family === 'ata' && busFamily(device.bus) === 'other') warnings.push('This drive is behind a USB adapter. The adapter may reset during a long command, which can leave the drive locked with the temporary password that is shown and saved before the erase.');
      if (fm.id.startsWith('ata-sanitize-') && ataErase?.security?.enabled && blockers.length === 0) warnings.push('The drive has a password set. A sanitize is sent with it only because the last sanitize of this drive failed.');
      if (fm.key === 'normal' || fm.key === 'enhanced') {
        // Erase time from the drive's own estimate (words 89/90) with the format rule (ata.js decodeEraseTime).
        const t = fm.key === 'enhanced' ? ataErase?.security?.enhancedEraseTime : ataErase?.security?.eraseTime;
        warnings.push(`Erase time (IDENTIFY word ${fm.key === 'enhanced' ? 90 : 89}): ${eraseTimeText(ataErase ? t : null)}.`);
      }
      if (fm.key === 'normal' || fm.key === 'enhanced') warnings.push('Security Erase sets a temporary drive password first; it is saved to a file and shown before it is set. A failed or interrupted erase can leave the drive locked with it; the drive can then be unlocked or erased again here. Normal erase may skip reallocated sectors; enhanced erase covers them (and is a crypto erase on most self-encrypting SSDs).');
      if (fm.key === 'overwrite' || fm.id === 'scsi-sanitize-overwrite') warnings.push('Overwrite sanitize is slow and adds wear; prefer crypto or block erase when available.');
      // Security Erase classes depend on the drive's media; unknown media gives no class.
      // The same hidden-area gate as the NVMe overwrite row. Security Erase reaches only the native max and
      // Sanitize leaves DCO-hidden sectors, so a class needs a checked zero; anything else withholds it.
      if (family === 'ata' && ataHidden.checked !== true) warnings.push(hiddenAreaWarning(ataHidden));
      const hiddenClear = family === 'ata' && ataHidden.checked === true && ataHidden.sectors === 0;
      // A SAS class only once the drive has reported the action.
      const assurance = family === 'ata' ? (hiddenClear ? ataAssurance(fm, ataErase?.media?.kind ?? null) : null) : sup.supported === true ? (fm.assurance ?? fm.assuranceByMedia?.[scsiErase?.media] ?? null) : null;
      const units = family === 'scsi' ? scsiErase?.units?.[fm.id] : null, reaches = unitsText(units);
      if (reaches) warnings.push(reaches);
      // A Purge class on ATA Sanitize needs this run's own completed-bit change (assurance.js).
      if (fm.id.startsWith('ata-sanitize-') && assurance) warnings.push("Purge is given only when this run sees the drive's completed-without-error bit go from 0 to 1, or an in-progress reading and then completion (ACS-4 4.19.10.4). A sanitize that had already completed before the run gets no class.");
      const systemNote = platform === 'win32' ? WINDOWS_METHOD_NOTES[fm.id] ?? null : null;
      // The Linux job refuses a disk that is mounted, swapped on or held; the Windows job dismounts its volumes itself.
      if (platform === 'linux') blockers.push(...linuxInUse(device).blockers.filter((b) => !blockers.includes(b)));
      return { method: fm.id, label: fm.label, assurance, ...(systemNote ? { systemNote } : {}), ...(reaches ? { unitsText: reaches, otherUnits: { names: units.names, unread: units.unread } } : {}), ...(family === 'ata' ? { hiddenArea: ataHidden } : {}), hardwareTested: false, hardwareNotice, experimental, deviceSupport: sup.supported, ...(sup.supported === null ? { supportUnknown: sup.reason } : {}), available: blockers.length === 0, blockers, warnings: [...new Set(warnings)], scope: 'whole drive', dryRunCommand: `${fm.ata ?? fm.scsi}${platform === 'linux' ? ` (Linux equivalent: ${fm.linux})` : ''}` };
    });
    const at = keep.findIndex((m) => m.method === 'overwrite');
    methods.splice(0, methods.length, ...keep.slice(0, at), ...rows, ...keep.slice(at));
    // The overwrite needs a drive that takes writes.
    const sec = family === 'ata' ? ataErase?.security : null;
    const noWrites = sec?.locked ? 'The drive is locked with a password and takes no writes. Unlock it in the Recovery panel first.' : null;
    if (family === 'ata' && ataSanitizeFailed) for (const m of methods) if (m.method === 'overwrite' || m.method.startsWith('ata-security-')) m.warnings = [...m.warnings, FAILED_SANITIZE_WARNING];
    const overwrite = methods.find((m) => m.method === 'overwrite');
    if (overwrite && noWrites) Object.assign(overwrite, { available: false, blockers: [...overwrite.blockers, noWrites] });
    // Hidden sectors are a warning on every ATA route (sectors 0 or not checked: no warning here).
    if (ataHidden?.checked && ataHidden.sectors > 0) {
      const text = hiddenAreaWarning(ataHidden);
      for (const m of methods) m.warnings = [...new Set([...m.warnings, text])];
    }
  }
  // A win-format row is recommended only once its Format has been seen on a drive; until then it stays selectable.
  // The same holds for the SATA and SAS rows: none has run on a drive.
  const recommended = family === 'ata' || family === 'scsi' ? strongestRoute(methods, platform, (m) => {
      if (family !== 'ata') return methodClass(m);
      const fm = ATA_METHODS.find((x) => x.id === m.method);
      // A hidden area that was not checked withholds the badge; it does not make a route weaker than another.
      return fm ? ataAssurance(fm, ataErase?.media?.kind ?? null) : methodClass(m);
    })
    : methods.find(m => m.available && !untried.has(m.method) && (m.hardwareTested || METHODS.find((x) => x.id === m.method)?.kind !== 'winformat'))?.method ?? null;
  return { planVersion: PLAN_VERSION, dryRun: true, selfTestRunning: selfTestLog?.current && selfTestLog.current !== 'none' ? { current: selfTestLog.current, currentPercent: selfTestLog.currentPercent ?? null } : null, platform, osBuild, device: { id: device.id, path: device.path, model: device.model, serial: device.serial }, ...(security ? { ataSecurity: security } : {}), recommended, methods,
    verification: 'After the command: poll the Sanitize Status log until it reports completion and read Global Data Erased (a drive that does not set it after a completed sanitize gets a warning, not a failure: the new SCDW10 and the read-back decide), then read sample LBAs and expect the deallocated pattern.' };
}
