// The confirmation for everything that destroys data. In the window: type ERASE, slide to the end, press the
// button that names the drive (confirm-ui.js). The request then carries the word and the drive as the window
// showed it. The server checks both. Every executor then checks the serials again, in its own process, right
// before its first command or test block: the Linux ones with sameDrive, the Windows ones in their PowerShell, together with the model and size shown.
// The model is compared once, when such a script starts; serial, size and the system disk flags again before each send.
//
// expected and readNow: { model, serial, identifySerial, uniqueId, size, path }.
//   serial          the serial the operating system lists
//   identifySerial  the serial the drive itself answers with (NVMe Identify Controller, ATA IDENTIFY DEVICE)
// Windows can list a different string than the drive answers with, so like is compared with like only. The
// command line gives one serial (--serial), which may be any of the three: expected = { anySerial }.
import { NOT_CHECKED } from '../drives/system-partitions.js';

export const CONFIRM_WORD = 'ERASE';

export const confirmError = (confirm) => (confirm === CONFIRM_WORD ? null : `Not confirmed: type ${CONFIRM_WORD}, slide to the end, then press the button.`);

const text = (v) => (typeof v === 'string' ? v.trim() : '');
const norm = (v) => text(v).toUpperCase();
const IDS = [['identifySerial', 'serial'], ['serial', 'serial'], ['uniqueId', 'unique ID']];

// null when readNow is the drive in expected, else the reason it is not. Every serial and unique ID in expected
// must have been read again and be equal; at least one has to be there. notRead names the identifiers this
// caller cannot read ('identifySerial' for a check on the inventory alone); without it, one that was not read
// refuses. Model, size and path are compared when readNow has them.
export function sameDrive(expected, readNow, { notRead = [] } = {}) {
  if (!expected || typeof expected !== 'object') return 'The request does not say which drive was shown. Select the drive again.';
  if (!readNow || typeof readNow !== 'object') return 'The drive could not be read again.';
  if (norm(expected.anySerial)) return IDS.some(([key]) => norm(readNow[key]) === norm(expected.anySerial)) ? null : `Serial ${text(expected.anySerial)} is not this drive (${shownSerial(readNow) ?? 'it reports no serial'}).`;
  let compared = 0;
  for (const [key, name] of IDS) {
    if (!norm(expected[key]) || notRead.includes(key)) continue;
    if (!norm(readNow[key])) return `The drive reports no ${name} now; ${text(expected[key])} was shown.`;
    if (norm(readNow[key]) !== norm(expected[key])) return `This is a different drive: ${name} ${text(readNow[key])}, not ${text(expected[key])}.`;
    compared++;
  }
  if (!compared) return 'No serial or unique ID to compare, so the drive cannot be told apart.';
  if (text(expected.model) && readNow.model !== undefined && norm(readNow.model) !== norm(expected.model)) return `This is a different drive: model ${text(readNow.model) || 'not reported'}, not ${text(expected.model)}.`;
  if (expected.size != null && readNow.size !== undefined && readNow.size !== expected.size) return `The drive's size changed: ${readNow.size ?? 'not reported'} bytes, not ${expected.size}.`;
  if (text(expected.path) && readNow.path !== undefined && readNow.path !== expected.path) return `The drive moved: ${readNow.path ?? 'no path'}, not ${expected.path}. Refresh the device list.`;
  return null;
}

// The drive a request says was shown: these fields only, so a request cannot use the command line's { anySerial }.
export const shownDrive = (o) => (o && typeof o === 'object' ? {
  ...Object.fromEntries(['model', 'serial', 'identifySerial', 'uniqueId', 'size', 'path'].map((k) => [k, o[k] ?? null])),
  // SAS: the other logical units the confirmation named, and whether it said they could not be read.
  ...(o.otherUnits && Array.isArray(o.otherUnits.names) ? { otherUnits: { names: o.otherUnits.names.filter((n) => typeof n === 'string'), unread: o.otherUnits.unread === true } } : {}),
} : null);

// The drive as it reads now, from the inventory entry and the serial it answered with.
export const driveIdentity = (device, identifySerial = null) => ({ model: device?.model ?? null, serial: device?.serial ?? null, uniqueId: device?.reportedUniqueId ?? null, size: device?.size ?? null, path: device?.path ?? null, identifySerial });

// The serial a drive answered with, from a query result (nvme-query.js, ata-query.js or drive-read.js); null when it gave none.
export const identifySerialOf = (info) => text(info?.identifyController?.serial) || text(info?.sections?.identify?.identify?.strings?.serial?.text) || text(info?.scsi?.identifySerial) || null;

// The serial shown for a drive: the one it answers with, else the listed one, else its unique ID.
export const shownSerial = (id) => text(id?.identifySerial) || text(id?.serial) || text(id?.uniqueId) || null;

// Command line. --execute needs --confirm ERASE and --serial; returns the drive they name, for sameDrive.
export function namedDrive({ confirm, serial }) {
  if (confirm !== CONFIRM_WORD) throw new Error(`--execute needs --confirm ${CONFIRM_WORD}`);
  if (!norm(serial)) throw new Error('--execute needs --serial <the drive\'s serial>');
  return { anySerial: text(serial) };
}
export function requireNamed(args, readNow) {
  const why = sameDrive(namedDrive(args), readNow);
  if (why) throw new Error(why);
}

// What a command line tool prints about the drive before its confirmation: model, serial, size, then the listing's
// systemNotice. Null when there is none. The text comes from the drive and the firmware, so control characters go.
export function noticeText(device) {
  const notice = device?.systemNotice;
  if (!notice) return null;
  const clean = (v) => String(v ?? '').replace(/[\p{Cc}\p{Cf}]/gu, '').trim();
  const size = Number(device.size ?? device.sizeBytes);
  return [`${clean(device.model) || 'Model not reported'}, serial ${clean(device.serial) || 'not reported'}, size ${size > 0 ? `${(size / 1e9).toFixed(1)} GB` : 'not reported'}`,
    clean(notice.title), ...(notice.found ?? []).map((line) => `  ${clean(line)}`)].join('\n');
}

// Writes the notice of every listed drive that reports this serial. With no such drive in the list, nothing was checked,
// and that is what it writes.
export function tellNotice(devices, serial, note) {
  const key = (v) => String(v ?? '').replace(/[\s._-]/g, '').toUpperCase();
  const mine = (devices ?? []).filter((d) => key(d.serial) && key(d.serial) === key(serial));
  for (const d of mine) { const text = noticeText(d); if (text) note(text); }
  if (!mine.length) note(NOT_CHECKED);
}
