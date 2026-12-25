// Conservative comparison for ambiguity detection only. It does not prove
// that two different strings identify different devices.
export function sameReportedIdentifier(a, b) {
  return typeof a === 'string' && typeof b === 'string' && a.trim().length > 0 && b.trim().length > 0 && a.trim().toUpperCase() === b.trim().toUpperCase();
}

// Windows identity re-check strips punctuation that Windows inserts into identifiers.
const windowsKey = (s) => typeof s === 'string' ? s.replace(/[\s._]/g, '').toUpperCase() : '';
export function windowsIdentityAmbiguous(device, devices) {
  const wanted = [device?.serial, device?.reportedUniqueId].map(windowsKey).filter(Boolean);
  return wanted.some((id) => devices.filter((d) => [d.serial, d.reportedUniqueId].some((v) => windowsKey(v) === id)).length !== 1);
}

// Device strings (model, serial) come from the drive and can hold anything. A command line we show an
// operator to paste must quote each one, so a hostile string cannot add a second command.
// POSIX shell: single quotes, with ' written as '\''.
export function shQuote(value) { return `'${String(value).replaceAll("'", "'\\''")}'`; }
// PowerShell: single quotes, with ' doubled.
export function psQuote(value) { return `'${String(value).replaceAll("'", "''")}'`; }
