// Encryption state of one drive, read only, from three independent sources:
//   Hardware (TCG self-encrypting drive): Level 0 Discovery (tcg.js) - which SSC, whether locking
//     is supported / enabled / locked, media encryption, shadow MBR, Block SID.
//   BitLocker (Windows): Get-BitLockerVolume per volume on this disk (administrator) - volume
//     status, percentage, method (XtsAes128/256, Aes..., or "Hardware" = eDrive, i.e. BitLocker
//     using the drive's own TCG encryption), protection on/off, lock state, key protector types.
//   LUKS / dm-crypt (Linux): lsblk filesystem type crypto_LUKS on the disk's partitions.
// What it means for erasing is spelled out: a locked TCG range blocks Format/Sanitize; BitLocker
// does not block an erase, but erasing destroys the only copy of data that BitLocker protects.

import { tcgEraseSupport } from '../tcg/tcg-erase.js';

export function assessEncryption({ tcg = null, bitlocker = null, device = null } = {}) {
  const items = [], onLinux = device?.source === 'Linux lsblk';
  // Linux names a BitLocker volume by its file system; no administrator read is involved.
  const linuxBitlocker = onLinux ? (device.volumes ?? []).filter((v) => /bitlocker/i.test(v.filesystem || '')) : [];
  const disc = tcg?.discovery, l = disc?.locking;
  let hardware;
  if (!tcg || tcg.state === 'unknown') hardware = { known: false, summary: `Self-encrypting-drive state not read${tcg?.summary ? ` (${tcg.summary})` : ' (needs administrator)'}` };
  else if (tcg.state === 'no-security-commands' || tcg.state === 'no-tcg') hardware = { known: true, sed: false, summary: 'Not a TCG self-encrypting drive' };
  else hardware = { known: true, sed: true, ssc: disc?.ssc ?? [], lockingSupported: l?.lockingSupported ?? null, lockingEnabled: l?.lockingEnabled ?? null, locked: l?.locked ?? null, mediaEncryption: l?.mediaEncryption ?? null,
    summary: `${(disc?.ssc ?? []).join(', ') || 'TCG'}: ${l?.mediaEncryption ? 'encrypts all data in hardware' : 'no media encryption reported'}; locking ${l?.locked ? 'ENABLED and a range is LOCKED' : l?.lockingEnabled ? 'enabled (unlocked now)' : l?.lockingSupported ? 'supported, not enabled' : 'not supported'}` };
  items.push({ layer: 'Hardware (TCG)', ...hardware });
  if (onLinux) items.push({ layer: 'BitLocker', known: true, summary: linuxBitlocker.length ? `BitLocker on ${linuxBitlocker.map((v) => v.path).join(', ')}` : 'No BitLocker volumes on this disk' });
  else if (bitlocker === null) items.push({ layer: 'BitLocker', known: false, summary: 'Not read (needs administrator: use "Read as administrator")' });
  else if (!bitlocker.length) items.push({ layer: 'BitLocker', known: true, summary: 'No BitLocker volumes on this disk' });
  else for (const v of bitlocker) {
    if (v.unread) { items.push({ layer: 'BitLocker', known: false, volume: v.mountPoint, summary: `${v.mountPoint} could not be read, so whether BitLocker is on there is not known` }); continue; }
    const hw = /hardware/i.test(v.encryptionMethod || '');
    items.push({ layer: 'BitLocker', known: true, volume: v.mountPoint, ...v, eDrive: hw,
      summary: `${v.mountPoint}: ${v.volumeStatus}${v.encryptionPercentage != null ? ` (${v.encryptionPercentage}%)` : ''}, protection ${v.protectionStatus}${v.lockStatus === 'Locked' ? ', LOCKED' : ''}${v.encryptionMethod && v.encryptionMethod !== 'None' ? `, ${hw ? 'hardware encryption (eDrive)' : v.encryptionMethod}` : ''}${v.keyProtectors?.length ? `; protectors ${v.keyProtectors.join(', ')}` : ''}` });
  }
  const luks = (device?.volumes ?? []).filter((v) => /crypto_luks/i.test(v.filesystem || ''));
  if (onLinux) items.push({ layer: 'LUKS', known: true, summary: luks.length ? `LUKS on ${luks.map((v) => v.path).join(', ')}` : 'No LUKS partitions' });
  const blValues = (bitlocker ?? []).filter((v) => !v.unread), blRead = bitlocker !== null && blValues.length === bitlocker.length;
  const anyOn = hardware.mediaEncryption || blValues.some((v) => !/FullyDecrypted/i.test(v.volumeStatus || '')) || luks.length > 0 || linuxBitlocker.length > 0;
  const notes = [];
  if (hardware.locked) notes.push('A locked TCG range blocks NVMe secure erase and Sanitize; unlock it, or PSID revert (erases everything).');
  if (blValues.some((v) => v.lockStatus === 'Locked')) notes.push('A BitLocker volume is locked; that does not block an erase.');
  if (blValues.some((v) => !/FullyDecrypted/i.test(v.volumeStatus || ''))) notes.push('BitLocker data on this disk becomes unrecoverable after an erase (as intended); make sure nothing on it is still needed.');
  // Conditional (assurance.js D14): a Discovery read gives no method class. Whether a Revert removes
  // data follows the planner's rule (tcg-erase.js tcgEraseSupport: SSC, Locking enabled, Pyrite mechanism).
  if (hardware.mediaEncryption) {
    const s = tcgEraseSupport(disc);
    const revert = s.erases === true ? `A TCG Revert also removes the data here (${s.how}).`
      : s.erases === false ? `A TCG Revert does not remove user data on this drive (${s.why}).`
      : `Whether a TCG Revert removes data is not known (${s.why}).`;
    notes.push(`The drive reports hardware encryption: a crypto erase (Sanitize or NVMe secure erase), where the drive offers one, can remove the data by replacing the media key. ${revert} What a run achieved is stated in its own erase result.`);
  }
  return { encrypted: anyOn ? true : hardware.known && (onLinux || blRead) ? false : null, items, notes };
}

// PowerShell (administrator) for BitLocker volumes on one disk. A volume whose state could not be read gets a row with
// unread; $bl is null when the disk's volumes could not be listed.
export function bitlockerPs(diskNumber) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  return `$bl = @()
try {
  $pe = @(); $parts = @(Get-Partition -DiskNumber ${diskNumber} -ErrorAction SilentlyContinue -ErrorVariable pe)
  if (@($pe | Where-Object { [string]$_.CategoryInfo.Category -ne 'ObjectNotFound' }).Count) { throw 'partitions unread' }
  $letters = @($parts | Where-Object DriveLetter | ForEach-Object { "$($_.DriveLetter):" })
  foreach ($l in $letters) { try { $v = Get-BitLockerVolume -MountPoint $l -ErrorAction Stop
    $bl += [ordered]@{ mountPoint = $l; volumeStatus = [string]$v.VolumeStatus; protectionStatus = [string]$v.ProtectionStatus; lockStatus = [string]$v.LockStatus; encryptionPercentage = $v.EncryptionPercentage; encryptionMethod = [string]$v.EncryptionMethod; keyProtectors = @($v.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType }) } } catch { $bl += [ordered]@{ mountPoint = $l; unread = $true } } }
} catch { $bl = $null }`;
}
