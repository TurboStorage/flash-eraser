// The rule every read-back shares: it passes only when each planned sample was read and nothing was found.
// planned: how many samples the check had to read. Without a plan, or with nothing read, nothing was checked.
export const readBackPassed = (v, planned) => !v.error && planned > 0 && v.samples === planned
  && v.markersLeft === 0 && v.signatures?.length === 0 && v.samplesOff === 0 && !(v.dataSurvived > 0);

// SBC-4 lets a drive end a read with an error after a sanitize block or cryptographic erase, until the block is written
// again (WABEREQ and WACEREQ fields, Block Device Characteristics VPD page B1h; as in Seagate 100293068 Rev. K 5.4.3).
// Such a read is no failure and no evidence either. 'partial': the drive returned data for some samples and nothing wrong
// was found in them; 'none': for no sample; null: every read returned data, or something was found or went wrong.
export function readBackGap(v) {
  if (!v || v.error || !(v.notReturned > 0) || v.markersLeft !== 0 || v.signatures?.length !== 0 || v.samplesOff !== 0 || v.dataSurvived !== 0) return null;
  return v.samples > 0 ? 'partial' : 'none';
}
export function gapText(v) {
  const refused = v.samplesNoData ?? 0;
  if (readBackGap(v) === 'none') return `not checked: none of the ${v.samplesPlanned} samples returned data`;
  return `partly checked: ${v.samples} of ${v.samplesPlanned} samples read as erased, ${refused ? `${refused} returned no data` : `${v.notReturned} other reads returned no data`}`;
}
// After an erase that had no test blocks to look for.
export const CHECK_AGAIN = 'Nothing has to be repeated for the erase itself. For a checked result, start a new erase now that the drive can be read and written, or write the drive once with an overwrite, which is read back.';
export const GAP_WHY = 'The SCSI standard allows this: after a sanitize block erase or crypto erase, a drive may refuse to read a block until it is written again (SBC-4, fields WABEREQ and WACEREQ of the Block Device Characteristics page). What such a block holds was not seen.';

// Blocks picked before the erase to compare with afterwards, but not readable then: said, because they were not compared.
export const unreadNote = (v) => (v?.dataUnread > 0 ? `${v.dataUnread} block${v.dataUnread === 1 ? '' : 's'} picked before the erase could not be read then, so ${v.dataUnread === 1 ? 'it was' : 'they were'} not compared` : null);

// GPT header in the last 4 KiB of a disk: at its start with 4 KiB sectors, in its last 512 bytes with 512-byte ones.
export const BACKUP_GPT = 'backup GPT header at the end of the disk';
export const hasBackupGpt = (tail) => [0, tail.length - 512].some((at) => at >= 0 && tail.toString('latin1', at, at + 8) === 'EFI PART');
