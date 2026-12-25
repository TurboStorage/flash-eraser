// Format options for "Prepare for use", per OS, with what each choice means. The Windows path runs
// Storage cmdlets (drive-tools.js); the Linux path runs wipefs / sfdisk / mkfs.* (linux-drive.js).

export const WINDOWS_FS = Object.freeze({
  NTFS: { maxLabel: 32, units: [0, 4096, 8192, 16384, 32768, 65536, 2097152], compression: true, note: 'Windows default: large files, permissions, journaling. Read-only on macOS without extra software.' },
  exFAT: { maxLabel: 15, units: [0, 4096, 32768, 131072, 1048576], note: 'Works on Windows, macOS, Linux, cameras and consoles; no journaling. Best for moving files between systems.' },
  FAT32: { maxLabel: 11, maxBytes: 32 * 2 ** 30, units: [0, 4096, 8192, 16384, 32768], note: 'Oldest and most compatible; 4 GB file limit; Windows formats it only up to 32 GB.' },
  ReFS: { maxLabel: 32, units: [0, 4096, 65536], note: 'Resilient file system: checksums and self-healing metadata; Windows only. Creating it needs an edition that allows it (Pro for Workstations, Enterprise, or a Dev Drive on Windows 11); refused otherwise.' },
});
export const LINUX_FS = Object.freeze({
  ext4: { tool: 'mkfs.ext4', maxLabel: 16, blocks: [0, 1024, 2048, 4096], note: 'Linux default: journaling, mature, fast fsck. Not readable on Windows or macOS without extra software.' },
  xfs: { tool: 'mkfs.xfs', maxLabel: 12, blocks: [0, 4096], note: 'Large files and parallel writes; cannot be shrunk.' },
  btrfs: { tool: 'mkfs.btrfs', maxLabel: 255, blocks: [0], note: 'Checksums, snapshots and compression; more complex to repair.' },
  f2fs: { tool: 'mkfs.f2fs', maxLabel: 512, blocks: [0], note: 'Flash-Friendly File System, designed for SSDs and flash cards.' },
  exfat: { tool: 'mkfs.exfat', maxLabel: 15, blocks: [0, 4096, 32768, 131072, 1048576], note: 'Works on Windows, macOS, Linux, cameras and consoles; no journaling.' },
  ntfs: { tool: 'mkfs.ntfs', maxLabel: 32, blocks: [0, 4096, 65536], note: 'Windows file system, written by ntfs-3g; good for drives that go back to Windows.' },
  vfat: { tool: 'mkfs.vfat', maxLabel: 11, blocks: [0, 4096, 8192, 16384, 32768], note: 'FAT32: oldest and most compatible; 4 GB file limit.' },
});
export const TABLES = Object.freeze({
  GPT: 'Modern; any size, up to 128 partitions. Needs UEFI to boot from.',
  MBR: 'Old BIOS systems and some devices; 2 TiB limit.',
  none: 'No partition table: the file system covers the whole device ("superfloppy"). Some cameras and players expect this; Windows may not show it in Disk Management. Linux only here.',
});
export const OPTION_HELP = Object.freeze({
  unit: 'Allocation unit (cluster) size: larger units are faster for big files and waste more space per small file. Default lets the tool choose for the drive size.',
  full: 'Full format writes every block (slow; on Windows it also checks for bad sectors). Quick format only writes the file system structures; after an erase, quick is enough.',
  retrim: 'TRIM tells an SSD every block is free, so it starts at full write speed. Not needed after a Sanitize or NVMe secure erase.',
  compression: 'NTFS compression saves space on compressible files and costs CPU; leave off for SSDs holding media.',
  discard: 'Linux mkfs discards (TRIMs) the whole device before writing, unless turned off.',
});

// Own string keys only: a plain lookup also finds Object.prototype members ('constructor',
// 'toString', '__proto__'), and an array key coerces to its string.
const ownKey = (obj, k) => typeof k === 'string' && Object.hasOwn(obj, k);

export function validateFormat(os, { table = 'GPT', fs, label = '', unit = 0, full = false, retrim = true, compression = false, discard = true } = {}, sizeBytes = null) {
  const set = os === 'linux' ? LINUX_FS : WINDOWS_FS;
  fs = fs ?? (os === 'linux' ? 'ext4' : 'exFAT');
  if (!ownKey(set, fs)) throw new RangeError(`file system: ${Object.keys(set).join(', ')}`);
  const f = set[fs];
  if (!ownKey(TABLES, table) || (table === 'none' && os !== 'linux')) throw new RangeError(`partition table: ${os === 'linux' ? 'GPT, MBR or none' : 'GPT or MBR'}`);
  if (typeof label !== 'string' || !/^[A-Za-z0-9 _-]*$/.test(label) || label.length > f.maxLabel) throw new RangeError(`label: letters, digits, space, _ or -, up to ${f.maxLabel} characters for ${fs}`);
  const units = f.units ?? f.blocks; if (!units.includes(Number(unit))) throw new RangeError(`allocation unit for ${fs}: ${units.map((u) => (u ? u : 'default')).join(', ')}`);
  if (f.maxBytes && sizeBytes != null && sizeBytes > f.maxBytes) throw new RangeError('FAT32: Windows formats it only up to 32 GB; use exFAT for a larger drive');
  if (table === 'MBR' && sizeBytes != null && sizeBytes > 2 * 2 ** 40) throw new RangeError('MBR is limited to 2 TiB; use GPT');
  if (compression && !f.compression) throw new RangeError('compression is an NTFS option');
  return { os, table, fs, label, unit: Number(unit), full: full === true, retrim: retrim !== false, compression: compression === true, discard: discard !== false };
}
