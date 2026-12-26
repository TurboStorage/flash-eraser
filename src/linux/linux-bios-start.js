// Could the BIOS have started this computer from a disk? Asked unless the system is known to have been started through UEFI.
//
// The BIOS runs the code in the first sector of its first disk. That disk need not hold any file system of the running
// system: GRUB can sit in the sectors before the first partition, and nothing in lsblk shows it. So the sector is read
// (512 bytes, and the first sector of the active partition when the code only goes on to that one). Nothing is written.
// The kernel could name the BIOS disk (EDD), but not when GRUB started it: GRUB enters the kernel behind the code that asks.
import { open } from 'node:fs/promises';

const SECTOR = 512, CODE = 440, TABLE = 446;
// Windows counts: its boot manager can go on to a Linux on another disk.
const LOADERS = [['GRUB', /GRUB|GRLDR/], ['LILO', /LILO/], ['Syslinux', /SYSLINUX|EXTLINUX|ISOLINUX/], ['Limine', /Limine/i], ['Windows', /BOOTMGR|NTLDR/]];
// Code that only goes on to the active partition, or says that there is nothing to start: Windows, Syslinux' mbr.bin, mkfs.fat.
const PASSES_ON = /Invalid partition table|Missing operating system|This is not a bootable disk/;
const PARTED = Buffer.from('fab800108ed0bc00b0', 'hex'); // GNU Parted's code for a new MBR, which does the same

// Reads one sector's worth of bytes. Throws when the disk cannot be opened or gives fewer.
export async function readSector(path, offset = 0) {
  const file = await open(path, 'r');
  try {
    const { bytesRead, buffer } = await file.read(Buffer.alloc(SECTOR), 0, SECTOR, offset);
    if (bytesRead !== SECTOR) throw new Error(`${bytesRead} of ${SECTOR} bytes`);
    return buffer;
  } finally { await file.close(); }
}

// 'none', 'passes-on', 'unknown', or the name of a loader.
export function startCode(sector) {
  if (sector.readUInt16LE(510) !== 0xaa55 || sector.subarray(0, CODE).every((b) => b === 0)) return 'none';
  const text = sector.toString('latin1', 0, CODE);
  const loader = LOADERS.find(([, mark]) => mark.test(text));
  if (loader) return loader[0];
  return PASSES_ON.test(text) || sector.subarray(0, PARTED.length).equals(PARTED) ? 'passes-on' : 'unknown';
}

// Start of the active partition in sectors, or null. A partition table entry is 16 bytes: active flag at 0, start at 8.
function activeStart(sector) {
  for (let at = TABLE; at < TABLE + 64; at += 16) if (sector[at] === 0x80 && sector[at + 4] !== 0) return sector.readUInt32LE(at + 8);
  return null;
}

// What the start sector of one disk holds that this system could start from: a text, or null for nothing.
async function startsWith(sector, disk, read) {
  const code = startCode(sector);
  if (code === 'none') return null;
  if (code !== 'passes-on') return code === 'unknown' ? 'start code of an unknown kind' : `the start code of ${code}`;
  const start = activeStart(sector);
  if (start === null) return null;
  const next = startCode(await read(disk.path, start * (Number(disk['log-sec']) || SECTOR)));
  if (next === 'none' || next === 'passes-on') return null;
  return next === 'unknown' ? 'an active partition with start code of an unknown kind' : `an active partition with the start code of ${next}`;
}

// Not a disk a BIOS starts from, or nothing in it: floppy, memory and network disks, an empty card reader.
const cannotStart = (disk) => /^\/dev\/(fd|zram|ram|nbd)\d/.test(disk.path) || Number(disk.size) === 0;

const UEFI = 'To erase this disk, start the computer through UEFI, for example from a Linux live USB stick';

// disks: the lsblk entries of type disk. read(path, offset): readSector. Returns Map(path -> why the disk cannot be
// cleared); a disk that is not in it was looked at and holds nothing to start from.
export async function biosStartDoubts(disks, { read }) {
  const looked = await Promise.all(disks.filter((d) => !cannotStart(d)).map(async (disk) => {
    const { path } = disk;
    try {
      const holds = await startsWith(await read(path), disk, read);
      return holds && [path, `${path} holds ${holds} and this system is not known to have been started through UEFI, so it cannot be ruled out that the computer starts from this disk. ${UEFI}. If you are certain that the computer starts from another disk, clear the start code of this one (the first ${CODE} bytes) and refresh the drive list.`];
    } catch (e) {
      return [path, `The first sector of ${path} could not be read, so it cannot be ruled out that this computer starts from it. ${['EACCES', 'EPERM'].includes(e.code) ? 'Start Flash Eraser with sudo.' : `${UEFI}.`}`];
    }
  }));
  return new Map(looked.filter(Boolean));
}
