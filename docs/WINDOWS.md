# What Flash Eraser sends on Windows

Windows limits which erase commands a program may send. This page lists each route, the Windows request that carries it, and what is blocked.

## Erase routes

| Route | What the drive receives | Windows request |
|---|---|---|
| Sanitize: block or crypto erase | NVMe Sanitize (84h) | SCSI SANITIZE (48h) through `IOCTL_SCSI_PASS_THROUGH`; the Windows NVMe driver turns it into NVMe Sanitize |
| NVMe secure erase through the Windows driver | Format NVM (80h) with a secure erase setting, sector size unchanged | The same SCSI SANITIZE request, on a drive that has no matching Sanitize action |
| TCG Revert | Security Send and Receive | SCSI SECURITY PROTOCOL IN and OUT through `IOCTL_SCSI_PASS_THROUGH` |
| Overwrite | Ordinary writes, then reads | Direct disk writes after the volumes are locked and the disk is offline |
| SATA: ATA Sanitize, ATA Security Erase | The ATA command | `IOCTL_ATA_PASS_THROUGH` or `IOCTL_SCSI_PASS_THROUGH` |
| SAS: SCSI SANITIZE | The SCSI command | `IOCTL_SCSI_PASS_THROUGH` |

Microsoft documents the first translation. It does not document the second. On a test drive a driver trace showed one Format NVM command for the user data erase. The crypto form is labelled experimental.

## Two NVMe drivers

- **Standard driver** (`disk.sys` with `stornvme.sys`): what a normal Windows 11 PC uses. Every NVMe run in `HARDWARE-VALIDATION.md` used it.
- **Native NVMe driver** (`nvmedisk.sys`): an optional driver that Microsoft supports on Windows Server 2025. It refuses SCSI SANITIZE, so Flash Eraser uses `IOCTL_STORAGE_REINITIALIZE_MEDIA` there. No route has run on this driver, so it is labelled experimental.

Flash Eraser reads which driver a disk uses before each run.

## What full Windows refuses

- **NVMe Format, or Sanitize sent directly** (`IOCTL_STORAGE_PROTOCOL_COMMAND`): Windows PE only. [Microsoft's table](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/stornvme-command-set-support) lists Sanitize for Windows 11, but the tested system refused it (error 317).
- **Sanitize overwrite:** Windows PE only.
- **ATA Security commands and ATA crypto scramble:** Microsoft documents them as Windows PE only since Windows 8.
- Linux can send all of these.

## A Windows setting that changes a crypto erase

`ForceCryptoEraseToUseFormatNVM`, under `HKLM\SYSTEM\CurrentControlSet\Services\stornvme\Parameters\Device`, makes the driver send an NVMe secure erase (crypto) instead of a crypto Sanitize to the controllers it lists. Flash Eraser never sets it. If the setting names the maker of the chosen drive's controller, Flash Eraser refuses the crypto Sanitize, because the drive's Sanitize log could not confirm it.

## Before and after the command

1. Every volume on the disk is locked and dismounted. An open file stops the erase.
2. The disk goes offline until the next restart, or until the job brings it back.
3. Three 4 KiB blocks are saved and replaced with test blocks. Up to 64 blocks that hold data are noted by their hash.
4. After the drive reports success, the test blocks, the partition signatures and the old data must be gone.
5. If the command was refused or never sent, the three saved blocks are written back. If it is not known whether it was sent, nothing is written back.
