# Flash Eraser

Flash Eraser erases SSDs and hard drives with the drive's own erase commands, and checks afterwards that the old data can no longer be read. It runs on Windows and Linux.

> **Read this first**
>
> - **An erase cannot be undone.** Check the model and serial number yourself before you start. If you can, unplug every drive you want to keep.
> - **SATA and SAS erase have never run on a real drive.** Every route in that state says "Experimental: not yet proven on a real drive" in the app. The table below shows which they are.
> - **"Verified" means a logical erase:** the computer can no longer read the old data. It does not prove that every flash cell was erased.
> - **It is not certified** for any standard, and no outside party has reviewed it. Do not rely on it alone where a rule or contract demands a certified erase.
> - **The downloads are not signed.** Windows may show a SmartScreen warning. Compare the file with `SHA256SUMS.txt` first.

## Start

Node.js is included in both downloads. There is nothing to install for it.

**Windows 11, 64-bit** (tested on Windows 11 Pro build 26300)

1. Unpack `flash-eraser-0.1.0-windows-x64.zip` into a folder of its own.
2. Start `flash-eraser.exe`. It needs the Microsoft WebView2 runtime, which Windows 11 includes. Without it, start `start-windows.cmd` to use your browser.
3. Reading drives works as a normal user. To erase, choose the restart as administrator in the window.

**Linux, 64-bit Intel or AMD** (tested on Ubuntu 26.04)

1. Unpack with `tar xzf flash-eraser-0.1.0-linux-x64.tar.gz`, on a file system with Linux permissions (not FAT, exFAT or NTFS).
2. Install `nvme-cli` 2.0 or newer for NVMe drives.
3. To look at drives: `sh start-linux.sh`. To erase: `sudo sh start-linux.sh --allow-erase`.
4. Open the address it prints.

The app listens on this computer only (127.0.0.1) and sends nothing to the internet.

## Erase

1. Choose the drive. The plan lists every erase route it reports support for, the strongest first, and says what blocks the others.
2. Type `ERASE`, move the slider to the end, and press the button that names the drive.
3. The app reads the drive again, checks that it is still the same one, and starts.
4. The page shows each step. For Sanitize it shows the drive's own percentage.
5. At the end you get a certificate file that says what was checked and what was not. It has a checksum, not a signature.

Keep the drive powered for at least five minutes after the erase reports done. One drive we measured worked on for 55 seconds after it had reported done, and a larger or fuller drive may take longer. The app cannot see this work.

## Erase routes

| Route | Windows | Linux |
|---|---|---|
| NVMe Sanitize: block erase, crypto erase | Ran on real drives | Ran on a real drive |
| NVMe Sanitize: overwrite | Windows PE only, never run | Experimental |
| NVMe secure erase: user data | Ran on a real drive. Offered only for drives without a matching Sanitize | Ran on real drives |
| NVMe secure erase: crypto | Experimental. Offered only for drives without a matching Sanitize | Ran on a real drive |
| Overwrite, one pass, every block read back | Ran on a real drive | Experimental: a full run has not been done |
| Overwrite with more passes, and the fake-capacity check | Experimental | Experimental |
| TCG Revert (self-encrypting drives) | Experimental | Experimental |
| SATA: ATA Sanitize, ATA Security Erase | Experimental. Normal Windows is expected to refuse Security Erase and crypto scramble | Experimental |
| SAS: SCSI SANITIZE | Experimental | Experimental |

"Ran on real drives" means a few drives, not a compatibility list. `docs/HARDWARE-VALIDATION.md` lists every run, and `docs/WINDOWS.md` explains what Windows allows.

## What protects your other drives

Flash Eraser refuses to erase:

- the disk the system runs or starts from, and on Windows a disk with a page file;
- a disk in use: on Windows a volume with open files, on Linux anything mounted or held by the system;
- a disk that is part of a storage pool, RAID or volume that can span several disks, when the app cannot rule out that it is in use;
- any disk when it cannot read whether the system needs it. The message says why and, where there is a way, how to clear it.

It does **not** refuse a drive because files or another operating system are on it. If the drive seems to hold Windows or Linux, has a partition of unknown type, or has a boot entry on this PC, the app says so next to the model, serial number and size, and you decide. The notice can miss a system, so no notice does not mean the drive is empty.

Right before the first write, and again right before the erase command, it checks that the drive is still the one you confirmed: serial number, size, and that it is not a system disk. If anything differs or cannot be read, it stops.

These checks have limits:

- **They were tested with simulated drives and files,** and most have not run on real hardware in this form. That includes dynamic disks, RAID controllers and storage pools on Windows, and imported ZFS pools and multi-disk btrfs on Linux. The Windows runs in the table above were made before the checks took this form: they show that the erase works, not that these checks do.
- **On an older PC that starts without UEFI,** Linux cannot show the app start-up code in the first sector of an MBR disk. Such a disk can look like a plain data disk.
- **Two USB enclosures that report the same serial number** cannot be told apart. The app refuses when both are connected. If you swap the drives inside one enclosure, start again from the drive list.
- **Do not unplug or swap drives** between the confirmation and the end of an erase.

## Limits

- **NVMe drives in USB enclosures** cannot be erased with the drive's own commands, only overwritten.
- **SATA drives in USB adapters:** only an adapter that passes a full drive identification is used. An adapter that resets during a long erase can leave the drive locked with the password the app showed you. A SATA port avoids that.
- **RAID controllers** may not pass erase commands on. Connect a SATA drive to a SATA port and a SAS drive to a plain HBA.
- **SAS drives with 520 or 528-byte blocks** may not appear in Windows. Use Linux.
- **One command on Windows can run for 30 hours at most.** Use Linux for a longer erase.
- **NVMe drives with several active namespaces** are refused for an NVMe secure erase.
- **Drive monitoring tools** such as `smartd` can disturb an erase. Stop them first.
- **On Linux, erase from a browser is weaker than the Windows window:** another program running as your user could type into the terminal or the browser.

## ATA Security Erase uses a password

A SATA Security Erase needs a temporary password on the drive. The app saves one to a protected file (`data/ata-secure` on Windows, `data/ata-protected` on Linux) and shows it in the window before it sets it. If the erase is interrupted, the drive can stay locked. The recovery panel can then unlock it with the saved password or one you type. The password is not written to any log, report or certificate.

## Command line

Each tool shows a preview first. It changes a drive only with `--execute`, `--confirm ERASE` and the drive's `--serial` (on Windows also `--disk N`). In the packages, start a tool with the included Node.js: `node\node.exe tools\…` on Windows, `sudo ./node/bin/node tools/…` on Linux.

| Task | Windows | Linux |
|---|---|---|
| NVMe erase | `tools/erase-win.mjs` | `tools/erase.mjs` |
| Overwrite | `tools/overwrite-win.mjs` | `tools/overwrite-linux.mjs` |
| TCG Revert | `tools/tcg-erase-win.mjs` | `tools/tcg-erase.mjs` |
| SATA | `tools/erase-win-ata.mjs` | `tools/erase-ata.mjs` |
| SAS | `tools/erase-sas.mjs` | `tools/erase-sas.mjs` |
| Read every sector | `tools/scan-win.mjs` | `tools/scan-linux.mjs` |

If a job ends with an unknown result, see "After an unknown result" in `docs/HARDWARE-VALIDATION.md`.

## Other tools in the app

Drive health and SMART data, a live temperature and speed monitor, the drive self-test, a read-only media scan, TRIM and encryption status, and preparing a drive for use after an erase.

## Build and test

Needs Node.js 22 or newer, and Rust for the two compiled programs.

```sh
npm install
npm install --no-save --force @koromix/koffi-linux-x64@3.5.0 @koromix/koffi-linux-arm64@3.5.0 @koromix/koffi-win32-x64@3.5.0 @koromix/koffi-win32-arm64@3.5.0
npm test
```

- Windows window: `cargo build --release` in `launcher`, then copy `flash-eraser.exe` to `dist`.
- Native reader: `cargo build --release` in `native-probe`, then copy the program to `dist`.
- Packages: `npm run package -- --node-win <unpacked Node.js> --node-linux <unpacked Node.js>`.

Tests use simulated drives and files. None of them opens a real drive. The `service` folder is unfinished work on a separate background service. The packages do not contain it.

## Licence

GPL-3.0-or-later (`LICENSE`). It comes without any warranty. Sources and included software: `NOTICES.md`.
