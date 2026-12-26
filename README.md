# Flash Eraser

Flash Eraser erases SSDs and hard drives with the drive's own erase commands, then checks that the old data can no longer be read.

![Flash Eraser with two sample drives: health, erase support and the erase plan](docs/images/overview.png)

## Download

| System | File |
|---|---|
| Windows 11, 64-bit | [flash-eraser-0.1.1-windows-x64.zip](https://github.com/TurboStorage/flash-eraser/releases/download/v0.1.1/flash-eraser-0.1.1-windows-x64.zip) |
| Linux, 64-bit Intel or AMD | [flash-eraser-0.1.1-linux-x64.tar.gz](https://github.com/TurboStorage/flash-eraser/releases/download/v0.1.1/flash-eraser-0.1.1-linux-x64.tar.gz) |

**The 0.1.1 files were replaced on December 26, 2026, under the same number.** If you downloaded 0.1.1 before that, download it again before you erase another drive: the first files could erase a disk that was in use. The [release page](https://github.com/TurboStorage/flash-eraser/releases/tag/v0.1.1) has the checksums that tell them apart.

[All releases and checksums](https://github.com/TurboStorage/flash-eraser/releases) · [Website](https://eyesonflash.com/software/flash-eraser/)

The downloads are not signed, so Windows may show a SmartScreen warning. Compare the file with `SHA256SUMS.txt` first.

> **An erase cannot be undone.** Check the model and serial number yourself before you start. If you can, unplug every drive you want to keep.

## What it does

**You confirm one drive, by model, serial number and size.** Type `ERASE`, move the slider to the end, then press the button that names the drive.

![The confirmation box with model, serial number and size of the sample drive](docs/images/confirm.png)

**It warns you when a drive seems to hold another system,** such as Windows or Linux. If it cannot check, it says that too. It can miss one, so no warning does not mean the drive is empty.

![A warning that the sample drive appears to hold a Windows installation](docs/images/other-system.png)

**You see each step while it runs,** with the drive's own progress when it reports one.

![A running erase at 68 percent](docs/images/running.png)

**It reads the drive back afterwards** and offers a certificate that says what was checked and what was not. Save it as a file before you close the app, because the app cannot show it again.

**A copy of the certificate's data stays in the app's folder,** in `data/jobs/<job id>.json`, with the drive's serial number, the PC's name and your user name. To remove it, delete that file. Keep it while the app still offers a recovery step for the drive, because recovery needs it.

![A finished erase: all test blocks and samples read back as they should](docs/images/result.png)

This is the result of a job on Windows. A job on Linux reads fewer blocks and does not compare old data.

It also shows drive health and SMART data, temperature, TRIM and encryption status, runs the drive's self-test and a read-only media scan, and prepares a drive for use after an erase.

The pictures show made-up drives.

## What it does not do

- **It does not prove that every flash cell was erased.** "Verified" means that the computer can no longer read the old data.
- **It is not certified** for any standard, and no outside party has reviewed it.
- **SATA and SAS erase have never run on a real drive.** Every route in that state says "Experimental: not yet proven on a real drive" in the app.
- **It does not erase the disk the system runs from,** or a disk in use, also one that another program or a virtual PC has open. If it cannot tell, it refuses.
- **It cannot send a drive's own erase commands to an NVMe drive in a USB enclosure.** Such a drive can only be overwritten.

More: [erase routes and limits](docs/ERASE-ROUTES.md) · [what protects your other drives](docs/PROTECTION.md) · [every test on real drives](docs/HARDWARE-VALIDATION.md) · [what Windows allows](docs/WINDOWS.md)

## Start

Node.js is included. The app listens on this computer only (127.0.0.1) and sends nothing to the internet.

**Windows** (tested on Windows 11 Pro build 26300)

1. Unpack the zip into a folder of its own.
2. Start `flash-eraser.exe`. It needs the Microsoft WebView2 runtime, which Windows 11 includes. Without it, start `start-windows.cmd` to use your browser.
3. Reading drives works as a normal user. To erase, choose the restart as administrator in the window.

**Linux** (tested on Ubuntu 26.04)

1. Unpack with `tar xzf`, on a file system with Linux permissions (not FAT or NTFS; on exFAT, which keeps no file owners, the app warns you).
2. Install `nvme-cli` 2.0 or newer for NVMe drives.
3. To look at drives: `sh start-linux.sh`. To erase: `sudo sh start-linux.sh --allow-erase`.
4. Open the address it prints.

Keep the drive powered for at least five minutes after the erase reports done. One drive we measured worked on for 55 seconds after that, and the app cannot see this work.

There are [command line tools](docs/COMMAND-LINE.md) too.

## Build and test

Needs Node.js 22 or newer, and Rust for the two compiled programs.

```sh
npm install
npm install --no-save --force @koromix/koffi-linux-x64@3.5.0 @koromix/koffi-linux-arm64@3.5.0 @koromix/koffi-win32-x64@3.5.0 @koromix/koffi-win32-arm64@3.5.0
npm test
```

- Windows window: `cargo build --release` in `native/launcher`, then copy `flash-eraser.exe` to `dist`.
- Native reader: `cargo build --release` in `native/native-probe`, then copy the program to `dist`.
- Packages: `npm run package -- --node-win <unpacked Node.js> --node-linux <unpacked Node.js>`.

Tests use simulated drives and files. None of them opens a real drive. `native/service` is unfinished work on a separate background service. The packages do not contain it.

| Folder | What is in it |
|---|---|
| `src` | The app's code by subject: `server`, `drives`, `erase`, `ata`, `scsi`, `tcg`, `scan`, `windows`, `linux` |
| `ui` | The page |
| `tools` | The command line tools |
| `native` | The Rust programs |
| `packaging` | The scripts that build the downloads |
| `simulator` | Made-up drives for the tests |
| `tests` | The tests, in the same folders as `src` |

## License

GPL-3.0-or-later ([LICENSE](LICENSE)), without any warranty. Sources and included software: [NOTICES.md](NOTICES.md).
