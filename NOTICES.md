# Notices and sources

Flash Eraser is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version (`GPL-3.0-or-later`, full text in `LICENSE`). It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

## Specifications (facts)

- NVM Express Base Specification 1.4 / 2.x: Identify, log pages (SMART 02h, Sanitize Status 81h, Command Effects 05h), Format NVM, Sanitize, Security Send/Receive.
- TCG Storage Architecture Core, Opal SSC 2.02, Pyrite SSC 2.01 (Tables 7-10, Data Removal Mechanism), Block SID Authentication Feature Set 1.01.
- ATA/ATAPI Command Set (ACS): SANITIZE DEVICE, Security feature set, IDENTIFY DEVICE words 59, 89, 90, 128.
- SCSI: SBC-4 (SANITIZE 48h), SPC (SECURITY PROTOCOL IN A2h / OUT B5h).
- Microsoft Learn: StorNVMe command set support, StorNVMe SCSI translation support, IOCTL_STORAGE_PROTOCOL_COMMAND, IOCTL_STORAGE_QUERY_PROPERTY, IOCTL_SCSI_PASS_THROUGH(_DIRECT), SET_DISK_ATTRIBUTES, MSFT_PhysicalDisk.
- NIST SP 800-88 Rev. 1 and Rev. 2; IEEE 2883-2022 (assurance wording only). Overwrite standards (DoD 5220.22-M, HMG IS5, AFSSI 5020, RCMP TSSIT OPS-II, BSI VSITR, Schneier, Gutmann): pass sequences as published.

## Sources used (facts only)

| Project | Licence | What we took (as facts) | Where used |
|---|---|---|---|
| sedutil (Drive-Trust-Alliance), commit 5af6caf | GPL-3.0 | TCG packet/token layouts, UIDs, StartSession/Revert/Get sequences, Windows NVMe SECURITY PROTOCOL CDB layout | `src/tcg/tcg-session.js`, `src/tcg/tcg-erase.js`, `src/windows/win-tcg.js`, `src/tcg/tcg.js` |
| smartmontools `scsinvme.cpp`, `ataidentify.cpp` | GPL-2.0-or-later | Realtek E4h / ASMedia E6h NVMe-over-USB CDB layouts; IDENTIFY DEVICE word meanings | `src/drives/bridges.js`, `src/ata/ata.js` |
| nvme-cli 2.16 | GPL-2.0 | Behavior of `format`, `sanitize`, `security-recv`, exclusive-open handling (we call the installed binary as a separate process) | `src/erase/erase-exec.js`, `src/tcg/tcg.js`, `src/drives/capabilities.js` |
| Linux kernel `block/opal_proto.h`, `include/linux/ata.h` | GPL-2.0 | TCG feature codes and Locking feature bits; ATA opcodes | `src/tcg/tcg.js`, `src/ata/ata.js` |
| opensea-transport `ata_helper.h` (Seagate) | MPL-2.0 | ATA SANITIZE DEVICE feature codes | `src/ata/ata.js` |
| go-tcg-storage (open-source-firmware), commit 55fdf94 | BSD-3-Clause | Cross-check of TCG layouts and UIDs | — |
| ssd-flash-id (pseudolabel) | MIT | Which controller families answer a flash ID request, and with which opcodes | `src/drives/controller-id.js` |

## Ported code

Each ported file is listed here with its origin, licence and copyright lines.

| File | Ported from | Licence | Copyright |
|---|---|---|---|
| `src/tcg/tcg-opal.js`, `tools/tcg-manage.mjs` | sedutil (Drive-Trust-Alliance/sedutil, master as of 2026-11-22): `Common/DtaLexicon.h` (Opal UIDs, methods, column numbers), `Common/DtaDevOpal.cpp` (takeOwnership, setSIDPassword, activateLockingSP, setPassword, configureLockingRange, setLockingRange, rekeyLockingRange), `Common/DtaHashPwd.cpp` (PBKDF2-HMAC-SHA1 password hash, serial salt, 75,000 rounds, 32 bytes) | GPL-3.0-or-later | Copyright 2014-2017 Bright Plaza Inc. <drivetrust@drivetrust.com> |

## Runtime dependencies

- **Koffi 3.5.0** (npm `koffi`, MIT, Copyright (C) 2026 Niels Martignène; licence text in `node_modules/koffi/LICENSE.txt`). Used for `ioctl(fd, SG_IO, &hdr)` on Linux (`src/linux/linux-sgio.js`) and for holding folders open on Windows (`src/server/app-data.js`); no other native code. npm installs the prebuilt binary for the platform through the `@koromix/koffi-*` optional packages.
- Layout facts for `sg_io_hdr_t` and `SG_IO` come from the Linux kernel `include/scsi/sg.h` (GPL-2.0, facts only; no code copied). ATA PASS-THROUGH (16) byte map and the ATA Status Return descriptor 09h come from smartmontools `scsiata.cpp` (GPL-2.0-or-later, facts only).

## Included in the downloads

- **Node.js 24.22.1** (MIT; licence and third-party notices in `node/LICENSE`): the unchanged program from the official nodejs.org archive for each system.
- **Rust libraries** compiled into `flash-eraser.exe` and `native-probe`: names, versions and licence texts are in `THIRD-PARTY-LICENSES.txt`.
- **Microsoft WebView2 loader** (Microsoft, BSD-3-Clause style licence): linked into `flash-eraser.exe` through the `webview2-com-sys` library. The WebView2 runtime itself is not included.
