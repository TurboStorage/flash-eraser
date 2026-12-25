# Command line

Each erase tool shows a preview first. It changes a drive only with `--execute`, `--confirm ERASE` and the drive's `--serial` (on Windows also `--disk N`). `tools/prep-disk.mjs` locks a disk or takes it offline or online; it needs `--execute` and `--confirm-serial`. The scan tools only read and start at once. In the packages, start a tool with the included Node.js: `node\node.exe tools\…` on Windows, `sudo ./node/bin/node tools/…` on Linux.

| Task | Windows | Linux |
|---|---|---|
| NVMe erase | `tools/erase-win.mjs` | `tools/erase.mjs` |
| Overwrite | `tools/overwrite-win.mjs` | `tools/overwrite-linux.mjs` |
| TCG Revert | `tools/tcg-erase-win.mjs` | `tools/tcg-erase.mjs` |
| SATA | `tools/erase-win-ata.mjs` | `tools/erase-ata.mjs` |
| SAS | `tools/erase-sas.mjs` | `tools/erase-sas.mjs` |
| Read every sector | `tools/scan-win.mjs` | `tools/scan-linux.mjs` |

An erase ends with exit code 0 only when it completed and its read-back passed. A refused, failed, stopped, unknown, partly checked or not checked run ends with 1, on both systems. `tools/erase.mjs --action erase` reads back by itself after the erase. `tools/erase.mjs --action wait` ends with 0 once the drive reports no running and no failed Sanitize; it reads nothing back, so run `--action verify` after it. A preview ends with 0, or with 1 when the drive cannot be read or the erase would be refused; `tools/erase.mjs --action preview` and the SATA and SAS previews only list what they found. A finished recovery step, such as removing a password, ends with 0.

If a job ends with an unknown result, see "After an unknown result" in [HARDWARE-VALIDATION.md](HARDWARE-VALIDATION.md).
