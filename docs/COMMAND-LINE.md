# Command line

Each tool shows a preview first. It changes a drive only with `--execute`, `--confirm ERASE` and the drive's `--serial` (on Windows also `--disk N`). In the packages, start a tool with the included Node.js: `node\node.exe tools\…` on Windows, `sudo ./node/bin/node tools/…` on Linux.

| Task | Windows | Linux |
|---|---|---|
| NVMe erase | `tools/erase-win.mjs` | `tools/erase.mjs` |
| Overwrite | `tools/overwrite-win.mjs` | `tools/overwrite-linux.mjs` |
| TCG Revert | `tools/tcg-erase-win.mjs` | `tools/tcg-erase.mjs` |
| SATA | `tools/erase-win-ata.mjs` | `tools/erase-ata.mjs` |
| SAS | `tools/erase-sas.mjs` | `tools/erase-sas.mjs` |
| Read every sector | `tools/scan-win.mjs` | `tools/scan-linux.mjs` |

If a job ends with an unknown result, see "After an unknown result" in [HARDWARE-VALIDATION.md](HARDWARE-VALIDATION.md).
