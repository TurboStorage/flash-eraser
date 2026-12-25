# Erase routes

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

"Ran on real drives" means a few drives, not a compatibility list. [HARDWARE-VALIDATION.md](HARDWARE-VALIDATION.md) lists every run, and [WINDOWS.md](WINDOWS.md) explains what Windows allows.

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
