# Erase routes

| Route | Windows | Linux |
|---|---|---|
| NVMe Sanitize: block erase, crypto erase | Ran on real drives | Ran on a real drive |
| NVMe Sanitize: overwrite | Windows PE only, never run | Experimental |
| NVMe secure erase: user data | Ran on a real drive. Offered only for drives without a matching Sanitize | Ran on real drives |
| NVMe secure erase: crypto | Experimental. Offered only for drives without a matching Sanitize | Ran on a real drive |
| Overwrite, one pass, read back in samples or in full | Ran on a real NVMe drive. On other drives only on a virtual disk | Experimental: a full run has not been done |
| Overwrite with more passes, and the fake-capacity check | Experimental | Experimental |
| TCG Revert (self-encrypting drives) | Experimental | Experimental |
| SATA: ATA Sanitize, ATA Security Erase | Experimental. Normal Windows is expected to refuse Security Erase and crypto scramble | Experimental |
| SAS: SCSI SANITIZE | Experimental | Experimental |

"Ran on real drives" means a few drives, not a compatibility list. [HARDWARE-VALIDATION.md](HARDWARE-VALIDATION.md) lists every run, and [WINDOWS.md](WINDOWS.md) explains what Windows allows.

## Limits

- **NVMe drives in USB enclosures** cannot be erased with the drive's own commands, only overwritten.
- **SATA drives in USB adapters:** only an adapter that passes a full drive identification is used. An adapter that resets during a long erase can leave the drive locked with the password the app showed you. A SATA port avoids that.
- **Hidden sectors on SATA and SAS drives:** an overwrite and its read-back end at the last sector the system can reach. If the drive hides sectors, the result is "partly checked" and names their number. If the app cannot look for them, it does not call the result Clear. That is so for SATA hard drives, which it does not ask so that they need not spin up, on every SAS connection, also for a SATA drive on a SAS controller, usual behind USB adapters and RAID controllers, and always in the command line overwrite of a drive that is not NVMe.
- **RAID controllers** may not pass erase commands on. Connect a SATA drive to a SATA port and a SAS drive to a plain HBA.
- **A SAS drive may refuse reads after an erase.** The SCSI standard (SBC-4, fields WABEREQ and WACEREQ) lets a drive return no data for a block until it is written again. Such a job ends as "partly checked" or "not checked", never as passed.
- **A SATA or SAS erase without test blocks is "not checked".** Where they cannot be written before the erase, there is nothing to compare with afterwards. After a sanitize of a SATA drive whose last sanitize had failed, the job reads what the drive holds and ends as "partly checked".
- **SAS drives with 520 or 528-byte blocks** may not appear in Windows. Use Linux.
- **One command on Windows can run for 30 hours at most.** Use Linux for a longer erase.
- **NVMe drives with several active namespaces** are refused for an NVMe secure erase.
- **Drive monitoring tools** such as `smartd` can disturb an erase. Stop them first.
- **On Linux, erase from a browser is weaker than the Windows window:** another program running as your user could type into the terminal or the browser.

## ATA Security Erase uses a password

A SATA Security Erase needs a temporary password on the drive. The app saves one to a protected file (`data/ata-secure` on Windows, `data/ata-protected` on Linux) and shows it in the window before it sets it. If the erase is interrupted, the drive can stay locked. The recovery panel can then unlock it with the saved password or one you type. The password is not written to any log, report or certificate.
