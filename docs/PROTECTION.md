# What protects your other drives

Flash Eraser refuses to erase:

- the disk the system runs or starts from, and on Windows a disk with a page file;
- a disk in use: on Windows a volume with open files, on Linux anything mounted or held by the system;
- a disk that is part of a storage pool, RAID or volume that can span several disks, when the app cannot rule out that it is in use;
- any disk when it cannot read whether the system needs it. The message says why and, where there is a way, how to clear it.

It does **not** refuse a drive because files or another operating system are on it. If the drive seems to hold Windows or Linux, or has a boot entry on this PC, the app says so next to the model, serial number and size, and you decide. The notice can miss a system, so no notice does not mean the drive is empty. If the partitions, their types or names, or the boot entries of the PC cannot be read, it says that it could not check, and why.

Right before the first write, and again right before the erase command, it checks that the drive is still the one you confirmed: serial number, size, and that it is not a system disk. If anything differs or cannot be read, it stops.

These checks have limits:

- **They were tested with simulated drives and files,** and most have not run on real hardware in this form. That includes dynamic disks, RAID controllers and storage pools on Windows, and imported ZFS pools and multi-disk btrfs on Linux. The Windows runs in the table of [ERASE-ROUTES.md](ERASE-ROUTES.md) were made before the checks took this form: they show that the erase works, not that these checks do.
- **On an older PC that starts without UEFI,** Linux cannot show the app start-up code in the first sector of an MBR disk. Such a disk can look like a plain data disk.
- **Two USB enclosures that report the same serial number** cannot be told apart. The app refuses when both are connected. If you swap the drives inside one enclosure, start again from the drive list.
- **Do not unplug or swap drives** between the confirmation and the end of an erase.
