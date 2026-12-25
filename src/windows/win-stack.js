// Which Windows NVMe stack a disk runs on (read only).
//   classic: disk.sys over StorNVMe. SCSI SANITIZE 48h becomes NVMe Sanitize.
//   native:  nvmedisk.sys over StorNVMe (Windows Server 2025 native NVMe; optional and off by default). Its SCSI
//            translation refuses 48h: ScsiToNVMeCommand and ScsiToNVMeCommand2 in storport.sys 10.0.26100.10248 end it
//            with STATUS_INVALID_DEVICE_REQUEST. IOCTL_STORAGE_REINITIALIZE_MEDIA works there: storport.sys
//            NvmeNamespaceReinitializeMediaIoctl builds the NVMe Sanitize itself. IOCTL_STORAGE_PROTOCOL_COMMAND has the
//            same WinPE-only rule as the classic stack, and the driver's own NVMe command request (nvmedisk.sys
//            NvmeDiskIoctlNVMeCommand) refuses the admin type and takes only read, write and zone commands.
//   other:   a vendor driver.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { windowsPowershellPath } from '../drives/devices.js';

// PowerShell: the driver services of the disk and of its controller, and the file version of stornvme.sys.
export const NVME_DRIVER_PS = `function Get-NvmeDriver([int]$n) {
  $p = (Get-CimInstance Win32_DiskDrive -Filter "Index=$n").PNPDeviceID; if (-not $p) { throw 'refusing: the disk has no PnP device ID' }
  $parent = (Get-PnpDeviceProperty -InstanceId $p -KeyName DEVPKEY_Device_Parent).Data
  $v = [Diagnostics.FileVersionInfo]::GetVersionInfo("$env:SystemRoot\\System32\\drivers\\stornvme.sys")
  [ordered]@{ disk = [string](Get-PnpDeviceProperty -InstanceId $p -KeyName DEVPKEY_Device_Service).Data; controller = [string](Get-PnpDeviceProperty -InstanceId $parent -KeyName DEVPKEY_Device_Service).Data
    major = $v.FileMajorPart; build = $v.FileBuildPart; revision = $v.FilePrivatePart }
}`;

export function stackOf(driver) {
  const disk = String(driver?.disk ?? '').toLowerCase(), controller = String(driver?.controller ?? '').toLowerCase();
  if (!disk || !controller) return null;
  if (disk === 'nvmedisk') return 'native';
  return disk === 'disk' && controller === 'stornvme' ? 'classic' : 'other';
}

// { stack: 'classic' | 'native' | 'other' | null, driver, error? }. Never throws; null means not read.
export async function readNvmeStack(diskNumber, { execute = promisify(execFile) } = {}) {
  if (!Number.isSafeInteger(diskNumber) || diskNumber < 0 || diskNumber > 4096) throw new RangeError('disk number');
  try {
    const { stdout } = await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', `$ErrorActionPreference='Stop'\n${NVME_DRIVER_PS}\nGet-NvmeDriver ${diskNumber} | ConvertTo-Json -Compress`], { timeout: 30000, windowsHide: true });
    const driver = JSON.parse(stdout);
    return { stack: stackOf(driver), driver };
  } catch (e) { return { stack: null, driver: null, error: e.message }; }
}
