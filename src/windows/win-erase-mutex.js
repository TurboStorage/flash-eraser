// The mark of a job at work on a disk, held while its process lives: another job's search for the paths of its own drive
// asks such a disk nothing, and a job that starts during such a question waits for its end. It never stops a job.
export const workMarkPs = (disk) => {
  if (!Number.isSafeInteger(disk) || disk < 0 || disk > 4096) throw new RangeError('disk number');
  return `  try { $workMark = [Threading.Mutex]::new($false, 'Global\\FlashEraserAtWork-${disk}'); try { [void]$workMark.WaitOne(60000) } catch [Threading.AbandonedMutexException] { } } catch { }`;
};

// The mutex a Windows erase job holds for its drive. Every SATA and SAS helper takes it with this code, so two jobs on
// one disk exclude each other whatever their route. The name comes from what Windows lists for the disk number (the
// serial, else the unique ID), never from what a caller expects there.
export const eraseMutexPs = (disk) => {
  if (!Number.isSafeInteger(disk) || disk < 0 || disk > 4096) throw new RangeError('disk number');
  return `  $listed = Get-Disk -Number ${disk}
  $name = (([string]$listed.SerialNumber) -replace '[\\s._-]', '').ToUpperInvariant()
  if (-not $name) { $name = (([string]$listed.UniqueId) -replace '[\\s._-]', '').ToUpperInvariant() }
  if (-not $name) { throw 'refusing: Windows lists no serial number or unique ID for this disk' }
  $hex = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($name))).Replace('-', '').ToLowerInvariant()
  $mutex = [Threading.Mutex]::new($false, 'Global\\FlashEraserErase-' + $hex)
  $mine = $false; try { $mine = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $mine = $true }
  if (-not $mine) { throw 'refusing: an earlier command for this drive is still running. Wait until it has returned, keep the drive powered, then read the drive again.' }
${workMarkPs(disk)}`;
};
