import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { refusalPs } from '../../src/windows/win-prep.js';
import { ataHelperScript } from '../../src/windows/win-ata-io.js';
import { windowsPowershellPath } from '../../src/drives/devices.js';

// The real check text with every query replaced; disk 9999 is a second guard.
const ask = ({ partition = '', pageFile = '', physical = '', checks = refusalPs(9999) }) => {
  const script = `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
public static class FlashEraserPrep { public sealed class H : System.IDisposable { public void Dispose() { } } public static H Hold(int d) { return new H(); } public static H HoldRead(int d) { return new H(); } public static string LayoutRefusal(H h) { return ""; } public static string VirtualPc(int d) { return ""; } }
'@
function Get-PhysicalDisk { ${physical} }
function Get-Partition { [CmdletBinding()] param($DiskNumber) ${partition} }
function Get-CimInstance { [CmdletBinding()] param([Parameter(Position=0)]$ClassName) ${pageFile} }
$d = @{ IsSystem = $false; IsBoot = $false; IsClustered = $false; IsHighlyAvailable = $false }
try {
${checks}
  "volumes $($vols.Count)"
} catch { $_.Exception.Message }`;
  return execFileSync(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { encoding: 'utf8', windowsHide: true, timeout: 60000, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
};
const skip = process.platform === 'win32' ? false : 'win32 only';

test('a disk without partitions passes, a partition list that cannot be read refuses', { skip }, () => {
  assert.equal(ask({ partition: "Write-Error 'none' -Category ObjectNotFound" }), 'volumes 0');
  assert.equal(ask({}), 'volumes 0');
  for (const category of ['PermissionDenied', 'NotSpecified', 'ResourceUnavailable']) {
    assert.match(ask({ partition: `Write-Error 'no answer' -Category ${category}` }), /refusing: the partitions of the disk could not be read/);
  }
});

test('page files that cannot be read refuse; one on the disk refuses by name', { skip }, () => {
  assert.match(ask({ pageFile: "Write-Error 'no answer'" }), /refusing: the page files of Windows could not be read/);
  const partition = "@{ AccessPaths = @('Q:/', '//?/Volume{1}/') }";
  assert.match(ask({ partition, pageFile: "@{ Name = 'Q:/pagefile.sys' }" }), /refusing: page file Q:/);
});

test('a pool list that cannot be read refuses, also in the text the SATA helper carries', { skip }, () => {
  assert.match(ask({ physical: "Write-Error 'no answer from the pool query'" }), /no answer from the pool query/);
  const script = ataHelperScript({ disk: 4000, serial: 'S1', folder: 'C:\\none' });
  assert.equal(script.split(refusalPs(4000)).length - 1, 2);
});
