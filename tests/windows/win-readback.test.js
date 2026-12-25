// The Windows read-back and the self-test gate, run in real PowerShell on a made-up disk held in memory.
import test from 'node:test';
import assert from 'node:assert/strict';
import { checkPs, dataSamplesPs, withVerify } from '../../src/windows/win-verify.js';
import { overwriteScript } from '../../src/windows/win-overwrite.js';
import { readBackOf } from '../../src/erase/assurance.js';
import { windowsQueryScript } from '../../src/drives/nvme-query.js';
import { runPowerShell } from '../kits/ps-fixture.js';

const NONCE = 'abcdef12-3456', win = { skip: process.platform === 'win32' ? false : 'win32 only' };
const MEMORY_DISK = String.raw`
using System; using System.Collections.Generic; using System.Text;
public static class FlashEraserVerify {
  public static Dictionary<long, byte[]> Blocks = new Dictionary<long, byte[]>(); public static byte Rest = 0; public static int UnreadableEvery = 0, Reads = 0; public static HashSet<long> Bad = new HashSet<long>();
  public static byte[] Read(int disk, long off, int n) {
    Reads++; if (Bad.Contains(off) || (UnreadableEvery > 0 && Reads % UnreadableEvery == 0)) throw new Exception("read error");
    var b = new byte[n]; for (int i = 0; i < n; i++) b[i] = Rest;
    for (int at = 0; at < n; at += 512) { byte[] s; if (Blocks.TryGetValue(off + at, out s)) Array.Copy(s, 0, b, at, Math.Min(s.Length, n - at)); }
    return b; }
  public static void Put(long off, byte[] data) { for (int at = 0; at < data.Length; at += 512) { var s = new byte[512]; Array.Copy(data, at, s, 0, Math.Min(512, data.Length - at)); Blocks[off + at] = s; } }
  public static byte[] Marker(string nonce, long off) { var t = Encoding.ASCII.GetBytes("FLASH-ERASER-MARKER " + nonce + " " + off + " "); var b = new byte[4096]; for (int i = 0; i < 4096; i++) b[i] = t[i % t.Length]; return b; }
  public static bool Same(byte[] a, byte[] b) { if (a.Length != b.Length) return false; for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false; return true; }
  public static int Fill(byte[] b, byte v) { int n = 0; foreach (byte x in b) if (x != v) n++; return n; }
  public static bool Contains(byte[] b, byte[] p) { for (int i = 0; i + p.Length <= b.Length; i++) { int k = 0; while (k < p.Length && b[i + k] == p[k]) k++; if (k == p.Length) return true; } return false; }
}`;
const SIZE = 16 * 1024 * 1024;
const DISK = `$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
${MEMORY_DISK}
'@
function Send-Live($stage, $data) { $script:live = $data }
$size = [long]${SIZE}; $o = [ordered]@{ steps = @(); markers = @([long]1MB, [long]8MB, [long]15MB) }`;
const OUT = "\nConvertTo-Json ([ordered]@{ verify = $o.verify; live = $script:live; steps = $o.steps; before = $o.dataSamplesBefore; unread = $o.dataSamplesUnread }) -Depth 5 -Compress";
const RESET = `[FlashEraserVerify]::Blocks.Clear(); [FlashEraserVerify]::Bad.Clear(); [FlashEraserVerify]::Rest = 0; [FlashEraserVerify]::UnreadableEvery = 0; $preSamples = $null; $preUnread = $null; $script:live = $null
$o = [ordered]@{ steps = @(); markers = @([long]1MB, [long]8MB, [long]15MB) }`;
// Every case on a fresh disk, all in one PowerShell process. A case: [setup, expect, options].
const checks = (...cases) => runPowerShell(`${DISK}${cases.map(([setup, expect = 'zeros', opts = {}]) => `\n${RESET}\n${setup}\n${checkPs(1, NONCE, expect, { live: true, ...opts })}${OUT}`).join('')}`, { timeout: 180000 }).trim().split(/\r?\n/).map((l) => JSON.parse(l));
const sampleFlags = (r) => new Set(r.live.list.split(' ').filter((t) => t.startsWith('s:')).map((t) => t.split(':')[2]));

test('Windows read-back: passes only when the test blocks are known and every planned block was read', win, () => {
  const missing = ['$o.markers = @()', '$o.Remove("markers")', '$o.markers = @([long]1MB)'];
  const [good, unread, ...without] = checks([''], ['[FlashEraserVerify]::Bad.Add([long]15MB) | Out-Null'], ...missing.map((m) => [m]));
  assert.equal(good.verify.passed, true); assert.equal(good.verify.samples, 67); assert.equal(good.live.expect, 'zeros'); assert.deepEqual([...sampleFlags(good)], ['1']);
  assert.equal(withVerify({ ok: true, verify: good.verify }).ok, true);
  for (const [i, r] of without.entries()) {
    assert.equal(r.verify.passed, false, missing[i]); assert.match(r.verify.error, /not checked: \d of 3 test blocks/);
    assert.equal(withVerify({ ok: true, verify: r.verify }).ok, false);
  }
  assert.equal(unread.verify.passed, false); assert.match(unread.verify.error, /read error/);
});

test('Windows read-back: a backup GPT at the last block is found, with 512-byte and with 4 KiB sectors', win, () => {
  for (const r of checks(...[SIZE - 512, SIZE - 4096].map((at) => [`[FlashEraserVerify]::Put([long]${at}, [Text.Encoding]::ASCII.GetBytes('EFI PART'))`]))) {
    assert.equal(r.verify.passed, false); assert.deepEqual(r.verify.signatures, ['backup GPT header at the end of the disk']);
  }
});

test('Windows read-back after a crypto erase: other bytes are reported as other bytes, a test block as a fault', win, () => {
  // The last case has the start of a test block everywhere: found in a sample whatever the pattern rule says.
  const seven = '[FlashEraserVerify]::Rest = 7';
  const [other, required, any, marked] = checks([seven, 'zeros', { patternRequired: false }], [seven], [seven, 'any'],
    [`$m = [FlashEraserVerify]::Marker('${NONCE}', 5); for ($i = 0; $i -lt $size; $i += 4096) { [FlashEraserVerify]::Put([long]$i, $m) }`, 'zeros', { patternRequired: false }]);
  assert.equal(other.verify.passed, true); assert.equal(other.verify.patternOff, 67); assert.deepEqual([...sampleFlags(other)], ['2']);
  assert.equal(required.verify.passed, false); assert.deepEqual([...sampleFlags(required)], ['0']);
  assert.equal(any.live.expect, 'any'); assert.deepEqual([...sampleFlags(any)], ['1']);
  assert.equal(marked.verify.passed, false); assert.deepEqual([...sampleFlags(marked)], ['0']);
});

test('blocks that could not be read before the erase are counted and named', win, () => {
  const [before, none] = checks([`[FlashEraserVerify]::UnreadableEvery = 2\n${dataSamplesPs(1)}\n[FlashEraserVerify]::UnreadableEvery = 0`], [dataSamplesPs(1)]);
  assert.ok(before.unread > 100, `${before.unread}`); assert.equal(before.verify.dataUnread, before.unread); assert.match(before.steps[0], /could not be read/);
  assert.equal(before.verify.passed, true);
  assert.match(withVerify({ ok: true, verify: before.verify }).verified, new RegExp(`${before.unread} blocks picked before the erase could not be read then`));
  assert.match(readBackOf('sanitize', { verify: before.verify }).detail, /could not be read then, so they were not compared/);
  assert.equal(none.unread, 0); assert.doesNotMatch(none.steps[0], /could not be read/); assert.doesNotMatch(withVerify({ ok: true, verify: none.verify }).verified, /could not be read/);
});

test('Windows overwrite: the self-test gate asks an NVMe drive only', win, () => {
  const s = overwriteScript(1, { diskSerial: 'S', seed: 1n });
  const begin = s.indexOf('$stg = [FlashEraserNvme]'), from = s.lastIndexOf('\n', s.lastIndexOf('$d.BusType', begin)), to = s.indexOf("  $size = [long]$d.Size; $sector", begin);
  assert.ok(begin > 0 && to > begin);
  const gate = s.slice(Math.max(from, 0) < begin && begin - from < 400 ? from : s.lastIndexOf('\n', begin), to);
  const buses = ['NVMe', 'USB', 'SATA', 'SAS', 'ATA', 'RAID', 'File Backed Virtual'];
  const [nvme, ...others] = runPowerShell(`$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition 'public static class FlashEraserNvme { public static System.IDisposable Open(int d) { throw new System.Exception("asked over NVMe"); } }'
foreach ($bus in ${buses.map((b) => `'${b}'`).join(', ')}) { $d = [pscustomobject]@{ BusType = $bus }
try {\n${gate}\n  'went on' } catch { if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message } } }`).trim().split(/\r?\n/);
  assert.equal(nvme, 'asked over NVMe'); assert.deepEqual(others, Array(6).fill('went on'));
});

test('the Windows query script asks a list of one query as one query', win, () => {
  const run = (list) => {
    const script = windowsQueryScript(1, list);
    return JSON.parse(runPowerShell(`${script.replace(/Add-Type -TypeDefinition @'\r?\n[\s\S]*?\r?\n'@/, `Add-Type -TypeDefinition 'public class H : System.IDisposable { public void Dispose() {} } public static class FlashEraserNvme { public static string Access = "read"; public static int LastDw0 = 0; public static H Open(int d) { return new H(); } public static byte[] Query(H h, int p, int t, int id, int v, int n) { return new byte[] { (byte)p, (byte)t, (byte)id, (byte)n }; } }'`)}`)).sections;
  };
  const one = run([['identifyNamespace2', 49, 50, 1, 0, 2, 64]]);
  assert.deepEqual(Object.keys(one), ['identifyNamespace2']); assert.equal(one.identifyNamespace2.data, Buffer.from([49, 1, 0, 64]).toString('base64'));
  assert.deepEqual(Object.keys(run([['a', 49, 50, 1, 0, 2, 64], ['b', 49, 50, 1, 1, 0, 64]])), ['a', 'b']);
});
