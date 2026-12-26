// The confirmed model and size reach the elevated scripts, a system disk that is not known refuses, and the
// page server does not claim to work on an image on Windows. Fakes only; no disk is opened or queried.
import { MODULES, readRepo } from '../kits/source.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runPowerShell, tempJobs, testScriptOpts, testManifestOpts, loaderFile } from '../kits/ps-fixture.js';
import { runWindowsErase } from '../../src/windows/win-erase.js';
import { runWindowsFormat } from '../../src/windows/win-format.js';
import { runOverwrite } from '../../src/windows/win-overwrite.js';
import { runWindowsTcgRevert, windowsTcgTransport } from '../../src/windows/win-tcg.js';
import { runPrepare } from '../../src/drives/drive-tools.js';
import { createSession } from '../../src/server/session.js';
import { listenSafe } from '../../src/server/listen-safe.js';
import * as server from '../../src/server/server.js';
import { planErase } from '../../src/erase/erase-plan.js';
import { runAta } from '../../src/windows/win-ata-run.js';
import { blockersFor as overwriteBlockers } from '../../tools/overwrite-win.mjs';
import { hostFacts, scsiHelperScript } from '../../src/windows/win-scsi-io.js';
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import { runAtaErase } from '../../src/ata/ata-erase-flow.js';
import { bench, SERIAL, METHOD_IDS } from '../kits/ata-erase-test-kit.js';
import { rig } from '../kits/win-ata-test-kit.js';

const skip = process.platform !== 'win32';
const expected = { model: 'Model A', size: 123456789 };

// Every Windows runner that changes a drive: how to call it and how the script it would execute is picked up.
const ids = { diskSerial: 'S', identifySerial: 'I' };
const byFile = (jobs, seen) => ({ dryRun: false, expected, jobsDir: jobs.dir, scriptOpts: testScriptOpts(jobs.dir), manifestOpts: testManifestOpts(jobs.dir),
  execute: async (_exe, args) => { seen.push(readFileSync(loaderFile(args.at(-1)), 'utf8')); return { stdout: '{"commandState":"not-sent","sent":false}' }; } });
const RUNNERS = {
  runWindowsErase: (jobs, seen) => runWindowsErase(1, 'sanitize-block', ids, byFile(jobs, seen)),
  runWindowsFormat: (jobs, seen) => runWindowsFormat(1, 'win-format-user-data', ids, byFile(jobs, seen)),
  runOverwrite: (jobs, seen) => runOverwrite(1, ids, byFile(jobs, seen)),
  runWindowsTcgRevert: (jobs, seen) => runWindowsTcgRevert(1, { ...ids, comId: 1, flow: 'msid' }, { dryRun: false, expected, jobsDir: jobs.dir, manifestOpts: testManifestOpts(jobs.dir), scriptOpts: testScriptOpts(jobs.dir),
    transportFn: (n, serial, o) => windowsTcgTransport(n, serial, { ...o, spawnFn: (_exe, args) => { seen.push(readFileSync(loaderFile(args.at(-1)), 'utf8')); throw new Error('not started'); } }) }),
  runPrepare: (_jobs, seen) => runPrepare(1, 'S', { fs: 'NTFS' }, { expected, execute: async (_exe, args) => { seen.push(args.at(-1)); return { stdout: '{}' }; } }),
};
// These are given no model or size to pass on: they change no data, or compare the drive with what their own job confirmed or saved.
const OTHERS = ['runWindowsPrep', 'runEject', 'runHolders', 'runRestore', 'runAta', 'runScsi', 'runScriptFile', 'runLive'];

test('every Windows runner puts the confirmed model and size into the script it executes', async () => {
  const dropped = [];
  for (const [name, start] of Object.entries(RUNNERS)) {
    const jobs = tempJobs(), seen = [];
    try { await start(jobs, seen); } finally { jobs.done(); }
    assert.equal(seen.length, 1, `${name} executed one script`);
    if (!seen[0].includes('not the confirmed 123456789 bytes') || !seen[0].includes(Buffer.from('Model A').toString('base64'))) dropped.push(name);
  }
  assert.deepEqual(dropped, []);
});

test('no Windows runner is missing from the table above', () => {
  const found = MODULES.filter((f) => /\/(win-.*|drive-tools)\.js$/.test(f))
    .flatMap((f) => [...readRepo(f).matchAll(/^export (?:async )?(?:function|const) (run[A-Z]\w*)/gm)].map((m) => m[1]));
  assert.deepEqual(found.filter((n) => !(n in RUNNERS) && !OTHERS.includes(n)), []);
});

test('prepare for use: the server hands the drive as confirmed in the window to the drive tool', async () => {
  const dev = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', serial: 'S1', model: 'M', size: 1e12, bus: 'NVMe', reportedUniqueId: 'U' };
  const got = [], key = 'ab12'.repeat(16);
  const on = server.createServer({ discoverDevices: async () => [dev], platform: 'win32', nvmeQuery: async () => ({ identifyController: { model: 'M', serial: 'ID1' } }), allowErase: true, session: createSession({ key }),
    driveTools: { prepare: async (...a) => { got.push(a); return { ok: true }; } }, jobs: { busy: () => false, start: async () => ({}), status: async () => null, certificate: () => null } });
  await listenSafe(on);
  try {
    const base = `http://127.0.0.1:${on.address().port}`;
    const list = await (await fetch(`${base}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    const res = await fetch(`${base}/api/drive/action`, { method: 'POST', headers: { 'X-Flash-Eraser-Request': 'drive', 'X-Flash-Eraser-Session': key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ snapshot: list.snapshotId, device: 'disk-1', action: 'prepare', confirm: 'ERASE', expected: driveIdentity(dev, 'ID1'), opts: { fs: 'NTFS' } }) });
    assert.equal(res.status, 200);
    assert.equal(got[0][3]?.expected?.model, 'M'); assert.equal(got[0][3]?.expected?.size, 1e12);
  } finally { on.close(); }
});

test('on Windows the server refuses --prepare-image and never says an image is prepared', () => {
  assert.match(server.prepareImageRefusal('win32', ['node', 'server.js', '--prepare-image', 'x.img']), /--prepare-image is not available on Windows/);
  assert.equal(server.prepareImageRefusal('linux', ['node', 'server.js', '--prepare-image', 'x.img']), null);
  assert.equal(server.prepareImageRefusal('win32', ['node', 'server.js']), null);
  assert.throws(() => server.createServer({ platform: 'win32', prepareImage: 'x.img' }), /--prepare-image/);
});

const device = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', bus: 'SATA', model: 'M', serial: 'S1', reportedUniqueId: 'U1', size: 1000, system: null, boot: false, volumes: [] };

test('plan: on Windows a system or boot flag that was not read blocks every method; Linux is unchanged', () => {
  const nvme = { ...device, bus: 'NVMe' };
  for (const d of [nvme, { ...nvme, system: false, boot: undefined }]) {
    for (const m of planErase({ platform: 'win32', device: d }).methods) assert.match(m.blockers.join(' '), /does not say whether this is the system or boot disk/, m.method);
  }
  for (const m of planErase({ platform: 'linux', device: nvme }).methods) assert.doesNotMatch(m.blockers.join(' '), /system or boot/, m.method);
});

test('SATA erase: a system flag that was not read refuses before a helper starts', async () => {
  let opened = 0;
  const r = await runAta({ action: 'erase', method: 'ata-sanitize-block', expected: driveIdentity(device), deps: { discover: async () => [device], ensureFolder: () => 'C:\\none', openHelper: async () => { opened++; throw new Error('must not open'); } } });
  assert.equal(opened, 0); assert.match(r.error, /does not say whether this is the system or boot disk/);
});

test('command lines: a system flag that was not read refuses', async () => {
  assert.match(overwriteBlockers(device).join(), /does not say whether/);
});

test('SAS facts: an unread system flag stays unknown, on this disk and on another unit', () => {
  const disk = (number, system, lun) => ({ number, system, serial: 'A', uniqueId: `U${number}`, mounted: [], refusal: '', unit: { target: '0:0:1', lun } });
  assert.equal(hostFacts({ disks: [disk(3, null, 0)] }, 3, null).system, null);
  assert.match(hostFacts({ disks: [disk(3, false, 0), disk(5, null, 1)] }, 3, null).otherUnits[0].inUse.join(), /does not say whether/);
});

// The SAS helper's request loop with stand-ins for the drive and the storage cmdlets.
function sasLoop({ request, serial = 'S', knobs = '', size = 1000 }) {
  const whole = scsiHelperScript({ disk: 3, serial: 'S', change: true });
  const loop = whole.slice(whole.indexOf('while ($true) {'), whole.indexOf('[FlashEraserSas]::Close(); [FlashEraserPrep]::UnlockAll()\nif ($mutex)'));
  return runPowerShell(`$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
public static class FlashEraserSas { public static int Sends; public static object Held = new object();
  public static bool Issued = true, IoctlOk = true; public static int Win32Error, ScsiStatus; public static string Reason = ""; public static byte[] Sense = new byte[0], Data = new byte[0];
  public static void Send(byte[] c, int d, int n, byte[] b, int s) { Sends++; } public static void Update() { } }
public static class FlashEraserPrep { public static string HandleSerial = "${serial}"; public static long HandleSize = ${size};
  public static string Serial(object h) { return HandleSerial; } public static long Length(object h) { return HandleSize; } public static void UnlockAll() { } public static string VmWhy = ""; public static string VirtualPc(object h, int d) { return VmWhy; } }
'@
$system = $false
${knobs}
function Get-CimInstance { [CmdletBinding()] param($ClassName) [pscustomobject]@{ Index = 3; SerialNumber = 'S'; SCSIPort = 0; SCSIBus = 0; SCSITargetId = 1; SCSILogicalUnit = 0 } }
function Get-Disk { [CmdletBinding()] param($Number) [pscustomobject]@{ Number = 3; FriendlyName = 'M'; SerialNumber = 'S'; UniqueId = 'U'; Size = 1000; IsSystem = $system; IsBoot = $false; IsOffline = $false } }
function Get-Partition { [CmdletBinding()] param($DiskNumber) }
function Say($r) { [Console]::Out.WriteLine((ConvertTo-Json $r -Compress -Depth 5)) }
function Why($e) { $e.Exception.Message }
function Get-Refusal($n) { '' }
$wasOffline = @{}; $boundSerial = 'S'; $boundLength = [long]1000
${whole.slice(whole.indexOf('function Test-Held'), whole.indexOf('$folderHandle = $null'))}
${loop}
Say @{ sends = [FlashEraserSas]::Sends }`, { input: `${request}\nend\n` }).trim().split(/\r?\n/).map((l) => JSON.parse(l));
}
const SANITIZE = 'scsi 48820000000000000000 0 0 20 -';
const READ = 'scsi 120000002400 1 36 20 -';

test('SAS helper: a sanitize goes out only when serial, size and system disk hold on the open handle', { skip }, () => {
  const good = sasLoop({ request: SANITIZE });
  assert.equal(good.at(-1).sends, 1, JSON.stringify(good));
  for (const [o, why] of [[{ serial: 'OTHER' }, /another serial/], [{ size: 2000 }, /size on the open handle/], [{ knobs: '$system = $null' }, /does not say whether/], [{ knobs: '$system = $true' }, /system or boot disk/]]) {
    const [reply, , count] = sasLoop({ request: SANITIZE, ...o });
    assert.equal(reply.issued, false, String(why)); assert.match(reply.reason, why); assert.equal(count.sends, 0);
  }
  assert.equal(sasLoop({ request: READ, serial: 'OTHER' }).at(-1).sends, 1, 'a read is not held back');
});

test('SAS helper: an unread system flag is listed as unknown', { skip }, () => {
  const [disks] = sasLoop({ request: 'disks', knobs: '$system = $null' });
  assert.equal(disks.disks[0].system, null);
});


// The SATA helper as it runs, over the kit's simulated drive. held is what the disk answers on the helper's handle.
for (const method of METHOD_IDS) {
  test(`SATA ${method}: another serial number or size on the held handle means the erase command is never sent`, { skip }, async () => {
    for (const change of [{ serial: 'OTHER' }, { size: 4096 }]) {
      const b = bench(), held = {};
      // The change comes after the helper has taken the disk, as a swap would.
      const r = rig({ sim: b.sim, held, fault: (what) => { if (what.prep === String(0x7c0f4)) Object.assign(held, change); return undefined; } });
      try {
        const { io, session, refusals } = await r.open();
        const got = await runAtaErase(io, { method, serial: SERIAL });
        await session.close();
        assert.equal(b.sim.erasesStarted(), 0, JSON.stringify(change));
        assert.notEqual(got.ok, true);
        assert.match(`${refusals.join(" ")} ${got.error}`, /open handle/);
      } finally { r.done(); }
    }
  });
}
