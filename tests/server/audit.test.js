import { createSession } from '../../src/server/session.js';
import { listenSafe } from '../../src/server/listen-safe.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import { parseFsutil, parseOptimizerEvents, assessTrim, windowsTrimScript } from '../../src/drives/trim.js';
import { runPowerShell } from '../kits/ps-fixture.js';
import { assessEncryption, bitlockerPs } from '../../src/drives/encryption.js';
import { explainWindowsError } from '../../src/drives/nvme-query.js';
import { parseArgs as elevArgs } from '../../tools/elevated-read.mjs';
import { createServer } from '../../src/server/server.js';

test('TRIM: fsutil, optimizer events (retrim only, newest wins), assessment states', () => {
  assert.deepEqual(parseFsutil('NTFS DisableDeleteNotify = 0  (Allows TRIM...)\nReFS DisableDeleteNotify = 1  (Disables...)'), { NTFS: true, REFS: false });
  const ev = [{ id: 258, time: '2026-11-21T13:28:33', message: 'The storage optimizer successfully completed retrim on Test SSD (E:)' },
    { id: 258, time: '2026-11-21T13:28:40', message: 'The storage optimizer successfully completed defragmentation on Test SSD (E:)' },
    { id: 264, time: '2026-11-22T01:00:00', message: 'The storage optimizer couldn\'t complete retrim on X (F:) because ...' }, { id: 258, time: '2026-11-20T01:00:00', message: 'completed retrim on X (F:)' }];
  assert.deepEqual(parseOptimizerEvents(ev, ['E', 'F', 'G']), { E: { time: '2026-11-21T13:28:33', ok: true, id: 258 }, F: { time: '2026-11-22T01:00:00', ok: false, id: 264 } });
  const base = { fsutil: { NTFS: true, REFS: true }, trimEnabled: true, oncs: 0x5f, deallocatedReads: 'zeroes', filesystems: ['NTFS'] };
  assert.equal(assessTrim({ ...base, retrims: { E: { ok: true, time: 't' } } }).state, 'active-working');
  assert.equal(assessTrim({ ...base, retrims: { F: { ok: false, time: 't' } } }).state, 'active-failing');
  assert.equal(assessTrim({ ...base, fsutil: { NTFS: false, REFS: true } }).state, 'off');
  assert.equal(assessTrim({ ...base, oncs: 0 }).state, 'off');
  const raw = assessTrim({ ...base, filesystems: [] });
  assert.equal(raw.state, 'active-unproven'); assert.match(raw.summary, /no volumes/);
  assert.equal(assessTrim({ linux: { discardGranularity: 512, discardMaxBytes: 2199023255040, fstrimTimer: true, discardMounts: [] }, oncs: 4 }).state, 'active-working');
  assert.match(windowsTrimScript(1), /TrimEnabled\(\$h\)/); assert.throws(() => windowsTrimScript(-1), /disk/);
});

test('encryption: TCG, BitLocker (software and eDrive), LUKS, and what it means for erasing', () => {
  const opal = { state: 'enabled-unlocked', discovery: { ssc: ['Opal SSC 2.0'], locking: { lockingSupported: true, lockingEnabled: true, locked: false, mediaEncryption: true } } };
  const e = assessEncryption({ tcg: opal, bitlocker: [{ mountPoint: 'C:', volumeStatus: 'FullyEncrypted', protectionStatus: 'On', lockStatus: 'Unlocked', encryptionPercentage: 100, encryptionMethod: 'XtsAes128', keyProtectors: ['Tpm', 'RecoveryPassword'] }] });
  assert.equal(e.encrypted, true);
  assert.match(e.items[0].summary, /Opal SSC 2\.0: encrypts all data in hardware; locking enabled/);
  assert.match(e.items[1].summary, /C:: FullyEncrypted \(100%\), protection On, XtsAes128; protectors Tpm, RecoveryPassword/);
  assert.ok(e.notes.some((n) => /unrecoverable after an erase/.test(n)));
  // Conditional wording (D14/C2): no method class from a Discovery read; a Revert removes data only with locking enabled.
  const crypto = (x) => x.notes.find((n) => /media key/.test(n)) ?? '';
  // The Revert clause follows the planner's rule (tcg-erase.js tcgEraseSupport), never locking alone.
  assert.match(crypto(e), /can remove the data by replacing the media key/); assert.match(crypto(e), /A TCG Revert also removes the data here \(crypto erase/);
  const notEnabled = assessEncryption({ tcg: { ...opal, state: 'not-enabled', discovery: { ...opal.discovery, locking: { ...opal.discovery.locking, lockingEnabled: false } } } });
  assert.match(crypto(notEnabled), /A TCG Revert does not remove user data on this drive \(Locking is not enabled/);
  const lockUnread = assessEncryption({ tcg: { ...opal, discovery: { ...opal.discovery, locking: { mediaEncryption: true } } } });
  assert.match(crypto(lockUnread), /Whether a TCG Revert removes data is not known \(Locking SP state not known\)/);
  const pyrite1 = assessEncryption({ tcg: { ...opal, discovery: { ...opal.discovery, ssc: ['Pyrite SSC 1.0'] } } });
  assert.match(crypto(pyrite1), /A TCG Revert does not remove user data on this drive \(Pyrite 1\.0/, 'locking enabled is not enough');
  const enterprise = assessEncryption({ tcg: { ...opal, discovery: { ...opal.discovery, ssc: ['Enterprise SSC'] } } });
  assert.match(crypto(enterprise), /does not remove user data on this drive \(Enterprise SSC/);
  for (const x of [e, notEnabled, lockUnread, pyrite1, enterprise]) assert.ok(x.notes.every((n) => !/\bPurge\b/.test(n)), 'no method class from a Discovery read');
  const hw = assessEncryption({ tcg: opal, bitlocker: [{ mountPoint: 'D:', volumeStatus: 'FullyEncrypted', protectionStatus: 'On', encryptionMethod: 'Hardware' }] });
  assert.equal(hw.items[1].eDrive, true); assert.match(hw.items[1].summary, /eDrive/);
  const unknown = assessEncryption({ tcg: { state: 'unknown', summary: 'needs administrator' } });
  assert.equal(unknown.encrypted, null); assert.match(unknown.items[1].summary, /Read as administrator/);
  const locked = assessEncryption({ tcg: { state: 'locked', discovery: { ssc: ['Opal SSC 2.0'], locking: { lockingSupported: true, lockingEnabled: true, locked: true } } }, bitlocker: [] });
  assert.ok(locked.notes.some((n) => /locked TCG range blocks NVMe secure erase and Sanitize/.test(n)));
  const luks = assessEncryption({ tcg: { state: 'no-tcg' }, device: { source: 'Linux lsblk', volumes: [{ path: '/dev/nvme0n1p2', filesystem: 'crypto_LUKS' }] } });
  assert.match(luks.items.find((i) => i.layer === 'LUKS').summary, /nvme0n1p2/); assert.equal(luks.encrypted, true);
  assert.match(bitlockerPs(1), /Get-BitLockerVolume -MountPoint/);
});

test('Windows errors are explained; elevated read accepts only its own temp file name', () => {
  assert.match(explainWindowsError('property 49: Incorrect function; property 50: Incorrect function'), /not passed by the Windows NVMe driver/);
  assert.match(explainWindowsError('The request could not be performed because of an I/O device error'), /drive rejected/);
  assert.deepEqual(elevArgs(['--disk', '1', '--id', '12345678-1234-1234-1234-123456789abc', '--token', '0123456789abcdef0123456789abcdef', '--server', '1:1700000000000', '--until', '1700000000000']).disk, 1);
  assert.throws(() => elevArgs(['--disk', '1', '--id', '..\\..\\Windows']), /--id/); assert.throws(() => elevArgs(['--disk', '1', '--out', 'C:/x.json']), /--id/);
});

test('server: health falls back to the NVMe SMART log; elevated read is Windows-only, header-gated and re-plans with TCG', async () => {
  const dev = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', serial: 'S1', model: 'M', size: 1e12, bus: 'NVMe', reportedUniqueId: 'U' };
  const smart = { temperature: { celsius: 41 }, powerOnHours: 9, percentageUsed: 1, mediaErrors: 0, unsafeShutdowns: 3, criticalWarning: { raw: 0 } };
  const nvmeQuery = async () => ({ status: 'reported', identifyController: null, logs: { smart } });
  let elevCalls = 0;
  const server = createServer({ discoverDevices: async () => [dev], platform: 'win32', windowsHealth: async () => ({ status: 'unavailable', reason: 'counter-unavailable' }), nvmeQuery,
    osInfo: async () => ({}), trimQuery: async () => ({ state: 'active-working', summary: 'ok', facts: [] }),
    elevatedRead: async (n) => { elevCalls++; return { disk: n, serial: 'S1', tcg: { state: 'no-tcg' }, bitlocker: [{ mountPoint: 'G:', volumeStatus: 'FullyDecrypted', protectionStatus: 'Off' }], reliability: { temperature: 41 } }; } });
  await listenSafe(server);
  const b = `http://127.0.0.1:${server.address().port}`;
  try {
    const inv = await (await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    const h = await (await fetch(`${b}/api/health?device=disk-1&snapshot=${inv.snapshotId}`, { headers: { 'X-Flash-Eraser-Request': 'health' } })).json();
    assert.equal(h.health.status, 'reported'); assert.equal(h.health.temperatureCelsius, 41); assert.match(h.health.source, /SMART/);
    const n = await (await fetch(`${b}/api/nvme?device=disk-1&snapshot=${inv.snapshotId}`, { headers: { 'X-Flash-Eraser-Request': 'nvme' } })).json();
    assert.equal(n.nvme.trim.state, 'active-working'); assert.ok(n.nvme.encryption.items.length);
    assert.equal((await fetch(`${b}/api/elevated?device=disk-1&snapshot=${inv.snapshotId}`)).status, 403);
    const e = await (await fetch(`${b}/api/elevated?device=disk-1&snapshot=${inv.snapshotId}`, { headers: { 'X-Flash-Eraser-Request': 'elevated' } })).json();
    assert.equal(elevCalls, 1); assert.equal(e.encryption.encrypted, false); assert.ok(e.erasePlan.methods.length);
  } finally { server.close(); }
});

test('elevated helpers write only to a new per-run admin-only folder created atomically; anything already there is refused', async () => {
  const { makeRunDir, runDirPath, writeNew, createProtectedDirScript, createPlainDir, BASE_SDDL } = await import('../../src/server/elevated-paths.js');
  const { mkdtemp, rm, symlink, mkdir } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os'); const { join } = await import('node:path');
  assert.throws(() => runDirPath('../../Windows'), /run id/);
  const ps = createProtectedDirScript('C:\\ProgramData\\FlashEraser-run-x');
  assert.match(ps, /CreateDirectoryW\(path, ref sa\)/); assert.match(ps, /already exists, or not elevated/); assert.doesNotMatch(ps, /Set-Acl|Rename-Item|Test-Path/, 'never adopts an existing folder');
  assert.equal(BASE_SDDL, 'O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1300a9;;;BU)', 'Users: read plus delete (the server removes the folder after reading), never write');
  const dir = await mkdtemp(join(tmpdir(), 'fe-pd-'));
  try {
    const id = '12345678-1234-1234-1234-123456789abc';
    const d = makeRunDir(id, { create: createPlainDir, base: dir, top: dir });
    assert.equal(d, join(dir, `FlashEraser-run-${id}`));
    assert.throws(() => makeRunDir(id, { create: createPlainDir, base: dir, top: dir }), /EEXIST/, 'an existing run folder is never reused');
    writeNew(join(d, 'result.json'), '{}'); assert.throws(() => writeNew(join(d, 'result.json'), '{}'), /EEXIST/, 'output files are always new');
    // A junction planted at the run path after the id was seen: creation fails, nothing is written.
    const id2 = '22345678-1234-1234-1234-123456789abc', target = join(dir, 'elsewhere'); await mkdir(target);
    await symlink(target, runDirPath(id2, dir), 'junction');
    assert.throws(() => makeRunDir(id2, { create: createPlainDir, base: dir, top: dir }), /EEXIST/);
    // A junction anywhere on the path from the app folder down to the runs folder: refused before the create.
    const app = join(dir, 'app'), real = join(dir, 'real-runs'); await mkdir(join(app, 'data'), { recursive: true }); await mkdir(real);
    await symlink(real, join(app, 'data', 'runs'), 'junction');
    let created = false;
    assert.throws(() => makeRunDir('42345678-1234-1234-1234-123456789abc', { create: () => { created = true; }, base: join(app, 'data', 'runs'), top: app }), /link, junction/);
    assert.equal(created, false);
    assert.throws(() => makeRunDir('52345678-1234-1234-1234-123456789abc', { create: createPlainDir, base: dir, top: join(dir, 'app') }), /outside/);
    // The server removes a run folder after reading it.
    const { removeRunDir } = await import('../../src/server/elevated-paths.js');
    const { existsSync } = await import('node:fs');
    assert.equal(removeRunDir(id, { base: dir }).removed, true); assert.equal(existsSync(runDirPath(id, dir)), false);
    // The real creator refuses without elevation (only an elevated token may make Administrators the owner).
    if (process.platform === 'win32') assert.throws(() => makeRunDir('32345678-1234-1234-1234-123456789abc', { base: dir, top: dir }), /Command failed/);
    // The environment is replaced, never trusted (user variables could redirect paths or PowerShell).
    const { lockElevatedEnv } = await import('../../src/server/elevated-paths.js');
    const saved = { ...process.env };
    try {
      process.env.ProgramData = 'C:\\evil'; process.env.PSModulePath = 'C:\\evil'; process.env.SystemRoot = 'C:\\evil';
      const env = lockElevatedEnv('C:\\ProgramData\\FlashEraser-run-x', { exists: () => true });
      assert.equal(process.env.ProgramData, 'C:\\ProgramData'); assert.equal(process.env.SystemRoot, 'C:\\Windows'); assert.ok(!process.env.PSModulePath.includes('evil')); assert.equal(process.env.TEMP, 'C:\\ProgramData\\FlashEraser-run-x');
      assert.deepEqual(Object.keys(process.env).sort(), Object.keys(env).sort(), 'nothing else survives');
      assert.throws(() => lockElevatedEnv('x', { exists: () => false }), /C:\\Windows/);
    } finally { for (const k of Object.keys(process.env)) delete process.env[k]; Object.assign(process.env, saved); }
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('drive tools: holders read only in any session; actions need admin session, session key, and prepare the word and the drive as shown', async () => {
  const { createServer } = await import('../../src/server/server.js');
  const { validatePrepare, prepareScript, holdersScript, ejectScript } = await import('../../src/drives/drive-tools.js');
  assert.throws(() => validatePrepare({ fs: 'FAT32' }, 64 * 2 ** 30), /32 GB/); assert.throws(() => validatePrepare({ style: 'MBR' }, 4 * 2 ** 40), /2 TiB/);
  assert.throws(() => validatePrepare({ fs: 'exFAT', label: 'x'.repeat(16) }), /15/); assert.throws(() => validatePrepare({ fs: 'ZFS' }), /file system/);
  const ps = prepareScript(1, 'S1', { style: 'GPT', fs: 'NTFS', label: 'Data' });
  for (const k of ['identity mismatch', 'refusing: system or boot disk', 'Clear-Disk -Number 1 -RemoveData', 'Initialize-Disk -Number 1 -PartitionStyle GPT', 'Format-Volume -FileSystem NTFS', 'Optimize-Volume']) assert.ok(ps.includes(k), k);
  assert.ok(ps.indexOf('refusing: system or boot disk') < ps.indexOf('Clear-Disk'), 'checks before anything changes');
  assert.doesNotMatch(holdersScript(1), /Set-Disk|Clear-Disk|Format|Eject|LockAll/); assert.match(ejectScript(1, 'S1'), /safe eject is for USB drives/);
  const dev = { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', serial: 'S1', model: 'M', size: 1e12, bus: 'NVMe', reportedUniqueId: 'U' };
  const calls = [];
  const driveTools = { holders: async (d) => ({ ok: true, disk: d, volumes: [], holders: [] }), prep: async (d, a, s) => { calls.push(['prep', d, a, s]); return { ok: true }; }, eject: async () => ({ ok: true }), prepare: async (d, s, o) => { calls.push(['prepare', d, s, o]); return { ok: true, letter: 'X' }; } };
  const off = createServer({ discoverDevices: async () => [dev], platform: 'win32', driveTools });
  const on = createServer({ discoverDevices: async () => [dev], platform: 'win32', driveTools, nvmeQuery: async () => ({ identifyController: { model: 'M', serial: 'ID1' } }), allowErase: true, session: createSession({ key: 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12' }), jobs: { busy: () => false, start: async () => ({}), status: async () => null, certificate: () => null } });
  for (const s of [off, on]) await listenSafe(s);
  const H = { 'X-Flash-Eraser-Request': 'drive' };
  try {
    const bo = `http://127.0.0.1:${off.address().port}`, bn = `http://127.0.0.1:${on.address().port}`;
    const io = await (await fetch(`${bo}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json(), inn = await (await fetch(`${bn}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
    assert.equal((await fetch(`${bo}/api/drive/holders?device=disk-1&snapshot=${io.snapshotId}`)).status, 403, 'header required');
    assert.equal((await (await fetch(`${bo}/api/drive/holders?device=disk-1&snapshot=${io.snapshotId}`, { headers: H })).json()).disk, 1);
    const act = (b, base, snap, extra = {}) => fetch(`${base}/api/drive/action`, { method: 'POST', headers: { ...H, 'Content-Type': 'application/json', ...extra }, body: JSON.stringify({ snapshot: snap, device: 'disk-1', ...b }) });
    assert.equal((await act({ action: 'offline' }, bo, io.snapshotId)).status, 403, 'no admin session');
    assert.equal((await act({ action: 'offline' }, bn, inn.snapshotId)).status, 403, 'session key required');
    const C = { 'X-Flash-Eraser-Session': 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12' };
    assert.equal((await act({ action: 'offline' }, bn, inn.snapshotId, C)).status, 200); assert.deepEqual(calls[0], ['prep', 1, 'prepare', 'S1']);
    const prep = (confirm, expected) => act({ action: 'prepare', confirm, expected, opts: { fs: 'NTFS', label: 'Data' } }, bn, inn.snapshotId, C), shown = driveIdentity(dev, 'ID1');
    assert.equal((await prep('M ID1', shown)).status, 400, 'the word');
    for (const [name, e] of [['nothing shown', undefined], ['another listed serial', { ...shown, serial: 'S2' }], ['another serial in the drive', { ...shown, identifySerial: 'ID2' }], ['serial of the drive not shown', driveIdentity(dev)], ['another size', { ...shown, size: 5 }]]) assert.equal((await prep('ERASE', e)).status, 409, name);
    assert.equal(calls.length, 1, 'nothing reached the drive tools');
    const ok = await (await prep('ERASE', shown)).json();
    assert.equal(ok.letter, 'X'); assert.deepEqual(calls[1], ['prepare', 1, 'S1', { style: 'GPT', fs: 'NTFS', label: 'Data', unit: 0, full: false, retrim: true, compression: false }]);
    assert.match(prepareScript(1, 'S1', { fs: 'NTFS', unit: 65536, compression: true }), /-AllocationUnitSize 65536 -Compress /); assert.throws(() => validatePrepare({ fs: 'exFAT', compression: true }), /NTFS option/); assert.throws(() => validatePrepare({ fs: 'NTFS', unit: 12345 }), /allocation unit/); assert.throws(() => validatePrepare({ table: 'none' }), /GPT or MBR/);
    assert.equal((await act({ action: 'format-c' }, bn, inn.snapshotId, C)).status, 400);
  } finally { off.close(); on.close(); }
});

test('elevated launch: cmd.exe /d stub blanks Node variables before node starts; helpers refuse a dirty Node', async () => {
  const { elevatedCmdLine, elevatedStartPs, checkCleanNode, NODE_VARS } = await import('../../src/server/elevated-paths.js');
  const line = elevatedCmdLine('C:\\Program Files\\nodejs\\node.exe', ['C:\\app\\tools\\scan-elevated.mjs', '--disk', '1']);
  assert.match(line, /^\/d \/c "set "NODE_OPTIONS=" & set "NODE_PATH=" &/); assert.match(line, /& "C:\\Program Files\\nodejs\\node.exe" "C:\\app\\tools\\scan-elevated.mjs" "--disk" "1""$/);
  assert.match(elevatedStartPs('C:\\n\\node.exe', ['x']), /Start-Process -FilePath 'C:\\Windows\\System32\\cmd.exe' -ArgumentList '\/d \/c/);
  assert.throws(() => elevatedCmdLine('C:\\node.exe', ['%PATH%']), /unsafe/); assert.throws(() => elevatedCmdLine('C:\\node.exe', ['a"b']), /unsafe/);
  assert.throws(() => checkCleanNode({ env: { NODE_OPTIONS: '--require evil.js' }, execArgv: [] }), /NODE_OPTIONS/);
  assert.throws(() => checkCleanNode({ env: {}, execArgv: ['--require', 'x.js'] }), /--require/);
  assert.doesNotThrow(() => checkCleanNode({ env: { NODE_OPTIONS: '' }, execArgv: [] }));
  assert.ok(NODE_VARS.includes('NODE_PATH') && NODE_VARS.includes('OPENSSL_CONF') && NODE_VARS.includes('OPENSSL_MODULES'));
  assert.match(line, /set "OPENSSL_CONF="/); assert.match(line, /set "PATH=C:\\Windows\\System32;C:\\Windows"/);
  assert.throws(() => checkCleanNode({ env: { OPENSSL_CONF: 'C:\\evil.cnf' }, execArgv: [] }), /OPENSSL_CONF/);
  if (process.platform !== 'win32') return;
  // The stub really clears NODE_OPTIONS: without it, this node would fail to --require a missing file.
  const { execFileSync } = await import('node:child_process');
  const { mkdtemp, writeFile: wf, rm } = await import('node:fs/promises'); const { tmpdir } = await import('node:os'); const { join } = await import('node:path');
  const dir = await mkdtemp(join(tmpdir(), 'fe-launch-')), probe = join(dir, 'probe.cjs');
  try {
    await wf(probe, "process.stdout.write([process.env.NODE_OPTIONS || 'unset', process.env.OPENSSL_CONF || 'unset'].join(','))");
    const r = execFileSync('C:\\Windows\\System32\\cmd.exe', [elevatedCmdLine(process.execPath, [probe])], { windowsVerbatimArguments: true, env: { ...process.env, NODE_OPTIONS: '--require C:\\no\\such\\file.js', OPENSSL_CONF: 'C:\\no\\such\\openssl.cnf' }, encoding: 'utf8', windowsHide: true, timeout: 30000 });
    assert.equal(r.trim(), 'unset,unset');
  } finally { await rm(dir, { recursive: true, force: true }); }
});

// The script as the administrator read runs it, with the cmdlets replaced; no disk is asked.
test('BitLocker that could not be read is not reported as off', { skip: process.platform !== 'win32' }, () => {
  const field = /bitlocker = [^;]+/.exec(readFileSync(new URL('../../tools/elevated-read.mjs', import.meta.url), 'utf8'))[0];
  const read = (partitions, volume) => JSON.parse(runPowerShell(`$ErrorActionPreference='Stop'\nfunction Get-Partition { [CmdletBinding()]param($DiskNumber) ${partitions} }\nfunction Get-BitLockerVolume { [CmdletBinding()]param($MountPoint) ${volume} }\n${bitlockerPs(1)}\n[ordered]@{ ${field} } | ConvertTo-Json -Depth 5 -Compress`)).bitlocker;
  const said = (bitlocker) => { const e = assessEncryption({ tcg: { state: 'no-tcg' }, bitlocker }); return [e.encrypted, e.items.find((i) => i.layer === 'BitLocker').known]; };
  const d = "[pscustomobject]@{ DriveLetter = 'D' }", fail = "Write-Error 'simulated' -Category NotSpecified";
  const unlisted = read(fail, ''), unread = read(d, "throw 'simulated'"), none = read("Write-Error 'none' -Category ObjectNotFound", '');
  assert.equal(unlisted, null); assert.deepEqual(said(unlisted), [null, false]);
  assert.deepEqual(unread, [{ mountPoint: 'D:', unread: true }]); assert.deepEqual(said(unread), [null, false]);
  assert.deepEqual(none, []); assert.deepEqual(said(none), [false, true]);
  assert.deepEqual(said(read(d, "[pscustomobject]@{ VolumeStatus = 'FullyDecrypted'; ProtectionStatus = 'Off'; LockStatus = 'Unlocked'; EncryptionPercentage = 0; EncryptionMethod = 'None'; KeyProtector = @() }")), [false, true]);
});
