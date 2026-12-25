import { listenSafe } from '../../src/server/listen-safe.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeIdentifyController, decodeIdentifyNamespace, decodeSmartLog, decodeSanitizeStatusLog, decodeSelfTestLog, decodeErrorLog, decodeFirmwareSlotLog, decodeAll } from '../../src/drives/nvme-decode.js';
import { planErase, linuxController } from '../../src/erase/erase-plan.js';
import { queryNvme, windowsQueryScript, rawFromWindows, optionalSupport, querySanitizeProgress } from '../../src/drives/nvme-query.js';

// Default OACS 0x07: Security Send/Receive, Format NVM, Firmware. Bit 4 (Device Self-test) is set only by the self-test tests (0x17),
// because a drive that reports it with no log 06h is refused (NVMe Base 2.4 section 5.2.13.1.7).
function idCtrl({ oacs = 0x07, sanicap = 0, fna = 0, nn = 1, model = 'Test SSD' } = {}) {
  const b = Buffer.alloc(4096);
  b.writeUInt16LE(0x1987, 0); b.write('SN123'.padEnd(20), 4, 'latin1'); b.write(model.padEnd(40), 24, 'latin1'); b.write('FW1'.padEnd(8), 64, 'latin1');
  b.writeUInt32LE(0x00010400, 80); b.writeUInt16LE(oacs, 256); b.writeUInt32LE(sanicap, 328); b.writeUInt32LE(nn, 516); b[524] = fna;
  b.writeBigUInt64LE(8000000000000n, 280);
  return b;
}

test('Identify Controller decodes strings, version and erase capability bits', () => {
  const d = decodeIdentifyController(idCtrl({ sanicap: 0x60000002, fna: 0x05 }));
  assert.equal(d.model, 'Test SSD'); assert.equal(d.serial, 'SN123'); assert.equal(d.version, '1.4.0');
  assert.equal(d.oacs.formatNvm, true); assert.equal(d.oacs.securitySendReceive, true);
  assert.deepEqual([d.sanicap.cryptoErase, d.sanicap.blockErase, d.sanicap.overwrite, d.sanicap.noDeallocateInhibited], [false, true, false, true]);
  assert.equal(d.sanicap.noDeallocateModifiesMedia, 1);
  assert.equal(d.fna.formatAllNamespaces, true); assert.equal(d.fna.cryptoEraseSupported, true);
  assert.equal(d.totalCapacityBytes, '8000000000000');
});

test('short and non-buffer inputs are rejected, not guessed', () => {
  assert.throws(() => decodeIdentifyController(Buffer.alloc(100)), RangeError);
  assert.throws(() => decodeSmartLog('x'), TypeError);
  const all = decodeAll({ identifyController: Buffer.alloc(10), logs: { smart: Buffer.alloc(512) } });
  assert.match(all.errors.identifyController, /need 4096/); assert.ok(all.logs.smart);
});

test('Identify Namespace finds the in-use LBA format', () => {
  const b = Buffer.alloc(4096); b.writeBigUInt64LE(1000n, 0); b[25] = 1; b[26] = 1; b[33] = 1; b[130] = 9; b[134] = 12;
  const d = decodeIdentifyNamespace(b);
  assert.equal(d.currentFormat, 1); assert.equal(d.formats[1].lbaBytes, 4096); assert.equal(d.formats[1].inUse, true); assert.equal(d.deallocatedReads, 'zeroes');
});

test('SMART log decodes temperatures, 128-bit counters and warnings', () => {
  const b = Buffer.alloc(512); b[0] = 0x04; b.writeUInt16LE(311, 1); b[3] = 100; b[5] = 3;
  b.writeBigUInt64LE(2n, 48); b.writeBigUInt64LE(1n, 136); // power-on hours high word -> 2^64
  const d = decodeSmartLog(b);
  assert.equal(d.temperature.celsius, 38); assert.equal(d.criticalWarning.reliabilityDegraded, true);
  assert.equal(d.dataWritten.bytes, '1024000'); assert.equal(d.powerOnHours, (1n << 64n).toString());
});

test('Sanitize status log reports progress, passes and no-estimate', () => {
  const b = Buffer.alloc(512); b.writeUInt16LE(32768, 0); b.writeUInt16LE(0x0102 | (2 << 3), 2); b.writeUInt32LE(0xffffffff, 8); b.writeUInt32LE(60, 12);
  const d = decodeSanitizeStatusLog(b);
  assert.equal(d.status, 'in progress'); assert.equal(d.progressPercent, 50); assert.equal(d.globalDataErased, true);
  assert.equal(d.overwritePassesCompleted, 2); assert.equal(d.estimatedSeconds.overwrite, null); assert.equal(d.estimatedSeconds.blockErase, 60);
});

test('self-test, error and firmware logs skip empty entries', () => {
  const st = Buffer.alloc(564, 0xff); st[0] = 0; st[1] = 0; st[4] = 0x17; st[6] = 0; st.writeBigUInt64LE(10n, 8);
  const s = decodeSelfTestLog(st); assert.equal(s.results.length, 1); assert.equal(s.results[0].code, 'short'); assert.equal(s.results[0].result, 'failed segment');
  const el = Buffer.alloc(4096); el.writeBigUInt64LE(5n, 64); el.writeUInt16LE(0x2 << 1, 64 + 12);
  const e = decodeErrorLog(el); assert.equal(e.entries.length, 1); assert.equal(e.entries[0].status.code, 2);
  const fw = Buffer.alloc(512); fw[0] = 1; fw.write('ABC', 8, 'latin1');
  assert.deepEqual(decodeFirmwareSlotLog(fw).slots[0], { slot: 1, revision: 'ABC' });
});

const disk = (over = {}) => ({ id: 'disk-3', path: '\\\\.\\PhysicalDrive3', model: 'M', serial: 'S', bus: 'NVMe', system: false, boot: false, volumes: [], ...over });
const ctl = over => decodeIdentifyController(idCtrl(over));

test('a running self-test (log 06h) blocks every erase method with a plain reason', () => {
  const id = ctl({ sanicap: 0x7, fna: 0x4, oacs: 0x17 });
  const running = { current: 'extended', currentPercent: 42, results: [] };
  for (const [platform, device, extra] of [['win32', disk(), { osBuild: 26300 }], ['linux', disk({ path: '/dev/nvme0n1' }), { identity: { result: 'match' }, linuxControllerPath: '/dev/nvme0' }]]) {
    const p = planErase({ platform, device, identifyController: id, selfTestLog: running, ...extra });
    assert.equal(p.recommended, null);
    for (const m of p.methods) { assert.equal(m.available, false); assert.ok(m.blockers.some(b => /extended self-test is running \(42%\)/.test(b) && /Abort/.test(b)), m.method); }
  }
  // An idle log changes nothing; a drive with self-test support whose log was not read is refused (unknown is not none).
  const idle = planErase({ platform: 'win32', osBuild: 26300, device: disk(), identifyController: id, selfTestLog: { current: 'none', currentPercent: 0, results: [] } });
  assert.equal(idle.recommended, 'sanitize-crypto'); assert.ok(!idle.methods[0].warnings.some(w => /self-test/i.test(w)));
  const unread = planErase({ platform: 'win32', osBuild: 26300, device: disk(), identifyController: id });
  assert.equal(unread.recommended, null); assert.ok(unread.methods.every(m => m.blockers.some(b => /self-test log was not read/i.test(b))));
  const noSupport = planErase({ platform: 'win32', osBuild: 26300, device: disk(), identifyController: ctl({ sanicap: 0x7, oacs: 0x07 }) });
  assert.ok(!noSupport.methods[0].warnings.some(w => /self-test/i.test(w)));
});

test('Windows: Format is always blocked outside WinPE', () => {
  const p = planErase({ platform: 'win32', osBuild: 26300, device: disk(), identifyController: ctl({ fna: 0x04 }) });
  for (const m of p.methods.filter(m => m.method.startsWith('format'))) { assert.equal(m.available, false); assert.ok(m.blockers.some(b => /WinPE/.test(b))); }
});

test('Windows 11 picks Sanitize through SCSI SANITIZE; older builds use REINITIALIZE_MEDIA or nothing', () => {
  const p11 = planErase({ platform: 'win32', osBuild: 26300, device: disk(), identifyController: ctl({ sanicap: 0x3 }) });
  assert.equal(p11.recommended, 'sanitize-crypto'); assert.match(p11.methods[0].dryRunCommand, /IOCTL_SCSI_PASS_THROUGH.*SANACT=4/);
  const p10 = planErase({ platform: 'win32', osBuild: 19045, device: disk(), identifyController: ctl({ sanicap: 0x1 }) });
  assert.doesNotMatch(p10.methods[0].dryRunCommand ?? '', /REINITIALIZE_MEDIA/, 'Windows 10 has no reinitialize path (gate: build 20348)');
  const srv = planErase({ platform: 'win32', osBuild: 20348, device: disk(), identifyController: ctl({ sanicap: 0x1 }) });
  assert.match(srv.methods[0].dryRunCommand, /IOCTL_SCSI_PASS_THROUGH.*SANACT=4/); assert.doesNotMatch(srv.methods[0].dryRunCommand, /REINITIALIZE_MEDIA/);
  assert.match(srv.methods[0].warnings.join(' '), /native NVMe driver .*IOCTL_STORAGE_REINITIALIZE_MEDIA/, 'the route for the native stack is mentioned');
  const old = planErase({ platform: 'win32', osBuild: 17763, device: disk(), identifyController: ctl({ sanicap: 0x1 }) });
  assert.equal(old.recommended, null);
});

test('no sanitize support: no confirmed Windows path yet, Linux Format (a drive without Sanitize)', () => {
  const p = planErase({ platform: 'win32', osBuild: 26300, device: disk(), identifyController: ctl({ sanicap: 0 }) });
  assert.equal(p.recommended, null);
  const linux = planErase({ platform: 'linux', device: disk({ path: '/dev/nvme1n1' }), identifyController: ctl({ sanicap: 0 }), identity: { result: 'match' }, linuxControllerPath: '/dev/nvme1' });
  assert.equal(linux.recommended, 'format-user-data'); assert.equal(linux.methods.find(m => m.method === 'format-user-data').dryRunCommand, 'nvme format /dev/nvme1n1 --ses=1 --namespace-id=1');
});

test('system disk, swap, bridge, mounts, in-progress sanitize all block', () => {
  const id = ctl({ sanicap: 0x7 });
  const cases = [
    [{ system: true }, /system or boot/], [{ pageFile: true }, /page file/], [{ bus: 'USB' }, /bridge/],
  ];
  for (const [over, re] of cases) {
    const p = planErase({ platform: 'win32', osBuild: 26300, device: disk(over), identifyController: id });
    assert.equal(p.recommended, null); assert.ok(p.methods[0].blockers.some(b => re.test(b)));
  }
  const mounted = planErase({ platform: 'linux', device: disk({ path: '/dev/nvme0n1', volumes: [{ path: '/dev/nvme0n1p1', mountpoints: ['/data'] }] }), identifyController: id });
  assert.equal(mounted.recommended, null);
  const busy = planErase({ platform: 'linux', device: disk({ path: '/dev/nvme0n1' }), identifyController: id, sanitizeLog: { statusCode: 2, progressPercent: 10 } });
  assert.equal(busy.recommended, null);
  const failed = planErase({ platform: 'linux', device: disk({ path: '/dev/nvme0n1' }), identifyController: ctl({ sanicap: 0x1, fna: 0x4 }), sanitizeLog: { statusCode: 3 }, identity: { result: 'match' }, linuxControllerPath: '/dev/nvme0' });
  assert.equal(failed.recommended, 'sanitize-crypto'); assert.equal(failed.methods.find(m => m.method === 'format-crypto').available, false);
});

test('Linux sanitize targets the controller node', () => {
  assert.deepEqual(linuxController('/dev/nvme2n3'), { controller: '/dev/nvme2', namespace: 3 });
  assert.equal(linuxController('/dev/sda'), null);
  const p = planErase({ platform: 'linux', device: disk({ path: '/dev/nvme2n1' }), identifyController: ctl({ sanicap: 0x2 }), identity: { result: 'match' }, linuxControllerPath: '/dev/nvme2' });
  assert.equal(p.recommended, 'sanitize-block'); assert.equal(p.methods[1].dryRunCommand, 'nvme sanitize /dev/nvme2 --sanact=2');
  assert.equal(p.dryRun, true);
});

test('Windows query script only accepts an integer disk number and uses no pass-through IOCTL', () => {
  assert.throws(() => windowsQueryScript('1; rm'), RangeError); assert.throws(() => windowsQueryScript(-1), RangeError);
  const s = windowsQueryScript(2);
  assert.match(s, /PhysicalDrive/); assert.match(s, /0x2D1400/);
  assert.doesNotMatch(s, /0x4D4F|0x2D1C|PROTOCOL_COMMAND|REINITIALIZE|0x2D5/i); // only IOCTL_STORAGE_QUERY_PROPERTY
});

test('queryNvme decodes Windows output and keeps raw hex', async () => {
  const json = { build: 26300, access: 'query-only', sections: { identifyController: { data: idCtrl({ sanicap: 1 }).toString('base64') }, 'log:sanitize': { error: 'I/O device error' } } };
  const r = await queryNvme(disk(), { platform: 'win32', execute: async () => ({ stdout: JSON.stringify(json) }) });
  assert.equal(r.status, 'reported'); assert.equal(r.identifyController.sanicap.cryptoErase, true); assert.equal(r.errors.sanitize, 'I/O device error');
  assert.equal(r.rawHex.identifyController.length, 8192); assert.equal(r.osBuild, 26300);
  assert.equal(rawFromWindows({ openError: 'Access is denied' }).errors.open, 'Access is denied');
  assert.equal((await queryNvme(disk({ bus: 'USB' }), { platform: 'win32' })).reason, 'not-reported-nvme');
});

test('queryNvme on Linux uses nvme-cli raw output with fixed arguments', async () => {
  const calls = [];
  const execute = async (exe, args) => { calls.push([exe, ...args].join(' ')); if (exe === '/usr/sbin/nvme') { const e = new Error('x'); e.code = 'ENOENT'; throw e; } const id = idCtrl(); id[525] = 1; return { stdout: args[0] === 'id-ctrl' ? id : Buffer.alloc(4096) }; };
  const r = await queryNvme(disk({ path: '/dev/nvme0n1' }), { platform: 'linux', execute, link: async () => '../../nvme0' });
  assert.equal(r.status, 'reported'); assert.ok(calls.includes('/usr/bin/nvme id-ctrl /dev/nvme0 -b')); assert.ok(calls.includes('/usr/bin/nvme get-log /dev/nvme0 --log-id=2 --log-len=512 --rae -b') && !calls.some(c => c.includes('--log-id=129'))); assert.ok(calls.includes('/usr/bin/nvme get-feature /dev/nvme0 --feature-id=6'));
  assert.ok(calls.includes('/usr/bin/nvme get-feature /dev/nvme0 --feature-id=5 --namespace-id=1'));
  assert.ok(calls.every(c => !/sanitize |format /.test(c)));
  assert.equal(r.storageDriver.name, "Linux's NVMe driver"); assert.equal(r.storageDriver.hidesDrive, false);
});

test('identity check ties Identify data to the inventory entry via serial, EUI-64 or NGUID', async () => {
  const { checkIdentity } = await import('../../src/drives/nvme-query.js');
  // Windows Get-Disk reports the EUI-64 as the "serial" for many NVMe drives.
  assert.deepEqual(checkIdentity({ serial: '1111_2222_3333_4444.', reportedUniqueId: 'eui.1111222233334444' }, { serial: 'OTHER000000000000002' }, { eui64: '1111222233334444', nguid: '0'.repeat(32) }), { result: 'match', field: 'eui64' });
  assert.equal(checkIdentity({ serial: '0000_0000_0000_0000_5555_6666_7777_8888.' }, { serial: 'X' }, { eui64: '5555666677778888', nguid: '00000000000000005555666677778888' }).result, 'match');
  assert.equal(checkIdentity({ serial: 'SN123' }, { serial: 'SN123' }, null).result, 'match');
  assert.equal(checkIdentity({ serial: 'OTHER' }, { serial: 'SN123' }, { eui64: '1111' }).result, 'mismatch');
  assert.equal(checkIdentity({}, { serial: 'SN123' }, null).result, 'unknown');
  const p = planErase({ platform: 'win32', osBuild: 26300, device: disk(), identifyController: ctl({ sanicap: 1 }), identity: { result: 'mismatch' } });
  assert.equal(p.recommended, null); assert.ok(p.methods[0].blockers.some(b => /does not match/.test(b)));
});

test('Linux controller comes from sysfs; multipath subsystem links are refused', async () => {
  const { resolveLinuxController } = await import('../../src/drives/nvme-query.js');
  assert.equal(await resolveLinuxController('/dev/nvme0n1', { link: async () => '../../devices/pci0000:00/0000:01:00.0/nvme/nvme3' }), '/dev/nvme3');
  assert.equal(await resolveLinuxController('/dev/nvme0n1', { link: async () => '../../devices/virtual/nvme-subsystem/nvme-subsys0' }), null);
  assert.equal(await resolveLinuxController('/dev/sda', { link: async () => 'nvme0' }), null);
  const p = planErase({ platform: 'linux', device: disk({ path: '/dev/nvme0n1' }), identifyController: ctl({ sanicap: 1 }), identity: { result: 'match' } });
  assert.equal(p.recommended, null); assert.ok(p.methods[0].blockers.some(b => /sysfs/.test(b)));
});

test('/api/nvme requires its header and a fresh snapshot, and returns a dry-run plan', async () => {
  const { createServer } = await import('../../src/server/server.js');
  let now = 1000;
  const dev = disk();
  const server = createServer({ platform: 'win32', now: () => now, discoverDevices: async () => [dev], osInfo: async () => ({ status: 'unavailable' }),
    nvmeQuery: async () => ({ status: 'reported', osBuild: 26300, identifyController: ctl({ sanicap: 1 }), identity: { result: 'match' }, logs: {} }) });
  await listenSafe(server);
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const { snapshotId } = await (await fetch(base + '/api/devices',{headers:{'X-Flash-Eraser-Request':'devices'}})).json();
    const url = `${base}/api/nvme?device=disk-3&snapshot=${snapshotId}`;
    assert.equal((await fetch(url)).status, 403);
    const ok = await (await fetch(url, { headers: { 'X-Flash-Eraser-Request': 'nvme' } })).json();
    assert.equal(ok.nvme.erasePlan.dryRun, true); assert.equal(ok.nvme.erasePlan.recommended, 'sanitize-crypto');
    now += 30 * 60 * 1000 + 1;
    assert.equal((await fetch(url, { headers: { 'X-Flash-Eraser-Request': 'nvme' } })).status, 409);
  } finally { await new Promise(r => server.close(r)); }
});

test('controller family comes from Identify only, with brand VIDs left unidentified', async () => {
  const { identifyControllerFamily, controllerReport, decodeCommandEffectsLog, decodeSupportedLogPages, nandMaker } = await import('../../src/drives/controller-id.js');
  const vendorP = ctl(); // VID 0x1987
  assert.equal(identifyControllerFamily(vendorP).family, 'vendor-p');
  const smi = decodeIdentifyController((() => { const b = idCtrl(); b.writeUInt16LE(0x2646, 0); b.write('2262ROM:', 64, 'latin1'); return b; })());
  assert.equal(identifyControllerFamily(smi).family, 'smi');
  const kingston = decodeIdentifyController((() => { const b = idCtrl(); b.writeUInt16LE(0x2646, 0); return b; })());
  const k = identifyControllerFamily(kingston); assert.equal(k.family, null); assert.match(k.basis, /brand/);
  const ce = Buffer.alloc(4096); ce.writeUInt32LE(1, 0x06 * 4); ce.writeUInt32LE(1 | 2, 0xd2 * 4); ce.writeUInt32LE(1, 1024 + 0x02 * 4);
  const effects = decodeCommandEffectsLog(ce);
  assert.deepEqual(effects.adminSupported, [0x06, 0xd2]); assert.equal(effects.vendorAdmin[0].changesData, true);
  const sl = Buffer.alloc(1024); sl.writeUInt32LE(1, 2 * 4); sl.writeUInt32LE(1, 0xc0 * 4);
  assert.deepEqual(decodeSupportedLogPages(sl).vendor, [0xc0]);
  const r = controllerReport({ identifyController: vendorP, commandEffects: effects });
  assert.equal(r.flashId.status, 'not run'); assert.equal(r.flashId.advertisedByDrive, true); assert.deepEqual(r.vendorAdminOpcodes, ['0xd2']);
  assert.equal(controllerReport({ identifyController: vendorP, commandEffects: decodeCommandEffectsLog(Buffer.alloc(4096)) }).flashId.advertisedByDrive, false);
  assert.equal(nandMaker([0x2c, 0xd3]), 'Micron'); assert.equal(nandMaker([0x00]), null);
});

test('features, power states and vendor logs decode; vendor logs only when listed or opted in', async () => {
  const { decodeFeatures, decodePowerStates } = await import('../../src/drives/nvme-decode.js');
  const { rawFromWindows, vendorLogIds, parseFeatureValue, windowsQueryScript, vendorLogQueries } = await import('../../src/drives/nvme-query.js');
  const f = decodeFeatures({ 6: { dw0: 1 }, 7: { dw0: 0x001f001f }, 4: { dw0: 360 }, 5: { error: 'nope' } });
  assert.equal(f['Volatile Write Cache'].enabled, true); assert.equal(f['Number of Queues'].submissionQueues, 32);
  assert.equal(f['Temperature Threshold'].thresholdC, 87); assert.equal(f['Error Recovery'].error, 'nope');
  const id = idCtrl(); id[263] = 1; id.writeUInt16LE(1150, 2048); id.writeUInt32LE(800, 2052); id[2048 + 32 + 3] = 2;
  const ps = decodePowerStates(id, 2); assert.equal(ps[0].maxWatts, 11.5); assert.equal(ps[1].nonOperational, true);
  assert.deepEqual(vendorLogIds({ vendor: [0xd2] }, false), [0xd2]); assert.deepEqual(vendorLogIds(null, false), []);
  assert.equal(vendorLogIds(null, true).length, 64);
  assert.equal(parseFeatureValue('get-feature:0x06 (Volatile Write Cache), Current value:0x00000001'), 1);
  const raw = rawFromWindows({ sections: { 'feat:6': { data: '', dw0: 1 }, 'vlog:210': { error: 'x' }, 'vlog:210:512': { data: Buffer.alloc(512, 7).toString('base64') }, 'vlog:234': { error: 'bad' }, 'vlog:234:512': { error: 'bad2' } } });
  assert.deepEqual(raw.features[6], { dw0: 1, data: null }); assert.equal(raw.vendorLogs['0xd2'].length, 512); assert.equal(raw.errors['vendorLog 0xea'], 'bad');
  assert.match(windowsQueryScript(1, vendorLogQueries([0xd2])), /'vlog:210',49,50,2,210,0,4096/);
  assert.throws(() => windowsQueryScript(1, [["x'; rm", 49, 50, 2, 1, 0, 1]]), RangeError);
  assert.throws(() => windowsQueryScript(1, [['x', 49, 50, 9, 1, 0, 1]]), RangeError);
});

test('optional logs and features are asked for only when Identify says they are supported', async () => {
  const { optionalSupport } = await import('../../src/drives/nvme-query.js');
  const e18 = idCtrl(); // NVMe 1.4, no sanitize, LPA 0, no HMB
  assert.deepEqual([...optionalSupport(e18)], []);
  const b = idCtrl({ sanicap: 2 }); b.writeUInt32LE(0x00020000, 80); b[261] = 0x02; b[265] = 1; b.writeUInt32LE(16384, 272); b.writeUInt16LE(0x40, 520); b.writeUInt16LE(1, 322);
  assert.deepEqual([...optionalSupport(b)].map(String).sort(), ['commandEffects', 'featureSupport', 'sanitize', 'supportedLogs', '12', '13', '14', '16'].sort());
  assert.deepEqual([...optionalSupport(null)], []);
});

test('route ladder: NVMe secure erase through the Windows driver on a drive without Sanitize, overwrite (Clear) as the any-drive fallback', () => {
  const plain = ctl({ sanicap: 0 });
  const sized = disk({ size: 2000398934016 });
  const ns = { currentFormat: 0, formats: [{ index: 0, metadataBytes: 0 }], protectionInformation: 0 };
  const p = planErase({ platform: 'win32', osBuild: 26300, device: sized, identifyController: { ...plain, cmic: 0 }, identifyNamespace: ns, identity: { result: 'match' }, nvmeDriver: { stack: 'classic', driver: { disk: 'disk', controller: 'stornvme', major: 10, build: 26100, revision: 10248 } } });
  assert.equal(p.recommended, 'win-format-user-data');
  const ow = p.methods.find(m => m.method === 'overwrite');
  assert.equal(ow.available, true); assert.equal(ow.assurance, 'clear'); assert.ok(ow.warnings.some(w => /Clear, not Purge/.test(w)));
  const other = planErase({ platform: 'win32', osBuild: 26300, device: sized, identifyController: { ...ctl({ sanicap: 0x2 }), vendorId: 0x144d } });
  assert.equal(other.recommended, 'sanitize-block');
  // A USB disk: no NVMe route, overwrite still available; system disk: nothing.
  const usb = planErase({ platform: 'win32', osBuild: 26300, device: disk({ size: 1e12, bus: 'USB' }), identifyController: null });
  assert.equal(usb.recommended, 'overwrite');
  assert.equal(planErase({ platform: 'win32', osBuild: 26300, device: disk({ size: 1e12, system: true }), identifyController: plain }).recommended, null);
  // Linux: the Windows-only routes are refused.
  const lin = planErase({ platform: 'linux', device: disk({ path: '/dev/nvme1n1', size: 1e12 }), identifyController: plain, identifyNamespace: { currentFormat: 0 }, identity: { result: 'match' }, linuxControllerPath: '/dev/nvme1' });
  assert.equal(lin.recommended, 'format-user-data');
  assert.match(lin.methods.find(m => m.method === 'win-format-user-data').blockers.join(), /Windows-only/);
});

test('capacity outside every namespace (UNVMCAP) warns on Format, vendor Format and overwrite only', () => {
  const id = { ...ctl({ sanicap: 0x2 }), unallocatedCapacityBytes: '256000000000' };
  const p = planErase({ platform: 'win32', osBuild: 26300, device: disk({ size: 1e12 }), identifyController: id });
  const w = (m) => p.methods.find((x) => x.method === m).warnings.join(' ');
  assert.match(w('overwrite'), /256\.0 GB .*not assigned to any namespace/);
  assert.match(w('format-user-data'), /UNVMCAP/);
  assert.doesNotMatch(w('sanitize-block'), /UNVMCAP/);
  const none = planErase({ platform: 'win32', osBuild: 26300, device: disk({ size: 1e12 }), identifyController: { ...id, unallocatedCapacityBytes: '0' } });
  assert.doesNotMatch(none.methods.find((x) => x.method === 'overwrite').warnings.join(' '), /UNVMCAP/);
});

test('Windows reader: RAE set on log reads, a failed later pass keeps earlier data, vendor logs retry at 512 B only when 4096 is refused, unavailable says why', async () => {
  assert.match(windowsQueryScript(2), /if \(dataType == 2\) W\(buf, head \+ 36, 1\)/);
  const id = idCtrl({ sanicap: 1 }); id[261] |= 0x20; // LPA bit 5: log 00h listed
  const scripts = [];
  const execute = async (_exe, args) => {
    const s = args.at(-1); scripts.push(s);
    if (scripts.length === 1) return { stdout: JSON.stringify({ build: 26300, sections: { identifyController: { data: id.toString('base64') } } }) };
    if (scripts.length === 2) throw new Error('powershell crashed');
    if (/:512'/.test(s)) return { stdout: JSON.stringify({ sections: Object.fromEntries([...s.matchAll(/'(vlog:\d+:512)'/g)].map((m) => [m[1], m[1] === 'vlog:192:512' ? { data: Buffer.alloc(512, 7).toString('base64') } : { error: 'I/O device error' }])) }) };
    return { stdout: JSON.stringify({ sections: Object.fromEntries([...s.matchAll(/'(vlog:\d+)'/g)].map((m) => [m[1], { error: 'I/O device error' }])) }) };
  };
  const r = await queryNvme(disk(), { platform: 'win32', execute, probeVendorLogs: true, tcg: false });
  assert.equal(r.status, 'reported'); assert.match(r.errors['optional logs and features'], /read pass failed: powershell crashed/);
  assert.equal(scripts.length, 4); assert.doesNotMatch(scripts[2], /:512'/); assert.match(scripts[3], /'vlog:192:512',49,50,2,192,0,512/);
  assert.equal(r.rawHex.vendorLogs['0xc0'].length, 1024); assert.equal(r.errors['vendorLog 0xc0'], undefined); assert.match(r.errors['vendorLog 0xc1'], /I\/O device error/);
  const closed = await queryNvme(disk(), { platform: 'win32', execute: async () => ({ stdout: JSON.stringify({ openError: 'Access is denied' }) }), tcg: false });
  assert.equal(closed.status, 'unavailable'); assert.match(closed.reason, /could not open the disk: needs administrator/);
});

test('SATA and SAS drives get their own erase families, decoded from IDENTIFY words 59 and 128', async () => {
  const { decodeAtaErase, busFamily } = await import('../../src/ata/ata.js');
  const w = new Uint16Array(256); w[59] = (1 << 12) | (1 << 13) | (1 << 15); w[128] = 0b101001; w[89] = 3; w[90] = 4; // supported, frozen, enhanced
  const d = decodeAtaErase(w);
  assert.deepEqual(d.sanitize, { supported: true, cryptoScramble: true, overwrite: false, blockErase: true });
  assert.equal(d.security.frozen, true); assert.equal(d.security.enhancedErase, true); assert.equal(d.security.eraseTime.minutes, 6); assert.equal(d.security.enhancedEraseTime.minutes, 8);
  assert.equal(decodeAtaErase(new Uint16Array(10)), null);
  assert.equal(busFamily('SATA'), 'ata'); assert.equal(busFamily('SAS'), 'scsi'); assert.equal(busFamily('NVMe'), 'nvme'); assert.equal(busFamily('USB'), 'other');
  const sata = disk({ bus: 'SATA', size: 1e12 });
  const p = planErase({ platform: 'win32', osBuild: 26300, device: sata, ataErase: d });
  const ids = p.methods.map((m) => m.method);
  assert.ok(!ids.includes('sanitize-crypto') && !ids.includes('format-user-data'), 'no NVMe-only rows on SATA');
  assert.deepEqual(ids.filter((x) => x.startsWith('ata-')), ['ata-sanitize-crypto', 'ata-sanitize-block', 'ata-security-erase-enhanced', 'ata-security-erase', 'ata-sanitize-overwrite']);
  assert.equal(ids.at(-1), 'overwrite'); assert.equal(p.recommended, 'overwrite');
  const enh = p.methods.find((m) => m.method === 'ata-security-erase-enhanced');
  assert.equal(enh.available, false); assert.match(enh.blockers.join(' '), /frozen.*sleep.*route that works is Linux/s); assert.deepEqual([p.ataSecurity.state, p.ataSecurity.actions], ['frozen', ['read-again']]);
  const block = p.methods.find((m) => m.method === 'ata-sanitize-block');
  assert.equal(block.available, true, block.blockers.join()); assert.equal(block.experimental, 'Experimental: not yet proven on a real SATA drive');
  assert.match(p.methods.find((m) => m.method === 'ata-sanitize-crypto').dryRunCommand, /B4h, feature 0011h/);
  assert.match(p.methods.find((m) => m.method === 'ata-sanitize-overwrite').blockers.join(' '), /word 59/);
  const unread = planErase({ platform: 'linux', device: disk({ bus: 'SATA', path: '/dev/sda', size: 1e12 }) });
  assert.match(unread.methods.find((m) => m.method === 'ata-sanitize-block').supportUnknown, /IDENTIFY DEVICE not read/);
  assert.match(unread.methods.find((m) => m.method === 'ata-sanitize-block').dryRunCommand, /hdparm --sanitize-block-erase/);
  const sas = planErase({ platform: 'win32', osBuild: 26300, device: disk({ bus: 'SAS', size: 1e12 }) });
  assert.deepEqual(sas.methods.map((m) => m.method).filter((x) => x.startsWith('scsi-')), ['scsi-sanitize-crypto', 'scsi-sanitize-block', 'scsi-sanitize-overwrite']);
});

// Windows namespace resolution: the disk's own namespace, never NSID 1 by default.
function idNs({ blocks = 0, lbaShift = 12, eui = null } = {}) {
  const b = Buffer.alloc(4096); if (!blocks) return b;
  b.writeBigUInt64LE(BigInt(blocks), 0); b.writeBigUInt64LE(BigInt(blocks), 8); b[128 + 2] = lbaShift;
  if (eui) Buffer.from(eui.padStart(16, '0'), 'hex').copy(b, 120);
  return b;
}
test('pickNamespace: by EUI-64, else by size; ambiguous or none is unresolved; identical answers count as this disk', async () => {
  const { pickNamespace, namespaceQueries } = await import('../../src/drives/nvme-query.js');
  const dev = { serial: 'SN', reportedUniqueId: 'eui.00253858AABBCCDD', size: 1000 * 4096 };
  const ns1 = idNs({ blocks: 500 }), ns2 = idNs({ blocks: 1000 }), ns3 = idNs({ blocks: 1000, eui: '00253858aabbccdd' });
  assert.equal(pickNamespace(dev, [{ nsid: 1, buf: ns1 }, { nsid: 2, buf: ns2 }]).nsid, 2);
  assert.equal(pickNamespace(dev, [{ nsid: 1, buf: ns2 }, { nsid: 3, buf: ns3 }]).nsid, 3, 'identifier beats size');
  const two = pickNamespace({ ...dev, reportedUniqueId: null }, [{ nsid: 1, buf: ns2 }, { nsid: 2, buf: idNs({ blocks: 1000, eui: '01' }) }]);
  assert.equal(two.buf, null); assert.match(two.reason, /need exactly one/);
  const same = pickNamespace({ ...dev, reportedUniqueId: null }, [{ nsid: 1, buf: ns2 }, { nsid: 2, buf: Buffer.from(ns2) }]);
  assert.ok(same.buf); assert.equal(same.nsid, null); assert.match(same.by, /same namespace data/);
  assert.equal(pickNamespace(dev, [{ nsid: 1, buf: idNs() }, { nsid: 2, buf: ns1 }]).buf, null, 'inactive (zero) and wrong-size namespaces never match');
  assert.deepEqual(namespaceQueries(3).map((q) => [q[0], q[5]]), [['identifyNamespace:2', 2], ['identifyNamespace:3', 3]]);
  assert.equal(namespaceQueries(1000).length, 31);
});

test('queryNvme on Windows reads every NSID when NN > 1 and keeps this disk\'s namespace', async () => {
  const calls = [], dev = { path: '\\\\.\\PhysicalDrive3', bus: 'NVMe', serial: 'X', reportedUniqueId: null, size: 2000 * 4096 };
  const base = (nn, blocks) => ({ stdout: JSON.stringify({ build: 26300, sections: { identifyController: { data: idCtrl({ nn, oacs: 0 }).toString('base64') }, identifyNamespace: { data: idNs({ blocks }).toString('base64') } } }) });
  const execute = async (exe, args) => {
    const script = args.at(-1); calls.push(script);
    if (/identifyNamespace:2/.test(script)) return { stdout: JSON.stringify({ sections: { 'identifyNamespace:2': { data: idNs({ blocks: 2000 }).toString('base64') }, 'identifyNamespace:3': { data: idNs().toString('base64') } } }) };
    return base(3, 100);
  };
  const r = await queryNvme(dev, { platform: 'win32', execute, tcg: false });
  assert.equal(r.namespace.id, 2); assert.equal(r.namespace.maxNamespaces, 3); assert.equal(r.identifyNamespace.sizeBlocks, '2000');
  assert.ok(calls.some((s) => /'identifyNamespace:3',50,50,1,0,3,4096/.test(s)));
  const one = await queryNvme(dev, { platform: 'win32', tcg: false, execute: async () => base(1, 7) });
  assert.equal(one.namespace.id, 1); assert.match(one.namespace.by, /one namespace/);
  const none = await queryNvme(dev, { platform: 'win32', tcg: false, execute: async (e, a) => (/identifyNamespace:2/.test(a.at(-1)) ? { stdout: '{"sections":{}}' } : base(2, 100)) });
  assert.equal(none.identifyNamespace ?? null, null); assert.match(none.errors.identifyNamespace, /not resolved/);
});

test('pickNamespace: with more namespaces than probed (NN > 32), a size match alone is not trusted', async () => {
  const { pickNamespace } = await import('../../src/drives/nvme-query.js');
  const dev = { serial: 'SN', reportedUniqueId: null, size: 1000 * 4096 };
  const r = pickNamespace(dev, [{ nsid: 1, buf: idNs({ blocks: 500 }) }, { nsid: 2, buf: idNs({ blocks: 1000 }) }], { complete: false });
  assert.equal(r.buf, null); assert.match(r.reason, /size match alone is not trusted/);
  const byId = pickNamespace({ ...dev, reportedUniqueId: 'eui.00000000000000AB' }, [{ nsid: 1, buf: idNs({ blocks: 1000, eui: 'ab' }) }, { nsid: 2, buf: idNs({ blocks: 1000 }) }], { complete: false });
  assert.equal(byId.nsid, 1, 'an identifier match still counts');
});

test('querySelfTestPoll: one Windows run of Identify + log 06h only; Linux three fixed reads; identity checked; nothing sent', async () => {
  const { querySelfTestPoll, SELF_TEST_POLL_QUERIES } = await import('../../src/drives/nvme-query.js');
  assert.deepEqual(SELF_TEST_POLL_QUERIES.map(q => q[0]), ['identifyController', 'identifyNamespace', 'log:selfTest']);
  const st = Buffer.alloc(564, 0xff); st[0] = 2; st[1] = 25;
  const scripts = [];
  const win = async (exe, args) => { scripts.push(args.at(-1)); return { stdout: JSON.stringify({ build: 26300, sections: { identifyController: { data: idCtrl().toString('base64') }, identifyNamespace: { data: idNs().toString('base64') }, 'log:selfTest': { data: st.toString('base64') } } }) }; };
  const r = await querySelfTestPoll(disk({ serial: 'SN123' }), { platform: 'win32', execute: win });
  assert.equal(scripts.length, 1); assert.match(scripts[0], /@\('log:selfTest',49,50,2,6,0,564\)/); assert.doesNotMatch(scripts[0], /log:smart|feat:|vlog:/);
  assert.equal(r.status, 'reported'); assert.equal(r.identity.result, 'match'); assert.equal(r.log.current, 'extended'); assert.equal(r.log.currentPercent, 25);
  assert.equal((await querySelfTestPoll(disk({ serial: 'OTHER' }), { platform: 'win32', execute: win })).identity.result, 'mismatch');
  const opened = await querySelfTestPoll(disk(), { platform: 'win32', execute: async () => ({ stdout: JSON.stringify({ openError: 'Access is denied' }) }) });
  assert.equal(opened.status, 'unavailable'); assert.match(opened.reason, /could not open/);
  const nolog = await querySelfTestPoll(disk({ serial: 'SN123' }), { platform: 'win32', execute: async () => ({ stdout: JSON.stringify({ sections: { identifyController: { data: idCtrl().toString('base64') }, 'log:selfTest': { error: 'The request is not supported.' } } }) }) });
  assert.equal(nolog.status, 'unavailable'); assert.equal(nolog.identity.result, 'match');
  const calls = [];
  const lin = async (exe, args) => { calls.push([exe, ...args].join(' ')); return { stdout: args[0] === 'id-ctrl' ? idCtrl() : args[0] === 'id-ns' ? idNs() : st }; };
  const l = await querySelfTestPoll(disk({ path: '/dev/nvme0n1', serial: 'SN123' }), { platform: 'linux', execute: lin, link: async () => '../../nvme0' });
  assert.equal(l.status, 'reported'); assert.equal(l.log.current, 'extended');
  assert.deepEqual(calls, ['/usr/sbin/nvme id-ctrl /dev/nvme0 -b', '/usr/sbin/nvme id-ns /dev/nvme0n1 -b', '/usr/sbin/nvme get-log /dev/nvme0 --log-id=6 --log-len=564 --rae -b']);
  assert.equal((await querySelfTestPoll(disk({ bus: 'SATA' }), { platform: 'win32', execute: win })).status, 'unavailable');
});

// The SATA Security Erase rows carry the media-dependent class and the erase time from
// IDENTIFY words 89 (normal) and 90 (enhanced). Fixture words only; no drive is opened.
test('SATA Security Erase rows: class by media (SSD clear; HDD enhanced purge, normal none) and the erase time text', async () => {
  const { decodeAtaErase } = await import('../../src/ata/ata.js');
  const { planErase } = await import('../../src/erase/erase-plan.js');
  const sata = (rotation, w89, w90) => { const w = new Uint16Array(256); w[59] = 0xf000; w[128] = 0b100001; w[217] = rotation; w[89] = w89; w[90] = w90; return decodeAtaErase(w); };
  // An ATA class needs the hidden-area check to have run with zero sectors, so these rows pass a checked zero.
  const clean = { checked: true, sectors: 0, hpa: 0, dcoHidden: 0, bytes: 0 };
  const rows = (ataErase) => Object.fromEntries(planErase({ platform: 'win32', osBuild: 26300, device: disk({ bus: 'SATA', size: 1e12 }), ataErase, hiddenArea: clean }).methods.filter((m) => m.method.startsWith('ata-')).map((m) => [m.method, m]));
  const ssd = rows(sata(0x0001, 0x00ff, 0x8000 | 32767));
  assert.equal(ssd['ata-security-erase-enhanced'].assurance, 'clear'); assert.equal(ssd['ata-security-erase'].assurance, 'clear');
  assert.ok(ssd['ata-security-erase'].warnings.some((w) => /Erase time.*more than 508 minutes/.test(w)), 'short 255 on normal');
  assert.ok(ssd['ata-security-erase-enhanced'].warnings.some((w) => /Erase time.*more than 65,532 minutes/.test(w)), 'extended 32767 on enhanced');
  const hdd = rows(sata(0x0401, 0x0004, 0x0000));
  assert.equal(hdd['ata-security-erase-enhanced'].assurance, 'purge'); assert.equal(hdd['ata-security-erase'].assurance, null);
  // Sanitize rows: SSD overwrite has no class, SSD block purge; HDD overwrite purge, HDD block none.
  assert.equal(ssd['ata-sanitize-overwrite'].assurance, null); assert.equal(ssd['ata-sanitize-block'].assurance, 'purge');
  assert.equal(hdd['ata-sanitize-overwrite'].assurance, 'purge'); assert.equal(hdd['ata-sanitize-block'].assurance, null);
  assert.equal(hdd['ata-sanitize-crypto'].assurance, 'purge');
  assert.ok(hdd['ata-security-erase'].warnings.some((w) => /Erase time.*about 8 minutes/.test(w)));
  assert.ok(hdd['ata-security-erase-enhanced'].warnings.some((w) => /Erase time.*not reported/.test(w)), '0 is not reported');
  const unknown = rows(sata(0x0000, 0x0002, 0x0002));
  assert.equal(unknown['ata-security-erase-enhanced'].assurance, null); assert.equal(unknown['ata-security-erase'].assurance, null);
  const unread = rows(null);
  assert.equal(unread['ata-security-erase'].assurance, null);
  assert.ok(unread['ata-security-erase'].warnings.some((w) => /Erase time.*not read/.test(w)));
});

// On the planner rows: the ATA overwrite Clear class needs a checked, zero hidden area;
// hidden sectors warn on every ATA route; a Sanitize row with a class says the run's own completed-bit change is needed.
test('planner, ATA hidden area and Sanitize Purge text: Clear withheld unless checked and zero; hidden sectors warn on every ATA row', async () => {
  const { decodeAtaErase } = await import('../../src/ata/ata.js');
  const { planErase } = await import('../../src/erase/erase-plan.js');
  const w = new Uint16Array(256); w[59] = 0xf000; w[217] = 0x0001;
  const ataErase = decodeAtaErase(w);
  const plan = (hiddenArea) => planErase({ platform: 'win32', osBuild: 26300, device: disk({ bus: 'SATA', size: 1e12 }), ataErase, hiddenArea });
  const row = (p, id) => p.methods.find((m) => m.method === id);
  const unchecked = plan(undefined);
  assert.equal(row(unchecked, 'overwrite').assurance, null); assert.equal(row(unchecked, 'overwrite').hiddenArea.checked, false);
  assert.ok(row(unchecked, 'overwrite').warnings.some((x) => /Hidden-area check not run/.test(x)));
  assert.equal(row(plan({ checked: true, sectors: 0, hpa: 0, dcoHidden: 0, bytes: 0 }), 'overwrite').assurance, 'clear');
  const hidden = plan({ checked: true, sectors: 8, hpa: 8, dcoHidden: 0, bytes: 4096 });
  assert.equal(row(hidden, 'overwrite').assurance, null);
  const ataRows = hidden.methods.filter((m) => m.method.startsWith('ata-') || m.method === 'overwrite');
  assert.ok(ataRows.length >= 6);
  for (const m of ataRows) assert.ok(m.warnings.some((x) => /^8 sectors \(0\.0 GB\) are hidden from the operating system/.test(x)), m.method);
  // Unchecked hides the ATA classes, so the Purge text (keyed on a class) is absent there and present once checked zero.
  assert.equal(row(unchecked, 'ata-sanitize-block').assurance, null, 'unchecked: no class');
  assert.equal(row(unchecked, 'ata-sanitize-block').hiddenArea.checked, false, 'the hidden row is attached');
  const clean = plan({ checked: true, sectors: 0, hpa: 0, dcoHidden: 0, bytes: 0 });
  assert.ok(row(clean, 'ata-sanitize-block').warnings.some((x) => /completed-without-error bit go from 0 to 1/.test(x)));
  assert.equal(row(clean, 'ata-sanitize-overwrite').assurance, null);
  assert.ok(!row(unchecked, 'ata-sanitize-overwrite').warnings.some((x) => /completed-without-error/.test(x)), 'no class, no Purge text');
});

test('feature 11h is asked for only when CTRATT bit 1 is set: an unsupported request adds to the drive error log', () => {
  const id = Buffer.alloc(4096); assert.equal(optionalSupport(id).has(0x11), false);
  id.writeUInt32LE(1, 96); assert.equal(optionalSupport(id).has(0x11), false);
  id.writeUInt32LE(2, 96); assert.equal(optionalSupport(id).has(0x11), true);
});
test('sanitize progress: percent only while running, only from the same drive, null on any failure', async () => {
  const reply = ({ serial = 'SER1', sstat = 2, sprog = 32768, logLen = 512 } = {}) => {
    const id = Buffer.alloc(4096); id.write(serial.padEnd(20), 4, 'latin1'); const log = Buffer.alloc(logLen); if (logLen >= 4) { log.writeUInt16LE(sprog, 0); log.writeUInt16LE(sstat, 2); }
    return async (_exe, args) => { assert.match(args.at(-1), /log:sanitize/); assert.doesNotMatch(args.at(-1), /log:smart|feat:/); return { stdout: JSON.stringify({ build: 1, access: 'read', sections: { identifyController: { data: id.toString('base64') }, 'log:sanitize': { data: log.toString('base64') } } }) }; };
  };
  assert.deepEqual(await querySanitizeProgress(1, 'SER1', { execute: reply() }), { running: true, percent: 50 });
  assert.deepEqual(await querySanitizeProgress(1, 'SER1', { execute: reply({ sstat: 257, sprog: 65535 }) }), { running: false, percent: null });
  assert.equal(await querySanitizeProgress(1, 'OTHER', { execute: reply() }), null);
  assert.equal(await querySanitizeProgress(1, '', { execute: reply({ serial: '' }) }), null);
  assert.equal(await querySanitizeProgress(1, 'SER1', { execute: async () => { throw new Error('x'); } }), null);
});
