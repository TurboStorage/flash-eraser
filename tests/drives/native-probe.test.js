import test from 'node:test';
import assert from 'node:assert/strict';
import { ALLOWED_SUBCOMMANDS, NATIVE_SCHEMA_VERSION, diskNumberFromPath, parseEnvelope, runNativeProbe, queryDiskPerf, nativeProbePath } from '../../src/drives/native-probe.js';
import { queryOsInfo } from '../../src/server/os-info.js';
import { controllerModelFromPci } from '../../src/drives/controller-id.js';
import { queryWindowsTemp } from '../../src/drives/health.js';
import { annotateVirtualMounts } from '../../src/drives/devices.js';
import { assessOperationReadiness } from '../../src/erase/safety.js';
import { queryNvme, querySelfTestPoll } from '../../src/drives/nvme-query.js';
import { findUsbBridge, queryBridgeRaw } from '../../src/drives/bridges.js';
import { queryTrim } from '../../src/drives/trim.js';
import { runHolders } from '../../src/drives/drive-tools.js';
import { runWindowsPrep } from '../../src/windows/win-prep.js';
import { buildScanDirectArgs, runLinuxScanDirect } from '../../src/linux/linux-scan.js';
import { startMonitor } from '../../src/drives/monitor.js';
import { renderReport } from '../../src/drives/report.js';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

test('native-probe adapter enforces finite subcommands, schemaVersion=1, and FLASH_ERASER_NO_NATIVE=1 fallback', async () => {
  assert.ok(ALLOWED_SUBCOMMANDS.includes('links'));
  assert.ok(ALLOWED_SUBCOMMANDS.includes('handles'));
  await assert.rejects(runNativeProbe('arbitrary-ioctl', []), RangeError);
  assert.equal(diskNumberFromPath('\\\\.\\PhysicalDrive4'), 4);
  assert.equal(diskNumberFromPath('\\\\.\\PhysicalDrive9999'), null);
  assert.equal(diskNumberFromPath('/dev/nvme0n1'), null);

  let executed = false;
  const disabled = await runNativeProbe('links', [], {
    platform: 'win32',
    env: { FLASH_ERASER_NO_NATIVE: '1' },
    exists: () => true,
    execute: async () => { executed = true; return { stdout: '{}' }; },
  });
  assert.deepEqual(disabled, { used: false, reason: 'disabled-by-env' });
  assert.equal(executed, false);

  const missing = await runNativeProbe('links', [], { platform: 'win32', env: {}, exists: () => false });
  assert.deepEqual(missing, { used: false, reason: 'binary-missing' });

  assert.throws(() => parseEnvelope('{"schemaVersion":99,"ok":true}'), /invalid native-probe envelope/);
  assert.equal(parseEnvelope('{"schemaVersion":1,"ok":true,"data":{"x":1}}').schemaVersion, NATIVE_SCHEMA_VERSION);
});

test('schema parity: os-info links -> controller-specs, and JS fallback when disabled', async () => {
  const nativeProbe = async (sub, args) => {
    assert.equal(sub, 'links');
    assert.deepEqual(args, ['--disk', '0']);
    return {
      used: true,
      ok: true,
      data: {
        disks: {
          0: {
            diskNumber: 0,
            controllerInstance: 'PCI\\VEN_1987&DEV_5026&SUBSYS_50261987&REV_00\\4&11111111&0&000A',
            name: 'Standard NVM Express Controller',
            location: 'PCI bus 2, device 0, function 0',
            pci: { vendorId: '0x1987', deviceId: '0x5026', subsystem: '0x50261987', revision: '0x00' },
            usb: null,
            link: { currentSpeed: '32 GT/s (Gen5)', currentWidth: 4, maxSpeed: '32 GT/s (Gen5)', maxWidth: 4, summary: 'PCIe 5.0 x4' },
            driver: { service: 'stornvme', description: 'Standard NVM Express Controller', version: '10.0.26100.1', provider: 'Microsoft' },
            protocol: 'NVMe (stornvme)',
          },
        },
      },
    };
  };
  const info = await queryOsInfo({ path: '\\\\.\\PhysicalDrive0' }, { platform: 'win32', nativeProbe });
  assert.equal(info.status, 'reported');
  assert.equal(info.controller.link.currentSpeed, '32 GT/s (Gen5)');
  assert.equal(controllerModelFromPci(info.controller.pci).model, 'Vendor-P E26');

  // Fallback to PowerShell execute when nativeProbe reports disabled/missing
  let psCalled = false;
  const fallback = await queryOsInfo({ path: '\\\\.\\PhysicalDrive0' }, {
    platform: 'win32',
    nativeProbe: async () => ({ used: false, reason: 'disabled-by-env' }),
    execute: async () => {
      psCalled = true;
      return { stdout: JSON.stringify({ controllerInstance: 'PCI\\VEN_1987&DEV_5018&REV_01\\x', controller: { PciDevice_CurrentLinkSpeed: 4, PciDevice_CurrentLinkWidth: 4, Device_Service: 'stornvme' } }) };
    },
  });
  assert.equal(psCalled, true);
  assert.equal(fallback.controller.link.currentSpeed, '16 GT/s (Gen4)');
});

test('schema parity: temp, virtual mounts + safety blocking', async () => {
  const t = await queryWindowsTemp('\\\\.\\PhysicalDrive2', {
    platform: 'win32',
    nativeProbe: async () => ({
      used: true,
      ok: true,
      data: { diskNumber: 2, temperatureCelsius: 39, warningCelsius: 70, criticalCelsius: 80, sensors: [{ index: 0, celsius: 39, overThreshold: false, underThreshold: false }] },
    }),
  });
  assert.equal(t.status, 'reported');
  assert.equal(t.temperatureCelsius, 39);
  assert.equal(t.warningCelsius, 70);

  const devices = [
    { id: 'disk-1', path: '\\\\.\\PhysicalDrive1', bus: 'NVMe', volumes: [{ mountpoints: ['C:\\'] }] },
    { id: 'disk-9', path: '\\\\.\\PhysicalDrive9', bus: 'File Backed Virtual', volumes: [{ mountpoints: ['M:\\'] }] },
  ];
  const annotated = annotateVirtualMounts(devices, [
    { letter: 'C:', virtual: false, kind: 'physical', detail: '' },
    { letter: 'M:', virtual: true, kind: 'ramdisk', detail: 'RAM Disk (ImDisk)' },
  ]);
  assert.equal(annotated[0].virtualMounts, undefined);
  assert.equal(annotated[1].virtualMounts[0].kind, 'ramdisk');

  const identity = { model: 'RAM', serial: 'S1', stableId: 'U1', size: 4096 };
  const target = {
    ...identity,
    scope: 'device',
    system: false,
    boot: false,
    mounted: false,
    inUse: false,
    readOnly: false,
    shared: false,
    pagingActive: false,
    firmwareBusy: false,
    unaddressableRanges: false,
    scopeUncertain: false,
    virtualMounts: annotated[1].virtualMounts,
    capabilities: { overwrite: { state: 'supported-accessible', scope: 'device', source: 'fixture', observedAt: 1000 } },
  };
  const readiness = assessOperationReadiness(
    { schemaVersion: 1, identity, scope: 'device', method: 'overwrite', confirmation: 'S1 device overwrite' },
    { observedAt: 1000, devices: [target] },
    { now: 1000 },
  );
  assert.ok(readiness.reasons.includes('virtual-mount-blocked'));
});

test('schema parity: nvme-query (full & poll), usb-bridge, and trim', async () => {
  const idCtrl = Buffer.alloc(4096);
  idCtrl.writeUInt16LE(0x1987, 0);
  idCtrl.write('SERIAL12345'.padEnd(20), 4, 'latin1');
  idCtrl.write('Test NVMe SSD '.padEnd(40), 24, 'latin1');
  idCtrl.write('FW1.0'.padEnd(8), 64, 'latin1');
  idCtrl.writeUInt32LE(1, 516); // NN = 1
  const idNs = Buffer.alloc(4096);
  idNs.writeBigUInt64LE(1000n, 0);
  idNs.writeUInt8(12, 128 + 2); // 4096-byte LBA
  const smart = Buffer.alloc(512);
  smart.writeUInt16LE(315, 1); // 41.9 C
  const selfTest = Buffer.alloc(564);
  selfTest.fill(0x0f);
  selfTest[0] = 0;

  const nvmeRes = await queryNvme(
    { path: '\\\\.\\PhysicalDrive0', bus: 'NVMe', serial: 'SERIAL12345', size: 1000 * 4096 },
    {
      platform: 'win32',
      tcg: false,
      nativeProbe: async (sub, args) => {
        assert.equal(sub, 'nvme-query');
        assert.deepEqual(args, ['--disk', '0', '--mode', 'full']);
        return {
          used: true,
          ok: true,
          data: {
            build: 26300,
            access: 'query-only',
            sections: {
              identifyController: { data: idCtrl.toString('base64'), dw0: 0 },
              identifyNamespace: { data: idNs.toString('base64'), dw0: 0 },
              'log:smart': { data: smart.toString('base64'), dw0: 0 },
              'log:selfTest': { data: selfTest.toString('base64'), dw0: 0 },
            },
          },
        };
      },
    },
  );
  assert.equal(nvmeRes.status, 'reported');
  assert.equal(nvmeRes.identifyController.serial, 'SERIAL12345');
  assert.equal(nvmeRes.logs.smart.temperature.celsius, 42);
  assert.equal(nvmeRes.identity.result, 'match');

  const pollRes = await querySelfTestPoll(
    { path: '\\\\.\\PhysicalDrive0', bus: 'NVMe', serial: 'SERIAL12345' },
    {
      platform: 'win32',
      nativeProbe: async () => ({
        used: true,
        ok: true,
        data: {
          sections: {
            identifyController: { data: idCtrl.toString('base64'), dw0: 0 },
            identifyNamespace: { data: idNs.toString('base64'), dw0: 0 },
            'log:selfTest': { data: selfTest.toString('base64'), dw0: 0 },
          },
        },
      }),
    },
  );
  assert.equal(pollRes.status, 'reported');
  assert.equal(pollRes.identity.result, 'match');

  const bridge = await findUsbBridge(
    { path: '\\\\.\\PhysicalDrive6' },
    {
      platform: 'win32',
      nativeProbe: async () => ({
        used: true,
        ok: true,
        data: { disks: { 6: { usb: { usbId: '0bda:9210', driver: 'USBSTOR' } } } },
      }),
    },
  );
  assert.equal(bridge.protocol, 'realtek');
  assert.equal(bridge.name, 'Realtek RTL9210');

  const rawBridge = await queryBridgeRaw(
    { path: '\\\\.\\PhysicalDrive6' },
    bridge,
    {
      platform: 'win32',
      nativeProbe: async (sub, args) => {
        assert.equal(sub, 'usb-bridge');
        assert.deepEqual(args, ['--disk', '6', '--protocol', 'realtek']);
        return {
          used: true,
          ok: true,
          data: { sections: { identifyController: { data: idCtrl.toString('base64') } } },
        };
      },
    },
  );
  assert.equal(rawBridge.identifyController.length, 4096);
  assert.deepEqual(rawBridge.logs, {}); // bridges send no log reads (no RAE through E4h/E6h)

  // Trim: native-probe removes C# Add-Type from PowerShell script
  const trimRes = await queryTrim(
    { path: '\\\\.\\PhysicalDrive0' },
    {
      platform: 'win32',
      identifyController: { oncs: 4 },
      identifyNamespace: { deallocatedReads: 'zeroes' },
      nativeProbe: async (sub, args) => {
        assert.equal(sub, 'nvme-query');
        assert.deepEqual(args, ['--disk', '0', '--mode', 'trim']);
        return { used: true, ok: true, data: { trimEnabled: true } };
      },
      execute: async (_exe, args) => {
        assert.doesNotMatch(args[3], /Add-Type/);
        return {
          stdout: JSON.stringify({
            fsutil: 'NTFS DisableDeleteNotify = 0',
            volumes: [{ letter: 'C', fs: 'NTFS' }],
            events: [{ id: 258, time: '2026-12-01T00:00:00Z', message: 'completed retrim on (C:)' }],
          }),
        };
      },
    },
  );
  assert.equal(trimRes.state, 'active-working');
  assert.equal(trimRes.trimEnabled, true);
});

test('drive-tools runHolders and win-prep FSCTL_LOCK_VOLUME refusal enrichment', async () => {
  const holders = await runHolders(2, {
    nativeProbe: async (sub, args) => {
      assert.equal(sub, 'handles');
      assert.deepEqual(args, ['--disk', '2']);
      return {
        used: true,
        ok: true,
        data: {
          targetPrefixes: ['\\Device\\HarddiskVolume8'],
          holders: [{ pid: 4321, processName: 'node', path: '\\Device\\HarddiskVolume8\\work\\open.bin', dosPath: 'D:\\work\\open.bin', accessMask: 0x12019f }],
          skippedBlacklisted: 0,
          limited: false,
        },
      };
    },
  });
  assert.equal(holders.ok, true);
  assert.equal(holders.holders[0].name, 'node');
  assert.match(holders.holders[0].reason, /D:\\work\\open\.bin/);

  // Fallback to PowerShell holdersScript when nativeProbe is disabled
  let psHolders = false;
  const fb = await runHolders(2, {
    nativeProbe: async () => ({ used: false, reason: 'disabled-by-env' }),
    execute: async () => { psHolders = true; return { stdout: JSON.stringify({ ok: true, disk: 2, volumes: [], holders: [], limited: false }) }; },
  });
  assert.equal(psHolders, true);
  assert.equal(fb.ok, true);

  // win-prep refusal enrichment
  const prepRefused = await runWindowsPrep(2, 'check', 'SER123', {
    dryRun: false,
    execute: async () => ({ stdout: JSON.stringify({ ok: false, refused: '\\\\?\\Volume{abc}: lock refused (in use): Access is denied.', error: 'lock failed' }) }),
    nativeProbe: async () => ({
      used: true,
      ok: true,
      data: {
        holders: [{ pid: 999, processName: 'explorer', path: '\\Device\\HarddiskVolume8\\folder', dosPath: 'D:\\folder', accessMask: 0x100001 }],
      },
    }),
  });
  assert.equal(prepRefused.ok, false);
  assert.equal(prepRefused.holders.length, 1);
  assert.match(prepRefused.refused, /explorer \(999\): D:\\folder/);
});

test('native-probe handles (Windows) identifies an open temp file PID and path without hanging', { skip: process.platform !== 'win32' ? 'Windows only' : !existsSync(nativeProbePath()) ? 'dist/native-probe.exe not built (cargo build --release in native-probe/)' : false }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-handles-'));
  const file = path.join(dir, 'held-by-test.txt');
  const driveLetter = path.parse(file).root.slice(0, 2); // e.g. "C:"
  // The holder opens the file, prints "ready", and keeps it open until this test closes its stdin. No fixed
  // sleep and no fixed hold time: under a loaded parallel run a 250 ms wait or an 8 s hold made the probe miss
  // the handle (or the handle close first). The probe's own timeout is the only clock.
  const child = spawn(process.execPath, ['-e', 'const fs=require("fs"); const fd=fs.openSync(process.argv[1],"w+"); process.stdout.write("ready\\n"); process.stdin.resume(); process.stdin.on("end", () => { fs.closeSync(fd); process.exit(0); });', file], { stdio: ['pipe', 'pipe', 'ignore'] });
  const exited = new Promise((r) => child.once('exit', r));
  try {
    await new Promise((resolve, reject) => {
      let seen = '';
      const timer = setTimeout(() => reject(new Error('holder did not report ready within 20 s')), 20000);
      child.stdout.on('data', (d) => { seen += d; if (seen.includes('ready')) { clearTimeout(timer); resolve(); } });
      child.once('exit', (code) => { clearTimeout(timer); reject(new Error(`holder exited (${code}) before it was ready`)); });
    });
    const res = await runNativeProbe('handles', ['--volume', driveLetter], { timeoutMs: 20000 });
    assert.equal(res.used, true, `native-probe not used: ${res.reason}`);
    assert.equal(res.ok, true, res.error);
    const hit = res.data.holders.find((h) => h.pid === child.pid && String(h.dosPath || h.path).toLowerCase().includes('held-by-test.txt'));
    assert.ok(hit, `expected handle for pid ${child.pid} on ${file}, got ${res.data.holders.length} holders`);
  } finally {
    child.stdin.end();
    await Promise.race([exited, new Promise((r) => setTimeout(r, 5000))]);
    try { child.kill(); } catch { }
    rmSync(dir, { recursive: true, force: true });
  }
});

test('linux-scan scan-direct JSONL aggregation and monitor-tick SMART 02h parity', async () => {
  const args = buildScanDirectArgs('/dev/nvme0n1', { chunkMiB: 4, threads: 4, expect: 'seed', seed: 42n, reread: true, useIoUring: true });
  assert.ok(args.includes('--io-uring'));
  assert.ok(args.includes('--expect'));
  assert.ok(args.includes('seed'));
  assert.ok(args.includes('42'));

  const stdout = new PassThrough();
  const child = Object.assign(new EventEmitter(), { stdout, stderr: new PassThrough(), kill() {} });
  const p = runLinuxScanDirect(child, { device: true, path: '/dev/nvme0n1', size: 8 * 1024 * 1024, sector: 512 }, { chunkMiB: 4, regionGiB: 1, cells: 8 });
  const h1 = '11'.repeat(32);
  const h2 = '22'.repeat(32);
  stdout.write(JSON.stringify({ kind: 'chunk', offset: 0, len: 4 * 1024 * 1024, latencyUs: 2000, error: null, contentClass: 'zeros', zeroBlocks: 1024, ffBlocks: 0, dataBlocks: 0, mismatchBlocks: 0, mismatchOffsets: [], badSectors: [], reread1Us: null, reread2Us: null, sha256: h1 }) + '\n');
  stdout.write(JSON.stringify({ kind: 'chunk', offset: 4 * 1024 * 1024, len: 4 * 1024 * 1024, latencyUs: 200000, error: null, contentClass: 'data', zeroBlocks: 0, ffBlocks: 0, dataBlocks: 1024, mismatchBlocks: 0, mismatchOffsets: [], badSectors: [], reread1Us: 160000, reread2Us: 170000, sha256: h2 }) + '\n');
  stdout.write(JSON.stringify({ schemaVersion: 1, ok: true, data: { directIo: true, engine: 'io_uring', stopped: false, stopReason: null } }) + '\n');
  child.emit('close', 0);
  const scanRes = await p;
  assert.equal(scanRes.ok, true);
  assert.equal(scanRes.directIo, true);
  assert.equal(scanRes.engine, 'io_uring');
  assert.equal(scanRes.ZeroBlocks, 1024);
  assert.equal(scanRes.DataBlocks, 1024);
  assert.equal(scanRes.PersistentSlow, 1);
  assert.equal(scanRes.RegionHashes.length, 1);
  assert.ok(scanRes.Sha256);

  // Monitor-tick Linux SMART 02h parity (TMT1/TMT2 + thresholds)
  let tick = 0;
  const events = [];
  const mon = startMonitor({ path: '/dev/nvme0n1' }, {
    platform: 'linux',
    intervalMs: 500,
    onEvent: (e) => events.push(e),
    nativeProbe: async (sub, argv) => {
      assert.equal(sub, 'monitor-tick');
      assert.ok(argv.includes('--device'));
      tick++;
      return {
        used: true,
        ok: true,
        data: {
          t: tick * 1000,
          temperatureC: 63.5,
          sensors: [{ sensor: 1, celsius: 60.0 }],
          warningTempMinutes: 5,
          criticalTempMinutes: 0,
          throttle1Transitions: 2,
          throttle2Transitions: 0,
          throttle1Seconds: 18,
          throttle2Seconds: 0,
          warningC: 75,
          criticalC: 85,
          readBytes: tick * 1000000,
          writeBytes: tick * 2000000,
          tempSource: 'NVMe SMART 02h (NVME_IOCTL_ADMIN_CMD)',
          speedSource: '/sys/block/nvme0n1/stat',
        },
      };
    },
  });
  await new Promise((r) => setTimeout(r, 650));
  mon.stop();
  assert.equal(events[0].kind, 'start');
  assert.equal(events[0].warningC, 75);
  const samples = events.filter((e) => e.kind === 'sample');
  assert.ok(samples.length >= 2);
  assert.equal(samples[0].throttle1Transitions, 2);
  assert.equal(samples[0].throttle1Seconds, 18);
  assert.equal(samples[1].writeBps, 2000000);
});

test('disk-perf quiet check and report rendering', async () => {
  const perf = await queryDiskPerf('\\\\.\\PhysicalDrive0', {
    platform: 'win32',
    nativeProbe: async (sub, args) => {
      assert.equal(sub, 'disk-perf');
      assert.deepEqual(args, ['--disk', '0']);
      return {
        used: true,
        ok: true,
        data: { quiet: true, sampleMs: 100, deltaReadBytes: 0, deltaWriteBytes: 0, deltaReadOps: 0, deltaWriteOps: 0, queueDepth: 0, ioScheduler: null, writeCachePolicy: null, source: 'Windows IOCTL_DISK_PERFORMANCE' },
      };
    },
  });
  assert.equal(perf.status, 'reported');
  assert.equal(perf.quiet, true);

  const html = renderReport([{
    host: 'h',
    platform: 'linux',
    collectedAt: 't',
    device: { path: '/dev/nvme0n1', model: 'M', serial: 'S' },
    nvme: { identifyController: null, logs: {}, errors: {}, features: {}, powerStates: [] },
    os: {},
    perf: { ...perf, ioScheduler: 'none', writeCachePolicy: 'write back' },
  }]);
  assert.match(html, /Host I\/O context/);
  assert.match(html, /Quiet/);
  assert.match(html, /scheduler: none/);
});
