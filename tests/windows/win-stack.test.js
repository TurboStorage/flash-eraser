import test from 'node:test';
import assert from 'node:assert/strict';
import { stackOf, readNvmeStack, NVME_DRIVER_PS } from '../../src/windows/win-stack.js';
import { windowsEraseScript, defaultRoute, NATIVE_STACK_GATE_PS } from '../../src/windows/win-erase.js';
import { windowsFormatScript } from '../../src/windows/win-format.js';
import { main } from '../../tools/erase-win.mjs';
import { runPowerShell } from '../kits/ps-fixture.js';

const skip = process.platform !== 'win32';
const IDS = { diskSerial: '0000_0000_0000_0001.', identifySerial: 'DRIVETEST00000000001' };

test('stack from the driver services: classic, native, vendor driver, not read', () => {
  assert.equal(stackOf({ disk: 'disk', controller: 'stornvme' }), 'classic');
  assert.equal(stackOf({ disk: 'NvmeDisk', controller: 'stornvme' }), 'native');
  assert.equal(stackOf({ disk: 'disk', controller: 'iaStorVD' }), 'other');
  for (const d of [null, {}, { disk: 'disk' }, { controller: 'stornvme' }]) assert.equal(stackOf(d), null);
});

test('default route: REINITIALIZE_MEDIA only on the native stack; overwrite stays WinPE only', () => {
  for (const m of ['sanitize-block', 'sanitize-crypto']) {
    assert.equal(defaultRoute(m, 'native'), 'reinitialize');
    for (const s of ['classic', 'other', null, undefined]) assert.equal(defaultRoute(m, s), 'scsi');
  }
  assert.equal(defaultRoute('sanitize-overwrite', 'native'), 'nvme');
});

test('reading the stack never throws; an unread stack is null', async () => {
  const ok = await readNvmeStack(3, { execute: async (_e, a) => { assert.match(a.at(-1), /Get-NvmeDriver 3/); return { stdout: '{"disk":"nvmedisk","controller":"stornvme"}' }; } });
  assert.equal(ok.stack, 'native');
  const bad = await readNvmeStack(3, { execute: async () => { throw new Error('no'); } }); assert.equal(bad.stack, null); assert.equal(bad.error, 'no');
  await assert.rejects(readNvmeStack(-1), /disk number/);
});

test('scripts: the SCSI route checks the stack before the lock and any write; the reinitialize route has no such check; Format needs the classic stack', () => {
  const s = windowsEraseScript(3, 'sanitize-block', { ...IDS, route: 'scsi' });
  const gate = s.indexOf("disk -eq 'nvmedisk'"); assert.ok(gate > s.indexOf('refusing: system or boot disk'));
  assert.ok(gate < s.indexOf('[FlashEraserPrep]::LockAll([string[]]') && gate < s.indexOf('[FlashEraserVerify]::Write(3'));
  assert.ok(!windowsEraseScript(3, 'sanitize-block', { ...IDS, route: 'reinitialize' }).includes('nvmedisk'));
  const f = windowsFormatScript(3, 'win-format-user-data', IDS); assert.equal(f.split('function Get-NvmeDriver').length, 2); assert.match(f, /\$o\.driver\.disk -ne 'disk'/);
});

test('the gate line refuses the native driver and passes the classic one', { skip }, () => {
  const go = (disk) => runPowerShell(`$o = [ordered]@{ driver = [ordered]@{ disk = '${disk}' } }\ntry {\n${NATIVE_STACK_GATE_PS}\n'passed' } catch { $_.Exception.Message }`).trim();
  assert.equal(go('disk'), 'passed'); assert.match(go('nvmedisk'), /use --route reinitialize/);
});

test('the driver read works in Windows PowerShell and refuses a disk that does not exist', { skip }, () => {
  const out = runPowerShell(`$ErrorActionPreference='Stop'\n${NVME_DRIVER_PS}\ntry { Get-NvmeDriver 4096 | ConvertTo-Json -Compress } catch { $_.Exception.Message }`).trim();
  assert.match(out, /no PnP device ID/);
});

test('erase-win CLI: the native stack switches the default route, blocks an explicit scsi route, and leaves an explicit choice alone', async () => {
  const device = { path: '\\\\.\\PhysicalDrive3', model: 'Test Drive', serial: IDS.diskSerial, size: 512e9, bus: 'NVMe', system: false, boot: false, volumes: [] };
  const id = { vendorId: 1, model: 'Test Drive', serial: IDS.identifySerial, firmware: 'F', namespaces: 1, cmic: 0, oacs: { formatNvm: true }, fna: {}, sanicap: { blockErase: true, cryptoErase: true } };
  const go = async (stack, args = []) => {
    const calls = [];
    const r = await main(['--disk', '3', ...args], { platform: 'win32', out: () => {}, deps: { discover: async () => [device], stack: async () => ({ stack }),
      query: async () => ({ status: 'reported', osBuild: 26300, identity: { result: 'match' }, identifyController: id, logs: {} }), run: async (...a) => { calls.push(a); return {}; } } });
    return { r, route: calls[0]?.[3].route };
  };
  assert.equal((await go('native')).route, 'reinitialize'); assert.equal((await go('classic')).route, 'scsi'); assert.equal((await go(null)).route, 'scsi');
  const x = await go('native', ['--route', 'scsi']); assert.equal(x.route, undefined); assert.match(x.r.refused.join(), /native NVMe driver/);
  assert.equal((await go('classic', ['--route', 'reinitialize'])).route, 'reinitialize');
});
