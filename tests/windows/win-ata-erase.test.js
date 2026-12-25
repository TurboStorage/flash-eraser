import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ATA_SEND_CSHARP, allowedRows, ATA_IOCTL, ATA_TIMEOUT_MAX_SEC } from '../../src/windows/win-ata-erase.js';
import { runPowerShell } from '../kits/ps-fixture.js';

const skip = process.platform !== 'win32' ? 'Windows only' : false;
const PS32 = 'C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe';

// The sender's table comes from the named definitions only (ata-erase-commands.js, ata-sanitize-status.js and the
// three reads the executors use). Forbidden keys are checked by value.
test('the allowed table holds only the write definitions, the status read, IDENTIFY and SMART; no freeze, SET MAX or DCO key', () => {
  const keys = allowedRows().map((r) => `${r[0].toString(16)}/${r[1].toString(16)}`);
  for (const forbidden of ['b4/20', 'b4/40', 'f5/0', 'f9/0', '37/0', '78/1', '78/2', 'b1/c0', 'b1/c1', 'b1/c3', 'b4/13', 'b4/10']) assert.equal(keys.includes(forbidden), false, forbidden);
  assert.ok(allowedRows().some((r) => r[0] === 0xb4 && r[1] === 0x0000), 'status read present');
  assert.ok(allowedRows().some((r) => r[0] === 0xf3), 'PREPARE present');
  assert.equal(allowedRows().find((r) => r[0] === 0xb4 && r[1] === 0x0014)[2], 1, 'overwrite count is 1');
});

test('the IOCTL code and the timeout bound are the SDK values (0x4D02C; 108000 s)', () => {
  assert.equal(ATA_IOCTL, 0x4d02c);
  assert.equal(ATA_TIMEOUT_MAX_SEC, 108000);
  assert.ok(ATA_SEND_CSHARP.includes(`DeviceIoControl(hh, ${ATA_IOCTL},`), 'the sender calls the IOCTL code above');
});

test('the definition is checked again right before DeviceIoControl, and before the handle is opened', () => {
  const exec = ATA_SEND_CSHARP.slice(ATA_SEND_CSHARP.indexOf('static void Exec('), ATA_SEND_CSHARP.indexOf('static SafeFileHandle Open'));
  const ioctl = exec.indexOf('DeviceIoControl(hh');
  assert.ok(exec.lastIndexOf('Allow(cmd, feat, count, lba, l48, dir, len)', ioctl) >= 0, 'checked before the call');
  const send = ATA_SEND_CSHARP.slice(ATA_SEND_CSHARP.indexOf('public static void Send('), ATA_SEND_CSHARP.indexOf('ERASE PREPARE and ERASE UNIT'));
  assert.ok(send.indexOf('Allow(') < send.indexOf('Open(disk)'), 'refusal before the handle is opened');
  assert.ok(send.indexOf('timeoutSec') < send.indexOf('Open(disk)'), 'timeout checked before the handle is opened');
});

test('Issued is set just before DeviceIoControl and nothing after the call throws', () => {
  const exec = ATA_SEND_CSHARP.slice(ATA_SEND_CSHARP.indexOf('static void Exec('), ATA_SEND_CSHARP.indexOf('static SafeFileHandle Open'));
  const issued = exec.indexOf('Issued = true;'), ioctl = exec.indexOf('DeviceIoControl(hh');
  assert.ok(issued > 0 && issued < ioctl && exec.slice(issued, ioctl).split('\n').length <= 4);
  assert.equal((exec.slice(ioctl).match(/throw /g) ?? []).length, 0);
});

test('the x64 compile reports size 48, data buffer 24, Previous 32, Current 40 (ATA_PASS_THROUGH_EX, 64-bit)', { skip }, () => {
  const out = runPowerShell(`Add-Type -TypeDefinition @'\n${ATA_SEND_CSHARP}\n'@\n'{0} {1} {2} {3}' -f [FlashEraserAta]::StructSize(), [FlashEraserAta]::OffsetOfDataBuffer(), [FlashEraserAta]::OffsetOfPrevious(), [FlashEraserAta]::OffsetOfCurrent()`).trim();
  assert.equal(out, '48 24 32 40');
});

test('the x86 compile reports size 40, data buffer 20, Previous 24, Current 32', { skip: skip || (existsSync(PS32) ? false : 'no 32-bit Windows PowerShell on this PC') }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'fe-ata32-'));
  try {
    const file = join(dir, 'layout32.ps1');
    writeFileSync(file, '\uFEFF' + `Add-Type -TypeDefinition @'\n${ATA_SEND_CSHARP}\n'@\n'{0} {1} {2} {3}' -f [FlashEraserAta]::StructSize(), [FlashEraserAta]::OffsetOfDataBuffer(), [FlashEraserAta]::OffsetOfPrevious(), [FlashEraserAta]::OffsetOfCurrent()`, 'utf8');
    const out = execFileSync(PS32, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', file], { encoding: 'utf8', env: { ...process.env, TEMP: dir, TMP: dir } }).trim();
    assert.equal(out, '40 20 24 32');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a key outside the table is refused and nothing is issued (disk 9999 is never opened)', { skip }, () => {
  const out = runPowerShell(`Add-Type -TypeDefinition @'\n${ATA_SEND_CSHARP}\n'@
[FlashEraserAta]::Send(9999, 0xf5, 0, 0, 0, $false, 0, $null, 0, 10)
'{0} {1} {2}' -f [FlashEraserAta]::Refused, [FlashEraserAta]::Issued, [FlashEraserAta]::RefusedReason`).trim();
  assert.equal(out, 'True False refused: not a named ATA definition');
});

test('a wrong overwrite count and a timeout over the Windows bound are both refused before the handle is opened', { skip }, () => {
  const out = runPowerShell(`Add-Type -TypeDefinition @'\n${ATA_SEND_CSHARP}\n'@
[FlashEraserAta]::Send(9999, 0xb4, 0x0014, 0, 0x4f5700000000, $true, 0, $null, 0, 10)
$a = [FlashEraserAta]::RefusedReason
[FlashEraserAta]::Send(9999, 0xf3, 0, 0, 0, $false, 0, $null, 0, 108001)
$b = [FlashEraserAta]::RefusedReason
"$a|$b"`).trim();
  assert.equal(out, 'refused: not a named ATA definition|refused: timeout out of range');
});

// The two checks below are pure functions, so no handle is opened by either test.
test('a data-out command without its full block is refused before anything is opened', { skip }, () => {
  const out = runPowerShell(`Add-Type -TypeDefinition @'\n${ATA_SEND_CSHARP}\n'@
$r = @([FlashEraserAta]::BlockProblem(2, $null, 512), [FlashEraserAta]::BlockProblem(2, (New-Object byte[] 511), 512), [FlashEraserAta]::BlockProblem(2, (New-Object byte[] 512), 512), [FlashEraserAta]::BlockProblem(0, $null, 0))
($r | ForEach-Object { if ($_) { 'refused' } else { 'ok' } }) -join ' '`).trim();
  assert.equal(out, 'refused refused ok ok');
  const send = ATA_SEND_CSHARP.slice(ATA_SEND_CSHARP.indexOf('public static void Send('), ATA_SEND_CSHARP.indexOf('ERASE PREPARE and ERASE UNIT'));
  assert.ok(send.indexOf('BlockProblem(') > 0 && send.indexOf('BlockProblem(') < send.indexOf('Open(disk)'));
  const pair = ATA_SEND_CSHARP.slice(ATA_SEND_CSHARP.indexOf('public static bool PrepareThenUnit('));
  assert.ok(pair.indexOf('BlockProblem(') > 0 && pair.indexOf('BlockProblem(') < pair.indexOf('Exec(h, 0xF3'), 'the block is checked before PREPARE');
});

test('a short return is not a readable return', { skip }, () => {
  const out = runPowerShell(`Add-Type -TypeDefinition @'\n${ATA_SEND_CSHARP}\n'@
$r = @([FlashEraserAta]::ReturnWhole(576, 48, 1, 512, 512), [FlashEraserAta]::ReturnWhole(575, 48, 1, 512, 512), [FlashEraserAta]::ReturnWhole(576, 48, 1, 512, 0), [FlashEraserAta]::ReturnWhole(48, 48, 0, 0, 0), [FlashEraserAta]::ReturnWhole(47, 48, 2, 512, 512))
$r -join ' '`).trim();
  assert.equal(out, 'True False False True False');
});

test('the statics of an earlier PREPARE and UNIT are cleared before the next command', () => {
  assert.match(ATA_SEND_CSHARP, /static void ResetPair\(\)[^}]*PrepIssued = false[^}]*UnitSent = false/);
  const pair = ATA_SEND_CSHARP.slice(ATA_SEND_CSHARP.indexOf('public static bool PrepareThenUnit('));
  assert.ok(pair.indexOf('ResetPair()') > 0 && pair.indexOf('ResetPair()') < pair.indexOf('return false'));
});
