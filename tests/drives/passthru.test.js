import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyProtocolResult, PROTOCOL_FORM_PS, PROTOCOL_LAYOUT, PASSTHRU_CSHARP, STORAGE_PROTOCOL_COMMAND_SIZE, COMMAND_OFFSET, windowsScript, sendAdmin } from '../../src/drives/passthru.js';
import { runPowerShell } from '../kits/ps-fixture.js';

// Rows: ioctlOk, win32Error, returnStatus -> form. Narrow rule: only a completed
// Request with ReturnStatus 3 or FFh is a rejection; 317/0, 2, 5, 8 and the rest are not known.
const ROWS = [
  [true, 0, 1, 'success'],
  [true, 0, 3, 'rejected'], [true, 0, 0xff, 'rejected'],
  [true, 0, 0, 'transport'], [true, 0, 2, 'transport'], [true, 0, 4, 'transport'], [true, 0, 5, 'transport'],
  [true, 0, 6, 'transport'], [true, 0, 7, 'transport'], [true, 0, 8, 'transport'], [true, 0, 9, 'transport'],
  [false, 317, 0, 'transport'], [false, 317, 2, 'transport'], [false, 317, 3, 'transport'], [false, 121, 0, 'transport'],
  [false, 1117, 1, 'transport'], [false, 2, 0, 'transport'], [false, 1167, 0, 'transport'], [false, 0, 0xffffffff, 'transport'],
];

test('STORAGE_PROTOCOL_COMMAND layout (winioctl.h, SDK 10.0.26100): Length 84, command 80, error info 144, data 208', () => {
  assert.equal(STORAGE_PROTOCOL_COMMAND_SIZE, 84); assert.equal(COMMAND_OFFSET, 80);
  assert.equal(PROTOCOL_LAYOUT.errorInfoOffset, COMMAND_OFFSET + 64); assert.equal(PROTOCOL_LAYOUT.errorInfoOffset % 8, 0);
  assert.equal(PROTOCOL_LAYOUT.dataOffset, PROTOCOL_LAYOUT.errorInfoOffset + PROTOCOL_LAYOUT.errorInfoLength);
  assert.match(PASSTHRU_CSHARP, /Status = BitConverter\.ToUInt32\(buf, 16\); ErrorCode = BitConverter\.ToUInt32\(buf, 20\); Dw0 = BitConverter\.ToUInt32\(buf, 64\)/);
  assert.match(PASSTHRU_CSHARP, /ErrorInfo = BitConverter\.ToString\(buf, head \+ cmd, err\)/);
});

test('Send never throws on the IOCTL result; statics reset first; Issued set just before DeviceIoControl', () => {
  const body = PASSTHRU_CSHARP.slice(PASSTHRU_CSHARP.indexOf('public static byte[] Send'));
  const reset = body.indexOf('Status = 0xFFFFFFFFu; Dw0 = 0;'), open = body.indexOf('Open(disk)'), issued = body.indexOf('Issued = true'), ioctl = body.indexOf('DeviceIoControl(h, 0x2DD3C0');
  assert.ok(reset >= 0 && reset < open && open < issued && issued < ioctl, 'reset, open, Issued, IOCTL in that order');
  assert.equal((body.slice(ioctl).match(/throw /g) ?? []).length, 0, 'nothing after the IOCTL throws');
  assert.match(body, /Win32Error = ok \? 0 : Marshal\.GetLastWin32Error\(\); IoctlOk = ok;/);
});

test('classifyProtocolResult: success, rejected (3, FFh only) and transport for everything else', () => {
  for (const [ioctlOk, win32Error, returnStatus, form] of ROWS) assert.equal(classifyProtocolResult({ ioctlOk, win32Error, returnStatus }).form, form, JSON.stringify({ ioctlOk, win32Error, returnStatus }));
  assert.equal(classifyProtocolResult({}).form, 'transport');
  assert.equal(classifyProtocolResult({ ioctlOk: true, returnStatus: '1' }).form, 'transport', 'a non-integer status is not success');
  assert.match(classifyProtocolResult({ ioctlOk: false, win32Error: 317, returnStatus: 0 }).text, /Win32 error 317/);
  assert.match(classifyProtocolResult({ ioctlOk: true, returnStatus: 3 }).text, /invalid request/);
});

test('PowerShell Get-ProtocolForm gives the same form as the JS classifier for every row', { skip: process.platform !== 'win32' }, () => {
  const rows = ROWS.map(([ok, , rs]) => `Get-ProtocolForm $${ok} ${rs}`).join('\n');
  const out = runPowerShell(`${PROTOCOL_FORM_PS}\n${rows}`).trim().split(/\r?\n/);
  assert.deepEqual(out, ROWS.map((r) => r[3]));
});

test('the pass-through C# compiles; the status sentinel is FFFFFFFFh before any send (no device opened)', { skip: process.platform !== 'win32' }, () => {
  const out = runPowerShell(`Add-Type -TypeDefinition @'\n${PASSTHRU_CSHARP}\n'@\n'{0} {1} {2}' -f [FlashEraserPassthru]::Status, [FlashEraserPassthru]::Issued, [FlashEraserPassthru]::IoctlOk`).trim();
  assert.equal(out, '4294967295 False False');
});

test('windowsScript reads IoctlOk and Win32Error instead of catching; data only when the IOCTL succeeded', () => {
  const s = windowsScript(3, { name: 'x', opcode: 0x14, nsid: 0, cdw10: 1, cdw11: 0, cdw12: 0, cdw13: 0, cdw14: 0, cdw15: 0, direction: 'none', dataLength: 0 });
  assert.match(s, /if \(\[FlashEraserPassthru\]::IoctlOk\) \{ \$o\.data = /);
  assert.match(s, /New-Object ComponentModel\.Win32Exception \(\[int\]\[FlashEraserPassthru\]::Win32Error\)/);
  assert.match(s, /\$o\.ioctlOk = \[FlashEraserPassthru\]::IoctlOk/);
});

test('sendAdmin: a failed IOCTL is never success even with ReturnStatus 1; error text kept', async () => {
  const send = (j) => sendAdmin({ platform: 'win32', diskNumber: 1 }, { name: 'nvme.self-test.short', opcode: 0x14, nsid: 0xffffffff, cdw10: 1, direction: 'none', dataLength: 0 }, { dryRun: false, execute: async () => ({ stdout: JSON.stringify(j) }) });
  const failed = await send({ ioctlOk: false, win32Error: 1117, error: 'The request could not be performed because of an I/O device error.', returnStatus: 1 });
  assert.equal(failed.ok, false); assert.match(failed.error, /I\/O device error/);
  const ok = await send({ ioctlOk: true, win32Error: 0, returnStatus: 1, dw0: 0 });
  assert.equal(ok.ok, true); assert.equal(ok.error, null);
  const refused = await send({ ioctlOk: true, returnStatus: 3 });
  assert.equal(refused.ok, false); assert.match(refused.error, /invalid request/);
});
