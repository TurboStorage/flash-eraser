// The helper's C# exactly as shipped, with the real imports, compiles in Windows PowerShell. Nothing is opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ataHelperScript } from '../../src/windows/win-ata-io.js';
import { runPowerShell } from '../kits/ps-fixture.js';

const skip = process.platform === 'win32' ? false : 'needs Windows PowerShell';

test('the shipped helper types compile, and the SCSI pass-through structure has the 64-bit size', { skip }, () => {
  const script = ataHelperScript({ disk: 4000, serial: 'S1', folder: 'C:\\none' });
  const types = script.slice(0, script.indexOf('function Say('));
  const out = runPowerShell(`${types}\n'{0} {1} {2}' -f [FlashEraserAta]::StructSize(), [Runtime.InteropServices.Marshal]::SizeOf([type][FlashEraserAta+SPT]), ('FlashEraserAtaDisk' -as [type]).Name`).trim();
  assert.equal(out, '48 56 FlashEraserAtaDisk');
});
