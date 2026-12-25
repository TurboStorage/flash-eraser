import test from 'node:test';
import assert from 'node:assert/strict';
import { runPowerShell } from '../kits/ps-fixture.js';
import { ATA_METHODS, ataSecurityState, ataSupport, decodeAtaIdentify, WINDOWS_METHOD_NOTES, WINDOWS_FROZEN_NOTE } from '../../src/ata/ata.js';
import { AtaSim } from '../../simulator/ata-sim.js';
import { eraseMutexPs } from '../../src/windows/win-erase-mutex.js';
import { ataHelperScript, SYSTEM_REFUSALS } from '../../src/windows/win-ata-io.js';
import { scsiHelperScript } from '../../src/windows/win-scsi-io.js';

const frozen = (security = {}) => decodeAtaIdentify(new AtaSim({ sectors: 8192, security: { frozen: true, ...security } }).identify());

test('one note per method: Security Erase and crypto scramble are documented as Windows PE only', () => {
  assert.deepEqual(Object.keys(WINDOWS_METHOD_NOTES).sort(), ATA_METHODS.map((m) => m.id).sort());
  for (const id of ['ata-security-erase', 'ata-security-erase-enhanced', 'ata-sanitize-crypto']) assert.match(WINDOWS_METHOD_NOTES[id], /only in Windows PE.*Linux/);
  for (const id of ['ata-sanitize-block', 'ata-sanitize-overwrite']) assert.match(WINDOWS_METHOD_NOTES[id], /do not say/);
});

test('a frozen drive: the Windows text names Linux and offers only Read again; the default is as before', () => {
  const win = ataSecurityState(frozen(), { platform: 'win32' });
  assert.deepEqual([win.state, win.actions], ['frozen', ['read-again']]);
  assert.ok(win.text.includes(WINDOWS_FROZEN_NOTE));
  for (const state of [ataSecurityState(frozen()), ataSecurityState(frozen(), { platform: 'linux' })]) {
    assert.match(state.text, /sleep/);
    assert.deepEqual(state.actions, ['unfreeze', 'read-again']);
  }
  assert.ok(ataSupport(ATA_METHODS.find((m) => m.key === 'normal'), frozen(), { platform: 'win32' }).reason.includes('Linux'));
});

// The mutex code alone, against a listed disk, so that the name it opens can be read.
const nameFor = (disk) => runPowerShell(`function Get-Disk { param($Number) [pscustomobject]@{ SerialNumber = '${disk.serial}'; UniqueId = '${disk.uniqueId}' } }
${eraseMutexPs(4000)}
'Global\\FlashEraserErase-' + $hex
$mutex.ReleaseMutex()`).trim();

test('the mutex is named from what Windows lists for the disk, the serial else the unique ID', { skip: process.platform !== 'win32' }, () => {
  const name = nameFor({ serial: 'ABC123X', uniqueId: 'U1' });
  assert.match(name, /^Global\\FlashEraserErase-[0-9a-f]{64}$/);
  assert.equal(nameFor({ serial: ' abc 12-3.x', uniqueId: 'U2' }), name);
  assert.equal(nameFor({ serial: '', uniqueId: 'abc123x' }), name);
});

test('both helpers take that mutex, whatever serial their caller expects', () => {
  const code = eraseMutexPs(4000);
  for (const serial of ['LISTED1', 'disk-4000', 'THE-DRIVES-OWN']) {
    for (const script of [ataHelperScript({ disk: 4000, serial, folder: 'C:\\none' }), scsiHelperScript({ disk: 4000, serial, change: true })]) assert.ok(script.includes(code), serial);
  }
});

test('the system refusals hold no timeout, device error or lost device', () => {
  for (const code of [21, 121, 1117, 1167]) assert.equal(SYSTEM_REFUSALS.includes(code), false);
});
