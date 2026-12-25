import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CONFIRM_WORD, confirmError, sameDrive, driveIdentity, identifySerialOf, shownSerial, namedDrive, requireNamed } from '../../src/erase/erase-confirm.js';

const shown = { model: 'Drive A', serial: '0025_38B9', identifySerial: 'S1', uniqueId: 'eui.1', size: 1000, path: '/dev/sda' };

test('only the exact word confirms: case-sensitive, not trimmed, a string', () => {
  assert.equal(confirmError(CONFIRM_WORD), null);
  for (const bad of ['erase', ' ERASE', 'ERASE ', '', null, undefined, true, ['ERASE'], 'Drive A S1']) assert.match(confirmError(bad), /Not confirmed/);
});

test('the same drive passes; padding and letter case of a serial do not matter', () => {
  assert.equal(sameDrive(shown, { ...shown }), null);
  assert.equal(sameDrive(shown, { ...shown, identifySerial: ' s1  ' }), null);
});

test('a changed, empty, missing or unread serial refuses, whatever else matches', () => {
  for (const key of ['serial', 'identifySerial', 'uniqueId']) {
    assert.match(sameDrive(shown, { ...shown, [key]: 'OTHER' }), /different drive/);
    for (const gone of [null, undefined, '', '   ', 7]) assert.match(sameDrive(shown, { ...shown, [key]: gone }), /reports no/);
  }
});

test('an identifier is skipped only when the caller says it cannot read it, and never the last one', () => {
  const inventory = { ...shown, identifySerial: null };
  assert.equal(sameDrive(shown, inventory, { notRead: ['identifySerial'] }), null);
  assert.match(sameDrive(shown, { ...inventory, serial: 'OTHER' }, { notRead: ['identifySerial'] }), /different drive/);
  assert.match(sameDrive({ identifySerial: 'S1' }, inventory, { notRead: ['identifySerial'] }), /No serial or unique ID to compare/);
});

test('model, size and path refuse when they changed', () => {
  assert.match(sameDrive(shown, { ...shown, model: 'Drive B' }), /model Drive B/);
  assert.match(sameDrive(shown, { ...shown, size: 999 }), /size changed/);
  assert.match(sameDrive(shown, { ...shown, size: null }), /size changed/);
  assert.match(sameDrive(shown, { ...shown, path: '/dev/sdb' }), /moved/);
});

test('the listed serial is never compared with the one the drive answers with', () => {
  assert.equal(sameDrive({ serial: '0025_38B9' }, { serial: '0025_38B9', identifySerial: 'S1' }), null);
  assert.match(sameDrive({ serial: 'S1' }, { serial: '0025_38B9', identifySerial: 'S1' }), /different drive/);
});

test('nothing to compare refuses: no serial shown, nothing shown, nothing read', () => {
  for (const e of [null, undefined, 'S1', {}, { model: 'Drive A', size: 1000 }, { anySerial: ' ' }]) assert.ok(sameDrive(e, shown));
  for (const r of [null, undefined, {}, { model: 'Drive A' }]) assert.ok(sameDrive(shown, r));
  assert.equal(sameDrive({ uniqueId: 'eui.1' }, { uniqueId: 'eui.1', serial: null }), null, 'a drive without a serial goes by its unique ID');
});

test('identities from the inventory and the drive queries', () => {
  const d = { model: 'Drive A', serial: 'L', reportedUniqueId: 'eui.1', size: 1000, path: '/dev/sda' };
  assert.deepEqual(driveIdentity(d), { model: 'Drive A', serial: 'L', uniqueId: 'eui.1', size: 1000, path: '/dev/sda', identifySerial: null });
  assert.equal(driveIdentity(d, 'S1').identifySerial, 'S1');
  assert.equal(identifySerialOf({ identifyController: { serial: 'S1  ' } }), 'S1');
  assert.equal(identifySerialOf({ sections: { identify: { identify: { strings: { serial: { text: ' A1 ' } } } } } }), 'A1');
  assert.equal(identifySerialOf({ scsi: { identifySerial: ' S9 ' } }), 'S9');
  for (const none of [{}, null, { identifyController: { serial: '    ' } }]) assert.equal(identifySerialOf(none), null);
  assert.equal(shownSerial(shown), 'S1');
  assert.equal(shownSerial({}), null);
});

test('command line: the word and a serial of this drive, nothing less', () => {
  for (const serial of ['S1', 's1', '0025_38B9', 'eui.1']) assert.doesNotThrow(() => requireNamed({ confirm: 'ERASE', serial }, shown));
  assert.throws(() => namedDrive({ confirm: 'Drive A S1', serial: 'S1' }), /--confirm ERASE/);
  assert.throws(() => namedDrive({ confirm: 'ERASE' }), /--serial/);
  assert.throws(() => requireNamed({ confirm: 'ERASE', serial: 'S2' }, shown), /not this drive/);
  assert.throws(() => requireNamed({ confirm: 'ERASE', serial: 'S1' }, {}), /not this drive/);
});
