import test from 'node:test';
import assert from 'node:assert/strict';
import { validateFormat } from '../../src/drives/format-options.js';
import { validatePrepare, prepareScript } from '../../src/drives/drive-tools.js';

// A lookup like TABLES[table] also finds Object.prototype members, so 'constructor' or
// 'toString' passed as a valid table and Windows prepare ran Clear-Disk before Initialize-Disk failed.
const PROTO = ['constructor', 'toString', '__proto__', 'hasOwnProperty', 'valueOf'];

test('validateFormat rejects prototype keys and non-strings as table and file system', () => {
  for (const os of ['win32', 'linux']) {
    for (const k of PROTO) {
      assert.throws(() => validateFormat(os, { table: k }), RangeError, `${os} table ${k}`);
      assert.throws(() => validateFormat(os, { fs: k }), RangeError, `${os} fs ${k}`);
    }
    // An array coerces to its string ('none', 'GPT') in a property lookup; it must not pass.
    assert.throws(() => validateFormat(os, { table: ['GPT'] }), RangeError);
    assert.throws(() => validateFormat(os, { fs: [os === 'linux' ? 'ext4' : 'NTFS'] }), RangeError);
  }
  assert.throws(() => validateFormat('win32', { table: ['none'] }), RangeError, 'no superfloppy on Windows through an array');
  assert.equal(validateFormat('linux', { table: 'none', fs: 'f2fs' }).table, 'none');
  assert.equal(validateFormat('win32', { table: 'MBR', fs: 'NTFS' }).table, 'MBR');
});

test('Windows prepare refuses prototype styles before any script exists (Clear-Disk never reached)', () => {
  for (const k of PROTO) {
    assert.throws(() => validatePrepare({ style: k }), RangeError, `style ${k}`);
    assert.throws(() => validatePrepare({ table: k }), RangeError, `table ${k}`);
    assert.throws(() => prepareScript(1, 'S1', { style: k }), RangeError, `script style ${k}`);
    assert.throws(() => prepareScript(1, 'S1', { fs: k }), RangeError, `script fs ${k}`);
  }
  assert.throws(() => prepareScript(1, 'S1', { style: ['MBR'] }), RangeError);
  // JSON bodies can carry an own "__proto__" key.
  assert.throws(() => validatePrepare(JSON.parse('{"style":"__proto__"}')), RangeError);
  assert.equal(validatePrepare({ style: 'MBR' }).style, 'MBR');
  assert.match(prepareScript(1, 'S1', { style: 'GPT', fs: 'NTFS' }), /-PartitionStyle GPT /);
});
