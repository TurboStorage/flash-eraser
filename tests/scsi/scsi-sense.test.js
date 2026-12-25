// Sense decoding in both formats, the sanitize state and what a reply says became of a command.
import test from 'node:test';
import assert from 'node:assert/strict';
import { STATUS, decodeSense, readOutcome, sanitizeState, sendOutcome } from '../../src/scsi/scsi-sense.js';
import { LOST, NOT_SENT, senseBytes } from '../../simulator/scsi-sim.js';

const good = (data = null) => ({ issued: true, ok: true, status: 0, sense: null, data });
const check = (sense) => ({ issued: true, ok: true, status: STATUS.check, sense, data: null });
const FORMATS = ['fixed', 'descriptor'];

test('both formats give key, code, deferred and progress', () => {
  for (const format of FORMATS) {
    const s = decodeSense(senseBytes(format, 2, 4, 0x1b, { progress: 0x8000 }));
    assert.deepEqual([s.key, s.asc, s.ascq, s.progress, s.deferred, s.format], [2, 4, 0x1b, 0x8000, false, format]);
    assert.equal(decodeSense(senseBytes(format, 3, 0x31, 3, { deferred: true })).deferred, true);
  }
});

test('descriptor progress from the other-progress descriptor', () => {
  const b = Buffer.from([0x72, 2, 4, 0x1b, 0, 0, 0, 8, 0x0a, 6, 2, 4, 0x1b, 0, 0x40, 0x00]);
  assert.equal(decodeSense(b).progress, 0x4000);
});

test('short, truncated and unknown data are not read', () => {
  const fixed = senseBytes('fixed', 2, 4, 0x1b, { progress: 1 });
  for (let n = 0; n < 14; n++) assert.equal(decodeSense(fixed.subarray(0, n)), null, `fixed ${n}`);
  assert.equal(decodeSense(fixed.subarray(0, 14)).progress, null);
  const short = Buffer.from(fixed); short[7] = 5;
  assert.equal(decodeSense(short), null, 'code outside the additional length');
  const desc = senseBytes('descriptor', 2, 4, 0x1b, { progress: 1 });
  for (let n = 0; n < 8; n++) assert.equal(decodeSense(desc.subarray(0, n)), null, `descriptor ${n}`);
  for (let n = 8; n < 16; n++) assert.equal(decodeSense(desc.subarray(0, n)).progress, null, `descriptor ${n}`);
  for (const b of [Buffer.alloc(18), Buffer.alloc(18, 0xff), Buffer.from([0x7f, 0, 0, 0]), null, undefined, 'x']) assert.equal(decodeSense(b), null);
});

test('the sanitize state from REQUEST SENSE and TEST UNIT READY', () => {
  for (const f of FORMATS) {
    const at = (key, asc, ascq, extra) => good(senseBytes(f, key, asc, ascq, extra));
    const state = (requestSense, testUnitReady = good()) => sanitizeState({ requestSense, testUnitReady }).state;
    assert.equal(state(at(0, 0, 0)), 'idle');
    assert.equal(state(at(0, 0x5e, 0)), 'idle', 'low power');
    assert.equal(state(at(2, 4, 0x1b)), 'running');
    assert.equal(state(at(0, 4, 0x1b)), 'running');
    assert.equal(state(at(0, 0, 0), check(senseBytes(f, 2, 4, 0x1b))), 'running');
    assert.equal(state(at(3, 0x31, 3)), 'failed');
    assert.equal(state(at(0, 0, 0), check(senseBytes(f, 3, 0x31, 3))), 'failed');
    assert.equal(state(at(6, 0x29, 0)), 'attention');
    assert.equal(state(at(0, 0, 0), LOST), 'unknown', 'idle needs both answers');
    assert.equal(state(at(0, 0, 0), check(senseBytes(f, 2, 4, 0))), 'unknown');
    assert.equal(state(at(2, 4, 0)), 'unknown');
    assert.equal(state(at(0, 4, 4)), 'unknown', 'a format in progress is not idle');
    assert.equal(state(at(3, 0x31, 3, { deferred: true })), 'unknown');
    assert.equal(state(good(Buffer.alloc(3))), 'unknown');
    assert.equal(state(good()), 'unknown');
    assert.equal(state(LOST), 'unknown');
    assert.equal(state(check(senseBytes(f, 0, 0, 0))), 'unknown');
    assert.equal(sanitizeState({ requestSense: at(2, 4, 0x1b, { progress: 0x4000 }), testUnitReady: good() }).progress, 0x4000);
  }
  assert.equal(sanitizeState().state, 'unknown');
});

test('what became of a command', () => {
  assert.equal(sendOutcome(good()), 'sent');
  assert.equal(sendOutcome(NOT_SENT), 'not-sent');
  assert.equal(sendOutcome(LOST), 'unknown');
  assert.equal(sendOutcome(null), 'unknown');
  for (const status of [STATUS.busy, STATUS.conflict, STATUS.full]) assert.equal(sendOutcome({ issued: true, ok: true, status }), 'refused');
  for (const status of [STATUS.aborted, 0x04, null]) assert.equal(sendOutcome({ issued: true, ok: true, status }), 'unknown');
  for (const f of FORMATS) {
    const c = (...a) => sendOutcome(check(senseBytes(f, ...a)));
    assert.equal(c(5, 0x24, 0), 'refused');
    assert.equal(c(5, 0x20, 0), 'refused');
    assert.equal(c(6, 0x29, 0), 'refused');
    assert.equal(c(7, 0x27, 0), 'refused');
    assert.equal(c(1, 0, 0), 'sent');
    assert.equal(c(2, 4, 0x1b), 'running');
    for (const [key, asc] of [[2, 4], [3, 0x31], [4, 0x44], [0x0b, 0x4b], [0, 0]]) assert.equal(c(key, asc, 0), 'unknown');
    assert.equal(c(5, 0x24, 0, { deferred: true }), 'unknown');
  }
  assert.equal(sendOutcome(check(null)), 'unknown');
});

test('a block read: data, no data after a sanitize, or an error', () => {
  assert.equal(readOutcome(good(Buffer.alloc(512))), 'data');
  assert.equal(readOutcome(good()), 'error');
  assert.equal(readOutcome(LOST), 'error');
  assert.equal(readOutcome(check(senseBytes('fixed', 3, 0x11, 0x15))), 'no-data');
  const guard = check(senseBytes('descriptor', 0x0b, 0x10, 1));
  assert.equal(readOutcome(guard, { protection: true }), 'no-data');
  assert.equal(readOutcome(guard), 'error');
  assert.equal(readOutcome(check(senseBytes('fixed', 3, 0x11, 0))), 'error', 'an unrecovered read error is not an erased block');
  for (const [key, asc] of [[2, 4], [3, 0x31], [4, 0x11], [5, 0x21]]) assert.equal(readOutcome(check(senseBytes('fixed', key, asc, 0))), 'error');
});
