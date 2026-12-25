import test from 'node:test';
import assert from 'node:assert/strict';
import { UID, uint, bytes, startSessionPayload, revertPayload, getMsidPayload, getActiveRemovalPayload, frame, unframe, decodeTokens, methodResult, parseSyncSession, parseMsid, parseActiveRemoval } from '../../src/tcg/tcg-session.js';

const hex = (b) => b.toString('hex').toUpperCase();
const PSID = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ012345'; // 32 ASCII characters, like a label PSID

test('atoms match sedutil: tiny, 81/82/84 integers, short and medium byte strings, empty string', () => {
  assert.equal(hex(uint(1)), '01'); assert.equal(hex(uint(105)), '8169'); assert.equal(hex(uint(0x1234)), '821234'); assert.equal(hex(uint(0x12345678)), '8412345678');
  assert.equal(hex(bytes(Buffer.from('0000020500000001', 'hex'))), 'A80000020500000001');
  assert.equal(hex(bytes(Buffer.alloc(32, 0x41))).slice(0, 4), 'D020');
  assert.equal(hex(bytes(Buffer.alloc(0))), 'A100');
});

test('PSID StartSession payload is byte-identical to sedutil (88 bytes)', () => {
  const p = startSessionPayload({ authority: UID.PSID, challenge: Buffer.from(PSID, 'ascii') });
  const want = 'F8' + 'A800000000000000FF' + 'A8000000000000FF02' + 'F0' + '8169' + 'A80000020500000001' + '01'
    + 'F200D020' + Buffer.from(PSID, 'ascii').toString('hex').toUpperCase() + 'F3' + 'F203A8000000090001FF01F3' + 'F1' + 'F9F0000000F1';
  assert.equal(hex(p), want); assert.equal(p.length, 0x58);
  const f = frame(p, { comId: 0x07fe });
  assert.equal(f.length, 512); assert.equal(f.readUInt16BE(4), 0x07fe);
  assert.equal(f.readUInt32BE(16), 0x7c); assert.equal(f.readUInt32BE(40), 0x64); assert.equal(f.readUInt32BE(52), 0x58);
  assert.equal(f.readUInt32BE(20), 0); assert.equal(f.readUInt32BE(24), 0);
  assert.equal(hex(startSessionPayload()), 'F8A800000000000000FFA8000000000000FF02F08169A8000002050000000101F1F9F0000000F1', 'unauthenticated StartSession has no named parameters');
});

test('Revert and Get MSID payloads match sedutil; framing pads to 4 and to 512', () => {
  assert.equal(hex(revertPayload()), 'F8A80000020500000001A80000000600000202F0F1F9F0000000F1');
  const f = frame(revertPayload(), { comId: 0x1000, tsn: 7, hsn: 105 });
  assert.equal(f.readUInt32BE(52), 0x1b); assert.equal(f.readUInt32BE(40), 0x28); assert.equal(f.readUInt32BE(16), 0x40);
  assert.equal(f.readUInt32BE(20), 7); assert.equal(f.readUInt32BE(24), 105); assert.equal(f[56 + 27], 0);
  assert.equal(hex(getMsidPayload()), 'F8A80000000B00008402A80000000600000016F0F0F20303F3F20403F3F1F1F9F0000000F1');
});

const reply = (payload, { tsn = 0, hsn = 0 } = {}) => frame(payload, { comId: 0x07fe, tsn, hsn });

test('decoding: SyncSession gives HSN and TSN; status lists, TPer-closed sessions and errors', () => {
  const sync = Buffer.concat([Buffer.from('F8A800000000000000FFA8000000000000FF03F0', 'hex'), uint(105), uint(0x1001), Buffer.from('F1F9F0000000F1', 'hex')]);
  const u = unframe(reply(sync));
  assert.deepEqual(parseSyncSession(u.payload), { hsn: 105, tsn: 0x1001, status: 0 });
  const refused = Buffer.concat([Buffer.from('F8A800000000000000FFA8000000000000FF03F0F1F9F0010000F1', 'hex')]);
  assert.match(parseSyncSession(refused).error, /NOT_AUTHORIZED/);
  assert.deepEqual(methodResult(Buffer.from('F0F1F9F0000000F1', 'hex')).status, 0);
  assert.equal(methodResult(Buffer.from('FA', 'hex')).closed, true);
  const close = Buffer.concat([Buffer.from('F8A800000000000000FFA8000000000000FF06F0', 'hex'), uint(105), uint(9), Buffer.from('F1F9F0000000F1', 'hex')]);
  assert.equal(methodResult(close).closed, true);
  assert.match(methodResult(Buffer.from('F0F1', 'hex')).error, /status list/);
  assert.deepEqual(unframe(Buffer.alloc(512)), { pending: false, empty: true, outstanding: 0 });
  const pend = Buffer.alloc(512); pend.writeUInt32BE(4, 8); assert.equal(unframe(pend).pending, true);
  assert.deepEqual(decodeTokens(Buffer.from('FF01FF', 'hex')), [{ type: 'uint', value: 1 }]);
});

test('Get MSID reply yields the PIN bytes', () => {
  const msid = Buffer.from('MSIDPIN0123456789', 'ascii');
  const p = Buffer.concat([Buffer.from('F0F0F203', 'hex'), bytes(msid), Buffer.from('F3F1F1F9F0000000F1', 'hex')]);
  assert.deepEqual(parseMsid(p).msid, msid);
  assert.match(parseMsid(Buffer.from('F0F1F9F0010000F1', 'hex')).error, /NOT_AUTHORIZED/);
});

test('Pyrite active mechanism Get uses the specified row and column and rejects malformed replies', () => {
  assert.equal(hex(getActiveRemovalPayload()), 'F8A80000110100000001A80000000600000016F0F0F20301F3F20401F3F1F1F9F0000000F1');
  assert.equal(parseActiveRemoval(Buffer.from('F0F0F20101F3F1F1F9F0000000F1', 'hex')).activeMechanism, 1);
  assert.match(parseActiveRemoval(Buffer.from('F0F0F20107F3F1F1F9F0000000F1', 'hex')).error, /reserved/);
  assert.match(parseActiveRemoval(Buffer.from('F0F1F9F0010000F1', 'hex')).error, /NOT_AUTHORIZED/);
});
