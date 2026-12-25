import test from 'node:test';
import assert from 'node:assert/strict';
import { tcgRevert, tcgEraseSupport, baseComId, readActiveRemoval } from '../../src/tcg/tcg-erase.js';
import { UID, frame, unframe, uint, bytes, decodeTokens } from '../../src/tcg/tcg-session.js';

// A fake TPer: answers StartSession with SyncSession, Get MSID with a PIN, Revert with status or FA.
function fakeTper({ revertReply = 'ok', startStatus = 0, msid = Buffer.from('MSID-PIN-0001'), active = 1 } = {}) {
  const sent = []; let pending = null, tsnNext = 0x2000;
  const hex = (x) => x?.type === 'bytes' ? x.value.toString('hex').toUpperCase() : null;
  return { sent, send: async (comId, buf) => {
    const u = unframe(buf); const t = decodeTokens(u.payload); sent.push({ comId, tsn: u.tsn, hsn: u.hsn, tokens: t, raw: u.payload });
    const ok = Buffer.from('F9F0000000F1', 'hex');
    if (t[0].value === 0xfa) { pending = Buffer.from('FA', 'hex'); return; }
    if (hex(t[2]) === UID.StartSession) {
      pending = Buffer.concat([Buffer.from('F8A800000000000000FFA8000000000000FF03F0', 'hex'), uint(105), uint(tsnNext++), Buffer.from(`F1F9F0${startStatus.toString(16).padStart(2, '0')}0000F1`, 'hex')]);
    } else if (hex(t[2]) === UID.Get) pending = hex(t[1]) === UID.DataRemovalMechanism
      ? Buffer.concat([Buffer.from('F0F0F201', 'hex'), uint(active), Buffer.from('F3F1F1', 'hex'), ok])
      : Buffer.concat([Buffer.from('F0F0F203', 'hex'), bytes(msid), Buffer.from('F3F1F1', 'hex'), ok]);
    else if (hex(t[2]) === UID.Revert) pending = revertReply === 'closed' ? Buffer.from('FA', 'hex') : revertReply === 'refused' ? Buffer.from('F0F1F9F0010000F1', 'hex') : Buffer.concat([Buffer.from('F0F1', 'hex'), ok]);
  }, recv: async (comId) => { if (!pending) return Buffer.alloc(2048); const f = frame(pending, { comId }); pending = null; return f; } };
}
const fast = { sleep: async () => {} };

test('PSID flow: authenticated StartSession with the PSID, then Revert on the Admin SP inside that session', async () => {
  const t = fakeTper();
  const r = await tcgRevert({ transport: t, comId: 0x07fe, flow: 'psid', psid: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ012345', ...fast });
  assert.equal(r.ok, true); assert.equal(t.sent.length, 2);
  const [ss, rv] = t.sent;
  assert.ok(ss.raw.includes(Buffer.from('ABCDEFGHIJKLMNOPQRSTUVWXYZ012345')));
  assert.ok(ss.raw.includes(Buffer.from(UID.PSID, 'hex')));
  assert.equal(rv.raw.toString('hex').toUpperCase(), 'F8A80000020500000001A80000000600000202F0F1F9F0000000F1');
  assert.equal(rv.tsn, 0x2000); assert.equal(rv.hsn, 105); assert.equal(rv.comId, 0x07fe);
});

test('Pyrite active mechanism is read in an anonymous read-only session and the session ends', async () => {
  const t = fakeTper({ active: 1 });
  assert.equal(await readActiveRemoval({ transport: t, comId: 0x07fe, ...fast }), 1);
  assert.equal(t.sent.length, 3);
  assert.ok(t.sent[0].raw.includes(Buffer.from('A8000002050000000100', 'hex')), 'read-only StartSession');
  assert.ok(t.sent[1].raw.includes(Buffer.from(UID.DataRemovalMechanism, 'hex')));
  assert.equal(t.sent[2].raw.toString('hex'), 'fa');
  await assert.rejects(readActiveRemoval({ transport: fakeTper({ active: 7 }), comId: 1, ...fast }), /reserved/);
});

test('MSID flow: read MSID anonymously, close, authenticate as SID with it, Revert', async () => {
  const t = fakeTper();
  const r = await tcgRevert({ transport: t, comId: 0x1000, flow: 'msid', ...fast });
  assert.equal(r.ok, true);
  assert.equal(t.sent.length, 5);
  assert.equal(t.sent[4].raw.toString('hex').toUpperCase(), 'F8A80000020500000001A80000000600000202F0F1F9F0000000F1');
  assert.equal(t.sent[2].tokens[0].value, 0xfa, 'EndSession is the bare FA token');
  assert.ok(t.sent[3].raw.includes(Buffer.from('MSID-PIN-0001')) && t.sent[3].raw.includes(Buffer.from(UID.SID, 'hex')));
});

test('a TPer that ends the session after Revert counts as done; refusals and bad PSIDs fail', async () => {
  assert.match((await tcgRevert({ transport: fakeTper({ revertReply: 'closed' }), comId: 1, flow: 'psid', psid: 'PSID1234', ...fast })).steps.at(-1), /ended the session/);
  await assert.rejects(tcgRevert({ transport: fakeTper({ revertReply: 'refused' }), comId: 1, flow: 'psid', psid: 'PSID1234', ...fast }), /NOT_AUTHORIZED/);
  await assert.rejects(tcgRevert({ transport: fakeTper({ startStatus: 1 }), comId: 1, flow: 'psid', psid: 'PSID1234', ...fast }), /StartSession refused: NOT_AUTHORIZED/);
  await assert.rejects(tcgRevert({ transport: fakeTper(), comId: 1, flow: 'psid', psid: 'short', ...fast }), /PSID/);
  await assert.rejects(tcgRevert({ transport: { send: async () => {}, recv: async () => Buffer.alloc(2048) }, comId: 1, flow: 'psid', psid: 'PSID1234', sleep: async () => {}, timeoutMs: 0 }), /timed out/);
});

test('isRevertFrame recognizes the Revert(Admin SP) frame by its bytes and nothing else', async () => {
  const { isRevertFrame } = await import('../../src/tcg/tcg-erase.js');
  const { revertPayload, endSessionPayload, startSessionPayload } = await import('../../src/tcg/tcg-session.js');
  const t = fakeTper();
  await tcgRevert({ transport: t, comId: 0x07fe, flow: 'msid', ...fast });
  const frames = t.sent.map((s) => frame(s.raw, { comId: s.comId, tsn: s.tsn, hsn: s.hsn }));
  assert.deepEqual(frames.map(isRevertFrame), [false, false, false, false, true], 'StartSession, Get MSID, EndSession, StartSession, Revert');
  assert.equal(isRevertFrame(frame(revertPayload(UID.AdminSP), { comId: 1, tsn: 9, hsn: 9 })), true);
  assert.equal(isRevertFrame(frame(revertPayload(UID.LockingSP), { comId: 1 })), false, 'a Revert on another object is not this frame');
  for (const p of [endSessionPayload(), startSessionPayload({ write: false })]) assert.equal(isRevertFrame(frame(p, { comId: 1 })), false);
  for (const junk of [null, Buffer.alloc(0), Buffer.alloc(2048), Buffer.from('x')]) assert.equal(isRevertFrame(junk), false);
});

test('which drives a Revert actually erases', () => {
  assert.equal(tcgEraseSupport({ ssc: ['Opal SSC 2.0'], locking: { lockingEnabled: true } }).erases, true);
  assert.equal(tcgEraseSupport({ ssc: ['Pyrite SSC 2.0'], locking: { lockingEnabled: true }, dataRemoval: { activeMechanism: 1, mechanisms: { blockErase: true, unmap: true } } }).how, 'active data removal mechanism: blockErase');
  assert.match(tcgEraseSupport({ ssc: ['Pyrite SSC 2.0'], locking: { lockingEnabled: true }, dataRemoval: { activeMechanism: 3, mechanisms: { unmap: true } } }).why, /not established as an erase/);
  assert.match(tcgEraseSupport({ ssc: ['Pyrite SSC 1.0'] }).why, /does not remove user data/);
  assert.equal(tcgEraseSupport(null).erases, false);
  assert.equal(baseComId({ features: [{ code: '0x0303', decoded: { baseComId: 0x07fe } }] }), 0x07fe);
  assert.equal(baseComId({ features: [] }), null);
});

test('Opal and Pyrite 2 Revert: Locking disabled -> false; Locking state missing or unread -> null ("not known"); enabled -> true', () => {
  for (const ssc of ['Opal SSC 2.0', 'Pyrite SSC 2.0']) {
    const d = (locking) => ({ ssc: [ssc], ...(locking === 'missing' ? {} : { locking }), dataRemoval: { activeMechanism: 1, mechanisms: { blockErase: true } } });
    const off = tcgEraseSupport(d({ lockingEnabled: false }));
    assert.equal(off.erases, false, ssc); assert.match(off.why, /Locking is not enabled \(Locking SP Manufactured-Inactive\): a Revert removes no user data/);
    for (const locking of ['missing', null, {}, { lockingEnabled: null }, { lockingEnabled: undefined }, { lockingEnabled: 1 }, { lockingEnabled: 'true' }]) {
      const e = tcgEraseSupport(d(locking));
      assert.equal(e.erases, null, `${ssc} ${JSON.stringify(locking)}`); assert.equal(e.why, 'Locking SP state not known');
    }
    assert.equal(tcgEraseSupport(d({ lockingEnabled: true })).erases, true, ssc);
  }
});

test('Pyrite supported mechanism list cannot substitute for the active mechanism: unread or invalid active mechanism is null, never true', () => {
  const d = { ssc: ['Pyrite SSC 2.0'], locking: { lockingEnabled: true }, dataRemoval: { mechanisms: { overwrite: true, blockErase: true, unmap: true } } };
  for (const active of [undefined, null, 6, 7, 8, -1, 1.5, '1']) {
    d.dataRemoval.activeMechanism = active;
    const e = tcgEraseSupport(d);
    assert.equal(e.erases, null, String(active)); assert.equal(e.why, 'Pyrite active data removal mechanism not known');
  }
  d.dataRemoval.activeMechanism = 2; assert.equal(tcgEraseSupport(d).erases, null, 'cryptoErase is not in the supported list: not valid');
  assert.equal(tcgEraseSupport({ ssc: ['Pyrite SSC 2.0'], locking: { lockingEnabled: true } }).erases, null, 'no data removal record at all');
  d.dataRemoval.activeMechanism = 0; assert.match(tcgEraseSupport(d).how, /overwrite/);
  d.dataRemoval.activeMechanism = 1; assert.match(tcgEraseSupport(d).how, /blockErase/);
  d.dataRemoval.activeMechanism = 3; assert.equal(tcgEraseSupport(d).erases, false);
});
