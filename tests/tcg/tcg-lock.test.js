import test from 'node:test';
import assert from 'node:assert/strict';
import { OPAL, COL, rangeUid, pinBytes, getPayload, setPayload, lockStatePayload } from '../../src/tcg/tcg-opal.js';
import { TOKEN, UID, bytes, uint, frame, unframe, decodeTokens, methodResult, endSessionPayload, startSessionPayload } from '../../src/tcg/tcg-session.js';
import { LOCK_UID, LOCK_AUTHORITY, LOCK_CALLS, lockingRefusal, lockingState, setLockState, columnsOf } from '../../src/tcg/tcg-lock.js';

import { hex, MBR, SERIAL, PW, COMID, PW_OPTS, OPAL20, fakeLockingTper, decoded } from '../kits/tcg-lock-fake.js';

// ---- Spec facts (Core 2.01 and Opal 2.02 cited in tcg-lock.js) ----------------------------------

test('Core 2.01 Table 229: MBRControl row is 00000803 00000001 with Enable column 1 and Done column 2', () => {
  assert.equal(LOCK_UID.MBRControl, MBR);
  assert.equal(LOCK_UID.MBRControl, '0000080300000001');
});

test('Core 2.01 Tables 241-242: StartSession FF02, Get 0x16, Set 0x17 (method UIDs)', () => {
  assert.equal(UID.StartSession, '000000000000FF02');
  assert.equal(UID.Get, '0000000600000016');
  assert.equal(OPAL.Set, '0000000600000017');
});

test('Core 2.01 Table 226: Locking columns RangeStart 3, RangeLength 4, ReadLockEnabled 5, WriteLockEnabled 6, ReadLocked 7, WriteLocked 8', () => {
  assert.deepEqual([COL.RangeStart, COL.RangeLength, COL.ReadLockEnabled, COL.WriteLockEnabled, COL.ReadLocked, COL.WriteLocked], [3, 4, 5, 6, 7, 8]);
});

test('Core 2.01 Table 245: Global locking range row is 00000802 00000001', () => {
  assert.equal(rangeUid(0), '0000080200000001');
});

test('Opal 2.02 SP table: Locking SP UID is 0000020500000002', () => {
  assert.equal(LOCK_UID.LockingSP, '0000020500000002');
});

test('Opal 2.02 Table 41: Admin1 is 0000000900010001 and User1 is 0000000900030001', () => {
  assert.equal(LOCK_AUTHORITY.Admin1, '0000000900010001');
  assert.equal(LOCK_AUTHORITY.User1, '0000000900030001');
});

test('Opal 2.02 Table 46: locking range N row is 00000802 0003 000N', () => {
  assert.equal(rangeUid(1), '0000080200030001');
});

test('the allowlist names exactly StartSession, Get and Set (no Activate, Revert, GenKey or PIN writes)', () => {
  assert.deepEqual(LOCK_CALLS.map((c) => c.method).sort(), [UID.Get, OPAL.Set, UID.StartSession].sort());
});

// ---- Encoding fixtures (token bytes derived from the Core 2.01 token rules) ---------------------

test('fixture: Get columns 3..8 of range 1 (Call, Get, cellblock StartColumn 3 EndColumn 8)', () => {
  assert.equal(hex(getPayload(rangeUid(1), COL.RangeStart, COL.WriteLocked)), 'F8A80000080200030001A80000000600000016F0F0F20303F3F20408F3F1F1F9F0000000F1');
});

test('fixture: Set ReadLocked=1 and WriteLocked=1 on range 1 (lock)', () => {
  assert.equal(hex(lockStatePayload(1, 'locked')), 'F8A80000080200030001A80000000600000017F0F201F0F20701F3F20801F3F1F3F1F9F0000000F1');
});

test('fixture: Set Done=1 on MBRControl (unlock with shadow MBR)', () => {
  assert.equal(hex(setPayload(MBR, { 2: 1 })), 'F8A80000080300000001A80000000600000017F0F201F0F20201F3F1F3F1F9F0000000F1');
});

test('fixture: StartSession as Admin1, read-only (Write 0), challenge = sedutil hash, SPID Locking SP', () => {
  const h = hex(startSessionPayload({ sp: OPAL.LockingSP, write: false, authority: LOCK_AUTHORITY.Admin1, challenge: pinBytes(PW.Admin1, { serial: SERIAL }) }));
  assert.ok(h.startsWith('F8A800000000000000FFA8000000000000FF02F08169A80000020500000002' + '00' + 'F200' + 'D020'), h.slice(0, 80));
  assert.ok(h.endsWith('F203A80000000900010001F3F1F9F0000000F1'), h.slice(-60));
});

test('fixture: EndOfSession is the single byte FA', () => {
  assert.equal(hex(endSessionPayload()), 'FA');
});

test('fixture: a frame carries comId at 4..5, lengths at 16 and 40, and the payload at 56 (Core 2.01 ComPacket/Packet/SubPacket)', () => {
  const p = getPayload(rangeUid(1), COL.RangeStart, COL.WriteLocked), f = frame(p, { comId: COMID, tsn: 7, hsn: 105 });
  assert.equal(f.readUInt16BE(4), COMID);
  assert.equal(f.readUInt32BE(16), 24 + 12 + p.length + ((4 - (p.length % 4)) % 4));
  assert.equal(f.readUInt32BE(52), p.length);
  assert.ok(f.subarray(56, 56 + p.length).equals(p));
  assert.equal(f.length % 512, 0);
});

// ---- Decoding fixtures ----------------------------------------------------------------------

test('decode: a Get reply with columns 3..8 becomes column -> value (values not 0 or 1 stay raw)', () => {
  const body = Buffer.concat([Buffer.from([TOKEN.StartList]), ...[[3, 2048], [4, 4096], [5, 1], [6, 1], [7, 1], [8, 5]].flatMap(([c, v]) => [Buffer.from([TOKEN.StartName]), uint(c), uint(v), Buffer.from([TOKEN.EndName])]), Buffer.from([TOKEN.EndList])]);
  const payload = Buffer.concat([body, Buffer.from([TOKEN.EndOfData, TOKEN.StartList, 0, 0, 0, TOKEN.EndList])]);
  const cols = columnsOf(payload);
  assert.equal(cols.error, undefined);
  assert.equal(cols.cols[3].value, 2048);
  assert.equal(cols.cols[7].value, 1);
  assert.equal(cols.cols[8].value, 5);
});

test('decode: a reply with status 1 (NOT_AUTHORIZED) is reported as that status name', () => {
  const r = methodResult(Buffer.from([TOKEN.EndOfData, TOKEN.StartList, 1, 0, 0, TOKEN.EndList]));
  assert.equal(r.status, 1);
  assert.equal(r.statusName, 'NOT_AUTHORIZED');
});

test('refusal: a drive with no Locking feature (0002h) is refused before any frame', () => {
  assert.match(lockingRefusal({ locking: null, ssc: ['Opal SSC 2.0'] }), /no Locking feature/);
});

test('refusal: an Enterprise or Pyrite drive is refused (Opal SSC only)', () => {
  const l = { lockingSupported: true, lockingEnabled: true };
  assert.match(lockingRefusal({ locking: l, ssc: ['Enterprise SSC'] }), /not an Opal drive/);
  assert.match(lockingRefusal({ locking: l, ssc: ['Pyrite SSC 2.0'] }), /not an Opal drive/);
});

test('refusal: locking not enabled, or Discovery not read, is refused', () => {
  assert.match(lockingRefusal({ locking: { lockingSupported: true, lockingEnabled: false }, ssc: ['Opal SSC 2.0'] }), /not enabled/);
  assert.match(lockingRefusal(null), /not read/);
});

test('refusal: an enabled Opal 2.0 drive is accepted', () => {
  assert.equal(lockingRefusal({ locking: { lockingSupported: true, lockingEnabled: true }, ssc: ['Opal SSC 2.0'] }), null);
});

// ---- Flows -----------------------------------------------------------------------------------

test('read: lockingState reports each range and the MBR, one read-only session, EndSession last', async () => {
  const { transport, state } = fakeLockingTper();
  const r = await lockingState({ transport, comId: COMID, authority: 'Admin1', ...PW_OPTS, ranges: [0, 1], sleep: async () => {} });
  assert.deepEqual(r.ranges[1], { range: 1, rangeStart: 2048, rangeLength: 4096, readLockEnabled: true, writeLockEnabled: true, readLocked: true, writeLocked: true });
  assert.deepEqual(r.ranges[0], { range: 0, rangeStart: 0, rangeLength: 0, readLockEnabled: true, writeLockEnabled: true, readLocked: false, writeLocked: false });
  assert.deepEqual(r.mbr, { enable: true, done: false });
  const d = decoded(state);
  assert.equal(d[0].kind, 'call'); assert.equal(d[0].invoking, UID.SMUID);
  assert.equal(d.at(-1).kind, 'end');
  assert.equal(d.filter((x) => x.kind === 'call' && x.method === OPAL.Set).length, 0);
});

test('wrong password: StartSession refused NOT_AUTHORIZED; nothing else is sent and no EndSession', async () => {
  const { transport, state } = fakeLockingTper();
  await assert.rejects(lockingState({ transport, comId: COMID, password: 'wrong', serial: SERIAL, ranges: [0], sleep: async () => {} }), /StartSession refused: NOT_AUTHORIZED/);
  assert.equal(state.sent.length, 1);
  assert.equal(decoded(state).some((x) => x.kind === 'end'), false);
});

test('range not found: Get on a range the drive does not have is range-not-found, EndSession sent last', async () => {
  const { transport, state } = fakeLockingTper();
  await assert.rejects(lockingState({ transport, comId: COMID, ...PW_OPTS, ranges: [3], sleep: async () => {} }), (e) => e.code === 'range-not-found' && /range 3/.test(e.message));
  assert.equal(decoded(state).at(-1).kind, 'end');
});

test('a refused Get mid-session still ends the session (EndSession is the last frame)', async () => {
  const { transport, state } = fakeLockingTper({ fail: { get: { uid: rangeUid(0), status: 0x03 } } });
  await assert.rejects(lockingState({ transport, comId: COMID, ...PW_OPTS, ranges: [0], sleep: async () => {} }), /SP_BUSY/);
  assert.equal(decoded(state).at(-1).kind, 'end');
});

test('a transport failure mid-session propagates and an EndSession is still attempted', async () => {
  const { transport, state } = fakeLockingTper({ throwAt: 2 });
  await assert.rejects(lockingState({ transport, comId: COMID, ...PW_OPTS, ranges: [0], sleep: async () => {} }), /write failed/);
  assert.equal(state.sent.some((s) => s.error), true, 'the send that threw is recorded');
  assert.equal(decoded(state).at(-1).kind, 'end', 'EndSession still follows the failed send');
});

test('lock: sets ReadLocked=1 and WriteLocked=1 on range 1 only, reads it back, leaves the MBR alone, EndSession last', async () => {
  const { transport, state } = fakeLockingTper();
  const r = await setLockState({ transport, comId: COMID, action: 'lock', ...PW_OPTS, ranges: [1], discovery: OPAL20, sleep: async () => {} });
  assert.equal(r.ok, true);
  assert.equal(state.rows[rangeUid(1)][7], 1); assert.equal(state.rows[rangeUid(1)][8], 1);
  assert.equal(state.rows[MBR][2], 0);
  const sets = decoded(state).filter((x) => x.kind === 'call' && x.method === OPAL.Set);
  assert.deepEqual(sets.map((s) => s.invoking), [rangeUid(1)]);
  assert.deepEqual(sets[0].cols.map((c) => c.col), [7, 8]);
  assert.equal(decoded(state).at(-1).kind, 'end');
});

test('unlock with shadow MBR enabled and Done 0: unlocks the range and sets MBRControl Done=1', async () => {
  const { transport, state } = fakeLockingTper({ rows: { [rangeUid(0)]: { 3: 0, 4: 0, 5: 1, 6: 1, 7: 1, 8: 1 }, [MBR]: { 1: 1, 2: 0 } } });
  await setLockState({ transport, comId: COMID, action: 'unlock', ...PW_OPTS, ranges: [0], discovery: { ...OPAL20, locking: { ...OPAL20.locking, mbrEnabled: true, mbrDone: false } }, sleep: async () => {} });
  assert.equal(state.rows[rangeUid(0)][7], 0); assert.equal(state.rows[rangeUid(0)][8], 0);
  assert.equal(state.rows[MBR][2], 1);
  const sets = decoded(state).filter((x) => x.kind === 'call' && x.method === OPAL.Set).map((s) => s.invoking);
  assert.ok(sets.includes(rangeUid(0)), 'range set sent');
  assert.ok(sets.includes(MBR), 'MBRControl Done set sent');
});

test('unlock with no shadow MBR: no MBRControl Set is sent', async () => {
  const { transport, state } = fakeLockingTper({ rows: { [rangeUid(0)]: { 3: 0, 4: 0, 5: 1, 6: 1, 7: 1, 8: 1 }, [MBR]: { 1: 0, 2: 0 } } });
  await setLockState({ transport, comId: COMID, action: 'unlock', ...PW_OPTS, ranges: [0], discovery: OPAL20, sleep: async () => {} });
  assert.equal(decoded(state).some((x) => x.invoking === MBR && x.method === OPAL.Set), false);
  assert.equal(state.rows[rangeUid(0)][7], 0);
});

test('unlock with shadow MBR already Done: no MBRControl Set is sent', async () => {
  const { transport, state } = fakeLockingTper({ rows: { [rangeUid(0)]: { 3: 0, 4: 0, 5: 1, 6: 1, 7: 1, 8: 1 }, [MBR]: { 1: 1, 2: 1 } } });
  await setLockState({ transport, comId: COMID, action: 'unlock', ...PW_OPTS, ranges: [0], discovery: OPAL20, sleep: async () => {} });
  assert.equal(decoded(state).some((x) => x.invoking === MBR && x.method === OPAL.Set), false);
});

test('a refused Set stops the flow and EndSession is the last frame', async () => {
  const { transport, state } = fakeLockingTper({ fail: { set: { uid: rangeUid(1), status: 0x01 } } });
  await assert.rejects(setLockState({ transport, comId: COMID, action: 'lock', ...PW_OPTS, ranges: [1], discovery: OPAL20, sleep: async () => {} }), /Set lock state refused: NOT_AUTHORIZED/);
  assert.equal(decoded(state).at(-1).kind, 'end');
});

test('a Set that changes nothing is caught by the read-back (state-mismatch)', async () => {
  const rows = { [rangeUid(1)]: { 3: 2048, 4: 4096, 5: 1, 6: 1, 7: 0, 8: 0 }, [MBR]: { 1: 0, 2: 0 } };
  const { transport } = fakeLockingTper({ rows, ignoreSet: true });
  await assert.rejects(setLockState({ transport, comId: COMID, action: 'lock', ...PW_OPTS, ranges: [1], discovery: OPAL20, sleep: async () => {} }), (e) => e.code === 'state-mismatch');
});

test('the drive is refused before any frame: no Locking feature, Enterprise, Pyrite, locking not enabled', async () => {
  const cases = [
    { locking: null, ssc: ['Opal SSC 2.0'] },
    { locking: { lockingSupported: true, lockingEnabled: true }, ssc: ['Enterprise SSC'] },
    { locking: { lockingSupported: true, lockingEnabled: true }, ssc: ['Pyrite SSC 2.0'] },
    { locking: { lockingSupported: true, lockingEnabled: false }, ssc: ['Opal SSC 2.0'] },
  ];
  for (const discovery of cases) {
    const { transport, state } = fakeLockingTper();
    await assert.rejects(setLockState({ transport, comId: COMID, action: 'lock', ...PW_OPTS, ranges: [0], discovery, sleep: async () => {} }), /no Locking feature|not an Opal|not enabled|refused/);
    assert.equal(state.sent.length, 0);
  }
});

test('User1 authority opens the session (Opal 2.02 Table 41 UID; no default ACE for its lock columns)', async () => {
  const { transport } = fakeLockingTper();
  const r = await lockingState({ transport, comId: COMID, authority: 'User1', password: PW.User1, serial: SERIAL, ranges: [1], sleep: async () => {} });
  assert.equal(r.ranges[0].range, 1);
});

test('secrets: the password never appears in an error, a result, or the frames as plain text', async () => {
  const { transport, state } = fakeLockingTper();
  let err = null;
  try { await lockingState({ transport, comId: COMID, authority: 'Admin1', password: 'nope-not-it', serial: SERIAL, ranges: [0], sleep: async () => {} }); } catch (e) { err = e; }
  assert.ok(err && !/nope-not-it/.test(err.message));
  const ok = await lockingState({ transport: fakeLockingTper().transport, comId: COMID, ...PW_OPTS, ranges: [0], sleep: async () => {} });
  assert.ok(!JSON.stringify(ok).includes(PW.Admin1));
  assert.ok(!Buffer.concat(state.sent.map((s) => s.payload ?? Buffer.alloc(0))).includes(Buffer.from(PW.Admin1)));
});

// ---- The allowlist, checked on every frame the flows above send ----------------------------

test('allowlist: every frame sent by every flow is StartSession, Get or Set on the Locking SP, a range or MBRControl; nothing else', async () => {
  const flows = [];
  const a = fakeLockingTper(); await lockingState({ transport: a.transport, comId: COMID, ...PW_OPTS, ranges: [0, 1], sleep: async () => {} }); flows.push(a.state);
  const b = fakeLockingTper(); await setLockState({ transport: b.transport, comId: COMID, action: 'lock', ...PW_OPTS, ranges: [1], discovery: OPAL20, sleep: async () => {} }); flows.push(b.state);
  const c = fakeLockingTper({ rows: { [rangeUid(0)]: { 3: 0, 4: 0, 5: 1, 6: 1, 7: 1, 8: 1 }, [MBR]: { 1: 1, 2: 0 } } });
  await setLockState({ transport: c.transport, comId: COMID, action: 'unlock', ...PW_OPTS, ranges: [0], discovery: OPAL20, sleep: async () => {} }); flows.push(c.state);
  const d = fakeLockingTper(); await lockingState({ transport: d.transport, comId: COMID, password: 'bad', serial: SERIAL, ranges: [0], sleep: async () => {} }).catch(() => {}); flows.push(d.state);
  const e = fakeLockingTper(); await lockingState({ transport: e.transport, comId: COMID, ...PW_OPTS, ranges: [3], sleep: async () => {} }).catch(() => {}); flows.push(e.state);
  const allowedInvoking = new Set([UID.SMUID, LOCK_UID.LockingSP, rangeUid(0), rangeUid(1), MBR]);
  const allowedMethods = new Set(LOCK_CALLS.map((x) => x.method));
  const banned = [OPAL.Activate ?? '0000000600000203', '0000000600000202', '0000000600000011', '0000000600000010', '0000000B', '0000020500000001', '0000000600000012'];
  let frames = 0;
  for (const st of flows) for (const x of decoded(st)) {
    frames++;
    if (x.kind === 'end') continue;
    assert.ok(allowedInvoking.has(x.invoking) || /^00000802000300[0-9A-F]{2}$/.test(x.invoking), `invoking ${x.invoking}`);
    assert.ok(allowedMethods.has(x.method), `method ${x.method}`);
    for (const b of banned) assert.ok(!(x.invoking ?? '').startsWith(b) && x.method !== b, `banned ${b}`);
    if (x.method === OPAL.Set) {
      const allowedCols = x.invoking === MBR ? [2] : [7, 8];
      for (const c of x.cols) if (c.col !== 1) assert.ok(allowedCols.includes(c.col), `Set column ${c.col} on ${x.invoking}`);
    }
  }
  assert.ok(frames > 10, `frames checked: ${frames}`);
});

test('a lock on a range whose ReadLockEnabled is off reads ReadLocked 1 but is reported notEnforced (Opal 2.02 Table 46 columns 5 and 6)', async () => {
  const rows = { [rangeUid(0)]: { 3: 0, 4: 0, 5: 1, 6: 1, 7: 0, 8: 0 }, [rangeUid(1)]: { 3: 2048, 4: 4096, 5: 0, 6: 1, 7: 0, 8: 0 }, [MBR]: { 1: 1, 2: 0 } };
  const tper = fakeLockingTper({ rows });
  const disc = { ...OPAL20, features: [{ code: '0x0203', decoded: { baseComId: COMID } }] };
  const r = await setLockState({ transport: tper.transport, comId: COMID, action: 'lock', ...PW_OPTS, ranges: [1], discovery: disc, sleep: async () => {} });
  assert.equal(r.ok, true);
  assert.deepEqual(r.notEnforced, [1]);
  assert.ok(r.steps.some((x) => /does not enforce/.test(x)));
});
