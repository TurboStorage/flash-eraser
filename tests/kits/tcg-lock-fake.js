// Test fixture only (not a test file): a simulated Opal Locking SP for tcg-lock.test.js and
// tcg-lock-route.test.js. Handles the frames tcg-lock.js sends; passwords are checked as sedutil hashes.
import { OPAL, rangeUid, pinBytes } from '../../src/tcg/tcg-opal.js';
import { TOKEN, UID, bytes, uint, unframe, decodeTokens } from '../../src/tcg/tcg-session.js';
import { LOCK_AUTHORITY } from '../../src/tcg/tcg-lock.js';

export const hex = (b) => Buffer.from(b).toString('hex').toUpperCase();
export const MBR = '0000080300000001';
export const SERIAL = 'FAKE-SERIAL-0001';
export const PW = { Admin1: 'correct horse', User1: 'user pass' };
export const COMID = 0x0900;
export const PW_OPTS = { password: PW.Admin1, serial: SERIAL };
export const OPAL20 = { locking: { lockingSupported: true, lockingEnabled: true, locked: false, mbrEnabled: false, mbrDone: false }, ssc: ['Opal SSC 2.0'] };

// ---- A simulated Opal Locking SP ----------------------------------------------------------------

// Handles the frames this module sends. Passwords are checked as sedutil hashes (pinBytes with SERIAL).
// fail: { get: { uid, status }, set: { uid, status } } refuses matching calls. throwAt: throw on that send index.
// ignoreSet: Set returns success but changes nothing (read-back must catch it).
export function fakeLockingTper({ rows, fail = {}, throwAt = null, ignoreSet = false, passwords = PW } = {}) {
  const state = {
    rows: rows ?? {
      [rangeUid(0)]: { 3: 0, 4: 0, 5: 1, 6: 1, 7: 0, 8: 0 },
      [rangeUid(1)]: { 3: 2048, 4: 4096, 5: 1, 6: 1, 7: 1, 8: 1 },
      [MBR]: { 1: 1, 2: 0 },
    },
    sent: [], queued: null, sessionOpen: false,
  };
  const result = (status, body = []) => Buffer.from([...body, TOKEN.EndOfData, TOKEN.StartList, status, 0, 0, TOKEN.EndList]);
  const frameReply = (payload) => { const b = Buffer.alloc(56 + payload.length); b.writeUInt32BE(24 + 12 + payload.length, 16); b.writeUInt32BE(12 + payload.length, 40); b.writeUInt32BE(payload.length, 52); payload.copy(b, 56); return b; };
  const sp = (t, i) => (t[i]?.type === 'bytes' ? hex(t[i].value) : null);
  const namedUint = (t, n) => { const i = t.findIndex((x, k) => x.type === 'token' && x.value === TOKEN.StartName && t[k + 1]?.type === 'uint' && t[k + 1].value === n); return i >= 0 ? t[i + 2] : null; };
  const serve = (payload) => {
    if (payload[0] === TOKEN.EndOfSession) { state.sessionOpen = false; return Buffer.from([TOKEN.EndOfSession]); }
    const tk = decodeTokens(payload), invoking = sp(tk, 1), method = sp(tk, 2);
    if (invoking === UID.SMUID && method === UID.StartSession) {
      const who = { [LOCK_AUTHORITY.Admin1]: 'Admin1', [LOCK_AUTHORITY.User1]: 'User1' }[sp(tk, tk.findIndex((x, k) => x.type === 'token' && x.value === TOKEN.StartName && tk[k + 1]?.value === 3) + 2)];
      const ch = namedUint(tk, 0);
      if (!who || !ch || !Buffer.from(ch.value).equals(pinBytes(passwords[who], { serial: SERIAL }))) return result(1);
      state.sessionOpen = true;
      return Buffer.concat([Buffer.from([TOKEN.Call]), bytes(Buffer.from(UID.SMUID, 'hex')), bytes(Buffer.from(UID.SyncSession, 'hex')), Buffer.from([TOKEN.StartList]), uint(105), uint(7), Buffer.from([TOKEN.EndList]), Buffer.from([TOKEN.EndOfData, TOKEN.StartList, 0, 0, 0, TOKEN.EndList])]);
    }
    if (!state.sessionOpen) return result(0x0c);
    if (method === UID.Get) {
      const f = fail.get;
      if (f && f.uid === invoking) return result(f.status);
      const row = state.rows[invoking];
      if (!row) return result(0x0c);
      const from = namedUint(tk, 3)?.value, to = namedUint(tk, 4)?.value;
      const body = [TOKEN.StartList];
      for (const [c, v] of Object.entries(row)) if (Number(c) >= from && Number(c) <= to) body.push(...[TOKEN.StartName, ...uint(Number(c)), ...uint(v), TOKEN.EndName]);
      body.push(TOKEN.EndList);
      return result(0, body);
    }
    if (method === OPAL.Set) {
      const f = fail.set;
      if (f && f.uid === invoking) return result(f.status);
      const row = state.rows[invoking];
      if (!row) return result(0x0c);
      if (!ignoreSet) for (let i = 0; i + 2 < tk.length; i++) if (tk[i].type === 'token' && tk[i].value === TOKEN.StartName && tk[i + 1].type === 'uint' && tk[i + 1].value !== 1 && tk[i + 2].type === 'uint') row[tk[i + 1].value] = tk[i + 2].value;
      return result(0);
    }
    return result(0x0c);
  };
  const transport = {
    send: async (comId, buf) => {
      if (throwAt === state.sent.length) { state.sent.push({ error: true }); throw new Error('transport: write failed'); }
      const payload = unframe(buf).payload;
      state.sent.push({ payload, comId });
      state.queued = frameReply(serve(payload));
    },
    recv: async () => state.queued,
  };
  return { transport, state };
}
// The frames a flow sent, decoded: [{ kind: 'end' } | { kind: 'call', invoking, method, sp, cols: [{col, value}], start, end }].
export function decoded(state) {
  return state.sent.filter((s) => !s.error).map(({ payload }) => {
    const tk = decodeTokens(payload);
    if (payload[0] === TOKEN.EndOfSession) return { kind: 'end' };
    const invoking = tk[1]?.type === 'bytes' ? hex(tk[1].value) : null, method = tk[2]?.type === 'bytes' ? hex(tk[2].value) : null;
    const cols = [];
    for (let i = 0; i + 2 < tk.length; i++) if (tk[i].type === 'token' && tk[i].value === TOKEN.StartName && tk[i + 1].type === 'uint' && tk[i + 2].type === 'uint') cols.push({ col: tk[i + 1].value, value: tk[i + 2].value });
    return { kind: 'call', invoking, method, cols };
  });
}
