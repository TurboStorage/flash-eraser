// Opal management (TCG Storage Opal SSC): take ownership (set the SID password), activate the Locking
// SP, set the Admin1 password, enable read/write locking on a range, lock / unlock / read-only, and
// GenKey (new media key for a range = crypto erase of that range). Not run on a real drive (experimental.js).
//
// Ported from sedutil (Drive-Trust-Alliance/sedutil, GPL-3.0-or-later, Copyright 2014-2017 Bright
// Plaza Inc.): Common/DtaLexicon.h (UIDs, methods, column numbers), Common/DtaDevOpal.cpp
// (takeOwnership / setSIDPassword, activateLockingSP, setPassword, configureLockingRange,
// setLockingRange, rekeyLockingRange) and Common/DtaHashPwd.cpp (password hashing). See NOTICES.md.
//
// Passwords: by default hashed exactly as sedutil does (PBKDF2-HMAC-SHA1, salt = the 20-byte Identify
// serial as the drive reports it, 75,000 iterations, 32 bytes; an empty password stays empty), so a
// drive set up here can be managed with sedutil and its PBA, and the other way round. hash: 'none'
// sends the password bytes as typed (sedutil -n). The MSID is always sent as read.
//
// DANGER: a wrong or forgotten password after "take ownership" + "activate" + "lock" leaves the data
// readable by nobody; the only way back is a PSID revert (erases everything). Every flow here is a
// list of steps a caller previews first; the transport is injected ({ send(comId, buf), recv(comId) }).

import { pbkdf2Sync } from 'node:crypto';
import { TOKEN, uint, bytes, startSessionPayload, getMsidPayload, endSessionPayload, frame, unframe, methodResult, parseSyncSession, parseMsid } from './tcg-session.js';

export const OPAL = Object.freeze({
  LockingSP: '0000020500000002', C_PIN_SID: '0000000B00000001', C_PIN_Admin1: '0000000B00010001', Admin1: '0000000900010001', SID: '0000000900000006',
  Locking_GlobalRange: '0000080200000001', Set: '0000000600000017', Get: '0000000600000016', Activate: '0000000600000203', GenKey: '0000000600000010',
});
// Columns (DtaLexicon.h OPAL_TOKEN): C_PIN.PIN 3; Locking table: RangeStart 3, RangeLength 4,
// ReadLockEnabled 5, WriteLockEnabled 6, ReadLocked 7, WriteLocked 8, ActiveKey 10; SP.LifeCycle 6.
export const COL = Object.freeze({ PIN: 3, RangeStart: 3, RangeLength: 4, ReadLockEnabled: 5, WriteLockEnabled: 6, ReadLocked: 7, WriteLocked: 8, ActiveKey: 10, LifeCycle: 6 });
export const LIFECYCLE = Object.freeze({ 0x08: 'Manufactured-Inactive', 0x09: 'Manufactured' });
export const STATES = Object.freeze({ rw: { ReadLocked: 0, WriteLocked: 0 }, ro: { ReadLocked: 0, WriteLocked: 1 }, locked: { ReadLocked: 1, WriteLocked: 1 } });

const T = (t) => Buffer.from([t]);
const uidAtom = (u) => bytes(Buffer.from(u, 'hex'));
const statusList = () => Buffer.from([TOKEN.EndOfData, TOKEN.StartList, 0, 0, 0, TOKEN.EndList]);
const call = (inv, method, args) => Buffer.concat([T(TOKEN.Call), uidAtom(inv), uidAtom(method), T(TOKEN.StartList), ...args, T(TOKEN.EndList), statusList()]);
const named = (n, v) => Buffer.concat([T(TOKEN.StartName), uint(n), v, T(TOKEN.EndName)]);

// Locking range UID: Global = 0000080200000001; range N = 00000802 0003 000N (sedutil LR[6] = 3, LR[8] = N).
export function rangeUid(n) {
  if (!Number.isInteger(n) || n < 0 || n > 255) throw new RangeError('range: 0 (global) to 255');
  return n === 0 ? OPAL.Locking_GlobalRange : `000008020003${n.toString(16).padStart(4, '0').toUpperCase()}`;
}
// Unsigned integer atom up to 2^53 (range start and length in blocks).
export function uint64(v) {
  if (!Number.isSafeInteger(v) || v < 0) throw new RangeError('uint64');
  if (v <= 0xffffffff) return uint(v);
  const b = Buffer.alloc(9); b[0] = 0x88; b.writeBigUInt64BE(BigInt(v), 1); return b;
}

// Password bytes as sedutil sends them (the PIN column value, without the atom header).
export function pinBytes(password, { serial = null, hash = 'sedutil' } = {}) {
  if (typeof password !== 'string') throw new RangeError('password');
  const pw = Buffer.from(password, 'utf8');
  if (pw.length > 32) throw new RangeError('password: at most 32 bytes (sedutil reads at most 32)');
  if (hash === 'none' || pw.length === 0) return pw;
  if (hash !== 'sedutil') throw new RangeError('hash: sedutil | none');
  const salt = Buffer.alloc(20, 0x20); if (typeof serial !== 'string' || !serial.length) throw new RangeError('serial needed for the sedutil hash');
  Buffer.from(serial, 'latin1').copy(salt, 0, 0, 20);
  return pbkdf2Sync(pw, salt, 75000, 32, 'sha1');
}

// Payloads.
// Set: Call <row> Set [ StartName Values(1) [ StartName col value EndName ... ] EndName ].
export function setPayload(row, cols) {
  const vals = Object.entries(cols).map(([k, v]) => named(Number(k), Buffer.isBuffer(v) ? v : uint64(Number(v))));
  return call(row, OPAL.Set, [T(TOKEN.StartName), uint(1), T(TOKEN.StartList), ...vals, T(TOKEN.EndList), T(TOKEN.EndName)]);
}
// Get: Call <row> Get [ [ StartName 3 startCol EndName StartName 4 endCol EndName ] ].
export const getPayload = (row, startCol, endCol = startCol) => call(row, OPAL.Get, [T(TOKEN.StartList), named(3, uint(startCol)), named(4, uint(endCol)), T(TOKEN.EndList)]);
export const activatePayload = () => call(OPAL.LockingSP, OPAL.Activate, []);
export const genKeyPayload = (keyUid) => call(keyUid, OPAL.GenKey, []);
export const setPinPayload = (cpinRow, pin) => setPayload(cpinRow, { [COL.PIN]: bytes(pin) });
export const lockStatePayload = (range, state) => { const s = STATES[state]; if (!s) throw new RangeError('state: rw | ro | locked'); return setPayload(rangeUid(range), { [COL.ReadLocked]: s.ReadLocked, [COL.WriteLocked]: s.WriteLocked }); };
export const lockEnablePayload = (range, { read, write }) => setPayload(rangeUid(range), { [COL.ReadLockEnabled]: read ? 1 : 0, [COL.WriteLockEnabled]: write ? 1 : 0 });

// A column value from a Get reply: [ [ StartName col value EndName ] ].
export function getColumn(payload, col) {
  const r = methodResult(payload); if (r.error || r.status !== 0) return { error: r.error ?? `Get refused: ${r.statusName}` };
  const t = r.tokens, i = t.findIndex((x, k) => x.type === 'token' && x.value === TOKEN.StartName && t[k + 1]?.type === 'uint' && t[k + 1].value === col);
  return i >= 0 && t[i + 2] ? { value: t[i + 2].value, type: t[i + 2].type } : { error: `column ${col} not in reply` };
}

// What each action does, in order, for the preview (nothing sent).
export const ACTIONS = Object.freeze({
  'take-ownership': { needs: ['new'], steps: ['read MSID (anybody, Admin SP)', 'StartSession(Admin SP, SID with MSID)', 'Set C_PIN_SID.PIN = new password'], risk: 'From now on Revert with SID needs this password; only a PSID revert (erases everything) undoes a lost one.' },
  activate: { needs: ['sid'], steps: ['StartSession(Admin SP, SID)', 'Get Locking SP LifeCycle: must be Manufactured-Inactive', 'Activate Locking SP (Admin1 password becomes the SID password)'], risk: 'Turns on the Locking SP; locking itself stays off until a range is enabled.' },
  'set-admin1-password': { needs: ['admin1', 'new'], steps: ['StartSession(Locking SP, Admin1)', 'Set C_PIN_Admin1.PIN = new password'], risk: 'Locking and unlocking need this password from now on.' },
  'enable-locking': { needs: ['admin1'], steps: ['StartSession(Locking SP, Admin1)', 'Set range ReadLockEnabled = 1, WriteLockEnabled = 1'], risk: 'After a power cycle the range locks itself; data is unreadable until unlocked.' },
  'disable-locking': { needs: ['admin1'], steps: ['StartSession(Locking SP, Admin1)', 'Set range ReadLockEnabled = 0, WriteLockEnabled = 0'], risk: 'The range can no longer lock.' },
  lock: { needs: ['admin1'], steps: ['StartSession(Locking SP, Admin1)', 'Set range ReadLocked = 1, WriteLocked = 1'], risk: 'Reads and writes to the range fail until it is unlocked; a mounted file system on it breaks.' },
  unlock: { needs: ['admin1'], steps: ['StartSession(Locking SP, Admin1)', 'Set range ReadLocked = 0, WriteLocked = 0'], risk: 'None beyond the password being sent.' },
  readonly: { needs: ['admin1'], steps: ['StartSession(Locking SP, Admin1)', 'Set range ReadLocked = 0, WriteLocked = 1'], risk: 'Writes to the range fail until it is unlocked.' },
  genkey: { needs: ['admin1'], steps: ['StartSession(Locking SP, Admin1)', 'Get range ActiveKey', 'GenKey on that key (new media key)'], risk: 'ERASES the range: everything on it becomes unreadable (crypto erase).', destructive: true },
});

export async function exchange(t, comId, buf, { timeoutMs = 20000, sleep = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
  await t.send(comId, buf);
  const t0 = Date.now();
  for (;;) {
    const r = unframe(await t.recv(comId));
    if (r.payload) return r;
    if (r.error) throw new Error(`TCG response: ${r.error}`);
    if (Date.now() - t0 > timeoutMs) throw new Error('TCG response timed out');
    await sleep(25);
  }
}

// Runs one action. passwords: { sid, admin1, new } as strings (only what the action needs).
export async function opalAction({ transport, comId, action, range = 0, passwords = {}, serial = null, hash = 'sedutil', sleep = (ms) => new Promise((r) => setTimeout(r, ms)) }) {
  const spec = ACTIONS[action]; if (!spec) throw new RangeError(`action: ${Object.keys(ACTIONS).join(' | ')}`);
  for (const k of spec.needs) if (typeof passwords[k] !== 'string') throw new RangeError(`password needed: ${k}`);
  rangeUid(range);
  const steps = [], pin = (p) => pinBytes(p, { serial, hash });
  let session = null;
  const send = async (payload) => { const r = await exchange(transport, comId, frame(payload, { comId, tsn: session?.tsn ?? 0, hsn: session?.hsn ?? 0 }), { sleep }); return r.payload; };
  const start = async (opts) => { session = null; const s = parseSyncSession(await send(startSessionPayload(opts))); if (s.error) throw new Error(s.error); session = s; };
  const end = async () => { if (session) { await send(endSessionPayload()).catch(() => null); session = null; } };
  const ok = (payload, what) => { const r = methodResult(payload); if (r.error) throw new Error(`${what}: ${r.error}`); if (!r.closed && r.status !== 0) throw new Error(`${what} refused: ${r.statusName}`); return r; };
  try {
    if (action === 'take-ownership') {
      await start({ write: false }); const m = parseMsid(await send(getMsidPayload())); if (m.error) throw new Error(m.error); await end(); steps.push('MSID read');
      await start({ authority: OPAL.SID, challenge: m.msid }); steps.push('session opened (Admin SP, SID with MSID)');
      ok(await send(setPinPayload(OPAL.C_PIN_SID, pin(passwords.new))), 'Set SID password'); steps.push('SID password set');
    } else if (action === 'activate') {
      await start({ authority: OPAL.SID, challenge: pin(passwords.sid) }); steps.push('session opened (Admin SP, SID)');
      const lc = getColumn(await send(getPayload(OPAL.LockingSP, COL.LifeCycle)), COL.LifeCycle); if (lc.error) throw new Error(`Locking SP life cycle: ${lc.error}`);
      if (lc.value !== 0x08) throw new Error(`Locking SP is ${LIFECYCLE[lc.value] ?? `life cycle ${lc.value}`}, not Manufactured-Inactive; not activating`);
      steps.push('Locking SP is Manufactured-Inactive');
      ok(await send(activatePayload()), 'Activate'); steps.push('Locking SP activated');
    } else {
      await start({ sp: OPAL.LockingSP, authority: OPAL.Admin1, challenge: pin(passwords.admin1) }); steps.push('session opened (Locking SP, Admin1)');
      if (action === 'set-admin1-password') { ok(await send(setPinPayload(OPAL.C_PIN_Admin1, pin(passwords.new))), 'Set Admin1 password'); steps.push('Admin1 password set'); }
      else if (action === 'enable-locking' || action === 'disable-locking') { const on = action === 'enable-locking'; ok(await send(lockEnablePayload(range, { read: on, write: on })), 'Set lock enable'); steps.push(`range ${range}: locking ${on ? 'enabled' : 'disabled'}`); }
      else if (action === 'genkey') {
        const k = getColumn(await send(getPayload(rangeUid(range), COL.ActiveKey)), COL.ActiveKey);
        if (k.error || k.type !== 'bytes' || k.value.length !== 8) throw new Error(`ActiveKey of range ${range}: ${k.error ?? 'not an 8-byte UID'}`);
        const keyUid = k.value.toString('hex').toUpperCase(); steps.push(`range ${range} ActiveKey ${keyUid}`);
        ok(await send(genKeyPayload(keyUid)), 'GenKey'); steps.push(`range ${range}: new media key (data on the range is gone)`);
      } else { const state = { lock: 'locked', unlock: 'rw', readonly: 'ro' }[action]; ok(await send(lockStatePayload(range, state)), 'Set lock state'); steps.push(`range ${range}: ${state}`); }
    }
    return { ok: true, action, range, steps };
  } finally { await end(); }
}
