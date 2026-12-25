// Minimal TCG Storage host session (TCG Storage Architecture Core): packet framing, token
// encoding/decoding and the few calls Flash Eraser needs to erase a self-encrypting drive:
// StartSession (optionally authenticated), Get C_PIN_MSID, Revert on the Admin SP, EndSession.
//
// Byte layouts follow sedutil (Drive-Trust-Alliance/sedutil @ 5af6caf, Common/DtaCommand.cpp,
// DtaSession.cpp, DtaLexicon.h, DtaStructures.h) and were cross-checked with go-tcg-storage
// (@ 55fdf94, pkg/core). Where they differ we follow sedutil: HSN 105 encoded 81 69, short atom 81
// for 64..255, IF-SEND size rounded up to 512, base ComID from Level 0 Discovery, no Properties
// call. After Revert the TPer may answer normally (status 00) or close the session (FA or
// SMUID.CloseSession); both mean the session is over.

export const UID = Object.freeze({
  SMUID: '00000000000000FF', ThisSP: '0000000000000001', AdminSP: '0000020500000001', LockingSP: '0000020500000002',
  Anybody: '0000000900000001', SID: '0000000900000006', Admin1: '0000000900010001', PSID: '000000090001FF01',
  C_PIN_MSID: '0000000B00008402', C_PIN_SID: '0000000B00000001',
  DataRemovalMechanism: '0000110100000001',
  StartSession: '000000000000FF02', SyncSession: '000000000000FF03', CloseSession: '000000000000FF06',
  Revert: '0000000600000202', RevertSP: '0000000600000011', Get: '0000000600000016', Authenticate: '000000060000001C',
});
export const TOKEN = Object.freeze({ StartList: 0xf0, EndList: 0xf1, StartName: 0xf2, EndName: 0xf3, Call: 0xf8, EndOfData: 0xf9, EndOfSession: 0xfa, Empty: 0xff });
export const STATUS = Object.freeze({ 0x00: 'SUCCESS', 0x01: 'NOT_AUTHORIZED', 0x03: 'SP_BUSY', 0x04: 'SP_FAILED', 0x05: 'SP_DISABLED', 0x06: 'SP_FROZEN', 0x07: 'NO_SESSIONS_AVAILABLE', 0x08: 'UNIQUENESS_CONFLICT', 0x09: 'INSUFFICIENT_SPACE', 0x0a: 'INSUFFICIENT_ROWS', 0x0c: 'INVALID_PARAMETER', 0x0f: 'TPER_MALFUNCTION', 0x10: 'TRANSACTION_FAILURE', 0x11: 'RESPONSE_OVERFLOW', 0x12: 'AUTHORITY_LOCKED_OUT', 0x3f: 'FAIL' });
export const HOST_SESSION_ID = 105;

const uidBytes = (u) => { if (!/^[0-9A-F]{16}$/i.test(u)) throw new RangeError('uid'); return Buffer.from(u, 'hex'); };

// Atoms.
export function uint(v) {
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new RangeError('uint');
  if (v < 64) return Buffer.from([v]);
  if (v < 0x100) return Buffer.from([0x81, v]);
  if (v < 0x10000) { const b = Buffer.alloc(3); b[0] = 0x82; b.writeUInt16BE(v, 1); return b; }
  const b = Buffer.alloc(5); b[0] = 0x84; b.writeUInt32BE(v, 1); return b;
}
export function bytes(buf) {
  const b = Buffer.from(buf);
  if (b.length === 0) return Buffer.from([0xa1, 0x00]); // sedutil's empty string
  if (b.length < 16) return Buffer.concat([Buffer.from([0xa0 | b.length]), b]);
  if (b.length < 2048) return Buffer.concat([Buffer.from([0xd0 | ((b.length >> 8) & 7), b.length & 0xff]), b]);
  throw new RangeError('byte string too long');
}
const uidAtom = (u) => bytes(uidBytes(u));
const T = (t) => Buffer.from([t]);
const named = (n, value) => Buffer.concat([T(TOKEN.StartName), uint(n), value, T(TOKEN.EndName)]);
const statusList = () => Buffer.from([TOKEN.EndOfData, TOKEN.StartList, 0, 0, 0, TOKEN.EndList]);
const call = (invoking, method, args) => Buffer.concat([T(TOKEN.Call), uidAtom(invoking), uidAtom(method), T(TOKEN.StartList), ...args, T(TOKEN.EndList), statusList()]);

// Payloads (the SubPacket data).
export function startSessionPayload({ sp = UID.AdminSP, write = true, authority = null, challenge = null, hsn = HOST_SESSION_ID } = {}) {
  const args = [uint(hsn), uidAtom(sp), uint(write ? 1 : 0)];
  if (challenge != null) { if (!authority) throw new Error('authority needed with a challenge'); args.push(named(0, bytes(challenge)), named(3, uidAtom(authority))); }
  return call(UID.SMUID, UID.StartSession, args);
}
export const revertPayload = (sp = UID.AdminSP) => call(sp, UID.Revert, []);
// Get on C_PIN_MSID, columns 3..3 (PIN): [ [ startColumn=3, endColumn=3 ] ].
export const getMsidPayload = () => Buffer.concat([T(TOKEN.Call), uidAtom(UID.C_PIN_MSID), uidAtom(UID.Get), T(TOKEN.StartList), T(TOKEN.StartList), named(3, uint(3)), named(4, uint(3)), T(TOKEN.EndList), T(TOKEN.EndList), statusList()]);
// Pyrite 2.01 Tables 30-31: Admin SP DataRemovalMechanism row, column 1.
export const getActiveRemovalPayload = () => Buffer.concat([T(TOKEN.Call), uidAtom(UID.DataRemovalMechanism), uidAtom(UID.Get), T(TOKEN.StartList), T(TOKEN.StartList), named(3, uint(1)), named(4, uint(1)), T(TOKEN.EndList), T(TOKEN.EndList), statusList()]);
export const endSessionPayload = () => T(TOKEN.EndOfSession);

// ComPacket (20) + Packet (24) + SubPacket (12) + payload padded to 4; transfer rounded up to 512.
export function frame(payload, { comId, tsn = 0, hsn = 0 } = {}) {
  if (!Number.isInteger(comId) || comId < 0 || comId > 0xffff) throw new RangeError('comId');
  const padded = Math.ceil(payload.length / 4) * 4, dataLen = 56 + padded, total = Math.ceil(dataLen / 512) * 512;
  const b = Buffer.alloc(total);
  b.writeUInt16BE(comId, 4); b.writeUInt32BE(24 + 12 + padded, 16);
  b.writeUInt32BE(tsn, 20); b.writeUInt32BE(hsn, 24); b.writeUInt32BE(12 + padded, 40);
  b.writeUInt32BE(payload.length, 52);
  payload.copy(b, 56);
  return b;
}
// The response's ComPacket fields and its first SubPacket payload.
export function unframe(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 56) return { error: 'response shorter than the headers' };
  const comLen = buf.readUInt32BE(16), outstanding = buf.readUInt32BE(8), minTransfer = buf.readUInt32BE(12);
  if (comLen === 0) return { pending: outstanding !== 0 && minTransfer === 0, empty: true, outstanding };
  const tsn = buf.readUInt32BE(20), hsn = buf.readUInt32BE(24), pktLen = buf.readUInt32BE(40), subLen = buf.readUInt32BE(52);
  if (pktLen === 0 || subLen === 0 || 56 + subLen > buf.length) return { error: 'empty or truncated packet', tsn, hsn };
  return { tsn, hsn, payload: buf.subarray(56, 56 + subLen) };
}

// Token decoder: atoms become { type: 'uint' | 'bytes', value }, control tokens { type: 'token', value }.
export function decodeTokens(p) {
  const out = []; let i = 0;
  const take = (n) => { if (i + n > p.length) throw new Error('atom runs past the end'); const s = p.subarray(i, i + n); i += n; return s; };
  const atom = (isBytes, data) => (isBytes ? { type: 'bytes', value: Buffer.from(data) } : { type: 'uint', value: data.length ? Number(data.reduce((a, x) => (a << 8n) | BigInt(x), 0n)) : 0 });
  while (i < p.length) {
    const b = p[i++];
    if (b < 0x80) out.push({ type: 'uint', value: b & 0x3f });
    else if (b < 0xc0) out.push(atom(Boolean(b & 0x20), take(b & 0x0f)));
    else if (b < 0xe0) { const len = ((b & 7) << 8) | take(1)[0]; out.push(atom(Boolean(b & 0x10), take(len))); }
    else if (b < 0xf0) { const l = take(3); out.push(atom(Boolean(b & 0x02), take((l[0] << 16) | (l[1] << 8) | l[2]))); }
    else if (b === TOKEN.Empty) continue;
    else out.push({ type: 'token', value: b });
  }
  return out;
}

// Method result: status from the trailing list, or 'closed' when the TPer ended the session.
export function methodResult(payload) {
  const t = decodeTokens(payload);
  if (t.length && t[0].type === 'token' && t[0].value === TOKEN.EndOfSession) return { closed: true, status: 0, tokens: t };
  const isUid = (x, u) => x?.type === 'bytes' && x.value.toString('hex').toUpperCase() === u;
  if (t[0]?.value === TOKEN.Call && isUid(t[1], UID.SMUID) && isUid(t[2], UID.CloseSession)) return { closed: true, status: 0, tokens: t };
  const n = t.length;
  if (n < 5 || t[n - 1].value !== TOKEN.EndList || t[n - 5].value !== TOKEN.StartList) return { error: 'no method status list', tokens: t };
  const status = t[n - 4].value;
  return { status, statusName: STATUS[status] ?? `0x${status.toString(16)}`, tokens: t };
}
// SyncSession reply: Call SMUID SyncSession [ HSN TSN ... ].
export function parseSyncSession(payload) {
  const r = methodResult(payload); if (r.error) return r;
  if (r.closed) return { error: 'session closed instead of started' };
  if (r.status !== 0) return { error: `StartSession refused: ${r.statusName}`, status: r.status };
  const t = r.tokens, hex = (x) => x?.type === 'bytes' ? x.value.toString('hex').toUpperCase() : null;
  if (t[0].value !== TOKEN.Call || hex(t[1]) !== UID.SMUID || hex(t[2]) !== UID.SyncSession || t[3].value !== TOKEN.StartList) return { error: 'not a SyncSession reply' };
  return { hsn: t[4].value, tsn: t[5].value, status: 0 };
}
// Get C_PIN_MSID reply: [ [ name 3 = <PIN> ] ].
export function parseMsid(payload) {
  const r = methodResult(payload); if (r.error || r.status !== 0) return { error: r.error ?? `Get refused: ${r.statusName}` };
  const t = r.tokens, i = t.findIndex((x, k) => x.type === 'token' && x.value === TOKEN.StartName && t[k + 1]?.type === 'uint' && t[k + 1].value === 3);
  return i >= 0 && t[i + 2]?.type === 'bytes' ? { msid: t[i + 2].value } : { error: 'PIN column not in reply' };
}

export function parseActiveRemoval(payload) {
  const r = methodResult(payload);
  if (r.error || r.closed || r.status !== 0) return { error: r.error ?? `Get refused: ${r.statusName ?? 'session closed'}` };
  const t = r.tokens, hits = [];
  for (let i = 0; i < t.length; i++) if (t[i].type === 'token' && t[i].value === TOKEN.StartName && t[i + 1]?.type === 'uint' && t[i + 1].value === 1) hits.push(t[i + 2]);
  if (hits.length !== 1 || hits[0]?.type !== 'uint' || !Number.isInteger(hits[0].value) || hits[0].value < 0 || hits[0].value > 5) return { error: 'active mechanism missing or reserved' };
  return { activeMechanism: hits[0].value };
}
