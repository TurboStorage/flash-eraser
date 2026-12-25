// Opal lock and unlock of Locking ranges, and a read of the locking state. Nothing else.
//
// Scope, fixed in code: this module builds only the frames in LOCK_CALLS (StartSession, Get, Set) and
// EndOfSession. Reads: Get on Locking-table rows, columns 3..8 (RangeStart..WriteLocked), and on
// MBRControl, columns 1..2. Writes: Set ReadLocked (7) and WriteLocked (8) on a locking range, and
// Set MBRControl Done (2) = 1 on unlock when the shadow MBR is enabled and not yet done. It never
// sends Activate, Revert, RevertSP, GenKey, a password or C_PIN write, or any Admin SP call; the test
// file checks every frame a flow sends against this list.
//
// Sources (checked 2026-12-15):
//   TCG Storage Architecture Core Specification 2.01 r1.00, text checked against the published PDF:
//   Tables 241-242 (StartSession FF02, Get 0x16, Set 0x17),
//   Table 243 and 245 (SID 00000009 00000006, Global range 00000802 00000001), section 5.2.3.1
//   (StartSession: HostChallenge named 0, HostSigningAuthority named 3), Table 226 (Locking table
//   columns 3..8), section 5.7.2.5 and Table 229 (MBRControl 00000803 00000001: Enable 1, Done 2).
//   TCG Storage Security Subsystem Class: Opal, Version 2.02 Revision 1.0 (1/24/2022), text in the Flash
//   Library (_sources/standards/tcg-storage-security-subsystem-class-opal-version-2-02-revision-1-0.md):
//     Locking SP UID 00 00 02 05 00 00 00 02 (SP table, Locking SP row "Locking", *SP1).
//     Admin1 UID 00 00 00 09 00 01 00 01 (Locking SP Table 41, Authority Table Preconfiguration; Class
//       "Admins", IsClass F). Admins class = 00 00 00 09 00 00 00 02 (Table 41 IsClass T).
//     User1 UID 00 00 00 09 00 03 00 01 (Table 41; Class "Users", IsClass F; Users = 00 00 00 09 00 03 00 00
//       class row, UserMMMM). User1 is a member of the Users class, NOT of Admins.
//     Locking_GlobalRange 00 00 08 02 00 00 00 01; Locking_Range1 00 00 08 02 00 03 00 01; generic
//       Locking_RangeNNNN 00 00 08 02 00 03 00 00 (+NN NN) (Table 46 Locking Table Preconfiguration).
//     Locking table columns (Table 46 column order, matching Core 2.01 Table 226): 3 RangeStart,
//       4 RangeLength, 5 ReadLockEnabled, 6 WriteLockEnabled, 7 ReadLocked, 8 WriteLocked, 10 ActiveKey.
//     MBRControl Set ACE: ACE_MBRControl_Admins_Set (Enable, Done, DoneOnReset) = Admins.
//   ACEs that decide access (Locking SP ACE table, Table 40):
//     ACE_Locking_Range1_Get_RangeStartToActiveKey and ACE_Locking_GlobalRange_Get_RangeStartToActiveKey:
//       BooleanExpr = Admins; ACE_Anybody gets only the CommonName column.
//     ACE_Locking_Range1_Set_RdLocked, ACE_Locking_Range1_Set_WrLocked, and the GlobalRange equivalents:
//       BooleanExpr = Admins, columns ReadLocked / WriteLocked.
//     Consequence: on a drive with the default ACEs, Admin1 can read and set ReadLocked/WriteLocked, Anybody
//       cannot read them (a per-range status needs a password), and User1 cannot read or set them. User1
//       stays selectable on purpose; a drive whose ACEs grant Users access would allow it.
//   Method and session UIDs: Core 2.01 Tables 241-242 (StartSession FF02, CloseSession FF06, Get 0x16,
//   Set 0x17); Core 2.01 Table 229 (MBRControl 00 00 08 03 00 00 00 01, Enable 1, Done 2); Core 2.01
//   section 5.2.3.1 (StartSession: HostChallenge named 0, HostSigningAuthority named 3).
//   INVALID_PARAMETER: the Opal 2.02 text defines it for unsupported values (ActiveDataRemovalMechanism Set,
//   the ACE1 note). Mapping a Get on a missing range row to INVALID_PARAMETER is NOT in the Opal text and
//   stays UNVERIFIED (range-not-found in this file).
//   A drive that refuses a read with NOT_AUTHORIZED is reported as refused, never as unlocked.
//
// Passwords: hashed the same way as the SID and Admin1 path in tcg-opal.js (sedutil PBKDF2 over the
// Identify serial, or 'none' for the bytes as typed). The hashed buffer is zeroed when the flow ends.
// A JS string cannot be wiped; the caller must not keep it.
//
// Danger: a wrong password counts against the authority's try limit, and an unknown range or a lock
// with no Admin1 password left leaves the data unreadable. Callers preview the steps first.

import { OPAL, COL, STATES, rangeUid, getPayload, setPayload, lockStatePayload, pinBytes, exchange } from './tcg-opal.js';
import { TOKEN, UID, frame, decodeTokens, methodResult, parseSyncSession, startSessionPayload, endSessionPayload } from './tcg-session.js';
import { SYSTEM_MOUNT_POINTS } from '../linux/linux-system-use.js';

export const LOCK_UID = Object.freeze({
  LockingSP: OPAL.LockingSP, // Opal 2.02 SP table: 00 00 02 05 00 00 00 02 "Locking"
  MBRControl: '0000080300000001', // Core 2.01 Table 229; Opal 2.02 Table 47
});
export const LOCK_AUTHORITY = Object.freeze({
  Admin1: OPAL.Admin1, // Opal 2.02 Table 41: 00 00 00 09 00 01 00 01, class Admins
  User1: '0000000900030001', // Opal 2.02 Table 41: 00 00 00 09 00 03 00 01, class Users (no default lock ACE)
});
// The complete list of what this module may send. Set is limited to the columns in LOCK_SET_COLUMNS.
export const LOCK_CALLS = Object.freeze([
  { name: 'StartSession', invoking: UID.SMUID, method: UID.StartSession },
  { name: 'Get', method: UID.Get },
  { name: 'Set', method: OPAL.Set },
]);
export const LOCK_GET_COLUMNS = Object.freeze({ range: [COL.RangeStart, COL.WriteLocked], mbr: [1, 2] });
export const LOCK_SET_COLUMNS = Object.freeze({ range: [COL.ReadLocked, COL.WriteLocked], mbr: [2] });

const STATUS_INVALID_PARAMETER = 0x0c;
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

export class LockError extends Error {
  constructor(code, message, status = null) { super(message); this.name = 'LockError'; this.code = code; this.status = status; }
}

// Refusals decided from Level 0 Discovery before any session is opened. Null when the drive may be locked.
export function lockingRefusal(discovery) {
  if (!discovery || discovery.error) return 'Level 0 Discovery not read: locking state unknown';
  const l = discovery.locking;
  if (!l) return 'no Locking feature (0002h) in Level 0 Discovery: this drive has no range locking';
  if (!l.lockingSupported) return 'Locking feature present but locking is not supported';
  if (!l.lockingEnabled) return 'locking is not enabled (Locking SP never activated): there is no range to lock';
  const ssc = discovery.ssc ?? [];
  if (!ssc.includes('Opal SSC 1.0') && !ssc.includes('Opal SSC 2.0')) return `not an Opal drive (${ssc.join(', ') || 'no SSC listed'}): this route supports Opal SSC only`;
  return null;
}

// A Boolean column: 0 false, 1 true; any other value kept raw; a missing column is null (unknown, not false).
function flag(c) {
  if (!c) return null;
  if (c.type !== 'uint') return { raw: c.type === 'bytes' ? c.value.toString('hex') : c.value };
  return c.value === 0 ? false : c.value === 1 ? true : { raw: c.value };
}

// The method status and the StartName / column / value triples of a Get reply.
export function columnsOf(payload) {
  const r = methodResult(payload);
  if (r.error) return { error: r.error, cols: {} };
  if (r.closed) return { error: 'session closed by the drive', cols: {} };
  if (r.status !== 0) return { error: r.statusName, status: r.status, cols: {} };
  const t = r.tokens, cols = {};
  for (let i = 0; i + 2 < t.length; i++) {
    if (t[i].type === 'token' && t[i].value === TOKEN.StartName && t[i + 1].type === 'uint' && (t[i + 2].type === 'uint' || t[i + 2].type === 'bytes')) cols[t[i + 1].value] = { type: t[i + 2].type, value: t[i + 2].value };
  }
  return { status: 0, cols };
}

function readCols(payload, what, notFoundCode = null) {
  const c = columnsOf(payload);
  if (c.status === undefined) throw new LockError('protocol', `${what}: ${c.error}`);
  if (c.status !== 0) throw new LockError(notFoundCode && c.status === STATUS_INVALID_PARAMETER ? notFoundCode : 'refused', `${what}: ${notFoundCode && c.status === STATUS_INVALID_PARAMETER ? 'not found on this drive' : `refused: ${c.error}`}`, c.status);
  return c.cols;
}

function setOk(payload, what) {
  const r = methodResult(payload);
  if (r.error) throw new LockError('protocol', `${what}: ${r.error}`);
  if (r.closed) throw new LockError('session-closed', `${what}: session closed by the drive`);
  if (r.status !== 0) throw new LockError('refused', `${what} refused: ${r.statusName}`, r.status);
}

const decodeRange = (range, c) => ({
  range, rangeStart: c[COL.RangeStart]?.value ?? null, rangeLength: c[COL.RangeLength]?.value ?? null,
  readLockEnabled: flag(c[COL.ReadLockEnabled]), writeLockEnabled: flag(c[COL.WriteLockEnabled]),
  readLocked: flag(c[COL.ReadLocked]), writeLocked: flag(c[COL.WriteLocked]),
});

function normalizeRanges(ranges) {
  if (!Array.isArray(ranges) || ranges.length === 0) throw new RangeError('ranges: a non-empty list');
  const list = [...new Set(ranges)].sort((a, b) => a - b);
  for (const r of list) rangeUid(r); // throws for anything outside 0..255
  return list;
}

// One session: StartSession, the body, then EndSession. EndSession is sent whenever a session was
// opened, on success, refusal, read or transport error. A refused StartSession opens nothing, so no
// EndSession is sent then. The hashed password is zeroed in every case.
async function session(transport, comId, { write, authority, password, serial, hash, sleep = pause }, body) {
  if (!LOCK_AUTHORITY[authority]) throw new RangeError('authority: Admin1 | User1');
  if (typeof password !== 'string' || password.length === 0) throw new RangeError('password needed');
  const pin = pinBytes(password, { serial, hash });
  let open = null;
  const send = async (payload) => (await exchange(transport, comId, frame(payload, { comId, tsn: open?.tsn ?? 0, hsn: open?.hsn ?? 0 }), { sleep })).payload;
  try {
    const s = parseSyncSession(await send(startSessionPayload({ sp: LOCK_UID.LockingSP, write, authority: LOCK_AUTHORITY[authority], challenge: pin })));
    if (s.error) throw new LockError('auth', s.error, s.status ?? null);
    open = s;
    return await body({ send });
  } finally {
    pin.fill(0);
    if (open) {
      try { await send(endSessionPayload()); } catch { /* the session is over either way */ }
      open = null;
    }
  }
}

// Read-only session: the lock state of each range and the shadow MBR. Nothing is set.
export async function lockingState({ transport, comId, authority = 'Admin1', password, serial = null, hash = 'sedutil', ranges = [0], sleep } = {}) {
  const list = normalizeRanges(ranges);
  return session(transport, comId, { write: false, authority, password, serial, hash, sleep }, async ({ send }) => {
    const out = { ranges: [] };
    for (const r of list) out.ranges.push(decodeRange(r, readCols(await send(getPayload(rangeUid(r), ...LOCK_GET_COLUMNS.range)), `range ${r} read`, 'range-not-found')));
    const m = readCols(await send(getPayload(LOCK_UID.MBRControl, ...LOCK_GET_COLUMNS.mbr)), 'MBRControl read');
    out.mbr = { enable: flag(m[1]), done: flag(m[2]) };
    return out;
  });
}

// Lock or unlock the listed ranges in one write session. Refused before any frame when the discovery
// does not show an enabled Opal Locking feature. After the Sets, each range is read back and must show
// the state it was set to; on unlock with the shadow MBR enabled and not done, MBRControl Done is set
// and read back.
export async function setLockState({ transport, comId, action, authority = 'Admin1', password, serial = null, hash = 'sedutil', ranges = [0], discovery = null, sleep } = {}) {
  if (action !== 'lock' && action !== 'unlock') throw new RangeError('action: lock | unlock');
  const refused = lockingRefusal(discovery);
  if (refused) throw new LockError('refused', refused);
  const list = normalizeRanges(ranges);
  const want = action === 'lock' ? STATES.locked : STATES.rw;
  return session(transport, comId, { write: true, authority, password, serial, hash, sleep }, async ({ send }) => {
    const steps = [], touched = [];
    for (const r of list) {
      const before = decodeRange(r, readCols(await send(getPayload(rangeUid(r), ...LOCK_GET_COLUMNS.range)), `range ${r} read`, 'range-not-found'));
      setOk(await send(lockStatePayload(r, action === 'lock' ? 'locked' : 'rw')), 'Set lock state');
      steps.push(`range ${r}: ${action === 'lock' ? 'locked' : 'unlocked'} (ReadLocked ${want.ReadLocked}, WriteLocked ${want.WriteLocked})`);
      touched.push({ range: r, before });
    }
    let mbr = null;
    if (action === 'unlock') {
      const m = readCols(await send(getPayload(LOCK_UID.MBRControl, ...LOCK_GET_COLUMNS.mbr)), 'MBRControl read');
      const enable = flag(m[1]), done = flag(m[2]);
      if (enable === true && done === false) {
        setOk(await send(setPayload(LOCK_UID.MBRControl, { [LOCK_SET_COLUMNS.mbr[0]]: 1 })), 'Set MBR Done');
        steps.push('shadow MBR: Done set to 1');
        const back = flag(readCols(await send(getPayload(LOCK_UID.MBRControl, ...LOCK_GET_COLUMNS.mbr)), 'MBRControl read-back')[2]);
        if (back !== true) throw new LockError('state-mismatch', `MBRControl Done reads ${back === null ? 'nothing' : JSON.stringify(back)} after Set (wanted true)`);
        mbr = { enable, doneBefore: false, doneAfter: true };
      } else {
        mbr = { enable, done, changed: false };
        steps.push(`shadow MBR: ${enable === true ? 'Done already set' : enable === false ? 'not enabled' : 'state unknown, left alone'}`);
      }
    }
    for (const t of touched) {
      const after = decodeRange(t.range, readCols(await send(getPayload(rangeUid(t.range), ...LOCK_GET_COLUMNS.range)), `range ${t.range} read-back`, 'range-not-found'));
      if (after.readLocked !== !!want.ReadLocked || after.writeLocked !== !!want.WriteLocked) {
        throw new LockError('state-mismatch', `range ${t.range}: after the Set ReadLocked ${JSON.stringify(after.readLocked)} WriteLocked ${JSON.stringify(after.writeLocked)}, wanted ${want.ReadLocked} and ${want.WriteLocked}`);
      }
      t.after = after;
    }
    // A lock only bites when ReadLockEnabled and WriteLockEnabled are both true (Opal 2.02 Table 46, columns 5 and 6).
    // This tool never sets those columns; it reports the ranges where a lock is not enforced.
    const notEnforced = action === 'lock' ? touched.filter((t) => !(t.after.readLockEnabled === true && t.after.writeLockEnabled === true)).map((t) => t.range) : [];
    if (notEnforced.length) steps.push(`range(s) ${notEnforced.join(', ')}: ReadLocked and WriteLocked read 1, but ReadLockEnabled or WriteLockEnabled is not true, so the drive does not enforce that lock. Enable columns are not set by this tool.`);
    return { ok: true, action, authority, ranges: touched, mbr, steps, notEnforced };
  });
}

// Preflight for the drive route, from the holders read (linux-drive.js holdersLinux). The OS disk
// (root, boot, swap) is refused for both lock and unlock. Lock also refuses any mounted volume or
// holder: locking under a live file system breaks it. An unreadable holder list refuses too.
const SYSTEM_MOUNTS = new Set(SYSTEM_MOUNT_POINTS);
export function lockRouteRefusal({ action, holders }) {
  if (!holders || holders.ok !== true) return 'holders not read: refusing, because a mounted or held disk cannot be ruled out';
  const mounts = (holders.volumes ?? []).flatMap((v) => v.mounts ?? []);
  const swap = Array.isArray(holders.swap) ? holders.swap.length > 0 : Boolean(holders.swap);
  if (mounts.some((m) => SYSTEM_MOUNTS.has(m)) || swap) return 'the OS disk (root, boot or swap) is refused for lock and unlock';
  if (action === 'lock' && (mounts.length > 0 || (holders.holders ?? []).length > 0)) return 'lock refused while the disk has mounted volumes or holders: unmount first';
  return null;
}

// Maps a holders read to the shape lockRouteRefusal takes. Linux (holdersLinux) already has it. Windows
// (drive-tools.js normalizeNativeHolders or the script form) lists partitions: a partition counts as mounted
// only with a drive letter or an access path (a Microsoft Reserved or unmounted partition does not block lock).
// The app's system and boot flags
// (device.system, device.boot, set by devices.js) stand for the OS disk, since the holders read cannot
// see the OS disk's mounts on Windows. A limited Windows handle read cannot rule out a holder: refused.
export function holdersForLock(platform, raw, device = {}) {
  if (!raw || raw.ok !== true) return { ok: false, error: raw?.error ?? 'holders not read' };
  if (platform === 'win32' && raw.limited) return { ok: false, error: 'holder read limited: some processes could not be checked' };
  const volumes = (raw.volumes ?? []).map((v) => ({
    path: v.path ?? v.paths?.[0] ?? (v.letter ? `${v.letter}:` : v.label ?? 'volume'),
    mounts: platform === 'win32' ? [...(v.letter ? [`${v.letter}:`] : []), ...(v.paths ?? [])] : (v.mounts ?? []),
  }));
  const swap = Array.isArray(raw.swap) ? [...raw.swap] : raw.swap === true ? ['swap'] : [];
  if (raw.stacked === null) return { ok: false, error: 'the holder lists could not be read' };
  if (device.system === true || device.boot === true) swap.push('system or boot flag');
  return { ok: true, volumes, holders: [...(raw.holders ?? []), ...(raw.stacked ?? [])], swap };
}
