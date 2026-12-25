// TCG erase: Revert of the Admin SP on a self-encrypting drive (Opal / Opalite / Ruby: the media
// key is regenerated = crypto erase; Pyrite 2.0: the drive's declared data removal mechanism runs).
// Not run on a real drive (experimental.js). Two flows:
//   psid  - StartSession(AdminSP, PSID authority, PSID from the drive label) -> Revert(AdminSP).
//           Works whoever owns the drive and is not stopped by Block SID (it blocks the SID authority
//           only, TCG Block SID 1.01; PSID is not mentioned there, so this is our reading).
//   msid  - only when nobody took ownership (SID PIN still equals MSID) and Block SID is not active:
//           StartSession(AdminSP) -> Get C_PIN_MSID -> EndSession -> StartSession(AdminSP, SID, MSID)
//           -> Revert(AdminSP). The MSID is sent as read (not hashed), as sedutil does for defaults.
// After Revert the TPer may reply with status 00 or end the session itself; tcgRevert returns for
// both, and the erase runners classify a session the TPer ended as unknown (win-tcg.js classifyRevert).
// The transport (Windows helper or Linux nvme-cli) is injected: { send(comId, buf), recv(comId) }.

import { StringDecoder } from 'node:string_decoder';
import { UID, startSessionPayload, revertPayload, getMsidPayload, getActiveRemovalPayload, endSessionPayload, frame, unframe, methodResult, parseSyncSession, parseMsid, parseActiveRemoval, HOST_SESSION_ID } from './tcg-session.js';

export const FLOWS = Object.freeze(['psid', 'msid']);
export const PSID_RE = /^[\x21-\x7e]{8,64}$/;

// Receive until the TPer has a response (sedutil polls every 25 ms while OutstandingData != 0).
async function exchange(t, comId, buf, { timeoutMs, sleep }) {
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

// Anonymous, read-only Admin SP session. The table's Get ACL is Anybody (Pyrite 2.01 Table 26).
export async function readActiveRemoval({ transport, comId, sleep = (ms) => new Promise((r) => setTimeout(r, ms)) }) {
  let session;
  try {
    const start = await exchange(transport, comId, frame(startSessionPayload({ write: false }), { comId }), { timeoutMs: 20000, sleep });
    session = parseSyncSession(start.payload); if (session.error) throw new Error(session.error);
    const reply = await exchange(transport, comId, frame(getActiveRemovalPayload(), { comId, tsn: session.tsn, hsn: session.hsn }), { timeoutMs: 20000, sleep });
    const result = parseActiveRemoval(reply.payload); if (result.error) throw new Error(result.error);
    return result.activeMechanism;
  } finally {
    if (session && !session.error) await exchange(transport, comId, frame(endSessionPayload(), { comId, tsn: session.tsn, hsn: session.hsn }), { timeoutMs: 20000, sleep }).catch(() => {});
  }
}

// A PSID StartSession refused with NOT_AUTHORIZED is a failed try; drives count them and, past their
// limit, answer AUTHORITY_LOCKED_OUT (status 12h) until the reset the drive declares (TCG Core 2.01:
// C_PIN TryLimit / Tries / Persistence columns; the limit is the drive's own, not read here).
const PSID_TRY_HINT = { 0x01: ' Drives limit failed PSID tries: after repeated failures the PSID authority answers AUTHORITY_LOCKED_OUT, usually until a power cycle. Check the PSID on the label before trying again.',
  0x12: ' The drive has locked the PSID authority after repeated failed tries (AUTHORITY_LOCKED_OUT). Usually a power cycle (turn the drive off and on) resets the count; the drive decides. Check the PSID on the label before trying again.' };

// The Revert(Admin SP) frame as revertFlow sends it, recognized by its payload bytes (never by its
// position): a recorder tags this send so the classifier reads the answer to the Revert itself, even
// when an EndSession follows it in the same session (win-tcg.js recordingTransport, classifyRevert).
const REVERT_ADMIN_SP = revertPayload(UID.AdminSP);
export function isRevertFrame(buf) {
  if (!Buffer.isBuffer(buf)) return false;
  const u = unframe(buf);
  return Buffer.isBuffer(u.payload) && u.payload.equals(REVERT_ADMIN_SP);
}

// endSessionOnRefusal: after a Revert the TPer refused with a well-formed status, the
// refusal error carries endSession(), which sends EndSession in that session (once, best effort, 5 s;
// it never throws and its outcome never replaces the refusal). tcgRevert does not send it itself.
// The caller sends it AFTER its read-only nothing-changed check and BEFORE any
// restore write, so (1) the check reads the drive exactly as the Revert answer left it, with no other
// host command in between, and (2) no write of ours lands while a SID/PSID-authenticated Admin SP
// session is still open. When the drive cannot be shown unchanged (state unknown) the callers send
// nothing more, EndSession included. Off by default (no endSession attached).
export async function tcgRevert(opts) {
  const revertSent = { value: false };
  try { return await revertFlow(opts, revertSent); }
  catch (e) { e.revertSent = revertSent.value; throw e; }
}
async function revertFlow({ transport, comId, flow, psid = null, timeoutMs = 600000, endSessionOnRefusal = false, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), log = () => {} }, revertSent) {
  if (!FLOWS.includes(flow)) throw new RangeError('flow');
  if (flow === 'psid' && !(typeof psid === 'string' && PSID_RE.test(psid))) throw new RangeError('PSID: 8-64 printable characters as printed on the label');
  const steps = [];
  const start = async (opts) => {
    const r = await exchange(transport, comId, frame(startSessionPayload(opts), { comId }), { timeoutMs: 20000, sleep });
    const s = parseSyncSession(r.payload);
    if (s.error) throw new Error(`${s.error}${opts.authority === UID.PSID ? PSID_TRY_HINT[s.status] ?? '' : ''}`);
    return s;
  };
  let authChallenge, authority;
  if (flow === 'msid') {
    const s = await start({ write: false });
    steps.push('session opened (Admin SP, anybody)');
    const g = await exchange(transport, comId, frame(getMsidPayload(), { comId, tsn: s.tsn, hsn: s.hsn }), { timeoutMs: 20000, sleep });
    const m = parseMsid(g.payload); if (m.error) throw new Error(m.error);
    await exchange(transport, comId, frame(endSessionPayload(), { comId, tsn: s.tsn, hsn: s.hsn }), { timeoutMs: 20000, sleep }).catch(() => null);
    steps.push(`MSID read (${m.msid.length} bytes), session closed`);
    authChallenge = m.msid; authority = UID.SID;
  } else { authChallenge = Buffer.from(psid, 'ascii'); authority = UID.PSID; }
  const s = await start({ authority, challenge: authChallenge });
  steps.push(`session opened (Admin SP, ${flow === 'psid' ? 'PSID' : 'SID with MSID'})`);
  log('revert sent');
  revertSent.value = true;
  const r = await exchange(transport, comId, frame(revertPayload(UID.AdminSP), { comId, tsn: s.tsn, hsn: s.hsn ?? HOST_SESSION_ID }), { timeoutMs, sleep });
  const res = methodResult(r.payload);
  if (res.error) throw new Error(`Revert: ${res.error}`);
  if (!res.closed && res.status !== 0) {
    const refused = new Error(`Revert refused: ${res.statusName}`);
    if (endSessionOnRefusal) {
      let once = null;
      refused.endSession = () => (once ??= exchange(transport, comId, frame(endSessionPayload(), { comId, tsn: s.tsn, hsn: s.hsn ?? HOST_SESSION_ID }), { timeoutMs: 5000, sleep })
        .then(() => ({ sent: true, error: null }), (e) => ({ sent: false, error: String(e?.message ?? e) })));
    }
    throw refused;
  }
  steps.push(res.closed ? 'Revert accepted; the drive ended the session' : 'Revert completed (status SUCCESS)');
  return { ok: true, steps };
}

// What the planner needs to decide whether a Revert here removes data. erases: true | false | null;
// Null means not known: the planner shows it as "not known", not as a blocker,
// and the method stays unavailable. Unknown is never treated as false or as true.
export function tcgEraseSupport(discovery) {
  const ssc = discovery?.ssc ?? [];
  const opalFamily = ssc.some((n) => /^(Opal SSC 2\.0|Opal SSC 1\.0|Opalite SSC|Ruby SSC)$/.test(n));
  const pyrite2 = ssc.includes('Pyrite SSC 2.0'), pyrite1 = ssc.includes('Pyrite SSC 1.0');
  const removal = discovery?.dataRemoval ?? null;
  if (opalFamily || pyrite2) {
    const enabled = discovery?.locking?.lockingEnabled;
    if (typeof enabled !== 'boolean') return { erases: null, why: 'Locking SP state not known' };
    if (enabled === false) return { erases: false, why: 'Locking is not enabled (Locking SP Manufactured-Inactive): a Revert removes no user data (Opal 2.30 5.1.2.2; Pyrite 2.01 same rule)' };
  }
  if (opalFamily) return { erases: true, how: 'crypto erase (media encryption key regenerated)' };
  if (pyrite2) {
    // Pyrite 2.01 Tables 7 and 29-31: Discovery lists supported mechanisms; the active
    // mechanism is a distinct Admin SP table value, not an offset in the descriptor.
    const names = ['overwrite', 'blockErase', 'cryptoErase', 'unmap', 'resetWritePointers', 'vendorSpecific'];
    const active = removal?.activeMechanism;
    // Not read, out of range, or not among the mechanisms the drive lists as supported: not known.
    if (!Number.isInteger(active) || active < 0 || active >= names.length || removal?.mechanisms?.[names[active]] !== true) return { erases: null, why: 'Pyrite active data removal mechanism not known' };
    if (active > 1) return { erases: false, why: `Pyrite active data removal mechanism ${names[active]} is not established as an erase` };
    return { erases: true, how: `active data removal mechanism: ${names[active]}` };
  }
  if (pyrite1) return { erases: false, why: 'Pyrite 1.0: Revert resets locking but does not remove user data' };
  if (ssc.includes('Enterprise SSC')) return { erases: false, why: 'Enterprise SSC uses a different revert model (not handled)' };
  return { erases: false, why: ssc.length ? `no data-removing Revert for ${ssc.join(', ')}` : 'no TCG security subsystem reported' };
}
export function baseComId(discovery) {
  const f = (discovery?.features ?? []).find((x) => ['0x0203', '0x0200', '0x0301', '0x0302', '0x0303', '0x0304'].includes(x.code) && x.decoded?.baseComId);
  return f ? f.decoded.baseComId : null;
}

// Secrets the CLIs accept from the environment. Child processes inherit the environment, so each CLI
// takes them out of its own environment before it starts any child (takeEnvSecrets), and helpers that
// spawn pass an environment without them (secretFreeEnv).
export const SECRET_ENV = Object.freeze(['FLASH_ERASER_PSID', 'FLASH_ERASER_SID', 'FLASH_ERASER_ADMIN1', 'FLASH_ERASER_NEW']);
export function takeEnvSecrets(env = process.env) {
  const out = {};
  for (const k of SECRET_ENV) { if (typeof env[k] === 'string') out[k] = env[k]; delete env[k]; }
  return out;
}
// A copy of env without the secrets; names compared case-insensitively (Windows environment names are).
export function secretFreeEnv(env = process.env) {
  return Object.fromEntries(Object.entries(env).filter(([k]) => !SECRET_ENV.includes(k.toUpperCase())));
}

// Reads secrets one line at a time without echo. On a terminal: raw mode while reading (nothing is
// printed but the prompt and a newline), Backspace edits, Ctrl-C cancels, raw mode is always
// restored. Piped input: plain lines (CR LF or LF). next() returns null at the end of input.
export function secretReader(stdin = process.stdin, { out = process.stderr, maxLength = 1024 } = {}) {
  const tty = Boolean(stdin.isTTY) && typeof stdin.setRawMode === 'function';
  const dec = new StringDecoder('utf8'), lines = [];
  let buf = '', ended = false, failure = null, wake = null, closed = false;
  const notify = () => { const w = wake; wake = null; w?.(); };
  const onData = (chunk) => {
    for (const ch of typeof chunk === 'string' ? chunk : dec.write(chunk)) {
      if (failure) break;
      if (tty && ch === '\x03') failure = new Error('cancelled');
      else if (tty && ch === '\x04') { if (!buf) ended = true; }
      else if (tty && (ch === '\x7f' || ch === '\b')) buf = buf.slice(0, -1);
      else if (ch === '\n' || (tty && ch === '\r')) { lines.push(buf.replace(/\r$/, '')); buf = ''; }
      else if (buf.length >= maxLength) failure = new Error('input line too long');
      else buf += ch;
    }
    notify();
  };
  const onEnd = () => { if (buf) lines.push(buf.replace(/\r$/, '')); buf = ''; ended = true; notify(); };
  const onError = (e) => { failure = e; notify(); };
  stdin.on('data', onData); stdin.on('end', onEnd); stdin.on('error', onError);
  const raw = (on) => { if (tty) { try { stdin.setRawMode(on); } catch { /* terminal gone */ } } };
  return {
    async next(prompt = '') {
      if (closed) throw new Error('reader closed');
      if (prompt) out.write(prompt);
      raw(true); stdin.resume?.();
      try {
        while (!lines.length && !ended && !failure) await new Promise((r) => { wake = r; });
        if (failure) throw failure;
        return lines.length ? lines.shift() : null;
      } finally { raw(false); stdin.pause?.(); if (tty) out.write('\n'); }
    },
    close() { if (closed) return; closed = true; stdin.off('data', onData); stdin.off('end', onEnd); stdin.off('error', onError); raw(false); stdin.pause?.(); },
  };
}

// The PSID unlocks a full erase, so keep it out of argv (visible to every process on the machine).
// "--psid -" reads one line from stdin (no echo on a terminal); FLASH_ERASER_PSID is read when --psid
// is absent and is removed from this process's environment either way.
export async function resolvePsid(value, { env = process.env, stdin = process.stdin, out = process.stderr, warn = (m) => console.error(m) } = {}) {
  const fromEnv = takeEnvSecrets(env).FLASH_ERASER_PSID;
  if (value === '-') {
    const r = secretReader(stdin, { out });
    try { value = (await r.next(stdin.isTTY ? 'PSID: ' : '')) ?? ''; } finally { r.close(); }
  } else if (value == null && fromEnv) value = fromEnv;
  else if (value != null) warn('Warning: a PSID given on the command line is visible to other processes. Prefer --psid - (read from stdin) or FLASH_ERASER_PSID.');
  value = value == null ? null : String(value).trim();
  if (value != null && !PSID_RE.test(value)) throw new Error('PSID must be 8 to 64 printable characters (as printed on the drive label).');
  return value;
}
