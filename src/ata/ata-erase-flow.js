// SATA erase and recovery: every decision for ATA Security Erase and ATA Sanitize, shared by Windows and Linux.
// This file opens nothing. It talks only to the drive interface it is given:
//
//   identify()                          -> observation + data (the bytes that came back)
//   smartData()                         -> observation + data (SMART READ DATA)
//   sanitizeStatus()                    -> observation + cur, prev (the returned task files)
//   send(name, block, limitSeconds)     -> observation (name is a definition in ata-erase-commands.js)
//   prepareThenErase(name, block, limitSeconds)
//                                       -> { prepare, unit }; unit is null when ERASE UNIT was never issued. ERASE UNIT
//                                          is issued only when PREPARE ended cleanly, on the same handle, with nothing between.
//   readBlocks(offset, length)          -> Buffer (throws when the drive refuses)
//   writeBlocks(offset, buffer)         -> written and flushed (throws)
//   takeOffline() / bringOnline()       -> idempotent (throws)
//   savePassword(entry, secret)         -> creates the password file (administrators only) and writes it
//   findPasswords(serial)               -> [{ jobId, serial, method, createdAt, secret }]; the order of the job
//                                          records decides which is newest. A file that
//                                          cannot be read or is refused is { jobId (from its name), unreadable: true };
//                                          the call does not throw for it, and nothing deletes it
//   deletePassword(jobId) / passwordFile(jobId) -> where the file of a job is
//   showPassword(jobId, secret)         -> true once the secret channel has handed it to the app window
//   saveOriginals(key, blocks) / readOriginals(key) / deleteOriginals(key)   (deleting a key never saved succeeds)
//   writeRecord(record) / listRecords(serial)     (atomic replace by jobId; listed oldest first)
//   limits()                            -> { maxSeconds, unknownSeconds, sanitizeSeconds?, overLimitNote?, frozenNote? }
//                                          overLimitNote is added to the refusal of an estimate over maxSeconds;
//                                          frozenNote replaces the advice on clearing a frozen drive
//   now() -> milliseconds; wait(ms)
//   lost()?                             -> true once the drive can no longer be reached through this interface
//
// Job records and password entries carry driveModel and driveSize (IDENTIFY model text, accessible bytes). One
// with the drive's serial number but another model or size belongs to another drive and is left alone.
//
// An observation is { issued, ioctlOk, returnComplete, status, error } (ata-status.js).
//
// Results are reports: facts only, safe to store and to certify. A password travels only through savePassword,
// findPasswords and showPassword, always as a Secret (ata-secret.js); no result, record or error holds it.
//
// Sources: ACS-4 r14 draft 4.19 (Sanitize; 4.19.6 and 4.19.10.5 the failed state), 4.21 (Security; 4.21.4 and 4.21.8 password rules, 4.21.9 attempt
// counter), 7.32 to 7.38; hdparm 9.65 do_set_security and do_sanitize_cmd.
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { decodeAtaIdentify, decodeEraseTime } from './ata.js';
import { buildAtaWriteBlock, generatePassword } from './ata-erase-commands.js';
import { classifyAtaResult } from './ata-status.js';
import { decodeSanitizeStatus } from './ata-sanitize-status.js';
import { KEEP_POWERED, progressWatch } from '../erase/erase-notes.js';
import { BACKUP_GPT, CHECK_AGAIN, hasBackupGpt, readBackPassed } from '../erase/read-back.js';
import { Secret, scrub } from './ata-secret.js';

export const EXPERIMENTAL = 'Experimental: not yet proven on a real SATA drive';
export const METHODS = Object.freeze({
  'ata-security-erase': Object.freeze({ kind: 'security', name: 'security-erase-unit-normal', enhanced: false, expect: 'zeros-or-ones' }),
  'ata-security-erase-enhanced': Object.freeze({ kind: 'security', name: 'security-erase-unit-enhanced', enhanced: true, expect: 'any' }),
  'ata-sanitize-block': Object.freeze({ kind: 'sanitize', name: 'sanitize-block', feature: 'blockErase', expect: 'any' }),
  'ata-sanitize-crypto': Object.freeze({ kind: 'sanitize', name: 'sanitize-crypto', feature: 'cryptoScramble', expect: 'any' }),
  'ata-sanitize-overwrite': Object.freeze({ kind: 'sanitize', name: 'sanitize-overwrite', feature: 'overwrite', expect: 'zeros' }),
});

export const FROZEN_TEXT = "The drive's security is frozen, so no password can be set, changed or used. Many PCs send SECURITY FREEZE LOCK at start-up, and a restart freezes the drive again. Two ways to clear it, both by hand: put the PC to sleep and wake it, or cut the drive's power and restore it (only where the drive and port allow that with the PC on). Then choose Read again.";
export const FOREIGN_TEXT = 'The drive is protected by a password this app did not set. Enter the user or master password to unlock and disable it, or to erase the drive.';
export const TRIES_TEXT = 'The drive allows 5 wrong unlock tries, then takes no more until its power is cycled. It does not report how many are left.';

// The frozen text and what it offers, on a system that says how freezing goes there.
const frozen = (io) => {
  const note = io.limits().frozenNote;
  return note ? { text: `The drive's security is frozen, so no password can be set, changed or used. ${note}`, actions: ['read-again'], note: ` ${note}` }
    : { text: FROZEN_TEXT, actions: ['unfreeze', 'read-again'], note: '' };
};
const BLOCK = 4096;
const MIB = 1 << 20;
const DATA_READS = 64;
const VERIFY_SAMPLES = 16;
// SET PASSWORD, UNLOCK and DISABLE PASSWORD answer at once; only ERASE UNIT takes the drive's erase time.
const SECURITY_SECONDS = 60;
const SANITIZE_DEFAULT_SECONDS = 24 * 3600;
const SANITIZE_MAX_SECONDS = 48 * 3600;
const LOST = Object.freeze({ issued: true, ioctlOk: false, returnComplete: false, status: null, error: null });

const sha = (b) => createHash('sha256').update(b).digest('base64');
const norm = (s) => String(s ?? '').trim();
const securityOf = (d, word128) => Object.freeze({
  supported: d.security.supported, enabled: d.security.enabled, locked: d.security.locked, frozen: d.security.frozen,
  countExpired: d.security.countExpired, maximum: (word128 & 0x0100) !== 0, word128,
});
// A command the system rejected left nothing changed only when the security word also reads as before it.
const sameWord = (o, before, id) => o.refusedBySystem !== true || id.sec.word128 === before;
// An aborted command: the drive's own ABRT and nothing else.
const isAbort = (o) => o?.ioctlOk === true && classifyAtaResult(o, { nothingChanged: true }).state === 'refused';

export function markerBlock(nonce, offset) {
  const text = Buffer.from(`FLASH-ERASER-MARKER ${nonce} ${offset} `, 'ascii');
  const b = Buffer.alloc(BLOCK);
  for (let i = 0; i < BLOCK; i++) b[i] = text[i % text.length];
  return b;
}

// The time limit for ERASE UNIT, from the drive's own estimate. Returns { seconds, warning? } or { refuse }.
export function eraseTimeLimit(estimate, { maxSeconds, unknownSeconds, overLimitNote = '' }) {
  if (estimate.minutes === null) return { seconds: unknownSeconds, warning: 'The drive reports no erase time, and the erase shows no progress.' };
  if (estimate.atLeast && estimate.format === 'extended') return { refuse: `The drive reports more than ${estimate.minutes} minutes for the erase, longer than this system can wait.${overLimitNote ? ` ${overLimitNote}` : ''}` };
  if (estimate.atLeast) return { seconds: unknownSeconds, warning: `The drive reports more than ${estimate.minutes} minutes for the erase.` };
  const e = estimate.minutes * 60;
  if (e > maxSeconds) return { refuse: `The drive estimates ${estimate.minutes} minutes for the erase, longer than this system can wait.${overLimitNote ? ` ${overLimitNote}` : ''}` };
  return { seconds: Math.min(Math.max(2 * e, e + 1800), maxSeconds) };
}

// ---- reads ------------------------------------------------------------------------------------

// An IDENTIFY counts only when the command ended cleanly, 512 bytes came back, the checksum holds when word 255
// carries its signature, the serial is the confirmed one and Security support still reads as before.
async function readIdentify(ctx) {
  const no = (why) => ({ read: false, why });
  let o;
  try { o = await ctx.io.identify(); } catch (e) { return no(ctx.clean(e)); }
  if (classifyAtaResult(o).state !== 'sent') return no('IDENTIFY did not end cleanly');
  if (!Buffer.isBuffer(o.data) || o.data.length !== 512) return no('IDENTIFY did not return 512 bytes');
  const d = decodeAtaIdentify(o.data);
  if (d.blank) return no('IDENTIFY returned no data');
  if (d.checksum === 'bad') return no('IDENTIFY has a wrong checksum');
  if (d.inconsistent || d.packetDevice || d.incomplete) return no('IDENTIFY is inconsistent or incomplete');
  if (norm(d.strings.serial.text) !== ctx.serial) return no('IDENTIFY reports a different serial number than the confirmed drive');
  if (ctx.securitySupported !== null && d.security.supported !== ctx.securitySupported) return no('IDENTIFY no longer reports the Security feature set as before');
  const sec = securityOf(d, o.data.readUInt16LE(256));
  ctx.word128 = sec.word128;
  ctx.model = norm(d.strings.model?.text) || null;
  ctx.size = Number(d.capacity.accessibleSectors ?? 0n) * (d.sector.logicalBytes ?? 512) || null;
  return { read: true, d, sec };
}

async function readSanitize(ctx) {
  let o;
  try { o = await ctx.io.sanitizeStatus(); } catch { return { read: false }; }
  if (isAbort(o)) return o.cur?.[2] === 0x01 ? { read: false, failed: true } : { read: false };
  if (classifyAtaResult(o).state !== 'sent') return { read: false };
  const s = decodeSanitizeStatus({ cur: o.cur, prev: o.prev });
  return s.readable ? { read: true, ...s } : { read: false };
}

async function selfTestGate(ctx) {
  let o;
  try { o = await ctx.io.smartData(); } catch { o = null; }
  if (!o || classifyAtaResult(o).state !== 'sent' || !Buffer.isBuffer(o.data) || o.data.length !== 512) {
    ctx.report.warnings.push('SMART data could not be read, so a running self-test would not be seen.');
    return true;
  }
  return (o.data[363] >> 4) !== 0x0f;
}

// ---- context, record, report ------------------------------------------------------------------

// Every block read of this flow goes through here: a read of another length than asked is an error, never a block to compare.
const lengthChecked = (io) => Object.assign(Object.create(io), {
  async readBlocks(offset, length) {
    const data = await io.readBlocks(offset, length);
    if (!Buffer.isBuffer(data) || data.length !== length) throw new Error(`short read at byte ${offset} (${data?.length ?? 0} of ${length} bytes)`);
    return data;
  },
});

function context(io, serial, method) {
  const ctx = {
    io: lengthChecked(io), serial: norm(serial), securitySupported: null, secrets: new Set(), record: null, held: null, model: null, size: null, offline: false, last: null,
    report: {
      method, ok: false, sent: false, commandState: 'not-sent', label: EXPERIMENTAL, identifySerial: norm(serial), jobId: null,
      error: null, result: '', instructions: '', nextActions: [], steps: [], warnings: [], passwordMayBeSet: false,
    },
    clean(e) { return scrub(e?.message ?? e, ctx.secrets); },
    step(text) { ctx.report.steps.push(text); },
    // Whether a record or password entry with this serial number is of this drive; one without the fields is taken.
    sameModel: (x) => x.driveModel == null || ctx.model == null || x.driveModel === ctx.model,
    sameSize: (x) => x.driveSize == null || ctx.size == null || x.driveSize === ctx.size,
    mine: (x) => ctx.sameModel(x) && ctx.sameSize(x),
    other(jobId) {
      const text = `Saved data of job ${jobId} carries this serial number but another model or size. It is taken to be of another drive and is left alone. If it saved a password, that is in ${ctx.io.passwordFile(jobId)}.`;
      if (!ctx.report.warnings.includes(text)) ctx.report.warnings.push(text);
    },
    // The records a password can belong to: a changed accessible size does not take a drive's password from it.
    async passwordRecords() {
      return (await ctx.io.listRecords(ctx.serial)).filter((r) => ctx.sameModel(r));
    },
    async records() {
      const all = await ctx.io.listRecords(ctx.serial);
      for (const r of all) if (!ctx.mine(r)) ctx.other(r.jobId);
      return all.filter((r) => ctx.mine(r));
    },
    say(result, next = [], instructions = '') {
      ctx.report.result = result;
      ctx.report.nextActions = next;
      ctx.report.instructions = instructions;
    },
  };
  return ctx;
}

const persist = (ctx) => ctx.io.writeRecord(structuredClone(ctx.record));

function newRecord(ctx, method, sec) {
  const jobId = randomUUID();
  ctx.record = {
    jobId, serial: ctx.serial, driveModel: ctx.model, driveSize: ctx.size, method, createdAt: new Date(ctx.io.now()).toISOString(), securitySupported: ctx.securitySupported,
    word128: sec.word128, steps: [], markers: null, markerSet: 0, nonce: null, originals: [], originalsSaved: false,
    markersWritten: false, markersStale: false, markersRestored: false, samples: [], passwordMayBeSet: false, passwordConfirmed: false,
    contradicted: false, sanitize: null, concluded: null, finished: false, diskOffline: false,
  };
  ctx.report.jobId = jobId;
}

const stepsNamed = (record, name) => (record?.steps ?? []).filter((s) => s.name === name);
// Whether any send of this name may have reached the drive and acted.
const mayHaveRun = (record, name) => stepsNamed(record, name).some((s) => s.state === 'unknown' || s.state === 'sent');
const eraseMayHaveRun = (record) => mayHaveRun(record, 'erase-unit') || mayHaveRun(record, 'sanitize');

// Writes the intent to the record before a command that changes the drive. The state stays "unknown" until the
// command has returned, so a crash in between is read as "may have run".
async function intend(ctx, name) {
  const step = { name, state: 'unknown' };
  ctx.record.steps.push(step);
  await persist(ctx);
  return step;
}

// bySystem: the system rejected the command before the drive saw it, so it says nothing about the password.
async function settleStep(ctx, step, state, o = null) {
  step.state = state;
  if (state === 'refused' && o?.refusedBySystem === true) step.bySystem = true;
  ctx.step(`${step.name}: ${state}`);
  await persist(ctx);
}

async function sendBlock(ctx, stepName, name, secret, options, limit) {
  const block = buildAtaWriteBlock(name, secret.reveal(), options);
  try {
    if (stepName === 'set-password') ctx.record.passwordMayBeSet = true;
    const step = await intend(ctx, stepName);
    let o;
    try { o = await ctx.io.send(name, block, limit); } catch { o = LOST; }
    return { step, o };
  } finally { block.fill(0); }
}

async function goOffline(ctx) {
  await ctx.io.takeOffline();
  ctx.offline = true;
  if (ctx.record) ctx.record.diskOffline = true;
}

async function goOnline(ctx) {
  try { await ctx.io.bringOnline(); } catch (e) { ctx.offline = true; ctx.report.onlineError = ctx.clean(e); return; }
  ctx.offline = false;
  if (ctx.record) ctx.record.diskOffline = false;
  try {
    for (const r of await ctx.io.listRecords(ctx.serial)) if (r.diskOffline && r.jobId !== ctx.record?.jobId) await ctx.io.writeRecord({ ...r, diskOffline: false });
  } catch { /* the record still says offline, so the next read offers settle again */ }
}

// ---- markers, samples, read-back, restore -----------------------------------------------------

async function writeMarkers(ctx, id) {
  const size = Number(id.d.capacity.accessibleSectors ?? 0n) * (id.d.sector.logicalBytes ?? 512);
  const bases = [MIB, Math.floor(size / 2 / BLOCK) * BLOCK, size - MIB];
  if (size < 4 * MIB || new Set(bases).size !== 3) throw new Error('the drive is too small or reports no size, so no test blocks can be placed');
  // A place that already holds test data has no original to save: the block next to it is taken instead.
  const originals = [];
  const marked = [];
  for (const [i, base] of bases.entries()) {
    let offset = base;
    let data = await ctx.io.readBlocks(offset, BLOCK);
    for (let n = 0; data.toString('latin1').startsWith('FLASH-ERASER-MARKER '); n++) {
      if (n === 16) throw new Error('every place tried for a test block holds test data already');
      marked.push({ offset, data });
      offset += i === 2 ? -BLOCK : BLOCK;
      data = await ctx.io.readBlocks(offset, BLOCK);
    }
    originals.push({ offset, data: data.toString('base64') });
  }
  const offsets = originals.map((o) => o.offset);
  if (marked.length) {
    const before = (await ctx.records()).filter((r) => r.jobId !== ctx.record.jobId && r.nonce);
    const at = `at byte ${marked.map((x) => x.offset).join(', ')}`;
    ctx.report.warnings.push(marked.every(({ offset, data }) => before.some((r) => markerBlock(r.nonce, offset).equals(data)))
      ? `A test block of an earlier job is still on the drive ${at}. Its original content stays in the job folder. New test blocks are placed next to it.`
      : `A test block written by this app is still on the drive ${at}, and no record here holds what was there before, so it cannot be written back. New test blocks are placed next to it.`);
    ctx.record.earlierLeft = true;
  }
  const samples = [];
  let samplesUnread = 0;
  const blocks = Math.floor(size / BLOCK);
  const seen = new Set([...offsets, ...marked.map((x) => x.offset)]);
  for (let i = 0; i < DATA_READS; i++) {
    const offset = i === 0 ? 0 : i === 1 ? (blocks - 1) * BLOCK : (randomBytes(6).readUIntLE(0, 6) % blocks) * BLOCK;
    if (seen.has(offset)) continue;
    seen.add(offset);
    let b;
    try { b = await ctx.io.readBlocks(offset, BLOCK); } catch { samplesUnread++; continue; }
    if (b.some((x) => x !== b[0])) samples.push({ offset, sha: sha(b) });
  }
  const set = ctx.record.markerSet + 1;
  const nonce = `${ctx.record.jobId}-${set}`;
  ctx.record.markerSet = set;
  ctx.record.originals.push(nonce);
  await persist(ctx);
  await ctx.io.saveOriginals(nonce, originals);
  const back = await ctx.io.readOriginals(nonce);
  if (JSON.stringify(back) !== JSON.stringify(originals)) throw new Error('the saved copy of the test blocks did not read back');
  Object.assign(ctx.record, { markers: offsets, markerSet: set, nonce, samples, samplesUnread, originalsSaved: true, markersRestored: false, size });
  ctx.record.markersWritten = true;
  ctx.record.markersStale = false;
  delete ctx.record.blocksEnd;
  await persist(ctx);
  for (const offset of offsets) {
    const marker = markerBlock(nonce, offset);
    await ctx.io.writeBlocks(offset, marker);
    if (!(await ctx.io.readBlocks(offset, BLOCK)).equals(marker)) throw new Error('a test block did not read back');
  }
  ctx.step('test blocks written and read back');
}

async function markersIntact(ctx) {
  const r = ctx.record;
  if (!r?.markersWritten || !r.markers?.length) return false;
  try {
    for (const offset of r.markers) if (!(await ctx.io.readBlocks(offset, BLOCK)).equals(markerBlock(r.nonce, offset))) return false;
    return true;
  } catch { return false; }
}

// What the drive reads as now: partition signatures at the start and the end, and the expected pattern at the given offsets.
async function checkContents(ctx, v, size, offsets, prefix = null) {
  const head = await ctx.io.readBlocks(0, 2 * BLOCK);
  if (head[510] === 0x55 && head[511] === 0xaa) v.signatures.push('MBR 55AA');
  for (const at of [512, 4096]) if (head.toString('latin1', at, at + 8) === 'EFI PART') v.signatures.push(`GPT header at ${at}`);
  if (hasBackupGpt(await ctx.io.readBlocks(size - BLOCK, BLOCK))) v.signatures.push(BACKUP_GPT);
  for (const offset of offsets) {
    const b = await ctx.io.readBlocks(offset, BLOCK);
    v.samples++;
    const all = (x) => b.every((y) => y === x);
    const off = (v.expect === 'zeros' && !all(0)) || (v.expect === 'zeros-or-ones' && !all(0) && !all(0xff));
    if (off || (prefix && b.includes(prefix))) v.samplesOff++;
  }
}

const emptyCheck = (expect) => ({ expect, markersLeft: 0, signatures: [], samples: 0, samplesOff: 0, dataSamples: 0, dataSurvived: 0, dataUnread: 0, error: null });
const randomBlocks = (size) => Array.from({ length: VERIFY_SAMPLES }, () => (randomBytes(6).readUIntLE(0, 6) % Math.floor(size / BLOCK)) * BLOCK);

// null when no test blocks were written: there is then nothing this run can compare with.
async function readBack(ctx, expect) {
  const r = ctx.record;
  if (!r?.markersWritten || !r.markers?.length || r.markersStale) return null;
  const v = Object.assign(emptyCheck(expect), { dataUnread: r.samplesUnread ?? 0 });
  const at = [...r.markers, ...randomBlocks(r.size)];
  try {
    for (const offset of r.markers) if ((await ctx.io.readBlocks(offset, BLOCK)).equals(markerBlock(r.nonce, offset))) v.markersLeft++;
    await checkContents(ctx, v, r.size, at, Buffer.from(`FLASH-ERASER-MARKER ${r.jobId}`, 'ascii'));
    for (const s of r.samples) {
      v.dataSamples++;
      if (sha(await ctx.io.readBlocks(s.offset, BLOCK)) === s.sha) v.dataSurvived++;
    }
  } catch (e) { v.error = ctx.clean(e); }
  v.passed = readBackPassed(v, at.length);
  return v;
}

// The checks that need nothing written beforehand.
async function contentsOnly(ctx, expect) {
  const v = emptyCheck(expect);
  const size = ctx.record.size, at = [0, (Math.floor(size / BLOCK) - 1) * BLOCK, ...randomBlocks(size)];
  try { await checkContents(ctx, v, size, at); } catch (e) { v.error = ctx.clean(e); }
  v.passed = readBackPassed(v, at.length);
  return v;
}

// Puts the saved blocks back only when the record shows that no erase can have run, and every test block holds
// nothing but bytes of the marker or of its original (a partly written block is one of the two, byte by byte).
async function restoreIfNoErase(ctx) {
  const r = ctx.record;
  if (!r?.markersWritten || r.markersRestored || !r.originalsSaved || eraseMayHaveRun(r)) return;
  try {
    await goOffline(ctx);
    const originals = await ctx.io.readOriginals(r.nonce);
    if (!originals?.length) throw new Error('the saved copy of the test blocks was not found');
    for (const { offset, data } of originals) {
      const now = await ctx.io.readBlocks(offset, BLOCK);
      const was = Buffer.from(data, 'base64');
      const marker = markerBlock(r.nonce, offset);
      if (!now.every((x, i) => x === marker[i] || x === was[i])) throw new Error('a test block holds other data now, so the saved blocks are not written back');
    }
    for (const { offset, data } of originals) {
      const was = Buffer.from(data, 'base64');
      await ctx.io.writeBlocks(offset, was);
      if (!(await ctx.io.readBlocks(offset, BLOCK)).equals(was)) throw new Error('a saved block did not read back');
    }
    r.markersRestored = true;
    ctx.step('original blocks written back and read back');
    await persist(ctx);
  } catch (e) { ctx.report.restoreError = ctx.clean(e); }
}

// ---- test blocks of earlier jobs ---------------------------------------------------------------

const blocksOpen = (r) => r.markersWritten === true && !r.markersRestored && r.originalsSaved === true && Array.isArray(r.markers);

// Writes the saved blocks of one job back where the drive still holds that job's test block, or part of it. Returns
// false when a block holds other data now; that one is left.
async function putBack(ctx, record, originals) {
  let all = true;
  for (const { offset, data } of originals) {
    const was = Buffer.from(data, 'base64');
    const now = await ctx.io.readBlocks(offset, BLOCK);
    if (now.equals(was)) continue;
    const marker = markerBlock(record.nonce, offset);
    if (!now.every((x, i) => x === marker[i] || x === was[i])) { all = false; continue; }
    await ctx.io.writeBlocks(offset, was);
    if (!(await ctx.io.readBlocks(offset, BLOCK)).equals(was)) throw new Error('a saved block did not read back');
  }
  return all;
}

// Before anything saves "originals" again: the open records of this drive, newest first, since a later job may have
// saved an earlier one's test blocks. Nothing older than a job whose erase may have run is written back. current is
// the record of this run, when it is one of them. false: the drive refused, and the reason is in restoreError.
async function restoreEarlier(ctx, current = null) {
  const todo = [];
  for (const r of (await ctx.records()).reverse().map((x) => (x.jobId === current?.jobId ? current : x))) {
    if (eraseMayHaveRun(r) || r.concluded?.ok === true) break;
    if (blocksOpen(r)) todo.push(r);
  }
  if (!todo.length) return true;
  const warn = (text) => { if (!ctx.report.warnings.includes(text)) ctx.report.warnings.push(text); };
  try {
    await goOffline(ctx);
    for (const r of todo) {
      let originals;
      try { originals = await ctx.io.readOriginals(r.nonce); if (!originals?.length) throw new Error('not found'); }
      catch { warn(`The saved test blocks of job ${r.jobId} cannot be read, so they cannot be written back. 4 KiB at each of 1 MiB, the middle and 1 MiB before the end may hold test data.`); continue; }
      if (!await putBack(ctx, r, originals)) { warn(`A test block of job ${r.jobId} holds other data now; it is left as it is. The saved original stays in the job folder.`); continue; }
      r.markersRestored = true;
      ctx.step(`test blocks of job ${r.jobId} written back and read back`);
      if (r !== current) {
        r.finished = true;
        await dropOriginals(ctx, r, [r.nonce]);
      }
      await ctx.io.writeRecord(structuredClone(r));
    }
    return true;
  } catch (e) { ctx.report.restoreError = ctx.clean(e); return false; }
}

const notWrittenBack = (ctx) => `The test blocks of an earlier job could not be written back: ${ctx.report.restoreError}. Nothing was sent. Their original content stays in the job folder. Read the drive again, then read its status to write them back.`;

async function dropOriginals(ctx, record, keys) {
  for (const key of keys) {
    try {
      await ctx.io.deleteOriginals(key);
      record.originals = record.originals.filter((k) => k !== key);
      record.discardKeys = (record.discardKeys ?? []).filter((k) => k !== key);
    } catch (e) {
      record.discardKeys = [...new Set([...(record.discardKeys ?? []), key])];
      ctx.report.warnings.push(`Saved test blocks (data from before an erase) could not be deleted: ${ctx.clean(e)}`);
    }
  }
  record.originalsSaved = record.originals.length > 0;
}

// ---- passwords --------------------------------------------------------------------------------

// What a password call of the interface threw is never passed on: only its error code.
async function passwordCall(what, call) {
  try { return await call(); } catch (e) {
    const code = /^[A-Z][A-Z0-9_]{1,31}$/.test(e?.code) ? ` (${e.code})` : '';
    throw new Error(`${what}${code}`);
  }
}

// Jobs after which the drive is known to have had no password. Read before a run changes a record, and noted in the
// record, so that trying such a file by name never turns it into the drive's password.
async function disowned(ctx) {
  if (ctx.disowned) return ctx.disowned;
  const records = await ctx.passwordRecords();
  // Unproven: nothing shows that the drive has the password of this job, so it is never tried without being named.
  ctx.unproven = new Set(records.filter((r) => r.passwordUnproven === true || (r.finished === true && r.passwordMayBeSet !== true)).map((r) => r.jobId));
  const none = (r) => r.passwordNotLeft === true || (r.finished === true && r.passwordMayBeSet !== true && securityStepsClean(r));
  ctx.disowned = new Set(records.filter(none).map((r) => r.jobId));
  return ctx.disowned;
}

// A job whose record shows that SET PASSWORD was never sent. A record made for a password file alone says nothing.
const neverSent = (record) => record !== undefined && record !== null && record.passwordNoJob !== true && !mayHaveRun(record, 'set-password');
// A job that was sending its password when it stopped.
const onlyIntended = (record) => record?.passwordConfirmed !== true && stepsNamed(record, 'set-password').length > 0 && stepsNamed(record, 'set-password').every((s) => s.state === 'unknown');

// A try with a job's saved password that the drive did not accept. A command that never reached the drive is no try.
function noteTry(ctx, step, own) {
  if (own && step.state !== 'not-sent' && !step.bySystem) ctx.record.passwordTries = (ctx.record.passwordTries ?? 0) + 1;
}
const triedText = (n) => `This app has tried it ${n} time${n === 1 ? '' : 's'} without success. The drive allows 5 wrong tries in all, then takes no more until its power is cycled, and does not report how many are left.`;

// Noted in the record before a run writes it, so that the run itself does not change what is known.
async function keepDoubt(ctx, record) {
  const none = await disowned(ctx);
  for (const [flag, set] of [['passwordNotLeft', none], ['passwordUnproven', ctx.unproven]]) {
    if (set.has(record.jobId)) record[flag] = true;
    else delete record[flag];
  }
}

async function savedPassword(ctx, jobId) {
  const all = await passwordCall('the password file could not be read', () => ctx.io.findPasswords(ctx.serial));
  for (const p of all) if (!p.unreadable) ctx.secrets.add(p.secret);
  await disowned(ctx);
  const readable = all.filter((p) => !p.unreadable);
  // The job's record says which drive it was, also for an entry written without those fields.
  const stored = await ctx.io.listRecords(ctx.serial);
  const elsewhere = new Set(stored.filter((r) => !ctx.sameModel(r)).map((r) => r.jobId));
  const resizedJobs = new Set(stored.filter((r) => !ctx.sameSize(r)).map((r) => r.jobId));
  const mine = (p) => ctx.sameModel(p) && !elsewhere.has(p.jobId);
  const sized = (p) => ctx.sameSize(p) && !resizedJobs.has(p.jobId);
  for (const p of readable) if (!mine(p)) ctx.other(p.jobId);
  const own = readable.filter(mine);
  await noteUnreadable(ctx, all.filter((p) => p.unreadable));
  const warn = (text) => { if (!ctx.report.warnings.includes(text)) ctx.report.warnings.push(text); };
  if (jobId) {
    const named = own.find((p) => p.jobId === jobId) ?? null;
    if (named && !sized(named)) warn(`Job ${jobId} saved its password when this drive reported another size. It is used because the job is named.`);
    return named;
  }
  // The records are listed in the order the jobs were made; the clock a file was stamped with is not used.
  const listed = await ctx.passwordRecords();
  const records = new Map(listed.map((r) => [r.jobId, r]));
  const place = (p) => listed.findIndex((r) => r.jobId === p.jobId);
  const stale = (p) => { const r = records.get(p.jobId); return r !== undefined && (r.passwordUnproven === true || neverSent(r) || r.passwordTries > 0 || (r.finished && r.passwordMayBeSet !== true)); };
  const ordered = [...own].sort((a, b) => place(a) - place(b));
  const found = ordered.filter((p) => sized(p) && !stale(p)).at(-1) ?? null;
  const left = ordered.filter((p) => sized(p) && stale(p)).at(-1);
  const resized = ordered.filter((p) => !sized(p) && !neverSent(records.get(p.jobId))).at(-1);
  // A job whose SET PASSWORD did not end clearly may have set the password after all.
  const tries = records.get(left?.jobId)?.passwordTries ?? 0;
  const lost = records.get(left?.jobId)?.passwordNoJob === true;
  const doubtful = !found && left && !ctx.disowned.has(left.jobId) && (lost || ((tries > 0 || !securityStepsClean(records.get(left.jobId))) && mayHaveRun(records.get(left.jobId), 'set-password')));
  ctx.doubtful = found ? null : doubtful ? { ...left, why: tries ? 'a try with it did not work' : lost ? 'the record of that job was lost' : 'that job sent a password and did not end clearly', tries } : resized ? { ...resized, why: 'that job saved it when this drive reported another size' } : null;
  ctx.unsure = found !== null && onlyIntended(records.get(found.jobId));
  if (ctx.unsure) warn(`Job ${found.jobId} was sending this password when it stopped; whether it reached the drive is not known. A wrong try counts.`);
  if (doubtful) warn(`A password file of job ${left.jobId} is kept and is not tried by itself: ${ctx.io.passwordFile(left.jobId)}.`);
  if (!found && left && !tries && !doubtful) warn(`A password file of job ${left.jobId} is kept, but ${neverSent(records.get(left.jobId)) ? 'that job never sent its password' : 'the drive had no password after that job'}, so it is not tried by itself. Name that job to use it.`);
  return found;
}

const UNSURE_TEXT = 'The drive has a password. A job of this app was sending one when it stopped, and whether it arrived is not known.';

const doubtText = (jobId, why, where) => `The password may be the one of job ${jobId} of this app: ${why}. ${where} It is not tried by itself; choose Unlock and remove with that password for that job. Each wrong try counts.`;

// For a drive with a password that no job is known to have left: offers the doubtful one. false: there is none.
async function offerDoubtful(ctx) {
  const entry = ctx.doubtful;
  if (!entry) return false;
  ctx.report.jobId = entry.jobId;
  ctx.report.passwordMayBeSet = true;
  ctx.report.passwordFile = { state: 'kept', path: ctx.io.passwordFile(entry.jobId) };
  await showAgain(ctx, entry);
  const text = doubtText(entry.jobId, entry.why, `It is ${ctx.report.passwordShown ? 'shown in the app window and ' : ''}kept in ${ctx.io.passwordFile(entry.jobId)}.`);
  ctx.say(entry.tries ? `${text} ${triedText(entry.tries)}` : text, ['unlock-disable', 'enter-password'], `${text} ${entry.tries ? triedText(entry.tries) : TRIES_TEXT}`);
  return true;
}

// A file that cannot be read holds no serial: it is known to be this drive's when a job record of this drive names it.
// Each is named and left where it is, and the password can still be typed.
async function noteUnreadable(ctx, files) {
  if (!files.length) return;
  const mine = new Set((await ctx.records()).map((r) => r.jobId));
  for (const { jobId } of files) {
    const text = mine.has(jobId)
      ? `The password file of an earlier job of this drive cannot be read: ${ctx.io.passwordFile(jobId)}. It is left in place.`
      : `A password file cannot be read: ${ctx.io.passwordFile(jobId)}. It is not known whether it belongs to this drive. It is left in place.`;
    if (!ctx.report.warnings.includes(text)) ctx.report.warnings.push(text);
  }
}

// Hands the password to the app window through the secret channel. Throws unless the channel confirms it.
async function show(ctx, entry) {
  const shown = await passwordCall('the password could not be shown', () => ctx.io.showPassword(entry.jobId, entry.secret));
  if (shown !== true) throw new Error('the password could not be shown');
}

// The same for a run that ends with the password possibly set: a failure is recorded, not thrown.
async function showAgain(ctx, entry) {
  try { await show(ctx, entry); ctx.report.passwordShown = true; } catch { ctx.report.passwordShown = false; }
}

// Every security command of the job ended "sent" or "not-sent": nothing about the password is in doubt.
const securityStepsClean = (record) => record.steps.every((s) => (s.state === 'sent' || s.state === 'not-sent' || s.bySystem) && !s.unclear);

const LEFT_TEXT = 'Test blocks may still be on the drive. Their original content stays in the job folder and has not been written back.';
const blocksLeft = (record) => record?.markersWritten === true && !record.markersRestored && record.concluded?.ok !== true;
// The jobs with saved blocks not back on the drive and no later erase, newest first. erased: an erase of that job, or
// of a later one, may have run, so its blocks are never written back.
function openBlocks(records) {
  const out = [];
  let erased = false;
  for (const r of [...records].reverse()) {
    if (r.concluded?.ok === true) break;
    erased ||= eraseMayHaveRun(r);
    if (blocksOpen(r)) out.push({ r, erased });
  }
  return out;
}
const unrestored = (records) => openBlocks(records).some(({ r }) => !r.blocksEnd);

// What was found when saved blocks could not be written back. It tells of the drive as it was at that look.
function blocksText(r) {
  const { jobId, blocksEnd: { at, there, why, copy, unread } } = r;
  // Local date and time, as the job history shows them; the record keeps the ISO time.
  const when = new Date(at).toLocaleString();
  if (unread) return `When the drive was looked at on ${when}, test blocks of job ${jobId} were not written back: an erase may have run since they were written, and ${why}. Their original content stays in the job folder.`;
  const found = there.length
    ? `When the drive was looked at on ${when}, test blocks of job ${jobId} were still on it, at byte ${there.join(', ')}. Their saved original content was not written back, because ${why}.`
    : `When the drive was looked at on ${when}, it no longer held the test blocks of job ${jobId}. Their saved original content was not written back.`;
  if (copy === 'gone') return `${found} The saved copy of their original content was not found in the job folder, so this app cannot write it back.`;
  if (copy === 'unreadable') return `${found} The saved copy of their original content cannot be read. Its file is left in the job folder.`;
  return `${found} Their original content stays in the job folder, also after an overwrite of the drive. An ATA Security Erase or sanitize of this drive that this app ends with success removes it.`;
}

// The saved blocks of a job as they can be read now: 'gone' and 'unreadable' are for good, 'later' is a read that may
// still succeed.
async function savedCopy(ctx, r) {
  try {
    const originals = await ctx.io.readOriginals(r.nonce);
    return originals?.length ? { originals } : { copy: 'gone' };
  } catch (e) { return { copy: e.code === 'ENOENT' ? 'gone' : e instanceof SyntaxError ? 'unreadable' : 'later' }; }
}

// Why the saved blocks of a job can never go back, or null when they still can or a later read may show that they can.
async function neverBack(ctx, r, erased) {
  const { originals, copy } = await savedCopy(ctx, r);
  if (erased) return { why: 'an erase may have run since they were written', copy };
  if (copy) return copy === 'later' ? null : { why: 'the saved copy cannot be read', copy };
  for (const { offset, data } of originals) {
    const now = await ctx.io.readBlocks(offset, BLOCK);
    const was = Buffer.from(data, 'base64');
    const marker = markerBlock(r.nonce, offset);
    if (!now.every((x, i) => x === marker[i] || x === was[i])) return { why: 'a test block holds other data now' };
  }
  return null;
}

// A status that stays unreadable (an adapter drops the command) is tried this often before the records are closed.
const STATUS_TRIES = 2;
const UNREAD_WHY = 'the drive reports Sanitize but its status could not be read, so a running sanitize cannot be ruled out';

// Looks, on a drive that can be read, at every job whose blocks cannot go back, and records that once, so that no
// further settle is offered for it. Nothing is written to the drive and no saved copy is removed.
async function closeBlocks(ctx, id) {
  const records = (await ctx.records()).map((r) => (r.jobId === ctx.record.jobId ? ctx.record : r));
  if (!unrestored(records)) return;
  // A drive without the Sanitize feature set aborts SANITIZE STATUS, so it is not asked.
  if (id.d.sanitize.supported) {
    const s = await readSanitize(ctx);
    // A drive in the failed sanitize state answers the status with an abort that says so.
    if (!s.read && !s.failed) return closeUnread(ctx, records);
    if (!s.read || s.inProgress) return;
  }
  for (const { r, erased } of openBlocks(records)) if (!r.blocksEnd) await closeNeverBack(ctx, r, erased);
}

// Closes the record of blocks that can never go back and says so. false: they still can, or a later read may show it.
async function closeNeverBack(ctx, r, erased) {
  try {
    const never = await neverBack(ctx, r, erased);
    if (!never) return false;
    const there = [];
    for (const offset of r.markers) if ((await ctx.io.readBlocks(offset, BLOCK)).toString('latin1').startsWith(`FLASH-ERASER-MARKER ${r.jobId}`)) there.push(offset);
    r.blocksEnd = { at: new Date(ctx.io.now()).toISOString(), there, ...never };
  } catch { return false; }
  if (r !== ctx.record) await ctx.io.writeRecord(structuredClone(r));
  ctx.report.warnings = ctx.report.warnings.filter((w) => w !== LEFT_TEXT);
  ctx.report.warnings.push(blocksText(r));
  return true;
}

// The status being unreadable proves nothing about the drive: nothing is sent, written or deleted for it. Writing saved
// blocks back never depends on that status, so only those an erase may have reached are closed, after another try has
// brought nothing new. The rest stay open for "Check the drive".
async function closeUnread(ctx, records) {
  const say = (text) => {
    ctx.report.warnings = ctx.report.warnings.filter((w) => w !== LEFT_TEXT && w !== text);
    ctx.report.warnings.push(text);
  };
  for (const { r, erased } of openBlocks(records)) {
    if (r.blocksEnd) continue;
    if (!erased) {
      // Blocks that can never go back (the saved copy is lost, or a block holds other data) are closed as anywhere else.
      if (!await closeNeverBack(ctx, r, false)) say(`The test blocks of job ${r.jobId} have not been written back. Their original content stays in the job folder. "Check the drive" tries to write them back; it can be chosen again, also after the drive is moved to another port.`);
      continue;
    }
    r.statusUnread = (r.statusUnread ?? 0) + 1;
    if (r.statusUnread >= STATUS_TRIES) {
      r.blocksEnd = { at: new Date(ctx.io.now()).toISOString(), there: [], why: UNREAD_WHY, unread: true };
      say(blocksText(r));
    }
    if (r !== ctx.record) await ctx.io.writeRecord(structuredClone(r));
  }
}

// The saved blocks are pre-erase data. A run that concluded an erase removes those of every job of the drive; a
// job that ended well removes its own; a restore removes the set that went back; a delete that failed is tried again by every later run.
async function discardOriginals(ctx) {
  const record = ctx.record;
  // An erase that this run concluded: with a passed read-back, or completed without a full one.
  const erasedNow = ctx.report.ok === true || ctx.report.readBackGap != null;
  const success = erasedNow || record.concluded?.ok === true;
  for (const earlier of await ctx.records()) {
    if (earlier.jobId === record.jobId) continue;
    const keys = erasedNow ? [...earlier.originals] : [...(earlier.discardKeys ?? [])];
    if (!keys.length) continue;
    await dropOriginals(ctx, earlier, keys);
    await ctx.io.writeRecord(earlier);
  }
  const keys = success ? [...record.originals] : [...(record.discardKeys ?? []), ...(record.markersRestored ? record.originals.filter((k) => k === record.nonce) : [])];
  await dropOriginals(ctx, record, [...new Set(keys)]);
}

// Ends a run: restores what may be restored, brings a usable drive online, keeps or removes the password file and
// says whether the drive may still hold the password. Whether it may comes from IDENTIFY first, then the steps.
async function finish(ctx, { keepOffline = false } = {}) {
  const r = ctx.report;
  const record = ctx.record;
  if (!record) return r;
  const file = (state) => ({ state, path: ctx.io.passwordFile(record.jobId) });
  const held = () => (ctx.held?.jobId === record.jobId ? ctx.held : null);
  let id = null;
  try {
    id = await readIdentify(ctx);
    const usable = id.read && !id.sec.enabled && !id.sec.locked && !keepOffline;
    if (usable) await restoreIfNoErase(ctx);
    if (usable) await goOnline(ctx);
    // A job whose erase ran to an end is closed: a later check does not decide it again.
    if (!record.concluded && r.commandState === 'sent' && !r.stillRunning) record.concluded = { ok: r.ok || r.readBackGap != null, gap: r.readBackGap ?? null, at: new Date(ctx.io.now()).toISOString() };
    try { await discardOriginals(ctx); } catch (e) { r.warnings.push(`Saved test blocks could not be tidied: ${ctx.clean(e)}`); }
    let entry = null;
    try { entry = await savedPassword(ctx, record.jobId); } catch (e) { r.warnings.push(ctx.clean(e)); }
    const gone = id.read && !id.sec.enabled;
    await keepDoubt(ctx, record);
    const notOurs = record.passwordNotLeft === true;
    const sent = mayHaveRun(record, 'set-password');
    const theirs = entry !== null && (record.passwordNoJob === true || ctx.proven === record.jobId);
    const mayHold = !notOurs && (id.read ? id.sec.enabled && (sent || theirs) : sent);
    if (entry && gone && securityStepsClean(record)) {
      record.passwordMayBeSet = false;
      try { await ctx.io.deletePassword(record.jobId); r.passwordFile = file('removed'); }
      catch (e) { r.passwordFile = file('kept'); r.warnings.push(`The password file could not be deleted: ${ctx.clean(e)}`); }
    } else if (entry || mayHold) {
      r.passwordFile = file('kept');
      record.passwordMayBeSet = mayHold;
      r.passwordMayBeSet = mayHold;
      const known = entry ?? held();
      if (mayHold && known) await showAgain(ctx, known);
    }
    if (r.passwordMayBeSet) {
      r.notice = `The drive may still hold the temporary password of this job. It is ${r.passwordShown ? 'shown in the app window and ' : ''}kept in the password file: keep it until a read of the drive shows security disabled.`;
    }
    if (usable && !r.stillRunning) await closeBlocks(ctx, id);
    if (blocksLeft(record) && !r.ok && !record.blocksEnd && !r.warnings.some((w) => w.includes(`test blocks of job ${record.jobId} have not been written back`))) r.warnings.push(LEFT_TEXT);
    record.finished = true;
    // A restart of the system brings a disk back online; where the system can say so, the record follows it.
    const real = ctx.offline ? true : await ctx.io.diskOffline?.();
    record.diskOffline = real === false ? false : ctx.offline || record.diskOffline === true;
    await persist(ctx);
  } catch (e) {
    r.error ??= ctx.clean(e);
    if (mayHaveRun(record, 'set-password') && !(id?.read && !id.sec.enabled)) {
      r.passwordMayBeSet = true;
      r.passwordFile = file('kept');
      const entry = await savedPassword(ctx, record.jobId).catch(() => null) ?? held();
      if (entry) await showAgain(ctx, entry);
    }
  }
  r.markersWritten = record.markersWritten;
  // With an older test block still on an unerased drive, "restored" would not be true of the drive.
  r.markersRestored = record.markersRestored && !(record.earlierLeft === true && !r.ok);
  r.savedBlocks = record.originalsSaved ? `saved originals of job ${record.jobId}` : null;
  r.diskOffline = ctx.offline || record.diskOffline === true;
  if (r.ok) r.keepPowered = KEEP_POWERED;
  return r;
}

// Records the erase step in the fields the claim reads.
function noteErase(ctx, state, extra = {}) {
  ctx.report.commandState = state;
  ctx.report.sent = state !== 'not-sent';
  ctx.report.eraseUnit = { commandState: state, timedOut: false, possibleReset: false, status: null, ...extra };
}

// ---- Security Erase ---------------------------------------------------------------------------

// One DISABLE PASSWORD with the password this app set, and one fresh IDENTIFY.
async function removeOwnPassword(ctx, secret) {
  const before = ctx.word128;
  const { step, o } = await sendBlock(ctx, 'disable-password', 'security-disable-password', secret, {}, SECURITY_SECONDS);
  const id = await readIdentify(ctx);
  const state = classifyAtaResult(o, { nothingChanged: id.read && id.sec.enabled && sameWord(o, before, id) }).state;
  await settleStep(ctx, step, state, o);
  return state === 'sent' && id.read && !id.sec.enabled;
}

const RECOVER_TEXT = 'Read the drive again (the recovery status). If it still has a password, choose Unlock and remove the password, or Erase again. The saved password is used for both.';

// After a step that did not erase: remove the password this app set, so the drive is left as it was.
async function cleanup(ctx, secret, why, ownPassword) {
  if (ownPassword && await removeOwnPassword(ctx, secret)) {
    ctx.say(`${why} The password this run set was removed.`, ['run-again'], 'The drive is usable. Start a new erase when ready.');
    return finish(ctx);
  }
  ctx.report.error ??= `${why} The drive still has a password.`;
  ctx.say(`${why} The drive still has a password.`, ownPassword ? ['settle', 'unlock-disable', 'erase-again'] : ['enter-password'], ownPassword ? RECOVER_TEXT : FOREIGN_TEXT);
  return finish(ctx, { keepOffline: true });
}

// keepOffline is false only where the drive is known to have no password.
function unknownErase(ctx, why, { keepOffline = true } = {}) {
  ctx.report.error = `ERASE STATE UNKNOWN: ${why}`;
  ctx.say(ctx.report.error, ['wait', 'settle', 'unlock-disable', 'erase-again'],
    `Keep the drive powered for at least twice the drive's erase estimate, then read its status. ${RECOVER_TEXT}`);
  return finish(ctx, { keepOffline });
}

const NO_READ_BACK_TEXT = 'Not checked: no test blocks could be written before it, so there was no read-back.';

// proofNeeded: the command itself gave no clean result, so only a passing read-back shows that the erase ran.
async function completedSecurity(ctx, m, note, { proofNeeded = false } = {}) {
  ctx.report.securityAfter = { enabled: false };
  if (note) ctx.report.protocolNote = note;
  const v = await readBack(ctx, m.expect);
  if (v) ctx.report.verify = v;
  if (proofNeeded && !v?.passed) {
    noteErase(ctx, 'unknown', ctx.report.eraseUnit);
    ctx.report.error = 'ERASE STATE UNKNOWN: the drive has no password, but the read-back does not show that the erase ran.';
    ctx.say(ctx.report.error, ['run-again'], 'Start a new erase.');
    return finish(ctx);
  }
  if (!v) {
    ctx.report.readBackGap = 'none';
    ctx.say(`The erase completed and security is disabled. ${NO_READ_BACK_TEXT}`, [], CHECK_AGAIN);
    return finish(ctx);
  }
  ctx.report.ok = v.passed;
  if (!v.passed) ctx.report.error = 'The drive reported the erase complete but the read-back check failed.';
  ctx.say(v.passed ? 'The erase completed, security is disabled and the read-back passed.' : ctx.report.error, v.passed ? [] : ['run-again']);
  return finish(ctx);
}

// ERASE PREPARE and ERASE UNIT, then the outcome decided from a fresh IDENTIFY.
async function eraseUnit(ctx, m, before, secret, { options = {}, limit, ownPassword }) {
  const block = buildAtaWriteBlock(m.name, secret.reveal(), options);
  let step, started, r;
  try {
    step = await intend(ctx, 'erase-unit');
    started = ctx.io.now();
    try { r = await ctx.io.prepareThenErase(m.name, block, limit); } catch { r = { prepare: LOST, unit: LOST }; }
  } finally { block.fill(0); }
  const minutes = Math.round((ctx.io.now() - started) / 60000);
  const evidence = async (id) => ({ nothingChanged: id.read && id.sec.word128 === before.word128 && await markersIntact(ctx) });

  if (!r.unit) {
    await settleStep(ctx, step, 'not-sent');
    noteErase(ctx, 'not-sent');
    const id = await readIdentify(ctx);
    const prepare = classifyAtaResult(r.prepare, await evidence(id)).state;
    ctx.step(`erase prepare: ${prepare}`);
    if (!id.read) return unknownErase(ctx, 'ERASE PREPARE ran and the drive could not be read afterwards. ERASE UNIT was not sent.');
    if (prepare === 'not-sent' || prepare === 'refused') return cleanup(ctx, secret, 'ERASE PREPARE was not accepted; ERASE UNIT was not sent.', ownPassword);
    ctx.report.error = 'ERASE PREPARE did not end cleanly; ERASE UNIT was not sent.';
    ctx.say(ctx.report.error, ['settle', 'unlock-disable'], RECOVER_TEXT);
    return finish(ctx, { keepOffline: id.sec.enabled });
  }

  const id = await readIdentify(ctx);
  const got = classifyAtaResult(r.unit, await evidence(id));
  const facts = { timedOut: r.unit.ioctlOk !== true, possibleReset: got.possibleReset, status: r.unit.status, minutes };
  if (got.state === 'not-sent' || got.state === 'refused') {
    await settleStep(ctx, step, got.state, r.unit);
    noteErase(ctx, got.state, facts);
    return cleanup(ctx, secret, got.state === 'refused' ? 'The drive refused ERASE UNIT and nothing changed.' : 'ERASE UNIT was not sent.', ownPassword);
  }
  if (!id.read) {
    await settleStep(ctx, step, 'unknown');
    noteErase(ctx, 'unknown', facts);
    return unknownErase(ctx, 'the drive could not be read after ERASE UNIT; it may still be erasing.');
  }
  if (!id.sec.enabled && !id.sec.locked) {
    // Only a finished ERASE UNIT removes the password here: no DISABLE PASSWORD has been sent.
    // A command without a clean result of its own stays in doubt for the password file.
    const clean = got.state === 'sent';
    if (!clean) step.unclear = true;
    if (isAbort(r.unit)) {
      step.aborted = true;
      await settleStep(ctx, step, 'unknown');
      noteErase(ctx, 'unknown', facts);
      return unknownErase(ctx, 'the drive aborted ERASE UNIT, yet it shows no password.', { keepOffline: false });
    }
    await settleStep(ctx, step, 'sent');
    noteErase(ctx, 'sent', facts);
    return completedSecurity(ctx, m, clean ? null : 'ERASE UNIT returned no clean result; the drive shows the erase finished.', { proofNeeded: !clean });
  }
  if (got.state === 'sent') {
    ctx.record.contradicted = true;
    await settleStep(ctx, step, 'sent');
    noteErase(ctx, 'sent', facts);
    ctx.report.securityAfter = { enabled: id.sec.enabled };
    ctx.report.error = 'The drive reported the erase complete but still has the password.';
    return cleanup(ctx, secret, ctx.report.error, ownPassword);
  }
  if (isAbort(r.unit)) { step.aborted = true; noteTry(ctx, step, ownPassword); }
  await settleStep(ctx, step, 'unknown');
  noteErase(ctx, 'unknown', facts);
  const why = isAbort(r.unit)
    ? `the drive aborted ERASE UNIT and still has the password${ownPassword ? '' : ' (most likely the password is wrong)'}.`
    : 'ERASE UNIT did not end cleanly and the drive still has the password; it may still be erasing, or it stopped.';
  return unknownErase(ctx, why);
}

function refuseEarly(ctx, why, next = [], instructions = '') {
  ctx.report.error = why;
  ctx.say(why, next, instructions);
  return ctx.report;
}

async function runSecurity(ctx, m) {
  const id = await readIdentify(ctx);
  if (!id.read) return refuseEarly(ctx, `Not read: ${id.why}. Nothing was sent.`, ['read-again']);
  const sec = id.sec;
  if (!sec.supported) return refuseEarly(ctx, 'The drive does not support the Security feature set.');
  ctx.securitySupported = true;
  if (sec.frozen) { ctx.report.frozen = true; const f = frozen(ctx.io); return refuseEarly(ctx, f.text, f.actions, f.text); }
  if (sec.enabled) {
    const own = await savedPassword(ctx);
    if (own) return refuseEarly(ctx, ctx.unsure ? UNSURE_TEXT : 'The drive still has a password from an earlier job of this app.', ['settle', 'unlock-disable', 'erase-again'], RECOVER_TEXT);
    if (await offerDoubtful(ctx)) { ctx.report.error = ctx.report.result; return ctx.report; }
    return refuseEarly(ctx, FOREIGN_TEXT, ['enter-password'], `${FOREIGN_TEXT} ${TRIES_TEXT}`);
  }
  if (sec.countExpired) return refuseEarly(ctx, 'The drive has used all its password tries. Cycle its power first.', ['power-cycle', 'read-again']);
  if (m.enhanced && !id.d.security.enhancedErase) return refuseEarly(ctx, 'The drive does not support the enhanced erase.');
  const estimate = id.d.security[m.enhanced ? 'enhancedEraseTime' : 'eraseTime'];
  const tl = eraseTimeLimit(estimate, ctx.io.limits());
  if (tl.refuse) return refuseEarly(ctx, tl.refuse);
  if (tl.warning) ctx.report.warnings.push(tl.warning);
  if (!await selfTestGate(ctx)) return refuseEarly(ctx, 'A self-test is running on the drive. Wait for it or stop it first.', ['run-again']);
  if (!await restoreEarlier(ctx)) { await goOnline(ctx); return refuseEarly(ctx, notWrittenBack(ctx), ['settle']); }

  newRecord(ctx, ctx.report.method, sec);
  await persist(ctx);
  try {
    await goOffline(ctx);
    await writeMarkers(ctx, id);
    // The password is saved, read back and shown before the drive hears of it.
    const secret = new Secret(generatePassword());
    ctx.secrets.add(secret);
    const jobId = ctx.record.jobId;
    ctx.report.passwordFile = { state: 'kept', path: ctx.io.passwordFile(jobId) };
    await passwordCall('the password file could not be saved', () => ctx.io.savePassword({ jobId, serial: ctx.serial, method: ctx.report.method, createdAt: ctx.record.createdAt, driveModel: ctx.model, driveSize: ctx.size }, secret));
    const saved = await savedPassword(ctx, jobId);
    if (saved?.secret.reveal() !== secret.reveal()) throw new Error('the password file did not read back');
    await show(ctx, saved);
    ctx.held = saved;

    const { step, o } = await sendBlock(ctx, 'set-password', 'security-set-password', secret, {}, SECURITY_SECONDS);
    const after = await readIdentify(ctx);
    const state = classifyAtaResult(o, { nothingChanged: after.read && after.sec.word128 === sec.word128 && await markersIntact(ctx) }).state;
    await settleStep(ctx, step, state, o);
    if (!after.read) {
      if (state === 'not-sent') {
        ctx.say('SET PASSWORD was not sent; the drive could not be read afterwards.', ['settle'], RECOVER_TEXT);
      } else {
        ctx.report.error = 'The drive could not be read after SET PASSWORD; it may hold the password. No erase was started.';
        ctx.say(ctx.report.error, ['settle', 'unlock-disable'], RECOVER_TEXT);
      }
      return finish(ctx, { keepOffline: true });
    }
    if (!after.sec.enabled) {
      // The command ended cleanly and the drive shows no password: the two disagree, so the file is kept.
      if (state === 'sent') { step.unclear = true; ctx.report.warnings.push('SET PASSWORD ended cleanly but the drive shows no password. The password file is kept.'); }
      ctx.say(state === 'refused' && o.refusedBySystem === true ? 'The system rejected SET PASSWORD and the drive shows no change; nothing was erased.' : `The password was not set (${state}); no erase was started.`, ['run-again']);
      return finish(ctx);
    }
    ctx.record.passwordConfirmed = true;
    await persist(ctx);
    if (state !== 'sent') return await cleanup(ctx, secret, 'SET PASSWORD did not end cleanly although the drive took the password; no erase was started.', true);
    if (after.sec.locked || after.sec.frozen) {
      ctx.report.error = 'The drive shows locked or frozen after SET PASSWORD; no erase was started.';
      ctx.say(ctx.report.error, ['settle', 'unlock-disable'], RECOVER_TEXT);
      return await finish(ctx, { keepOffline: true });
    }
    return await eraseUnit(ctx, m, after.sec, secret, { limit: tl.seconds, ownPassword: true });
  } catch (e) {
    ctx.report.error = ctx.clean(e);
    if (eraseMayHaveRun(ctx.record)) return unknownErase(ctx, ctx.report.error);
    ctx.say(`The run stopped before the erase: ${ctx.report.error}`, ['settle'], RECOVER_TEXT);
    return finish(ctx);
  }
}

// ---- Sanitize ---------------------------------------------------------------------------------

const AGAIN_TEXT = "The drive's last sanitize failed. Until one succeeds it refuses reads and writes and takes a new sanitize: start any sanitize the drive supports.";
const NO_COMPARE_TEXT = 'No read-back comparison was possible: the drive refused reads and writes before this sanitize (its previous one had failed), so no test blocks could be written and no old data sampled.';
const RUNNING_TEXT = 'Keep the drive powered. A sanitize cannot be cancelled and goes on after a power cycle. Do not restore anything; read the status again later.';

function sanitizeUnknown(ctx, why) {
  ctx.report.error = `ERASE STATE UNKNOWN: ${why}`;
  ctx.say(ctx.report.error, ['wait', 'settle', ctx.record.sanitize?.fromFailed ? 'sanitize-again' : 'run-again'], `${RUNNING_TEXT} If the status shows no sanitize running or completed, start a new erase. The saved test blocks stay in the job folder.`);
  return finish(ctx, { keepOffline: true });
}

// Decides a sanitize job from a status reading in which nothing is running.
async function concludeSanitize(ctx, m, s, { release = false } = {}) {
  const rec = ctx.record;
  const sent = stepsNamed(rec, 'sanitize').at(-1)?.state === 'sent';
  const final = s.failed ? { abrt: true } : { completedOk: s.completedOk, inProgress: false };
  ctx.report.sanitize = { final, armed: rec.sanitize?.armed ?? null, seenInProgress: rec.sanitize?.seenInProgress === true };
  const fromFailed = rec.sanitize?.fromFailed === true;
  // The drive was in the failed state before this job: reading it again says nothing about this job's command.
  if (s.failed && (!fromFailed || sent || rec.sanitize?.seenInProgress === true)) {
    noteErase(ctx, 'sent');
    ctx.report.ok = false;
    ctx.report.error = 'The sanitize failed.';
    ctx.say(`The sanitize failed. ${AGAIN_TEXT}`, ['sanitize-again'], AGAIN_TEXT);
    return finish(ctx);
  }
  const ran = rec.sanitize?.seenInProgress === true || sent;
  if (s.failed || !s.completedOk || !ran) {
    noteErase(ctx, 'unknown');
    ctx.report.error = `ERASE STATE UNKNOWN: ${s.failed ? 'the drive still reads as failed, as before this job, and nothing shows that the sanitize of this job ran.' : 'the drive reports no sanitize running, and nothing shows that the one of this job ran.'}`;
    // A settle that reads no sanitize running brings the disk online; the run that sent the command does not.
    const free = release && !s.failed;
    const next = s.failed ? ['sanitize-again'] : free ? ['run-again'] : ['settle', 'run-again'];
    ctx.say(ctx.report.error, next, s.failed ? AGAIN_TEXT : `${free ? 'No sanitize is running, so the disk is brought online. Start a new erase.' : ctx.io.limits().holdEndsWithRun ? 'Do not mount or write the disk until its state is known. Read the status (settle), or start a new erase.' : 'At the end of this run the disk is offline. Read the status (settle) to bring it online, or start a new erase.'} The saved test blocks of this job stay in the job folder.`);
    return finish(ctx, { keepOffline: !free });
  }
  noteErase(ctx, 'sent');
  const id = await readIdentify(ctx);
  if (!id.read || id.sec.enabled || id.sec.locked) {
    ctx.report.ok = false;
    ctx.report.error = id.read ? 'The sanitize completed but the drive still shows security enabled.' : `The sanitize completed but the drive could not be read: ${id.why}.`;
    ctx.say(ctx.report.error, id.read ? ['enter-password'] : ['read-again', 'settle']);
    return finish(ctx, { keepOffline: true });
  }
  ctx.report.securityAfter = { enabled: false };
  let v = await readBack(ctx, m.expect);
  if (v) ctx.report.verify = v;
  if (fromFailed) {
    // Without test blocks a pass is not a read-back: it is kept apart, and only a failure counts against the drive.
    v = await contentsOnly(ctx, m.expect);
    ctx.report.contentsCheck = v;
    ctx.report.readBackNote = NO_COMPARE_TEXT;
    if (!v.passed) ctx.report.verify = v;
  }
  // Without test blocks there is nothing to compare with: not checked, or partly where the drive's contents were read.
  if (!v || (fromFailed && v.passed)) {
    ctx.report.readBackGap = v ? 'partial' : 'none';
    ctx.say(v ? `The sanitize completed. Partly checked: no partition signature${m.expect === 'any' ? '' : ' and no wrong pattern'} was read. ${NO_COMPARE_TEXT}` : `The sanitize completed. ${NO_READ_BACK_TEXT}`, [], CHECK_AGAIN);
    return finish(ctx);
  }
  ctx.report.ok = v.passed;
  if (!v.passed) ctx.report.error = 'The drive reported the sanitize complete but the read-back check failed.';
  ctx.say(v.passed ? 'The sanitize completed and the read-back passed.' : ctx.report.error, v.passed ? [] : ['run-again']);
  return finish(ctx);
}

// Polls until the drive no longer reports a running sanitize, or the time limit passes.
async function followSanitize(ctx, m, first = null) {
  const limit = Math.min(ctx.io.limits().sanitizeSeconds ?? SANITIZE_DEFAULT_SECONDS, SANITIZE_MAX_SECONDS) * 1000;
  const started = ctx.io.now();
  const watch = progressWatch(null);
  let s = first;
  let delay = 1000;
  for (;;) {
    if (!s) { await ctx.io.wait(delay); delay = 10000; s = await readSanitize(ctx); }
    if (s.failed) return concludeSanitize(ctx, m, s);
    if (s.read && !s.inProgress) return concludeSanitize(ctx, m, s);
    if (s.read) {
      if (!ctx.record.sanitize.seenInProgress) { ctx.record.sanitize.seenInProgress = true; await persist(ctx); }
      if (s.progress !== null) watch.read(Math.floor((s.progress * 100) / 0x10000), ctx.io.now());
      const stall = watch.stall();
      if (stall) ctx.report.stall = { percent: stall.percent, seconds: Math.round(stall.seconds), text: stall.text };
    }
    if ((!s.read && ctx.io.lost?.()) || ctx.io.now() - started >= limit) break;
    s = null;
  }
  if (s.read) {
    noteErase(ctx, 'sent');
    ctx.report.stillRunning = true;
    ctx.report.sanitize = { final: null, armed: ctx.record.sanitize.armed, seenInProgress: true };
    ctx.say(`The sanitize is still running in the drive. ${ctx.report.stall?.text ?? ''}`.trim(), ['wait', 'settle'], RUNNING_TEXT);
    return finish(ctx, { keepOffline: true });
  }
  noteErase(ctx, 'unknown');
  return sanitizeUnknown(ctx, 'the sanitize status could not be read within the time limit.');
}

async function runSanitize(ctx, m) {
  const id = await readIdentify(ctx);
  if (!id.read) return refuseEarly(ctx, `Not read: ${id.why}. Nothing was sent.`, ['read-again']);
  ctx.securitySupported = id.sec.supported;
  if (!id.d.sanitize.supported || !id.d.sanitize[m.feature]) return refuseEarly(ctx, 'The drive does not report this sanitize action.');
  if (id.sec.locked) return refuseEarly(ctx, 'The drive is locked. Unlock it first.', ['enter-password', 'unlock-disable']);
  const before = await readSanitize(ctx);
  // After a failed sanitize the drive takes any supported sanitize operation (ACS-4 r14 4.19.10.5, 4.19.6). With the
  // FAILURE MODE bit clear, as every command here is sent, it is not aborted for the failure mode policy (4.19.8).
  // That state refuses reads, writes, SMART READ DATA and DISABLE PASSWORD, so none of them is tried.
  const failed = before.failed === true;
  // A sanitize need not clear a password (ACS-4 r14 4.19.5), so a drive that has one is not started on, unless it is
  // in the failed state, where the password cannot be removed until a sanitize has succeeded.
  if (id.sec.enabled && !failed) {
    const own = await savedPassword(ctx);
    if (!own && await offerDoubtful(ctx)) { ctx.report.error = `The drive has a password set, so it must be removed before a sanitize. Nothing was written or sent. ${ctx.report.result}`; return ctx.report; }
    return refuseEarly(ctx, `The drive has a password set, so it must be removed before a sanitize. Nothing was written or sent. ${own ? RECOVER_TEXT : FOREIGN_TEXT}`,
      own ? ['unlock-disable'] : ['enter-password']);
  }
  if (!failed && !await selfTestGate(ctx)) return refuseEarly(ctx, 'A self-test is running on the drive. Wait for it or stop it first.', ['run-again']);
  const refusal = (s) => failed && s.failed ? null
    : !s.read ? 'The sanitize status could not be read.'
      : s.frozen ? "Sanitize is frozen on this drive (SANITIZE FREEZE LOCK). Cut and restore the drive's power."
        : s.inProgress ? 'A sanitize is already running on this drive. Follow it with the recovery status.' : null;
  if (refusal(before)) return refuseEarly(ctx, refusal(before), before.inProgress ? ['wait', 'settle'] : ['read-again'], refusal(before));
  if (!failed && !await restoreEarlier(ctx)) { await goOnline(ctx); return refuseEarly(ctx, notWrittenBack(ctx), ['settle']); }

  newRecord(ctx, ctx.report.method, id.sec);
  ctx.record.size = Number(id.d.capacity.accessibleSectors ?? 0n) * (id.d.sector.logicalBytes ?? 512);
  await persist(ctx);
  try {
    await goOffline(ctx);
    if (!failed) await writeMarkers(ctx, id);
    const armed = await readSanitize(ctx);
    // A drive that left or entered the failed state since the first read is not sent anything: the checks made before
    // belong to the other state.
    const changed = failed !== (armed.failed === true) ? "The drive's sanitize state changed while the job was starting. Nothing was sent." : null;
    const why = changed ?? refusal(armed);
    if (why) { ctx.report.error = why; ctx.say(why, ['run-again']); return await finish(ctx); }
    // In the failed state the completed value is clear: it is cleared when a sanitize starts (4.19.7).
    ctx.record.sanitize = { armed: { completedOk: failed ? false : armed.completedOk, inProgress: false }, fromFailed: failed, seenInProgress: false };
    const step = await intend(ctx, 'sanitize');
    let o;
    try { o = await ctx.io.send(m.name, null, 60); } catch { o = LOST; }
    let state = classifyAtaResult(o).state;
    if (state === 'unknown') {
      const s = await readSanitize(ctx);
      const started = s.read && (s.inProgress || (s.completedOk && !ctx.record.sanitize.armed.completedOk));
      if (started) {
        state = 'sent';
        ctx.report.protocolNote = 'The command returned no clean result; the drive shows the sanitize started.';
        if (s.inProgress) ctx.record.sanitize.seenInProgress = true;
      } else if (isAbort(o) && s.read && s.completedOk === armed.completedOk && s.frozen === armed.frozen && await markersIntact(ctx)) {
        state = 'refused';
      } else if (o.refusedBySystem === true) {
        const after = await readIdentify(ctx);
        const unchanged = s.read && !s.inProgress && s.completedOk === armed.completedOk && s.frozen === armed.frozen
          && after.read && after.sec.word128 === id.sec.word128 && await markersIntact(ctx);
        state = classifyAtaResult(o, { nothingChanged: unchanged }).state;
      }
    }
    await settleStep(ctx, step, state, o);
    if (state === 'not-sent' || state === 'refused') {
      noteErase(ctx, state);
      ctx.report.error = state !== 'refused' ? 'The sanitize command was not sent.'
        : o.refusedBySystem === true ? 'The system rejected the sanitize and the drive shows no change.' : 'The drive refused the sanitize and nothing changed.';
      ctx.say(ctx.report.error, ['run-again']);
      return await finish(ctx);
    }
    if (state !== 'sent') { noteErase(ctx, 'unknown'); return await sanitizeUnknown(ctx, 'the sanitize command returned no clean result and the drive does not show it running.'); }
    return await followSanitize(ctx, m);
  } catch (e) {
    ctx.report.error = ctx.clean(e);
    if (eraseMayHaveRun(ctx.record)) { noteErase(ctx, 'unknown'); return sanitizeUnknown(ctx, ctx.report.error); }
    ctx.say(`The run stopped before the erase: ${ctx.report.error}`, ['settle']);
    return finish(ctx);
  }
}

// Starts one erase. serial is the serial number the operator confirmed.
async function startErase(io, { method, serial } = {}) {
  const m = METHODS[method];
  if (!m) throw new RangeError('unknown ATA erase method');
  if (!norm(serial)) throw new RangeError('the confirmed serial number is required');
  const ctx = context(io, serial, method);
  return m.kind === 'security' ? runSecurity(ctx, m) : runSanitize(ctx, m);
}

// ---- status and recovery ----------------------------------------------------------------------

async function latestRecord(ctx) {
  return (await ctx.records()).at(-1) ?? null;
}

// Reads only. Says what state the drive is in, what can be done, and gives the saved password when the drive has one set.
async function inspect(io, { serial } = {}) {
  const ctx = context(io, serial, null);
  const r = ctx.report;
  const id = await readIdentify(ctx);
  const record = await latestRecord(ctx);
  r.jobId = record?.jobId ?? null;
  const own = await savedPassword(ctx);
  if (blocksLeft(record) && record.finished) r.warnings.push(record.blocksEnd ? blocksText(record) : LEFT_TEXT);
  if (!id.read) {
    ctx.say(`Not read: ${id.why}.`, ['read-again', 'power-cycle'], 'Cycle the power of the drive, then read it again.');
    if (own) await showAgain(ctx, own);
    return r;
  }
  const sec = id.sec;
  r.security = sec;
  let sanitize = null;
  if (id.d.sanitize.supported) sanitize = await readSanitize(ctx);
  r.sanitizeStatus = sanitize;
  if (sanitize?.read && sanitize.inProgress) ctx.say('A sanitize is running.', ['wait', 'settle'], RUNNING_TEXT);
  else if (sanitize?.failed && !sec.locked) ctx.say(AGAIN_TEXT, ['sanitize-again'], AGAIN_TEXT);
  else if (sec.enabled) {
    if (own) {
      r.jobId = own.jobId;
      r.passwordMayBeSet = true;
      r.passwordFile = { state: 'kept', path: io.passwordFile(own.jobId) };
      await showAgain(ctx, own);
    }
    if (sec.frozen) ctx.say(`The drive has a password and is frozen. It reads normally now and locks again at the next power-on.${frozen(io).note}`, ['power-cycle', 'read-again'], `Cut and restore the drive's power; it then comes up locked and can be unlocked and disabled.${frozen(io).note}`);
    else if (sec.countExpired) ctx.say('All password tries are used. Cycle the drive power first.', ['power-cycle', 'read-again']);
    else if (own) ctx.say(ctx.unsure ? UNSURE_TEXT : 'The drive has a password from this app.', ['unlock-disable', 'erase-again'], RECOVER_TEXT);
    else if (await offerDoubtful(ctx)) return r;
    else ctx.say(FOREIGN_TEXT, ['enter-password'], `${FOREIGN_TEXT} ${TRIES_TEXT}${sec.maximum ? ' The drive is at level Maximum: the master password can only erase it.' : ''}`);
  } else {
    // An interrupted job, or a disk that a job left offline, is settled before anything else.
    // Where the hold ends with the run, the record alone says that a job left the disk to be settled.
    const open = record && (!record.finished || unrestored(await ctx.records())
      || ((ctx.io.limits().holdEndsWithRun || (await ctx.io.diskOffline?.()) !== false) && (await ctx.records()).some((x) => x.diskOffline)));
    if (sec.frozen) ctx.say(frozen(io).text, open ? ['settle', ...frozen(io).actions] : frozen(io).actions, frozen(io).text);
    else ctx.say('The drive has no password set.', open ? ['settle'] : []);
  }
  return r;
}

// Concludes the newest job when the drive has no password, or follows its sanitize. Sends no command that changes
// the drive; it may write the saved blocks back when no erase can have run, and brings the disk online.
async function settle(ctx, id) {
  const rec = ctx.record;
  if (!rec) { ctx.say('There is no job for this drive to settle.'); return ctx.report; }
  const m = METHODS[rec.method];
  if (rec.concluded && !id.sec.enabled) {
    ctx.report.concluded = rec.concluded;
    // A status of an old job, not a result of an erase: no claim is made from it.
    ctx.report.statusOnly = true;
    const again = rec.concluded.ok ? [] : [m?.kind === 'sanitize' && (await readSanitize(ctx)).failed ? 'sanitize-again' : 'run-again'];
    ctx.say(`This job already ended on ${rec.concluded.at}, ${!rec.concluded.ok ? 'without success' : rec.concluded.gap ? `with a completed erase that was ${rec.concluded.gap === 'none' ? 'not' : 'only partly'} checked` : 'with success'}. It is not decided again.`, again);
    return finish(ctx);
  }
  if (m?.kind === 'sanitize' && stepsNamed(rec, 'sanitize').some((s) => s.state === 'unknown' || s.state === 'sent')) {
    const s = await readSanitize(ctx);
    if (s.read && s.inProgress) return followSanitize(ctx, m, s);
    if (s.read || s.failed) return concludeSanitize(ctx, m, s, { release: true });
    noteErase(ctx, 'unknown');
    return sanitizeUnknown(ctx, 'the sanitize status could not be read.');
  }
  if (id.sec.enabled) {
    const found = await savedPassword(ctx, rec.jobId);
    const own = (await disowned(ctx)).has(rec.jobId) || neverSent(rec) ? null : found;
    noteErase(ctx, eraseMayHaveRun(rec) ? 'unknown' : 'not-sent');
    if (own && rec.passwordTries > 0) {
      ctx.doubtful = { ...own, why: 'a try with it did not work', tries: rec.passwordTries };
      await offerDoubtful(ctx);
      return finish(ctx, { keepOffline: true });
    }
    ctx.say('The drive still has a password.', own ? ['unlock-disable', 'erase-again'] : ['enter-password'], own ? RECOVER_TEXT : FOREIGN_TEXT);
    return finish(ctx, { keepOffline: true });
  }
  if (mayHaveRun(rec, 'erase-unit')) {
    // A password that was seen set, an ERASE UNIT that may have run, was not aborted, and no DISABLE: the erase can
    // have removed it. Success still needs the read-back to show the data gone.
    const aborted = stepsNamed(rec, 'erase-unit').some((x) => x.aborted);
    noteErase(ctx, 'sent', { timedOut: true });
    if (rec.passwordConfirmed && !rec.contradicted && !aborted && !mayHaveRun(rec, 'disable-password')) {
      return completedSecurity(ctx, m, 'The drive shows the erase of this job finished.', { proofNeeded: true });
    }
    noteErase(ctx, 'unknown');
    ctx.report.error = 'ERASE STATE UNKNOWN: the drive has no password, but nothing shows whether the erase of this job ran.';
    ctx.say(ctx.report.error, ['run-again'], 'Start a new erase. The saved test blocks of this job stay in the job folder.');
    return finish(ctx);
  }
  noteErase(ctx, 'not-sent');
  ctx.say('No erase was started by this job.', ['run-again']);
  return finish(ctx);
}

// The record a recovery action writes its steps to: the job of the saved password, else an unfinished job of this
// drive (its test blocks and steps still count), else a new one.
async function recoveryRecord(ctx, method, sec, own) {
  const last = (await ctx.records()).at(-1);
  ctx.record = own ? (await ctx.passwordRecords()).find((r) => r.jobId === own.jobId) ?? null : last && !last.finished ? last : null;
  if (!ctx.record) {
    newRecord(ctx, method, sec);
    if (own) Object.assign(ctx.record, { jobId: own.jobId, passwordNoJob: true });
  }
  ctx.report.jobId = ctx.record.jobId;
  await keepDoubt(ctx, ctx.record);
  ctx.record.finished = false;
  await persist(ctx);
}

// One confirmed recovery action on the drive with this serial:
//   'settle'         conclude an interrupted job (no command that changes the drive);
//   'unlock-disable' one UNLOCK when locked, then one DISABLE PASSWORD;
//   'erase-again'    one ERASE UNIT with the password the drive has (method names the erase).
// operatorPassword { secret, identifier: 'user' | 'master', bytes? } is for a drive whose password this app did not
// set. bytes: the secret holds raw bytes (given in hex) rather than typed text.
async function recover(io, { serial, action, operatorPassword = null, method = null, jobId = null } = {}) {
  if (!['settle', 'unlock-disable', 'erase-again'].includes(action)) throw new RangeError('unknown recovery action');
  if (action === 'erase-again' && METHODS[method]?.kind !== 'security') throw new RangeError('erase-again needs an ATA Security Erase method');
  if (operatorPassword) {
    if (!['user', 'master'].includes(operatorPassword.identifier)) throw new RangeError('identifier is user or master');
    if (!(operatorPassword.secret instanceof Secret)) throw new TypeError('a typed password is passed as a Secret');
    buildAtaWriteBlock('security-unlock', operatorPassword.secret.reveal(), { entered: true, raw: operatorPassword.bytes === true }).fill(0);
  }
  const ctx = context(io, serial, method);
  if (operatorPassword) ctx.secrets.add(operatorPassword.secret);
  const id = await readIdentify(ctx);
  if (!id.read) {
    const own = await savedPassword(ctx, jobId);
    ctx.report.error = `Not read: ${id.why}. Nothing was sent.`;
    ctx.say(ctx.report.error, ['read-again', 'power-cycle'], 'Cycle the power of the drive, then read it again.');
    if (own) await showAgain(ctx, own);
    return ctx.report;
  }
  ctx.securitySupported = id.sec.supported;
  const sec = id.sec;
  const own = operatorPassword ? null : await savedPassword(ctx, jobId);
  // With a typed password no file was read; what is known about the kept ones is noted before anything changes.
  if (operatorPassword) await disowned(ctx);

  if (action === 'settle' || (action === 'unlock-disable' && !sec.enabled)) {
    ctx.record = await latestRecord(ctx);
    if (ctx.record) { ctx.report.jobId = ctx.record.jobId; ctx.report.method = ctx.record.method; }
    try {
      const wrote = id.sec.locked || await restoreEarlier(ctx, ctx.record);
      const why = ctx.report.restoreError;
      const report = await settle(ctx, id);
      if (!wrote && (await ctx.records()).some((r) => blocksOpen(r) && !r.blocksEnd && !eraseMayHaveRun(r) && r.concluded?.ok !== true)) {
        report.warnings.push(`The test blocks of an earlier job could not be written back: ${why}. Their original content stays in the job folder. Read the status again to write them back.`);
        if (!report.nextActions.includes('settle')) report.nextActions = [...report.nextActions, 'settle'];
      }
      return report;
    } catch (e) {
      ctx.report.error = ctx.clean(e);
      ctx.say(`The check stopped: ${ctx.report.error}`, ['settle']);
      return finish(ctx, { keepOffline: true });
    }
  }

  const no = async (why, next, instructions = '') => {
    ctx.report.error = why;
    ctx.say(why, next, instructions);
    if (own && sec.enabled && !(await disowned(ctx)).has(own.jobId) && !neverSent((await ctx.passwordRecords()).find((r) => r.jobId === own.jobId))) { ctx.report.passwordMayBeSet = true; await showAgain(ctx, own); }
    return ctx.report;
  };
  if (!sec.supported || !sec.enabled) return no('The drive has no password set.', ['run-again']);
  const secret = operatorPassword?.secret ?? own?.secret;
  if (!secret && await offerDoubtful(ctx)) { ctx.report.error = ctx.report.result; return ctx.report; }
  if (!secret) return no(FOREIGN_TEXT, ['enter-password'], `${FOREIGN_TEXT} ${TRIES_TEXT}`);
  if (sec.frozen) return no('The drive is unlocked but frozen: it takes no security command until its power is cut and restored.', ['power-cycle', 'read-again'], frozen(io).text);
  if (sec.countExpired) return no('All password tries are used. Nothing was sent. Cycle the drive power first.', ['power-cycle', 'read-again']);
  const identifier = operatorPassword?.identifier ?? 'user';
  if (action === 'unlock-disable' && identifier === 'master' && sec.maximum) {
    return no('The drive is at level Maximum: the master password cannot unlock or disable it. It can only erase it. Nothing was sent.', ['erase-again']);
  }
  const options = { identifier, entered: operatorPassword !== null, raw: operatorPassword?.bytes === true };
  const limits = io.limits();
  let tl = null;
  const m = action === 'erase-again' ? METHODS[method] : null;
  if (m) {
    if (m.enhanced && !id.d.security.enhancedErase) return no('The drive does not support the enhanced erase.', []);
    tl = eraseTimeLimit(id.d.security[m.enhanced ? 'enhancedEraseTime' : 'eraseTime'], limits);
    if (tl.refuse) return no(tl.refuse, ['unlock-disable']);
  }

  try {
    // A locked drive cannot be read, so its earlier test blocks are looked at once it is unlocked.
    if (!sec.locked && !await restoreEarlier(ctx) && action === 'erase-again') {
      await goOnline(ctx);
      return await no(notWrittenBack(ctx), ['settle']);
    }
    await recoveryRecord(ctx, method ?? 'ata-security-erase', sec, own);
    await goOffline(ctx);
    if (action === 'erase-again') {
      ctx.record.method = method;
      ctx.record.passwordConfirmed = true;
      ctx.record.contradicted = false;
      ctx.record.concluded = null;
      delete ctx.record.blocksEnd;
      // Test blocks of an earlier attempt prove nothing about this one. A drive that can be read gets new ones; a
      // locked drive cannot be, and is then erased without a read-back.
      if (sec.locked) ctx.record.markersStale = true;
      else {
        await restoreIfNoErase(ctx);
        if (ctx.report.restoreError) {
          ctx.report.error = notWrittenBack(ctx);
          ctx.say(ctx.report.error, ['settle'], RECOVER_TEXT);
          return await finish(ctx, { keepOffline: true });
        }
        await writeMarkers(ctx, id);
      }
      await persist(ctx);
      return await eraseUnit(ctx, m, sec, secret, { options, limit: tl.seconds, ownPassword: own !== null });
    }

    if (sec.locked) {
      const { step, o } = await sendBlock(ctx, 'unlock', 'security-unlock', secret, options, SECURITY_SECONDS);
      const after = await readIdentify(ctx);
      const state = classifyAtaResult(o, { nothingChanged: after.read && after.sec.locked && sameWord(o, sec.word128, after) }).state;
      await settleStep(ctx, step, state, o);
      if (!after.read || after.sec.locked) {
        noteTry(ctx, step, own);
        const why = after.read ? 'The drive did not unlock: the password was not accepted or the command failed.' : 'The drive could not be read after UNLOCK.';
        ctx.report.error = state === 'not-sent' ? 'UNLOCK was not sent to the drive, so no password try was used.' : `${why} It was tried once and is not repeated.`;
        if (after.read) ctx.report.countExpired = after.sec.countExpired;
        ctx.say(ctx.report.error, after.read && after.sec.countExpired ? ['power-cycle'] : ['read-again'], TRIES_TEXT);
        return await finish(ctx, { keepOffline: true });
      }
      if (own) { ctx.disowned.delete(own.jobId); ctx.unproven.delete(own.jobId); ctx.proven = own.jobId; delete ctx.record.passwordTries; }
    }
    const before = ctx.word128;
    const { step, o } = await sendBlock(ctx, 'disable-password', 'security-disable-password', secret, options, SECURITY_SECONDS);
    const after = await readIdentify(ctx);
    const state = classifyAtaResult(o, { nothingChanged: after.read && after.sec.enabled && sameWord(o, before, after) }).state;
    await settleStep(ctx, step, state, o);
    if (!after.read || after.sec.enabled) {
      noteTry(ctx, step, own && ctx.proven !== own.jobId ? own : null);
      ctx.report.error = 'The password was not removed. It was tried once and is not repeated.';
      const failed = after.read && (await readSanitize(ctx)).failed === true;
      ctx.say(failed ? `${ctx.report.error} ${AGAIN_TEXT} Remove the password after that.` : ctx.report.error, failed ? ['sanitize-again'] : ['read-again'], failed ? AGAIN_TEXT : TRIES_TEXT);
      return await finish(ctx, { keepOffline: true });
    }
    if (sec.locked) await restoreEarlier(ctx, ctx.record);
    const interrupted = mayHaveRun(ctx.record, 'erase-unit');
    noteErase(ctx, interrupted ? 'unknown' : 'not-sent');
    ctx.report.ok = false;
    ctx.report.passwordRemoved = true;
    ctx.say(interrupted
      ? 'The password was removed and the drive is usable. The drive still had it, so the erase had not completed.'
      : 'The password was removed and the drive is usable. Nothing was erased by this action.', ['run-again']);
    return await finish(ctx);
  } catch (e) {
    ctx.report.error = ctx.clean(e);
    if (eraseMayHaveRun(ctx.record)) return unknownErase(ctx, ctx.report.error);
    ctx.say(`The action stopped: ${ctx.report.error}`, ['settle'], RECOVER_TEXT);
    return finish(ctx, { keepOffline: true });
  }
}

// Removes a kept password file, only after a fresh read shows the drive has no password.
async function forget(io, { serial, jobId } = {}) {
  const ctx = context(io, serial, null);
  const id = await readIdentify(ctx);
  if (!id.read) return { removed: false, reason: `Not read: ${id.why}.` };
  if (id.sec.enabled) return { removed: false, reason: 'The drive still has a password.' };
  if (!await savedPassword(ctx, jobId) || !jobId) return { removed: false, reason: 'No saved password for this job.' };
  await io.deletePassword(jobId);
  return { removed: true, reason: '' };
}

// Whatever a flow throws leaves without any password this app holds for the drive, in the message and the stack.
function guarded(flow) {
  return async (io, options = {}) => {
    // Every password the flow is given or makes is overwritten when it ends. A typed one belongs to the caller.
    const held = [];
    const tracked = {
      ...io,
      findPasswords: async (serial) => { const all = await io.findPasswords(serial); held.push(...all.filter((p) => p.secret).map((p) => p.secret)); return all; },
      savePassword: (entry, secret) => { held.push(secret); return io.savePassword(entry, secret); },
    };
    try { return await flow(tracked, options); } catch (e) {
      const secrets = [...held];
      if (options.operatorPassword?.secret instanceof Secret) secrets.push(options.operatorPassword.secret);
      try { for (const p of await io.findPasswords(norm(options.serial))) if (p.secret) secrets.push(p.secret); } catch { /* the ones already held are used */ }
      const out = new (e instanceof RangeError ? RangeError : e instanceof TypeError ? TypeError : Error)(scrub(e?.message ?? e, secrets));
      throw out;
    } finally {
      for (const secret of held) secret.wipe();
    }
  };
}

export const runAtaErase = guarded(startErase);
export const inspectAtaDrive = guarded(inspect);
export const recoverAtaDrive = guarded(recover);
export const forgetAtaPassword = guarded(forget);
