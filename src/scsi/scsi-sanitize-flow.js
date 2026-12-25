// SAS erase and recovery: every decision for SCSI SANITIZE, shared by Windows and Linux. This file opens nothing.
// It talks only to the drive interface it is given:
//
//   identify()              -> { inquiry, serial, deviceId, capacity, host }: the replies to 'inquiry', 'vpd-serial',
//                              'vpd-device-id' and 'read-capacity-16', and what the operating system knows:
//                              host { system: true|false|null, inUse: [reason], paths: [{ name, designator, inUse }],
//                              otherUnits: [{ name, id, inUse }], unitsKnown, partitionsUnread }. paths are the other ways
//                              to reach a disk; unitsKnown false: whether there are more logical units could not be read.
//   support(name)           -> reply to 'support-block-erase' | 'support-crypto-erase' | 'support-overwrite'
//   sanitize(name)          -> reply to 'sanitize-block-erase' | 'sanitize-crypto-erase' | 'sanitize-overwrite'
//   progress()              -> { requestSense, testUnitReady }: the two replies
//   readBlocks(lba, count)  -> reply; count logical blocks of the drive's own length in reply.data
//   writeBlocks(lba, data)  -> reply; data is a whole number of logical blocks, written and flushed
//   takeOffline({ units, failed, failedUnits }) -> every path, and with units every other logical unit, offline or
//                              held by an exclusive open. failed: this unit reports a failed sanitize, and failedUnits
//                              names the other units that do, so their partitions may not be readable. Returns
//                              [{ name, id }] of the disks the system was told to take offline, or nothing. Throws when
//                              that is not possible
//   bringOnline(taken)      -> idempotent; also brings back those of taken that are still disks of this drive
//   diskStates(taken)       -> optional: [{ name, offline: true|false|null }] of this job's disks and of taken; null: the
//                              disk is missing or is another one now. Or null
//   unitState(name)         -> optional: progress() of another logical unit of this drive
//   wait(ms), now()         -> a delay, and milliseconds
//   record(request)         -> { op: 'save', record } replaces the record with that jobId, durably;
//                              { op: 'list', serial } returns the records of a serial, oldest first
//
// A reply is { issued, ok, status, sense, data }: issued false when the command never left the host; ok false when the
// transport gave no answer from the drive (timeout, reset, host or driver error); status is the SCSI status byte;
// sense and data are Buffers or null. The command names are the definitions in scsi-commands.js, and a system layer
// sends nothing else for support() and sanitize().
//
// Results are { report }, safe to store and to certify.
//
// Sources: SBC-4 sanitize operations as reproduced in Seagate 100293068 Rev. K (3.41, and the reads after block and
// cryptographic erase in 3.41.4 and 3.41.5); sg3_utils sg_sanitize.c (polling with REQUEST SENSE).
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { SANITIZE_ACTIONS, decodeInquiry, decodeReadCapacity16, decodeSupport, decodeVpdDeviceId, decodeVpdSerial } from './scsi-commands.js';
import { STATUS, readOutcome, sanitizeState, sendOutcome } from './scsi-sense.js';
import { KEEP_POWERED, PARTITIONS_UNREAD, progressWatch } from '../erase/erase-notes.js';
import { experimentalNotice } from '../erase/experimental.js';
import { BACKUP_GPT, CHECK_AGAIN, GAP_WHY, gapText, readBackGap, readBackPassed } from '../erase/read-back.js';

export const EXPERIMENTAL = experimentalNotice('sas');
export const METHODS = Object.freeze({
  'scsi-sanitize-block': Object.freeze({ command: 'sanitize-block-erase', query: 'support-block-erase', action: SANITIZE_ACTIONS.blockErase, expect: 'any' }),
  'scsi-sanitize-crypto': Object.freeze({ command: 'sanitize-crypto-erase', query: 'support-crypto-erase', action: SANITIZE_ACTIONS.cryptoErase, expect: 'any' }),
  'scsi-sanitize-overwrite': Object.freeze({ command: 'sanitize-overwrite', query: 'support-overwrite', action: SANITIZE_ACTIONS.overwrite, expect: 'zeros' }),
});

export const DEFAULT_LIMIT_SECONDS = 48 * 3600;
const MIN_BLOCKS = 16384;
const DATA_READS = 64;
const VERIFY_SAMPLES = 16;
const MARKER_PREFIX = 'FLASH-ERASER-MARKER';

export const RUNNING_TEXT = 'Keep the drive powered. A sanitize cannot be cancelled and goes on after a power cycle. Do not restore anything; read the status again later.';
export const FAILED_TEXT = 'The sanitize failed. In this state the drive takes no reads or writes of data; it still answers identification, status and a new SANITIZE. Start a new sanitize: the drive returns to service only when one succeeds.';
const NEW_ERASE_TEXT = 'Start a new erase. The saved test blocks of the earlier job stay in its record and are not written back.';

const sha = (b) => createHash('sha256').update(b).digest('base64');
const norm = (s) => String(s ?? '').trim();

export function markerBlock(jobId, lba, blockLength) {
  const text = Buffer.from(`${MARKER_PREFIX} ${jobId} ${lba} `, 'ascii');
  const b = Buffer.alloc(blockLength);
  for (let i = 0; i < blockLength; i++) b[i] = text[i % text.length];
  return b;
}

// ---- context, record, report ------------------------------------------------------------------

function context(io, { serial, designator = null, method = null, onProgress = null, shouldStop = null }) {
  if (!norm(serial)) throw new RangeError('the confirmed serial number is required');
  const ctx = {
    io, serial: norm(serial), designator: designator || null, onProgress, shouldStop, record: null, offline: false, hold: { units: false, failed: false }, taken: [],
    report: {
      method, ok: false, sent: false, commandState: 'not-sent', label: EXPERIMENTAL, identifySerial: norm(serial), jobId: null,
      error: null, result: '', instructions: '', nextActions: [], steps: [], warnings: [],
    },
    step(text) { ctx.report.steps.push(text); },
    warn(text) { if (!ctx.report.warnings.includes(text)) ctx.report.warnings.push(text); },
    say(result, next = [], instructions = '') { Object.assign(ctx.report, { result, nextActions: next, instructions }); },
  };
  return ctx;
}

const message = (e) => String(e?.message ?? e);
const persist = (ctx) => ctx.io.record({ op: 'save', record: structuredClone(ctx.record) });
// The records of this logical unit, oldest first. Units of one drive can share a serial number.
const records = async (ctx) => (await ctx.io.record({ op: 'list', serial: ctx.serial }))
  .filter((r) => !r.designator || !ctx.designator || r.designator === ctx.designator);

// Whether the sanitize of this job may have reached the drive and acted.
const mayHaveRun = (record) => record?.send?.state === 'sent' || record?.send?.state === 'unknown';

// Disks listed by name and id, without repeats.
const disksOf = (...lists) => [...new Map(lists.flatMap((l) => l ?? []).map((d) => [`${d.name}|${d.id}`, d])).values()];

async function goOffline(ctx) {
  const took = await ctx.io.takeOffline(ctx.hold);
  ctx.offline = true;
  if (!Array.isArray(took) || !took.length) return;
  // On record, so that a later run can bring them back.
  ctx.taken = disksOf(ctx.taken, took);
  if (!ctx.record) return;
  ctx.record.offline = disksOf(ctx.record.offline, ctx.taken);
  try { await persist(ctx); } catch (e) { ctx.warn(`The job record could not be updated: ${message(e)}`); }
}

async function diskStates(ctx, taken = ctx.taken) {
  try { return (await ctx.io.diskStates?.(taken)) ?? null; } catch { return null; }
}

// Takes from the records each disk that reads online now: someone brought it back, and no later job may bring back what
// is taken offline after that. A missing disk stays on record.
async function forgetOnline(ctx, holders) {
  if (!holders.length) return;
  const states = await diskStates(ctx, disksOf(...holders.map((r) => r.offline)));
  const online = new Set((states ?? []).filter((d) => d.offline === false).map((d) => d.name));
  for (const record of holders) {
    if (!record.offline.some((d) => online.has(d.name))) continue;
    record.offline = record.offline.filter((d) => !online.has(d.name));
    try { await ctx.io.record({ op: 'save', record: structuredClone(record) }); } catch (e) { ctx.warn(`A job record could not be updated: ${message(e)}`); }
  }
}

// At the start of a job, before it takes any disk offline. current: the record the job goes on with.
async function forgetOnlineAtStart(ctx, current = null) {
  let all = [];
  try { all = await records(ctx); } catch (e) { return ctx.warn(`The job records could not be read: ${message(e)}`); }
  const holders = all.map((r) => (r.jobId === current?.jobId ? current : r)).filter((r) => r.offline?.length);
  await forgetOnline(ctx, holders);
}

const OTHER_UNITS = 'The drive reports that this sanitize also acts on its other logical units.';

// Brings back every disk that this job or an earlier one of this unit took offline.
async function goOnline(ctx) {
  let earlier = [];
  try { earlier = (await records(ctx)).filter((r) => r.jobId !== ctx.record?.jobId); } catch (e) { ctx.warn(`The earlier job records could not be read: ${message(e)}`); }
  let holders = [...(ctx.record ? [ctx.record] : []), ...earlier].filter((r) => r.offline?.length);
  // What earlier runs took comes back only from a drive that reads idle now: not from a sanitizing or unreadable one.
  if (holders.length && (await settledState(ctx)).state !== 'idle') holders = [];
  const taken = disksOf(ctx.taken, ...holders.map((r) => r.offline));
  const recorded = disksOf(...holders.map((r) => r.offline));
  const before = ctx.sayOnline && recorded.length ? await diskStates(ctx, recorded) : null;
  try { await ctx.io.bringOnline(taken); ctx.offline = false; } catch (e) { ctx.offline = true; ctx.report.onlineError = message(e); return; }
  if (before) {
    // Only a disk that was seen offline and now reads online: a recorded one may be gone or have another number.
    const was = new Set(before.filter((d) => d.offline === true).map((d) => d.name));
    const back = was.size ? ((await diskStates(ctx, recorded)) ?? []).filter((d) => d.offline === false && was.has(d.name)).map((d) => d.name) : [];
    if (back.length) ctx.warn(`Online again: ${back.join(', ')}.`);
  }
  await forgetOnline(ctx, holders);
}

// What the report says about disks that are offline. online: this run tried to bring them back.
async function noteOffline(ctx, online) {
  // Also what earlier jobs of this unit took: this one found those disks offline and took nothing.
  let earlier = [];
  try { earlier = await records(ctx); } catch (e) { ctx.warn(`The earlier job records could not be read: ${message(e)}`); }
  const known = disksOf(ctx.taken, ctx.record?.offline, ...earlier.map((r) => r.offline));
  const states = await diskStates(ctx, known);
  const names = states?.filter((d) => d.offline === true).map((d) => d.name);
  const unread = (states ?? []).filter((d) => d.offline === null).map((d) => d.name);
  if (unread.length) ctx.warn(`Whether these disks are offline could not be read: ${unread.join(', ')}.`);
  // null: nothing is seen offline and this run holds nothing offline, but not every disk could be read.
  ctx.report.diskOffline = names ? names.length > 0 || (unread.length > 0 && (ctx.offline || null)) : ctx.offline;
  ctx.report.offlineDisks = names ?? (ctx.offline ? known.map((d) => d.name) : []);
  if (!ctx.report.offlineDisks.length) return;
  const which = ctx.report.offlineDisks.join(', ');
  if (online) return ctx.warn(`The system still has these disks offline: ${which}. Bring them online in Disk Management, or with tools/prep-disk.mjs --action online.`);
  // Only what a job took is brought back by a later one.
  const taken = ctx.report.offlineDisks.filter((name) => known.some((d) => d.name === name));
  // A drive in the failed state is not brought online by a check.
  const failed = ctx.report.sanitize?.final?.failed === true || ctx.driveState === 'failed';
  const way = failed ? 'The drive reports a failed sanitize: a new erase that succeeds brings' : '“Check the drive” or a new erase brings';
  ctx.warn(`These disks are offline: ${which}.${taken.length ? ` ${way} ${taken.length < ctx.report.offlineDisks.length ? `back ${taken.join(', ')}` : taken.length === 1 ? 'it back' : 'them back'}${failed ? '' : ' when that is safe'}; Disk Management does too.` : ' No job here took them offline; Disk Management brings them online.'}`);
}

// ---- reading the drive ------------------------------------------------------------------------

const good = (r) => r?.issued === true && r.ok === true && r.status === STATUS.good;

// Identity and host facts. It counts only when the serial is the confirmed one and the designator does not differ.
// The capacity is optional: a drive that is sanitizing or has failed one may not report it.
async function readIdentity(ctx) {
  const no = (why) => ({ read: false, why });
  let r;
  try { r = await ctx.io.identify(); } catch (e) { return no(message(e)); }
  const inquiry = good(r?.inquiry) ? decodeInquiry(r.inquiry.data) : null;
  if (!inquiry) return no('the drive did not answer INQUIRY');
  const serial = good(r.serial) ? decodeVpdSerial(r.serial.data) : null;
  if (!serial) return no('the drive reports no readable serial number (VPD page 80h)');
  if (norm(serial) !== ctx.serial) return no('the drive reports a different serial number than the confirmed drive');
  const designator = good(r.deviceId) ? decodeVpdDeviceId(r.deviceId.data) : null;
  if (ctx.designator && designator !== ctx.designator) {
    return no(designator ? 'the drive reports a different designator than the confirmed drive' : 'the drive no longer reports the designator of the confirmed drive');
  }
  const capacity = good(r.capacity) ? decodeReadCapacity16(r.capacity.data) : null;
  return { read: true, inquiry, designator, capacity, host: r.host ?? {} };
}

const unitLabel = (u) => (u.id ? `${u.name} (${u.id})` : String(u.name));

// What a sanitize reaches besides this logical unit. otherUnits: REPORT SUPPORTED OPERATION CODES' answer: true, false
// (this unit only) or null (not said).
export function reachedUnits(host, otherUnits) {
  if (otherUnits === false) return { affected: false, names: [], at: [], ids: [], unread: false };
  const units = host?.otherUnits ?? [];
  // ids: what names each unit on a command line; two paths to one unit share it.
  return { affected: otherUnits, names: units.map(unitLabel).sort(), at: units.map((u) => String(u.name)).sort(), ids: [...new Set(units.map((u) => String(u.id ?? u.name)))].sort(), unread: host?.unitsKnown === false || host?.unitsBusy === true,
    // Unread only because another job holds a disk, which can begin or end between the confirmation and the start.
    ...(host?.unitsBusy && host.unitsKnown !== false ? { busy: true } : {}) };
}

// The words the confirmation shows for it; '' when there is nothing to name.
export function unitsText(units) {
  const out = [];
  if (units?.names?.length) out.push(`${units.affected === true ? 'This erase also destroys' : 'The drive does not say whether this sanitize reaches them, so this erase may also destroy'} all data on the other logical units of this drive: ${units.names.join(', ')}.`);
  if (units?.unread) out.push('Whether this drive has other logical units could not be read; the sanitize may also destroy data on them. Other jobs are not kept off units that could not be read.');
  return out.join(' ');
}

// Whether what is reached now is what the operator was shown.
function unitsChanged(now, confirmed) {
  if (now.affected === false) return false;
  const shown = [...(confirmed?.names ?? [])].sort();
  return JSON.stringify(now.names) !== JSON.stringify(shown) || (now.unread && !now.busy && confirmed?.unread !== true);
}

const HELD_UNASKED = 'A disk that another job holds was not asked; it may be a path or a logical unit of this drive.';
// The refusal when what the erase reaches is not what was confirmed: what was not done, what differs by name, why where
// it is known, and what helps. heldDisks: numbers of the disks that were not asked because another job holds them.
function unconfirmed(start, now, confirmed, heldDisks = []) {
  const shown = confirmed?.names ?? [];
  const missing = shown.filter((n) => !now.names.includes(n));
  const added = now.names.filter((n) => !shown.includes(n));
  const held = missing.some((n) => heldDisks.includes(Number(/^disk (\d+)\b/.exec(n)?.[1])));
  const out = [start];
  if (missing.length) out.push(`Confirmed, but not seen now: ${missing.join(', ')}.`);
  if (added.length) out.push(`Seen now, but not confirmed: ${added.join(', ')}. This erase ${now.affected === true ? 'would' : 'may'} destroy all data on them.`);
  if (now.unread && !now.busy && confirmed?.unread !== true) out.push('Whether this drive has more logical units cannot be read now, and the confirmation did not say so. This erase may destroy data on them.');
  if (held) out.push('Another Flash Eraser job is at work on a disk of this drive.', 'Start the erase again when that job has ended, or read the drive data again and confirm the list it shows then.');
  else out.push('Read the drive data again and confirm the list it shows then.');
  return out.join(' ');
}

// Marks the other units with unreadable partitions that report a failed sanitize of their own, or with running, one that
// is running: such a unit gives no data.
async function markFailedUnits(ctx, host, running = false) {
  for (const u of host.otherUnits ?? []) {
    if (!u.partitionsUnread || !ctx.io.unitState) continue;
    let s = { state: 'unknown' };
    for (let i = 0; i < 4 && (i === 0 || s.state === 'attention'); i++) {
      try { s = sanitizeState(await ctx.io.unitState(u.name)); } catch { s = { state: 'unknown' }; }
    }
    u.failed = s.state === 'failed' || (running && s.state === 'running');
  }
}

// The reasons the drive must not be erased because something else is using it.
// unitAlone: the drive states that the sanitize acts on this logical unit only. failed: this unit reports a failed
// sanitize; it gives no data then, so partitions of it that cannot be read are expected and hold nothing in use. Another
// unit is excused only by a failed sanitize of its own.
function useBlockers(id, unitAlone = true, failed = false) {
  const { host, designator } = id;
  const out = [];
  const unread = PARTITIONS_UNREAD;
  if (!failed) {
    if (host.partitionsUnread) out.push(unread);
    for (const p of host.paths ?? []) if (p.partitionsUnread) out.push(`another path to this drive (${p.name}): ${unread}`);
  }
  for (const u of unitAlone ? [] : host.otherUnits ?? []) if (u.partitionsUnread && !u.failed) out.push(`another logical unit of this drive (${u.name}): ${unread}`);
  if (!unitAlone) {
    for (const u of host.otherUnits ?? []) {
      if ((u.inUse ?? []).length) out.push(`the sanitize may also act on other logical units of this drive, and ${u.name} is in use`);
    }
  }
  if (host.system === true) out.push(['this is the system or boot disk', ...(host.systemWhy ?? [])].join('. '));
  else if (host.system !== false) out.push('whether this is the system or boot disk could not be determined');
  for (const reason of host.inUse ?? []) out.push(reason);
  for (const p of host.paths ?? []) {
    if (!designator || p.designator !== designator) continue;
    for (const reason of p.inUse ?? []) out.push(`another path to this drive (${p.name}) is in use: ${reason}`);
  }
  return out;
}

// ctx.driveState: what the last reading of the state said.
async function readState(ctx) {
  let r;
  try { r = await ctx.io.progress(); } catch { ctx.driveState = 'unknown'; return { state: 'unknown', progress: null }; }
  const s = sanitizeState(r);
  ctx.driveState = s.state;
  return s;
}

// A unit attention (after a reset or a power-on) is reported once; the next reading shows the state.
async function settledState(ctx) {
  let s = await readState(ctx);
  for (let i = 0; i < 3 && s.state === 'attention'; i++) s = await readState(ctx);
  return s;
}

// ---- test blocks, read-back, restore ----------------------------------------------------------

async function readData(ctx, lba, count, length, protection = false) {
  const r = await ctx.io.readBlocks(lba, count);
  const kind = readOutcome(r, { protection });
  if (kind === 'data' && r.data.length === count * length) return { kind, data: r.data };
  return { kind: kind === 'data' ? 'error' : kind, data: null };
}

async function mustRead(ctx, lba, length) {
  const r = await readData(ctx, lba, 1, length);
  if (r.kind !== 'data') throw new Error(`block ${lba} could not be read`);
  return r.data;
}

async function mustWrite(ctx, lba, data) {
  if (!good(await ctx.io.writeBlocks(lba, data))) throw new Error(`block ${lba} could not be written`);
}

// Saves three blocks in the job record, then puts a marker in each. Returns false, with nothing written, when the
// drive's size or the system does not allow it: the erase does not need the blocks, only the read-back does.
async function writeMarkers(ctx, capacity) {
  const skip = (why) => { ctx.warn(`No test blocks: ${why}. The erase can run; there will be no read-back.`); return false; };
  if (!capacity) return skip('the drive did not report its capacity');
  const { blocks, blockLength } = capacity;
  if (blocks < MIN_BLOCKS) return skip('the drive is too small');
  // Blocks that an earlier job still holds the originals of may hold its test blocks: others are used.
  const taken = new Set((await records(ctx)).filter((r) => r.originals).flatMap((r) => r.markers ?? []));
  const at = [2048, Math.floor(blocks / 2), blocks - 2048].map((lba) => { while (taken.has(lba)) lba++; return lba; });
  const originals = [];
  const samples = [];
  let samplesUnread = 0;
  try {
    for (const lba of at) originals.push({ lba, data: (await mustRead(ctx, lba, blockLength)).toString('base64') });
  } catch (e) { return skip(`${message(e)} (logical block length ${blockLength} bytes)`); }
  const seen = new Set(at);
  for (let i = 0; i < DATA_READS; i++) {
    const lba = i === 0 ? 0 : i === 1 ? blocks - 1 : randomBytes(6).readUIntBE(0, 6) % blocks;
    if (seen.has(lba)) continue;
    seen.add(lba);
    const r = await readData(ctx, lba, 1, blockLength);
    if (r.kind !== 'data') samplesUnread++;
    if (r.kind === 'data' && r.data.some((x) => x !== r.data[0])) samples.push({ lba, sha: sha(r.data) });
  }
  Object.assign(ctx.record, { markers: at, originals, samples, samplesUnread, blocks, blockLength, protection: capacity.protection, markersWritten: true });
  await persist(ctx);
  for (const lba of at) {
    const marker = markerBlock(ctx.record.jobId, lba, blockLength);
    await mustWrite(ctx, lba, marker);
    if (!(await mustRead(ctx, lba, blockLength)).equals(marker)) throw new Error('a test block did not read back');
  }
  ctx.step('test blocks written and read back');
  return true;
}

// The saved blocks hold the drive's data: they leave the record once they are back on the drive or the erase passed.
const dropSavedBlocks = (record) => Object.assign(record, { originals: null, samples: [] });

// Writes the saved blocks back. Only when the record shows that the sanitize of this job cannot have run, the drive
// reports no sanitize running or failed, its identity is the confirmed one, and every test block holds nothing but
// bytes of the marker or of its original.
async function restoreIfNoErase(ctx) {
  const r = ctx.record;
  if (!r?.markersWritten || r.markersRestored || !r.originals || mayHaveRun(r)) return;
  try {
    await goOffline(ctx);
    if ((await settledState(ctx)).state !== 'idle') throw new Error('the drive does not report itself idle, so the saved blocks are not written back');
    const id = await readIdentity(ctx);
    if (!id.read) throw new Error(id.why);
    const blockers = useBlockers(id, !r.holdUnits);
    if (blockers.length) throw new Error(`the saved blocks are not written back: ${blockers.join('; ')}`);
    if (id.capacity?.blockLength !== r.blockLength || id.capacity.blocks !== r.blocks) throw new Error('the drive reports another size than when the test blocks were saved');
    for (const { lba, data } of r.originals) {
      const now = await mustRead(ctx, lba, r.blockLength);
      const was = Buffer.from(data, 'base64');
      const marker = markerBlock(r.jobId, lba, r.blockLength);
      if (!now.every((x, i) => x === marker[i] || x === was[i])) throw new Error('a test block holds other data now, so the saved blocks are not written back');
    }
    for (const { lba, data } of r.originals) {
      const was = Buffer.from(data, 'base64');
      await mustWrite(ctx, lba, was);
      if (!(await mustRead(ctx, lba, r.blockLength)).equals(was)) throw new Error('a saved block did not read back');
    }
    r.markersRestored = true;
    dropSavedBlocks(r);
    ctx.step('original blocks written back and read back');
    await persist(ctx);
  } catch (e) { ctx.report.restoreError = message(e); }
}

// null when no test blocks were written: there is then nothing this run can compare with.
async function readBack(ctx, expect) {
  const r = ctx.record;
  if (!r.markersWritten || !r.markers?.length) return null;
  const v = { expect, markersLeft: 0, signatures: [], samples: 0, samplesOff: 0, dataSamples: 0, dataSurvived: 0, dataUnread: r.samplesUnread ?? 0, notReturned: 0, samplesPlanned: 0, samplesNoData: 0, error: null };
  const prefix = Buffer.from(`${MARKER_PREFIX} ${r.jobId}`.slice(0, r.blockLength), 'ascii');
  const read = async (lba) => {
    const got = await readData(ctx, lba, 1, r.blockLength, r.protection > 0);
    // An overwrite leaves every block readable, so no data there is an error.
    if (got.kind === 'error' || (got.kind === 'no-data' && expect === 'zeros')) throw new Error(`block ${lba} could not be read`);
    if (got.kind === 'no-data') v.notReturned++;
    return got.data;
  };
  const lbas = [...r.markers];
  for (let i = 0; i < VERIFY_SAMPLES; i++) lbas.push(randomBytes(6).readUIntBE(0, 6) % r.blocks);
  v.samplesPlanned = lbas.length;
  try {
    const id = await readIdentity(ctx);
    if (!id.read) throw new Error(id.why);
    for (const lba of r.markers) if ((await read(lba))?.equals(markerBlock(r.jobId, lba, r.blockLength))) v.markersLeft++;
    const first = await read(0);
    if (first && first[510] === 0x55 && first[511] === 0xaa) v.signatures.push('MBR 55AA');
    if ((await read(1))?.toString('latin1', 0, 8) === 'EFI PART') v.signatures.push('GPT header at LBA 1');
    if ((await read(r.blocks - 1))?.toString('latin1', 0, 8) === 'EFI PART') v.signatures.push(BACKUP_GPT);
    for (const lba of lbas) {
      const b = await read(lba);
      if (!b) { v.samplesNoData++; continue; }
      v.samples++;
      if (((expect === 'zeros' && b.some((x) => x !== 0)) || b.includes(prefix))) v.samplesOff++;
    }
    for (const s of r.samples) {
      const b = await read(s.lba);
      v.dataSamples++;
      if (b && sha(b) === s.sha) v.dataSurvived++;
    }
  } catch (e) { v.error = message(e); }
  v.passed = readBackPassed(v, lbas.length) && v.notReturned === 0;
  return v;
}

// ---- ending a run -----------------------------------------------------------------------------

function noteErase(ctx, state) {
  ctx.report.commandState = state;
  ctx.report.sent = state !== 'not-sent';
}

function erasedByUnit(record) {
  const state = record.send?.state ?? 'not-sent';
  return { online: true, ok: false, sent: state !== 'not-sent', commandState: state, error: null, result: 'A sanitize of another logical unit of this drive has since erased this unit. Nothing of this job is left to restore.', nextActions: [], instructions: '', verify: null };
}

// Ends a run that has a job record. online: bring the disk back. concluded: nothing more can be learned about this
// job, so a later recovery repeats this answer and touches no data.
async function finish(ctx, { online = false, concluded = false } = {}) {
  const r = ctx.report;
  const record = ctx.record;
  if (online) await goOnline(ctx);
  // Saved blocks are deleted only for an erase known to have succeeded. The drive reported that also where it returned
  // no data for some of the reads.
  const passed = r.ok || r.readBackGap != null;
  if (record) {
    if (concluded) {
      if (passed && record.originals) {
        dropSavedBlocks(record);
        r.savedBlocksDeleted = true;
      }
      // The saved blocks of earlier jobs hold data that this erase removed from the drive, and so do those of the
      // other units it destroyed.
      if (passed) {
        try {
          const units = record.destroys?.length ? await ctx.io.record({ op: 'list', designators: record.destroys }) : [];
          for (const earlier of await records(ctx)) {
            if (earlier.jobId === record.jobId || !earlier.originals) continue;
            await ctx.io.record({ op: 'save', record: dropSavedBlocks(earlier) });
          }
          for (const other of units) {
            if (other.jobId === record.jobId) continue;
            // Nothing of its test blocks or its data is left, so there is nothing more to learn about that job.
            if (!other.concluded) other.concluded = erasedByUnit(other);
            await ctx.io.record({ op: 'save', record: dropSavedBlocks(other) });
          }
        } catch (e) { ctx.warn(`The saved blocks of an earlier job could not be deleted: ${message(e)}`); }
      }
      if (passed && record.someUnits) ctx.report.warnings = ctx.report.warnings.filter((w) => w !== OTHER_UNITS);
      if (passed && record.someUnits) ctx.warn('The drive states that this sanitize reaches some of its other logical units but not all. Which of them were erased is not known, so their saved blocks and jobs are kept.');
      record.concluded = { online, ok: r.ok, sent: r.sent, commandState: r.commandState, error: r.error, result: r.result, nextActions: r.nextActions, instructions: r.instructions, verify: r.verify ?? null, readBackGap: r.readBackGap ?? null, ...(r.sanitize?.final?.endObserved === false ? { sanitize: r.sanitize } : {}) };
      try { await persist(ctx); } catch (e) { ctx.warn(`The job record could not be updated: ${message(e)}`); }
    }
    r.jobId = record.jobId;
    r.markersWritten = record.markersWritten;
    r.markersRestored = record.markersRestored;
    r.savedBlocks = record.originals ? `saved originals of job ${record.jobId}` : null;
    if (record.markersWritten && !record.markersRestored && !passed && r.verify?.passed !== true && mayHaveRun(record)) {
      ctx.warn('The test blocks may still be on the drive; their original content stays in the job record and is not written back, because a sanitize may have run.');
    }
  }
  await noteOffline(ctx, online);
  if (passed) r.keepPowered = KEEP_POWERED;
  return { report: r };
}

// A job whose sanitize was never performed: put the saved blocks back and release the disk.
async function endNotRun(ctx, state, why) {
  noteErase(ctx, state);
  ctx.report.error = why;
  await restoreIfNoErase(ctx);
  ctx.say(why, ['run-again'], 'Nothing was erased. Start a new erase when ready.');
  const clean = !ctx.record?.markersWritten || ctx.record.markersRestored;
  return finish(ctx, { online: clean, concluded: clean });
}

function endUnknown(ctx, why) {
  noteErase(ctx, 'unknown');
  ctx.report.ok = false;
  ctx.report.error = `ERASE STATE UNKNOWN: ${why}`;
  ctx.say(ctx.report.error, ['wait', 'settle', 'run-again'], `${RUNNING_TEXT} If the status shows no sanitize running, start a new erase. Nothing is written back.`);
  return finish(ctx);
}

function endFailed(ctx) {
  noteErase(ctx, 'sent');
  ctx.report.ok = false;
  ctx.report.sanitize = { final: { completedOk: false, failed: true }, armed: ctx.record.armed, seenInProgress: ctx.record.seenInProgress };
  ctx.report.error = 'The sanitize failed.';
  ctx.say(ctx.report.error, ['run-again'], FAILED_TEXT);
  return finish(ctx, { concluded: true });
}

// The drive reports no sanitize running and the one of this job is shown to have been accepted or seen running.
// unwatched: the end was not observed, so a drive that restarted and dropped the sanitize would look the same.
// Only a drive that was in the failed state proves success by leaving it.
async function endCompleted(ctx, unwatched = false) {
  const m = METHODS[ctx.record.method];
  // Test blocks would show that. Without them only leaving the failed state does, which takes a sanitize that succeeded.
  if (unwatched && !ctx.record.markersWritten && !ctx.record.armed.failed) {
    return endUnknown(ctx, 'the end of the sanitize was not observed, and there are no test blocks to show that it finished.');
  }
  noteErase(ctx, 'sent');
  // An end seen once stays seen, so a read-back that is repeated later does not lose it.
  const observed = !unwatched || ctx.record.armed.failed || ctx.record.endSeen === true;
  if (observed && !ctx.record.endSeen) {
    ctx.record.endSeen = true;
    try { await persist(ctx); } catch (e) { ctx.warn(`The job record could not be updated: ${message(e)}`); }
  }
  const final = observed ? { completedOk: true, failed: false } : { completedOk: null, failed: false, endObserved: false };
  ctx.report.sanitize = { final, armed: ctx.record.armed, seenInProgress: ctx.record.seenInProgress };
  const ended = observed ? 'The sanitize completed' : 'The drive reports no sanitize running';
  try { await goOffline(ctx); } catch (e) {
    ctx.report.error = `${ended}, but the disk could not be held for the read-back: ${message(e)}`;
    ctx.say(ctx.report.error, ['settle'], 'Close whatever uses the disk, then read the status again.');
    return finish(ctx);
  }
  const v = await readBack(ctx, m.expect);
  if (v) ctx.report.verify = v;
  if (v?.error) {
    ctx.report.error = `${ended} but the read-back could not be run: ${v.error}.`;
    ctx.say(ctx.report.error, ['settle'], 'Read the status again to repeat the read-back.');
    return finish(ctx);
  }
  ctx.report.ok = observed && v?.passed === true;
  const refused = readBackGap(v), gap = !observed ? null : v ? refused : 'none';
  if (gap) ctx.report.readBackGap = gap;
  else if (v && !v.passed && !refused) ctx.report.error = observed ? 'The drive reported the sanitize complete but the read-back check failed.' : `${ended}, and the read-back check failed.`;
  else if (!observed) ctx.report.error = 'The end of the sanitize was not observed. The read-back found no old data in the places it read, which does not show that the sanitize finished. Start a new erase to watch one to its end.';
  if (gap && !v) {
    ctx.say('The sanitize completed. Not checked: no test blocks were written before it, so there was no read-back.', [], CHECK_AGAIN);
    return finish(ctx, { online: true, concluded: true });
  }
  if (gap) {
    ctx.say(`The sanitize completed. ${gapText(v)[0].toUpperCase()}${gapText(v).slice(1)}. ${GAP_WHY}`, [], 'Nothing has to be repeated. To see every block read back, write the whole drive once, for example with an overwrite.');
    return finish(ctx, { online: true, concluded: true });
  }
  ctx.say(ctx.report.ok ? 'The sanitize completed and the read-back passed.' : ctx.report.error, ctx.report.ok ? [] : ['run-again']);
  return finish(ctx, { online: true, concluded: true });
}

const NOT_OURS = 'a sanitize ran on the drive, and nothing shows that it is the one of this job. It is not credited to this job: wait until the drive reports no sanitize running, then start a new erase to get a result of its own.';

const percentOf = (s) => (s.progress === null ? null : Math.floor((s.progress * 100) / 0x10000));

// Polls a sanitize that was accepted or seen running: after 1 s, then every 10 s, until it ends or the time passes.
// resumed: the watching starts anew, after a restart.
async function follow(ctx, limitSeconds, resumed = false) {
  const started = ctx.io.now();
  const watch = progressWatch(null);
  let delay = 1000;
  let last = null;
  // Set by a reading that shows neither running nor finished (a restart, a lost answer) until it is seen running again.
  let unwatched = false;
  // A sanitize that nothing ties to this job is watched, and is not credited to it.
  let other = ctx.record.send?.unattributed === true;
  // Set until a progress reading follows a restart, a lost answer or a unit attention.
  let broken = resumed;
  const notOurs = () => endUnknown(ctx, NOT_OURS);
  for (;;) {
    await ctx.io.wait(delay);
    delay = 10000;
    const s = await readState(ctx);
    if (other && (s.state === 'failed' || s.state === 'idle')) return notOurs();
    if (s.state === 'failed') return endFailed(ctx);
    if (s.state === 'idle') return endCompleted(ctx, unwatched);
    unwatched = s.state !== 'running';
    if (unwatched || s.attention) broken = true;
    last = s;
    if (s.state === 'running') {
      const percent = percentOf(s);
      // Progress that went back over a break is another sanitize; watched all the time, it is the drive's uneven report.
      if (broken && !other && percent !== null && ctx.record.percent !== null && percent < ctx.record.percent) {
        other = true;
        ctx.record.send.unattributed = true;
        try { await persist(ctx); } catch (e) { ctx.warn(`The job record could not be updated: ${message(e)}`); }
      }
      if (percent !== null) broken = false;
      ctx.report.progress = { percent, text: percent === null ? 'Sanitize in progress' : `Sanitize in progress, ${percent}%` };
      if (!other && (!ctx.record.seenInProgress || ctx.record.percent !== percent)) {
        Object.assign(ctx.record, { seenInProgress: true, percent: percent ?? ctx.record.percent });
        try { await persist(ctx); } catch (e) { ctx.warn(`The job record could not be updated: ${message(e)}`); }
      }
      ctx.onProgress?.(ctx.report.progress);
      if (percent !== null) watch.read(percent, ctx.io.now());
      const stall = watch.stall();
      if (stall) ctx.report.stall = { percent: stall.percent, seconds: Math.round(stall.seconds), text: stall.text };
    }
    // Stopping ends the watching only: the sanitize goes on in the drive.
    if (ctx.io.now() - started >= limitSeconds * 1000 || ctx.shouldStop?.()) break;
  }
  if (last.state !== 'running') return endUnknown(ctx, 'the sanitize status could not be read within the time limit.');
  noteErase(ctx, other ? 'unknown' : 'sent');
  ctx.report.stillRunning = true;
  ctx.report.sanitize = { final: null, armed: ctx.record.armed, seenInProgress: true };
  const running = other ? 'A sanitize is running in the drive that is not credited to this job. Wait until it has ended, then start a new erase.' : 'The sanitize is still running in the drive.';
  ctx.say(`${running} ${ctx.report.stall?.text ?? ''}`.trim(), ['wait', 'settle'], RUNNING_TEXT);
  return finish(ctx);
}

// ---- starting an erase ------------------------------------------------------------------------

async function refuseEarly(ctx, why, next = [], instructions = '') {
  ctx.report.error = why;
  ctx.say(why, next, instructions);
  await noteOffline(ctx, false);
  return { report: ctx.report };
}

// An earlier job that stopped before its sanitize leaves markers on the drive: put its blocks back first, so that
// they are not saved as if they were the drive's own data.
async function tidyEarlierJob(ctx) {
  const open = (await records(ctx)).filter((r) => !r.concluded && r.markersWritten && !r.markersRestored && r.originals && !mayHaveRun(r));
  for (const earlier of open.reverse()) {
    ctx.record = earlier;
    await restoreIfNoErase(ctx);
    ctx.record = null;
    if (ctx.report.restoreError) ctx.warn(`The test blocks of an earlier job were not written back: ${ctx.report.restoreError}. They stay in its record.`);
    delete ctx.report.restoreError;
  }
}

// Starts one erase. serial and designator are the ones the operator confirmed. This is the only function that sends
// SANITIZE, and it sends it at most once.
export async function runSasSanitize(io, { method, serial, designator = null, jobId = null, confirmedUnits = null, limitSeconds = DEFAULT_LIMIT_SECONDS, onProgress = null, shouldStop = null } = {}) {
  const m = METHODS[method];
  if (!m) throw new RangeError('unknown SAS erase method');
  if (!(limitSeconds > 0)) throw new RangeError('limitSeconds must be positive');
  if (jobId !== null && !/^[0-9a-f-]{36}$/i.test(jobId)) throw new RangeError('jobId');
  const ctx = context(io, { serial, designator, method, onProgress, shouldStop });
  const id = await readIdentity(ctx);
  if (!id.read) return refuseEarly(ctx, `Not read: ${id.why}. Nothing was sent.`, ['read-again']);
  if (id.inquiry.vendor === 'NVMe') return refuseEarly(ctx, 'This is an NVMe drive shown as a SCSI disk. Use the NVMe erase for it. Nothing was sent.');
  if (id.inquiry.qualifier !== 0 || (id.inquiry.deviceType !== 0x00 && id.inquiry.deviceType !== 0x14)) return refuseEarly(ctx, 'This device is not a disk. Nothing was sent.');
  if (id.inquiry.vendor === 'ATA') ctx.warn('This is a SATA drive behind a SCSI translation layer; the SATA erase is the direct route for it.');
  if (!id.designator) ctx.warn('The drive reports no designator, so only its serial number identifies it, and other paths to it cannot be recognised.');
  // From here the identity must stay what it is now.
  ctx.designator = id.designator;

  const before = await settledState(ctx);
  const failedBefore = before.state === 'failed';
  const blockers = useBlockers(id, true, failedBefore);
  if (before.state !== 'running' && blockers.length) return refuseEarly(ctx, `Not erased: ${blockers.join('; ')}. Nothing was sent.`, ['read-again']);
  if (before.state === 'running') return refuseEarly(ctx, 'A sanitize is already running on this drive. Follow it with the recovery status.', ['wait', 'settle'], RUNNING_TEXT);
  if (before.state !== 'idle' && before.state !== 'failed') return refuseEarly(ctx, 'The sanitize state of the drive could not be read. Nothing was sent.', ['read-again']);

  let query;
  try { query = await io.support(m.query); } catch { query = null; }
  const s = decodeSupport(good(query) ? query.data : null, m.action);
  if (s.support === 'no') return refuseEarly(ctx, 'The drive reports that it does not support this sanitize action. Nothing was sent.');
  if (s.support === 'unknown') ctx.warn('Not known whether the drive supports this sanitize action: it did not report it. A drive without it refuses the command.');
  const unitAlone = s.otherUnits === false;
  if (!unitAlone) await markFailedUnits(ctx, id.host);
  const units = useBlockers(id, unitAlone, failedBefore);
  if (units.length) return refuseEarly(ctx, `Not erased: ${units.join('; ')}. Nothing was sent.`, ['read-again']);
  const reached = reachedUnits(id.host, s.otherUnits);
  // unitsChanged: what the page goes by to say that the list of disks changed, not the words.
  if (unitsChanged(reached, confirmedUnits)) ctx.report.unitsChanged = true;
  if (ctx.report.unitsChanged) return refuseEarly(ctx, unconfirmed('The erase was not started and nothing was sent.', reached, confirmedUnits, id.host.heldDisks), ['read-again']);
  if (reached.busy) ctx.warn(HELD_UNASKED);
  ctx.hold = { units: !unitAlone, failed: failedBefore, failedUnits: (id.host.otherUnits ?? []).filter((u) => u.failed).map((u) => u.name) };
  // The other units whose data a passing erase destroys, by designator.
  // Only an erase of every unit says which were erased.
  const destroys = s.allUnits ? (id.host.otherUnits ?? []).map((u) => u.id).filter(Boolean) : [];
  const someUnits = s.otherUnits === true && !s.allUnits && (id.host.otherUnits ?? []).length > 0;
  if (failedBefore && id.host.partitionsUnread) ctx.warn('The partitions of the disk could not be read, as on a drive with a failed sanitize.');
  if (s.otherUnits) ctx.warn(OTHER_UNITS);
  else if (s.otherUnits === null && (id.host.otherUnits ?? []).length) ctx.warn('The drive does not say whether this sanitize also acts on its other logical units.');

  await forgetOnlineAtStart(ctx);
  try {
    await goOffline(ctx);
    if (!failedBefore) await tidyEarlierJob(ctx);
    ctx.record = {
      jobId: jobId ?? randomUUID(), serial: ctx.serial, designator: ctx.designator, method, createdAt: new Date(io.now()).toISOString(),
      armed: { failed: failedBefore }, holdUnits: ctx.hold.units, destroys, someUnits, offline: [...ctx.taken], send: null, seenInProgress: false, percent: null,
      markers: null, originals: null, samples: [], blocks: null, blockLength: null, markersWritten: false, markersRestored: false, protection: 0, concluded: null,
    };
    ctx.report.jobId = ctx.record.jobId;
    await persist(ctx);
    if (failedBefore) ctx.warn('The last sanitize of this drive failed. It takes no data access until one succeeds, so no test blocks are written and there is no read-back.');
    else {
      const capacity = id.capacity;
      if (capacity && capacity.blockLength !== 512 && capacity.blockLength !== 4096) {
        ctx.warn(`The drive uses ${capacity.blockLength}-byte logical blocks. The sanitize does not depend on that; the test blocks use the same size.`);
      }
      await writeMarkers(ctx, capacity);
    }
  } catch (e) {
    if (!ctx.record) return refuseEarly(ctx, `Not erased: ${message(e)}. Nothing was sent.`, ['read-again']);
    return endNotRun(ctx, 'not-sent', `The run stopped before the erase: ${message(e)}`);
  }

  try {
    const armed = await settledState(ctx);
    if (armed.state !== before.state) return await endNotRun(ctx, 'not-sent', 'The sanitize state of the drive changed or could not be read just before the command. It was not sent.');
    if (ctx.shouldStop?.()) {
      ctx.report.stopped = true;
      return await endNotRun(ctx, 'not-sent', 'Stopped before the command. It was not sent.');
    }
    // The intent is on record before the command: a crash from here on reads as "may have run".
    ctx.record.send = { state: 'unknown' };
    await persist(ctx);
    const again = await readIdentity(ctx);
    if (again.read && !unitAlone) await markFailedUnits(ctx, again.host);
    const late = again.read ? useBlockers(again, unitAlone, failedBefore) : [again.why];
    const nowReached = again.read ? reachedUnits(again.host, s.otherUnits) : null;
    const changed = nowReached && unitsChanged(nowReached, confirmedUnits)
      ? unconfirmed('The erase was not started: the erase command was not sent.', nowReached, confirmedUnits, again.host.heldDisks) : null;
    if (changed) ctx.report.unitsChanged = true;
    if (nowReached?.busy && !reached.busy) ctx.warn(HELD_UNASKED);
    if (changed || late.length) {
      ctx.record.send.state = 'not-sent';
      await persist(ctx);
      noteErase(ctx, 'not-sent');
      ctx.report.error = changed ? `${changed}${late.length ? ` Also: ${late.join('; ')}.` : ''}` : `Not erased: ${late.join('; ')}. The command was not sent.`;
      // A drive that is not the confirmed one is not written to.
      if (again.read) await restoreIfNoErase(ctx);
      ctx.say(ctx.report.error, ['read-again', 'settle'], 'Nothing was erased. Check which drive is connected, then read the status again.');
      return await finish(ctx, { online: again.read && (!ctx.record.markersWritten || ctx.record.markersRestored) });
    }

    let reply;
    try { reply = await io.sanitize(m.command); } catch { reply = { issued: true, ok: false }; }
    const outcome = sendOutcome(reply);
    ctx.step(`sanitize: ${outcome}`);
    if (outcome === 'sent') {
      ctx.record.send.state = 'sent';
      await persist(ctx);
      noteErase(ctx, 'sent');
      return await follow(ctx, limitSeconds);
    }
    if (outcome === 'running') {
      ctx.record.send.foreign = true;
      await persist(ctx);
      return await endUnknown(ctx, 'the drive answered that a sanitize is already running; it is not the one of this job.');
    }
    if (outcome === 'not-sent' || outcome === 'refused') {
      ctx.record.send.state = outcome;
      await persist(ctx);
      return await endNotRun(ctx, outcome, outcome === 'refused' ? 'The drive refused the sanitize and did not perform it.' : 'The sanitize command was not sent.');
    }
    // No clean answer: only the drive's own report that it is sanitizing shows that the command arrived.
    await io.wait(1000);
    const after = await settledState(ctx);
    const started = after.state === 'running' || (after.state === 'failed' && !failedBefore);
    if (!started) return await endUnknown(ctx, 'the sanitize command returned no clean result and the drive does not show it running.');
    ctx.record.send.state = 'sent';
    ctx.record.seenInProgress = after.state === 'running';
    await persist(ctx);
    ctx.report.protocolNote = 'The command returned no clean result; the drive shows the sanitize started.';
    noteErase(ctx, 'sent');
    return await follow(ctx, limitSeconds);
  } catch (e) {
    if (mayHaveRun(ctx.record)) return endUnknown(ctx, message(e));
    return endNotRun(ctx, 'not-sent', `The run stopped before the erase: ${message(e)}`);
  }
}

// ---- status and recovery ----------------------------------------------------------------------

function loadRecord(ctx, record) {
  ctx.record = record ?? null;
  if (!record) return;
  ctx.report.jobId = record.jobId;
  ctx.report.method = record.method;
}

// Reads only: says what state the drive is in and what can be done. Sends nothing that changes the drive or the disk.
export async function inspectSasDrive(io, { serial, designator = null } = {}) {
  const ctx = context(io, { serial, designator });
  const id = await readIdentity(ctx);
  if (!id.read) {
    ctx.say(`Not read: ${id.why}.`, ['read-again'], 'Check the connection, cycle the power of the drive if needed, then read it again.');
    return { report: ctx.report };
  }
  ctx.designator ??= id.designator;
  const record = (await records(ctx)).at(-1) ?? null;
  ctx.report.jobId = record?.jobId ?? null;
  const s = await settledState(ctx);
  ctx.report.sanitizeStatus = s;
  // What each method would reach besides this unit, for the confirmation.
  ctx.report.units = {};
  for (const [name, m] of Object.entries(METHODS)) {
    let query;
    try { query = await io.support(m.query); } catch { query = null; }
    ctx.report.units[name] = reachedUnits(id.host, decodeSupport(good(query) ? query.data : null, m.action).otherUnits);
  }
  const open = record && !record.concluded ? ['settle'] : [];
  if (s.state === 'running') ctx.say('A sanitize is running.', ['wait', 'settle'], RUNNING_TEXT);
  else if (s.state === 'failed') ctx.say('The last sanitize failed.', ['run-again', ...open], FAILED_TEXT);
  else if (s.state === 'idle') ctx.say('No sanitize is running.', open, open.length ? 'An earlier job is not concluded. Choose the recovery check.' : '');
  else ctx.say('The sanitize state could not be read.', ['read-again'], 'Read the drive again. Do not restore anything until the state is known.');
  return { report: ctx.report };
}

// Concludes the newest job of this drive, or follows a running sanitize. It never sends SANITIZE.
export async function recoverSasDrive(io, { serial, designator = null, limitSeconds = DEFAULT_LIMIT_SECONDS, onProgress = null, shouldStop = null } = {}) {
  if (!(limitSeconds > 0)) throw new RangeError('limitSeconds must be positive');
  const ctx = context(io, { serial, designator, onProgress, shouldStop });
  // A check of the drive says which disks it brought back.
  ctx.sayOnline = true;
  let record;
  try { record = (await records(ctx)).at(-1) ?? null; } catch (e) {
    ctx.report.error = `The job records could not be read: ${message(e)}`;
    ctx.say(ctx.report.error, ['settle']);
    return { report: ctx.report };
  }
  ctx.designator ??= record?.designator ?? null;
  const id = await readIdentity(ctx);
  loadRecord(ctx, record);
  if (!id.read) {
    ctx.report.error = `Not read: ${id.why}. Nothing was sent or written.`;
    if (mayHaveRun(record)) noteErase(ctx, 'unknown');
    ctx.say(ctx.report.error, ['read-again'], 'Check the connection, cycle the power of the drive if needed, then read it again. A sanitize that was running goes on by itself.');
    return { report: ctx.report };
  }
  if (record) await forgetOnlineAtStart(ctx, record);
  try {
    const s = await settledState(ctx);
    if (!record) {
      if (s.state === 'running') ctx.say('A sanitize is running that no job here started.', ['wait', 'settle'], RUNNING_TEXT);
      else if (s.state === 'failed') ctx.say('The last sanitize failed.', ['run-again'], FAILED_TEXT);
      else ctx.say('There is no job for this drive to settle.', ['run-again'], 'No erase of this drive is on record and none is running. Start an erase when ready.');
      return { report: ctx.report };
    }
    const done = record.concluded;
    if (done) {
      // The job ended before: repeat its answer and touch no data.
      const { verify, online: _online, ...rest } = done;
      Object.assign(ctx.report, rest, verify ? { verify } : {});
      if (s.state === 'running') ctx.say(`${done.result} A sanitize is running now; it is not the one of this job.`, ['wait', 'settle'], RUNNING_TEXT);
      else if (s.state === 'failed') ctx.say(`${done.result} The drive now reports a failed sanitize.`, ['run-again'], FAILED_TEXT);
      // The stored instructions describe the failed state, which the drive has left.
      else if (s.state === 'idle' && done.instructions === FAILED_TEXT) ctx.say(`${done.result} The drive no longer reports a failed sanitize.`, ['run-again'], 'This job\'s sanitize failed. Start a new erase to get a result of its own.');
      if (s.state === 'running' || s.state === 'failed') ctx.report.ok = false;
      // A drive that reads idle takes reads and writes again, also when the job ended with it failed.
      return await finish(ctx, { online: s.state === 'idle' });
    }
    if (s.state === 'unknown' || s.state === 'attention') {
      if (mayHaveRun(record)) return await endUnknown(ctx, 'the sanitize status could not be read.');
      ctx.report.error = 'The sanitize state could not be read, so nothing is written back.';
      ctx.say(ctx.report.error, ['settle'], 'Read the status again.');
      return await finish(ctx);
    }
    if (!mayHaveRun(record)) {
      if (s.state === 'running') {
        ctx.say('A sanitize is running. It was not started by this job.', ['wait', 'settle'], RUNNING_TEXT);
        return await finish(ctx);
      }
      if (s.state === 'failed') {
        ctx.say('This job sent no sanitize. The drive reports a failed one.', ['run-again'], FAILED_TEXT);
        return await finish(ctx);
      }
      ctx.hold = { units: record.holdUnits === true, failed: false };
      return await endNotRun(ctx, 'not-sent', 'No erase was started by this job.');
    }
    if (record.send.foreign) return await endUnknown(ctx, 'the drive was already running another sanitize when this job sent its command.');
    // An accepted command or a running reading of the run itself is the drive's own evidence; an unanswered command is not.
    const shown = !record.send.unattributed && (record.send.state === 'sent' || record.seenInProgress);
    ctx.hold = { units: record.holdUnits === true, failed: s.state === 'failed' || record.armed.failed };
    if (record.holdUnits) await markFailedUnits(ctx, id.host, true);
    ctx.hold.failedUnits = (id.host.otherUnits ?? []).filter((u) => u.failed).map((u) => u.name);
    // What was seen of the run itself. Without progress on record, or once its end has been seen, what the drive does
    // now cannot be tied to it.
    const tied = record.percent !== null && !record.endSeen;
    if (record.send.unattributed && s.state !== 'running') return await endUnknown(ctx, NOT_OURS);
    if (s.state === 'running') {
      const percent = percentOf(s);
      const fits = shown && tied && percent !== null && percent >= record.percent;
      if (!fits && !record.send.unattributed) { record.send.unattributed = true; await persist(ctx); }
      await goOffline(ctx);
      return await follow(ctx, limitSeconds, true);
    }
    if (s.state === 'failed') {
      if (shown && tied) return await endFailed(ctx);
      return await endUnknown(ctx, 'the drive reports a failed sanitize, and nothing shows that it is from this job. Start a new erase.');
    }
    if (!shown) return await endUnknown(ctx, 'the drive reports no sanitize running, and nothing shows that the one of this job ran.');
    // Leaving the failed state shows that a sanitize succeeded, not that it was this job's.
    if (record.armed.failed && record.percent === null && !record.endSeen) return await endUnknown(ctx, NOT_OURS);
    return await endCompleted(ctx, true);
  } catch (e) {
    if (mayHaveRun(record)) return endUnknown(ctx, message(e));
    ctx.report.error = `The check stopped: ${message(e)}`;
    ctx.say(ctx.report.error, ['settle']);
    return finish(ctx);
  }
}
