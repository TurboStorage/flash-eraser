// What both system layers do around the SAS flow, once: check the request, open the drive, check that it is the one
// the operator confirmed, build the flow's drive interface over the layer's one send call, report stages, and add to
// the result what the other erase routes report. Every erase decision stays in scsi-sanitize-flow.js.
//
// A system supplies { platform, open(path, { change }) } and the opened session supplies:
//   readNow()      -> { model, serial, uniqueId, size, path }: what the system lists for the disk at this moment,
//                     every field as devices.js lists it (null where it reports none, size 0);
//                     throws when it cannot be read
//   send(command)  -> reply; command is a scsiCommand() result. reply.os holds the system's own error fields
//   host()         -> { system, inUse, paths, otherUnits, unitsKnown, partitionsUnread, duplicates }
//   diskStates(taken), unitState(name) (optional) as in the flow
//   takeOffline(hold), bringOnline(taken), close(), gone() -> why the drive can no longer be reached, or null
//   record(request) -> as in the flow
//   wait(ms), now()  (optional)
//   notes            (optional) warnings of the system layer, added to the result
import { driveIdentity, sameDrive } from '../erase/erase-confirm.js';
import { decodeInquiry, decodeMedia, decodeReadCapacity16, decodeSupport, decodeVpdDeviceId, decodeVpdSerial, scsiCommand } from './scsi-commands.js';
import { decodeSense, sendOutcome } from './scsi-sense.js';
import { EXPERIMENTAL, METHODS, inspectSasDrive, reachedUnits, recoverSasDrive, runSasSanitize } from './scsi-sanitize-flow.js';

export const SCSI_ACTIONS = Object.freeze(['inspect', 'erase', 'settle']);
const message = (e) => String(e?.message ?? e);
const good = (r) => r?.issued === true && r.ok === true && r.status === 0;
const MARKER = Buffer.from('FLASH-ERASER-MARKER');

const ROUTE = Object.freeze({
  win32: 'Routes that work: run this erase from Linux, or connect the drive to a plain HBA (not a RAID controller).',
  linux: 'Route that works: connect the drive to a plain HBA (not a RAID controller) and run the erase again.',
});

// The system's and the drive's own words for a SANITIZE that was not accepted.
function transportOf(reply) {
  const s = reply.sense ? decodeSense(reply.sense) : null;
  return {
    issued: reply.issued === true, answered: reply.ok === true, scsiStatus: reply.status ?? null,
    ...(s ? { senseKey: s.key, asc: s.asc, ascq: s.ascq } : {}), ...(reply.os ?? {}),
  };
}
const transportText = (t) => Object.entries(t).filter(([k, v]) => v !== null && v !== undefined && !['issued', 'answered'].includes(k))
  .map(([k, v]) => `${k} ${v}`).join(', ') || 'no error code';

function refusalText(platform, reply) {
  const t = transportOf(reply);
  const who = reply.ok === true ? 'The drive or its controller refused SANITIZE' : platform === 'win32' ? 'Windows or the storage controller did not pass SANITIZE' : 'Linux or the storage controller did not pass SANITIZE';
  return `${who} (${transportText(t)}). ${ROUTE[platform]}`;
}

// The flow's drive interface over one opened session.
function driveInterface(session, { live, recheck, settling }) {
  const state = { blockLength: null, sanitizeSent: false, sanitizeReply: null, stage: null };
  const stage = (name, data = null) => { if (state.stage !== name || data) { state.stage = name; live(name, data); } };
  const send = (name, values) => session.send(scsiCommand(name, values));
  const capacity = async () => {
    const reply = await send('read-capacity-16');
    const c = good(reply) ? decodeReadCapacity16(reply.data) : null;
    if (c) state.blockLength = c.blockLength;
    return reply;
  };
  const blockLength = async () => {
    if (!state.blockLength) await capacity();
    if (!state.blockLength) throw new Error('the drive did not report its logical block length');
    return state.blockLength;
  };
  const io = {
    async identify() {
      if (!state.stage) stage('check');
      return { inquiry: await send('inquiry'), serial: await send('vpd-serial'), deviceId: await send('vpd-device-id'), capacity: await capacity(), host: await session.host() };
    },
    support: (name) => send(name),
    async sanitize(name) {
      stage('erase');
      state.sanitizeSent = true;
      state.sanitizeReply = await send(name);
      return state.sanitizeReply;
    },
    async progress() { return { requestSense: await send('request-sense'), testUnitReady: await send('test-unit-ready') }; },
    async readBlocks(lba, count) {
      // Reads once a sanitize may be over check what it left.
      // Not when the drive never took the command: those reads put the test blocks back.
      const ran = state.sanitizeSent && !['not-sent', 'refused'].includes(sendOutcome(state.sanitizeReply ?? {}));
      if (ran || settling) stage('verify');
      return send('read-16', { lba, count, blockLength: await blockLength() });
    },
    async writeBlocks(lba, data) {
      const length = await blockLength();
      stage(data.subarray(0, MARKER.length).equals(MARKER) ? 'mark' : 'restore');
      const count = data.length / length;
      const written = await send('write-16', { lba, count, blockLength: length, data });
      // Written counts only when the drive has also put it on the medium.
      return good(written) ? send('synchronize-cache-16', { lba, count }) : written;
    },
    async takeOffline(hold) {
      if (!state.sanitizeSent) stage('lock');
      const took = await session.takeOffline(hold);
      // Read again with the disk held: a disk swapped since the first check gets no write.
      const why = await recheck();
      if (!why) return took;
      await session.bringOnline().catch(() => {});
      throw new Error(why);
    },
    bringOnline: (taken) => session.bringOnline(taken),
    diskStates: async (taken) => (session.diskStates ? session.diskStates(taken) : null),
    ...(session.unitState ? { unitState: (name) => session.unitState(name) } : {}),
    async wait(ms) {
      const gone = session.gone();
      if (gone) throw new Error(`the drive can no longer be reached (${gone}). Check it, then read its status again`);
      await (session.wait ? session.wait(ms) : new Promise((resolve) => { setTimeout(resolve, ms); }));
    },
    now: () => (session.now ? session.now() : Date.now()),
    record: (request) => session.record(request),
  };
  return { io, state, stage };
}

// What the erase plan and the job need to know about a SAS drive, read only: the drive's own serial number and
// designator, block length, medium, and which sanitize actions it reports. Throws when the disk cannot be opened or
// gives no serial number.
export async function readScsiFacts(system, device) {
  const session = await system.open(device.path, { change: false });
  try {
    const read = async (name, decode) => { try { const r = await session.send(scsiCommand(name)); return good(r) ? decode(r.data) : null; } catch { return null; } };
    const identifySerial = await read('vpd-serial', decodeVpdSerial);
    if (!identifySerial) throw new Error('the drive did not answer with a serial number (VPD page 80h)');
    const capacity = await read('read-capacity-16', decodeReadCapacity16);
    const designator = await read('vpd-device-id', decodeVpdDeviceId);
    let host;
    try { host = await session.host(); } catch { host = { unitsKnown: false }; }
    const support = {}, units = {};
    for (const [id, m] of Object.entries(METHODS)) {
      const s = await read(m.query, (data) => decodeSupport(data, m.action));
      support[id] = s?.support ?? 'unknown';
      units[id] = reachedUnits(host, s ? s.otherUnits : null);
    }
    return {
      identifySerial, designator, units, blockLength: capacity?.blockLength ?? null, blocks: capacity?.blocks ?? null,
      media: (await read('vpd-block-characteristics', decodeMedia)) ?? undefined, support,
    };
  } finally {
    await session.close().catch(() => {});
  }
}

// Runs one action. system: see the top of the file. Returns the flow's report with the fields of the other erase
// results. Never throws for a drive or system failure; throws RangeError for a request that is not valid.
export async function runScsiJob(system, { action, expected = null, device = null, method = null, jobId = null, onLive = null, shouldStop = null, limitSeconds } = {}) {
  if (!SCSI_ACTIONS.includes(action)) throw new RangeError(`action: ${SCSI_ACTIONS.join(' | ')}`);
  if (action !== 'inspect' && !expected) throw new RangeError('expected: what was shown when the action was confirmed');
  const want = expected ?? driveIdentity(device);
  if (typeof want.path !== 'string') throw new RangeError('device path');
  if (action === 'erase' && !METHODS[method]) throw new RangeError(`method: ${Object.keys(METHODS).join(' | ')}`);
  const change = action !== 'inspect';
  const live = (stage, data = null) => { try { onLive?.({ stage, at: new Date().toISOString(), data }); } catch { /* the view must not affect the erase */ } };
  const base = {
    method, ok: false, sent: false, commandState: 'not-sent', stopped: false, stillRunning: false, label: EXPERIMENTAL,
    markersWritten: false, markersRestored: false, savedBlocks: null, savedBlocksDeleted: null, savedBlocksNote: null,
    jobId, identifySerial: null, firmware: null, model: null, size: null, command: null, error: null, result: '', instructions: '', nextActions: [], steps: [], warnings: [],
  };
  const refuse = (why, extra = {}) => ({ ...base, ...extra, warnings: [...(session?.notes ?? [])], error: why, result: `${change ? 'Nothing was sent or written' : 'Not read'}: ${why}.` });

  let session;
  try { session = await system.open(want.path, { change }); } catch (e) { return refuse(message(e)); }
  try {
    const vpd = async (name, decode) => { const r = await session.send(scsiCommand(name)); return good(r) ? decode(r.data) : null; };
    const inquiry = await vpd('inquiry', decodeInquiry);
    const found = { serial: await vpd('vpd-serial', decodeVpdSerial), designator: await vpd('vpd-device-id', decodeVpdDeviceId) };
    // What the system lists, with the serial number the drive itself answered with.
    let first;
    try { first = await session.readNow(); } catch (e) { return refuse(`the system's list of disks could not be read: ${message(e)}`); }
    const about = { model: first.model, size: first.size, firmware: inquiry?.revision ?? null, identifySerial: found.serial };
    if (!inquiry || !found.serial) return refuse('the drive did not answer INQUIRY with a readable serial number', about);
    const wrong = sameDrive(want, { ...first, identifySerial: found.serial });
    if (wrong) return refuse(wrong, about);
    const recheck = async () => {
      const id = { serial: await vpd('vpd-serial', decodeVpdSerial), designator: await vpd('vpd-device-id', decodeVpdDeviceId) };
      if (id.serial !== found.serial || id.designator !== found.designator) return 'the drive answers with another serial number or designator than a moment ago';
      try { return sameDrive(want, { ...await session.readNow(), identifySerial: id.serial }); } catch (e) { return `the system's list of disks could not be read: ${message(e)}`; }
    };
    const host = await session.host();
    if (change) {
      if (host.duplicates?.length) return refuse(`another disk reports the same serial number and cannot be told apart from this one (${host.duplicates.join(', ')}). Disconnect it`, about);
      if (host.system !== false) return refuse(host.system === true ? ['this is the system or boot disk', ...(host.systemWhy ?? [])].join('. ') : 'whether this is the system or boot disk could not be determined', about);
    }

    const drive = driveInterface(session, { live, recheck, settling: action === 'settle' });
    const common = { serial: found.serial, designator: found.designator, shouldStop, onProgress: (p) => live('erase', { percent: p.percent }), ...(limitSeconds ? { limitSeconds } : {}) };
    let report;
    try {
      ({ report } = await (action === 'inspect' ? inspectSasDrive(drive.io, common)
        : action === 'settle' ? recoverSasDrive(drive.io, common)
          : runSasSanitize(drive.io, { ...common, method, jobId, confirmedUnits: expected.otherUnits ?? null })));
    } catch (e) {
      // The flow reports its own failures; this is one it could not, such as a job record that cannot be read.
      const sent = drive.state.sanitizeSent;
      return { ...refuse(message(e), about), ...(sent ? { sent: true, commandState: 'unknown', result: `ERASE STATE UNKNOWN: ${message(e)}` } : {}) };
    }
    const result = { ...base, ...about, ...report, jobId: report.jobId ?? jobId };
    result.warnings = [...(result.warnings ?? []), ...(session.notes ?? [])];
    const reply = drive.state.sanitizeReply;
    if (reply) result.command = `SANITIZE ${METHODS[report.method]?.command ?? ''}`.trim();
    // A verdict and a route only for a command known not to have run. With no known outcome, the codes alone.
    if (reply && !result.ok && ['refused', 'not-sent'].includes(result.commandState)) {
      result.transport = transportOf(reply);
      const why = refusalText(system.platform, reply);
      result.error = [result.error, why].filter(Boolean).join(' ');
      result.result = [result.result, why].filter(Boolean).join(' ');
    } else if (reply && !result.ok && result.commandState === 'unknown' && !['sent', 'running'].includes(sendOutcome(reply))) {
      result.transport = transportOf(reply);
      const codes = `The command returned: ${transportText(result.transport)}.`;
      const join = (text) => (text ? `${/[.!?]$/.test(text) ? text : `${text}.`} ${codes}` : codes);
      result.error = join(result.error);
      result.result = join(result.result);
    }
    return result;
  } finally {
    live('finish');
    await session.close().catch(() => {});
  }
}
