// SCSI status and sense data, fixed (70h, 71h) and descriptor (72h, 73h) format, and what they say about a sanitize.
// Pure. Anything short, malformed or unlisted is "unknown", never "fine".
//
// Sources: SPC-5 4.4 as reproduced in Seagate 100293068 Rev. K clause 2.4; sg3_utils sg_lib.c
// (sg_scsi_normalize_sense, sg_get_sense_progress_fld) and sg_lib_data.c (04h/1Bh, 31h/03h, 11h/15h).

export const STATUS = Object.freeze({ good: 0x00, check: 0x02, busy: 0x08, conflict: 0x18, full: 0x28, aborted: 0x40 });

const KEY = { none: 0, recovered: 1, notReady: 2, medium: 3, illegal: 5, attention: 6, protect: 7, abortedCommand: 0x0b };

// { key, asc, ascq, deferred, progress (0..65535 or null), format } or null when it cannot be read.
export function decodeSense(sense) {
  if (!Buffer.isBuffer(sense) || sense.length < 1) return null;
  const code = sense[0] & 0x7f;
  if (code === 0x70 || code === 0x71) {
    // ASC and ASCQ must be inside both the bytes received and the additional sense length.
    if (sense.length < 14 || sense[7] + 8 < 14) return null;
    const key = sense[2] & 0x0f;
    const hasProgress = sense.length >= 18 && sense[7] + 8 >= 18 && (sense[15] & 0x80) !== 0 && (key === KEY.none || key === KEY.notReady);
    return { key, asc: sense[12], ascq: sense[13], deferred: code === 0x71, progress: hasProgress ? sense.readUInt16BE(16) : null, format: 'fixed' };
  }
  if (code === 0x72 || code === 0x73) {
    if (sense.length < 8) return null;
    const key = sense[1] & 0x0f;
    const end = Math.min(sense.length, 8 + sense[7]);
    let progress = null;
    for (let at = 8; at + 2 <= end; at += 2 + sense[at + 1]) {
      const type = sense[at], length = sense[at + 1];
      if (at + 2 + length > end) break;
      if (key !== KEY.none && key !== KEY.notReady && type !== 0x0a) continue;
      if (type === 0x02 && length === 6 && (sense[at + 4] & 0x80)) progress = sense.readUInt16BE(at + 5);
      else if (type === 0x0a && length === 6 && progress === null) progress = sense.readUInt16BE(at + 6);
    }
    return { key, asc: sense[2], ascq: sense[3], deferred: code === 0x73, progress, format: 'descriptor' };
  }
  return null;
}

// What one sense block says: 'idle' | 'low-power' | 'running' | 'failed' | 'attention' | 'unknown'.
function meaning(s) {
  if (!s) return 'unknown';
  if (s.asc === 0x04 && s.ascq === 0x1b && (s.key === KEY.notReady || s.key === KEY.none)) return 'running';
  if (s.asc === 0x31 && s.ascq === 0x03 && s.key === KEY.medium) return 'failed';
  if (s.key === KEY.attention) return 'attention';
  if (s.key === KEY.none && s.asc === 0 && s.ascq === 0) return 'idle';
  if (s.key === KEY.none && s.asc === 0x5e) return 'low-power';
  return 'unknown';
}

// reply: { issued, ok, status, sense, data }. REQUEST SENSE answers with GOOD status and the sense as its data.
// TEST UNIT READY answers with its status and, on CHECK CONDITION, autosense.
// Returns { state: 'idle' | 'running' | 'failed' | 'attention' | 'unknown', progress }. 'idle' needs both.
export function sanitizeState({ requestSense, testUnitReady } = {}) {
  const answered = (r) => r?.issued === true && r.ok === true;
  const polled = answered(requestSense) && requestSense.status === STATUS.good ? decodeSense(requestSense.data) : null;
  const tur = answered(testUnitReady) ? testUnitReady : null;
  const turSense = tur?.status === STATUS.check ? decodeSense(tur.sense) : null;
  const a = polled && !polled.deferred ? meaning(polled) : 'unknown';
  const b = turSense && !turSense.deferred ? meaning(turSense) : 'unknown';
  // attention: one of the two replies reported a reset or a power-on, which is said once.
  if (a === 'running' || b === 'running') return { state: 'running', progress: polled?.progress ?? turSense?.progress ?? null, ...(a === 'attention' || b === 'attention' ? { attention: true } : {}) };
  if (a === 'failed' || b === 'failed') return { state: 'failed', progress: null };
  if ((a === 'idle' || a === 'low-power') && tur?.status === STATUS.good) return { state: 'idle', progress: null };
  if (a === 'attention' || b === 'attention') return { state: 'attention', progress: null };
  return { state: 'unknown', progress: null };
}

// What became of a command that changes the drive:
//   'not-sent'  never issued;
//   'sent'      the drive accepted it;
//   'refused'   the drive answered that it did not perform it;
//   'running'   the drive answered that a sanitize is already running;
//   'unknown'   it may have been performed.
export function sendOutcome(reply) {
  if (reply?.issued === false) return 'not-sent';
  if (reply?.ok !== true) return 'unknown';
  if (reply.status === STATUS.good) return 'sent';
  if (reply.status === STATUS.busy || reply.status === STATUS.conflict || reply.status === STATUS.full) return 'refused';
  if (reply.status !== STATUS.check) return 'unknown';
  const s = decodeSense(reply.sense);
  // Deferred sense reports an earlier command, so it says nothing about this one.
  if (!s || s.deferred) return 'unknown';
  if (s.key === KEY.recovered) return 'sent';
  if (s.asc === 0x04 && s.ascq === 0x1b) return 'running';
  if (s.key === KEY.illegal || s.key === KEY.attention || s.key === KEY.protect) return 'refused';
  return 'unknown';
}

// A block read: 'data', 'no-data' (the drive answers that the block must be written first, which it may do after a
// successful block or cryptographic erase: MEDIUM ERROR 11h/15h, or, on a drive formatted with protection
// information, a protection check ABORTED COMMAND 10h/xxh), or 'error'. Any other read error is an error.
export function readOutcome(reply, { protection = false } = {}) {
  if (reply?.issued !== true || reply.ok !== true) return 'error';
  if (reply.status === STATUS.good) return Buffer.isBuffer(reply.data) ? 'data' : 'error';
  if (reply.status !== STATUS.check) return 'error';
  const s = decodeSense(reply.sense);
  if (!s || s.deferred) return 'error';
  if (s.key === KEY.medium && s.asc === 0x11 && s.ascq === 0x15) return 'no-data';
  if (protection && s.key === KEY.abortedCommand && s.asc === 0x10) return 'no-data';
  return 'error';
}
