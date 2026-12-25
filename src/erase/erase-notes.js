// What a running or finished erase does not show by itself: a Sanitize whose percentage stops moving, and a drive
// that goes on working after it reports done. Pure functions: no device access, no polling of their own.
//
// How long the same percentage may stand before it is said to stand still:
//   - Five minutes, or the drive's own estimate for the whole action when that is longer. A drive that has shown no
//     change for as long as it said the complete erase would take is not on its normal course.
//   - Ten minutes when the drive gives no estimate (FFFFFFFFh or 0).
// Measured on test drives: a Sanitize that finished took 2 to 100 s. One consumer QLC drive stood at 1 % for 8 s
// and then finished. On an older firmware the same drive stood at 1 % for as long as it was watched, 28 minutes
// or more in the longest run (4 of 4 runs); on a newer firmware 4 of 4 finished in under 30 s. That the firmware was the
// cause is not proven, so the text suggests looking for one and promises nothing.
// The drive is read every two minutes after the first two (erase-jobs.js SANITIZE_READ_MS), so with five minutes the
// message first appears about six minutes after the command, when several of those slow reads gave the same value.
// The result is only a remark: it never ends a job, changes its outcome, sends anything or changes how often the
// drive is read. The time limits of the executors (three times the estimate plus ten minutes) are always longer.
export const STALL_MIN_SECONDS = 300, STALL_NO_ESTIMATE_SECONDS = 600;
export const stallAfterSeconds = (estimate) => (Number.isFinite(estimate) && estimate > 0 ? Math.max(STALL_MIN_SECONDS, estimate) : STALL_NO_ESTIMATE_SECONDS);

const ESTIMATE = { 4: 'cryptoErase', 2: 'blockErase', 3: 'overwrite' };
// The drive's estimate for a Sanitize action, from a decoded Sanitize Status log. sanact: CDW10 bits 2:0.
export const sanitizeEstimate = (log, sanact) => log?.estimatedSeconds?.[ESTIMATE[sanact]] ?? null;
export const SANACT = Object.freeze({ 'sanitize-crypto': 4, 'sanitize-block': 2, 'sanitize-overwrite': 3 });

export function duration(seconds) {
  const s = Math.max(0, Math.round(seconds));
  return s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}
export const FIRMWARE_HINT = "Look for newer firmware from the drive's maker.";
export const stallText = ({ percent, seconds }) => `The drive still reports the Sanitize as running, but it has stayed at ${percent}% for ${duration(seconds)}. ${FIRMWARE_HINT}`;

// Follows the percentages one job reads. The time counts from the first to the last reading with the same value,
// so reads that failed add nothing. stall() is null until the value has stood for long enough.
export function progressWatch(estimate = null) {
  const after = stallAfterSeconds(estimate);
  let held = null;
  return {
    read(percent, atMs) {
      if (!Number.isFinite(percent) || !Number.isFinite(atMs)) return;
      if (held?.percent === percent) held.last = Math.max(held.last, atMs); else held = { percent, since: atMs, last: atMs };
    },
    stall() {
      const seconds = held ? (held.last - held.since) / 1000 : 0;
      return held && seconds >= after ? { percent: held.percent, seconds, text: stallText({ percent: held.percent, seconds }) } : null;
    },
  };
}
// A result whose Sanitize was still running when the time limit passed also says that it stood still.
export const withStall = (result, stall) => (stall && result?.stillRunning === true ? { ...result, stall: { percent: stall.percent, seconds: Math.round(stall.seconds) }, result: `${result.result ?? ''} ${stall.text}`.trim() } : result);

// Compared as text: the SAS routes excuse exactly this one for a unit with a failed sanitize.
export const PARTITIONS_UNREAD = 'refusing: the partitions of the disk could not be read. Reconnect the drive or restart the PC so that Windows reads it again, then refresh. A drive locked with a password may stay unreadable in Windows; unlock it with Flash Eraser on Linux.';
// Measured with a power analyzer after the drive had reported a crypto Format done: one drive worked 54.7 s and 44.9 s
// more, another 24.6 s; others 3.0 s and 1.4 s after an erase. No NVMe, ATA or SCSI status read here shows this work.
export const KEEP_POWERED = 'Keep the drive powered for at least five minutes. One drive worked on for 55 seconds after it had reported done, and a larger or fuller drive may take longer. The app cannot see this work.';
// True when the erase command (or every overwrite pass) was reported complete, whatever the read-back then said.
export function reportedDone(r) {
  if (!r || typeof r !== 'object' || r.dryRun || r.stopped || r.timedOut || r.stillRunning || r.unconfirmed) return false;
  if ((r.commandState ?? (r.sent === true ? 'sent' : null)) !== 'sent') return false;
  if (r.passes != null) return r.passesDone === r.passes;
  if (r.sanitizeFinal != null || r.sanitizeState != null) return [1, 4].includes(r.sanitizeFinal?.statusCode ?? r.sanitizeFinal) || /^completed/.test(r.sanitizeState ?? '');
  if (String(r.method ?? '').startsWith('sanitize-')) return false; // no final state recorded
  if (r.tcgStatus != null) return r.tcgStatus === 0;
  // The Windows executors set 'sent' only after the command came back complete. The Linux steps have no such field.
  return r.commandState === 'sent' || (r.action === 'erase' && !r.error);
}
export const withKeepPowered = (r) => (reportedDone(r) ? { ...r, keepPowered: KEEP_POWERED } : r);
