// The temporary SATA password between the job and the window. It is held in memory only, as a Secret, by job id. The
// layer hands it over (offer); the window fetches it (read) and says that it has shown it (shown). Only that answer
// makes offer() true, so SET PASSWORD is sent only for a password the operator has seen.
import { Secret, scrub } from '../ata/ata-secret.js';

export const SHOW_TIMEOUT_MS = 60_000;

export function createSecretDesk({ timeoutMs = SHOW_TIMEOUT_MS, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  const held = new Map(); // job id -> { secret, drive, file, showing, settle, confirmed, missed }

  const end = (entry, seen) => {
    const settle = entry.settle;
    entry.settle = null;
    if (seen) entry.confirmed = true; else entry.missed = true;
    settle?.(seen);
  };

  function offer(jobId, drive, text, file) {
    let entry = held.get(jobId);
    if (entry && entry.secret.reveal() === text) {
      // Shown already in this job: it stays where the window can fetch it.
      if (entry.confirmed) return Promise.resolve(true);
    } else {
      entry?.secret.wipe();
      entry = { secret: new Secret(text), drive, file, showing: 0, settle: null, confirmed: false, missed: false };
      held.set(jobId, entry);
    }
    if (entry.settle) end(entry, false);
    entry.showing += 1;
    return new Promise((resolve) => {
      const timer = setTimer(() => end(entry, false), timeoutMs);
      timer?.unref?.();
      entry.settle = (seen) => { clearTimer(timer); resolve(seen); };
    });
  }

  function read(jobId) {
    const entry = held.get(jobId);
    return entry ? { password: entry.secret.reveal(), file: entry.file, showing: entry.showing } : null;
  }

  // false when nothing waits for that showing.
  function shown(jobId, showing) {
    const entry = held.get(jobId);
    if (!entry?.settle || entry.showing !== showing) return false;
    end(entry, true);
    return true;
  }

  const status = (jobId) => {
    const entry = held.get(jobId);
    if (!entry) return {};
    return entry.settle ? { passwordWaiting: true } : { passwordKept: true };
  };

  const missed = (jobId) => Boolean(held.get(jobId)?.missed && !held.get(jobId)?.confirmed);

  // The drive is read with security disabled: every password held for it is of no more use.
  function wipeDrive(drive) {
    for (const [jobId, entry] of held) {
      if (entry.drive !== drive) continue;
      if (entry.settle) end(entry, false);
      entry.secret.wipe();
      held.delete(jobId);
    }
  }

  // A copy of value with every form of every held password removed.
  function clean(value) {
    const secrets = [...held.values()].map((e) => e.secret);
    if (!secrets.length) return value;
    const walk = (v) => (typeof v === 'string' ? scrub(v, secrets) : Array.isArray(v) ? v.map(walk)
      : v && typeof v === 'object' && !Buffer.isBuffer(v) ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)])) : v);
    return walk(value);
  }

  return { offer, read, shown, status, missed, wipeDrive, clean };
}
