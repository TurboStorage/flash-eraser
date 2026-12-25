// Keeps Linux from sleeping or shutting down while an erase runs, with systemd-inhibit around a child that only
// waits for its standard input to close: it ends with this process, however this process ends.
import { spawn as nodeSpawn } from 'node:child_process';

export const NO_INHIBIT = 'The PC could not be kept awake (systemd-inhibit is missing or did not start). Turn sleep off by hand until the erase has ended: sleep or a shutdown during an erase can interrupt it, and on SATA leave the drive locked with the password that was shown.';

const ARGS = ['--what=sleep:idle:shutdown:handle-lid-switch', '--who=Flash Eraser', '--why=a drive erase is running', '--mode=block', 'sh', '-c', 'echo held; exec cat >/dev/null'];

// Resolves to { held, warning, release() }. It never rejects.
export function keepAwake({ spawn = nodeSpawn, waitMs = 5000 } = {}) {
  return new Promise((resolve) => {
    let child = null, settled = false;
    const release = () => { try { child?.stdin.end(); } catch { /* already gone */ } };
    const done = (held) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (!held) release();
      resolve({ held, warning: held ? null : NO_INHIBIT, release });
    };
    const timer = setTimeout(() => done(false), waitMs);
    try {
      child = spawn('systemd-inhibit', ARGS, { stdio: ['pipe', 'pipe', 'ignore'] });
      child.on('error', () => done(false));
      child.on('exit', () => done(false));
      child.stdin.on('error', () => {});
      child.stdout.once('data', () => done(true));
    } catch { done(false); }
  });
}
