// How an elevated helper lists the drives without asking one that is being erased. The server puts what it already
// knows about each drive on the helper's command line and marks the ones at work; when the helper starts, it also
// leaves out every drive marked as at work by then (win-erase-mutex.js), so a job that began while the prompt was open
// counts too.
// A drive left out still counts in the check that only one drive reports a serial.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { discover, windowsPowershellPath } from './devices.js';

export const KNOWN_RE = /^[A-Za-z0-9_-]{0,6000}$/;
const numberOf = (d) => Number(/PhysicalDrive(\d+)$/.exec(d?.path || '')?.[1] ?? NaN);

export function encodeKnown(devices, atWork) {
  const rows = (devices ?? []).filter((d) => Number.isInteger(numberOf(d)))
    .map((d) => [numberOf(d), d.serial ?? '', d.serial ? '' : d.reportedUniqueId ?? '', atWork(d) ? 1 : 0]);
  return Buffer.from(JSON.stringify(rows)).toString('base64url');
}
export function decodeKnown(text = '') {
  if (!text) return [];
  const rows = JSON.parse(Buffer.from(text, 'base64url').toString('utf8'));
  if (!Array.isArray(rows) || !rows.every((r) => Array.isArray(r) && Number.isInteger(r[0]) && r[0] >= 0 && typeof r[1] === 'string' && typeof r[2] === 'string')) throw new Error('--known <drives>');
  return rows.map(([number, serial, uniqueId, atWork]) => ({ number, serial: serial || null, uniqueId: uniqueId || null, atWork: atWork === 1 }));
}

// Which of these disk numbers an erase job has marked as at work. Looking asks no drive.
export async function marksHeld(numbers, { execute = promisify(execFile) } = {}) {
  if (!numbers.length) return [];
  const script = `$ErrorActionPreference='Stop'
foreach ($n in @(${numbers.map(Number).join(',')})) {
  $held = $null
  try { if ([Threading.Mutex]::TryOpenExisting("Global\\FlashEraserAtWork-$n", [ref]$held)) { $held.Dispose(); $n } } catch { $n }
}`;
  const { stdout } = await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, timeout: 30000 });
  return String(stdout).split(/\r?\n/).filter((l) => l.trim()).map(Number);
}

// The drives for a helper: the ones not at work as Windows lists them now, the rest as the server knows them.
// disk: the helper's own drive, which it refuses while that one is at work.
export async function listForHelper({ disk, known = '' }, { find = discover, held = marksHeld } = {}) {
  const drives = decodeKnown(known);
  let taken;
  // When the marks cannot be looked at, every other drive is taken as at work.
  try { taken = new Set(await held(drives.map((d) => d.number))); } catch { taken = null; }
  const quiet = drives.filter((d) => d.atWork || (taken ? taken.has(d.number) : d.number !== disk));
  if (quiet.some((d) => d.number === disk)) throw new Error(`refusing: disk ${disk} is being erased; nothing was sent to it`);
  const skip = quiet.map((d) => d.number);
  const listed = await find(skip.length ? { skip } : undefined);
  return [...listed.filter((d) => !skip.includes(numberOf(d))), ...quiet.map((d) => ({ path: `\\\\.\\PhysicalDrive${d.number}`, serial: d.serial, reportedUniqueId: d.uniqueId }))];
}
