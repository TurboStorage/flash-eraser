// Live stage reports from the elevated Windows erase scripts. A script writes one line per stage to its standard
// output, "@@" + JSON { stage, at, data }, at the moment the stage starts; its result stays the one JSON object
// at the end. Nothing is written to disk and a failed report never affects the erase.
//   check   the disk, driver, Identify and logs are read          lock    volumes locked, dismounted, disk offline
//   mark    data samples read, test blocks saved and written      erase   the command goes out (one per run)
//   password  SATA: the password file is written and the security password commands go out
//   write   overwrite: one pass starts (data: pass, passes)       verify  read-back starts (data: final state)
//   checks  read-back results by position                          restore saved blocks are written back
//   finish  unlock, disk online
import { progressWatch } from '../erase/erase-notes.js';

export const LIVE_STAGES = Object.freeze(['check', 'lock', 'mark', 'password', 'erase', 'write', 'verify', 'checks', 'restore', 'finish']);
export const LIVE_PS = `function Send-Live([string]$stage, $data = $null) { try { [Console]::Out.WriteLine('@@' + ([ordered]@{ stage = $stage; at = [DateTime]::UtcNow.ToString('o'); data = $data } | ConvertTo-Json -Compress -Depth 4)); [Console]::Out.Flush() } catch { } }`;

export function parseLive(line) {
  if (typeof line !== 'string' || !line.startsWith('@@')) return null;
  try { const e = JSON.parse(line.slice(2)); return LIVE_STAGES.includes(e?.stage) && Number.isFinite(Date.parse(e.at)) ? { stage: e.stage, at: e.at, data: e.data ?? null } : null; } catch { return null; }
}

// The script's result without its stage lines. Throws like JSON.parse when there is none.
export const resultJson = (stdout) => JSON.parse(String(stdout).split(/\r?\n/).filter((l) => !l.startsWith('@@')).join('\n'));

// execFile's message repeats the whole command line, script text included. This keeps the exit code and the first line
// the script printed as an error; other errors keep their own message.
export function commandError(e) {
  const m = String(e?.message ?? e); if (!m.startsWith('Command failed')) return m;
  const how = e.killed ? 'was ended after its time limit' : e.signal ? `was ended (${e.signal})` : `stopped before it reported a result${e.code != null ? ` (exit code ${e.code})` : ''}`;
  const first = String(e.stderr ?? '').split(/\r?\n/).map((l) => l.trim()).find((l) => l && !l.startsWith('#< CLIXML') && !l.startsWith('<')) ?? '';
  return `The Windows script ${how}.${first ? ` ${first.slice(0, 300)}` : ''} The disk may still be offline.`;
}

// Runs one script. onLive gets each stage as it arrives (execFile's promise carries the child process).
export async function runLive(execute, exe, args, opts, onLive = null) {
  const p = execute(exe, args, opts);
  if (onLive && p?.child?.stdout) {
    let buf = '';
    p.child.stdout.on('data', (d) => {
      buf += d; let i;
      while ((i = buf.indexOf('\n')) >= 0) { const e = parseLive(buf.slice(0, i).trimEnd()); buf = buf.slice(i + 1); if (e) { try { onLive(e); } catch { /* the view must not affect the erase */ } } }
    });
  }
  let stdout; try { ({ stdout } = await p); } catch (e) { throw Object.assign(new Error(commandError(e)), { code: e?.code, killed: e?.killed, signal: e?.signal, stdout: e?.stdout, stderr: e?.stderr }); }
  return resultJson(stdout);
}

// "m:1048576:1 s:4096:0" from win-verify.js checkPs: kind (m test block, s sample, d block that held data), byte
// offset, 1 when it reads as it should after the erase, 0 when not, 2 for other bytes that a crypto erase may leave: [offset,
// as it should, allowed].
export function parseChecks(text) {
  const out = { m: [], s: [], d: [] };
  for (const t of String(text ?? '').split(' ')) { const x = /^([msd]):(\d+):([012])$/.exec(t); if (x) out[x[1]].push([Number(x[2]), x[3] === '1', ...(x[3] === '2' ? [true] : [])]); }
  return out;
}

// What a job shows while it runs (erase-jobs.js): stage start times, the drive's own percentages, read-back positions.
// estimate: the drive's own time for a Sanitize in seconds, or null (erase-notes.js progressWatch).
export function liveRecorder({ size = null, estimate = null } = {}) {
  const live = { size, stages: [], readings: [], checks: null, pass: null }, watch = progressWatch(estimate); let done = false;
  return {
    live,
    event(e) {
      // Something the user has to be told about this job, such as where its saved files are: not a step.
      if (e.data?.notice) { live.notice = String(e.data.notice); return; }
      if (e.stage === 'checks') { live.checks = { ...parseChecks(e.data?.list), patternRequired: e.data?.patternRequired !== false, expect: ['zeros', 'ones', 'any'].includes(e.data?.expect) ? e.data.expect : null }; return; }
      if (e.stage === 'verify' && [1, 4].includes(e.data?.state)) live.readings.push({ at: e.at, percent: 100, done: true });
      // The read-back starts when the drive has reported the erase done (state: a Sanitize's end; 3 is a failure).
      if (e.stage === 'verify') done = e.data?.state == null || [1, 4].includes(e.data.state);
      if (e.stage === 'write') { live.pass = e.data ?? null; if (live.stages.at(-1)?.id === 'write') return; }
      live.stages.push({ id: e.stage, at: e.at });
    },
    reading(percent, at) { watch.read(percent, Date.parse(at)); live.readings.push({ at, percent }); if (live.readings.length > 2000) live.readings.splice(1, 1); },
    stage: () => live.stages.at(-1)?.id ?? null,
    stall: () => watch.stall(),
    done: () => done,
  };
}
