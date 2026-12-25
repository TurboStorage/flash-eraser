// Which program keeps a Windows volume from being locked, in words a user can act on. Read only.
//
// WSL (Linux inside Windows) opens every drive letter when it starts, and keeps it open while it runs, also after an
// unmount inside Linux. Windows does that for it in a dllhost.exe with this AppID (Plan9FileSystem, vp9fs.dll), so
// the open handle alone names only "dllhost".
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { windowsPowershellPath } from '../drives/devices.js';
import { runNativeProbe } from '../drives/native-probe.js';

export const WSL_DRIVES_APPID = '{DFB65C4C-B34F-435D-AFE9-A86218684AA8}';
export const WSL_NAME = 'WSL (Linux inside Windows)';
export const WSL_ADVICE = 'WSL opens every drive when it starts. Finish what runs in it, then run "wsl --shutdown" (this ends everything in WSL) and try again.';
const run = promisify(execFile);

// Holders as the native probe lists them: { pid, processName, path, dosPath, accessMask }.
export async function nameHolders(list, { execute = run } = {}) {
  const holders = (list ?? []).map((h) => ({ pid: h.pid, name: h.processName, reason: `has open handle: ${h.dosPath || h.path}`, path: h.path, dosPath: h.dosPath ?? null, accessMask: h.accessMask }));
  const pids = [...new Set(holders.filter((h) => /^dllhost(\.exe)?$/i.test(h.name) && Number.isSafeInteger(h.pid) && h.pid > 0).map((h) => h.pid))];
  if (!pids.length) return holders;
  let wsl = [];
  try {
    const script = `Get-CimInstance Win32_Process -Filter "${pids.map((p) => `ProcessId=${p}`).join(' OR ')}" | Where-Object { $_.CommandLine -like '*${WSL_DRIVES_APPID}*' } | ForEach-Object { $_.ProcessId }`;
    wsl = String((await execute(windowsPowershellPath(), ['-NoProfile', '-NonInteractive', '-Command', script], { timeout: 5000, windowsHide: true })).stdout).split(/\s+/).filter(Boolean).map(Number);
  } catch { /* the plain name stays */ }
  return holders.map((h) => (wsl.includes(h.pid) ? { ...h, name: WSL_NAME, reason: `${h.reason}. ${WSL_ADVICE}`, wsl: true } : h));
}

export function heldByText(holders) {
  const seen = [...new Set(holders.map((h) => `${h.name} (${h.pid}): ${h.dosPath || h.path}`))].slice(0, 5).join('; ');
  return `held by ${seen}${holders.some((h) => h.wsl) ? `. ${WSL_ADVICE}` : ''}`;
}

// An erase that ended because a volume could not be locked: adds who holds it.
// Only for a result that is certain nothing was sent. The look-up comes just after the refusal, is short, and says so.
export async function explainHeld(result, disk, { nativeProbe = runNativeProbe, execute } = {}) {
  if (!result || result.ok !== false || result.sent !== false || !['not-sent', 'refused', undefined].includes(result.commandState) || !/lock refused \(in use\)/.test(`${result.error ?? ''} ${result.result ?? ''}`)) return result;
  let holders = [];
  try { const r = await nativeProbe('handles', ['--disk', String(disk)], { timeoutMs: 6000 }); if (r?.used && r.ok) holders = await nameHolders(r.data?.holders, { execute }); } catch { /* the refusal stands without a name */ }
  if (!holders.length) return result;
  const who = heldByText(holders), add = (t) => (typeof t === 'string' ? `${t.replace(/\s*\.?\s*$/, '')}. Checked just after: the drive is ${who}` : t);
  return { ...result, error: add(result.error), ...(result.result != null ? { result: add(result.result) } : {}), holders };
}
