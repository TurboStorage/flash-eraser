// Where elevated helpers (UAC) write their results. Never the user's %TEMP%: any program running as
// the user can plant a link there and turn an administrator write into an overwrite of another file.
//
// Each run gets its own folder in the app's data folder, <app>\data\runs\FlashEraser-run-<uuid>
// (app-data.js), created in one atomic step by the elevated helper with CreateDirectoryW and a
// protected security descriptor (owner Administrators, no inheritance, Administrators and SYSTEM full
// control, Users read and delete only, so the server can remove the folder once it has read the result
// but cannot add or change a file in it). If anything already exists at that path (a folder, file, link
// or junction a program planted after seeing the id), creation fails and the helper stops before
// writing: nothing is ever adopted. A link or junction anywhere from the app folder down to data\runs is
// refused before the create. Output files are created new. The non-elevated server reads these files
// and then deletes the folder (removeRunDir).
// Security boundary: the app folder's own permissions (app-data.js). An account that can write the
// app folder (on this PC: every signed-in user, inherited Modify) can rename data\ or data\runs while a
// helper runs, forge a result, or simply edit the helper scripts that UAC then runs. The run folder and
// these checks stop accidents and links planted in data\ from redirecting an administrator write; they
// do not protect against that account. For a shared PC, put the app in a folder only administrators
// can write.
import { writeFileSync, mkdirSync, lstatSync, existsSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import path from 'node:path';
import { dataPath, ensureDir, APP_ROOT } from './app-data.js';

export const ID_RE = /^[0-9a-f-]{36}$/i;
// One-time token per helper launch: the server makes it, passes it as --token, and the
// helper echoes it in result.json. The server ignores a result without the same token.
export const TOKEN_RE = /^[0-9a-f]{32}$/;
export const newRunToken = () => randomBytes(16).toString('hex');
// Server side: parse a helper's result.json text and check its token. Never throws; returns
// { result } (token field removed) or { error }.
export function checkRunResult(text, token) {
  let r;
  try { r = JSON.parse(String(text)); } catch { return { error: 'The administrator helper\'s result is not valid JSON; ignored.' }; }
  if (!r || typeof r !== 'object' || Array.isArray(r)) return { error: 'The administrator helper\'s result has no fields; ignored.' };
  const a = Buffer.from(typeof r.token === 'string' ? r.token : ''), b = Buffer.from(String(token));
  if (!TOKEN_RE.test(String(token)) || a.length !== b.length || !timingSafeEqual(a, b)) return { error: 'The result file was not written by this administrator run (token missing or different); ignored.' };
  const { token: _drop, ...result } = r;
  return { result };
}
// Serials the elevated launch passes on a command line: ASCII only, no quote, percent, caret or
// backslash, no leading/trailing space; tighter than the launch's own check (elevatedCmdLine), so
// cmd and PowerShell quoting cannot break. Used by the self-test and scan helpers.
export const SERIAL_RE = /^[A-Za-z0-9._:\/-](?:[A-Za-z0-9 ._:\/-]{0,62}[A-Za-z0-9._:\/-])?$/;
// Users: 0x1200a9 (read, list, execute, synchronize) plus DELETE (0x10000) = 0x1300a9.
export const BASE_SDDL = 'O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1300a9;;;BU)';
// Administrators and SYSTEM only: for folders that hold scripts an administrator PowerShell runs (win-script-file.js).
// No Users, Authenticated Users or Everyone ACE, so a signed-in standard user cannot add or change a script.
export const ADMIN_ONLY_SDDL = 'O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)';
// Restore manifests (win-manifest.js): Administrators and SYSTEM full control, Authenticated Users read only
// (FR = 0x1200a9 read list/execute/read attributes). Standard users can read the hashes, not change them.
export const READ_ONLY_FOR_USERS_SDDL = 'O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FR;;;AU)';
export const runsBase = () => dataPath('runs');
// Fixed system paths, never taken from the environment: a program running as the user can set user
// environment variables (ProgramData, SystemRoot, PSModulePath, TEMP, PATH) that an elevated process
// started through UAC would otherwise inherit. Windows must be at C:\Windows (checked); elsewhere the
// elevated helpers refuse to run.
export const WINDOWS_ROOT = 'C:\\Windows', PROGRAM_DATA = 'C:\\ProgramData';
export const programData = () => PROGRAM_DATA;
export function runDirPath(id, base = runsBase()) {
  if (!ID_RE.test(String(id))) throw new RangeError('run id');
  return path.join(base, `FlashEraser-run-${id}`);
}
// Server side, after the result is read: delete the run folder (best effort; a folder that cannot be
// removed is left and reported, never retried in a loop).
export function removeRunDir(id, { base = runsBase(), rm = rmSync } = {}) {
  const dir = runDirPath(id, base);
  try { rm(dir, { recursive: true, force: true }); return { removed: true, dir }; } catch (e) { return { removed: false, dir, error: e.message }; }
}
// Called first in every elevated helper: replaces the whole environment with fixed system values,
// TEMP/TMP pointing at the helper's own admin-only run folder (PowerShell's Add-Type compiles and loads
// code from TEMP). Child processes inherit this environment.
export function lockElevatedEnv(runDir, { exists = existsSync } = {}) {
  if (!exists(`${WINDOWS_ROOT}\\System32\\ntoskrnl.exe`) || !exists(PROGRAM_DATA)) throw new Error('refusing: Windows is not at C:\\Windows; the elevated helpers only use fixed system paths');
  const s32 = `${WINDOWS_ROOT}\\System32`;
  const env = { SystemRoot: WINDOWS_ROOT, windir: WINDOWS_ROOT, SystemDrive: 'C:', ProgramData: PROGRAM_DATA, ALLUSERSPROFILE: PROGRAM_DATA, ComSpec: `${s32}\\cmd.exe`,
    PATH: [s32, `${s32}\\Wbem`, `${s32}\\WindowsPowerShell\\v1.0`].join(';'), PATHEXT: '.COM;.EXE;.BAT;.CMD',
    PSModulePath: [`${s32}\\WindowsPowerShell\\v1.0\\Modules`, 'C:\\Program Files\\WindowsPowerShell\\Modules'].join(';'), TEMP: runDir, TMP: runDir };
  for (const k of Object.keys(process.env)) delete process.env[k];
  Object.assign(process.env, env);
  return env;
}

// The server on Windows, before it starts anything: the same system values, plus the few user variables it needs.
// The launcher gives it this environment already; a server started without the launcher cleans its own. TEMP and
// TMP then move to the app's data folder (useAppTemp). Windows elsewhere than C:\Windows keeps the folder it reports.
export const SERVER_KEEP = Object.freeze(['APPDATA', 'COMPUTERNAME', 'FLASH_ERASER_NO_NATIVE', 'HOMEDRIVE', 'HOMEPATH', 'LOCALAPPDATA', 'NUMBER_OF_PROCESSORS', 'OS', 'PORT',
  'PROCESSOR_ARCHITECTURE', 'PROCESSOR_IDENTIFIER', 'PUBLIC', 'TEMP', 'TMP', 'USERDOMAIN', 'USERNAME', 'USERPROFILE']);
export function cleanServerEnv({ env = process.env, exists = existsSync } = {}) {
  const win = exists(`${WINDOWS_ROOT}\\System32\\ntoskrnl.exe`) ? WINDOWS_ROOT : env.SystemRoot ?? WINDOWS_ROOT, s32 = `${win}\\System32`, drive = win.slice(0, 2);
  const keep = Object.entries(env).filter(([k]) => SERVER_KEEP.includes(k.toUpperCase()));
  for (const k of Object.keys(env)) delete env[k];
  return Object.assign(env, Object.fromEntries(keep), { SystemRoot: win, windir: win, SystemDrive: drive, ProgramData: `${drive}\\ProgramData`, ALLUSERSPROFILE: `${drive}\\ProgramData`, ComSpec: `${s32}\\cmd.exe`,
    PATH: [s32, win, `${s32}\\Wbem`, `${s32}\\WindowsPowerShell\\v1.0`].join(';'), PATHEXT: '.COM;.EXE;.BAT;.CMD',
    PSModulePath: [`${s32}\\WindowsPowerShell\\v1.0\\Modules`, `${drive}\\Program Files\\WindowsPowerShell\\Modules`].join(';') });
}

// PowerShell + P/Invoke: atomic create with the descriptor; ERROR_ALREADY_EXISTS (183) is a hard failure.
export function createProtectedDirScript(dir, sddl = BASE_SDDL) {
  const b64 = Buffer.from(dir, 'utf8').toString('base64');
  return `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
using System; using System.ComponentModel; using System.Runtime.InteropServices;
public static class FlashEraserDir {
  [StructLayout(LayoutKind.Sequential)] struct SA { public int nLength; public IntPtr sd; public bool inherit; }
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s, uint rev, out IntPtr sd, IntPtr size);
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool CreateDirectoryW(string path, ref SA sa);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
  public static void Create(string path, string sddl) {
    IntPtr sd; if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error(), "security descriptor");
    try { var sa = new SA { nLength = Marshal.SizeOf(typeof(SA)), sd = sd, inherit = false }; if (!CreateDirectoryW(path, ref sa)) throw new Win32Exception(Marshal.GetLastWin32Error(), "refusing: cannot create " + path + " (already exists, or not elevated)"); }
    finally { LocalFree(sd); }
  }
}
'@
[FlashEraserDir]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64}')), '${sddl}')
'created'`;
}
export function createProtectedDir(dir, sddl = BASE_SDDL) {
  execFileSync(`${WINDOWS_ROOT}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`, ['-NoProfile', '-NonInteractive', '-Command', createProtectedDirScript(dir, sddl)], { windowsHide: true, env: { SystemRoot: WINDOWS_ROOT, windir: WINDOWS_ROOT, TEMP: `${WINDOWS_ROOT}\\Temp`, TMP: `${WINDOWS_ROOT}\\Temp`, PSModulePath: `${WINDOWS_ROOT}\\System32\\WindowsPowerShell\\v1.0\\Modules` } });
}

// Called in the elevated helper only. create() must fail if the path exists (atomic create).
export function makeRunDir(id, { create = createProtectedDir, base = runsBase(), top = APP_ROOT } = {}) {
  const dir = runDirPath(id, base);
  ensureDir(base, top); // one level at a time, no link or junction at any level
  create(dir);
  const st = lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(`refusing: ${dir} is not a plain folder`);
  ensureDir(dir, top); // created where its path says (no parent swapped in between)
  return dir;
}

// Output files are always new ('wx' = CREATE_NEW): a planted file or link makes the write fail.
export const writeNew = (file, text, { write = writeFileSync } = {}) => write(file, text, { flag: 'wx' });
// Test helper standing in for createProtectedDir off Windows / without elevation: plain atomic mkdir.
export const createPlainDir = (dir) => mkdirSync(dir);

// Node reads NODE_OPTIONS (e.g. --require <file>) and similar variables before the helper's first
// line runs, so the environment must be cleaned before Node starts. The UAC prompt therefore starts a
// fixed-path cmd.exe with /d (no AutoRun from the registry), which blanks every Node variable and then
// starts node.exe by absolute path. checkCleanNode() is the backstop on the helper's first line.
export const NODE_VARS = Object.freeze(['NODE_OPTIONS', 'NODE_PATH', 'NODE_REPL_EXTERNAL_MODULE', 'NODE_ICU_DATA', 'NODE_EXTRA_CA_CERTS', 'NODE_V8_COVERAGE', 'NODE_PRESERVE_SYMLINKS', 'NODE_PRESERVE_SYMLINKS_MAIN', 'NODE_REDIRECT_WARNINGS', 'NODE_COMPILE_CACHE', 'NODE_DEBUG', 'NODE_DEBUG_NATIVE', 'NODE_PENDING_DEPRECATION', 'NODE_TLS_REJECT_UNAUTHORIZED', 'NODE_NO_WARNINGS', 'NODE_DISABLE_COLORS', 'UV_THREADPOOL_SIZE', 'NODE_SKIP_PLATFORM_CHECK', 'NODE_TEST_CONTEXT',
  // OpenSSL reads these when Node starts: a config file can load engine or provider DLLs.
  'OPENSSL_CONF', 'OPENSSL_MODULES', 'OPENSSL_ENGINES', 'OPENSSL_CONF_INCLUDE', 'SSL_CERT_FILE', 'SSL_CERT_DIR']);
// Pinned in the stub before Node starts (Node's own environment is then replaced by lockElevatedEnv).
export const STUB_FIXED = Object.freeze({ SystemRoot: 'C:\\Windows', windir: 'C:\\Windows', PATH: 'C:\\Windows\\System32;C:\\Windows' });
const CMD_SAFE = /^[^"%^\r\n\0]*$/;
export function elevatedCmdLine(nodeExe, args) {
  for (const a of [nodeExe, ...args]) if (typeof a !== 'string' || !CMD_SAFE.test(a)) throw new RangeError(`unsafe argument for the elevated launch: ${a}`);
  // cmd's set builtin runs no child process (enumerating all variables would start a child cmd that
  // runs the user's AutoRun), so the stub blanks the known code-loading variables and pins system paths.
  const clear = [...NODE_VARS.map((v) => `set "${v}="`), ...Object.entries(STUB_FIXED).map(([k, v]) => `set "${k}=${v}"`)].join(' & ');
  return `/d /c "${clear} & "${nodeExe}" ${args.map((a) => `"${a}"`).join(' ')}"`;
}
// One PowerShell single-quoted string. PowerShell ends such a string at a curly quote too, so all are doubled.
export const psQuote = (s) => `'${String(s).replace(/['\u2018-\u201b]/g, '$&$&')}'`;
// PowerShell (run unelevated by the server) that shows the UAC prompt for the cmd.exe stub and waits.
export function elevatedStartPs(nodeExe, args) {
  return `Start-Process -FilePath '${WINDOWS_ROOT}\\System32\\cmd.exe' -ArgumentList ${psQuote(elevatedCmdLine(nodeExe, args))} -Verb RunAs -Wait -WindowStyle Hidden`;
}
// What the server puts on every helper's command line: itself (process id and start time) and the latest time the
// helper may still begin. A prompt can stay open after the server is gone, or long after the button was pressed.
export const SERVER_RE = /^\d{1,10}:\d{12,16}$/;
export const UNTIL_RE = /^\d{12,16}$/;
// Worked out once: a later correction of the clock must not change it.
const SERVER_STARTED = Math.round(Date.now() - process.uptime() * 1000);
export const launchLimits = (ms) => ({ server: `${process.pid}:${SERVER_STARTED}`, until: String(Date.now() + Math.round(ms)) });
// When a process started (epoch ms), or null when there is no such process or it cannot be read.
export function processStartedAt(pid, { execute = execFileSync } = {}) {
  try {
    const out = execute(`${WINDOWS_ROOT}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`, ['-NoProfile', '-NonInteractive', '-Command', `(Get-Process -Id ${Number(pid)} -ErrorAction Stop).StartTime.ToUniversalTime().ToString('o')`], { windowsHide: true, encoding: 'utf8' });
    const at = Date.parse(String(out).trim());
    return Number.isFinite(at) ? at : null;
  } catch { return null; }
}
// Why the helper must not begin, or null.
export function staleLaunch({ server, until }, { now = Date.now, startedAt = processStartedAt } = {}) {
  if (now() > Number(until)) return 'this administrator run was approved too late; nothing was read or sent';
  const [pid, started] = String(server).split(':').map(Number);
  const actual = startedAt(pid);
  return actual === null || Math.abs(actual - started) > 5000 ? 'the Flash Eraser server that asked for this is gone; nothing was read or sent' : null;
}
export function checkCleanNode({ env = process.env, execArgv = process.execArgv } = {}) {
  const bad = NODE_VARS.filter((v) => env[v] != null && env[v] !== '');
  const flags = execArgv.filter((x) => /^--(require|import|loader|experimental-loader|inspect|eval|env-file)/.test(x) || x === '-r');
  if (bad.length || flags.length) throw new Error(`refusing: elevated helper started with ${[...bad, ...flags].join(', ')}`);
}
