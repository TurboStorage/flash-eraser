// Windows route scripts never run by path. Each script sits alone in a folder data\scripts\<uuid>
// (app-data.js), created atomically by createProtectedDir with ADMIN_ONLY_SDDL (elevated-paths.js): Administrators
// and SYSTEM only. data\scripts itself is created the same way, and an existing one must be a plain folder (no link
// or junction). A folder that already exists is refused, never adopted. The file is UTF-8 with a BOM, as Windows
// PowerShell reads it; Node computes its SHA-256 from the bytes it writes.
//
// PowerShell is started with a fixed -Command loader, not -File. The loader (scriptLoader) carries the file path
// (base64) and that hash, opens the file once through FePinned (win-manifest.js: FileShare.Read, owner and DACL read
// through the handle, final path equal to the expected path, then the bytes read through the same handle), compares
// the hash of those bytes with the one Node computed, and only then runs [ScriptBlock]::Create on the text. A file
// replaced, moved, owned by a standard user, or granted write to a non-admin principal never runs. Folder and file are
// removed when the run ends. Nothing is written under TEMP, ProgramData or the profile.
import { existsSync, writeFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { randomUUID, createHash } from 'node:crypto';
import { dataPath, APP_ROOT, ensureDir } from '../server/app-data.js';
import { windowsPowershellPath } from '../drives/devices.js';
import { createProtectedDir, ADMIN_ONLY_SDDL } from '../server/elevated-paths.js';
import { PINNED_ADD_TYPE_PS } from './win-manifest.js';

export const PS_LOADER_ARGS = Object.freeze(['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command']);
// The loader is fixed text (about 10,000 characters: the pinned helper's C#) plus one base64 path and one hash. Its launch line
// must stay at most half the CreateProcess limit (32,767 characters), which leaves room for the executable and arguments.
// The script text is never on the line.
export const LOADER_MAX_CHARS = 16384;
const MAX_SCRIPT_BYTES = 16 * 1024 * 1024;

// Creates data\scripts (or checks an existing one) without following a link: the parent is checked by ensureDir
// (app-data.js), and an existing base must be a plain folder. A missing base is created admin-only in one step.
function ensureScriptBase(base, top, create) {
  if (base !== top) ensureDir(path.dirname(base), top); // data\: reparse check only
  if (!existsSync(base)) { create(base, ADMIN_ONLY_SDDL); return; }
  ensureDir(base, top); // an existing folder must be a plain folder, not a link or junction
}

// Writes the script into a new protected folder and returns { file, sha256 }: the file path and the SHA-256 of the
// exact bytes written (BOM included). Throws before anything is started when the folder cannot be created.
// base: parent folder (default data\scripts); create(dir, sddl): atomic protected create (default createProtectedDir).
export function writeScriptFile(script, { base = dataPath('scripts'), top = APP_ROOT, create = createProtectedDir } = {}) {
  ensureScriptBase(base, top, create);
  const dir = path.join(base, randomUUID());
  create(dir, ADMIN_ONLY_SDDL);
  const file = path.join(dir, `script-${randomUUID()}.ps1`);
  const bytes = Buffer.from('﻿' + script, 'utf8');
  try { writeFileSync(file, bytes, { flag: 'wx' }); }
  catch (e) { rmSync(dir, { recursive: true, force: true }); throw e; }
  return { file, sha256: createHash('sha256').update(bytes).digest('hex') };
}

// Removes the script file and the per-run folder it was written into (the file's parent).
export function removeScriptFile(written) {
  if (!written?.file) return;
  rmSync(path.dirname(written.file), { recursive: true, force: true });
}

// The fixed loader text for one written script. testOwnerSid is a test seam only (production passes nothing): it adds one
// trusted owner SID, as FePinned.ReadPinnedOwnedBy does, so a test file owned by the test user can be read.
export function scriptLoader({ file, sha256 }, { testOwnerSid = null } = {}) {
  if (typeof file !== 'string' || !path.isAbsolute(file)) throw new RangeError('script path');
  if (!/^[0-9a-f]{64}$/.test(String(sha256))) throw new RangeError('script hash');
  if (testOwnerSid !== null && !/^S-1-[0-9-]+$/.test(testOwnerSid)) throw new RangeError('test owner SID');
  const pathB64 = Buffer.from(file, 'utf8').toString('base64');
  const read = testOwnerSid === null
    ? `[FePinned]::ReadPinned($p, ${MAX_SCRIPT_BYTES})`
    : `[FePinned]::ReadPinnedOwnedBy($p, ${MAX_SCRIPT_BYTES}, '${testOwnerSid}')`;
  return `$ErrorActionPreference = 'Stop'
${PINNED_ADD_TYPE_PS}
$p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${pathB64}'))
$b = ${read}
$h = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-', '').ToLowerInvariant()
if ($h -ne '${sha256}') { throw 'refusing: the script file changed after it was written (its hash differs); nothing was run' }
if ($b.Length -lt 3 -or $b[0] -ne 239 -or $b[1] -ne 187 -or $b[2] -ne 191) { throw 'refusing: the script has no UTF-8 byte order mark; nothing was run' }
& ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString($b, 3, $b.Length - 3)))`;
}

// The arguments for powershell.exe: the fixed options and the loader as the -Command text.
export function scriptLaunchArgs(written) { return [...PS_LOADER_ARGS, scriptLoader(written)]; }

// Write, start PowerShell with the loader, remove the file and its folder in every case.
export async function runScriptFile(script, execute, opts, { base, top, create } = {}) {
  const written = writeScriptFile(script, { base, top, create });
  try { return await execute(windowsPowershellPath(), scriptLaunchArgs(written), opts); }
  finally { removeScriptFile(written); }
}
