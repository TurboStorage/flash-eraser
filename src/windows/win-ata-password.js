// The SATA password file on Windows: Administrators and SYSTEM only. The security descriptor (owner, no inherited
// entries) is given to the call that creates the file, and owner, entries, links and final path are checked through
// the open handle before the first byte is written or read. The folder is held open by handle (win-manifest.js)
// meanwhile. The helper takes its request on standard input, so the password is never on a command line or in the
// script. To read, the request carries a fresh random pad as long as the largest file, and the helper answers with
// the file XORed with it: standard output never holds the password in any form.
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { PINNED_ADD_TYPE_PS } from './win-manifest.js';
import { writeScriptFile, removeScriptFile, scriptLaunchArgs } from './win-script-file.js';
import { windowsPowershellPath } from '../drives/devices.js';
import { helperEnv } from './win-helper-spawn.js';
import { Secret } from '../ata/ata-secret.js';

export const SECRET_FILE_CSHARP = String.raw`using System;
using System.IO;
using System.ComponentModel;
using System.Text;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
public static class FeSecretFile {
  [StructLayout(LayoutKind.Sequential)] public struct SA { public int Length; public IntPtr Descriptor; public int Inherit; }
  [StructLayout(LayoutKind.Sequential)] public struct INFO { public uint Attributes, CreatedLow, CreatedHigh, AccessedLow, AccessedHigh, WrittenLow, WrittenHigh, Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow; }
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s, uint rev, out IntPtr sd, IntPtr len);
  [DllImport("advapi32.dll", SetLastError=true)] static extern uint GetSecurityInfo(SafeFileHandle h, int type, uint info, out IntPtr o, out IntPtr g, out IntPtr d, out IntPtr s, out IntPtr sd);
  [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out INFO i);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder b, uint n, uint f);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetFileInformationByHandle(SafeFileHandle h, int cls, ref int info, int size);
  const uint GenericRead = 0x80000000, GenericWrite = 0x40000000, Delete = 0x10000, CreateNew = 1, OpenExisting = 3, OpenReparsePoint = 0x00200000, WriteThrough = 0x80000000;
  const string Admins = "S-1-5-32-544", SystemSid = "S-1-5-18";
  static IOException Refuse(string why) { return new IOException("password file refused: " + why); }
  static RawSecurityDescriptor Descriptor(SafeFileHandle h) {
    IntPtr o, g, d, s, sd;
    uint r = GetSecurityInfo(h, 1, 0x1 | 0x4, out o, out g, out d, out s, out sd);
    if (r != 0) throw new Win32Exception((int)r);
    try { var raw = new byte[(int)GetSecurityDescriptorLength(sd)]; Marshal.Copy(sd, raw, 0, raw.Length); return new RawSecurityDescriptor(raw, 0); }
    finally { LocalFree(sd); }
  }
  // testOwnerSid is a test seam only (the app passes null): it adds one trusted SID.
  static void Check(SafeFileHandle h, string path, string testOwnerSid) {
    INFO i;
    if (!GetFileInformationByHandle(h, out i)) throw new Win32Exception(Marshal.GetLastWin32Error());
    if ((i.Attributes & (0x400 | 0x10)) != 0) throw Refuse("it is a link or a folder");
    if (i.Links != 1) throw Refuse("it has more than one name");
    var sb = new StringBuilder(1024);
    uint n = GetFinalPathNameByHandleW(h, sb, 1024, 0);
    string final = sb.ToString();
    if (final.StartsWith(@"\\?\")) final = final.Substring(4);
    if (n == 0 || n >= 1024 || !string.Equals(Path.GetFileName(final), Path.GetFileName(path), StringComparison.OrdinalIgnoreCase)) throw Refuse("its final path differs");
    var rsd = Descriptor(h);
    string owner = rsd.Owner == null ? "(none)" : rsd.Owner.Value;
    if (owner != Admins && owner != SystemSid && (testOwnerSid == null || owner != testOwnerSid)) throw Refuse("owner " + owner + " is not Administrators or SYSTEM");
    if ((rsd.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0 || rsd.DiscretionaryAcl == null) throw Refuse("it takes inherited permissions");
    foreach (GenericAce g in rsd.DiscretionaryAcl) {
      var q = g as CommonAce;
      if (q == null || q.AceType != AceType.AccessAllowed || (q.AceFlags & AceFlags.Inherited) != 0) throw Refuse("it has an entry of another kind or an inherited one");
      string sid = q.SecurityIdentifier.Value;
      if (sid != Admins && sid != SystemSid && sid != testOwnerSid) throw Refuse("an extra entry for " + sid);
    }
  }
  public static string Sddl(string testOwnerSid) {
    if (testOwnerSid == null) return "O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)";
    return "O:" + testOwnerSid + "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;" + testOwnerSid + ")";
  }
  public static void Create(string path, byte[] data, string testOwnerSid) {
    IntPtr sd;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(Sddl(testOwnerSid), 1, out sd, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
    IntPtr sa = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SA)));
    try {
      var a = new SA(); a.Length = Marshal.SizeOf(typeof(SA)); a.Descriptor = sd; a.Inherit = 0;
      Marshal.StructureToPtr(a, sa, false);
      var h = CreateFileW(path, GenericRead | GenericWrite | Delete, 0, sa, CreateNew, OpenReparsePoint | WriteThrough, IntPtr.Zero);
      if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
      using (h) {
        bool done = false;
        try {
          Check(h, path, testOwnerSid);
          using (var fs = new FileStream(new SafeFileHandle(h.DangerousGetHandle(), false), FileAccess.Write)) { fs.Write(data, 0, data.Length); fs.Flush(true); }
          done = true;
        } finally { if (!done) { int yes = 1; SetFileInformationByHandle(h, 4, ref yes, 4); } }
      }
    } finally { Marshal.FreeHGlobal(sa); LocalFree(sd); }
  }
  static SafeFileHandle Existing(string path) {
    var h = CreateFileW(path, GenericRead, 1, IntPtr.Zero, OpenExisting, OpenReparsePoint, IntPtr.Zero);
    if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
    return h;
  }
  public static byte[] Read(string path, string testOwnerSid) {
    using (var h = Existing(path)) {
      Check(h, path, testOwnerSid);
      using (var fs = new FileStream(new SafeFileHandle(h.DangerousGetHandle(), false), FileAccess.Read)) {
        if (fs.Length > 4096) throw Refuse("it is too large");
        var b = new byte[fs.Length];
        int at = 0;
        while (at < b.Length) { int r = fs.Read(b, at, b.Length - at); if (r <= 0) break; at += r; }
        return b;
      }
    }
  }
  // Owner and permissions of an existing file, as read from its handle.
  public static string Describe(string path) {
    using (var h = Existing(path)) return Descriptor(h).GetSddlForm(AccessControlSections.Owner | AccessControlSections.Access);
  }
}`;

const MAX_BYTES = 4096;

// The helper script. It holds no secret: the request is one line on standard input,
// "<create|read> <path base64> <data or pad base64> <test SID or ->", and the answer one line "OK [base64]" or
// "ERR text".
export function passwordFileScript() {
  return `$ErrorActionPreference='Stop'
${PINNED_ADD_TYPE_PS}
Add-Type -TypeDefinition @'
${SECRET_FILE_CSHARP}
'@
$folder = $null
try {
  $p = [Console]::In.ReadLine().Split(' ')
  $path = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p[1]))
  $sid = if ($p[3] -eq '-') { $null } else { $p[3] }
  $folder = [FePinned]::OpenFolderPinned([IO.Path]::GetDirectoryName($path), $sid)
  if ($p[0] -eq 'create') {
    $data = [Convert]::FromBase64String($p[2])
    try { [FeSecretFile]::Create($path, $data, $sid) } finally { [Array]::Clear($data, 0, $data.Length) }
    [Console]::Out.WriteLine('OK')
  } elseif ($p[0] -eq 'read') {
    $pad = [Convert]::FromBase64String($p[2])
    $data = [FeSecretFile]::Read($path, $sid)
    try {
      if ($pad.Length -lt $data.Length) { throw 'password file refused: the pad is shorter than the file' }
      for ($i = 0; $i -lt $data.Length; $i++) { $data[$i] = $data[$i] -bxor $pad[$i] }
      [Console]::Out.WriteLine('OK ' + [Convert]::ToBase64String($data))
    } finally { [Array]::Clear($data, 0, $data.Length) }
  } else { throw 'unknown request' }
} catch { [Console]::Out.WriteLine('ERR ' + (($_.Exception.Message) -replace '[\\r\\n]+', ' ')) }
finally { if ($folder) { $folder.Dispose() } }`;
}

// Starts the helper through the hash-checked script loader and returns what it wrote to its pipe.
function runHelper(script, input) {
  const written = writeScriptFile(script);
  try { return execFileSync(windowsPowershellPath(), scriptLaunchArgs(written), { input, windowsHide: true, timeout: 60000, stdio: ['pipe', 'pipe', 'ignore'], env: helperEnv(written) }); }
  finally { removeScriptFile(written); }
}

function ask(op, file, data, { run = runHelper, testOwnerSid = null } = {}) {
  if (testOwnerSid !== null && !/^S-1-[0-9-]+$/.test(testOwnerSid)) throw new RangeError('test owner SID');
  const line = `${op} ${Buffer.from(file, 'utf8').toString('base64')} ${data ? data.toString('base64') : '-'} ${testOwnerSid ?? '-'}\n`;
  let out;
  // What a failed start threw can quote its input, so it is not passed on.
  try { out = String(run(passwordFileScript(), line)).trim(); } catch { throw new Error('password file helper failed to run'); }
  const answer = /^(OK|ERR) ?(.*)$/.exec(out);
  if (!answer) throw new Error('password file helper gave no answer');
  if (answer[1] === 'ERR') throw new Error(answer[2]);
  return answer[2];
}

// entry { jobId, serial, method, createdAt }; secret a Secret. run and testOwnerSid are test seams.
export function createPasswordFile(file, entry, secret, options) {
  const bytes = Buffer.from(JSON.stringify({ jobId: entry.jobId, serial: entry.serial, method: entry.method, createdAt: entry.createdAt, driveModel: entry.driveModel, driveSize: entry.driveSize, password: secret.reveal() }), 'utf8');
  try { ask('create', file, bytes, options); } finally { bytes.fill(0); }
}

export function readPasswordFile(file, options) {
  const pad = randomBytes(MAX_BYTES);
  const bytes = Buffer.from(ask('read', file, pad, options), 'base64');
  try {
    if (bytes.length > pad.length) throw new Error('password file refused: it is longer than the pad');
    for (let i = 0; i < bytes.length; i++) bytes[i] ^= pad[i];
    let v;
    try { v = JSON.parse(bytes.toString('utf8')); } catch { throw new Error('password file refused: it does not parse'); }
    if (typeof v?.password !== 'string' || typeof v.jobId !== 'string') throw new Error('password file refused: it holds no password entry');
    const { password, ...entry } = v;
    return { ...entry, secret: new Secret(password) };
  } finally { bytes.fill(0); pad.fill(0); }
}
