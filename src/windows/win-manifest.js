// Restore manifests. The elevated erase writes, before its marker writes, a manifest of the
// three original 4 KiB blocks: job id, serial, disk size, the three offsets and the SHA-256 of each block.
// Layout: data\manifests (protected base, created by createProtectedDir with READ_ONLY_FOR_USERS_SDDL), and in it
// one job folder data\manifests\<job id> (same descriptor) holding manifest.json. The saved-blocks record stays in
// data\jobs so the non-elevated listing still works. Restore (elevated) refuses unless the record matches the
// manifest exactly, and refuses a manifest whose folders or file fail MANIFEST_FOLDER_PS (reparse point, owner, or a
// write/append/delete grant to a non-admin principal). A job with no valid manifest is never restored by this app:
// it predates manifests or its manifest is missing. See win-restore.js and win-verify.js markPs.
import path from 'node:path';
import { existsSync, rmSync } from 'node:fs';
import { dataPath, APP_ROOT, ensureDir } from '../server/app-data.js';
import { createProtectedDir, READ_ONLY_FOR_USERS_SDDL, ID_RE } from '../server/elevated-paths.js';

export const MANIFEST_NAME = 'manifest.json';

// Pure: where the manifest for a job is (no folder is created).
export function manifestPathFor(jobId, base = dataPath('manifests')) {
  if (!ID_RE.test(String(jobId))) throw new RangeError('job id');
  return path.join(base, jobId, MANIFEST_NAME);
}

// Creates the protected base (once) and the job's folder (atomic; an existing folder is refused, never adopted).
// Returns the manifest path the elevated script writes with CreateNew. Called before the script starts.
export function ensureManifestBase(base, { top = APP_ROOT, create = createProtectedDir } = {}) {
  ensureDir(path.dirname(base), top);
  if (!existsSync(base)) create(base, READ_ONLY_FOR_USERS_SDDL);
}
export function ensureManifestDir(jobId, { base = dataPath('manifests'), top = APP_ROOT, create = createProtectedDir } = {}) {
  if (!ID_RE.test(String(jobId))) throw new RangeError('job id');
  ensureManifestBase(base, { top, create });
  const dir = path.join(base, jobId);
  create(dir, READ_ONLY_FOR_USERS_SDDL);
  return path.join(dir, MANIFEST_NAME);
}

// Failure before the start: remove the job's manifest folder (it holds no manifest the run wrote).
export function removeManifestDir(manifestPath, { rm = rmSync } = {}) {
  if (manifestPath) rm(path.dirname(manifestPath), { recursive: true, force: true });
}

// After an erase whose command completed and whose read-back passed there is nothing left to put back: delete the
// saved blocks (up to 12 KiB of the erased drive's data in clear text), the armed reading and the manifest. Any other
// result keeps them. A file that cannot be deleted is reported, never hidden; the erase result itself does not change.
export function discardSavedBlocks(r, manifestPath = null, { rm: remove = rmSync, tries = 4, pause = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms) } = {}) {
  if (r?.commandState !== 'sent' || r.ok !== true || r.verify?.passed !== true || typeof r.savedBlocks !== 'string') return r;
  // Another program (a virus scanner) can hold the new file for a moment: retry briefly before reporting.
  const rm = (f, o) => { for (let i = 1; ; i++) { try { return remove(f, o); } catch (e) { if (i >= tries || !['EBUSY', 'EPERM', 'EACCES'].includes(e.code)) throw e; pause(250); } } };
  try {
    rm(r.savedBlocks, { force: true });
    if (r.savedBlocks.endsWith('.markers.json')) rm(`${r.savedBlocks.slice(0, -'.markers.json'.length)}.armed.json`, { force: true });
    removeManifestDir(manifestPath, { rm });
    return { ...r, savedBlocks: null, savedBlocksDeleted: true };
  } catch (e) { return { ...r, savedBlocksDeleted: false, savedBlocksNote: `The saved test blocks (data from before the erase) could not be deleted: ${r.savedBlocks} (${e.code ?? e.message}). Delete the file.` }; }
}

// PowerShell (elevated restore and erase). Get-ManifestAclProblem is pure: it takes the owner SID and rows of
// { Sid, Type, Rights } (FileSystemRights as an integer) and returns a reason or $null. Get-ManifestPathProblem reads
// one path (Get-Item for reparse points, Get-Acl for owner and grants). Test-ManifestFolders checks the base folder,
// the job folder and the manifest file (when it exists). Each returns a string when refused.
export const MANIFEST_FOLDER_PS = `function Get-ManifestAclProblem([string]$ownerSid, $aces) {
  $admins = @('S-1-5-32-544', 'S-1-5-18')
  if ($admins -notcontains $ownerSid) { return "owner $ownerSid is not Administrators or SYSTEM" }
  $writeBits = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000
  foreach ($ace in @($aces)) {
    if ([string]$ace.Type -ne 'Allow') { continue }
    if ($admins -contains [string]$ace.Sid) { continue }
    if ([int64]$ace.Rights -band $writeBits) { return "$($ace.Sid) can write, append or delete (rights 0x$(([int64]$ace.Rights).ToString('x')))" }
  }
  return $null
}
function Get-ManifestPathProblem([string]$p) {
  try { $it = Get-Item -LiteralPath $p -Force } catch { return "not readable: $p" }
  if ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) { return "reparse point (link or junction): $p" }
  $acl = Get-Acl -LiteralPath $p
  $ownerSid = ([Security.Principal.NTAccount]::new([string]$acl.Owner)).Translate([Security.Principal.SecurityIdentifier]).Value
  $aces = @($acl.Access | ForEach-Object { [pscustomobject]@{ Sid = ([Security.Principal.NTAccount]::new([string]$_.IdentityReference)).Translate([Security.Principal.SecurityIdentifier]).Value; Type = [string]$_.AccessControlType; Rights = [int64]$_.FileSystemRights } })
  $pr = Get-ManifestAclProblem $ownerSid $aces
  if ($pr) { return "$p : $pr" }
  return $null
}
function Test-ManifestBase([string]$base) {
  # The parent (data\) gets a reparse-point check only: it need not be Administrators-owned (a standard user cannot
  # create an Administrators-owned folder, so a swapped data\manifests fails the owner check on the base itself).
  $parent = [IO.Path]::GetDirectoryName($base)
  try { $pit = Get-Item -LiteralPath $parent -Force } catch { return "not readable: $parent" }
  if ($pit.Attributes -band [IO.FileAttributes]::ReparsePoint) { return "reparse point (link or junction): $parent" }
  $pr = Get-ManifestPathProblem $base; if ($pr) { return $pr }
  return $null
}
function Test-ManifestFolders([string]$jobDir, [string]$file) {
  $pr = Test-ManifestBase ([IO.Path]::GetDirectoryName($jobDir)); if ($pr) { return $pr }
  $paths = @($jobDir); if ([IO.File]::Exists($file)) { $paths += $file }
  foreach ($q in $paths) { $pr = Get-ManifestPathProblem $q; if ($pr) { return $pr } }
  return $null
}`;

// The elevated scripts read the manifest and the snapshot through one handle
// (FileShare.Read): the handle's final path must equal the expected path, and the bytes come from that same handle.
// A junction swapped in after a path check then fails the final-path test instead of being trusted.
export const PINNED_CSHARP = String.raw`using System;
using System.IO;
using System.ComponentModel;
using System.Text;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
public static class FePinned {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder b, uint n, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetLongPathNameW(string s, StringBuilder b, uint n);
    // FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC,
    // WRITE_OWNER, GENERIC_WRITE, GENERIC_ALL: any of these on an Allow ACE for a non-trusted SID refuses the file.
    const int WriteMask = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000;
    const string SidAdmins = "S-1-5-32-544", SidSystem = "S-1-5-18";
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint GetSecurityInfo(SafeFileHandle h, int objType, uint info, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr sd);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint GetSecurityDescriptorLength(IntPtr sd);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr LocalFree(IntPtr h);
    // FILE_LIST_DIRECTORY is the access that makes the open block a rename or delete of the folder (probed on Windows 11:
    // attribute-only access does not block a move); with no FILE_SHARE_DELETE, other processes cannot rename it while it is open.
    const uint ListDirectory = 0x1, ReadControl = 0x20000, FileReadAttributes = 0x80, ShareReadWrite = 0x1 | 0x2, OpenExisting = 3, BackupSemantics = 0x02000000;
    const int SeFileObject = 1; const uint OwnerAndDacl = 0x1 | 0x4;
    static string Long(string p) {
        var sb = new StringBuilder(1024);
        uint n = GetLongPathNameW(p, sb, 1024);
        if (n == 0 || n >= 1024) throw new IOException("long path name unavailable");
        return sb.ToString();
    }
    // Owner and DACL are read from the open handle (FileStream.GetAccessControl = GetSecurityInfo on that handle).
    // Trusted: Administrators and SYSTEM. testOwnerSid is a test seam only (production passes null): it adds one trusted SID.
    static void CheckSecurity(FileStream fs, string testOwnerSid) {
        var fsec = fs.GetAccessControl();
        var trusted = new System.Collections.Generic.List<string> { SidAdmins, SidSystem };
        if (testOwnerSid != null) trusted.Add(testOwnerSid);
        var owner = ((SecurityIdentifier)fsec.GetOwner(typeof(SecurityIdentifier))).Value;
        if (!trusted.Contains(owner) || (testOwnerSid == null && owner != SidAdmins && owner != SidSystem))
            throw new IOException("owner " + owner + " is not Administrators or SYSTEM");
        foreach (FileSystemAccessRule r in fsec.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
            if (r.AccessControlType != AccessControlType.Allow) continue;
            string sid = ((SecurityIdentifier)r.IdentityReference).Value;
            if (trusted.Contains(sid)) continue;
            if (((int)r.FileSystemRights & WriteMask) != 0)
                throw new IOException(sid + " can write, append or delete (rights 0x" + ((int)r.FileSystemRights).ToString("x") + ")");
        }
    }
    // Owner and DACL of an open handle (GetSecurityInfo on that handle), copied into a raw self-relative descriptor.
    static RawSecurityDescriptor RawSecurity(SafeFileHandle h) {
        IntPtr o, g, d, s, sd;
        uint r = GetSecurityInfo(h, SeFileObject, OwnerAndDacl, out o, out g, out d, out s, out sd);
        if (r != 0) throw new Win32Exception((int)r, "security information unavailable");
        try {
            int len = (int)GetSecurityDescriptorLength(sd);
            var raw = new byte[len];
            Marshal.Copy(sd, raw, 0, len);
            return new RawSecurityDescriptor(raw, 0);
        } finally { LocalFree(sd); }
    }
    // Owner must be Administrators or SYSTEM (or the test seam SID). With acl, a DACL must exist and no non-trusted SID may
    // hold an Allow ACE with a write right; an Allow ACE this code does not recognise is refused too.
    static void CheckRaw(RawSecurityDescriptor rsd, string testOwnerSid, bool acl) {
        var trusted = new System.Collections.Generic.List<string> { SidAdmins, SidSystem };
        if (testOwnerSid != null) trusted.Add(testOwnerSid);
        string owner = rsd.Owner == null ? "(none)" : rsd.Owner.Value;
        if (rsd.Owner == null || !trusted.Contains(owner) || (testOwnerSid == null && owner != SidAdmins && owner != SidSystem))
            throw new IOException("owner " + owner + " is not Administrators or SYSTEM");
        if (!acl) return;
        if ((rsd.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 || rsd.DiscretionaryAcl == null) throw new IOException("no discretionary ACL");
        foreach (GenericAce g in rsd.DiscretionaryAcl) {
            bool allow = g.AceType == AceType.AccessAllowed || g.AceType == AceType.AccessAllowedObject
                || g.AceType == AceType.AccessAllowedCallback || g.AceType == AceType.AccessAllowedCallbackObject;
            var q = g as QualifiedAce;
            if (q == null) { if (allow) throw new IOException("unrecognised allow ACE"); continue; }
            if (!allow) continue;
            string sid = q.SecurityIdentifier.Value;
            if (trusted.Contains(sid)) continue;
            if ((q.AccessMask & WriteMask) != 0) throw new IOException(sid + " can write, append or delete (rights 0x" + q.AccessMask.ToString("x") + ")");
        }
    }
    static string FinalOf(SafeFileHandle h) {
        var sb = new StringBuilder(1024);
        uint n = GetFinalPathNameByHandleW(h, sb, 1024, 0);
        if (n == 0 || n >= 1024) throw new IOException("final path unavailable");
        string f = sb.ToString();
        return f.StartsWith(@"\\?\") ? f.Substring(4) : f;
    }
    // The job folder is opened by handle (BACKUP_SEMANTICS, no FILE_SHARE_DELETE). Owner, DACL and final path are checked
    // through that handle, and the handle is returned open. While it is open another process cannot rename or delete the folder.
    public static SafeFileHandle OpenFolderPinned(string path, string testOwnerSid) {
        string want = Long(Path.GetFullPath(path));
        SafeFileHandle h = CreateFileW(want, ListDirectory | ReadControl | FileReadAttributes, ShareReadWrite, IntPtr.Zero, OpenExisting, BackupSemantics, IntPtr.Zero);
        if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "cannot open the job folder");
        try {
            CheckRaw(RawSecurity(h), testOwnerSid, true);
            if (!string.Equals(FinalOf(h), want, StringComparison.OrdinalIgnoreCase)) throw new IOException("final path differs from the expected path");
            return h;
        } catch { h.Dispose(); throw; }
    }
    // The manifest just written, re-checked through its own handle: owner and final path (opened FileShare.Read).
    public static void CheckOwnerAndPath(string path, string testOwnerSid) {
        string want = Long(Path.GetFullPath(path));
        using (var fs = new FileStream(want, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.None)) {
            CheckRaw(RawSecurity(fs.SafeFileHandle), testOwnerSid, false);
            if (!string.Equals(FinalOf(fs.SafeFileHandle), want, StringComparison.OrdinalIgnoreCase)) throw new IOException("final path differs from the expected path");
        }
    }
    public static byte[] ReadPinned(string path, long max) { return ReadPinnedOwnedBy(path, max, null); }
    // One handle, opened FileShare.Read: owner and DACL first (through the handle), then the final path must equal the expected
    // path (a junction or swapped folder fails here), then the bytes are read through the same handle. Never a second path open.
    public static byte[] ReadPinnedOwnedBy(string path, long max, string testOwnerSid) {
        string want = Long(Path.GetFullPath(path));
        using (var fs = new FileStream(want, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.None)) {
            CheckSecurity(fs, testOwnerSid);
            var sb = new StringBuilder(1024);
            uint n = GetFinalPathNameByHandleW(fs.SafeFileHandle, sb, 1024, 0);
            if (n == 0 || n >= 1024) throw new IOException("final path unavailable");
            string final = sb.ToString();
            if (final.StartsWith(@"\\?\")) final = final.Substring(4);
            if (!string.Equals(final, want, StringComparison.OrdinalIgnoreCase)) throw new IOException("final path differs from the expected path");
            if (fs.Length > max) throw new IOException("file too large");
            var buf = new byte[fs.Length];
            int off = 0;
            while (off < buf.Length) { int r = fs.Read(buf, off, buf.Length - off); if (r <= 0) break; off += r; }
            return buf;
        }
    }
}`;
// Add-Type once per process (the restore script already compiles other helpers).
export const PINNED_ADD_TYPE_PS = `if (-not ('FePinned' -as [type])) {
  Add-Type -TypeDefinition @'
${PINNED_CSHARP}
'@
}
function Read-PinnedText([string]$p) { return [Text.Encoding]::UTF8.GetString([FePinned]::ReadPinned($p, 1048576)) }`;
// Erase side: the restore manifest is written through the job folder's handle. The folder is opened by handle first
// (owner, DACL and final path through that handle) and kept open while the file is created with CreateNew; afterwards the new
// file's owner and final path are re-checked through its own handle. Needs PINNED_ADD_TYPE_PS and MANIFEST_FOLDER_PS first.
// testOwnerSid is a test seam only: the elevated script passes $null.
export const MANIFEST_WRITE_PS = `function Write-ManifestPinned([string]$mfPath, [byte[]]$bytes, $testOwnerSid = $null) {
  $dirHandle = [FePinned]::OpenFolderPinned([IO.Path]::GetDirectoryName($mfPath), $testOwnerSid)
  try {
    $mfProblem = Test-ManifestFolders ([IO.Path]::GetDirectoryName($mfPath)) $mfPath
    if ($mfProblem) { throw "refusing: the restore manifest folder fails the ownership check ($mfProblem); nothing was written" }
    $mFile = [IO.File]::Open($mfPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $mFile.Write($bytes, 0, $bytes.Length); $mFile.Flush($true) } finally { $mFile.Dispose() }
    [FePinned]::CheckOwnerAndPath($mfPath, $testOwnerSid)
  } finally { $dirHandle.Dispose() }
}`;
