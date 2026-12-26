// Test rig for the Windows SATA layer. The real helper script runs in Windows PowerShell with only its lowest
// calls replaced: every kernel32 import becomes a managed stand-in that asks this process over the pipe, and the
// storage cmdlets become functions. This process answers from simulator/ata-sim.js, so no disk is ever opened.
// fakeScript() throws unless every import and cmdlet it knows was replaced and no other import is left.
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { PINNED_ADD_TYPE_PS } from '../../src/windows/win-manifest.js';
import { openWindowsAtaHelper, ataHelperScript, createWinAtaIo } from '../../src/windows/win-ata-io.js';
import { createWinAtaStore } from '../../src/windows/win-ata-store.js';
import { windowsPowershellPath } from '../../src/drives/devices.js';
import { Secret } from '../../src/ata/ata-secret.js';
import { SERIAL, SECTORS } from './ata-erase-test-kit.js';

export const skip = process.platform === 'win32' ? false : 'needs Windows PowerShell';
export const DISK = 4000; // no PC has a disk with this number
export const MODEL = 'Simulated SATA SSD';

const SET_LAST = '[DllImport("kernel32.dll", SetLastError=true)] static extern void SetLastError(uint code);\n  ';
const ASK = (msg) => `Console.Out.WriteLine("@@io " + ${msg}); Console.Out.Flush(); string[] p = Console.In.ReadLine().Split(' '); if (p[0] == "die") Environment.Exit(3);`;
// An open with no sharing is asked as "<name> alone".
const open = (sig) => `static SafeFileHandle CreateFileW(${sig}) { ${ASK(`"open " + ${sig.split(',')[0].split(' ')[1]} + (${sig.split(',')[2].trim().split(' ')[1]} == 0 ? " alone" : "")`)} SetLastError(uint.Parse(p[1])); return new SafeFileHandle(p[0] == "ok" ? (IntPtr)1234 : (IntPtr)(-1), false); }`;

// The access list of the disk is asked as an open of "access-list"; answered with this code, it holds a virtual PC's account.
export const VIRTUAL_PC = 83;
// [the import as the script has it, its stand-in, how often it must occur]
const IMPORTS = [
  ['[DllImport("advapi32.dll", SetLastError=true)]\n  static extern bool GetKernelObjectSecurity(SafeFileHandle h, uint what, byte[] sd, int len, out int need);',
    `static bool GetKernelObjectSecurity(SafeFileHandle h, uint what, byte[] sd, int len, out int need) { ${ASK('"open access-list"')} need = 0; bool vm = p[1] == "${VIRTUAL_PC}"; SetLastError(uint.Parse(p[1])); if (p[0] != "ok" && !vm) return false; RawSecurityDescriptor d = new RawSecurityDescriptor(vm ? "D:P(A;;FA;;;S-1-5-83-1-1-2-3-4)(A;;FA;;;SY)" : "D:P(A;;FA;;;BA)(A;;FA;;;SY)"); need = d.BinaryLength; d.GetBinaryForm(sd, 0); return true; }`, 1],
  ['[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);',
    SET_LAST + open('string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t'), 1],
  ['[DllImport("kernel32.dll", SetLastError=true)] static extern bool DeviceIoControl(SafeFileHandle h, uint c, IntPtr i, int il, IntPtr o, int ol, out int r, IntPtr ov);',
    `static bool DeviceIoControl(SafeFileHandle h, uint c, IntPtr i, int il, IntPtr o, int ol, out int r, IntPtr ov) { byte[] b = new byte[il]; Marshal.Copy(i, b, 0, il); ${ASK('"ioctl " + c + " " + Convert.ToBase64String(b)')} byte[] back = Convert.FromBase64String(p[3]); Marshal.Copy(back, 0, o, back.Length); r = int.Parse(p[2]); SetLastError(uint.Parse(p[1])); return p[0] == "ok"; }`, 1],
  ['[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]\n  static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);',
    SET_LAST + open('string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl'), 1],
  ['[DllImport("kernel32.dll", SetLastError=true)]\n  static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);',
    `static bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov) { ${ASK('"prep " + code + " " + (inBuf == null ? "-" : Convert.ToBase64String(inBuf))')} ret = 0; if (p.Length > 2) { byte[] back = Convert.FromBase64String(p[2]); Array.Copy(back, outBuf, back.Length); ret = back.Length; } SetLastError(uint.Parse(p[1])); return p[0] == "ok"; }`, 1],
  ['[DllImport("kernel32.dll", SetLastError=true)] static extern bool SetFilePointerEx(SafeFileHandle h, long d, out long np, uint m);',
    SET_LAST + 'static long At; static bool SetFilePointerEx(SafeFileHandle h, long d, out long np, uint m) { At = d; np = d; return true; }', 1],
  ['[DllImport("kernel32.dll", SetLastError=true)] static extern bool ReadFile(SafeFileHandle h, byte[] b, int n, out int r, IntPtr o);',
    `static bool ReadFile(SafeFileHandle h, byte[] b, int n, out int r, IntPtr o) { ${ASK('"read " + At + " " + n')} r = 0; SetLastError(uint.Parse(p[1])); if (p[0] != "ok") return false; byte[] d = Convert.FromBase64String(p[2]); Array.Copy(d, b, d.Length); r = d.Length; return true; }`, 1],
  ['[DllImport("kernel32.dll", SetLastError=true)] static extern bool WriteFile(SafeFileHandle h, byte[] b, int n, out int w, IntPtr o);',
    `static bool WriteFile(SafeFileHandle h, byte[] b, int n, out int w, IntPtr o) { ${ASK('"write " + At + " " + Convert.ToBase64String(b, 0, n)')} w = p[0] == "ok" ? n : 0; SetLastError(uint.Parse(p[1])); return p[0] == "ok"; }`, 1],
  ['[DllImport("kernel32.dll", SetLastError=true)] static extern bool FlushFileBuffers(SafeFileHandle h);', 'static bool FlushFileBuffers(SafeFileHandle h) { return true; }', 1],
  ['[DllImport("kernel32.dll")] static extern uint SetThreadExecutionState(uint flags);',
    'static uint SetThreadExecutionState(uint flags) { Console.Out.WriteLine("@@note awake " + flags); return 1; }', 1],
];
const CMDLETS = ['Get-Disk', 'Get-PhysicalDisk', 'Get-Partition', 'Get-CimInstance'];
const FAKE_PINNED = `Add-Type -TypeDefinition @'
using System;
public static class FePinned { public static IDisposable OpenFolderPinned(string path, string sid) { Console.Out.WriteLine("@@note folder " + path); return new System.IO.MemoryStream(); } }
'@`;

const fakeCmdlets = (machine) => `$fake = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${Buffer.from(JSON.stringify(machine)).toString('base64')}')))
function Get-Disk { param([int]$Number = -1) $all = @($fake.disks); if ($Number -ge 0) { $all = @($all | Where-Object { $_.Number -eq $Number }); if (-not $all.Count) { throw 'no such disk' } }; $all }
function Get-PhysicalDisk { @($fake.physical) }
function Get-Partition { param([int]$DiskNumber, $ErrorAction) @($fake.partitions) }
function Get-CimInstance { param($Name, $ErrorAction) @($fake.pageFiles) }
`;

// scope keeps the per-drive mutex of one rig apart from that of tests running beside it.
export function fakeScript(script, machine, scope = 'test') {
  assert.equal(script.split(PINNED_ADD_TYPE_PS).length, 2, 'the pinned helper is in the script once');
  let s = script.replace(PINNED_ADD_TYPE_PS, () => FAKE_PINNED);
  for (const [from, to, times] of IMPORTS) {
    assert.equal(s.split(from).length - 1, times, `import not found as expected: ${from.slice(-90)}`);
    s = s.split(from).join(to);
  }
  const left = s.split('\n').filter((l) => l.includes('DllImport') && !l.includes('static extern void SetLastError(uint code);'));
  assert.deepEqual(left, [], 'an import that was not replaced');
  assert.equal((s.match(/static extern/g) ?? []).length, (s.match(/static extern void SetLastError/g) ?? []).length);
  for (const name of new Set(s.match(/\b(Get|Set|Clear|Initialize|Format)-(Disk|Physical\w+|Partition|Volume|CimInstance)\b/g) ?? [])) assert.ok(CMDLETS.includes(name), `cmdlet without a stand-in: ${name}`);
  assert.ok(!/Storage\\/.test(s), 'no module-qualified cmdlet');
  assert.equal(s.split("FlashEraserErase-'").length, 2, 'the per-drive mutex');
  return fakeCmdlets(machine) + s.replace("FlashEraserErase-'", () => `FlashEraserErase-${scope}-'`);
}

export const goodMachine = (changes = {}) => ({
  disks: [{ Number: DISK, SerialNumber: SERIAL, UniqueId: '5000000000000001', FriendlyName: MODEL, BusType: 'SATA', Size: SECTORS * 512, IsOffline: false, IsSystem: false, IsBoot: false, IsClustered: false, IsHighlyAvailable: false, ...changes.disk }, ...(changes.others ?? [])],
  physical: changes.physical ?? [], partitions: changes.partitions ?? [], pageFiles: changes.pageFiles ?? [],
});

// The drive behind DeviceIoControl, ReadFile and WriteFile. fault(what) may answer a call itself:
// { die } ends the helper, { silent } never answers, { code } fails the call with that Win32 error,
// { short } returns too few bytes, { late } answers after that many ms (ATA pass-through), { noRegisters } succeeds with the input buffer unchanged.
export function fakeDrive(sim, { fault, host = { offline: false }, held = {} } = {}) {
  const faulted = (what) => fault?.(what) ?? {};
  const log = [];
  const reply = (ok, code, ...rest) => [ok ? 'ok' : 'fail', code, ...rest].join(' ');
  function ioctl(codeText, b64) {
    const buf = Buffer.from(b64, 'base64');
    const flags = buf.readUInt16LE(2), length = buf.readUInt32LE(8);
    const prev = buf.subarray(32, 40), cur = buf.subarray(40, 48);
    const lba48 = (flags & 0x08) !== 0;
    const regs = {
      command: cur[6], lba48,
      feature: cur[0] | (lba48 ? prev[0] << 8 : 0), count: cur[1] | (lba48 ? prev[1] << 8 : 0),
      lba: BigInt(cur.readUIntLE(2, 3)) | (lba48 ? BigInt(prev.readUIntLE(2, 3)) << 24n : 0n),
    };
    const data = flags & 0x04 ? Buffer.from(buf.subarray(64, 64 + length)) : null;
    const entry = { ioctl: Number(codeText), flags, length, timeout: buf.readUInt32LE(12), structLength: buf.readUInt16LE(0), dataOffset: Number(buf.readBigUInt64LE(24)), prev: [...prev], cur: [...cur], regs, data };
    log.push(entry);
    const f = faulted(entry);
    if (f.die) return 'die';
    if (f.silent) return null;
    if (f.code) return reply(false, f.code, 0, b64);
    // notRun: the drive never acted on the command.
    if (f.notRun && f.short) return reply(true, 0, 8, b64);
    const r = regs.command === 0xb0 ? sim.smartData() : sim.execute(regs, data);
    if (r.ok === false) return reply(false, 1117, 0, b64);
    if (f.short) return reply(true, 0, 8, b64);
    if (f.noRegisters) { if (flags & 0x02) buf.writeUInt32LE(0, 8); return reply(true, 0, f.returned ?? 0, buf.toString('base64')); }
    const out = Buffer.from(buf);
    const returned = r.returned ?? {};
    const count = returned.count ?? 0, lba = Number(returned.lba ?? 0n);
    out.fill(0, 32, 48);
    out.set([r.error ?? 0, count & 0xff, lba & 0xff, (lba >> 8) & 0xff, (lba >> 16) & 0xff, 0x40, r.status ?? 0x50, 0], 40);
    out[33] = (count >> 8) & 0xff;
    if (flags & 0x02) {
      if (r.data) r.data.copy(out, 64);
      else out.writeUInt32LE(0, 8);
    }
    const done = reply(true, 0, out.length, out.toString('base64'));
    return f.late ? { late: f.late, text: done } : done;
  }
  // SCSI_PASS_THROUGH x64 (56 bytes, sense after it) carrying an ATA PASS-THROUGH (16) CDB.
  function scsi(codeText, b64) {
    const buf = Buffer.from(b64, 'base64');
    const length = buf.readUInt32LE(12), senseAt = buf.readUInt32LE(32), dataAt = Number(buf.readBigUInt64LE(24));
    const cdb = Buffer.from(buf.subarray(36, 52));
    const lba48 = (cdb[1] & 1) === 1;
    const regs = {
      command: cdb[14], lba48, feature: cdb[4] | (cdb[3] << 8), count: cdb[6] | (cdb[5] << 8),
      lba: BigInt(cdb[8]) | (BigInt(cdb[10]) << 8n) | (BigInt(cdb[12]) << 16n) | (BigInt(cdb[7]) << 24n) | (BigInt(cdb[9]) << 32n) | (BigInt(cdb[11]) << 40n),
    };
    const data = buf[8] === 0 && length ? Buffer.from(buf.subarray(dataAt, dataAt + length)) : null;
    const entry = { ioctl: Number(codeText), structLength: buf.readUInt16LE(0), cdbLength: buf[6], senseLength: buf[7], dataIn: buf[8], length, timeout: buf.readUInt32LE(16), dataOffset: dataAt, senseOffset: senseAt, cdb, regs, data };
    log.push(entry);
    const f = faulted(entry);
    if (f.die) return 'die';
    if (f.silent) return null;
    if (f.code) return reply(false, f.code, 0, b64);
    const r = regs.command === 0xb0 ? sim.smartData() : sim.execute(regs, data);
    if (r.ok === false) return reply(false, 1117, 0, b64);
    const out = Buffer.from(buf);
    if (dataAt && buf[8] === 1) { if (r.data) r.data.copy(out, dataAt); else out.writeUInt32LE(0, 12); }
    if (!f.noRegisters) {
      const returned = r.returned ?? {};
      const count = returned.count ?? 0, lba = Number(returned.lba ?? 0n);
      out[2] = 2;
      out.set([0x72, 0x01, 0x00, 0x1d, 0, 0, 0, 14, 0x09, 0x0c, lba48 && !f.noExtend ? 1 : 0, r.error ?? 0, count >> 8, count & 0xff,
        0, lba & 0xff, 0, (lba >> 8) & 0xff, 0, (lba >> 16) & 0xff, 0x40, r.status ?? 0x50], senseAt);
    }
    return reply(true, 0, out.length, out.toString('base64'));
  }
  return {
    log,
    answer(line) {
      const [op, a, b] = line.split(' ');
      if (op === 'open') { const f = faulted({ open: line.slice(5) }); return f.code ? reply(false, f.code) : reply(true, 0); }
      if (op === 'ioctl') return Number(a) === 0x4d004 ? scsi(a, b) : ioctl(a, b);
      const call = { [op]: a, value: b };
      // IOCTL_STORAGE_QUERY_PROPERTY, IOCTL_DISK_GET_LENGTH_INFO and IOCTL_DISK_GET_DRIVE_LAYOUT_EX change nothing.
      if (!(op === 'prep' && [0x2d1400, 0x7405c, 0x70050].includes(Number(a)))) log.push(call);
      const f = faulted(call);
      if (f.die) return 'die';
      if (f.silent) return null;
      if (f.code) return reply(false, f.code);
      if (op === 'prep') {
        if (Number(a) === 0x7c0f4) host.offline = Buffer.from(b, 'base64')[8] === 1;
        // STORAGE_DEVICE_DESCRIPTOR with the serial number at offset 40, and GET_LENGTH_INFO.
        if (Number(a) === 0x2d1400) { const d = Buffer.alloc(72); d.writeUInt32LE(40, 24); d.write(held.serial ?? SERIAL, 40, 'ascii'); return reply(true, 0, d.toString('base64')); }
        if (Number(a) === 0x7405c) { const n = Buffer.alloc(8); n.writeBigInt64LE(BigInt(held.size ?? SECTORS * 512)); return reply(true, 0, n.toString('base64')); }
        // DRIVE_LAYOUT_INFORMATION_EX of a GPT disk with no partitions.
        if (Number(a) === 0x70050) { const l = Buffer.alloc(48); l.writeUInt32LE(1, 0); return reply(true, 0, l.toString('base64')); }
        return reply(true, 0);
      }
      if (op === 'read') { const r = sim.read(Number(a) / 512, Number(b) / 512); return r.ok ? reply(true, 0, r.data.toString('base64')) : reply(false, 23); }
      return sim.write(Number(a) / 512, Buffer.from(b, 'base64')).ok ? reply(true, 0) : reply(false, 23);
    },
  };
}

// A spawn() that runs the faked script and answers its calls. output collects what the helper wrote apart from
// the calls themselves; input what it was sent.
export function rig({ sim, machine = goodMachine(), fault, host = { offline: false }, held } = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'fe-ata-'));
  const jobs = path.join(dir, 'jobs');
  mkdirSync(jobs);
  const drive = fakeDrive(sim, { fault, host, held });
  const output = [], input = [], children = [];
  // A disk an earlier helper of this rig took offline reads as offline to the next one.
  const seen = () => (host.offline ? { ...machine, disks: machine.disks.map((d) => (d.Number === DISK ? { ...d, IsOffline: true } : d)) } : machine);
  // The helper is a grandchild (win-helper-spawn.js): a test that failed ends the whole tree.
  const writeScript = (script) => { const file = path.join(dir, `${randomUUID()}.ps1`); writeFileSync(file, `﻿${fakeScript(script, seen(), path.basename(dir))}`); return { file }; };
  const spawnFn = (exe, args, options) => {
    const child = spawn(exe, args, options);
    const out = new EventEmitter();
    out.setEncoding = () => {};
    let buf = '';
    // A call that has not returned does not see its input close, as a command pending in the driver would not.
    let pending = false, endAsked = false;
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      buf += chunk;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).trimEnd(); buf = buf.slice(i + 1);
        if (line.startsWith('@@io ')) { const a = drive.answer(line.slice(5)); if (a?.late) { pending = true; setTimeout(() => { pending = false; child.stdin.write(`${a.text}\n`); if (endAsked) child.stdin.end(); }, a.late); } else if (a !== null) child.stdin.write(`${a}\n`); continue; }
        output.push(line);
        out.emit('data', `${line}\n`);
      }
    });
    child.stderr.on('data', (d) => output.push(String(d)));
    const wrapped = new EventEmitter();
    wrapped.stdout = out;
    wrapped.stdin = { write: (t) => { input.push(t); return child.stdin.write(t); }, end: () => { if (pending) endAsked = true; else child.stdin.end(); }, on: (...a) => child.stdin.on(...a) };
    child.on('exit', (code) => wrapped.emit('exit', code));
    children.push(child);
    return wrapped;
  };
  const passwords = {
    create(file, entry, secret) { writeFileSync(file, JSON.stringify({ ...entry, password: secret.reveal() }), { flag: 'wx' }); },
    read(file) { const { password, ...entry } = JSON.parse(readFileSync(file, 'utf8')); return { ...entry, secret: new Secret(password) }; },
  };
  const store = createWinAtaStore({ dir: jobs, passwords });
  const helperDeps = { spawnFn, writeScript, removeScript: () => {}, launchArgs: ({ file }) => ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', file] };
  // readOnly is taken from what runAta asks for.
  const script = (o = {}) => ataHelperScript({ disk: DISK, serial: SERIAL, ...o, folder: jobs });
  assert.ok(windowsPowershellPath());
  return {
    dir, jobs, drive, output, input, store, host, helperDeps, script, children,
    // A helper and the drive interface over it, as one job uses them.
    async open({ shown = [], clock = { ms: 0 }, leaveOffline = false, ...more } = {}) {
      const session = await openWindowsAtaHelper(script(), helperDeps);
      const made = createWinAtaIo({
        session, store, leaveOffline,
        showPassword: async (jobId, secret) => { shown.push({ jobId, password: secret.reveal() }); return true; },
        now: () => clock.ms, wait: async (ms) => { clock.ms += ms; sim.sanitizeTick(1); }, ...more,
      });
      return { session, ...made, shown };
    },
    done() {
      for (const c of children) if (c.exitCode === null) { try { execFileSync('taskkill.exe', ['/T', '/F', '/PID', String(c.pid)], { stdio: 'ignore' }); } catch { /* it has ended */ } }
      rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    },
  };
}
