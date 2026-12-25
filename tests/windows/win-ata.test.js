import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { ATA_PASS_THROUGH_CSHARP, wordsFromIdentifyBytes, readWindowsAtaIdentify, readWindowsAtaRead, readWindowsAtaRegs } from '../../src/windows/win-ata.js';

// ATA_PASS_THROUGH_EX (ntddscsi.h, SDK 10.0.26100.0): DataBufferOffset is a pointer-sized field, so the
// x64 and x86 layouts differ. x86 values were measured with the 32-bit Windows PowerShell (SysWOW64).
test('ATA_PASS_THROUGH_EX struct layout compiles and matches ntddscsi.h (x64: size 48, DataBufferOffset 24, CurrentTaskFile 40; x86: size 40, 20, 32)', { skip: process.platform !== 'win32' }, () => {
  const ps = `Add-Type -TypeDefinition @'\n${ATA_PASS_THROUGH_CSHARP}\n'@\n$t = [FlashEraserAta+ATA_EX]; $m = [Runtime.InteropServices.Marshal]\n'{0} {1} {2} {3} {4}' -f [IntPtr]::Size, $m::SizeOf([Type]$t), $m::OffsetOf([Type]$t, 'DataBufferOffset'), $m::OffsetOf([Type]$t, 'CurrentTaskFile'), $m::OffsetOf([Type]$t, 'PreviousTaskFile')`;
  const hosts = ['powershell.exe', 'C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe'].filter((exe) => exe === 'powershell.exe' || existsSync(exe));
  const seen = new Set();
  for (const exe of hosts) {
    const [ptr, sz, dbo, ctf, ptf] = execFileSync(exe, ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8' }).trim().split(' ').map(Number);
    seen.add(ptr);
    assert.deepEqual([sz, dbo, ctf, ptf], ptr === 8 ? [48, 24, 40, 32] : [40, 20, 32, 24], `${exe}: pointer size ${ptr}`);
  }
  assert.ok(seen.has(8), 'the 64-bit host ran');
});

test('readWindowsAtaIdentify decodes 512-byte IDENTIFY DEVICE words', async () => {
  const b = Buffer.alloc(512);
  b.writeUInt16LE((1 << 12) | (1 << 13) | (1 << 15), 59 * 2); // sanitize + crypto + block
  b.writeUInt16LE((1 << 0) | (1 << 5), 128 * 2); // security + enhanced
  b.writeUInt16LE(2, 89 * 2); // 4 min
  assert.throws(() => wordsFromIdentifyBytes(Buffer.alloc(100)), /512 bytes/);
  const r = await readWindowsAtaIdentify(2, { execute: async () => ({ stdout: b.toString('base64') }) });
  assert.equal(r.decoded.sanitize.cryptoScramble, true);
  assert.equal(r.decoded.sanitize.blockErase, true);
  assert.equal(r.decoded.security.enhancedErase, true);
  assert.equal(r.decoded.security.eraseTime.minutes, 4);
});

test('readWindowsAtaRead sends only the allowlisted register values built by ata-commands.js', async () => {
  const calls = [];
  const execute = async (exe, args) => { calls.push(Buffer.from(args[args.length - 1], 'base64').toString('utf16le')); return { stdout: Buffer.alloc(512, 0x5a).toString('base64') }; };
  await readWindowsAtaRead(2, 'identify', undefined, { execute });
  await readWindowsAtaRead(3, 'smart-read-data', undefined, { execute });
  await readWindowsAtaRead(3, 'read-log-ext', { log: 0x00 }, { execute });
  assert.match(calls[0], /Read\(2, 236, 0, 1, \[long\]0, \$false, 512\)/);
  assert.match(calls[1], /Read\(3, 176, 208, 1, \[long\]12734208, \$false, 512\)/);
  assert.match(calls[2], /Read\(3, 47, 0, 1, \[long\]0, \$true, 512\)/);
  assert.ok(!/Security|F1|B4|Sanitize|0xF[0-9A-F]/.test(calls[0].split('\n').pop()), 'the call line carries no erase or sanitize value');
});

test('readWindowsAtaRead refuses every name outside the allowlist before any PowerShell call', async () => {
  let called = false;
  const execute = async () => { called = true; return { stdout: '' }; };
  for (const name of ['sanitize-status', 'security-erase', 'smart-enable', 'get-native-max', 'read-native-max-ext', 'read-native-max']) {
    await assert.rejects(() => readWindowsAtaRead(2, name, undefined, { execute }), RangeError, name);
  }
  assert.equal(called, false);
});

test('the C# guard refuses a non-allowlisted read before it opens any disk (disk 99 does not exist; nothing is opened)', { skip: process.platform !== 'win32' }, () => {
  const ps = `Add-Type -TypeDefinition @'\n${ATA_PASS_THROUGH_CSHARP}\n'@\ntry { [FlashEraserAta]::Read(99, 0xF1, 0, 1, [long]0, $false, 512) | Out-Null; 'NOT REFUSED' } catch { $_.Exception.Message }\ntry { [FlashEraserAta]::Read(99, 0x2F, 0, 1, [long]1796, $true, 512) | Out-Null; 'NOT REFUSED' } catch { $_.Exception.Message }`;
  const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(ps, 'utf16le').toString('base64')], { encoding: 'utf8' });
  assert.equal((out.match(/refused: not an allowlisted read/g) ?? []).length, 2, 'an erase opcode and READ LOG EXT log 04h (lba 0x0704) are both refused');
});

test('readWindowsAtaRead refuses an all-zero or all-FF block (no data), and the source names the header IOCTL', async () => {
  for (const fill of [0x00, 0xff]) {
    await assert.rejects(() => readWindowsAtaRead(2, 'identify', undefined, { execute: async () => ({ stdout: Buffer.alloc(512, fill).toString('base64') }) }), /no data/);
  }
  const r = await readWindowsAtaRead(2, 'identify', undefined, { execute: async () => ({ stdout: Buffer.alloc(512, 0x5a).toString('base64') }) });
  assert.equal(r.source, 'Windows IOCTL_ATA_PASS_THROUGH (0x4D02C, buffer ATA_PASS_THROUGH_EX)');
});

// Register-return reads (ACS-4 7.2.2 for 78h; hdparm 9.65 for 27h and F8h). The C# guard refuses every
// register tuple outside 78h/0000h (48-bit), 27h (48-bit) and F8h (28-bit) with count and LBA zero, and DCO IDENTIFY
// only as B1h/C2h data-in; it runs before any disk is opened (disk 99 does not exist, so nothing can open).
// DeviceIoControl's out int r is the bytes returned. A short return leaves the task file unfilled (zero or
// stale), so Regs must refuse r < sz before it copies the task file. Checked on the source order, on every host.
test('Regs refuses a return shorter than ATA_EX before it reads the task file', () => {
  const src = ATA_PASS_THROUGH_CSHARP;
  const regs = src.slice(src.indexOf('public static byte[] Regs('), src.indexOf('public static byte[] Read('));
  const check = regs.indexOf('if (r < sz)');
  const copy = regs.indexOf('Marshal.Copy(new IntPtr(p.ToInt64() + ptf)');
  assert.ok(check > 0, 'Regs checks the returned length');
  assert.ok(copy > check, 'the check comes before the task-file copy');
  assert.match(regs.slice(check, copy), /throw new InvalidOperationException/);
});

test('the C# guards refuse every register tuple and DCO feature outside the allowlist before any disk is opened', { skip: process.platform !== 'win32' }, () => {
  const lines = [
    'Regs(99, 0xF9, 0, 0, [long]0, $false)', 'Regs(99, 0x78, 1, 0, [long]0, $true)', 'Regs(99, 0x78, 2, 0, [long]0, $true)',
    'Regs(99, 0x78, 0, 1, [long]0, $true)', 'Regs(99, 0x27, 0, 0, [long]0, $false)', 'Regs(99, 0xF8, 0, 0, [long]0, $true)',
    'Read(99, 0xB1, 0xC0, 1, [long]0, $false, 512)', 'Read(99, 0xB1, 0xC1, 1, [long]0, $false, 512)', 'Read(99, 0xB1, 0xC3, 1, [long]0, $false, 512)',
  ];
  const body = lines.map((c) => `try { [FlashEraserAta]::${c} | Out-Null; 'NOT REFUSED' } catch { $_.Exception.Message }`).join('\n');
  const ps = `Add-Type -TypeDefinition @'\n${ATA_PASS_THROUGH_CSHARP}\n'@\n${body}`;
  const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(ps, 'utf16le').toString('base64')], { encoding: 'utf8' });
  assert.equal((out.match(/refused: not an allowlisted/g) ?? []).length, lines.length, out);
  assert.doesNotMatch(out, /NOT REFUSED/);
});

test('readWindowsAtaRegs sends the allowlisted register call and splits the 16 output bytes into PreviousTaskFile (HOB) and CurrentTaskFile', async () => {
  const calls = [];
  const out = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0x50, 0x40]);
  const execute = async (exe, args) => { calls.push(Buffer.from(args[args.length - 1], 'base64').toString('utf16le')); return { stdout: out.toString('base64') }; };
  const r = await readWindowsAtaRegs(2, 'get-native-max', { execute });
  assert.match(calls[0], /Regs\(2, 120, 0, 0, \[long\]0, \$true\)/);
  assert.deepEqual([...r.prev], [1, 2, 3, 4, 5, 6, 7, 8]); assert.deepEqual([...r.cur], [9, 10, 11, 12, 13, 14, 0x50, 0x40]);
  await readWindowsAtaRegs(2, 'read-native-max', { execute });
  assert.match(calls[1], /Regs\(2, 248, 0, 0, \[long\]0, \$false\)/);
  await readWindowsAtaRegs(2, 'read-native-max-ext', { execute });
  assert.match(calls[2], /Regs\(2, 39, 0, 0, \[long\]0, \$true\)/);
});

test('readWindowsAtaRegs refuses data reads and a short reply; readWindowsAtaRead refuses register reads', async () => {
  let called = false;
  const execute = async () => { called = true; return { stdout: Buffer.alloc(12).toString('base64') }; };
  await assert.rejects(() => readWindowsAtaRegs(2, 'identify', { execute }), RangeError);
  await assert.rejects(() => readWindowsAtaRegs(2, 'get-native-max', { execute }), RangeError);
  assert.equal(called, true, 'a short reply reached the reader only after the call');
  await assert.rejects(() => readWindowsAtaRead(2, 'get-native-max', undefined, { execute: async () => { throw new Error('must not run'); } }), RangeError);
});

test('dco-identify goes through the data read as B1h/C2h, data-in, one sector, 512 bytes', async () => {
  const calls = [];
  const execute = async (exe, args) => { calls.push(Buffer.from(args[args.length - 1], 'base64').toString('utf16le')); return { stdout: Buffer.alloc(512, 0x5a).toString('base64') }; };
  await readWindowsAtaRead(2, 'dco-identify', undefined, { execute });
  assert.match(calls[0], /Read\(2, 177, 194, 1, \[long\]0, \$false, 512\)/);
});

// ---- One PowerShell process per ATA query (a persistent session with one Add-Type) ----
// The fake spawn answers each request line the way the PowerShell session would, from the same numbers. No device.
import { EventEmitter } from 'node:events';
import { PassThrough, Writable } from 'node:stream';
import { openWindowsAtaSession } from '../../src/windows/win-ata.js';
import { bindAtaReader, queryAtaDrive } from '../../src/ata/ata-query.js';

const sessionSata = { bus: 'sata', path: '\\\\.\\PhysicalDrive4', serial: 'SN-S11-0001', model: 'SSD MODEL S11', size: 1e12 };
function ssdIdentify({ serial = 'SN-S11-0001', count = 1000000n } = {}) {
  const b = Buffer.alloc(512);
  const W = (i, v) => b.writeUInt16LE(v & 0xffff, i * 2);
  const text = (start, words, t) => { const s = t.padEnd(words * 2, ' '); for (let i = 0; i < words; i++) { b[(start + i) * 2] = s.charCodeAt(i * 2 + 1); b[(start + i) * 2 + 1] = s.charCodeAt(i * 2); } };
  text(10, 10, serial); text(27, 20, 'SSD MODEL S11');
  W(0, 0); W(82, 0x4001); W(83, 0x4c00); W(84, 0x4020); W(85, 0x4001); W(86, 0x8000); W(87, 0x4000); W(106, 0x4000); W(119, 0x4100); W(217, 1); W(222, 0x1005);
  b.writeBigUInt64LE(count, 200);
  b[510] = 0xa5; b[511] = (-b.reduce((n, x) => n + x, 0)) & 0xff;
  return b;
}
function ssdDco(maxLba) {
  const b = Buffer.alloc(512), m = BigInt(maxLba);
  b.writeUInt16LE(2, 0); b.writeUInt32LE(Number(m & 0xffffffffn), 6); b.writeUInt16LE(Number((m >> 32n) & 0xffffn), 10);
  b[510] = 0xa5; let sum = 0; for (let i = 0; i < 310; i++) sum += b[i]; sum += 0xa5; b[511] = (-sum) & 0xff;
  return b;
}
// Register reply for GET NATIVE MAX ADDRESS EXT: 16 bytes, PreviousTaskFile (HOB, zero) then CurrentTaskFile (LBA 23:0, status 50h).
function nativeRegs(maxLba) {
  const out = Buffer.alloc(16), m = BigInt(maxLba);
  out[8 + 2] = Number(m & 0xffn); out[8 + 3] = Number((m >> 8n) & 0xffn); out[8 + 4] = Number((m >> 16n) & 0xffn);
  out[8 + 5] = 0x40; out[8 + 6] = 0x50;
  return out;
}
// Names one request line the way the session sends it: "R disk cmd feat count lba l48 len" or "G disk cmd feat count lba l48".
function lineName(line) {
  const p = line.split(' ');
  if (p[0] === 'G') return 'get-native-max';
  const [cmd, feat] = [Number(p[2]), Number(p[3])];
  if (cmd === 0xec) return 'identify';
  if (cmd === 0xb0 && feat === 0xd0) return 'smart-read-data';
  if (cmd === 0xb0 && feat === 0xd1) return 'smart-read-thresh';
  if (cmd === 0x2f) return 'read-log-ext';
  if (cmd === 0xb1) return 'dco-identify';
  return `unknown ${line}`;
}
// A fake PowerShell child: stdin lines are answered on stdout, in order, the way the session script answers them.
function fakeSpawn(answer) {
  const children = [];
  const spawn = () => {
    const child = new EventEmitter();
    child.lines = []; child.killed = false;
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.stdin = new Writable({ write(chunk, enc, cb) {
      for (const line of String(chunk).split('\n').filter((x) => x !== '')) {
        if (line === 'Q') continue;
        child.lines.push(line);
        child.stdout.write(`${answer(line)}\n`);
      }
      cb();
    } });
    child.kill = () => { child.killed = true; child.emit('exit', null); return true; };
    children.push(child);
    return child;
  };
  spawn.children = children;
  return spawn;
}
function ssdAnswer(line) {
  const name = lineName(line);
  const data = { identify: ssdIdentify(), 'smart-read-data': Buffer.alloc(512, 0x22), 'smart-read-thresh': Buffer.alloc(512, 0x33), 'read-log-ext': Buffer.alloc(512, 0x44), 'dco-identify': ssdDco(999999n) };
  if (name === 'get-native-max') return `OK ${nativeRegs(999999n).toString('base64')}`;
  if (data[name]) return `OK ${data[name].toString('base64')}`;
  return `ERR refused in fixture: ${line}`;
}

test('a full SATA SSD query on Windows starts one PowerShell process, sends the reads in order, and closes it', async () => {
  const spawn = fakeSpawn(ssdAnswer);
  const bound = bindAtaReader(sessionSata, { platform: 'win32', windowsOpen: (disk) => openWindowsAtaSession(disk, { spawn }), driverService: 'storahci' });
  const r = await queryAtaDrive(sessionSata, { platform: 'win32', ...bound, driverService: 'storahci' });
  assert.equal(r.status, 'reported');
  assert.equal(r.hiddenArea.checked, true, 'native max and DCO were read through the same session');
  assert.equal(spawn.children.length, 1, 'one PowerShell process for the whole query');
  assert.deepEqual(spawn.children[0].lines.map(lineName), ['identify', 'smart-read-data', 'smart-read-thresh', 'read-log-ext', 'get-native-max', 'dco-identify']);
  assert.equal(spawn.children[0].killed, true, 'the process is closed when the query ends');
});

test('a serial mismatch still uses one process, sends only IDENTIFY, and closes it (identity gate kept)', async () => {
  const spawn = fakeSpawn((line) => `OK ${ssdIdentify({ serial: 'SOMEONE-ELSE' }).toString('base64')}`);
  const bound = bindAtaReader(sessionSata, { platform: 'win32', windowsOpen: (disk) => openWindowsAtaSession(disk, { spawn }), driverService: 'storahci' });
  const r = await queryAtaDrive(sessionSata, { platform: 'win32', ...bound, driverService: 'storahci' });
  assert.equal(r.status, 'identity-mismatch');
  assert.equal(spawn.children.length, 1);
  assert.deepEqual(spawn.children[0].lines.map(lineName), ['identify']);
  assert.equal(spawn.children[0].killed, true);
});

test('a query that stops before any read (driver not storahci) starts no process at all', async () => {
  const spawn = fakeSpawn(ssdAnswer);
  const bound = bindAtaReader(sessionSata, { platform: 'win32', windowsOpen: (disk) => openWindowsAtaSession(disk, { spawn }), driverService: 'nvme' });
  const r = await queryAtaDrive(sessionSata, { platform: 'win32', ...bound, driverService: 'nvme' });
  assert.equal(r.status, 'unavailable');
  assert.equal(spawn.children.length, 0);
});

test('the session sends only allowlisted names and refuses a register read through the data path (and the reverse)', async () => {
  const spawn = fakeSpawn(ssdAnswer);
  const s = openWindowsAtaSession(4, { spawn });
  await assert.rejects(() => s.read('get-native-max'), RangeError);
  await assert.rejects(() => s.regs('identify'), RangeError);
  await assert.rejects(() => s.read('sanitize-status'), RangeError);
  assert.equal(spawn.children.length, 0, 'refused names start no process');
  await s.close();
});

test('an ERR reply is an error, and a short OK reply is refused by the same length check as the one-shot read', async () => {
  const spawn = fakeSpawn((line) => (lineName(line) === 'identify' ? 'ERR Access is denied' : `OK ${Buffer.alloc(10).toString('base64')}`));
  const s = openWindowsAtaSession(4, { spawn });
  await assert.rejects(() => s.read('identify'), /Access is denied/);
  await assert.rejects(() => s.read('smart-read-data').catch((e) => { throw e; }), RangeError, /returned 10 bytes|smart/);
  await s.close();
});

test('a request that gets no reply is stopped at its timeout: the process is killed and the caller gets an error', async () => {
  const children = [];
  const spawn = () => { const c = new EventEmitter(); c.stdout = new PassThrough(); c.stderr = new PassThrough(); c.stdin = new Writable({ write(ch, e, cb) { cb(); } }); c.killed = false; c.kill = () => { c.killed = true; c.emit('exit', null); return true; }; children.push(c); return c; };
  const s = openWindowsAtaSession(4, { spawn, requestTimeoutMs: 50 });
  await assert.rejects(() => s.read('identify'), /timed out/);
  assert.equal(children[0].killed, true);
  await s.close();
});

test('the real PowerShell session compiles once and answers over stdin/stdout (disk 99 does not exist, nothing is opened)', { skip: process.platform !== 'win32' }, async () => {
  const s = openWindowsAtaSession(99);
  // Each ERR reply is an answer, not a broken session: both errors come from PowerShell's own text, and the second
  // request is not refused by the session (that message would mean the session stopped).
  await assert.rejects(() => s.read('identify'), (e) => e instanceof Error && !(e instanceof RangeError) && !/ATA session is stopped/.test(e.message));
  await assert.rejects(() => s.regs('get-native-max'), (e) => e instanceof Error && !/ATA session is stopped/.test(e.message));
  await s.close();
});

// ---- A timed-out, exited or errored session is broken ----
// A fake child whose kill() does NOT emit exit (a real process can still be running for a moment). answer(line) gives the
// reply line, or null for no reply. The tests emit exit and stream errors themselves. No device.
function fakeChild(answer = () => null) {
  const c = new EventEmitter();
  c.lines = []; c.killed = false;
  c.stdout = new PassThrough(); c.stderr = new PassThrough();
  c.stdin = new Writable({ write(chunk, enc, cb) {
    for (const line of String(chunk).split('\n').filter((x) => x !== '' && x !== 'Q')) {
      c.lines.push(line);
      const reply = answer(line);
      if (reply !== null) c.stdout.write(`${reply}\n`);
    }
    cb();
  } });
  c.kill = () => { c.killed = true; return true; };
  return c;
}
const tick = () => new Promise((resolve) => setImmediate(resolve));
const okBlock = (n, byte) => `OK ${Buffer.alloc(n, byte).toString('base64')}`;

test('after a timeout, a late reply is not delivered to the next request, and nothing more is written', async () => {
  const children = [];
  const spawn = () => { const c = fakeChild(() => null); children.push(c); return c; };
  const s = openWindowsAtaSession(4, { spawn, requestTimeoutMs: 50 });
  await assert.rejects(() => s.read('identify'), /timed out/);
  // The process answers late, with a valid-length block that the next request would accept if it were delivered to it.
  children[0].stdout.write(`${okBlock(512, 0x22)}\n`);
  await tick();
  const next = s.read('smart-read-data');
  await assert.rejects(next, /ATA session is stopped/, 'the next request is refused, not matched to the late reply');
  assert.equal(children[0].lines.length, 1, 'only the timed-out request was ever written to the process');
  assert.equal(children.length, 1, 'the session is not reused for a new process');
  assert.equal(children[0].killed, true);
  await s.close();
  assert.equal(children[0].lines.length, 1, 'close after a timeout writes nothing to the dead process');
});

test('a request queued behind a timed-out one is rejected at once, without a write', async () => {
  const children = [];
  const spawn = () => { const c = fakeChild(() => null); children.push(c); return c; };
  const s = openWindowsAtaSession(4, { spawn, requestTimeoutMs: 50 });
  const first = s.read('identify');
  const queued = s.regs('get-native-max');
  await assert.rejects(first, /timed out/);
  await assert.rejects(queued, /ATA session is stopped/);
  assert.equal(children[0].lines.length, 1, 'the queued request was not written');
  await s.close();
});

test('a write after the process exits is rejected, not thrown, and nothing is written', async () => {
  const children = [];
  const spawn = () => { const c = fakeChild(ssdAnswer); children.push(c); return c; };
  const s = openWindowsAtaSession(4, { spawn });
  await s.read('identify');
  children[0].emit('exit', 1);
  children[0].stdin.destroy();
  await assert.rejects(() => s.read('smart-read-data'), /ATA session is stopped/);
  assert.equal(children[0].lines.length, 1, 'no line was written after exit');
  assert.equal(children.length, 1, 'no respawn after exit');
  await s.close();
});

test('a stdin error event is handled: the waiting request fails, later ones are refused, and nothing escapes as an uncaught error', async () => {
  const c = fakeChild(() => null);
  const s = openWindowsAtaSession(4, { spawn: () => c, requestTimeoutMs: 5000 });
  const waiting = s.read('identify');
  await tick();
  assert.equal(c.lines.length, 1, 'the request was written');
  assert.ok(c.stdin.listenerCount('error') > 0, 'stdin has an error handler');
  c.stdin.emit('error', Object.assign(new Error('write EPIPE'), { code: 'EPIPE' }));
  await assert.rejects(waiting, /EPIPE/);
  await assert.rejects(() => s.regs('get-native-max'), /ATA session is stopped/);
  assert.equal(c.lines.length, 1);
  assert.equal(c.killed, true);
  await s.close();
});

test('stdout and stderr error events are handled too (each breaks the session with no uncaught error)', async () => {
  for (const stream of ['stdout', 'stderr']) {
    const c = fakeChild(() => null);
    assert.ok(c[stream].listenerCount('error') === 0, `${stream} has no handler before the session starts`);
    const s = openWindowsAtaSession(4, { spawn: () => c, requestTimeoutMs: 5000 });
    const waiting = s.read('identify');
    await tick();
    assert.ok(c[stream].listenerCount('error') > 0, `${stream} has an error handler`);
    c[stream].emit('error', new Error(`${stream} broke`));
    await assert.rejects(waiting, new RegExp(`${stream} broke`));
    await assert.rejects(() => s.read('identify'), /ATA session is stopped/);
    await s.close();
  }
});

test('a reply nobody asked for breaks the session, so the next request is not matched to it', async () => {
  const children = [];
  const spawn = () => { const c = fakeChild(ssdAnswer); children.push(c); return c; };
  const s = openWindowsAtaSession(4, { spawn });
  await s.read('identify');
  children[0].stdout.write(`${okBlock(512, 0x22)}\n`);
  await tick();
  await assert.rejects(() => s.read('smart-read-data'), /ATA session is stopped/);
  assert.equal(children[0].lines.length, 1);
  await s.close();
});
