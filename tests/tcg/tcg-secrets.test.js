// The TCG session after a refused Revert, the PSID try-limit warning, passwords read
// without echo, and PSID/SID kept out of child-process environments. Fakes only; no device is opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { tcgRevert, resolvePsid, secretReader, takeEnvSecrets, secretFreeEnv, SECRET_ENV } from '../../src/tcg/tcg-erase.js';
import { UID, frame, unframe, uint, decodeTokens } from '../../src/tcg/tcg-session.js';
import { windowsTcgTransport, windowsTcgReadTransport } from '../../src/windows/win-tcg.js';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// A fake TPer (as in tcg-erase.test.js): StartSession -> SyncSession, Revert -> status; EndSession -> FA.
function fakeTper({ revertReply = 'ok', startStatus = 0, endFails = false } = {}) {
  const sent = []; let pending = null, tsnNext = 0x2000;
  const hex = (x) => x?.type === 'bytes' ? x.value.toString('hex').toUpperCase() : null;
  return { sent, send: async (comId, buf) => {
    const u = unframe(buf); const t = decodeTokens(u.payload); sent.push({ comId, tsn: u.tsn, hsn: u.hsn, tokens: t });
    const ok = Buffer.from('F9F0000000F1', 'hex');
    if (t[0].value === 0xfa) { if (endFails) throw new Error('SCSI status 0x02'); pending = Buffer.from('FA', 'hex'); return; }
    if (hex(t[2]) === UID.StartSession) pending = Buffer.concat([Buffer.from('F8A800000000000000FFA8000000000000FF03F0', 'hex'), uint(105), uint(tsnNext++), Buffer.from(`F1F9F0${startStatus.toString(16).padStart(2, '0')}0000F1`, 'hex')]);
    else if (hex(t[2]) === UID.Get) pending = Buffer.concat([Buffer.from('F0F0F203', 'hex'), Buffer.from([0xad]), Buffer.from('MSID-PIN-0001'), Buffer.from('F3F1F1', 'hex'), ok]);
    else if (hex(t[2]) === UID.Revert) pending = revertReply === 'closed' ? Buffer.from('FA', 'hex') : revertReply === 'refused' ? Buffer.from('F0F1F9F0010000F1', 'hex') : Buffer.concat([Buffer.from('F0F1', 'hex'), ok]);
  }, recv: async (comId) => { if (!pending) return Buffer.alloc(2048); const f = frame(pending, { comId }); pending = null; return f; } };
}
const fast = { sleep: async () => {} };
const psid = { flow: 'psid', psid: 'PSID1234', comId: 1, ...fast };

test('with endSessionOnRefusal a refused Revert carries endSession() for that session; nothing more is sent until the caller calls it', async () => {
  const t = fakeTper({ revertReply: 'refused' });
  let err = null;
  await assert.rejects(tcgRevert({ transport: t, ...psid, endSessionOnRefusal: true }), (e) => { err = e; return /Revert refused: NOT_AUTHORIZED/.test(e.message) && e.revertSent === true; });
  assert.equal(t.sent.length, 2, 'no EndSession inside tcgRevert: the caller checks the drive first');
  assert.equal(typeof err.endSession, 'function');
  assert.deepEqual(await err.endSession(), { sent: true, error: null });
  assert.equal(t.sent.length, 3);
  const end = t.sent.at(-1);
  assert.equal(end.tokens[0].value, 0xfa, 'EndSession is the bare FA token'); assert.equal(end.tsn, 0x2000); assert.equal(end.hsn, 105);
  assert.deepEqual(await err.endSession(), { sent: true, error: null }); assert.equal(t.sent.length, 3, 'sent once only');
});

test('a failing EndSession never throws and never changes the refusal', async () => {
  let err = null;
  await assert.rejects(tcgRevert({ transport: fakeTper({ revertReply: 'refused', endFails: true }), ...psid, endSessionOnRefusal: true }), (e) => { err = e; return /^Revert refused: NOT_AUTHORIZED$/.test(e.message) && e.revertSent === true; });
  const r = await err.endSession();
  assert.equal(r.sent, false); assert.match(r.error, /SCSI status 0x02/); assert.match(err.message, /^Revert refused: NOT_AUTHORIZED$/);
});

test('default sends exactly what it sent before (no endSession attached); no EndSession after success or a TPer-closed session', async () => {
  const off = fakeTper({ revertReply: 'refused' });
  await assert.rejects(tcgRevert({ transport: off, ...psid }), (e) => /NOT_AUTHORIZED/.test(e.message) && e.endSession === undefined);
  assert.equal(off.sent.length, 2);
  for (const revertReply of ['ok', 'closed']) {
    const t = fakeTper({ revertReply });
    assert.equal((await tcgRevert({ transport: t, ...psid, endSessionOnRefusal: true })).ok, true);
    assert.equal(t.sent.length, 2, `no EndSession after ${revertReply}`);
  }
});

test('a refused PSID StartSession warns about the try limit; AUTHORITY_LOCKED_OUT says power-cycle; MSID refusals carry no PSID hint', async () => {
  await assert.rejects(tcgRevert({ transport: fakeTper({ startStatus: 1 }), ...psid }), (e) => /StartSession refused: NOT_AUTHORIZED/.test(e.message) && /AUTHORITY_LOCKED_OUT/.test(e.message) && /label/.test(e.message) && e.revertSent === false);
  await assert.rejects(tcgRevert({ transport: fakeTper({ startStatus: 0x12 }), ...psid }), (e) => /StartSession refused: AUTHORITY_LOCKED_OUT/.test(e.message) && /power cycle/.test(e.message));
  await assert.rejects(tcgRevert({ transport: fakeTper({ startStatus: 1 }), comId: 1, flow: 'msid', ...fast }), (e) => /StartSession refused: NOT_AUTHORIZED/.test(e.message) && !/PSID/.test(e.message));
});

// A fake terminal: raw mode recorded, keystrokes written into it, output collected.
function fakeTty() { const s = new PassThrough(); s.isTTY = true; s.modes = []; s.setRawMode = (m) => { s.modes.push(m); s.isRaw = m; return s; }; return s; }
const sink = () => ({ text: '', write(x) { this.text += x; return true; } });

test('a typed secret is read in raw mode, never echoed, backspace works, raw mode restored', async () => {
  const tty = fakeTty(), out = sink(), r = secretReader(tty, { out });
  const p = r.next('PSID: ');
  tty.write('SECRX'); tty.write('\x7fET99\r');
  assert.equal(await p, 'SECRET99');
  r.close();
  assert.equal(out.text, 'PSID: \n'); assert.ok(!out.text.includes('SECR'));
  assert.deepEqual(tty.modes.filter((m, i, a) => i === 0 || a[i - 1] !== m), [true, false]); assert.equal(tty.isRaw, false);
});

test('Ctrl-C cancels and restores the terminal; a stream error too', async () => {
  const tty = fakeTty(), r = secretReader(tty, { out: sink() });
  const p = r.next('sid password: '); tty.write('abc\x03');
  await assert.rejects(p, /cancelled/); r.close(); assert.equal(tty.isRaw, false);
  const t2 = fakeTty(), r2 = secretReader(t2, { out: sink() });
  const p2 = r2.next('x: '); t2.emit('error', new Error('EIO'));
  await assert.rejects(p2, /EIO/); r2.close(); assert.equal(t2.isRaw, false);
});

test('piped input: one line per call, CRLF stripped, end of input is null, no raw mode needed', async () => {
  const pipe = new PassThrough(), r = secretReader(pipe, { out: sink() });
  pipe.end('one\r\ntwo\nthree');
  assert.equal(await r.next(), 'one'); assert.equal(await r.next(), 'two'); assert.equal(await r.next(), 'three'); assert.equal(await r.next(), null);
  r.close();
});

test('resolvePsid reads "-" through the no-echo reader and removes FLASH_ERASER_PSID from the environment', async () => {
  const tty = fakeTty(), out = sink();
  const p = resolvePsid('-', { stdin: tty, out, env: {} }); tty.write('TYPEDPSID1\r');
  assert.equal(await p, 'TYPEDPSID1'); assert.ok(!out.text.includes('TYPEDPSID1')); assert.equal(tty.isRaw, false);
  const env = { FLASH_ERASER_PSID: ' FROMENV12 ', FLASH_ERASER_SID: 'sidpw', PATH: 'x' };
  assert.equal(await resolvePsid(null, { env }), 'FROMENV12');
  assert.deepEqual(env, { PATH: 'x' }, 'PSID and SID gone before any child process starts');
});

test('takeEnvSecrets returns and deletes; secretFreeEnv copies without them, whatever the case of the name', () => {
  assert.deepEqual([...SECRET_ENV], ['FLASH_ERASER_PSID', 'FLASH_ERASER_SID', 'FLASH_ERASER_ADMIN1', 'FLASH_ERASER_NEW']);
  const env = { FLASH_ERASER_SID: 's', FLASH_ERASER_NEW: 'n', HOME: '/h' };
  assert.deepEqual(takeEnvSecrets(env), { FLASH_ERASER_SID: 's', FLASH_ERASER_NEW: 'n' }); assert.deepEqual(env, { HOME: '/h' });
  assert.deepEqual(secretFreeEnv({ flash_eraser_psid: 'p', Flash_Eraser_Admin1: 'a', SystemRoot: 'C:\\Windows' }), { SystemRoot: 'C:\\Windows' });
});

test('the Windows TCG helper and the read transport start with no PSID/SID in their environment', async (ctx) => {
  const saved = { ...process.env };
  process.env.FLASH_ERASER_PSID = 'LEAKPSID99'; process.env.FLASH_ERASER_ADMIN1 = 'leakadmin';
  // The helper's script file goes to a temp folder the test owns (never data\scripts).
  const scratch = mkdtempSync(join(tmpdir(), 'fe-l3-')); ctx.after(() => rmSync(scratch, { recursive: true, force: true }));
  const scriptOpts = { base: join(scratch, 'scripts'), top: scratch, create: (d) => mkdirSync(d) };
  try {
    let opts = null; const stdout = new PassThrough();
    const child = Object.assign(new EventEmitter(), { stdin: new PassThrough(), stdout, stderr: new PassThrough() });
    const p = windowsTcgTransport(3, 'S', { spawnFn: (_exe, _args, o) => { opts = o; return child; }, identifySerial: 'I', nonce: '12345678-1234-1234-1234-123456789abc', backupPath: 'C:\\j.json', scriptOpts });
    stdout.write(JSON.stringify({ ready: true }) + '\n'); await p;
    assert.ok(opts.env, 'an explicit environment is passed'); assert.ok(!JSON.stringify(opts.env).includes('LEAK')); assert.equal(opts.env.PATH ?? opts.env.Path, process.env.PATH);
    let ro = null;
    await windowsTcgReadTransport(3, async (_exe, _args, o) => { ro = o; return { stdout: Buffer.alloc(2048).toString('base64') }; }).recv(1);
    assert.ok(ro.env && !JSON.stringify(ro.env).includes('LEAK'));
  } finally { for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k]; }
});

test('tcg-erase-win (MSID flow too) clears PSID/SID before it discovers disks', async () => {
  const { main } = await import('../../tools/tcg-erase-win.mjs');
  const env = { FLASH_ERASER_PSID: 'LEAKPSID99', FLASH_ERASER_SID: 'leak', PATH: 'x' }; let envAtDiscover = null;
  await assert.rejects(main(['--disk', '3', '--flow', 'msid'], { platform: 'win32', out: () => {}, env, deps: { discover: async () => { envAtDiscover = { ...env }; throw new Error('stop'); } } }), /stop/);
  assert.deepEqual(envAtDiscover, { PATH: 'x' });
});

test('tcg-erase (Linux; MSID flow and --status too) clears PSID/SID before any nvme child can start', async () => {
  const { main } = await import('../../tools/tcg-erase.mjs');
  const env = { FLASH_ERASER_PSID: 'LEAKPSID99', FLASH_ERASER_SID: 'leak', PATH: 'x' }; let envAtInspect = null;
  await assert.rejects(main(['--serial', 'S1', '--flow', 'msid'], { platform: 'linux', out: () => {}, env, deps: { inspect: async () => { envAtInspect = { ...env }; throw new Error('stop'); } } }), /stop/);
  assert.deepEqual(envAtInspect, { PATH: 'x' });
  const env2 = { FLASH_ERASER_ADMIN1: 'leak', PATH: 'y' }; let envAtStatus = null;
  await main(['--serial', 'S1', '--status'], { platform: 'linux', out: () => {}, env: env2, deps: { status: async () => { envAtStatus = { ...env2 }; return { jobs: [] }; } } });
  assert.deepEqual(envAtStatus, { PATH: 'y' });
});

test('tcg-manage takes SID/Admin1/new from the environment before inspect runs, and asks for the rest without echo', async () => {
  const cli = await import('../../tools/tcg-manage.mjs');
  const env = { FLASH_ERASER_SID: 'sidpw', FLASH_ERASER_ADMIN1: 'adminpw', PATH: 'x' }; let envAtInspect = null;
  const inspect = async () => { envAtInspect = { ...env }; throw new Error('stop after inspect'); };
  await assert.rejects(cli.main(['--serial', 'S', '--action', 'lock'], { platform: 'linux', out: () => {}, env, deps: { inspect } }), /stop after inspect/);
  assert.deepEqual(envAtInspect, { PATH: 'x' });
  const tty = fakeTty(), out = sink();
  const p = cli.readPasswords(['sid', 'new'], { secrets: { FLASH_ERASER_SID: 'fromenv' }, stdin: tty, out });
  await new Promise((r) => setImmediate(r)); tty.write('newpass1\r');
  assert.deepEqual(await p, { sid: 'fromenv', new: 'newpass1' });
  assert.equal(out.text, 'new password: \n'); assert.equal(tty.isRaw, false);
});
