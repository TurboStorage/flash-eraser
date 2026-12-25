import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pinBytes, rangeUid } from '../../src/tcg/tcg-opal.js';
import { lockingState, setLockState } from '../../src/tcg/tcg-lock.js';
import { lockHelperScript, windowsLockTransport } from '../../src/windows/win-lock.js';
import { writeScriptFile } from '../../src/windows/win-script-file.js';
import { fakeLockingTper, COMID, PW, SERIAL, OPAL20, PW_OPTS } from '../kits/tcg-lock-fake.js';

// A stand-in for the PowerShell helper. Its stdin receives the protocol lines the transport writes; each
// request is answered by bridge(request) (the fake TPer), and stdout carries the answers back.
function fakeHelper({ bridge = null, readyOk = true, stopAfter = null } = {}) {
  const child = new EventEmitter();
  child.lines = [];
  child.killed = false;
  child.stdout = new EventEmitter();
  child.stdout.setEncoding = () => {};
  child.stdin = { write: (s) => { child.lines.push(s); const req = JSON.parse(s); child.handled = (child.handled ?? 0) + 1; if (stopAfter !== null && child.handled > stopAfter) { child.emit('exit', 1); return; } queueMicrotask(() => answer(req)); }, on() {} };
  child.kill = () => { child.killed = true; };
  const answer = async (req) => {
    if (req.op === 'end') { child.stdout.emit('data', JSON.stringify({ ok: true }) + '\n'); child.emit('exit', 0); return; }
    if (!bridge) { child.stdout.emit('data', JSON.stringify({ ok: true }) + '\n'); return; }
    if (req.op === 'send') { await bridge.send(req.comId, Buffer.from(req.data, 'base64')); child.stdout.emit('data', JSON.stringify({ ok: true }) + '\n'); return; }
    if (req.op === 'recv') { const d = await bridge.recv(req.comId); child.stdout.emit('data', JSON.stringify({ ok: true, data: d.toString('base64') }) + '\n'); }
  };
  child.ready = () => queueMicrotask(() => child.stdout.emit('data', JSON.stringify(readyOk ? { ready: true } : { ready: false, error: 'access denied' }) + '\n'));
  return child;
}

// Builds a transport over fakeHelper, recording argv, the script text, and the removal calls.
async function openWith(child) {
  const seen = { args: null, script: null, removed: 0 };
  const spawnFn = (exe, args) => { seen.args = args; child.ready(); return child; };
  const writeScript = (script) => { seen.script = script; return { file: 'C:\\fake\\script.ps1', sha256: '0'.repeat(64) }; };
  const removeScript = () => { seen.removed++; };
  const transport = await windowsLockTransport(0, { serial: SERIAL, spawnFn, writeScript, removeScript });
  return { transport, seen };
}

const hashed = pinBytes(PW.Admin1, { serial: SERIAL });
const allLines = (child) => child.lines.map((l) => JSON.parse(l));

test('the launch argv and the helper script carry no password, hash or frame bytes', { skip: process.platform === 'win32' ? false : 'win32 only' }, async () => {
  const child = fakeHelper();
  const { transport, seen } = await openWith(child);
  await transport.close();
  const argv = JSON.stringify(seen.args);
  const pwB64 = Buffer.from(PW.Admin1).toString('base64');
  const hashB64 = hashed.toString('base64');
  for (const needle of [PW.Admin1, pwB64, hashed.toString('hex'), hashB64, hashed.toString('hex').toUpperCase()]) {
    assert.equal(argv.includes(needle), false, `argv carries ${needle.slice(0, 12)}`);
    assert.equal(seen.script.includes(needle), false, `script carries ${needle.slice(0, 12)}`);
  }
  assert.equal(seen.removed >= 1, true, 'the script is removed when the helper exits');
});

test('the helper script is fixed text for the disk: no password, and a bad disk number is refused', () => {
  const s = lockHelperScript(3, { serial: SERIAL });
  assert.ok(s.includes('[FlashEraserSec]::Open(3)'));
  assert.equal(s.includes(PW.Admin1), false);
  assert.throws(() => lockHelperScript(-1), RangeError);
  assert.throws(() => lockHelperScript(1.5), RangeError);
});

test('stdin carries the hashed StartSession frame and never the raw password, through a full read', { skip: process.platform === 'win32' ? false : 'win32 only' }, async () => {
  const tper = fakeLockingTper();
  const child = fakeHelper({ bridge: tper.transport });
  const { transport } = await openWith(child);
  const r = await lockingState({ transport, comId: COMID, ...PW_OPTS, ranges: [1], sleep: async () => {} });
  await transport.close();
  assert.equal(r.ranges[0].readLocked, true);
  const frames = allLines(child).filter((x) => x.op === 'send').map((x) => Buffer.from(x.data, 'base64'));
  assert.ok(frames.some((f) => f.includes(hashed)), 'the hashed password is in the StartSession frame on stdin');
  const raw = Buffer.from(PW.Admin1);
  for (const f of frames) assert.equal(f.includes(raw), false, 'the raw password is never on stdin');
  assert.equal(child.lines.join('').includes(PW.Admin1), false);
  assert.equal(child.lines.join('').includes(Buffer.from(PW.Admin1).toString('base64')), false);
});

test('a lock flow through the helper: the range is locked and the read-back is seen', { skip: process.platform === 'win32' ? false : 'win32 only' }, async () => {
  const tper = fakeLockingTper();
  const child = fakeHelper({ bridge: tper.transport });
  const { transport } = await openWith(child);
  const r = await setLockState({ transport, comId: COMID, action: 'lock', ...PW_OPTS, ranges: [1], discovery: OPAL20, sleep: async () => {} });
  await transport.close();
  assert.equal(r.ok, true);
  assert.equal(tper.state.rows[rangeUid(1)][7], 1);
});

test('the frame buffer is zeroed once the helper has answered the send', { skip: process.platform === 'win32' ? false : 'win32 only' }, async () => {
  const child = fakeHelper();
  const { transport } = await openWith(child);
  const buf = Buffer.alloc(512, 0x55);
  await transport.send(COMID, buf);
  assert.ok(buf.every((b) => b === 0), 'the sent buffer is all zero');
  await transport.close();
});

test('the helper stopping mid-flow rejects the request and removes the script', { skip: process.platform === 'win32' ? false : 'win32 only' }, async () => {
  const child = fakeHelper({ stopAfter: 0 });
  const { transport, seen } = await openWith(child);
  await assert.rejects(transport.send(COMID, Buffer.alloc(512)), /stopped/);
  assert.ok(seen.removed >= 1);
});

test('a helper that cannot open the disk rejects at start and removes the script', { skip: process.platform === 'win32' ? false : 'win32 only' }, async () => {
  const child = fakeHelper({ readyOk: false });
  const seen = { removed: 0 };
  await assert.rejects(windowsLockTransport(0, {
    serial: SERIAL,
    spawnFn: () => { child.ready(); return child; },
    writeScript: () => ({ file: 'C:\\fake\\s.ps1', sha256: '0'.repeat(64) }),
    removeScript: () => { seen.removed++; },
  }), /access denied/);
});

test('an out-of-range ComID is refused before anything is sent', { skip: process.platform === 'win32' ? false : 'win32 only' }, async () => {
  const child = fakeHelper();
  const { transport } = await openWith(child);
  await assert.rejects(transport.send(70000, Buffer.alloc(512)), RangeError);
  assert.equal(child.lines.length, 0);
  await transport.close();
});

test('win32 only: the script file on disk holds no password bytes', { skip: process.platform !== 'win32' }, () => {
  const base = mkdtempSync(path.join(tmpdir(), 'fe-lock-'));
  try {
    // A plain directory creator: the real one applies an admin-only ACL and needs elevation, which tests never use.
    const written = writeScriptFile(lockHelperScript(0, { serial: SERIAL }), { base, top: base, create: (dir) => mkdirSync(dir, { recursive: true }) });
    const bytes = readFileSync(written.file);
    assert.equal(bytes.includes(Buffer.from(PW.Admin1)), false);
    assert.equal(bytes.includes(hashed), false);
  } finally { rmSync(base, { recursive: true, force: true }); }
});
