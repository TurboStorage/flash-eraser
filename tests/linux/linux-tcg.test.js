import test from 'node:test';
import { readFileSync, statSync } from 'node:fs';
import { discardSavedBlocks } from '../../src/windows/win-manifest.js';
import { byPath } from '../../src/scsi/scsi-records.js';
import { memFs } from '../kits/linux-memfs-test-kit.js';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { constants } from 'node:fs';
import { sendArgs, recvArgs, linuxTcgTransport, tcgEraseLinux, tcgStatusLinux, tcgRestoreLinux, nvmeCliMajor, STDIN_MAX, TMPFS_MAGIC, runLinuxTcgRevert } from '../../src/linux/linux-tcg.js';
import { createJobRunner, recoverInterruptedJobs } from '../../src/erase/erase-jobs.js';
import { shQuote } from '../../src/drives/identifiers.js';
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import { UID, frame, unframe, uint, decodeTokens } from '../../src/tcg/tcg-session.js';

test('nvme-cli arguments: protocol 01h, ComID as SPSP, exact lengths', () => {
  assert.deepEqual(sendArgs('/dev/nvme0', 0x7fe, 512, '/tmp/x/send.bin'), ['security-send', '/dev/nvme0', '--secp=1', '--spsp=2046', '--tl=512', '--file=/tmp/x/send.bin']);
  assert.deepEqual(sendArgs('/dev/nvme0', 0x7fe, 512), ['security-send', '/dev/nvme0', '--secp=1', '--spsp=2046', '--tl=512'], 'no --file: payload on stdin');
  assert.equal(nvmeCliMajor('nvme version 2.8 (git 2.8)\nlibnvme version 1.8 (git 1.8)\n'), 2);
  assert.equal(nvmeCliMajor('nvme version 1.16\n'), 1);
  assert.equal(nvmeCliMajor('garbage'), null);
  assert.deepEqual(recvArgs('/dev/nvme0', 0x7fe), ['security-recv', '/dev/nvme0', '--secp=1', '--spsp=2046', '--size=2048', '--al=2048', '-b']);
});

test('transport pipes the payload to nvme-cli 2.x on stdin (no file), asks the version once', async () => {
  const calls = [], fsOps = { mkdtemp: async () => { throw new Error('no temp file on nvme-cli 2.x'); } };
  const nvme = async (args, opts = {}) => { calls.push({ args, input: opts.input }); return args[0] === 'version' ? Buffer.from('nvme version 2.16 (git 2.16)\n') : Buffer.alloc(0); };
  const t = linuxTcgTransport('/dev/nvme0', nvme, { fsOps });
  const payload = Buffer.alloc(512, 9);
  await t.send(0x7fe, payload); await t.send(0x7fe, payload);
  assert.deepEqual(calls.map((c) => c.args[0]), ['version', 'security-send', 'security-send']);
  assert.equal(calls[1].args.some((a) => a.startsWith('--file')), false); assert.ok(calls[1].input.equals(payload));
  // Larger than one atomic pipe write: the file in memory even on 2.x.
  const files = [], big = linuxTcgTransport('/dev/nvme0', nvme, { fsOps: { mkdtemp: async (p) => `${p}x`, writeFile: async (f, b) => files.push(b.length), unlink: async () => {}, rmdir: async () => {}, statfs: async () => ({ type: TMPFS_MAGIC }) } });
  await big.send(0x7fe, Buffer.alloc(STDIN_MAX + 4)); assert.deepEqual(files, [STDIN_MAX + 4]);
});

test('nvmeRunner writes input to the child stdin, swallows EPIPE, and refuses a runner without stdin', async () => {
  const { nvmeRunner } = await import('../../src/erase/erase-exec.js');
  const { EventEmitter } = await import('node:events');
  const written = [];
  const stdin = Object.assign(new EventEmitter(), { end: (b) => { written.push(b); stdin.emit('error', Object.assign(new Error('EPIPE'), { code: 'EPIPE' })); } });
  const execute = Object.assign((exe, argv) => Object.assign(Promise.resolve({ stdout: Buffer.from('ok') }), { child: { stdin } }), { stdinCapable: true });
  const r = await nvmeRunner({ execute, root: true })(['security-send'], { input: Buffer.from('abc') });
  assert.equal(r.toString(), 'ok'); assert.equal(written[0].toString(), 'abc');
  let started = false;
  await assert.rejects(nvmeRunner({ execute: () => { started = true; return Promise.resolve({ stdout: Buffer.alloc(0) }); }, root: true })(['x'], { input: Buffer.from('a') }), /stdin/);
  assert.equal(started, false, 'refused before the process starts');
});

test('transport on nvme-cli 1.x (no stdin support) writes a private file in memory, deletes it, strips the nvme-cli banner', async () => {
  const calls = [], files = [];
  const fsOps = { mkdtemp: async (p) => `${p}abc`, writeFile: async (f, b, o) => files.push({ f, len: b.length, mode: o.mode }), unlink: async (f) => files.push({ deleted: f }), rmdir: async () => {}, statfs: async () => ({ type: TMPFS_MAGIC }) };
  const nvme = async (args) => { calls.push(args); return args[0] === 'version' ? Buffer.from('nvme version 1.16\n') : args[0] === 'security-recv' ? Buffer.concat([Buffer.from('NVMe Security Receive Command Success\n'), Buffer.alloc(2048, 7)]) : Buffer.alloc(0); };
  const t = linuxTcgTransport('/dev/nvme0', nvme, { fsOps });
  await t.send(0x7fe, Buffer.alloc(512));
  assert.ok(files[0].f.startsWith('/dev/shm/fe-tcg-'));
  assert.equal(files[0].mode, 0o600); assert.equal(files[0].len, 512); assert.ok(files[1].deleted);
  const r = await t.recv(0x7fe); assert.equal(r.length, 2048); assert.equal(r[0], 7);
  assert.throws(() => linuxTcgTransport('/dev/sda', nvme), /controller/);
});

// ---- Linux TCG Revert behind the Sanitize gate. Mocks only: an in-memory namespace,
// a fake TPer, a recording openFile. Files go to a test folder that is removed afterwards.
const BLOCKS = 1_000_000, LBA = 512;
const st = (over = {}) => ({ device: { path: '/dev/nvme0n1', model: 'T1', serial: 'S100', size: BLOCKS * LBA, volumes: [], topology: { holders: [] } }, controller: '/dev/nvme0', namespaceId: 1,
  id: { model: 'T1 ', serial: 'S100 ', cmic: 0, namespaces: 1, oacs: { securitySendReceive: true, namespaceManagement: false } },
  identity: { result: 'match' }, format: { index: 0, lbaBytes: LBA, metadataBytes: 0, inUse: true }, lbaf: 0, ns: { sizeBlocks: BLOCKS },
  tcg: { state: 'enabled-unlocked', discovery: { ssc: ['Opal SSC 2.0'], locking: { lockingEnabled: true }, features: [{ code: '0x0002', rawHex: '030000000000000000000000' }, { code: '0x0203', decoded: { baseComId: 0x07fe } }] } },
  plan: { methods: [{ method: 'tcg-revert-msid', available: true, deviceSupport: true, blockers: [], warnings: ['w'], assurance: 'purge' }, { method: 'tcg-psid-revert', available: true, deviceSupport: true, blockers: [], warnings: [], assurance: 'purge' }] },
  activeNamespaces: [1], allocatedNamespaces: null, peers: [{ path: '/dev/nvme0n1', volumes: [], topology: { holders: [] } }],
  nvmeCli: { version: 'nvme version 2.16 (git 2.16)', major: 2 }, exclusive: { exclusive: true, reason: 'no other user holds any namespace on the controller' }, ...over });

// Fake TPer (as in win-tcg.test.js): StartSession -> SyncSession, Get MSID -> PIN, Revert -> status, EndOfSession or a failure.
function fakeTper({ revertReply = 'ok', startStatus = 0, onRevert = () => {}, log = [], endFails = false } = {}) {
  let pending = null, tsnNext = 0x2000;
  const hex = (x) => x?.type === 'bytes' ? x.value.toString('hex').toUpperCase() : null;
  return { send: async (comId, buf) => {
    const t = decodeTokens(unframe(buf).payload); const ok = Buffer.from('F9F0000000F1', 'hex');
    if (t[0].value === 0xfa) { log.push('tcg:end-session'); if (endFails) throw new Error('nvme: Interrupted'); pending = Buffer.from('FA', 'hex'); return; }
    if (hex(t[2]) === UID.StartSession) { log.push('tcg:start-session'); pending = Buffer.concat([Buffer.from('F8A800000000000000FFA8000000000000FF03F0', 'hex'), uint(105), uint(tsnNext++), Buffer.from(`F1F9F0${startStatus.toString(16).padStart(2, '0')}0000F1`, 'hex')]); }
    else if (hex(t[2]) === UID.Get) { log.push('tcg:get'); pending = Buffer.concat([Buffer.from('F0F0F203', 'hex'), Buffer.from([0xad]), Buffer.from('MSID-PIN-0001'), Buffer.from('F3F1F1', 'hex'), ok]); }
    else if (hex(t[2]) === UID.Revert) {
      log.push('tcg:revert');
      if (revertReply === 'send-fails') throw new Error('nvme: Interrupted');
      if (revertReply === 'recv-fails') { pending = 'fail'; return; }
      if (revertReply === 'short') { pending = 'short'; return; }
      if (revertReply === 'ok' || revertReply === 'closed') onRevert();
      pending = revertReply === 'closed' ? Buffer.from('FA', 'hex') : revertReply === 'refused' ? Buffer.from('F0F1F9F0010000F1', 'hex') : Buffer.concat([Buffer.from('F0F1', 'hex'), ok]);
    }
  }, recv: async (comId) => { if (pending === 'fail') throw new Error('nvme: timeout'); if (pending === 'short') { pending = null; return Buffer.alloc(10, 0x41); } if (!pending) return Buffer.alloc(2048); const f = frame(pending, { comId }); pending = null; return f; } };
}
const discovery = (raw) => Buffer.concat([Buffer.from(['0000003c', '00000001', '00'.repeat(40), '0002100c', raw.toString(16).padStart(2, '0') + '00'.repeat(11)].join(''), 'hex'), Buffer.alloc(2048 - 64)]);

// In-memory namespace behind a fake nvme-cli. Every call goes into log in order.
// The drive as it answers when it is read again before a write.
function identifyController(serial = 'S100') {
  const b = Buffer.alloc(4096); b.write(serial.padEnd(20), 4, 'latin1'); b.write('T1'.padEnd(40), 24, 'latin1');
  return b;
}
function identifyNamespace() {
  const b = Buffer.alloc(4096); b.writeBigUInt64LE(BigInt(BLOCKS), 0); b.writeBigUInt64LE(BigInt(BLOCKS), 8); b[25] = 0; b[130] = 9;
  return b;
}

async function bed({ tper = {}, state = {}, busy = null, failWrite = null, lockingAfterRevert = 0x01, lockingRaw = 0x03 } = {}) {
  const dir = await mkdtemp(path.join(tmpdir(), 'fe-ltcg-'));
  const disk = new Map(), log = [], original = (lba) => Buffer.alloc(LBA, (lba % 251) + 1);
  for (const lba of [0, 1, 4096, BLOCKS / 2, BLOCKS - 2048, BLOCKS / 4, BLOCKS * 3 / 4, BLOCKS - 1]) disk.set(lba, original(lba));
  const mbr = Buffer.from(original(0)); mbr[510] = 0x55; mbr[511] = 0xaa; disk.set(0, mbr);
  let locking = lockingRaw, writes = 0;
  const nvme = async (args, { input } = {}) => {
    const opt = (k) => args.find((a) => a.startsWith(`--${k}=`))?.split('=')[1];
    if (args[0] === 'id-ctrl') return identifyController();
    if (args[0] === 'id-ns') return identifyNamespace();
    if (args[0] === 'list-ns') return Buffer.from((st(state).activeNamespaces ?? []).map((n, i) => `[${String(i).padStart(4)}]:0x${n.toString(16)}\n`).join(''));
    log.push(`nvme:${args[0]}${args[0] === 'read' || args[0] === 'write' ? `:${opt('start-block')}` : ''}`);
    assert.ok(!args.includes('--force'), 'never --force');
    if (args[0] === 'read') return Buffer.concat([disk.get(Number(opt('start-block'))) ?? Buffer.alloc(LBA), Buffer.from('read: Success\n')]);
    if (args[0] === 'write') { writes++; if (failWrite === writes) throw new Error('write: Invalid Field'); assert.equal(opt('data'), undefined, 'the block goes on stdin, not through a file'); disk.set(Number(opt('start-block')), Buffer.from(input)); return Buffer.from('write: Success\n'); }
    if (args[0] === 'flush') return Buffer.from('NVMe Flush: success\n');
    if (args[0] === 'security-recv') return Buffer.concat([Buffer.from('NVMe Security Receive Command Success\n'), discovery(locking)]);
    throw new Error(`unexpected nvme ${args[0]}`);
  };
  const erase = () => { for (const k of disk.keys()) disk.set(k, Buffer.alloc(LBA, 0x5a)); locking = lockingAfterRevert; };
  const t = fakeTper({ onRevert: erase, log, ...tper });
  const opened = [];
  // Only the exclusive opens are logged and refused; a plain read open is the handle a run keeps on each namespace.
  const openFile = async (p, flags) => {
    const stat = async () => ({ rdev: BigInt(0x10300 + Number(p.split('n').at(-1)) - 1) });
    if (!(flags & constants.O_EXCL)) return { stat, close: async () => {} };
    log.push(`open:${p}`); if (busy === p) throw Object.assign(new Error('busy'), { code: 'EBUSY' });
    const h = { p, stat, close: async () => { log.push(`close:${p}`); } }; opened.push(h); return h;
  };
  // Every namespace is a whole inventory entry, as inspect() returns it.
  const entry = (d) => ({ kernelDeviceNumber: `259:${Number(d.path.split('n').at(-1)) - 1}`, ...d });
  const found = () => { const s = st(state); return { ...s, device: entry(s.device), peers: s.peers.map((p) => entry({ serial: s.device.serial, size: s.device.size, ...p })) }; };
  const listed = () => { const s = found(); return [s.device, ...s.peers.filter((p) => p.path !== s.device.path)]; };
  const deps = { root: true, inspect: async () => found(), discover: async () => listed(), link: async () => '../../nvme0', nvme, openFile, transport: () => t, jobsDir: dir, savedDir: dir, holdSaved: (d) => byPath(d), holdJobs: (d) => byPath(d), trustSaved: null, tmpDir: dir, jobId: '0b7d6c1e-2f43-4a8e-9d21-5c3e8f7a9b10' };
  return { deps, log, disk, original, dir, cleanup: () => rm(dir, { recursive: true, force: true }), setLocking: (v) => { locking = v; } };
}
const go = (b, over = {}) => tcgEraseLinux('S100', { flow: 'msid', execute: true, expected: { anySerial: 'S100' }, deps: b.deps, ...over });
const markerLbasHere = [4096, BLOCKS / 2, BLOCKS - 2048];
const writesTo = (log) => log.filter((x) => x.startsWith('nvme:write'));

test('Linux TCG gate: root, CMIC, active vs inventory, peer mounted, allocated list, identity, hold target, Locking feature', async () => {
  const cases = [
    [{ root: false }, {}, /TCG Revert needs this tool itself running as root/],
    [{}, { id: { ...st().id, cmic: 2 } }, /CMIC bit 1/],
    [{}, { activeNamespaces: [1, 2] }, /2 active namespace\(s\) but 1 found in the OS inventory/],
    [{}, { activeNamespaces: [1, 2], peers: [...st().peers, { path: '/dev/nvme0n2', volumes: [{ path: '/dev/nvme0n2p1', mountpoints: ['/data'] }], topology: { holders: [] } }] }, /nvme0n2: Unmount first/],
    [{}, { id: { ...st().id, namespaces: 4, oacs: { securitySendReceive: true, namespaceManagement: true } }, allocatedNamespaces: [1, 2] }, /namespace\(s\) 2 exist but are not attached here; TCG Revert would erase them/],
    [{}, { identity: { result: 'mismatch' } }, /not tied to the inventory entry/],
    [{}, { peers: [{ path: '/dev/nvme0n2', volumes: [], topology: { holders: [] } }] }, /not among the namespaces/],
    [{}, { tcg: { ...st().tcg, discovery: { ...st().tcg.discovery, features: [{ code: '0x0203', decoded: { baseComId: 0x07fe } }] } } }, /Locking feature not read/],
    // C2 at the executor: the Revert is refused before any write unless its own read says locking is enabled.
    [{}, { tcg: { ...st().tcg, discovery: { ...st().tcg.discovery, features: [{ code: '0x0002', rawHex: '010000000000000000000000' }, { code: '0x0203', decoded: { baseComId: 0x07fe } }] } } }, /Locking is not enabled \(Locking feature byte 0x01\); a Revert removes no user data/],
    [{}, { tcg: { ...st().tcg, discovery: { ...st().tcg.discovery, features: [{ code: '0x0002', rawHex: 'zz' }, { code: '0x0203', decoded: { baseComId: 0x07fe } }] } } }, /Locking feature not read/],
    // The marker writes rely on nvme-cli 2.x opening the namespace exclusively.
    [{}, { nvmeCli: { version: 'nvme version 1.16', major: 1 } }, /nvme-cli nvme version 1\.16 does not open the namespace exclusively/],
    [{}, { nvmeCli: { version: null, major: null, error: 'sudo: a password is required' } }, /nvme-cli version not read \(sudo: a password is required\)/],
    [{}, { nvmeCli: undefined }, /nvme-cli version not read/],
    // The root exclusive-open probe in inspect() found a namespace busy: refused before the test blocks.
    [{}, { exclusive: { exclusive: false, reason: '/dev/nvme0n1: the kernel reports the device busy' } }, /Exclusive open refused: \/dev\/nvme0n1: the kernel reports the device busy/],
  ];
  for (const [deps, state, re] of cases) {
    const b = await bed({ state });
    try {
      const r = await go(b, { deps: { ...b.deps, ...deps } });
      assert.equal(r.sent, false); assert.ok(r.refused.some((x) => re.test(x)), `${re}: ${r.refused.join('; ')}`);
      assert.equal(r.commandState, 'not-sent'); assert.equal(r.markersWritten, false); assert.equal(r.markersRestored, false);
      assert.equal(writesTo(b.log).length, 0); assert.ok(!b.log.some((x) => x.startsWith('tcg:')));
    } finally { await b.cleanup(); }
  }
  const b = await bed();
  try {
    const p = await tcgEraseLinux('S100', { flow: 'msid', deps: b.deps });
    assert.equal(p.dryRun, true); assert.equal(p.comId, 0x07fe); assert.equal(p.confirmWith, 'ERASE');
    assert.deepEqual(p.holdExclusive, ['/dev/nvme0n1']); assert.deepEqual(p.markers, markerLbasHere);
    assert.equal(b.log.filter((x) => !x.startsWith('nvme:read')).length, 0, 'preview reads only');
    await assert.rejects(go(b, { expected: { serial: 'OTHER' } }), /different drive|reports no/);
    // A PSID that cannot be valid is refused before any device write (not inside the hold).
    for (const psid of ['short', 'has space inside', 'x'.repeat(65)]) await assert.rejects(go(b, { flow: 'psid', psid }), /PSID/);
    assert.equal(b.log.filter((x) => !x.startsWith('nvme:read')).length, 0, 'no write, hold or TCG traffic');
  } finally { await b.cleanup(); }
});

test('Linux TCG: a busy probe or an old nvme-cli in the real plan and in the executor gives one blocker each, not two', async () => {
  const { planErase } = await import('../../src/erase/erase-plan.js');
  const device = { path: '/dev/nvme0n1', bus: 'NVMe', serial: 'S100', volumes: [] };
  const exclusive = { exclusive: false, reason: '/dev/nvme0n1: busy' }, nvmeCli = { version: 'nvme version 1.16', major: 1 };
  const plan = planErase({ platform: 'linux', device, identifyController: { namespaces: 1, oacs: { securitySendReceive: true, formatNvm: true }, fna: {}, sanicap: {} }, tcg: st().tcg, exclusive, nvmeCli });
  const r = await tcgEraseLinux('S100', { flow: 'msid', execute: true, expected: { anySerial: 'S100' }, deps: { root: true, inspect: async () => st({ plan, exclusive, nvmeCli }), nvme: async () => Buffer.alloc(0) } });
  assert.equal(r.refused.filter((x) => /Exclusive open refused/.test(x)).length, 1, r.refused.join(' | '));
  assert.equal(r.refused.filter((x) => /nvme-cli/.test(x)).length, 1, r.refused.join(' | '));
});

test('Linux TCG: support not known (Locking state unread) refuses with the reason, before any write', async () => {
  const plan = { methods: [{ method: 'tcg-revert-msid', available: false, deviceSupport: null, supportUnknown: 'Locking SP state not known', blockers: [], warnings: [] }] };
  const b = await bed({ state: { plan } });
  try {
    const r = await go(b);
    assert.equal(r.sent, false); assert.ok(r.refused.some((x) => /TCG support not established: not known: Locking SP state not known/.test(x)), r.refused.join('; '));
    assert.equal(writesTo(b.log).length, 0); assert.ok(!b.log.some((x) => x.startsWith('tcg:')));
  } finally { await b.cleanup(); }
});

test('Linux TCG order: save originals, seed, flush, read back, hold every namespace, Revert, read back, release', async () => {
  const b = await bed(); let savedFile = null, saved = null, savedMode = null;
  b.deps.discard = (x) => { savedFile = x.savedBlocks; saved = JSON.parse(readFileSync(savedFile, 'utf8')); savedMode = statSync(savedFile).mode & 0o777; return discardSavedBlocks(x); };
  try {
    const r = await go(b);
    assert.equal(r.savedBlocks, null); assert.equal(r.savedBlocksDeleted, true); assert.equal(await exists(savedFile), false, 'the saved data is deleted after the read-back passed');
    assert.equal(r.commandState, 'sent'); assert.equal(r.sent, true); assert.equal(r.ok, true, r.error); assert.equal(typeof r.verified, 'string');
    assert.equal(r.verify.passed, true); assert.equal(r.verify.markersLeft, 0); assert.deepEqual(r.verify.signatures, []); assert.equal(r.verify.expect, 'any');
    assert.deepEqual(r.lockingBefore, { raw: 3, lockingEnabled: true, locked: false }); assert.deepEqual(r.lockingAfter, { raw: 1, lockingEnabled: false, locked: false });
    assert.equal(r.markersWritten, true); assert.equal(r.markersRestored, false); assert.deepEqual(r.heldExclusive, ['/dev/nvme0n1']);
    const L = b.log, at = (x) => L.indexOf(x), last = (x) => L.lastIndexOf(x);
    const firstWrite = L.findIndex((x) => x.startsWith('nvme:write'));
    assert.ok(L.slice(0, firstWrite).filter((x) => x.startsWith('nvme:read')).length === 3, 'three backup reads before the first write');
    assert.ok(at('nvme:flush') > firstWrite && at('open:/dev/nvme0n1') > at('nvme:flush'), 'seed and flush before the hold');
    assert.ok(at('tcg:revert') > at('open:/dev/nvme0n1') && at('close:/dev/nvme0n1') > at('tcg:revert'), 'Revert inside the hold');
    assert.ok(L.slice(at('tcg:revert'), at('close:/dev/nvme0n1')).some((x) => x.startsWith('nvme:read')), 'read-back inside the hold');
    assert.ok(!L.slice(at('open:/dev/nvme0n1')).some((x) => x.startsWith('nvme:write')), 'no write after the hold was taken');
    assert.ok(last('close:/dev/nvme0n1') === L.length - 1 || !L.slice(last('close:/dev/nvme0n1')).some((x) => x.startsWith('nvme:write')));
    assert.equal(saved.jobId, b.deps.jobId); assert.equal(saved.platform, 'linux'); assert.deepEqual(saved.lockingBefore, r.lockingBefore);
    assert.deepEqual(saved.blocks.map((x) => x.lba), markerLbasHere);
    for (const x of saved.blocks) assert.ok(Buffer.from(x.data, 'base64').equals(b.original(x.lba)), 'originals saved before the markers');
    if (process.platform !== 'win32') assert.equal(savedMode, 0o600);
    // The real result shape passes the job state rule (erase-jobs.js jobStateOf via assurance.js claimFromResult).
    const { jobStateOf } = await import('../../src/erase/erase-jobs.js'), { claimFromResult } = await import('../../src/erase/assurance.js');
    const claim = claimFromResult({ method: 'tcg-revert-msid', result: r, planEvidence: { assurance: 'purge', deviceSupport: true } });
    assert.equal(claim.outcome, 'logical-verified'); assert.equal(jobStateOf(claim), 'passed');
  } finally { await b.cleanup(); }
});

test('Linux TCG: hold refused (EBUSY on a peer) -> not-sent, saved blocks written back, nothing sent to the TPer', async () => {
  const peers = [{ path: '/dev/nvme0n1', volumes: [], topology: { holders: [] } }, { path: '/dev/nvme0n2', volumes: [], topology: { holders: [] } }];
  const b = await bed({ state: { activeNamespaces: [1, 2], peers }, busy: '/dev/nvme0n2' });
  try {
    const r = await go(b);
    assert.equal(r.commandState, 'not-sent'); assert.equal(r.sent, false); assert.equal(r.markersWritten, true); assert.equal(r.markersRestored, true);
    assert.match(r.error, /exclusive open of \/dev\/nvme0n2 failed/); assert.ok(!b.log.some((x) => x.startsWith('tcg:')));
    assert.ok(b.log.includes('close:/dev/nvme0n1'), 'the first handle is released');
    for (const lba of markerLbasHere) assert.ok(b.disk.get(lba).equals(b.original(lba)), `LBA ${lba} back`);
    assert.match(r.result, /Revert not sent .*written back and read back/);
  } finally { await b.cleanup(); }
});

test('Linux TCG: a failed marker write restores only the attempted blocks; nothing sent', async () => {
  const b = await bed({ failWrite: 2 });
  try {
    const r = await go(b);
    assert.equal(r.commandState, 'not-sent'); assert.equal(r.markersWritten, true); assert.equal(r.markersRestored, true, r.restoreError);
    assert.deepEqual(writesTo(b.log).slice(2).map((x) => Number(x.split(':')[2])), markerLbasHere.slice(0, 2), 'restore covers the two attempted blocks only');
    assert.ok(!b.log.some((x) => x.startsWith('open:') || x.startsWith('tcg:')));
  } finally { await b.cleanup(); }
});

test('Linux TCG: PSID refused -> not-sent + restored; Revert refused with markers intact -> refused + restored', async () => {
  const b = await bed({ tper: { startStatus: 1 } });
  try {
    const r = await go(b, { flow: 'psid', psid: 'PSID12345678' });
    assert.equal(r.commandState, 'not-sent'); assert.equal(r.markersRestored, true); assert.equal(r.psidRefused, true);
    assert.ok(!b.log.includes('tcg:revert')); assert.ok(!JSON.stringify(r).includes('PSID12345678'), 'PSID never in the result');
    for (const lba of markerLbasHere) assert.ok(b.disk.get(lba).equals(b.original(lba)));
    assert.match(r.result, /Check the PSID on the label/);
    assert.equal(r.result.match(/power cycle/g)?.length, 1, `the try-limit hint appears once: ${r.result}`);
  } finally { await b.cleanup(); }
  const c = await bed({ tper: { revertReply: 'refused' } });
  try {
    const r = await go(c);
    assert.equal(r.commandState, 'refused'); assert.equal(r.tcgStatusName, 'NOT_AUTHORIZED'); assert.equal(r.markersRestored, true); assert.equal(r.nothingChanged.unchanged, true);
    assert.equal(r.sessionEnded, true); assert.equal(r.sessionClosedByTPer, false);
    const L = c.log, close = L.indexOf('close:/dev/nvme0n1'), rv = L.indexOf('tcg:revert'), endS = L.lastIndexOf('tcg:end-session');
    // Order: Revert, read-only check (marker reads + Discovery), EndSession, release the hold, restore writes.
    const check = L.slice(rv + 1, endS);
    assert.ok(endS > rv, 'EndSession after the Revert'); assert.equal(check.filter((x) => x.startsWith('nvme:read')).length, 3, 'markers read before EndSession'); assert.ok(check.includes('nvme:security-recv'), 'Discovery read before EndSession');
    assert.ok(close > endS, 'EndSession inside the hold'); assert.equal(writesTo(L.slice(rv, close)).length, 0);
    assert.ok(writesTo(L.slice(close)).length === 3, 'restore after the hold is released');
    for (const lba of markerLbasHere) assert.ok(c.disk.get(lba).equals(c.original(lba)));
    assert.match(r.result, /refused the Revert \(NOT_AUTHORIZED\).*written back/);
  } finally { await c.cleanup(); }
  const d = await bed({ tper: { revertReply: 'refused', endFails: true } });
  try {
    const r = await go(d);
    assert.equal(r.commandState, 'refused', 'a failing EndSession does not change the state'); assert.equal(r.markersRestored, true);
    assert.equal(r.sessionEnded, false); assert.match(r.sessionEndError, /Interrupted/);
    for (const lba of markerLbasHere) assert.ok(d.disk.get(lba).equals(d.original(lba)));
  } finally { await d.cleanup(); }
});

test('Linux TCG: refused but the Locking byte changed -> unknown, no write after the Revert', async () => {
  const b = await bed({ tper: { revertReply: 'refused', onRevert: () => {} } });
  try {
    const tper = b.deps.transport(); const send = tper.send;
    tper.send = async (c, buf) => { await send(c, buf); if (b.log.at(-1) === 'tcg:revert') b.setLocking(0x01); };
    b.deps.transport = () => tper;
    const r = await go(b);
    assert.equal(r.commandState, 'unknown'); assert.equal(r.sent, null); assert.match(r.error, /could not be shown unchanged.*Locking/);
    assert.equal(writesTo(b.log.slice(b.log.indexOf('tcg:revert'))).length, 0);
    assert.ok(!b.log.slice(b.log.indexOf('tcg:revert')).includes('tcg:end-session'), 'state unknown: nothing more is sent, EndSession included');
  } finally { await b.cleanup(); }
});

test('Linux TCG: session closed by the TPer, send failure or no answer -> unknown, no write after the Revert', async () => {
  for (const revertReply of ['closed', 'send-fails', 'recv-fails', 'short']) {
    const b = await bed({ tper: { revertReply } });
    try {
      const r = await go(b);
      assert.ok(r.savedBlocks, revertReply);
      assert.equal(r.commandState, 'unknown', revertReply); assert.equal(r.sent, null); assert.equal(r.ok, false); assert.equal(r.markersRestored, false);
      if (revertReply === 'closed') { assert.equal(r.sessionClosedByTPer, true); assert.match(r.error, /ended the session/); }
      assert.equal(writesTo(b.log.slice(b.log.indexOf('tcg:revert'))).length, 0, revertReply);
      assert.ok(r.readBack, 'read-only record of the blocks'); assert.match(r.result, /UNKNOWN.*--status/);
    } finally { await b.cleanup(); }
  }
});

test('Linux TCG: status 0 but markers still there -> not ok (read-back failed), never claimed erased', async () => {
  const b = await bed({ tper: { onRevert: () => {} } });
  try {
    const r = await go(b);
    assert.equal(r.commandState, 'sent'); assert.equal(r.ok, false); assert.equal(r.verify.passed, false); assert.equal(r.verify.markersLeft, 3);
    assert.match(r.error, /read-back check failed/);
  } finally { await b.cleanup(); }
});

test('Linux TCG --status reads the saved job, markers and Locking byte without writing', async () => {
  const b = await bed({ tper: { revertReply: 'closed', onRevert: () => {} } });
  try {
    await go(b);
    const before = b.log.length;
    const s = await tcgStatusLinux('S100', { deps: b.deps });
    assert.equal(s.jobs.length, 1); assert.equal(s.jobs[0].jobId, b.deps.jobId); assert.equal(s.jobs[0].markersIntact, 3); assert.equal(s.jobs[0].lockingUnchanged, true);
    assert.match(s.jobs[0].next, /markers still read back/);
    assert.equal(writesTo(b.log.slice(before)).length, 0); assert.ok(!b.log.slice(before).some((x) => x.startsWith('tcg:') || x.startsWith('open:')));
  } finally { await b.cleanup(); }
});

test('Linux TCG CLI: PSID comes from stdin or FLASH_ERASER_PSID, and --execute without one is refused before any drive access', async () => {
  const { main, parseArgs } = await import('../../tools/tcg-erase.mjs');
  assert.equal(parseArgs(['--serial', 'S100', '--flow', 'psid', '--psid', '-']).psid, '-');
  let touched = false;
  const deps = { resolvePsid: async () => null, inspect: async () => { touched = true; throw new Error('should not run'); } };
  await assert.rejects(main(['--serial', 'S100', '--flow', 'psid', '--execute', '--confirm', 'ERASE'], { platform: 'linux', out: () => {}, deps }), /PSID needed/);
  assert.equal(touched, false);
  await assert.rejects(main(['--serial', 'S100', '--flow', 'msid'], { platform: 'win32' }), /Linux only/);
});

test('Linux TCG erase: a running self-test blocks through inspect() and the planner (no separate check needed)', async () => {
  const { planErase } = await import('../../src/erase/erase-plan.js');
  const device = { path: '/dev/nvme0n1', bus: 'NVMe', serial: 'S100', volumes: [] };
  const plan = planErase({ platform: 'linux', device, identifyController: { oacs: { deviceSelfTest: true, securitySendReceive: true, formatNvm: true }, fna: {}, sanicap: {} }, selfTestLog: { current: 'short', currentPercent: 5, results: [] }, tcg: st().tcg });
  const sent = [];
  const r = await tcgEraseLinux('S100', { flow: 'msid', execute: true, expected: { anySerial: 'S100' }, deps: { inspect: async () => st({ plan }), nvme: async () => Buffer.alloc(0), transport: () => ({ send: async () => sent.push(1), recv: async () => Buffer.alloc(0) }) } });
  assert.equal(r.sent, false); assert.match(r.refused.join(), /short self-test is running/); assert.equal(sent.length, 0);
});

test('nvme-cli 2.x and 3.x get the payload on stdin; 1.x uses the file in memory', async () => {
  for (const [ver, pipe] of [['nvme version 2.8 (git 2.8)', true], ['nvme version 1.16', false], ['nvme version 3.0', true]]) {
    const calls = [], files = [];
    const nvme = async (args, opts = {}) => { calls.push({ args, input: opts.input }); return args[0] === 'version' ? Buffer.from(`${ver}\n`) : Buffer.alloc(0); };
    const t = linuxTcgTransport('/dev/nvme0', nvme, { fsOps: { mkdtemp: async (p) => `${p}x`, writeFile: async () => files.push(1), unlink: async () => {}, rmdir: async () => {}, statfs: async () => ({ type: TMPFS_MAGIC }) } });
    await t.send(0x7fe, Buffer.alloc(64));
    assert.equal(files.length === 0, pipe, ver); assert.equal(Boolean(calls[1].input), pipe, ver);
  }
});

// ---- --restore-markers: put back the saved blocks of a Linux TCG job that ended unknown, only when the
// drive shows nothing changed now. Each case starts from a real unknown run in the bed (markers intact).
const JOBID = '0b7d6c1e-2f43-4a8e-9d21-5c3e8f7a9b10';
async function unknownJob(opts = {}) {
  const b = await bed({ tper: { revertReply: 'closed', onRevert: () => {} }, ...opts });
  const r = await go(b);
  assert.equal(r.commandState, 'unknown'); assert.equal(r.markersRestored, false);
  return { ...b, run: r, start: b.log.length };
}
const restore = (b, over = {}) => tcgRestoreLinux('S100', { jobId: JOBID, execute: true, expected: { anySerial: 'S100' }, deps: b.deps, ...over });
const exists = (f) => stat(f).then(() => true, () => false);

test('Linux TCG restore: preview reads nothing from the blocks; execute holds every namespace for the check, releases, then writes, flushes and reads back', async () => {
  const b = await unknownJob();
  try {
    const p = await tcgRestoreLinux('S100', { jobId: JOBID, deps: b.deps });
    assert.equal(p.action, 'restore-preview'); assert.deepEqual(p.blockers, []); assert.equal(p.confirmWith, 'ERASE'); assert.equal(p.file, b.run.savedBlocks);
    assert.deepEqual(p.lbas, markerLbasHere); assert.deepEqual(p.holdExclusive, ['/dev/nvme0n1']);
    assert.equal(b.log.length, b.start, 'preview: no block read, no hold, no write');
    await assert.rejects(restore(b, { expected: { anySerial: 'F62' } }), /not this drive/);
    assert.equal(writesTo(b.log.slice(b.start)).length, 0);
    const r = await restore(b);
    assert.equal(r.ok, true, r.error); assert.equal(r.markersRestored, true); assert.equal(r.written, 3);
    for (const lba of markerLbasHere) assert.ok(b.disk.get(lba).equals(b.original(lba)), `LBA ${lba} back`);
    const L = b.log.slice(b.start), open = L.indexOf('open:/dev/nvme0n1'), close = L.indexOf('close:/dev/nvme0n1');
    assert.ok(open >= 0 && close > open, 'hold taken and released');
    const inHold = L.slice(open, close);
    assert.equal(inHold.filter((x) => x.startsWith('nvme:read')).length, 3, 'markers read inside the hold'); assert.ok(inHold.includes('nvme:security-recv'), 'Locking byte read inside the hold');
    assert.equal(writesTo(L.slice(0, close)).length, 0, 'no write before the hold is released');
    const after = L.slice(close);
    assert.equal(writesTo(after).length, 3); assert.ok(after.indexOf('nvme:flush') > after.findLastIndex((x) => x.startsWith('nvme:write')), 'flush after the writes');
    assert.equal(after.slice(after.indexOf('nvme:flush')).filter((x) => x.startsWith('nvme:read')).length, 3, 'read back after the flush');
    assert.equal(await exists(b.run.savedBlocks), false, 'saved-blocks file deleted');
    const rec = await readFile(r.recordFile, 'utf8'), j = JSON.parse(rec);
    assert.equal(j.jobId, JOBID); assert.equal(j.blocks.length, 3); assert.ok(j.blocks.every((x) => x.readBack === true));
    for (const lba of markerLbasHere) assert.ok(!rec.includes(b.original(lba).toString('base64').slice(0, 24)), 'the record holds readings, not data');
    assert.match(r.result, /written back and read back/);
    const s = await tcgStatusLinux('S100', { deps: b.deps }); assert.equal(s.jobs.length, 0, 'no saved job left');
  } finally { await b.cleanup(); }
});

test('Linux TCG restore: unknown state never writes (markers changed, Locking changed, Discovery or a block unreadable, originals already back)', async () => {
  const cases = {
    'one marker changed': (b) => { b.disk.set(markerLbasHere[1], Buffer.alloc(LBA, 0x5a)); },
    'originals already back': (b) => { for (const lba of markerLbasHere) b.disk.set(lba, b.original(lba)); },
    'Locking byte changed': (b) => { b.setLocking(0x01); },
    'Discovery unreadable': (b) => { const n = b.deps.nvme; b.deps.nvme = async (args, o) => { if (args[0] === 'security-recv') { b.log.push('nvme:security-recv'); throw new Error('security-recv: Interrupted'); } return n(args, o); }; },
    'marker read error': (b) => { const n = b.deps.nvme; b.deps.nvme = async (args, o) => { if (args[0] === 'read' && args.includes(`--start-block=${markerLbasHere[2]}`)) throw new Error('read: Unrecovered Read Error'); return n(args, o); }; },
  };
  for (const [name, change] of Object.entries(cases)) {
    const b = await unknownJob();
    try {
      change(b);
      const r = await restore(b);
      assert.equal(r.ok, false, name); assert.equal(r.markersRestored, false, name); assert.equal(r.written, 0, name);
      assert.equal(writesTo(b.log.slice(b.start)).length, 0, `${name}: nothing written`);
      assert.equal(await exists(b.run.savedBlocks), true, `${name}: saved file kept`);
      assert.match(r.result, /Nothing was written/, name);
      assert.ok(b.log.slice(b.start).includes('close:/dev/nvme0n1'), `${name}: hold released`);
    } finally { await b.cleanup(); }
  }
});

test('Linux TCG restore refuses before the hold: not root, held namespace, job record running, foreign or tampered file, size or format changed, no file', async () => {
  const { writeFile } = await import('node:fs/promises');
  const edit = async (b, fn) => { const j = JSON.parse(await readFile(b.run.savedBlocks, 'utf8')); fn(j); await writeFile(b.run.savedBlocks, JSON.stringify(j)); };
  const cases = [
    ['not root', async (b) => { b.deps.root = false; }, /needs this tool itself running as root/],
    ['CMIC', async (b) => { b.deps.inspect = async () => st({ id: { ...st().id, cmic: 2 } }); }, /CMIC bit 1/],
    ['peer mounted', async (b) => { b.deps.inspect = async () => st({ activeNamespaces: [1, 2], peers: [...st().peers, { path: '/dev/nvme0n2', volumes: [{ path: '/dev/nvme0n2p1', mountpoints: ['/data'] }], topology: { holders: [] } }] }); }, /nvme0n2: Unmount first/],
    ['probe busy', async (b) => { b.deps.inspect = async () => st({ exclusive: { exclusive: false, reason: '/dev/nvme0n1: busy' } }); }, /Exclusive open refused/],
    ['old nvme-cli', async (b) => { b.deps.inspect = async () => st({ nvmeCli: { version: 'nvme version 1.16', major: 1 } }); }, /nvme-cli nvme version 1\.16/],
    ['job running', async (b) => { await writeFile(path.join(b.dir, `${JOBID}.json`), JSON.stringify({ state: 'running' })); }, /still running/],
    ['other serial', async (b) => { await edit(b, (j) => { j.serial = 'OTHER'; }); }, /belong to serial OTHER/],
    ['wrong job id inside', async (b) => { await edit(b, (j) => { j.jobId = '11111111-2222-3333-4444-555555555555'; }); }, /does not belong to this job/],
    ['tampered LBA', async (b) => { await edit(b, (j) => { j.blocks[0].lba = 0; }); }, /not the marker blocks/],
    ['short block', async (b) => { await edit(b, (j) => { j.blocks[1].data = Buffer.alloc(100).toString('base64'); }); }, /not 512 bytes/],
    ['no Locking reading', async (b) => { await edit(b, (j) => { j.lockingBefore = { raw: null }; }); }, /no Locking feature reading/],
    ['other method', async (b) => { await edit(b, (j) => { j.method = 'format-user-data'; }); }, /not a TCG job/],
    ['size changed', async (b) => { b.deps.inspect = async () => st({ ns: { sizeBlocks: BLOCKS * 2 } }); }, /namespace size/],
    ['format changed', async (b) => { await edit(b, (j) => { j.lbaBytes = 4096; }); }, /block size/],
    ['not JSON', async (b) => { await writeFile(b.run.savedBlocks, '{'); }, /could not be read/],
    ['no file', async (b) => { await rm(b.run.savedBlocks); }, /no saved-blocks file for job/],
  ];
  for (const [name, change, re] of cases) {
    const b = await unknownJob();
    try {
      await change(b);
      const r = await restore(b);
      assert.equal(r.markersRestored, false, name); assert.equal(r.written, 0, name); assert.ok(r.refused.some((x) => re.test(x)), `${name}: ${r.refused.join('; ')}`);
      const L = b.log.slice(b.start);
      assert.equal(writesTo(L).length, 0, name); assert.ok(!L.some((x) => x.startsWith('open:') && !x.endsWith('probe')), `${name}: no hold taken`);
      if (name !== 'no file') assert.equal(await exists(b.run.savedBlocks), true, `${name}: saved file kept`);
    } finally { await b.cleanup(); }
  }
  // A held namespace at the hold itself (taken after the probe): refused, nothing written.
  const b = await unknownJob();
  try {
    b.deps.openFile = async (p) => { b.log.push(`open:${p}`); throw Object.assign(new Error('busy'), { code: 'EBUSY' }); };
    const r = await restore(b);
    assert.equal(r.written, 0); assert.match(r.refused.join(), /exclusive open of \/dev\/nvme0n1 failed/); assert.equal(writesTo(b.log.slice(b.start)).length, 0);
  } finally { await b.cleanup(); }
});

test('Linux TCG restore: a duplicate serial is refused before any nvme command (real inspect)', async () => {
  let ran = false;
  const twins = [{ path: '/dev/nvme0n1', bus: 'NVMe', serial: 'S100' }, { path: '/dev/nvme1n1', bus: 'NVMe', serial: 'S100 ' }];
  await assert.rejects(tcgRestoreLinux('S100', { jobId: JOBID, execute: true, expected: { anySerial: 'S100' }, deps: { root: true, discover: async () => twins, nvme: async () => { ran = true; return Buffer.alloc(0); } } }), /found 2 drives/);
  assert.equal(ran, false);
});

test('Linux TCG restore: a write that fails part-way keeps the saved file and reports per block', async () => {
  const b = await unknownJob({ failWrite: 5 }); // writes 1-3 are the run's markers; 4-6 the restore
  try {
    const r = await restore(b);
    assert.equal(r.ok, false); assert.equal(r.markersRestored, false); assert.equal(r.written, 2);
    assert.match(r.error, /write LBA 500000/); assert.equal(await exists(b.run.savedBlocks), true); assert.equal(r.recordFile ?? null, null);
    assert.match(r.result, /FAILED after 2 of 3 blocks/);
    // --status tells a part-way restore apart from a drive that changed.
    const j = (await tcgStatusLinux('S100', { deps: b.deps })).jobs[0];
    assert.equal(j.originalsBack, 2); assert.equal(j.markersIntact, 1); assert.equal(j.restoreCommand, null);
    assert.match(j.next, /restore stopped part-way: 2 of 3 blocks hold the saved originals/); assert.doesNotMatch(j.next, /pre-erase/);
  } finally { await b.cleanup(); }
});

test('Linux TCG --status and the unknown result name the restore command and the saved-blocks file', async () => {
  const b = await unknownJob();
  try {
    assert.match(b.run.result, new RegExp(`--restore-markers '?${JOBID}`)); assert.ok(b.run.result.includes(b.run.savedBlocks));
    const s = await tcgStatusLinux('S100', { deps: b.deps });
    const j = s.jobs[0];
    assert.equal(j.path, b.run.savedBlocks); assert.ok(j.next.includes(b.run.savedBlocks));
    assert.equal(j.restoreCommand, `sudo node tools/tcg-erase.mjs --serial 'S100' --restore-markers '${JOBID}' --execute --confirm ERASE`);
    assert.ok(j.next.includes(j.restoreCommand));
    b.setLocking(0x01);
    const changed = (await tcgStatusLinux('S100', { deps: b.deps })).jobs[0];
    assert.equal(changed.restoreCommand, null); assert.match(changed.next, /do not write them back/); assert.ok(changed.next.includes(b.run.savedBlocks));
  } finally { await b.cleanup(); }
});

test('Linux TCG CLI --restore-markers: job id required, separate from --status, --flow and --psid; --execute needs --confirm', async () => {
  const { main, parseArgs } = await import('../../tools/tcg-erase.mjs');
  assert.equal(parseArgs(['--serial', 'S100', '--restore-markers', JOBID]).restoreMarkers, JOBID);
  assert.throws(() => parseArgs(['--serial', 'S100', '--restore-markers', 'x']), /job id/);
  assert.throws(() => parseArgs(['--serial', 'S100', '--restore-markers']), /job id/);
  assert.throws(() => parseArgs(['--serial', 'S100', '--restore-markers', JOBID, '--status']), /separate/);
  assert.throws(() => parseArgs(['--serial', 'S100', '--restore-markers', JOBID, '--flow', 'msid']), /--flow/);
  assert.throws(() => parseArgs(['--serial', 'S100', '--restore-markers', JOBID, '--psid', '-']), /--psid/);
  assert.throws(() => parseArgs(['--serial', 'S100', '--restore-markers', JOBID, '--execute']), /--confirm/);
  let asked = null;
  const r = await main(['--serial', 'S100', '--restore-markers', JOBID, '--execute', '--confirm', 'ERASE'], { platform: 'linux', out: () => {}, deps: { restore: async (s, o) => { asked = { s, ...o }; return { ok: true }; } } });
  assert.deepEqual(asked, { s: 'S100', jobId: JOBID, execute: true, expected: { anySerial: 'S100' } }); assert.deepEqual(r, { ok: true });
});

test('Linux TCG CLI --status: no --flow needed, read only, refuses --execute', async () => {
  const { main, parseArgs } = await import('../../tools/tcg-erase.mjs');
  assert.equal(parseArgs(['--serial', 'S100', '--status']).status, true);
  assert.throws(() => parseArgs(['--serial', 'S100', '--status', '--execute']), /read only/);
  assert.throws(() => parseArgs(['--serial', 'S100']), /--flow/);
  let asked = null;
  const r = await main(['--serial', 'S100', '--status'], { platform: 'linux', out: () => {}, deps: { status: async (s) => { asked = s; return { jobs: [] }; } } });
  assert.equal(asked, 'S100'); assert.deepEqual(r, { jobs: [] });
});

// ---- Linux TCG Revert as a guided job (erase-jobs.js -> runLinuxTcgRevert). Fakes only.
const PSID = 'ABCD1234EFGH5678JKLM9012NPQR3456';
const guidedDevice = { id: 'n', path: '/dev/nvme0n1', bus: 'NVMe', model: 'T1', serial: 'S100', size: BLOCKS * LBA, volumes: [], topology: { holders: [] } };
const leaks = (text) => [PSID, Buffer.from(PSID).toString('hex'), Buffer.from(PSID).toString('hex').toUpperCase()].some((s) => text.includes(s));

async function guidedTcg(b, { psid = PSID, flow = 'psid', deps = {} } = {}) {
  const saved = [], out = [];
  const runner = createJobRunner({ platform: 'linux', isAdmin: async () => true, operator: 't', host: 'h', makeDir: async () => {}, tmp: b.dir, readText: async () => '{}',
    query: async () => ({ identifyController: { model: 'T1 ', serial: 'S100 ' }, tcg: st().tcg }),
    plan: () => st().plan,
    store: { save: async (r) => { saved.push(JSON.stringify(r)); }, list: async () => [] },
    executors: { tcgLinux: (serial, o) => runLinuxTcgRevert(serial, { ...o, deps: { ...b.deps, ...deps } }) } });
  const methodId = flow === 'psid' ? 'tcg-psid-revert' : 'tcg-revert-msid';
  const real = { log: console.log, error: console.error, warn: console.warn };
  for (const k of Object.keys(real)) console[k] = (...a) => out.push(a.join(' '));
  try {
    const started = await runner.start({ device: guidedDevice, methodId, confirm: 'ERASE', expected: driveIdentity(guidedDevice, 'S100'), psid: flow === 'psid' ? psid : null });
    assert.equal(started.error, undefined);
    const views = [];
    for (let i = 0; i < 400; i++) {
      const s = await runner.status(started.jobId); views.push(JSON.stringify(s));
      if (s.state !== 'running' && JSON.parse(saved.at(-1)).state !== 'running') break;
      await new Promise((r) => setTimeout(r, 5));
    }
    const status = await runner.status(started.jobId);
    const everything = [...saved, ...views, JSON.stringify(await runner.list()), runner.certificate(started.jobId).body, runner.certificate(started.jobId, 'html').body, ...out].join('\n');
    return { status, everything, cert: JSON.parse(runner.certificate(started.jobId).body), jobId: started.jobId, saved };
  } finally { Object.assign(console, real); }
}
test('guided Linux TCG: PSID and MSID reverts run to a passed job under the job id', async () => {
  for (const flow of ['psid', 'msid']) {
    const b = await bed();
    try {
      let jobId = null;
      const g = await guidedTcg(b, { flow, deps: { jobId: undefined, discard: (r) => r } });
      jobId = g.jobId;
      assert.equal(g.status.state, 'passed', g.status.result.error);
      assert.equal(b.log.filter((x) => x === 'tcg:revert').length, 1);
      assert.ok(g.cert.command.savedBlocks.endsWith(`${jobId}.markers.json`));
      assert.deepEqual(g.status.live.stages.map((s) => s.id), ['check', 'mark', 'erase', 'verify']);
      assert.match(g.cert.method.command, /Revert of the Admin SP/);
      assert.equal(g.cert.claim.methodClass, 'Purge');
    } finally { await b.cleanup(); }
  }
});

test('guided Linux TCG: the PSID is nowhere in status, record, certificate or console, whatever the outcome', async () => {
  const echo = () => { throw new Error(`nvme: bad payload ${PSID} ${Buffer.from(PSID).toString('hex')}`); };
  const cases = {
    success: {},
    refused: { tper: { revertReply: 'refused' } },
    'start refused': { tper: { startStatus: 1 } },
    unknown: { tper: { revertReply: 'send-fails' } },
    'send echoes it': { deps: { transport: () => ({ send: echo, recv: echo }) } },
    'inspect echoes it': { deps: { inspect: echo } },
    'held namespace': { bed: { busy: '/dev/nvme0n1' } },
  };
  for (const [name, c] of Object.entries(cases)) {
    const b = await bed({ tper: c.tper ?? {}, ...(c.bed ?? {}) });
    try {
      const g = await guidedTcg(b, { deps: { jobId: undefined, ...(c.deps ?? {}) } });
      assert.equal(leaks(g.everything), false, name);
      for (const f of await readdir(b.dir)) assert.equal(leaks(await readFile(path.join(b.dir, f), 'latin1')), false, `${name}: ${f}`);
    } finally { await b.cleanup(); }
  }
});

test('guided Linux TCG: nothing sent is not-started, and a throw after the command is unknown', async () => {
  const b = await bed();
  try {
    const g = await guidedTcg(b, { deps: { jobId: undefined, inspect: async () => { throw new Error('serial S100: found 0 drives, need exactly one'); } } });
    assert.equal(g.status.state, 'not-started'); assert.equal(g.status.result.markersWritten, false);
  } finally { await b.cleanup(); }
  const c = await bed({ tper: { revertReply: 'recv-fails' } });
  try {
    const g = await guidedTcg(c, { deps: { jobId: undefined } });
    assert.equal(g.status.state, 'unknown');
  } finally { await c.cleanup(); }
});

test('the PSID goes to nvme-cli on stdin for 2.x and 3.x, and never to a disk', async () => {
  for (const version of ['nvme version 2.16 (git 2.16)\n', 'nvme version 3.3 (git 3.3)\n']) {
    const calls = [], fsOps = { mkdtemp: async () => { throw new Error('no temp file'); } };
    const t = linuxTcgTransport('/dev/nvme0', async (args, o = {}) => { calls.push({ args, input: o.input }); return Buffer.from(args[0] === 'version' ? version : ''); }, { fsOps });
    await t.send(1, Buffer.alloc(512, 1));
    assert.ok(calls.at(-1).input);
    assert.ok(!calls.at(-1).args.some((a) => a.startsWith('--file')));
  }
  for (const version of ['nvme version 1.16\n', 'garbage']) {
    for (const memory of [true, false]) {
      const wrote = [];
      const fsOps = { statfs: async (d) => { assert.equal(d, '/dev/shm'); return { type: memory ? TMPFS_MAGIC : 0xef53 }; }, mkdtemp: async (p) => `${p}x`, writeFile: async (f) => { wrote.push(f); }, unlink: async () => {}, rmdir: async () => {} };
      const t = linuxTcgTransport('/dev/nvme0', async (args) => Buffer.from(args[0] === 'version' ? version : ''), { fsOps });
      if (memory) { await t.send(1, Buffer.alloc(512)); assert.deepEqual(wrote, ['/dev/shm/fe-tcg-x/send.bin']); }
      else { await assert.rejects(t.send(1, Buffer.alloc(512)), /not a memory file system/); assert.deepEqual(wrote, []); }
    }
  }
});

test('guided Windows TCG: a helper error that repeats the PSID does not reach status, record or certificate', async () => {
  const saved = [];
  const runner = createJobRunner({ platform: 'win32', isAdmin: async () => true, tmp: 'x', runDir: (i) => i, removeRun: () => {}, readText: async () => '{}',
    query: async () => ({ identifyController: { model: 'T1', serial: 'S100' }, tcg: st().tcg }), plan: () => st().plan,
    store: { save: async (r) => { saved.push(JSON.stringify(r)); }, list: async () => [] },
    executors: { tcg: async (disk, o) => { assert.equal(o.psid, PSID); return { sent: false, commandState: 'not-sent', ok: false, error: `bad ${o.psid}`, steps: [`sent ${o.psid}`], result: `no ${Buffer.from(o.psid).toString('hex')}` }; } } });
  const { jobId } = await runner.start({ device: { ...guidedDevice, path: '\\\\.\\PhysicalDrive2' }, methodId: 'tcg-psid-revert', confirm: 'ERASE', expected: driveIdentity({ ...guidedDevice, path: '\\\\.\\PhysicalDrive2' }, 'S100'), psid: PSID });
  await new Promise((r) => setTimeout(r, 30));
  const all = [...saved, JSON.stringify(await runner.status(jobId)), runner.certificate(jobId).body, runner.certificate(jobId, 'html').body].join('\n');
  assert.equal(leaks(all), false);
  const thrown = createJobRunner({ platform: 'win32', isAdmin: async () => true, tmp: 'x', runDir: (i) => i, removeRun: () => {}, readText: async () => '{}',
    query: async () => ({ identifyController: { model: 'T1', serial: 'S100' }, tcg: st().tcg }), plan: () => st().plan, store: { save: async (r) => { saved.push(JSON.stringify(r)); }, list: async () => [] },
    executors: { tcg: async () => { throw new Error(`helper: ${PSID}`); } } });
  const b = await thrown.start({ device: { ...guidedDevice, path: '\\\\.\\PhysicalDrive2' }, methodId: 'tcg-psid-revert', confirm: 'ERASE', expected: driveIdentity({ ...guidedDevice, path: '\\\\.\\PhysicalDrive2' }, 'S100'), psid: PSID });
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(leaks([...saved, JSON.stringify(await thrown.status(b.jobId)), thrown.certificate(b.jobId).body].join('\n')), false);
});

test('an interrupted Linux TCG job names the Linux recovery commands', async () => {
  const saved = [];
  await recoverInterruptedJobs({ isAlive: () => false, store: { list: async () => [{ id: 'j1', state: 'running', method: 'tcg-psid-revert', device: { path: '/dev/nvme0n1', serial: 'S100' } }], save: async (r) => saved.push(r) } });
  assert.match(saved[0].note, /tools\/tcg-erase\.mjs --serial 'S100' --status/);
  assert.match(saved[0].note, /--restore-markers 'j1' previews putting the test blocks back; the preview gives the confirmation to add with --execute --confirm/);
  const hostile = "x'; rm -rf / #";
  await recoverInterruptedJobs({ isAlive: () => false, store: { list: async () => [{ id: 'j2', state: 'running', method: 'tcg-psid-revert', device: { path: '/dev/nvme0n1', serial: hostile } }], save: async (r) => saved.push(r) } });
  assert.ok(saved[1].note.includes(`--serial ${shQuote(hostile)} --status`));
  assert.ok(!saved[1].note.includes(`--serial ${hostile}`));
});

// ---- The saved blocks: a root-only folder held open, and only files that root alone controls.
const SECURE = '/app/data/tcg-secure', NAME = `${JOBID}.markers.json`;
const posix = (p) => p.replaceAll('\\', '/');
async function secureBed(opts = {}) {
  const b = await bed(opts), fs = memFs();
  fs.mkdirs('/app/data', 0o755, 1000);
  Object.assign(b.deps, { savedDir: SECURE, folderOptions: { top: '/app', fs } });
  delete b.deps.trustSaved;
  // The defaults hold the folders.
  delete b.deps.holdSaved;
  delete b.deps.holdJobs;
  return { ...b, fs };
}
const lost = { tper: { revertReply: 'closed', onRevert: () => {} } };

test('Linux TCG saved blocks: written to the root-only folder, found there by status and restore, gone after it', async () => {
  const b = await secureBed(lost);
  try {
    const run = await go(b);
    assert.equal(run.commandState, 'unknown');
    assert.equal(posix(run.savedBlocks), `${SECURE}/${NAME}`);
    assert.equal(b.fs.raw.lstatSync(`${SECURE}/${NAME}`).mode & 0o777, 0o600);
    assert.equal(await exists(path.join(b.dir, NAME)), false, 'nothing in data/jobs');
    const s = await tcgStatusLinux('S100', { deps: b.deps });
    assert.equal(s.jobs.length, 1, s.note); assert.equal(s.jobs[0].markersIntact, 3);
    const r = await restore(b);
    assert.equal(r.ok, true, r.error); assert.equal(posix(r.recordFile), `${SECURE}/${JOBID}.restored.json`);
    assert.deepEqual(b.fs.raw.readdirSync(SECURE), [`${JOBID}.restored.json`]);
    assert.equal(b.fs.openCount(), 0);
  } finally { await b.cleanup(); }
});

test('Linux TCG saved blocks: a folder others can open is refused before any write', async () => {
  for (const [mode, owner] of [[0o700, 1000], [0o755, 0]]) {
    const b = await secureBed();
    try {
      b.fs.mkdirs(SECURE, mode, owner);
      const r = await go(b);
      assert.equal(r.commandState, 'not-sent'); assert.match(r.error, /only root can open/);
      assert.equal(writesTo(b.log).length, 0); assert.equal(b.fs.openCount(), 0);
    } finally { await b.cleanup(); }
  }
});

test('Linux TCG saved blocks: a folder replaced during the run gets nothing, and the result says so', async () => {
  let fs = null;
  const b = await secureBed({ tper: { revertReply: 'closed', onRevert: () => { fs.raw.renameSync(SECURE, `${SECURE}.moved`); fs.mkdirs(SECURE, 0o700, 1000); } } });
  fs = b.fs;
  try {
    const r = await go(b);
    assert.match(r.savedBlocksNote ?? '', /folder was replaced/); assert.match(r.result, /folder was replaced/);
    assert.deepEqual(fs.raw.readdirSync(SECURE), []);
    assert.deepEqual(fs.raw.readdirSync(`${SECURE}.moved`), [NAME]);
    assert.equal(fs.openCount(), 0);
  } finally { await b.cleanup(); }
});

test('Linux TCG saved blocks: one in data/jobs is used when root controls it, and not otherwise', async () => {
  const jobs = '/app/data/jobs';
  for (const [mode, owner, used] of [[0o600, 0, true], [0o644, 0, false], [0o600, 1000, false]]) {
    const b = await secureBed(lost);
    try {
      await go(b);
      const text = b.fs.raw.readFileSync(`${SECURE}/${NAME}`, 'utf8');
      b.fs.raw.unlinkSync(`${SECURE}/${NAME}`);
      b.fs.mkdirs(jobs, 0o755, 1000);
      b.fs.raw.writeFileSync(`${jobs}/${NAME}`, text);
      Object.assign(b.fs.nodes(`${jobs}/${NAME}`)[0], { mode, uid: owner });
      b.deps.jobsDir = jobs;
      const s = await tcgStatusLinux('S100', { deps: b.deps });
      assert.equal(s.jobs.length, used ? 1 : 0, s.note);
      if (!used) assert.match(s.note, /was not used/);
      const r = await restore(b);
      assert.equal(r.ok, used, r.error ?? r.result);
      if (!used) { assert.match(r.refused.join(), /could not be read/); assert.equal(r.written, 0); }
    } finally { await b.cleanup(); }
  }
});

test('Linux TCG: data/jobs is opened once: a folder put in its place during a restore is neither read nor deleted in', async () => {
  const jobs = '/app/data/jobs', b = await secureBed(lost);
  try {
    await go(b);
    const text = b.fs.raw.readFileSync(`${SECURE}/${NAME}`, 'utf8');
    b.fs.raw.unlinkSync(`${SECURE}/${NAME}`);
    b.fs.mkdirs(jobs, 0o755, 1000);
    b.fs.raw.writeFileSync(`${jobs}/${NAME}`, text);
    b.fs.nodes(`${jobs}/${NAME}`)[0].mode = 0o600;
    b.deps.jobsDir = jobs;
    const nvme = b.deps.nvme;
    let swapped = false;
    b.deps.nvme = async (args, o) => {
      if (args[0] === 'write' && !swapped) {
        swapped = true;
        b.fs.raw.renameSync(jobs, `${jobs}.moved`);
        b.fs.mkdirs(jobs, 0o755, 1000);
        b.fs.raw.writeFileSync(`${jobs}/${NAME}`, 'theirs');
      }
      return nvme(args, o);
    };
    const r = await restore(b);
    assert.equal(r.ok, true, r.error);
    assert.equal(b.fs.raw.readFileSync(`${jobs}/${NAME}`, 'utf8'), 'theirs');
    assert.deepEqual(b.fs.raw.readdirSync(`${jobs}.moved`), []);
    assert.equal(b.fs.openCount(), 0);
  } finally { await b.cleanup(); }
});

test('Linux TCG --status names a saved file that does not parse', async () => {
  const b = await unknownJob();
  try {
    const { writeFile } = await import('node:fs/promises');
    await writeFile(b.run.savedBlocks, '{');
    const s = await tcgStatusLinux('S100', { deps: b.deps });
    assert.ok(s.note.includes(b.run.savedBlocks), s.note); assert.match(s.note, /does not parse.*data from before the erase/);
  } finally { await b.cleanup(); }
});

test('a saved-blocks file with fields saving does not write is refused', async () => {
  const { writeFile } = await import('node:fs/promises');
  const b = await unknownJob();
  try {
    const j = JSON.parse(await readFile(b.run.savedBlocks, 'utf8'));
    await writeFile(b.run.savedBlocks, JSON.stringify({ ...j, state: 'interrupted' }));
    const r = await restore(b);
    assert.equal(r.written, 0); assert.match(r.refused.join(), /not a saved-blocks file/);
  } finally { await b.cleanup(); }
});

// The bed with the folders where linux-job-place.js puts them, on the memory file system.
async function placedBed(prepare = () => {}, opts = lost) {
  const b = await secureBed(opts);
  b.fs.mkdirs('/var/lib'); b.fs.mkdirs('/run');
  prepare(b.fs);
  delete b.deps.savedDir;
  Object.assign(b.deps, { folderOptions: { fs: b.fs }, jobsDir: '/app/data/jobs', placeOptions: { appData: '/app/data', appRoot: '/app', system: '/var/lib/flash-eraser', memory: '/run/flash-eraser', fs: b.fs, uid: 0, makeAppData: () => {} } });
  return b;
}
const SYSTEM_SAVED = `/var/lib/flash-eraser/tcg-secure/${NAME}`;

test('a saved file with another mode: the advice says what it rests on; on an app folder without owners it is used with a warning', async () => {
  for (const ownerless of [false, true]) {
    const b = await placedBed();
    try {
      await go(b);
      const [node] = b.fs.nodes(`${SECURE}/${NAME}`);
      if (ownerless) b.fs.ownerless('/app'); else node.mode = 0o755;
      const r = await restore(b);
      assert.equal(r.ok, ownerless, r.error ?? r.refused?.join() ?? r.result);
      if (ownerless) assert.match(r.warnings.join(), /keeps no owners/);
      else assert.match(r.refused.join(), /looking at it cannot tell either.*only if nobody but you and root could write.*iflag=nofollow.*sudo mv -T .*If not, do not use it/);
    } finally { await b.cleanup(); }
  }
});

test('an app folder without owners: the saved blocks go to /var/lib, said before the first write, and are found again from either kind of disk', async () => {
  const b = await placedBed((fs) => fs.ownerless('/app'));
  try {
    const said = [];
    b.deps.notice = (text) => said.push([text, writesTo(b.log).length]);
    const run = await go(b);
    assert.equal(posix(run.savedBlocks), SYSTEM_SAVED, run.error);
    assert.equal(b.fs.raw.lstatSync(SYSTEM_SAVED).uid, 0);
    assert.deepEqual(b.fs.nodes('/app').filter((n) => n.type === 'file'), [], 'nothing on the stick');
    assert.equal(said.length, 1);
    assert.match(said[0][0], /\/var\/lib\/flash-eraser/);
    assert.equal(said[0][1], 0, 'before the first write');
    assert.match(posix(run.result), /Saved blocks: \/var\/lib\/flash-eraser\/tcg-secure\./);
    // The app was copied to a disk that keeps owners.
    for (const n of b.fs.nodes('/app')) { delete n.mount; Object.assign(n, { uid: 1000, mode: 0o755 }); }
    const r = await restore(b);
    assert.equal(r.ok, true, r.error ?? r.refused?.join() ?? r.result);
  } finally { await b.cleanup(); }
});

test('a job record rewritten from planted saved-block fields is not taken for a saved-blocks file', async () => {
  const { writeFile, rename } = await import('node:fs/promises');
  const { fileJobStore, recoverInterruptedJobs } = await import('../../src/erase/erase-jobs.js');
  const b = await unknownJob();
  try {
    const planted = JSON.parse(await readFile(b.run.savedBlocks, 'utf8'));
    planted.blocks = planted.blocks.map((x) => ({ ...x, data: Buffer.alloc(512, 0x66).toString('base64') }));
    await rm(b.run.savedBlocks);
    const record = path.join(b.dir, `${JOBID}.json`);
    await writeFile(record, JSON.stringify({ ...planted, id: JOBID, state: 'running' }));
    assert.deepEqual((await recoverInterruptedJobs({ store: fileJobStore(b.dir) })).interrupted, [JOBID]);
    const saved = JSON.parse(await readFile(record, 'utf8'));
    for (const key of ['blocks', 'platform', 'jobId', 'lockingBefore']) assert.equal(key in saved, false, key);
    await rename(record, b.run.savedBlocks);
    const r = await restore(b);
    assert.equal(r.ok, false); assert.equal(r.written, 0);
    assert.equal(writesTo(b.log.slice(b.start)).length, 0);
  } finally { await b.cleanup(); }
});

test('the Revert holds the mark from before its first write to its end; a preview takes none', async () => {
  const b = await bed();
  let held = 0, taken = 0;
  const writes = [];
  try {
    b.deps.mark = () => { held++; taken++; return { warning: null, add() {}, release: () => { held--; } }; };
    const nvme = b.deps.nvme;
    b.deps.nvme = (args, o) => { if (args[0] === 'write' || args[0] === 'security-send') writes.push(held); return nvme(args, o); };
    await go(b, { execute: false });
    assert.equal(taken, 0);
    await go(b);
    assert.ok(writes.length > 0 && writes.every((h) => h === 1));
    assert.equal(held, 0);
  } finally { await b.cleanup(); }
});

// The namespace answers with another serial from the given read of Identify Controller on.
function otherDriveAfter(b, reads) {
  const inner = b.deps.nvme;
  let n = 0;
  b.deps.nvme = async (args, options) => (args[0] === 'id-ctrl' && ++n > reads ? identifyController('OTHER') : inner(args, options));
}

test('Linux TCG: another drive under the name before the marker writes: nothing is written, nothing is sent', async () => {
  const b = await bed();
  try {
    otherDriveAfter(b, 0);
    const r = await go(b);
    assert.match(r.refused.join(' '), /Identify Controller now reports T1, serial OTHER/);
    assert.equal(r.commandState, 'not-sent'); assert.equal(r.markersWritten, false); assert.equal(writesTo(b.log).length, 0);
    assert.ok(!b.log.some((x) => x.startsWith('tcg:')), b.log.join());
  } finally { await b.cleanup(); }
});

test('Linux TCG: another drive under the name inside the hold: no Revert, and its blocks are not written over', async () => {
  const b = await bed();
  try {
    otherDriveAfter(b, 1);
    const r = await go(b);
    assert.match(r.error, /serial OTHER/); assert.equal(r.commandState, 'not-sent'); assert.equal(r.markersRestored, false);
    assert.equal(writesTo(b.log).length, 3, 'only the markers written while it was the confirmed drive');
    assert.ok(!b.log.some((x) => x.startsWith('tcg:')), b.log.join());
    assert.ok(await stat(r.savedBlocks), 'the saved blocks are kept');
  } finally { await b.cleanup(); }
});

test('Linux TCG restore: another drive under the name after the check: the saved blocks are not written', async () => {
  const b = await unknownJob();
  try {
    otherDriveAfter(b, 0);
    const r = await restore(b);
    assert.equal(r.ok, false); assert.match(r.error, /serial OTHER/);
    assert.equal(writesTo(b.log.slice(b.start)).length, 0);
    assert.ok(await exists(b.run.savedBlocks));
  } finally { await b.cleanup(); }
});

// The plain read handles answer with another device number.
function otherNumber(b) {
  const open = b.deps.openFile;
  b.deps.openFile = async (p, flags) => (flags & constants.O_EXCL ? open(p, flags) : { stat: async () => ({ rdev: 0x10305n }), close: async () => {} });
}

test('Linux TCG: a read handle on another device number stops the marker writes', async () => {
  const b = await bed();
  try {
    otherNumber(b);
    const r = await go(b);
    assert.match(r.refused.join(' '), /is device 259:5, the listed one is 259:0/);
    assert.equal(writesTo(b.log).length, 0);
  } finally { await b.cleanup(); }
});

test('Linux TCG restore: a read handle on another device number stops the writes of the saved blocks', async () => {
  const u = await unknownJob();
  try {
    otherNumber(u);
    const r = await restore(u);
    assert.equal(r.ok, false); assert.match(r.error, /is device 259:5/);
    assert.equal(writesTo(u.log.slice(u.start)).length, 0);
  } finally { await u.cleanup(); }
});
