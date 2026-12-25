import { createSession } from '../../src/server/session.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { driveIdentity } from '../../src/erase/erase-confirm.js';
import { readFile, constants } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { step, runLinuxErase, findBySerial, sampleLbas, markerLbas, marker, nvmeRunner, sanitizeLogArgs, smartLogArgs, sanitizeTimeoutMs } from '../../src/erase/erase-exec.js';
import { EXPERIMENTAL_NOTICE } from '../../src/erase/experimental.js';
import { createJobRunner } from '../../src/erase/erase-jobs.js';
import { createServer } from '../../src/server/server.js';
import { listenSafe } from '../../src/server/listen-safe.js';
import { planErase } from '../../src/erase/erase-plan.js';
import { decodeIdentifyController, decodeIdentifyNamespace, decodeSanitizeStatusLog, decodeSelfTestLog } from '../../src/drives/nvme-decode.js';
import { main } from '../../tools/erase.mjs';

const SERIAL = 'LNXTEST0000000000059', MODEL = 'Test SSD 1TB', BLOCKS = 1_000_000;

function idCtrl({ sanicap = 0, cmic = 0, nn = 1, nsMgmt = false, fna = 0 } = {}) {
  const b = Buffer.alloc(4096);
  b.writeUInt16LE(0x1987, 0); b.write(SERIAL.padEnd(20), 4, 'latin1'); b.write(MODEL.padEnd(40), 24, 'latin1'); b.write('TESTFW13', 64, 'latin1');
  b.writeUInt16LE(0b10110 | (nsMgmt ? 0b1000 : 0), 256); // OACS: Format NVM (bit 1), firmware, self-test; bit 3 Namespace Management; no security
  b.writeUInt32LE(sanicap, 328); b[524] = fna; b.writeUInt32LE(nn, 516); b[76] = cmic;
  return b;
}
function idNs() {
  const b = Buffer.alloc(4096);
  b.writeBigUInt64LE(BigInt(BLOCKS), 0); b.writeBigUInt64LE(BigInt(BLOCKS), 8);
  b[25] = 0; b[26] = 0; b[128 + 2] = 9; // one LBA format: 512 bytes, no metadata, in use
  b[33] = 1; // DLFEAT: deallocated blocks read as zeros
  return b;
}

// A fake drive: nvme-cli calls go to an in-memory block store.
// sanitize options: the drive reports Sanitize; each sanitize-log read after the command
// counts toward pollsToFinish, then the state becomes completed (or failed).
function sanitizeLogBuf({ state = 0, sprog = 0xffff, est = 240 } = {}) {
  const b = Buffer.alloc(512); b.writeUInt16LE(sprog, 0); b.writeUInt16LE(state | (state === 1 ? 0x100 : 0), 2); b.writeUInt32LE(0xffffffff, 8); b.writeUInt32LE(est, 12); b.writeUInt32LE(est, 16);
  return b;
}
// nn / nsMgmt / fna: Identify NN, OACS bit 3, FNA. allocated: what "list-ns --all" (CNS 10h) returns, or
// 'throw'. version: what "nvme version" prints, or 'throw'.
function fakeDrive({ device = {}, namespaces = [1], sanicap = 0, cmic = 0, sanitize = null, extra = [], nn = 1, nsMgmt = false, fna = 0, allocated = null, version = 'nvme version 2.16 (git 2.16)\nlibnvme version 1.16 (git 1.16)\n' } = {}) {
  const blocks = new Map(), calls = [];
  const san = { state: sanitize?.startState ?? 0, polls: 0, fail: sanitize?.fail ?? false, pollsToFinish: sanitize?.pollsToFinish ?? 2 };
  const dev = { id: 'nvme0n1', path: '/dev/nvme0n1', bus: 'NVMe', model: MODEL, serial: SERIAL, size: BLOCKS * 512, kernelDeviceNumber: '259:0', system: false, boot: false, swap: null, topology: { holders: [] },
    volumes: [{ path: '/dev/nvme0n1p2', type: 'part', filesystem: 'ntfs', mountpoints: [], topology: { holders: [] } }], ...device };
  const nsList = ids => Buffer.from('NVME Namespace List:\n' + ids.map((n, i) => `[${String(i).padStart(4)}]:0x${n.toString(16)}\n`).join(''));
  const nvme = async (args, { input } = {}) => {
    calls.push(args);
    const opt = k => args.find(a => a.startsWith(`--${k}=`))?.split('=')[1];
    switch (args[0]) {
      case 'version': if (version === 'throw') throw new Error('nvme: not found'); return Buffer.from(version);
      case 'id-ctrl': return idCtrl({ sanicap, cmic, nn, nsMgmt, fna });
      case 'list-ns':
        if (args.includes('--all')) { if (allocated === 'throw') throw Object.assign(new Error('NVMe status: Invalid Field'), { stderr: 'NVMe status: Invalid Field in Command' }); return nsList(allocated ?? namespaces); }
        return nsList(namespaces);
      case 'get-log': {
        assert.ok(args.includes('--rae') && !args.some(a => a.startsWith('--lsp')), `log read without RAE: ${args.join(' ')}`);
        if (opt('log-id') === '2') return Buffer.alloc(512);
        // Device Self-test log 06h (NVMe Base 2.4 section 5.2.13.1.7): no operation in progress unless a test sets byte 0.
        if (opt('log-id') === '6') return Buffer.alloc(564);
        if (opt('log-id') !== '129') throw new Error(`unexpected log ${opt('log-id')}`);
        if (!(sanicap & 7)) throw Object.assign(new Error('NVMe status: Invalid Log Page'), { stderr: 'NVMe status: Invalid Log Page' });
        if (san.state === 2 && ++san.polls >= san.pollsToFinish) { san.state = san.fail ? 3 : 1; if (!san.fail) { blocks.clear(); dev.volumes = []; } }
        return sanitizeLogBuf({ state: san.state, sprog: san.state === 2 ? 0x8000 : 0xffff });
      }
      case 'sanitize': if (!sanitize?.ignore) { san.state = 2; san.polls = 0; } return Buffer.from('Sanitize: success\n');
      case 'id-ns': return idNs();
      case 'read': return Buffer.concat([blocks.get(Number(opt('start-block'))) ?? Buffer.alloc(512), Buffer.from('read: Success\n')]);
      case 'write': assert.equal(opt('data'), undefined, 'the block goes on stdin, not through a file'); blocks.set(Number(opt('start-block')), Buffer.from(input)); return Buffer.from('write: Success\n');
      case 'format': blocks.clear(); dev.volumes = []; return Buffer.from('Success formatting namespace:1\n');
      case 'flush': return Buffer.from('NVMe Flush: success\n');
      default: throw new Error(`unexpected ${args[0]}`);
    }
  };
  const opened = [];
  // Only the exclusive opens are refused and listed; a plain read open is the handle a writing step keeps.
  const openFile = async (p, flags) => {
    const exclusive = (flags & constants.O_EXCL) !== 0;
    if (exclusive && sanitize?.denied) throw Object.assign(new Error('denied'), { code: 'EACCES' });
    if (exclusive && sanitize?.busy === p) throw Object.assign(new Error('busy'), { code: 'EBUSY' });
    const h = { p, flags, closed: false, stat: async () => ({ rdev: BigInt(0x10300 + Number(p.split('n').at(-1)) - 1) }), close: async () => { h.closed = true; } };
    if (exclusive) opened.push(h);
    return h;
  };
  return { deps: { nvme, discover: async () => [dev, ...extra], link: async () => '../../nvme0', root: true, openFile, sleep: async () => {}, intervalMs: 1, tmpDir: tmpdir() }, calls, blocks, dev, opened, san };
}

const TARGET = { anySerial: SERIAL };
const writes = calls => calls.filter(c => ['write', 'format', 'flush'].includes(c[0]));

test('helpers: serial lookup, sample blocks, markers', () => {
  assert.throws(() => findBySerial([], 'X'), /found 0/);
  assert.throws(() => findBySerial([{ serial: 'A' }, { serial: 'a' }], 'A'), /found 2/);
  const s = sampleLbas(BLOCKS);
  assert.ok(s.length <= 8 && s[0] === 0 && s.at(-1) === BLOCKS - 1);
  const m = markerLbas(BLOCKS);
  assert.equal(m.length, 3); assert.ok(m.every(l => l > 33 && l < BLOCKS - 33 && s.includes(l)));
  assert.ok(marker(SERIAL, 5, 512).equals(marker(SERIAL, 5, 512)) && !marker(SERIAL, 5, 512).equals(marker(SERIAL, 6, 512)));
});

test('runner goes through sudo -n when not root', async () => {
  let seen;
  await nvmeRunner({ root: false, execute: async (exe, argv) => { seen = [exe, ...argv]; return { stdout: Buffer.alloc(0) }; } })(['id-ctrl', '/dev/nvme0', '-b']);
  assert.deepEqual(seen.slice(0, 3), ['sudo', '-n', '/usr/sbin/nvme']);
});

test('preview reads only and prints the exact commands', async () => {
  const f = fakeDrive();
  const r = await step('preview', SERIAL, { deps: f.deps });
  assert.deepEqual(r.blockers, []); assert.equal(r.confirmWith, 'ERASE');
  assert.equal(r.wouldSend.erase, 'nvme format /dev/nvme0n1 --namespace-id=1 --lbaf=0 --ses=1 --timeout=900000');
  assert.equal(writes(f.calls).length, 0);
});

test('writing steps need --execute and the exact confirmation', async () => {
  const f = fakeDrive();
  assert.equal((await step('seed', SERIAL, { deps: f.deps })).dryRun, true);
  await assert.rejects(step('erase', SERIAL, { execute: true, expected: { anySerial: 'WRONG' }, deps: f.deps }), /not this drive/);
  assert.equal(writes(f.calls).length, 0);
});

test('refuses mounted, held, system and wrong-identity drives before any write', async () => {
  for (const device of [
    { volumes: [{ path: '/dev/nvme0n1p2', type: 'part', filesystem: 'ntfs', mountpoints: ['/mnt/x'], topology: { holders: [] } }] },
    { volumes: [{ path: '/dev/nvme0n1p2', type: 'part', filesystem: 'LVM2_member', mountpoints: [], topology: { holders: ['dm-0'] } }] },
    { system: true },
    { serial: SERIAL, reportedUniqueId: null, path: '/dev/nvme0n1' },
  ]) {
    const f = fakeDrive({ device });
    if (device.serial) f.deps.nvme = (orig => async (args, o) => args[0] === 'id-ctrl' ? (b => (b.write('OTHERSERIAL000000000', 4, 'latin1'), b))(idCtrl()) : orig(args, o))(f.deps.nvme);
    const r = await step('erase', SERIAL, { execute: true, expected: TARGET, deps: f.deps });
    assert.equal(r.sent, false, JSON.stringify(device)); assert.ok(r.refused.length);
    assert.equal(writes(f.calls).length, 0);
  }
});

test('a TCG-locked drive is refused before any write', async () => {
  const f = fakeDrive();
  const locked = Buffer.from(['0000003c', '00000001', '00'.repeat(40), '0002100c', '07' + '00'.repeat(11)].join(''), 'hex');
  f.deps.nvme = (orig => async (args, o) => {
    if (args[0] === 'id-ctrl') { const b = idCtrl(); b.writeUInt16LE(0b10111, 256); return b; }
    if (args[0] === 'security-recv') return args.includes('--secp=0') ? Buffer.concat([Buffer.from('000000000000000200010000', 'hex'), Buffer.alloc(500)]) : Buffer.concat([locked, Buffer.alloc(2048 - locked.length)]);
    return orig(args, o);
  })(f.deps.nvme);
  const r = await step('erase', SERIAL, { execute: true, expected: TARGET, deps: f.deps });
  assert.equal(r.tcg.state, 'locked'); assert.equal(r.sent, false); assert.ok(r.refused.some(b => /TCG locking/.test(b)));
  assert.equal(writes(f.calls).length, 0);
});

test('a running device self-test (log 06h) is refused before any write', async () => {
  const f = fakeDrive();
  f.deps.nvme = (orig => async (args, o) => {
    if (args[0] === 'id-ctrl') { const b = idCtrl(); b.writeUInt16LE(0b10011, 256); return b; } // OACS: Format, Self-test, Security
    if (args[0] === 'get-log' && args.includes('--log-id=6')) { const b = Buffer.alloc(564, 0xff); b[0] = 2; b[1] = 30; return b; }
    return orig(args, o);
  })(f.deps.nvme);
  const r = await step('erase', SERIAL, { execute: true, expected: TARGET, deps: f.deps });
  assert.equal(r.sent, false); assert.ok(r.refused.some(b => /extended self-test is running \(30%\)/.test(b)), JSON.stringify(r.refused));
  assert.equal(writes(f.calls).length, 0);
});

test('an unreadable self-test log (log 06h, OACS bit 4 reported) is refused before any write: unknown is not none', async () => {
  const f = fakeDrive();
  f.deps.nvme = (orig => async (args, o) => {
    if (args[0] === 'id-ctrl') { const b = idCtrl(); b.writeUInt16LE(0b10011, 256); return b; } // OACS: Format, Self-test, Security
    if (args[0] === 'get-log' && args.includes('--log-id=6')) throw Object.assign(new Error('Get Log Page failed'), { stderr: 'NVMe status: Invalid Log Page' });
    return orig(args, o);
  })(f.deps.nvme);
  const r = await step('erase', SERIAL, { execute: true, expected: TARGET, deps: f.deps });
  assert.equal(r.sent, false); assert.ok(r.refused.some(b => /self-test log was not read/.test(b)), JSON.stringify(r.refused));
  assert.equal(writes(f.calls).length, 0);
});

test('seed, erase, verify: markers written, format sent once, verify passes; verify fails while markers remain', async () => {
  const f = fakeDrive();
  const seeded = await step('seed', SERIAL, { execute: true, expected: TARGET, deps: f.deps });
  assert.equal(seeded.result, 'markers in place'); assert.equal(seeded.flush, 'flushed');
  assert.equal(f.calls.filter(c => c[0] === 'flush').length, 1); assert.deepEqual(seeded.written, markerLbas(BLOCKS));
  assert.equal(f.calls.filter(c => c[0] === 'write').length, 3);
  assert.equal((await step('verify', SERIAL, { deps: f.deps })).result.startsWith('fail'), true);
  const erased = await step('erase', SERIAL, { execute: true, expected: TARGET, deps: f.deps });
  assert.equal(erased.error, null); assert.equal(erased.markersBefore, 3);
  assert.equal(f.calls.filter(c => c[0] === 'format').length, 1);
  const v = await step('verify', SERIAL, { deps: f.deps });
  assert.equal(v.result, 'pass'); assert.ok(v.samples.every(s => s.erasedPattern && !s.marker));
  assert.ok(erased.smartBefore && erased.smartAfter && !erased.smartBefore.error);
  // Every log read keeps pending asynchronous events: get-log with --rae, never smart-log/sanitize-log.
  const logReads = f.calls.filter(c => /log/.test(c[0]));
  assert.ok(logReads.length > 0 && logReads.every(c => c[0] === 'get-log' && c.includes('--rae')), JSON.stringify(logReads));
});

test('CLI is Linux only and validates arguments', async () => {
  await assert.rejects(main(['--serial', SERIAL, '--action', 'preview'], { platform: 'win32', out: () => {} }), /Linux only/);
  await assert.rejects(main(['--serial', SERIAL, '--action', 'wipe'], { platform: 'linux', out: () => {} }), /--action/);
  const f = fakeDrive();
  const r = await main(['--serial', SERIAL, '--action', 'preview'], { platform: 'linux', out: () => {}, deps: f.deps });
  assert.equal(r.action, 'preview');
});

test('CLI erase: a completed erase is read back at once; only a passed read-back ends with 0', async () => {
  const { failed } = await import('../../tools/erase.mjs');
  const go = ['--serial', SERIAL, '--action', 'erase', '--method', 'sanitize-block', '--execute', '--confirm', 'ERASE'];
  const run = async (change = (f) => f) => { const f = change(fakeDrive({ sanicap: 2, sanitize: {} })); return { f, r: await main(go, { platform: 'linux', out: () => {}, note: () => {}, deps: f.deps }) }; };
  const good = await run();
  assert.equal(good.r.readBack.result, 'pass'); assert.ok(good.r.readBack.samples.length > 0); assert.equal(failed(good.r), false); assert.match(good.r.result, /read-back: pass$/);
  const unread = await run((f) => { const real = f.deps.nvme; let sent = false; f.deps.nvme = async (args, o) => { if (args[0] === 'sanitize') sent = true; if (sent && args[0] === 'read') throw new Error('read failed'); return real(args, o); }; return f; });
  assert.equal(unread.r.sent, true); assert.equal(failed(unread.r), true); assert.match(unread.r.readBack.result, /not checked|fail/);
  const refused = await run((f) => { f.dev.system = true; return f; });
  assert.equal(refused.r.sent, false); assert.equal(failed(refused.r), true); assert.equal(refused.r.readBack, undefined); assert.equal(refused.f.calls.filter((c) => c[0] === 'sanitize').length, 0);
});

test('verdict follows the erased pattern the drive reports', async () => {
  const { verdict, erasedByte } = await import('../../src/erase/erase-exec.js');
  assert.equal(erasedByte('zeroes'), 0); assert.equal(erasedByte('ones'), 0xff); assert.equal(erasedByte('not reported'), null);
  assert.match(verdict([{ marker: true }], [], 0), /^fail/);
  assert.match(verdict([{ marker: false, erasedPattern: true }], ['GPT header at LBA 1'], 0), /partition table remains/);
  assert.match(verdict([{ marker: false, erasedPattern: null }], [], null), /^changed/);
  assert.match(verdict([{ marker: false, erasedPattern: false }], [], 0xff), /^check/);
  assert.equal(verdict([{ marker: false, erasedPattern: true }], [], 0), 'pass');
});

test('flush needs --execute and the confirmation, and changes no data', async () => {
  const f = fakeDrive();
  assert.equal((await step('flush', SERIAL, { deps: f.deps })).dryRun, true);
  const r = await step('flush', SERIAL, { execute: true, expected: TARGET, deps: f.deps });
  assert.equal(r.flush, 'flushed'); assert.equal(f.blocks.size, 0); assert.deepEqual(f.calls.filter(c => c[0] === 'flush')[0], ['flush', '/dev/nvme0n1', '--namespace-id=1']);
});

test('format never uses --force (keeps nvme-cli exclusive open); partition table judged from the drive', async () => {
  const { formatArgs, partitionTableOnDisk } = await import('../../src/erase/erase-exec.js');
  assert.ok(!formatArgs({ device: { path: '/dev/nvme0n1' }, namespaceId: 1, lbaf: 0 }, 1).includes('--force'));
  const gpt = { lba: 1, first16: '4546492050415254000001005c000000' };
  assert.deepEqual(partitionTableOnDisk([gpt, { lba: 0, first16: '00', mbrSignature: true }], 99), ['GPT header at LBA 1', 'MBR signature at LBA 0']);
  assert.deepEqual(partitionTableOnDisk([{ lba: 1, first16: '00'.repeat(16) }, { lba: 0, first16: '00', mbrSignature: false }], 99), []);
  // a drive with a GPT in the sample blocks fails verify on the partition check even with no markers
  const f = fakeDrive();
  const hdr = Buffer.alloc(512); Buffer.from('4546492050415254', 'hex').copy(hdr); f.blocks.set(1, hdr);
  assert.match((await step('verify', SERIAL, { deps: f.deps })).result, /partition table remains/);
});

test('list-ns parsing (format checked with nvme-cli 2.16)', async () => {
  const { parseNamespaceList } = await import('../../src/erase/erase-exec.js');
  assert.deepEqual(parseNamespaceList('NVME Namespace List:\n[   0]:0x1\n'), [1]);
  assert.deepEqual(parseNamespaceList('[   0]:0x1\n[   1]:0x2\n'), [1, 2]);
  assert.deepEqual(parseNamespaceList('NVMe status: Invalid Field'), []);
});

test('Format is refused on a multi-namespace controller and when the namespace list is unreadable', async () => {
  const f = fakeDrive({ namespaces: [1, 2] });
  const r = await step('erase', SERIAL, { execute: true, expected: TARGET, deps: f.deps });
  assert.equal(r.sent, false); assert.ok(r.refused.some(b => /2 active namespaces/.test(b)));
  const g = fakeDrive();
  g.deps.nvme = (orig => async (args, o) => { if (args[0] === 'list-ns') throw new Error('no'); return orig(args, o); })(g.deps.nvme);
  const r2 = await step('erase', SERIAL, { execute: true, expected: TARGET, deps: g.deps });
  assert.ok(r2.refused.some(b => /namespace list not read/.test(b)));
  assert.equal(writes(f.calls).length + writes(g.calls).length, 0);
});

test('Sanitize: refused without an exclusive open, without support, on a shared controller, or with an unlisted or busy peer namespace', async () => {
  const sent = c => c.filter(x => x[0] === 'sanitize').length;
  const go = f => step('erase', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: f.deps });
  const noRoot = fakeDrive({ sanicap: 2, sanitize: { denied: true } }); noRoot.deps.root = false;
  assert.ok((await go(noRoot)).refused.some(b => /this account did not get one \(\/dev\/nvme0n1: needs root\)/.test(b)));
  const busyNoRoot = fakeDrive({ sanicap: 2, sanitize: { busy: '/dev/nvme0n1' } }); busyNoRoot.deps.root = false;
  assert.ok((await go(busyNoRoot)).refused.some(b => /Exclusive open refused/.test(b)));
  const unsupported = fakeDrive({ sanicap: 0 });
  assert.ok((await go(unsupported)).refused.some(b => /does not support/.test(b)));
  const shared = fakeDrive({ sanicap: 2, cmic: 2, sanitize: {} });
  assert.ok((await go(shared)).refused.some(b => /CMIC/.test(b)));
  const unlisted = fakeDrive({ sanicap: 2, namespaces: [1, 2], sanitize: {} });
  assert.ok((await go(unlisted)).refused.some(b => /found in the OS inventory/.test(b)));
  const peerMounted = fakeDrive({ sanicap: 2, namespaces: [1, 2], sanitize: {}, extra: [{ id: 'nvme0n2', path: '/dev/nvme0n2', bus: 'NVMe', serial: 'OTHER', topology: { holders: [] }, volumes: [{ path: '/dev/nvme0n2p1', type: 'part', mountpoints: ['/data'], topology: { holders: [] } }] }] });
  assert.ok((await go(peerMounted)).refused.some(b => /nvme0n2: Unmount first/.test(b)));
  for (const f of [noRoot, busyNoRoot, unsupported, shared, unlisted, peerMounted]) assert.equal(sent(f.calls) + writes(f.calls).length, 0);
});

test('Sanitize: seed, erase with exclusive holds and polling, verify passes; holds released', async () => {
  const f = fakeDrive({ sanicap: 2 | 1, sanitize: { pollsToFinish: 3 } });
  const preview = await step('preview', SERIAL, { method: 'sanitize-block', deps: f.deps });
  assert.equal(preview.wouldSend.erase, 'nvme sanitize /dev/nvme0 --sanact=2'); assert.deepEqual(preview.wouldSend.holdExclusive, ['/dev/nvme0n1']);
  assert.equal((await step('erase', SERIAL, { method: 'sanitize-block', deps: f.deps })).dryRun, true);
  await step('seed', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: f.deps });
  const r = await step('erase', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: f.deps });
  assert.equal(r.sent, true); assert.equal(r.command, 'nvme sanitize /dev/nvme0 --sanact=2');
  assert.deepEqual(r.heldExclusive, ['/dev/nvme0n1']); assert.equal(r.markersBefore, 3);
  assert.equal(r.sanitizeFinal.statusCode, 1); assert.ok(r.polls.length >= 3); assert.match(r.result, /^sanitize completed/);
  assert.equal(f.calls.filter(c => c[0] === 'sanitize').length, 1);
  assert.ok(f.opened.length >= 1 && f.opened.every(h => h.closed && h.p === "/dev/nvme0n1"));
  assert.equal((await step('verify', SERIAL, { method: 'sanitize-block', deps: f.deps })).result, 'pass');
  const crypto = fakeDrive({ sanicap: 1, sanitize: {} });
  const rc = await step('erase', SERIAL, { method: 'sanitize-crypto', execute: true, expected: TARGET, deps: crypto.deps });
  assert.equal(rc.command, 'nvme sanitize /dev/nvme0 --sanact=4');
});

test('Sanitize: busy namespace refuses before sending; failed sanitize is reported and blocks Format', async () => {
  const busy = fakeDrive({ sanicap: 2, sanitize: { busy: '/dev/nvme0n1' } });
  const r = await step('erase', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: busy.deps });
  assert.equal(r.sent, false); assert.ok(r.refused.some(b => /Exclusive open refused: \/dev\/nvme0n1: the kernel reports the device busy/.test(b)), r.refused.join('; '));
  assert.equal(busy.calls.filter(c => c[0] === 'sanitize').length, 0);
  const failing = fakeDrive({ sanicap: 2, sanitize: { fail: true } });
  const rf = await step('erase', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: failing.deps });
  assert.match(rf.result, /FAILED/);
  const fmt = await step('erase', SERIAL, { execute: true, expected: TARGET, deps: failing.deps });
  assert.ok(fmt.refused.some(b => /failed sanitize/.test(b)));
  assert.match((await step('verify', SERIAL, { deps: failing.deps })).result, /^fail: the last sanitize failed/);
});

test('Sanitize in progress: erase refuses, preview skips reads, wait polls without re-sending', async () => {
  const f = fakeDrive({ sanicap: 2, sanitize: { startState: 2, pollsToFinish: 1000 } });
  const e = await step('erase', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: f.deps });
  assert.equal(e.sent, false); assert.ok(e.refused.some(b => /already in progress/.test(b)));
  const p = await step('preview', SERIAL, { deps: f.deps });
  assert.match(p.result, /run wait/); assert.equal(f.calls.filter(c => c[0] === 'read').length, 0);
  f.san.polls = 0; f.san.pollsToFinish = 4;
  const w = await step('wait', SERIAL, { deps: f.deps });
  assert.match(w.result, /^sanitize completed/); assert.equal(w.sent, false);
  assert.equal(f.calls.filter(c => c[0] === 'sanitize').length, 0);
});

test('poll time limit comes from the drive estimate', async () => {
  const { sanitizeTimeoutMs, pollSanitize } = await import('../../src/erase/erase-exec.js');
  assert.equal(sanitizeTimeoutMs({ estimatedSeconds: { blockErase: 240, cryptoErase: 10 } }, 2), (240 * 3 + 600) * 1000);
  assert.equal(sanitizeTimeoutMs({ estimatedSeconds: { blockErase: null } }, 2), 24 * 3600e3);
  let t = 0;
  const r = await pollSanitize({ controller: '/dev/nvme0' }, async () => sanitizeLogBuf({ state: 2, sprog: 100 }), { sleep: async ms => { t += ms; }, now: () => t, intervalMs: 1000, timeoutMs: 5000 });
  assert.equal(r.timedOut, true); assert.equal(r.final.statusCode, 2); assert.equal(r.stall, null);
});

test('Linux Sanitize that stands still: said once, counted from the readings, sent once, not called failed', async () => {
  const { main } = await import('../../tools/erase.mjs');
  for (const action of ['erase', 'wait']) {
    const f = fakeDrive({ sanicap: 2, sanitize: { startState: action === 'wait' ? 2 : 0, pollsToFinish: 1e9 } }), notes = []; let t = 0;
    f.deps.now = () => t; f.deps.sleep = async (ms) => { t += ms; }; f.deps.intervalMs = 10000;
    const r = await main(['--serial', SERIAL, '--action', action, '--method', 'sanitize-block', ...(action === 'erase' ? ['--execute', '--confirm', 'ERASE'] : [])], { platform: 'linux', out: () => {}, note: (x) => notes.push(x), deps: f.deps });
    assert.equal(notes.length, 1, action); assert.match(notes[0], action === 'erase' ? /at 50% for 5 min\. Look for newer firmware/ : /at 50% for 10 min\./); // the fixture's log names no last action, so wait has no estimate
    assert.equal(r.stillRunning, true); assert.match(r.result, /still in progress at the time limit.*stayed at 50%/); assert.doesNotMatch(r.result, /failed|completed/i); assert.equal(r.keepPowered, undefined);
    assert.equal(f.calls.filter((c) => c[0] === 'sanitize').length, action === 'erase' ? 1 : 0);
    assert.equal(r.seconds, 240 * 3 + 600, 'the time limit is unchanged');
  }
  let clock = 0, reads = 0;
  const { pollSanitize } = await import('../../src/erase/erase-exec.js');
  const lost = await pollSanitize({ controller: '/dev/nvme0' }, async () => { if (++reads > 2) throw new Error('gone'); return sanitizeLogBuf({ state: 2, sprog: 655 }); }, { sleep: async (ms) => { clock += ms; }, now: () => clock, timeoutMs: 900e3, estimate: 60 });
  assert.equal(lost.timedOut, true); assert.equal(lost.unread, true); assert.equal(lost.stall, null, 'failed reads add no time');
  const ok = await step('erase', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: fakeDrive({ sanicap: 2, sanitize: {} }).deps });
  assert.match(ok.keepPowered, /at least five minutes\. One drive worked on for 55 seconds/);
});

test('CLI takes --method and the wait action', async () => {
  const { parseArgs } = await import('../../tools/erase.mjs');
  assert.equal(parseArgs(['--serial', 'S', '--action', 'wait']).action, 'wait');
  assert.equal(parseArgs(['--serial', 'S', '--action', 'erase', '--method', 'sanitize-crypto']).method, 'sanitize-crypto');
  assert.throws(() => parseArgs(['--serial', 'S', '--action', 'erase', '--method', 'sanitize-nothing']), /--method/);
  assert.throws(() => parseArgs(['--serial', 'S', '--action', 'erase', '--method', 'sanitize-block', '--ses', '2']), /conflicts/);
});

test('Sanitize: a log left from an earlier run is reported as unconfirmed, not completed', async () => {
  const f = fakeDrive({ sanicap: 2, sanitize: { startState: 1, ignore: true } });
  const r = await step('erase', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: f.deps });
  assert.equal(r.sent, true); assert.equal(r.unconfirmed, true); assert.equal(r.seenInProgress, false);
  assert.match(r.result, /^unconfirmed/);
  // a fast sanitize that changes the state without a visible "in progress" is not flagged
  const fast = fakeDrive({ sanicap: 2, sanitize: { pollsToFinish: 1 } });
  const rf = await step('erase', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: fast.deps });
  assert.equal(rf.unconfirmed, false); assert.match(rf.result, /^sanitize completed/);
});

test('Sanitize without root: allowed when the account can hold every namespace, and the hold is kept while it runs', async () => {
  const f = fakeDrive({ sanicap: 2, sanitize: { pollsToFinish: 3 } }); f.deps.root = false;
  let heldDuring = null;
  f.deps.nvme = (orig => async (args, o) => { if (args[0] === 'sanitize') heldDuring = f.opened.filter(h => !h.closed).map(h => h.p); return orig(args, o); })(f.deps.nvme);
  const r = await step('erase', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: f.deps });
  assert.equal(r.sent, true); assert.deepEqual(heldDuring, ['/dev/nvme0n1']); assert.ok(f.opened.every(h => h.closed));
});

test('Sanitize preview shows the exclusive-open blocker; the check runs on every namespace', async () => {
  const f = fakeDrive({ sanicap: 2, sanitize: { denied: true } }); f.deps.root = false;
  const p = await step('preview', SERIAL, { method: 'sanitize-block', deps: f.deps });
  assert.ok(p.blockers.some(b => /needs an exclusive open on every namespace/.test(b)));
  const g = fakeDrive({ sanicap: 2, sanitize: {} });
  const q = await step('preview', SERIAL, { method: 'sanitize-block', deps: g.deps });
  assert.deepEqual(q.blockers, []);
  assert.ok(g.opened.length >= 1 && g.opened.every(h => h.closed), 'checked and released');
  assert.ok(!q.warnings.some(w => /Exclusive/.test(w)));
});

test('Format needs nvme-cli 2.0 or later (exclusive open); unreadable version refuses; Sanitize unaffected', async () => {
  const { nvmeCliMajor } = await import('../../src/erase/erase-exec.js');
  assert.equal(nvmeCliMajor('nvme version 3.2 (git 3.2-1)\n'), 3); assert.equal(nvmeCliMajor('nvme version 2.0\n'), 2); assert.equal(nvmeCliMajor('nvme version x'), null);
  const formats = c => c.filter(x => x[0] === 'format').length;
  for (const [version, refused] of [['nvme version 1.16\n', true], ['nvme version 2.0\n', false], ['nvme version 3.2 (git 3.2)\n', false], ['garbage', true], ['throw', true]]) {
    const f = fakeDrive({ version });
    const r = await step('erase', SERIAL, { execute: true, expected: TARGET, deps: f.deps });
    const hit = (r.refused ?? []).some(b => /does not open the namespace exclusively for NVMe secure erase|nvme-cli version not read/.test(b));
    assert.equal(hit, refused, version); assert.equal(formats(f.calls), refused ? 0 : 1, version);
  }
  const old = fakeDrive({ version: 'nvme version 1.16\n', sanicap: 2, sanitize: {} });
  const s = await step('erase', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: old.deps });
  assert.equal(s.sent, true, 'Sanitize does not depend on nvme-cli opening exclusively (the tool holds its own)');
});

test('allocated but unattached namespaces refuse Sanitize and an all-namespace Format; NN 1 reads no allocated list', async () => {
  const go = (f, method) => step('erase', SERIAL, { method, execute: true, expected: TARGET, deps: f.deps });
  const allRead = c => c.filter(x => x[0] === 'list-ns' && x.includes('--all')).length;
  // NN 4, Namespace Management, active [1], allocated [1, 2]
  const hidden = fakeDrive({ sanicap: 2, sanitize: {}, nn: 4, nsMgmt: true, allocated: [1, 2] });
  const r = await go(hidden, 'sanitize-block');
  assert.equal(r.sent, false); assert.ok(r.refused.some(b => /namespace\(s\) 2 exist but are not attached here; Sanitize would erase them/.test(b)), r.refused.join('; '));
  assert.equal(hidden.calls.filter(c => c[0] === 'sanitize').length, 0);
  const unread = fakeDrive({ sanicap: 2, sanitize: {}, nn: 4, nsMgmt: true, allocated: 'throw' });
  assert.ok((await go(unread, 'sanitize-block')).refused.some(b => /allocated namespace list not read/.test(b)));
  // Format: secure erase applies to all namespaces (FNA bit 1) -> same rule; FNA 0 -> this namespace only.
  const fmtAll = fakeDrive({ nn: 4, nsMgmt: true, fna: 0b10, allocated: [1, 2] });
  assert.ok((await go(fmtAll, 'format-user-data')).refused.some(b => /not attached here; NVMe secure erase would erase them/.test(b)));
  const fmtOne = fakeDrive({ nn: 4, nsMgmt: true, fna: 0, allocated: [1, 2] });
  const r1 = await go(fmtOne, 'format-user-data');
  assert.equal(r1.sent, true, (r1.refused ?? []).join('; ')); assert.ok(!(r1.blockers ?? []).some(b => /not attached/.test(b)));
  // Equal lists pass; NN > 1 without Namespace Management uses the active list only.
  const equal = fakeDrive({ sanicap: 2, sanitize: {}, nn: 4, nsMgmt: true, allocated: [1] });
  assert.equal((await go(equal, 'sanitize-block')).sent, true);
  const noMgmt = fakeDrive({ sanicap: 2, sanitize: {}, nn: 4 });
  assert.equal((await go(noMgmt, 'sanitize-block')).sent, true); assert.equal(allRead(noMgmt.calls), 0);
  const one = fakeDrive({ sanicap: 2, sanitize: {} });
  await go(one, 'sanitize-block'); assert.equal(allRead(one.calls), 0, 'NN 1: no allocated read attempted');
  for (const f of [hidden, unread, fmtAll]) assert.equal(writes(f.calls).length + f.calls.filter(c => c[0] === 'sanitize').length, 0);
});

test('Format: with either FNA all-namespace bit set, CMIC bit 1 refuses too; FNA 0 with CMIC bit 1 formats this namespace only', async () => {
  const go = (f) => step('erase', SERIAL, { method: 'format-user-data', execute: true, expected: TARGET, deps: f.deps });
  for (const fna of [0b01, 0b10, 0b11]) {
    const f = fakeDrive({ cmic: 2, fna });
    const r = await go(f);
    assert.equal(r.sent, false, `FNA ${fna}`); assert.ok(r.refused.some(b => /CMIC bit 1.*NVMe secure erase would erase/.test(b)), r.refused.join('; '));
    assert.equal(f.calls.filter(c => c[0] === 'format').length + writes(f.calls).length, 0);
  }
  const one = fakeDrive({ cmic: 2, fna: 0 });
  const r = await go(one);
  assert.equal(r.sent, true, (r.refused ?? []).join('; '));
});

test('controllerScopeBlockers: root, CMIC, unlisted, busy or system peers, allocated list; worded per command', async () => {
  const { controllerScopeBlockers, namespaceScopeBlockers } = await import('../../src/erase/erase-exec.js');
  const base = { device: { path: '/dev/nvme0n1' }, id: { cmic: 0, namespaces: 1, oacs: {} }, activeNamespaces: [1], allocatedNamespaces: null, peers: [{ path: '/dev/nvme0n1', volumes: [], topology: { holders: [] } }] };
  assert.deepEqual(controllerScopeBlockers(base, { root: true, what: 'TCG Revert' }), []);
  assert.ok(controllerScopeBlockers(base, { root: false, what: 'TCG Revert' }).some(b => /TCG Revert needs this tool itself running as root/.test(b)));
  assert.ok(controllerScopeBlockers({ ...base, id: { ...base.id, cmic: 2 } }, { root: true, what: 'TCG Revert' }).some(b => /CMIC bit 1/.test(b)));
  assert.ok(controllerScopeBlockers({ ...base, activeNamespaces: [1, 2] }, { root: true, what: 'TCG Revert' }).some(b => /2 active namespace\(s\) but 1 found in the OS inventory; TCG Revert would erase/.test(b)));
  assert.ok(controllerScopeBlockers({ ...base, activeNamespaces: null }, { root: true, what: 'TCG Revert' }).some(b => /active namespace list not read/.test(b)));
  const peers = [...base.peers, { path: '/dev/nvme0n2', system: true, volumes: [{ path: '/dev/nvme0n2p1', mountpoints: ['/'] }], topology: { holders: [] } }];
  const pb = controllerScopeBlockers({ ...base, activeNamespaces: [1, 2], peers }, { root: true, what: 'TCG Revert' });
  assert.ok(pb.some(b => /nvme0n2 on the same controller is the system or boot disk/.test(b)) && pb.some(b => /nvme0n2: Unmount first/.test(b)));
  const mgmt = { ...base, id: { cmic: 0, namespaces: 8, oacs: { namespaceManagement: true } } };
  assert.ok(namespaceScopeBlockers({ ...mgmt, allocatedNamespaces: [1, 3] }, 'TCG Revert').some(b => /namespace\(s\) 3 exist but are not attached here; TCG Revert would erase them/.test(b)));
  assert.ok(namespaceScopeBlockers({ ...mgmt, allocatedNamespaces: [] }, 'TCG Revert').some(b => /not read/.test(b)), 'empty is unreadable, never equal');
  assert.deepEqual(namespaceScopeBlockers({ ...mgmt, allocatedNamespaces: [1] }, 'TCG Revert'), []);
  assert.ok(namespaceScopeBlockers({ ...base, id: { cmic: 0, namespaces: null, oacs: {} } }, 'TCG Revert').some(b => /NN/.test(b)));
});

test('Linux log reads set RAE with LSP 0 (no controller state change)', () => {
  for (const args of [sanitizeLogArgs({ controller: '/dev/nvme0' }), smartLogArgs({ controller: '/dev/nvme0' })]) {
    assert.equal(args[0], 'get-log'); assert.ok(args.includes('--rae')); assert.ok(!args.some(a => a.startsWith('--lsp')));
  }
  assert.ok(sanitizeLogArgs({ controller: '/dev/nvme0' }).includes('--log-id=129')); assert.ok(smartLogArgs({ controller: '/dev/nvme0' }).includes('--log-id=2'));
});

// The self-test log is read again after the exclusive hold and before the send (Format and
// Sanitize). A self-test that starts after the plan's read refuses; the send is never issued.
function selfTestStartsAfterPlan(f, { second = Object.assign(Buffer.alloc(564, 0xff), { 0: 2 }) } = {}) {
  let logReads = 0;
  f.deps.nvme = (orig => async (args, o) => {
    if (args[0] === 'id-ctrl') { const b = await orig(args, o); b.writeUInt16LE(b.readUInt16LE(256) | 0x10, 256); return b; } // OACS bit 4 (Device Self-test) added to the fixture's Identify
    if (args[0] === 'get-log' && args.includes('--log-id=6')) { logReads++; if (logReads === 1) { const b = Buffer.alloc(564, 0xff); b[0] = 0; b[1] = 0; return b; } return second; }
    return orig(args, o);
  })(f.deps.nvme);
  return { reads: () => logReads };
}
test('Format: a self-test that starts after the plan is refused at the re-read before the send (log 06h)', async () => {
  const f = fakeDrive();
  const state = selfTestStartsAfterPlan(f, { second: (() => { const b = Buffer.alloc(564, 0xff); b[0] = 2; b[1] = 30; return b; })() });
  const r = await step('erase', SERIAL, { execute: true, expected: TARGET, deps: f.deps });
  assert.equal(state.reads(), 2, 'the log is read at the plan and again before the send');
  assert.equal(r.sent, false); assert.match(r.refused.join(), /extended self-test is running \(30%\); nothing was sent/);
  assert.equal(writes(f.calls).filter(c => c[0] === 'format').length, 0);
});
test('Sanitize: the re-read after the exclusive hold refuses a self-test that started after the plan; no sanitize is sent', async () => {
  const f = fakeDrive({ sanicap: 2 | 1, sanitize: { pollsToFinish: 3 } });
  await step('seed', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: f.deps });
  const state = selfTestStartsAfterPlan(f, { second: (() => { const b = Buffer.alloc(564, 0xff); b[0] = 1; b[1] = 5; return b; })() });
  const r = await step('erase', SERIAL, { method: 'sanitize-block', execute: true, expected: TARGET, deps: f.deps });
  assert.equal(state.reads(), 2);
  assert.equal(r.sent, false); assert.match(r.refused.join(), /short self-test is running \(5%\); nothing was sent/);
  assert.equal(f.calls.filter(c => c[0] === 'sanitize').length, 0);
});
test('before the send: an unreadable log 06h on the re-read refuses (unknown is not none)', async () => {
  const f = fakeDrive();
  let logReads = 0;
  f.deps.nvme = (orig => async (args, o) => {
    if (args[0] === 'id-ctrl') { const b = idCtrl(); b.writeUInt16LE(0b10011, 256); return b; }
    if (args[0] === 'get-log' && args.includes('--log-id=6')) { logReads++; if (logReads === 1) return Buffer.alloc(564, 0); throw Object.assign(new Error('Get Log Page failed'), { stderr: 'NVMe status: Invalid Log Page' }); }
    return orig(args, o);
  })(f.deps.nvme);
  const r = await step('erase', SERIAL, { execute: true, expected: TARGET, deps: f.deps });
  assert.equal(r.sent, false); assert.match(r.refused.join(), /self-test log 06h not read before the send/);
  assert.equal(writes(f.calls).filter(c => c[0] === 'format').length, 0);
});

// Guided jobs (erase-jobs.js -> runLinuxErase) on the fake drive, planned with the real planner.
async function guided(f, { wrap = null, query = null } = {}) {
  if (wrap) f.deps.nvme = wrap(f.deps.nvme);
  const device = f.dev;
  const info = query ?? (async () => {
    const id = decodeIdentifyController(await f.deps.nvme(['id-ctrl', '/dev/nvme0', '-b']));
    const sanitize = id.sanicap.raw & 7 ? decodeSanitizeStatusLog(await f.deps.nvme(sanitizeLogArgs({ controller: '/dev/nvme0' }))) : null;
    return { identifyController: id, identifyNamespace: decodeIdentifyNamespace(await f.deps.nvme(['id-ns', device.path, '-b'])), logs: { sanitize, selfTest: decodeSelfTestLog(Buffer.alloc(564)) }, controller: '/dev/nvme0' };
  });
  const saved = [];
  const runner = createJobRunner({ platform: 'linux', isAdmin: async () => true, query: info, operator: 't', host: 'h', makeDir: async () => {}, tmp: tmpdir(), store: { save: async (r) => { saved.push(r); }, list: async () => [] },
    plan: (d, i) => planErase({ platform: 'linux', device: d, identifyController: i.identifyController, identifyNamespace: i.identifyNamespace, sanitizeLog: i.logs?.sanitize ?? null, selfTestLog: i.logs?.selfTest ?? null, linuxControllerPath: i.controller }),
    executors: { eraseLinux: (s, m, o) => runLinuxErase(s, m, { ...o, deps: f.deps }) } });
  const run = async (methodId) => {
    const started = await runner.start({ device, methodId, confirm: 'ERASE', expected: driveIdentity(device, SERIAL) });
    assert.equal(started.error, undefined);
    for (let i = 0; i < 400; i++) { const st = await runner.status(started.jobId); if (st.state !== 'running' && saved.at(-1)?.state !== 'running') return { st, cert: JSON.parse(runner.certificate(started.jobId).body), record: saved.at(-1) }; await new Promise((r) => setTimeout(r, 5)); }
    throw new Error('job did not end');
  };
  return { runner, run };
}
const sent = (f, cmd) => f.calls.filter((c) => c[0] === cmd).length;

test('guided Linux jobs pass: block, crypto and Format, each seeded, erased once and verified', async () => {
  for (const [methodId, opts, cmd] of [['sanitize-block', { sanicap: 2, sanitize: { pollsToFinish: 3 } }, 'sanitize'], ['sanitize-crypto', { sanicap: 1, sanitize: {} }, 'sanitize'], ['format-user-data', {}, 'format'], ['format-crypto', {}, 'format']]) {
    const f = fakeDrive(opts);
    if (methodId === 'format-crypto') f.deps.nvme = ((orig) => async (args, o) => { const b = await orig(args, o); if (args[0] === 'id-ctrl') b[524] |= 4; return b; })(f.deps.nvme);
    const { run } = await guided(f);
    const { st, cert, record } = await run(methodId);
    assert.equal(st.state, 'passed', `${methodId}: ${st.result?.result}`);
    assert.equal(st.claim.outcome, 'logical-verified'); assert.equal(sent(f, cmd), 1); assert.equal(sent(f, 'write'), 3);
    assert.equal(cert.outcome, 'logical-verified'); assert.equal(cert.command.sent, true); assert.equal(cert.command.markersWritten, true);
    assert.match(cert.method.command, /^nvme (sanitize|format) /); assert.equal(cert.verification.passed, true); assert.equal(cert.claim.methodClass, null);
    assert.equal(record.state, 'passed'); assert.doesNotMatch(JSON.stringify(cert), /\[object Object\]/);
    assert.deepEqual(st.live.route, ['check', 'mark', 'erase', 'verify']);
    assert.deepEqual(st.live.stages.map((s) => s.id), ['check', 'mark', 'erase', 'verify']);
    assert.equal(st.live.checks.m.length, 3); assert.ok([...st.live.checks.m, ...st.live.checks.s].every((x) => x[1]));
    assert.equal(st.live.checks.m[0][0], markerLbas(BLOCKS)[0] * 512); assert.equal(st.canStop, false); assert.equal(st.live.readEveryMs, null);
  }
});

test('guided Linux Sanitize live view: only the percentages the drive reported, then its completion', async () => {
  const f = fakeDrive({ sanicap: 2, sanitize: { pollsToFinish: 3 } });
  const { run, runner } = await guided(f);
  const { st } = await run('sanitize-block');
  assert.deepEqual(st.live.readings.map((r) => [r.percent, r.done ?? false]), [[50, false], [50, false], [100, true]]);
  assert.match((await runner.stop(st.id)).error, /already ended/);
});

test('guided Linux jobs that do not pass: state, claim and what is said about the three blocks', async () => {
  const cmdError = (cmd, stderr) => (orig) => async (args, o) => { if (args[0] === cmd) throw Object.assign(new Error('Command failed'), { stderr }); return orig(args, o); };
  const cases = [
    // [name, fake options, wrapper, method, state, claim outcome, result pattern]
    ['stale log (unconfirmed)', { sanicap: 2, sanitize: { startState: 1, ignore: true } }, null, 'sanitize-block', 'unknown', 'unknown', /unconfirmed/],
    ['sanitize failed', { sanicap: 2, sanitize: { fail: true } }, null, 'sanitize-block', 'failed', 'failed', /sanitize FAILED/],
    ['time limit', { sanicap: 2, sanitize: { pollsToFinish: 1e9 } }, 'clock', 'sanitize-block', 'unknown', 'unknown', /still in progress at the time limit/],
    ['no answer to the command', { sanicap: 2, sanitize: {} }, cmdError('sanitize', 'Command timed out'), 'sanitize-block', 'unknown', 'unknown', /state unknown/],
    ['drive refuses the command', { sanicap: 2, sanitize: {} }, cmdError('sanitize', 'NVMe status: Access Denied'), 'sanitize-block', 'failed', 'not-started-changed', /refused the command.*Three marker blocks.*overwritten \(LBA 4096, 500000, 997952\)/],
    ['format error without a drive status', {}, cmdError('format', 'Interrupted system call'), 'format-user-data', 'unknown', 'unknown', /state unknown/],
    ['self-test starts before the send', {}, (orig) => { let reads = 0; return async (args, o) => { if (args[0] === 'get-log' && args.includes('--log-id=6') && ++reads > 2) { const b = Buffer.alloc(564); b[0] = 1; return b; } return orig(args, o); }; }, 'format-user-data', 'failed', 'not-started-changed', /erase not started: .*self-test.*Three marker blocks/],
    ['second marker write fails', { sanicap: 2, sanitize: {} }, (orig) => { let n = 0; return async (args, o) => { if (args[0] === 'write' && ++n === 2) throw Object.assign(new Error('x'), { stderr: 'NVMe status: Write Fault' }); return orig(args, o); }; }, 'sanitize-block', 'failed', 'not-started-changed', /writing the marker blocks failed.*Up to three marker blocks/],
    ['markers do not read back', {}, (orig) => async (args, o) => (args[0] === 'write' ? Buffer.from('') : orig(args, o)), 'format-user-data', 'failed', 'not-started-changed', /did not all read back/],
    ['exclusive hold lost before seeding', { sanicap: 2, sanitize: {} }, 'busy', 'sanitize-block', 'not-started', 'not-started', /erase not started: .*Nothing was written/],
    ['old marker survives', {}, (orig) => async (args, o) => (args[0] === 'format' ? Buffer.from('Success') : orig(args, o)), 'format-user-data', 'failed', 'failed', /read-back fail: marker still present/],
    ['other bytes remain', {}, (orig) => { let done = false; return async (args, o) => { if (args[0] === 'format') done = true; if (done && args[0] === 'read') return Buffer.alloc(512, 7); return orig(args, o); }; }, 'format-user-data', 'failed', 'failed', /read-back check/],
    ['read-back cannot run', {}, (orig) => { let done = false; return async (args, o) => { if (args[0] === 'format') done = true; if (done && args[0] === 'read') throw new Error('read failed'); return orig(args, o); }; }, 'format-user-data', 'failed', 'failed', /completed, but it was not verified: read failed/],
  ];
  for (const [name, opts, wrap, methodId, state, outcome, pattern] of cases) {
    const f = fakeDrive(opts);
    if (wrap === 'clock') { let t = 0; f.deps.now = () => t; f.deps.sleep = async () => { t += 3600e3; }; }
    // Busy only once the job's own check runs: the planner has already said yes.
    if (wrap === 'busy') f.deps.openFile = async () => { throw Object.assign(new Error('busy'), { code: 'EBUSY' }); };
    const { run } = await guided(f, { wrap: typeof wrap === 'function' ? wrap : null });
    const { st, cert } = await run(methodId);
    assert.equal(st.state, state, `${name}: ${st.result?.result}`);
    assert.equal(st.claim.outcome, outcome, name); assert.equal(cert.outcome, outcome, name);
    if (name === 'time limit') { assert.match(st.claim.banner, /still running/); assert.equal(st.claim.tone, 'warn'); }
    assert.equal(st.keepPowered != null, ['old marker survives', 'other bytes remain', 'read-back cannot run'].includes(name), name);
    assert.match(st.result.result, pattern, name); assert.equal(st.result.ok, false, name);
    assert.equal(cert.command.markersWritten, outcome !== 'not-started', name); // only the busy case stops before any write
    if (!['sanitize failed', 'time limit'].includes(name)) assert.ok(!st.live.readings.some((r) => r.done) || state !== 'unknown', `${name}: no completion shown for an unknown outcome`);
  }
});

test('a step that throws after the command went out is unknown; the runner message stays about the drive', async () => {
  const f = fakeDrive({ sanicap: 2, sanitize: {} });
  f.deps.sleep = async () => { throw new Error('lost'); };
  f.san.pollsToFinish = 1e9;
  const { run } = await guided(f);
  const { st } = await run('sanitize-block');
  assert.equal(st.state, 'unknown'); assert.match(st.result.result, /erase state unknown: lost/); assert.doesNotMatch(st.result.result, /Windows/);
});

test('server on Linux: the job is planned with the controller path, runs through the Linux executor and needs root', async () => {
  const f = fakeDrive({ sanicap: 2, sanitize: {} });
  Object.assign(f.dev, { size: BLOCKS * 512, volumes: [] });
  const nvmeQuery = async () => ({ status: 'reported', controller: '/dev/nvme0', identifyController: decodeIdentifyController(await f.deps.nvme(['id-ctrl', '/dev/nvme0', '-b'])), identifyNamespace: decodeIdentifyNamespace(await f.deps.nvme(['id-ns', f.dev.path, '-b'])), logs: { sanitize: decodeSanitizeStatusLog(await f.deps.nvme(sanitizeLogArgs({ controller: '/dev/nvme0' }))), selfTest: decodeSelfTestLog(Buffer.alloc(564)) } });
  const CODE = 'ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12';
  for (const root of [false, true]) {
    const server = createServer({ platform: 'linux', discoverDevices: async () => [f.dev], allowErase: true, session: createSession({ key: CODE }), isRoot: () => root, nvmeQuery, exclusiveCheck: async () => ({ exclusive: true }), monitor: () => ({ stop() {} }),
      jobStore: { save: async () => {}, list: async () => [] }, eraseExecutors: { eraseLinux: (s, m, o) => runLinuxErase(s, m, { ...o, deps: f.deps }) } });
    await listenSafe(server);
    const b = `http://127.0.0.1:${server.address().port}`, H = { 'X-Flash-Eraser-Request': 'erase' };
    try {
      const mode = await (await fetch(`${b}/api/erase/mode`, { headers: H })).json();
      assert.ok(mode.guided.includes('sanitize-block'));
      const inv = await (await fetch(`${b}/api/devices`, { headers: { 'X-Flash-Eraser-Request': 'devices' } })).json();
      const r = await fetch(`${b}/api/erase`, { method: 'POST', headers: { ...H, 'Content-Type': 'application/json', 'X-Flash-Eraser-Session': CODE }, body: JSON.stringify({ snapshot: inv.snapshotId, device: f.dev.id, method: 'sanitize-block', confirm: 'ERASE', expected: driveIdentity(f.dev, SERIAL) }) });
      const body = await r.json();
      if (!root) { assert.equal(r.status, 403); assert.match(body.error, /sudo sh start-linux\.sh --allow-erase/); assert.equal(sent(f, 'write'), 0); continue; }
      assert.equal(r.status, 202, body.error);
      let st; for (let i = 0; i < 400; i++) { st = await (await fetch(`${b}/api/erase/job?id=${body.jobId}`, { headers: H })).json(); if (st.state !== 'running') break; await new Promise((res) => setTimeout(res, 5)); }
      assert.equal(st.state, 'passed', st.result?.result); assert.equal(sent(f, 'sanitize'), 1);
    } finally { server.close(); }
  }
});

// The real runner hands back stderr as a Buffer.
test('a killed Format with an empty stderr Buffer is unknown, even when the blocks already read as zeros', async () => {
  const f = fakeDrive();
  const { run } = await guided(f, { wrap: (orig) => async (args, o) => { const out = await orig(args, o); if (args[0] === 'format') throw Object.assign(new Error('Command failed: nvme format'), { stderr: Buffer.alloc(0), killed: true }); return out; } });
  const { st } = await run('format-user-data');
  assert.equal(st.state, 'unknown', st.result?.result); assert.match(st.result.result, /erase command failed: Command failed/);
});

test('a refused Format is recognized when a warning precedes the NVMe status on stderr', async () => {
  const f = fakeDrive();
  const { run } = await guided(f, { wrap: (orig) => async (args, o) => { if (args[0] === 'format') throw Object.assign(new Error('x'), { stderr: Buffer.from('You are about to format nvme0n1.\nNVMe status: Invalid Format(0x410a)\n') }); return orig(args, o); } });
  const { st } = await run('format-user-data');
  assert.equal(st.claim.outcome, 'not-started-changed', st.result?.result); assert.match(st.result.result, /refused the command: NVMe status: Invalid Format/);
});

test('a partial seed says the blocks may have been overwritten', async () => {
  const f = fakeDrive(); let n = 0;
  const { run } = await guided(f, { wrap: (orig) => async (args, o) => { if (args[0] === 'write' && ++n === 2) throw Object.assign(new Error('x'), { stderr: Buffer.from('NVMe status: Write Fault') }); return orig(args, o); } });
  const { st } = await run('format-user-data');
  assert.match(st.result.result, /Up to three marker blocks .*may have been overwritten/);
});

test('Linux Sanitize overwrite: the command, its own time estimate, and what counts as erased', async () => {
  const f = fakeDrive({ sanicap: 4, sanitize: {} });
  const preview = await step('preview', SERIAL, { method: 'sanitize-overwrite', deps: f.deps });
  assert.deepEqual(preview.blockers, []);
  assert.equal(preview.wouldSend.erase, 'nvme sanitize /dev/nvme0 --sanact=3 --owpass=1 --ovrpat=0');
  assert.equal(sanitizeTimeoutMs({ estimatedSeconds: { overwrite: 1000, blockErase: 1, cryptoErase: 1 } }, 3), 3600e3);
});

test('guided Linux Sanitize overwrite: passes when the samples read as the written zeros, on every DLFEAT report', async () => {
  for (const [dlfeat, fill, expect] of [[1, 0, 'zeros'], [2, 0, 'zeros'], [0, 0, 'zeros'], [2, 0xff, 'ones']]) {
    const f = fakeDrive({ sanicap: 4, sanitize: {} });
    const inner = f.deps.nvme;
    let done = false;
    f.deps.nvme = async (args, options) => {
      if (args[0] === 'sanitize') done = true;
      if (args[0] === 'id-ns') { const b = idNs(); b[33] = dlfeat; return b; }
      if (args[0] === 'read' && done) return Buffer.concat([Buffer.alloc(512, fill), Buffer.from('read: Success\n')]);
      return inner(args, options);
    };
    const { st, cert } = await (await guided(f)).run('sanitize-overwrite');
    assert.equal(st.state, 'passed', `${dlfeat}/${fill}: ${st.result.error}`);
    assert.equal(sent(f, 'sanitize'), 1);
    assert.match(cert.method.command, /--sanact=3 /);
    assert.match(cert.verification.performed, new RegExp(`read as ${expect}`));
    assert.equal(st.experimental, EXPERIMENTAL_NOTICE.nvme); assert.equal(cert.experimental, EXPERIMENTAL_NOTICE.nvme);
  }
});

test('guided Linux Sanitize overwrite: a mix of zeros and ones is not a pass', async () => {
  const f = fakeDrive({ sanicap: 4, sanitize: {} });
  const inner = f.deps.nvme;
  let done = false;
  f.deps.nvme = async (args, options) => {
    if (args[0] === 'sanitize') done = true;
    if (args[0] === 'id-ns') { const b = idNs(); b[33] = 2; return b; }
    if (args[0] === 'read' && done) return Buffer.concat([Buffer.alloc(512, args.includes('--start-block=0') ? 0xff : 0), Buffer.from('read: Success\n')]);
    return inner(args, options);
  };
  const { st } = await (await guided(f)).run('sanitize-overwrite');
  assert.notEqual(st.state, 'passed');
});

test('the planned command of a Sanitize overwrite is the one sent', async () => {
  const f = fakeDrive({ sanicap: 4, sanitize: {} });
  const preview = await step('preview', SERIAL, { method: 'sanitize-overwrite', deps: f.deps });
  const planned = planErase({ platform: 'linux', device: f.dev, identifyController: decodeIdentifyController(idCtrl({ sanicap: 4 })), linuxControllerPath: '/dev/nvme0' }).methods.find((m) => m.method === 'sanitize-overwrite');
  assert.equal(`${planned.dryRunCommand}`, preview.wouldSend.erase);
});

test('guided Linux Sanitize overwrite: old data still readable is not a pass', async () => {
  const f = fakeDrive({ sanicap: 4, sanitize: {} });
  const inner = f.deps.nvme;
  f.deps.nvme = async (args, options) => (args[0] === 'read' ? Buffer.concat([Buffer.alloc(512, 0x41), Buffer.from('read: Success\n')]) : inner(args, options));
  const { st } = await (await guided(f)).run('sanitize-overwrite');
  assert.notEqual(st.state, 'passed');
});

test('guided Linux Sanitize overwrite keeps the Sanitize protections', async () => {
  for (const over of [{ sanitize: { denied: true } }, { sanitize: {}, cmic: 2 }, { sanitize: {}, namespaces: [1, 2] }, { sanitize: {}, device: { system: true } }]) {
    const f = fakeDrive({ sanicap: 4, ...over });
    f.deps.root = over.sanitize?.denied ? false : true;
    const { runner } = await guided(f);
    const started = await runner.start({ device: f.dev, methodId: 'sanitize-overwrite', confirm: 'ERASE', expected: driveIdentity(f.dev, SERIAL) });
    assert.doesNotMatch(started.error ?? '', /Not confirmed|which drive was shown|different drive|serial/i, 'refused by a protection, not by the confirmation');
    if (started.jobId) for (let i = 0; i < 400 && (await runner.status(started.jobId)).state === 'running'; i++) await new Promise((r) => setTimeout(r, 5));
    assert.equal(sent(f, 'sanitize'), 0, JSON.stringify(over));
  }
});
test('a block larger than one pipe read goes to nvme-cli as a regular file on stdin', async () => {
  const { nvmeRunner, runWithFileInput, PIPE_MAX } = await import('../../src/erase/erase-exec.js');
  const big = Buffer.alloc(4 * PIPE_MAX, 7), given = [];
  const runner = nvmeRunner({ root: true, execute: () => assert.fail('not through a pipe'), executeFile: async (exe, argv, o) => { given.push(o.data.length); return { stdout: Buffer.from('ok') }; } });
  assert.equal((await runner(['write'], { input: big })).toString(), 'ok');
  assert.deepEqual(given, [big.length]);
  // For real: the child reads once and gets everything, from a regular file.
  const code = "const fs=require('fs');const b=Buffer.alloc(65536);const n=fs.readSync(0,b,0,b.length,null);process.stdout.write(`${fs.fstatSync(0).isFile()} ${n}`)";
  const r = await runWithFileInput(process.execPath, ['-e', code], { data: big, timeout: 30000 });
  assert.equal(r.stdout.toString(), `true ${big.length}`);
  await assert.rejects(runWithFileInput(process.execPath, ['-e', 'process.exit(3)'], { data: big, timeout: 30000 }), (e) => e.code === 3);
});

test('a Linux Sanitize holds the mark from before its first write to its end', async () => {
  const f = fakeDrive({ sanicap: 2, sanitize: { pollsToFinish: 2 } });
  let held = 0;
  const writes = [];
  const nvme = f.deps.nvme;
  f.deps.mark = () => { held++; return { warning: null, add() {}, release: () => { held--; } }; };
  f.deps.nvme = (args, o) => { if (args[0] === 'write' || args[0] === 'sanitize') writes.push(held); return nvme(args, o); };
  const r = await runLinuxErase(SERIAL, 'sanitize-block', { expected: driveIdentity(f.dev, SERIAL), deps: f.deps });
  assert.equal(r.ok, true, r.error);
  assert.ok(writes.length >= 4 && writes.every((h) => h === 1), String(writes));
  assert.equal(held, 0);
});

// The drive is read once by inspect; `change` is applied after the last read before the send (log 06h), so only a
// second read of the drive can see it.
async function changedBeforeSend(method, change) {
  const f = fakeDrive({ sanicap: 2, sanitize: {} });
  let selfTestReads = 0;
  const changed = () => selfTestReads >= 2;
  const nvme = async (args, options) => {
    if (args[0] === 'get-log' && args.includes('--log-id=6')) selfTestReads++;
    const out = await f.deps.nvme(args, options);
    if (!changed() || args[0] !== 'id-ctrl') return out;
    if (change.identifyThrows) throw new Error('id-ctrl: Input/output error');
    if (change.identifySerial) out.write(change.identifySerial.padEnd(20), 4, 'latin1');
    return out;
  };
  const discover = async () => {
    if (changed() && change.listingThrows) throw new Error('lsblk failed');
    return [{ ...f.dev, ...(changed() ? change.device : {}) }];
  };
  const r = await step('erase', SERIAL, { method, execute: true, expected: TARGET, deps: { ...f.deps, nvme, discover } });
  return { r, f, sent: f.calls.filter((c) => c[0] === 'format' || c[0] === 'sanitize').length };
}

for (const method of ['format-user-data', 'sanitize-block']) {
  test(`${method}: the drive is read again right before the command, and a difference or a failed read refuses`, async () => {
    for (const [change, why] of [
      [{ identifySerial: 'ANOTHERDRIVE' }, /Identify Controller now reports .*ANOTHERDRIVE/],
      [{ identifyThrows: true }, /could not be read \(id-ctrl/],
      [{ listingThrows: true }, /could not be read \(lsblk failed/],
      [{ device: { serial: 'ANOTHERDRIVE' } }, /now reports serial ANOTHERDRIVE/],
      [{ device: { size: 4096 } }, /now reports size 4096/],
      [{ device: { system: true } }, /is the system or boot disk/],
      [{ device: { systemUse: { system: [], doubts: ['/etc/fstab could not be read.'] } } }, /fstab could not be read/],
    ]) {
      const { r, f, sent } = await changedBeforeSend(method, change);
      assert.equal(sent, 0, JSON.stringify(change));
      assert.equal(r.sent, false); assert.match(r.refused.join(' '), why);
      assert.ok(f.opened.every((h) => h.closed), 'holds released');
    }
  });
}

// Runs a writing step with every plain read handle answering as `stat` says.
async function withReadHandle(action, method, stat, over = {}) {
  const f = fakeDrive({ sanicap: 2, sanitize: {} }), open = [];
  const openFile = async (p, flags) => {
    if (flags & constants.O_EXCL) return f.deps.openFile(p, flags);
    open.push(p);
    return { stat, close: async () => { open.splice(open.indexOf(p), 1); } };
  };
  let heldAtCommand = null;
  const nvme = async (args, options) => { if (['format', 'sanitize', 'write'].includes(args[0])) heldAtCommand = [...open]; return f.deps.nvme(args, options); };
  const r = await step(action, SERIAL, { method, execute: true, expected: TARGET, deps: { ...f.deps, nvme, openFile, ...over } });
  return { r, sent: f.calls.filter((c) => ['format', 'sanitize', 'write'].includes(c[0])).length, heldAtCommand, open };
}

test('a read handle stays open over the command, and another or an unreadable device number refuses it', async () => {
  for (const [action, method] of [['erase', 'format-user-data'], ['erase', 'sanitize-block'], ['seed', 'format-user-data']]) {
    const good = await withReadHandle(action, method, async () => ({ rdev: 0x10300n }));
    assert.ok(good.sent > 0, action); assert.deepEqual(good.heldAtCommand, ['/dev/nvme0n1'], action); assert.deepEqual(good.open, [], 'closed afterwards');
    for (const [stat, why] of [[async () => ({ rdev: 0x10305n }), /is device 259:5, the listed one is 259:0/], [async () => { throw Object.assign(new Error('x'), { code: 'EIO' }); }, /device number behind .* could not be read \(EIO\)/]]) {
      const bad = await withReadHandle(action, method, stat);
      assert.equal(bad.sent, 0, action); assert.match(bad.r.refused.join(' '), why); assert.deepEqual(bad.open, []);
    }
  }
});

test('the marker seed reads the drive again, and a listed device number that changed or a new namespace refuses', async () => {
  for (const [change, why] of [
    [{ identifySerial: 'ANOTHERDRIVE' }, /serial ANOTHERDRIVE/],
    [{ device: { kernelDeviceNumber: '259:7' } }, /is now kernel device 259:7, not 259:0/],
    [{ namespaces: [1, 2] }, /now lists namespace\(s\) 1, 2, not 1/],
    [{ device: { topology: { holders: null } } }, /holder list of \/dev\/nvme0n1 could not be read/],
  ]) {
    const f = fakeDrive();
    let listings = 0, spaceLists = 0, identifies = 0;
    const nvme = async (args, options) => {
      if (args[0] === 'list-ns' && ++spaceLists > 1 && change.namespaces) return Buffer.from('[   0]:0x1\n[   1]:0x2\n');
      const out = await f.deps.nvme(args, options);
      if (args[0] === 'id-ctrl' && ++identifies > 1 && change.identifySerial) out.write(change.identifySerial.padEnd(20), 4, 'latin1');
      return out;
    };
    const discover = async () => [{ ...f.dev, ...(++listings > 1 ? change.device : {}) }];
    const r = await step('seed', SERIAL, { execute: true, expected: TARGET, deps: { ...f.deps, nvme, discover } });
    assert.equal(f.calls.filter((c) => c[0] === 'write').length, 0, String(why));
    assert.match(r.refused.join(' '), why);
  }
});
