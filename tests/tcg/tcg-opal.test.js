import test from 'node:test';
import assert from 'node:assert/strict';
import { pbkdf2Sync } from 'node:crypto';
import { OPAL, COL, rangeUid, uint64, pinBytes, setPayload, getPayload, lockStatePayload, lockEnablePayload, activatePayload, genKeyPayload, setPinPayload, getColumn, opalAction, ACTIONS } from '../../src/tcg/tcg-opal.js';
import { decodeTokens, unframe, TOKEN, UID } from '../../src/tcg/tcg-session.js';

const hex = (b) => b.toString('hex').toUpperCase();

test('range UIDs follow sedutil (global, then 00000802 0003 000N)', () => {
  assert.equal(rangeUid(0), '0000080200000001'); assert.equal(rangeUid(1), '0000080200030001'); assert.equal(rangeUid(15), '000008020003000F');
  assert.throws(() => rangeUid(-1), RangeError); assert.throws(() => rangeUid(256), RangeError);
});

test('payload bytes equal the token sequences sedutil builds', () => {
  // setLockingRange(1, LOCKED): Call A8<range1> A8<Set> [ F2 01 [ F2 07 01 F3 F2 08 01 F3 ] F3 ] F9 [0 0 0]
  assert.equal(hex(lockStatePayload(1, 'locked')), 'F8A80000080200030001A80000000600000017F0F201F0F20701F3F20801F3F1F3F1F9F0000000F1');
  assert.equal(hex(lockStatePayload(0, 'ro')), 'F8A80000080200000001A80000000600000017F0F201F0F20700F3F20801F3F1F3F1F9F0000000F1');
  assert.equal(hex(lockEnablePayload(2, { read: true, write: true })), 'F8A80000080200030002A80000000600000017F0F201F0F20501F3F20601F3F1F3F1F9F0000000F1');
  // activateLockingSP: Call LockingSP Activate [ ]
  assert.equal(hex(activatePayload()), 'F8A80000020500000002A80000000600000203F0F1F9F0000000F1');
  assert.equal(hex(genKeyPayload('0000080600000001')), 'F8A80000080600000001A80000000600000010F0F1F9F0000000F1');
  // getTable(row, 10, 10): [ [ F2 03 0A F3 F2 04 0A F3 ] ]
  assert.equal(hex(getPayload(rangeUid(1), COL.ActiveKey)), 'F8A80000080200030001A80000000600000016F0F0F2030AF3F2040AF3F1F1F9F0000000F1');
  // setSIDPassword: Set C_PIN_SID [ F2 01 [ F2 03 <D0 len pin> F3 ] F3 ]; sedutil always uses the D0 medium atom for the hash.
  const pin = Buffer.alloc(32, 7), p = setPinPayload(OPAL.C_PIN_SID, pin);
  assert.ok(hex(p).startsWith('F8A80000000B00000001A80000000600000017F0F201F0F203D020' + '07'.repeat(32) + 'F3F1F3F1'));
  assert.deepEqual([...uint64(2 ** 40)], [0x88, 0, 0, 0x01, 0, 0, 0, 0, 0]);
});

test('passwords hash like sedutil: PBKDF2-HMAC-SHA1, 20-byte serial salt padded with spaces, 75000 rounds, 32 bytes; empty stays empty', () => {
  const want = pbkdf2Sync('secret', Buffer.from('SER1'.padEnd(20, ' '), 'latin1'), 75000, 32, 'sha1');
  assert.ok(pinBytes('secret', { serial: 'SER1' }).equals(want));
  assert.equal(pinBytes('', { serial: 'SER1' }).length, 0);
  assert.equal(pinBytes('secret', { hash: 'none' }).toString(), 'secret');
  assert.throws(() => pinBytes('secret', {}), /serial needed/); assert.throws(() => pinBytes('x'.repeat(33), { serial: 'S' }), /32 bytes/);
});

// A simulated Opal TPer: sessions, authority checks, C_PIN, Locking SP life cycle, ranges and keys.
function fakeOpal({ msid = 'MSIDMSIDMSID', lifecycle = 0x08 } = {}) {
  const st = { pins: { [OPAL.SID]: Buffer.from(msid), [OPAL.Admin1]: null }, lifecycle, ranges: { [rangeUid(0)]: { 5: 0, 6: 0, 7: 0, 8: 0, 10: '0000080600000001' } }, keys: { '0000080600000001': 1 }, session: null, log: [] };
  let outbox = null;
  const result = (status, body = []) => Buffer.from([...body, TOKEN.EndOfData, TOKEN.StartList, status, 0, 0, TOKEN.EndList]);
  const reply = (payload) => { const b = Buffer.alloc(56 + payload.length); b.writeUInt32BE(24 + 12 + payload.length, 16); b.writeUInt32BE(12 + payload.length, 40); b.writeUInt32BE(payload.length, 52); payload.copy(b, 56); return b; };
  const uidOf = (t) => (t?.type === 'bytes' ? hex(t.value) : null);
  const handle = (p) => {
    const t = decodeTokens(p);
    if (t[0]?.value === TOKEN.EndOfSession) { st.session = null; return Buffer.from([TOKEN.EndOfSession]); }
    const inv = uidOf(t[1]), method = uidOf(t[2]); st.log.push(method);
    if (method === UID.StartSession) {
      const sp = uidOf(t[5]), ch = t.findIndex((x, k) => x.value === TOKEN.StartName && t[k + 1]?.value === 0 && t[k + 1]?.type === 'uint');
      const au = t.findIndex((x, k) => x.value === TOKEN.StartName && t[k + 1]?.value === 3 && t[k + 2]?.type === 'bytes');
      const authority = au >= 0 ? uidOf(t[au + 2]) : null, challenge = ch >= 0 ? t[ch + 2].value : null;
      if (sp === OPAL.LockingSP && st.lifecycle !== 0x09) return result(0x01);
      if (authority) { const pin = authority === OPAL.Admin1 ? st.pins[OPAL.Admin1] : st.pins[authority]; if (!pin || !challenge.equals(pin)) return result(0x01); }
      st.session = { sp, authority };
      return Buffer.concat([Buffer.from([TOKEN.Call, 0xa8]), Buffer.from(UID.SMUID, 'hex'), Buffer.from([0xa8]), Buffer.from(UID.SyncSession, 'hex'), Buffer.from([TOKEN.StartList, 0x81, 105, 0x01, TOKEN.EndList]), result(0)]);
    }
    if (!st.session) return result(0x01);
    const named = (col) => { const i = t.findIndex((x, k) => x.value === TOKEN.StartName && t[k + 1]?.type === 'uint' && t[k + 1].value === col && k > 6); return i >= 0 ? t[i + 2].value : undefined; };
    const getReply = (col, valBuf) => result(0, [TOKEN.StartList, TOKEN.StartList, TOKEN.StartName, col, ...valBuf, TOKEN.EndName, TOKEN.EndList, TOKEN.EndList]);
    if (method === OPAL.Get) {
      const col = t[t.findIndex((x, k) => x.value === TOKEN.StartName && t[k + 1]?.value === 3) + 2].value;
      if (inv === UID.C_PIN_MSID) return getReply(3, [0xa0 | msid.length, ...Buffer.from(msid)]);
      if (inv === OPAL.LockingSP && col === COL.LifeCycle) return st.session.authority === OPAL.SID ? getReply(6, [st.lifecycle]) : result(0x01);
      if (st.ranges[inv] && col === COL.ActiveKey) return st.session.authority === OPAL.Admin1 ? getReply(10, [0xa8, ...Buffer.from(st.ranges[inv][10], 'hex')]) : result(0x01);
      return result(0x0c);
    }
    if (method === OPAL.Set) {
      if (inv === OPAL.C_PIN_SID && st.session.authority === OPAL.SID) { st.pins[OPAL.SID] = named(3); return result(0); }
      if (inv === OPAL.C_PIN_Admin1 && st.session.authority === OPAL.Admin1) { st.pins[OPAL.Admin1] = named(3); return result(0); }
      if (st.ranges[inv] || /^000008020003/.test(inv)) { if (st.session.authority !== OPAL.Admin1) return result(0x01); const r = (st.ranges[inv] ||= { 5: 0, 6: 0, 7: 0, 8: 0, 10: '0000080600000002' }); for (const c of [5, 6, 7, 8]) { const v = named(c); if (v !== undefined) r[c] = v; } return result(0); }
      return result(0x01);
    }
    if (method === OPAL.Activate) { if (st.session.authority !== OPAL.SID || st.lifecycle !== 0x08) return result(0x01); st.lifecycle = 0x09; st.pins[OPAL.Admin1] = st.pins[OPAL.SID]; return result(0); }
    if (method === OPAL.GenKey) { if (st.session.authority !== OPAL.Admin1 || !st.keys[inv]) return result(0x01); st.keys[inv]++; return result(0); }
    return result(0x0c);
  };
  return { st, transport: { send: async (comId, buf) => { outbox = reply(handle(unframe(buf).payload)); }, recv: async () => outbox } };
}
const run = (d, action, passwords, extra = {}) => opalAction({ transport: d.transport, comId: 0x07fe, action, passwords, serial: 'SER1', sleep: async () => {}, ...extra });

test('full Opal sequence on a simulated drive: own, activate, enable locking, lock, unlock, new Admin1 password, GenKey', async () => {
  const d = fakeOpal();
  const own = await run(d, 'take-ownership', { new: 'sidpass' });
  assert.equal(own.ok, true); assert.ok(d.st.pins[OPAL.SID].equals(pinBytes('sidpass', { serial: 'SER1' })), 'SID PIN is the sedutil hash');
  await assert.rejects(run(d, 'activate', { sid: 'wrong' }), /StartSession refused: NOT_AUTHORIZED/);
  assert.match((await run(d, 'activate', { sid: 'sidpass' })).steps.join(' '), /Manufactured-Inactive.*activated/);
  await assert.rejects(run(d, 'activate', { sid: 'sidpass' }), /Locking SP is Manufactured, not Manufactured-Inactive; not activating/, 'never activates twice');
  await run(d, 'enable-locking', { admin1: 'sidpass' }); assert.deepEqual([d.st.ranges[rangeUid(0)][5], d.st.ranges[rangeUid(0)][6]], [1, 1]);
  await run(d, 'lock', { admin1: 'sidpass' }); assert.deepEqual([d.st.ranges[rangeUid(0)][7], d.st.ranges[rangeUid(0)][8]], [1, 1]);
  await run(d, 'readonly', { admin1: 'sidpass' }); assert.deepEqual([d.st.ranges[rangeUid(0)][7], d.st.ranges[rangeUid(0)][8]], [0, 1]);
  await run(d, 'unlock', { admin1: 'sidpass' }); assert.deepEqual([d.st.ranges[rangeUid(0)][7], d.st.ranges[rangeUid(0)][8]], [0, 0]);
  await run(d, 'set-admin1-password', { admin1: 'sidpass', new: 'adminpass' });
  await assert.rejects(run(d, 'lock', { admin1: 'sidpass' }), /NOT_AUTHORIZED/, 'the old Admin1 password stops working');
  const gk = await run(d, 'genkey', { admin1: 'adminpass' });
  assert.equal(d.st.keys['0000080600000001'], 2); assert.match(gk.steps.join(' '), /ActiveKey 0000080600000001.*new media key/);
  await run(d, 'lock', { admin1: 'adminpass' }, { range: 1 }); assert.deepEqual([d.st.ranges[rangeUid(1)][7], d.st.ranges[rangeUid(1)][8]], [1, 1]);
  assert.equal(d.st.session, null, 'every action closes its session');
});

test('refusals: unknown action, missing password, Locking SP not active; passwords never in the result', async () => {
  const d = fakeOpal();
  await assert.rejects(run(d, 'format', {}), /action:/);
  await assert.rejects(run(d, 'lock', {}), /password needed: admin1/);
  await assert.rejects(run(d, 'lock', { admin1: 'x' }), /StartSession refused/, 'no Locking SP session before activation');
  const r = await run(d, 'take-ownership', { new: 'topsecret' });
  assert.doesNotMatch(JSON.stringify(r), /topsecret/);
  assert.equal(ACTIONS.genkey.destructive, true); assert.match(ACTIONS.genkey.risk, /ERASES/);
});

test('tcg-manage CLI: preview lists steps and risk; passwords never on the command line; GenKey needs the word; blockers', async () => {
  const cli = await import('../../tools/tcg-manage.mjs');
  assert.throws(() => cli.parseArgs(['--serial', 'S', '--action', 'lock', '--admin1', 'pw']), /never taken from the command line/);
  assert.throws(() => cli.parseArgs(['--serial', 'S', '--action', 'format']), /--action/);
  const disc = { ssc: ['Opal SSC 2.0'], locking: { lockingSupported: true, mediaEncryption: true }, blockSid: { sidAuthenticationBlocked: false } };
  const { inspect, deps } = manageBed({ disc });
  const quiet = { out: () => {}, platform: 'linux' };
  const p = await cli.main(['--serial', 'SER1', '--action', 'lock'], { ...quiet, deps });
  assert.equal(p.dryRun, true); assert.equal(p.confirmWith, null, 'a lock destroys nothing'); assert.deepEqual(p.passwordsNeeded, ['admin1']); assert.match(p.risk, /fail until it is unlocked/);
  await assert.rejects(cli.main(['--serial', 'SER1', '--action', 'genkey', '--execute'], { ...quiet, deps }), /--confirm ERASE/);
  await assert.rejects(cli.main(['--serial', 'SER2', '--action', 'lock', '--execute'], { ...quiet, deps }), /not this drive/);
  const d = fakeOpal(); let asked = null;
  const r = await cli.main(['--serial', 'SER1', '--action', 'take-ownership', '--execute'], { ...quiet, deps: { ...deps, transport: () => d.transport, readPasswords: async (needs) => { asked = needs; return { new: 'pw1' }; } } });
  assert.deepEqual(asked, ['new']); assert.equal(r.ok, true); assert.ok(d.st.pins[OPAL.SID].equals(pinBytes('pw1', { serial: 'SER1 ' })), 'salt is the serial as the drive reports it');
  const pyrite = async () => ({ ...(await inspect()), tcg: { discovery: { ...disc, ssc: ['Pyrite SSC 1.0'], locking: { lockingSupported: true, mediaEncryption: false } } } });
  assert.match((await cli.main(['--serial', 'SER1', '--action', 'genkey'], { ...quiet, deps: { ...deps, inspect: pyrite } })).refused.join(' '), /no media encryption/);
  const mounted = async () => ({ ...(await inspect()), deviceEntry: { ...(await inspect()).deviceEntry, volumes: [{ path: '/dev/nvme0n1p1', mountpoints: ['/data'] }], topology: { holders: [] } } });
  assert.match((await cli.main(['--serial', 'SER1', '--action', 'lock'], { ...quiet, deps: { ...deps, inspect: mounted } })).refused.join(' '), /Unmount/);
  await assert.rejects(cli.main(['--serial', 'SER1', '--action', 'lock'], { out: () => {}, platform: 'win32', deps }), /Linux only/);
});

// A drive as tcg-manage reads it: what inspect() returns, the fresh listing and Identify read inside the hold, and the
// exclusive open. log keeps the order of holds, reads and TCG sends.
function manageBed({ disc = { ssc: ['Opal SSC 2.0'], locking: { lockingSupported: true, mediaEncryption: true }, blockSid: { sidAuthenticationBlocked: false } }, state = {}, entry = {}, identify = 'SER1', listed = null, busy = null } = {}) {
  const log = [];
  const deviceEntry = { path: '/dev/nvme0n1', serial: 'SER1', size: 4096000, kernelDeviceNumber: '259:0', system: false, volumes: [], topology: { holders: [] }, ...entry };
  const nvme = async (args) => {
    log.push(args[0]);
    if (args[0] === 'list-ns') return Buffer.from('[   0]:0x1\n');
    const b = Buffer.alloc(4096);
    if (args[0] === 'id-ctrl') { b.write(identify.padEnd(20), 4, 'latin1'); b.write('SSD'.padEnd(40), 24, 'latin1'); }
    else { b.writeBigUInt64LE(1000n, 0); b.writeBigUInt64LE(1000n, 8); b[130] = 12; }
    return b;
  };
  const inspect = async () => ({ device: deviceEntry.path, deviceEntry, controller: '/dev/nvme0', id: { model: 'SSD ', serial: 'SER1 ', cmic: 0, namespaces: 1, oacs: {} }, ns: { sizeBlocks: 1000 }, comId: 0x07fe,
    tcg: { state: 'not-enabled', discovery: disc }, identity: { result: 'match' }, peers: [deviceEntry], activeNamespaces: [1], allocatedNamespaces: null, exclusive: { exclusive: true }, nvme, ...state });
  const openFile = async (p) => { if (busy === p) throw Object.assign(new Error('busy'), { code: 'EBUSY' }); log.push('open'); return { close: async () => { log.push('close'); } }; };
  return { log, inspect, deps: { inspect, root: true, openFile, link: async () => '../../nvme0', discover: async () => listed ?? [deviceEntry] } };
}

test('tcg-manage: every action that changes the drive refuses a drive the system may use, before any password', async () => {
  const cli = await import('../../tools/tcg-manage.mjs');
  const second = { path: '/dev/nvme0n2', serial: 'SER1', size: 4096000, system: true, volumes: [], topology: { holders: [] } };
  const cases = [
    [{ state: { exclusive: { exclusive: false, reason: 'busy' } } }, /No exclusive open .*busy/],
    [{ state: { exclusive: { exclusive: null, reason: 'needs root' } } }, /No exclusive open/],
    [{ entry: { system: true } }, /is the system or boot disk/],
    [{ entry: { systemUse: { system: [], doubts: ['ZFS pool member signature and the pool rpool is imported'] } } }, /pool rpool is imported/],
    [{ state: { activeNamespaces: [1, 2] } }, /would erase the unlisted ones/],
    [{ state: { activeNamespaces: [1, 2], peers: [second, second] } }, /nvme0n2 on the same controller is the system/],
  ];
  for (const action of Object.keys(ACTIONS)) {
    for (const [over, why] of cases) {
      const b = manageBed(over);
      const r = await cli.main(['--serial', 'SER1', '--action', action, '--execute', '--confirm', 'ERASE'], { platform: 'linux', out: () => {}, deps: { ...b.deps, readPasswords: async () => assert.fail('asked'), transport: () => assert.fail('sent') } });
      assert.equal(r.sent, false, action); assert.match(r.refused.join(' '), why, action);
    }
  }
});

test('tcg-manage holds every namespace while the action runs and reads the drive again after the password', async () => {
  const cli = await import('../../tools/tcg-manage.mjs');
  const go = async (over, ask = () => {}) => {
    const b = manageBed(over), d = fakeOpal();
    const transport = () => ({ send: async (...a) => { b.log.push('tcg'); return d.transport.send(...a); }, recv: d.transport.recv });
    const r = await cli.main(['--serial', 'SER1', '--action', 'take-ownership', '--execute'], { platform: 'linux', out: () => {}, deps: { ...b.deps, transport, readPasswords: async () => { b.log.push('password'); ask(); return { new: 'pw1' }; } } });
    return { r, log: b.log };
  };
  const good = await go({});
  assert.equal(good.r.ok, true);
  assert.deepEqual(good.log.slice(0, 4), ['password', 'open', 'id-ctrl', 'id-ns']);
  assert.ok(good.log.indexOf('tcg') > 3 && good.log.at(-1) === 'close', good.log.join());
  for (const [over, why] of [
    [{ identify: 'OTHER' }, /serial OTHER/],
    [{ listed: [] }, /no longer listed/],
    [{ busy: '/dev/nvme0n1' }, /exclusive open of \/dev\/nvme0n1 failed: busy/],
  ]) {
    const { r, log } = await go(over);
    assert.equal(r.sent, false); assert.match(r.refused.join(' '), why);
    assert.ok(!log.includes('tcg'), log.join());
  }
});

test('tcg-manage prints the drive\'s notice before GenKey asks for its confirmation', async () => {
  const cli = await import('../../tools/tcg-manage.mjs');
  const b = manageBed({ entry: { systemNotice: { title: 'This drive appears to hold a Linux installation.', found: ['/dev/nvme0n1p2: Linux root partition'] } } }), notes = [];
  await assert.rejects(cli.main(['--serial', 'SER1', '--action', 'genkey', '--execute'], { platform: 'linux', out: () => {}, note: (t) => notes.push(t), deps: b.deps }), /--confirm ERASE/);
  assert.match(notes.join('\n'), /serial SER1[\s\S]*Linux installation[\s\S]*Linux root partition/);
});
