import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeLevel0, decodeSupportedProtocols, assessTcg, stripNvmeCliBanner, securityProtocolInCdb, windowsTcgScript, queryTcg } from '../../src/tcg/tcg.js';
import { planErase } from '../../src/erase/erase-plan.js';
import { frame, unframe, decodeTokens, uint, UID } from '../../src/tcg/tcg-session.js';

// Level 0 Discovery read from a consumer NVMe SSD.
const SB2742 = Buffer.from([
  '00000094', '00000001', '00'.repeat(40),                                  // header: length 0x94, version 1
  '0001100c', '51' + '00'.repeat(11),                                       // TPer
  '0002200c', '41' + '00'.repeat(11),                                       // Locking
  '03031010', '07fe0001' + '00'.repeat(12),                                 // Pyrite SSC 2.0
  '0402100c', '0201' + '00'.repeat(10),                                     // Block SID Authentication
  '04041020', '00000a0000000014000000030000' + '00'.repeat(18),            // Data Removal Mechanism
].join(''), 'hex');
const BANNER = Buffer.from('NVME Security Receive Command Success\n', 'latin1');
const LOCKING_FLAGS = 48 + 16 + 4, TPER_LEN = 48 + 3;

test('decodes Level 0 Discovery from the SB-2742: Pyrite 2.0, locking supported but not enabled', () => {
  assert.equal(SB2742.length, 4 + 0x94);
  assert.equal(SB2742.length, 152);
  const d = decodeLevel0(stripNvmeCliBanner(Buffer.concat([BANNER, SB2742, Buffer.alloc(2048 - SB2742.length)]), 2048));
  assert.equal(d.length, 0x94); assert.equal(d.version, 1);
  assert.deepEqual(d.features.map(f => f.code), ['0x0001', '0x0002', '0x0303', '0x0402', '0x0404']);
  assert.deepEqual(d.ssc, ['Pyrite SSC 2.0']);
  assert.equal(d.locking.lockingSupported, true); assert.equal(d.locking.lockingEnabled, false); assert.equal(d.locking.locked, false);
  assert.equal(d.locking.mbrShadowingNotSupported, true);
  assert.equal(d.features[2].decoded.baseComId, 0x07fe);
  assert.deepEqual(d.blockSid, { sidValueEqualsMsid: true, sidAuthenticationBlocked: true, freezeLockSupported: false, freezeLocked: false, blockClearedOnHardwareReset: true });
  assert.ok(d.features[4].rawHex.startsWith('00000a00'));
  assert.deepEqual(d.dataRemoval, { removalInProgress: false, mechanisms: { overwrite: false, blockErase: true, cryptoErase: false, unmap: true, resetWritePointers: false, vendorSpecific: false }, activeMechanism: null, supportsDataRemoval: true, estimateSeconds: { blockErase: 40, unmap: 6 } });
  assert.equal(assessTcg({ securityCommands: true, protocols: [0, 1, 2], discovery: d }).state, 'not-enabled');
});

test('banner handling keeps the trailing data bytes whatever the banner says', () => {
  const data = Buffer.from('000000000000000300010200', 'hex');
  assert.deepEqual(stripNvmeCliBanner(Buffer.concat([Buffer.from('Some other nvme-cli text\n'), data]), data.length), data);
  assert.deepEqual(stripNvmeCliBanner(data, data.length), data);
});

test('Opal 2.0 descriptor: ComIDs, authorities and fixed SID PIN properties (Opal SSC 2.02 3.1.1.5)', () => {
  const opal = Buffer.from(['00000050', '00000001', '00'.repeat(40), '0002100c', '0f' + '00'.repeat(11),
    '02032010', '1000' + '0002' + '01' + '0004' + '0008' + '00' + 'ff' + '00'.repeat(5)].join(''), 'hex');
  const d = decodeLevel0(opal);
  assert.deepEqual(d.ssc, ['Opal SSC 2.0']);
  assert.deepEqual(d.features[1].decoded, { baseComId: 0x1000, numComIds: 2, rangeCrossing: true, lockingAdminAuthorities: 4, lockingUserAuthorities: 8, factorySidPin: 'equals MSID', sidPinAfterRevert: 'vendor-specific (may differ from MSID)' });
  assert.equal(d.locking.mediaEncryption, true);
  assert.equal(assessTcg({ securityCommands: true, protocols: [0, 1], discovery: d }).state, 'locked');
});

test('protocol list, truncation and fail-closed states', () => {
  assert.deepEqual(decodeSupportedProtocols(Buffer.from('000000000000000300010200', 'hex')), [0, 1, 2]);
  assert.equal(decodeSupportedProtocols(Buffer.from('0000000000000009', 'hex')), null);
  assert.match(decodeLevel0(Buffer.alloc(10)).error, /shorter/);
  const padded = Buffer.concat([SB2742, Buffer.alloc(16)]); padded.writeUInt32BE(0x94 + 16, 0);
  assert.equal(decodeLevel0(padded).features.length, 5); // zero padding is not a feature
  const bad = Buffer.from(SB2742); bad[TPER_LEN] = 0xff;
  assert.match(decodeLevel0(bad).features[0].error, /past the end/);
  assert.equal(assessTcg({ securityCommands: false }).state, 'no-security-commands');
  assert.equal(assessTcg({ securityCommands: true, error: 'needs root' }).state, 'unknown');
  assert.equal(assessTcg({ securityCommands: true }).state, 'unknown');
  assert.equal(assessTcg({ securityCommands: true, protocols: [0] }).state, 'no-tcg');
  assert.equal(assessTcg({ securityCommands: true, protocols: [0, 1], discovery: { error: 'x' } }).state, 'unknown');
  const locked = Buffer.from(SB2742); locked[LOCKING_FLAGS] = 0x07; // supported, enabled, locked
  assert.equal(assessTcg({ securityCommands: true, protocols: [0, 1], discovery: decodeLevel0(locked) }).state, 'locked');
  const opal = Buffer.from(SB2742); opal[LOCKING_FLAGS] = 0x1b; // enabled, encryption, MBR enabled, MBR not done
  const a = assessTcg({ securityCommands: true, protocols: [0, 1], discovery: decodeLevel0(opal) });
  assert.equal(a.state, 'enabled-unlocked'); assert.match(a.summary, /shadow MBR active/);
});

test('CDB and Windows script are fixed and validated', () => {
  assert.equal(securityProtocolInCdb(1, 1, 2048).toString('hex'), 'a20100010000000008000000');
  assert.throws(() => securityProtocolInCdb(0xef, 0, 512), RangeError); // only protocols 00h and 01h are read
  const s = windowsTcgScript(2);
  assert.match(s, /0x4D004/); assert.match(s, /Marshal\.SizeOf\(typeof\(SPT\)\)/); assert.doesNotMatch(s, /PROTOCOL_OUT|0xB5/i);
  assert.throws(() => windowsTcgScript('2;x'), RangeError);
});

test('queryTcg sends nothing without OACS security, reads protocol 1 only when listed, maps permission errors', async () => {
  const calls = [];
  const lin = { platform: 'linux', identifyController: { oacs: { securitySendReceive: true } }, controller: '/dev/nvme0' };
  const none = await queryTcg({ path: '/dev/nvme0n1' }, { ...lin, identifyController: { oacs: { securitySendReceive: false } }, execute: async (...a) => { calls.push(a); } });
  assert.equal(none.state, 'no-security-commands'); assert.equal(calls.length, 0);
  const onlyZero = async (exe, args) => { calls.push(args); return { stdout: Buffer.concat([BANNER, Buffer.from('000000000000000200000000', 'hex'), Buffer.alloc(500)]) }; };
  const r = await queryTcg({ path: '/dev/nvme0n1' }, { ...lin, execute: onlyZero });
  assert.equal(r.state, 'no-tcg'); assert.equal(calls.length, 1); assert.equal(calls[0][0], 'security-recv');
  calls.length = 0;
  const full = async (exe, args) => { calls.push(args); return { stdout: Buffer.concat([BANNER, args.includes('--secp=0') ? Buffer.concat([Buffer.from('000000000000000300010200', 'hex'), Buffer.alloc(500)]) : Buffer.concat([SB2742, Buffer.alloc(2048 - SB2742.length)])]) }; };
  const ok = await queryTcg({ path: '/dev/nvme0n1' }, { ...lin, execute: full });
  assert.equal(ok.state, 'not-enabled'); assert.equal(calls.length, 2); assert.ok(calls[1].includes('--secp=1'));
  const denied = await queryTcg({ path: '/dev/nvme0n1' }, { ...lin, execute: async () => { const e = new Error('x'); e.stderr = 'open: Permission denied'; throw e; } });
  assert.equal(denied.state, 'unknown'); assert.match(denied.summary, /needs root/);
  const win = await queryTcg({ path: '\\\\.\\PhysicalDrive1' }, { platform: 'win32', identifyController: { oacs: { securitySendReceive: true } }, execute: async () => ({ stdout: JSON.stringify({ error: 'Access is denied' }) }) });
  assert.equal(win.state, 'unknown'); assert.match(win.summary, /administrator/);
});

test('enabled Pyrite query reads its active mechanism using an injected session on each platform', async () => {
  const discovery = Buffer.from(SB2742); discovery[LOCKING_FLAGS] = 0x03;
  const protocol = Buffer.alloc(512); protocol.writeUInt16BE(1, 6); protocol[8] = 1;
  const replies = [Buffer.from('F8A800000000000000FFA8000000000000FF03F0816901F1F9F0000000F1', 'hex'), Buffer.from('F0F0F20101F3F1F1F9F0000000F1', 'hex'), Buffer.from('FA', 'hex')];
  for (const platform of ['win32', 'linux']) {
    let calls = 0; const sent = [];
    const execute = async (_exe, args) => ({ stdout: platform === 'win32'
      ? JSON.stringify({ protocols: protocol.toString('base64'), discovery: discovery.toString('base64') })
      : args.includes('--secp=0') ? protocol : Buffer.concat([discovery, Buffer.alloc(2048 - discovery.length)]) });
    const activeTransport = async () => ({ send: async (_id, packet) => { sent.push(decodeTokens(unframe(packet).payload)); }, recv: async (id) => frame(replies[calls++], { comId: id }) });
    const r = await queryTcg({ path: platform === 'win32' ? '\\\\.\\PhysicalDrive3' : '/dev/nvme0n1' }, { platform, controller: '/dev/nvme0', identifyController: { oacs: { securitySendReceive: true } }, execute, activeTransport });
    assert.equal(r.discovery.dataRemoval.activeMechanism, 1); assert.equal(sent.length, 3);
    assert.equal(sent[1][1].value.toString('hex').toUpperCase(), UID.DataRemovalMechanism);
  }
});

test('erase plan: locked TCG blocks every method; unknown and enabled warn', () => {
  const id = { oacs: { securitySendReceive: true, formatNvm: true }, sanicap: { cryptoErase: false, blockErase: true, overwrite: false }, fna: { cryptoEraseSupported: false }, namespaces: 1 };
  const device = { id: 'd', path: '/dev/nvme1n1', bus: 'NVMe', system: false, boot: false, volumes: [] };
  const base = { platform: 'linux', device, identifyController: id, identity: { result: 'match' }, linuxControllerPath: '/dev/nvme1' };
  const locked = planErase({ ...base, tcg: { state: 'locked' } });
  assert.ok(locked.methods.every(m => !m.available && m.blockers.some(b => /TCG locking: a range is locked/.test(b))));
  assert.equal(planErase({ ...base, tcg: { state: 'not-enabled' } }).recommended, 'sanitize-block');
  const block = m => m.methods.find(x => x.method === 'sanitize-block');
  assert.ok(block(planErase({ ...base, tcg: null })).warnings.some(w => /locking state unknown/.test(w)));
  assert.ok(block(planErase({ ...base, tcg: { state: 'enabled-unlocked' } })).warnings.some(w => /locking is enabled/.test(w)));
});

test('Pyrite 2.0 Data Removal Mechanism feature (0404h) decodes mechanisms and time estimates', () => {
  const body = Buffer.alloc(32);
  body[1] = 0;            // not removing now
  body[2] = 0b001010;     // block erase + unmap
  body[3] = 0b000010;     // bit 1 time in minutes
  body.writeUInt16BE(30, 4 + 1 * 2); // block erase: 30 x 2 minutes
  body.writeUInt16BE(5, 4 + 3 * 2);  // unmap: 5 x 2 seconds
  const desc = Buffer.concat([Buffer.from([0x04, 0x04, 0x10, 32]), body]);
  const head = Buffer.alloc(48); head.writeUInt32BE(44 + desc.length, 0);
  const d = decodeLevel0(Buffer.concat([head, desc]));
  assert.equal(d.features[0].name, 'Data Removal Mechanism');
  assert.deepEqual(d.dataRemoval.mechanisms, { overwrite: false, blockErase: true, cryptoErase: false, unmap: true, resetWritePointers: false, vendorSpecific: false });
  assert.equal(d.dataRemoval.supportsDataRemoval, true);
  assert.deepEqual(d.dataRemoval.estimateSeconds, { blockErase: 3600, unmap: 10 });
  const unmapOnly = Buffer.from(desc); unmapOnly[4 + 2] = 0b001000;
  assert.equal(decodeLevel0(Buffer.concat([head, unmapOnly])).dataRemoval.supportsDataRemoval, false);
});
