import test from 'node:test';
import assert from 'node:assert/strict';
import { planErase } from '../../src/erase/erase-plan.js';

const opal = { state: 'enabled-unlocked', discovery: { ssc: ['Opal SSC 2.0'], locking: { lockingSupported: true, lockingEnabled: true, locked: false }, blockSid: { sidValueEqualsMsid: true, sidAuthenticationBlocked: false }, features: [{ code: '0x0203', decoded: { baseComId: 0x07fe } }] } };
const id = (over = {}) => ({ model: 'SED ', serial: 'S1 ', namespaces: 1, cmic: 0, oacs: { securitySendReceive: true, formatNvm: true, namespaceManagement: false }, sanicap: { cryptoErase: true, blockErase: true, overwrite: false }, fna: { cryptoEraseSupported: false }, ...over });
const dev = (platform) => ({ path: platform === 'win32' ? '\\\\.\\PhysicalDrive3' : '/dev/nvme0n1', bus: 'NVMe', model: 'SED', serial: 'S1', size: 1e12, system: false, boot: false, volumes: [] });
const row = (plan, m) => plan.methods.find((x) => x.method === m);

test('NN is reported as the most namespaces the controller supports, not a count', () => {
  const plan = planErase({ platform: 'linux', device: dev('linux'), identifyController: id({ namespaces: 4 }), tcg: opal });
  const w = row(plan, 'sanitize-block').warnings.join(' | ');
  assert.match(w, /Controller supports up to 4 namespaces \(NN\); Sanitize and TCG Revert erase every namespace that exists on the drive\./);
  assert.doesNotMatch(w, /Controller reports 4 namespaces/);
});

test('TCG support "not known": unread Locking state or Pyrite active mechanism -> deviceSupport null with supportUnknown, never a blocker; disabled Locking -> blocker', () => {
  const pyrite = (dataRemoval) => ({ ...opal, discovery: { ...opal.discovery, ssc: ['Pyrite SSC 2.0'], dataRemoval } });
  const cases = [
    [{ ...opal, discovery: { ...opal.discovery, locking: undefined } }, 'Locking SP state not known'],
    [{ ...opal, discovery: { ...opal.discovery, locking: { lockingSupported: true } } }, 'Locking SP state not known'],
    [pyrite({ mechanisms: { blockErase: true } }), 'Pyrite active data removal mechanism not known'],
    [pyrite({ activeMechanism: 7, mechanisms: { blockErase: true } }), 'Pyrite active data removal mechanism not known'],
  ];
  for (const platform of ['win32', 'linux']) for (const [tcg, why] of cases) for (const m of ['tcg-revert-msid', 'tcg-psid-revert']) {
    const r = row(planErase({ platform, osBuild: 26100, device: dev(platform), identifyController: id(), tcg }), m);
    assert.equal(r.deviceSupport, null, `${platform} ${m} ${why}`); assert.equal(r.supportUnknown, why); assert.equal(r.available, false);
    assert.ok(!r.blockers.some((b) => b.includes(why)), 'the reason is not a blocker');
  }
  const off = row(planErase({ platform: 'win32', osBuild: 26100, device: dev('win32'), identifyController: id(), tcg: { ...opal, discovery: { ...opal.discovery, locking: { lockingEnabled: false } } } }), 'tcg-psid-revert');
  assert.equal(off.deviceSupport, false); assert.ok(off.blockers.some((b) => /Locking is not enabled/.test(b))); assert.equal(off.supportUnknown, undefined);
  const pyr = row(planErase({ platform: 'linux', device: dev('linux'), identifyController: id(), tcg: pyrite({ activeMechanism: 1, mechanisms: { blockErase: true } }) }), 'tcg-revert-msid');
  assert.equal(pyr.deviceSupport, true); assert.equal(pyr.available, true);
});

test('route labels name what a route does before any run, never a result (no verified, erased, certified, Purge)', () => {
  for (const platform of ['win32', 'linux']) {
    const plan = planErase({ platform, osBuild: 26100, device: dev(platform), identifyController: id(), tcg: opal });
    for (const r of plan.methods) assert.doesNotMatch(r.label, /verified|erased|certified|purge|sanitized/i, `${platform} ${r.method}: ${r.label}`);
    assert.equal(row(plan, 'overwrite').label, 'Overwrite every block once, then read back (any drive)');
  }
  // The TCG rows' intended level is only offered when Locking is enabled; without it the row is unsupported.
  const off = planErase({ platform: 'linux', device: dev('linux'), identifyController: id(), tcg: { ...opal, discovery: { ...opal.discovery, locking: { lockingEnabled: false } } } });
  for (const m of ['tcg-revert-msid', 'tcg-psid-revert']) { assert.equal(row(off, m).deviceSupport, false, m); assert.equal(row(off, m).available, false, m); }
  // No intended Purge level on a TCG row unless Locking is enabled (support true); unknown is not enough.
  const unknown = planErase({ platform: 'linux', device: dev('linux'), identifyController: id(), tcg: { ...opal, discovery: { ...opal.discovery, locking: undefined } } });
  for (const p of [off, unknown]) for (const m of ['tcg-revert-msid', 'tcg-psid-revert']) assert.equal(row(p, m).assurance, null, m);
  const on = planErase({ platform: 'linux', device: dev('linux'), identifyController: id(), tcg: opal });
  for (const m of ['tcg-revert-msid', 'tcg-psid-revert']) assert.equal(row(on, m).assurance, 'purge', m);
  assert.equal(row(off, 'overwrite').assurance, 'clear', 'other rows keep their level');
});

test('Linux TCG and overwrite rows carry the hardware notice once', () => {
  const plan = planErase({ platform: 'linux', device: dev('linux'), identifyController: id(), tcg: opal });
  for (const m of ['tcg-revert-msid', 'tcg-psid-revert', 'overwrite']) {
    assert.equal(row(plan, m).warnings.filter((w) => /Experimental: not yet proven on a real drive/.test(w)).length, 1, m);
  }
  assert.match(row(plan, 'tcg-revert-msid').warnings.join(' '), /exclusive open on every namespace/);
});

test('Windows TCG Revert is blocked when the controller supports more than one namespace', () => {
  const multi = planErase({ platform: 'win32', osBuild: 26100, device: dev('win32'), identifyController: id({ namespaces: 2 }), tcg: opal });
  for (const m of ['tcg-revert-msid', 'tcg-psid-revert']) {
    assert.ok(row(multi, m).blockers.some((b) => /TCG Revert erases every namespace; only this disk would be offline/.test(b)), m);
    assert.equal(row(multi, m).available, false);
  }
  const single = planErase({ platform: 'win32', osBuild: 26100, device: dev('win32'), identifyController: id(), tcg: opal });
  assert.ok(!row(single, 'tcg-revert-msid').blockers.some((b) => /every namespace/.test(b)));
  assert.equal(row(single, 'tcg-revert-msid').available, true);
  // Linux checks the namespace lists itself before the Revert (erase-exec.js controllerScopeBlockers).
  const lin = planErase({ platform: 'linux', device: dev('linux'), identifyController: id({ namespaces: 2 }), tcg: opal });
  assert.ok(!row(lin, 'tcg-revert-msid').blockers.some((b) => /only this disk would be offline/.test(b)));
});

test('verification text: Global Data Erased that does not set after a completed sanitize is a warning, not a requirement', () => {
  const v = planErase({ platform: 'win32', osBuild: 26100, device: dev('win32'), identifyController: id() }).verification;
  assert.doesNotMatch(v, /require Global Data Erased/);
  assert.match(v, /Global Data Erased/); assert.match(v, /does not set it.*warning/);
});

test('Linux TCG rows: a busy namespace from the exclusive-open probe and an old or unreadable nvme-cli are blockers', () => {
  const tcgRows = (p) => p.methods.filter((m) => m.method.startsWith('tcg-'));
  const base = { platform: 'linux', device: dev('linux'), identifyController: id(), tcg: opal, linuxControllerPath: '/dev/nvme0' };
  const busy = planErase({ ...base, exclusive: { exclusive: false, reason: '/dev/nvme0n1: busy' } });
  for (const m of tcgRows(busy)) { assert.equal(m.available, false, m.method); assert.match(m.blockers.join(' '), /Exclusive open refused: \/dev\/nvme0n1: busy/); }
  for (const nvmeCli of [{ version: 'nvme version 1.16', major: 1 }, { version: null, major: null, error: 'not found' }]) {
    const p = planErase({ ...base, exclusive: { exclusive: true }, nvmeCli });
    for (const m of tcgRows(p)) { assert.equal(m.available, false, `${m.method} ${JSON.stringify(nvmeCli)}`); assert.match(m.blockers.join(' '), /nvme-cli/); }
  }
  // Not provided (the server's plan has no version read): a warning only, so the UI plan is unchanged.
  const noCli = planErase({ ...base, exclusive: { exclusive: true } });
  for (const m of tcgRows(noCli)) { assert.equal(m.available, true, m.method); assert.ok(m.warnings.some((w) => /nvme-cli version not checked/.test(w))); }
  assert.equal(tcgRows(planErase({ ...base, exclusive: { exclusive: true }, nvmeCli: { version: 'nvme version 2.16', major: 2 } })).every((m) => m.available), true);
});

// Device Self-test (NVMe Base 2.4, section 5.2.13.1.7, Figure 218): a running self-test blocks every erase; a drive that
// reports Device Self-test (OACS bit 4) whose log cannot be read is unknown, not "no test running", so it blocks too.
test('self-test: a running test blocks every method and is named in selfTestRunning; an unread log refuses too', () => {
  const ctl = id({ oacs: { securitySendReceive: true, formatNvm: true, deviceSelfTest: true } });
  const running = planErase({ platform: 'linux', device: dev('linux'), identifyController: ctl, selfTestLog: { current: 'short', currentPercent: 40, results: [] } });
  assert.ok(running.methods.every((m) => m.blockers.some((b) => /short self-test is running \(40%\)/.test(b))), 'every method blocked');
  assert.deepEqual(running.selfTestRunning, { current: 'short', currentPercent: 40 });
  const unread = planErase({ platform: 'linux', device: dev('linux'), identifyController: ctl, selfTestLog: null });
  assert.ok(unread.methods.every((m) => m.blockers.some((b) => /self-test log was not read/.test(b))), 'unread refuses every method');
  assert.equal(unread.selfTestRunning, null);
  const none = planErase({ platform: 'linux', device: dev('linux'), identifyController: ctl, selfTestLog: { current: 'none', currentPercent: 0, results: [] } });
  assert.ok(none.methods.every((m) => !m.blockers.some((b) => /self-test/.test(b))), 'no test running: nothing added');
  assert.equal(none.selfTestRunning, null);
  const noSupport = planErase({ platform: 'linux', device: dev('linux'), identifyController: id({ oacs: { securitySendReceive: true, formatNvm: true, deviceSelfTest: false } }), selfTestLog: null });
  assert.ok(noSupport.methods.every((m) => !m.blockers.some((b) => /self-test/.test(b))), 'a drive without Device Self-test is not blocked by it');
});

test('Windows: a dynamic disk is blocked in the plan, by the partition types in the listing', () => {
  const why = /dynamic disk: part of a volume that can span other disks/;
  const plan = (type) => planErase({ platform: 'win32', osBuild: 26100, device: { ...dev('win32'), volumes: [{ path: null, type, mountpoints: [] }] }, identifyController: id() });
  for (const type of ['LDM', 'LDM Metadata', 'LDM Data']) assert.ok(plan(type).methods.every((m) => m.blockers.some((b) => why.test(b))), type);
  assert.ok(plan('Basic').methods.every((m) => !m.blockers.some((b) => why.test(b))));
});
