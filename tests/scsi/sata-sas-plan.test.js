import test from 'node:test';
import assert from 'node:assert/strict';
import { planErase, strongestRoute } from '../../src/erase/erase-plan.js';
import { decodeAtaErase, ataSecurityState } from '../../src/ata/ata.js';
import { claimFromResult, routeOf } from '../../src/erase/assurance.js';

const disk = (over = {}) => ({ id: 'd', path: '\\\\.\\PhysicalDrive9999', model: 'M', serial: 'S1', size: 1e12, bus: 'SATA', system: false, boot: false, readOnly: false, volumes: [], ...over });
// Word 59: sanitize supported, crypto, overwrite, block. Word 128: security bits.
const ata = (security = 0b100001, sanitize = 0xf000) => { const w = new Uint16Array(256); w[59] = sanitize; w[128] = security; w[89] = 3; w[90] = 4; return decodeAtaErase(w); };
const plan = (o = {}) => planErase({ platform: 'win32', osBuild: 26300, device: disk(o.device), ataErase: ata(), ...o, ...(o.device ? { device: disk(o.device) } : {}) });
const row = (p, id) => p.methods.find((m) => m.method === id);
const SATA = ['ata-sanitize-crypto', 'ata-sanitize-block', 'ata-security-erase-enhanced', 'ata-security-erase', 'ata-sanitize-overwrite'];
const SAS = ['scsi-sanitize-crypto', 'scsi-sanitize-block', 'scsi-sanitize-overwrite'];

test('every SATA route is selectable on both systems when the drive reports support, labelled', () => {
  for (const platform of ['win32', 'linux']) {
    const p = plan({ platform, device: { path: platform === 'linux' ? '/dev/sdz' : '\\\\.\\PhysicalDrive9999' } });
    for (const id of SATA) {
      const m = row(p, id);
      assert.equal(m.available, true, `${platform} ${id}: ${m.blockers.join()}`);
      assert.equal(m.experimental, 'Experimental: not yet proven on a real SATA drive');
      assert.ok(m.warnings.includes(m.experimental));
      assert.doesNotMatch(JSON.stringify(m), /No executor yet|Never run on hardware yet|Identify Controller/);
    }
    assert.equal(p.ataSecurity.state, 'ready');
  }
});

test('the security state decides the Security Erase rows and names what to do next', () => {
  const cases = [
    [0b001001, 'frozen', ['read-again']], // on Windows; Linux also names the unfreeze steps
    [0b000111, 'locked', ['unlock-disable', 'erase-again']],
    [0b010111, 'locked', ['power-cycle', 'read-again']],
    [0b000011, 'password-set', ['unlock-disable', 'erase-again']],
    [0b001011, 'password-frozen', ['power-cycle', 'read-again']],
    [0b010001, 'count-expired', ['power-cycle', 'read-again']],
  ];
  for (const [bits, state, actions] of cases) {
    const p = plan({ ataErase: ata(bits | 0b100000) });
    assert.deepEqual([p.ataSecurity.state, p.ataSecurity.actions], [state, actions]);
    for (const id of ['ata-security-erase', 'ata-security-erase-enhanced']) {
      assert.equal(row(p, id).available, false);
      assert.ok(row(p, id).blockers.includes(p.ataSecurity.text));
    }
  }
  assert.deepEqual(plan({ platform: 'linux', ataErase: ata(0b101001) }).ataSecurity.actions, ['unfreeze', 'read-again']);
  assert.equal(ataSecurityState(null), null);
  assert.equal(ataSecurityState(ata(0)), null);
});

// Word 217 = 1: a solid-state drive, so the planner can give each route its class.
const ssd = (security = 0b100001) => { const w = new Uint16Array(256); w[59] = 0xf000; w[128] = security; w[89] = 3; w[90] = 4; w[217] = 1; return decodeAtaErase(w); };
const checked = { checked: true, sectors: 0, reason: null };

test('the strongest route the system can run is recommended, experimental or not', () => {
  assert.equal(plan({ platform: 'linux', ataErase: ssd(), hiddenArea: checked }).recommended, 'ata-sanitize-crypto');
  // Windows is expected to refuse the crypto scramble, so the block erase comes first.
  assert.equal(plan({ ataErase: ssd(), hiddenArea: checked }).recommended, 'ata-sanitize-block');
  const sas = plan({ platform: 'linux', device: { bus: 'SAS', path: '/dev/sdz' }, ataErase: null, scsiErase: { support: { 'scsi-sanitize-crypto': 'yes', 'scsi-sanitize-block': 'yes' }, media: 'ssd' } });
  assert.equal(sas.recommended, 'scsi-sanitize-crypto');
  // Support not reported: the drive is not said to offer it.
  assert.equal(plan({ platform: 'linux', device: { bus: 'SAS', path: '/dev/sdz' }, ataErase: null, scsiErase: null }).recommended, 'overwrite');
});

test('a TCG Revert ranks above a one-pass overwrite even where its row states no class', () => {
  const route = (method, assurance) => ({ method, assurance, available: true, deviceSupport: true, hardwareTested: false });
  assert.equal(strongestRoute([route('overwrite', 'clear'), route('tcg-revert-msid', null)], 'linux'), 'tcg-revert-msid');
});

test('a hidden area that was not checked withholds the class badge and does not change which route is strongest', () => {
  const hdd = () => { const w = new Uint16Array(256); w[59] = 0xf000; w[128] = 0b100001; w[89] = 3; w[90] = 4; w[217] = 7200; return decodeAtaErase(w); };
  const hidden = { checked: false, sectors: null, reason: 'not read' };
  for (const platform of ['win32', 'linux']) {
    const p = plan({ platform, ataErase: hdd(), hiddenArea: hidden });
    assert.match(p.recommended, /^ata-sanitize-/, `${platform} ${p.recommended}`);
    assert.equal(row(p, p.recommended).assurance, null);
  }
});

test('on Windows a route expected to be refused is not recommended ahead of one expected to run', () => {
  const w = new Uint16Array(256); w[128] = 0b100001; w[89] = 3; w[90] = 4; w[217] = 1; // Security Erase only
  const only = { ataErase: decodeAtaErase(w), hiddenArea: checked };
  assert.equal(plan(only).recommended, 'overwrite');
  assert.equal(plan({ platform: 'linux', ...only }).recommended, 'ata-security-erase-enhanced');
});

test('a drive with a password: sanitize is blocked with the way out, except after a failed sanitize', () => {
  const ids = ['ata-sanitize-crypto', 'ata-sanitize-block', 'ata-sanitize-overwrite'];
  for (const platform of ['win32', 'linux']) {
    const locked = plan({ platform, ataErase: ata(0b000111), ataSanitizeFailed: true });
    for (const id of [...ids, 'overwrite']) {
      assert.equal(row(locked, id).available, false, `${platform} ${id}`);
      assert.match(row(locked, id).blockers.join(' '), /[Uu]nlock it in the Recovery panel first/);
    }
    const set = plan({ platform, ataErase: ata(0b000011) });
    for (const id of ids) { assert.equal(row(set, id).available, false); assert.match(row(set, id).blockers.join(' '), /in the Recovery panel first/); }
    assert.equal(row(set, 'overwrite').available, true, 'an unlocked drive takes writes');
    const failed = plan({ platform, ataErase: ata(0b000011), ataSanitizeFailed: true });
    for (const id of ids) assert.equal(row(failed, id).available, true, `${platform} ${id}`);
    assert.match(row(failed, 'ata-sanitize-block').warnings.join(' '), /last sanitize of this drive failed/);
    // The record may be old, so it blocks nothing: it warns where the drive would refuse.
    const healthy = plan({ platform, ataErase: ata(), ataSanitizeFailed: true });
    for (const id of ['ata-security-erase', 'overwrite']) {
      assert.equal(row(healthy, id).available, true, `${platform} ${id}`);
      assert.match(row(healthy, id).warnings.join(' '), /this app recorded failed/);
    }
  }
});

test('wrong-disk protection still blocks every SATA and SAS route', () => {
  for (const over of [{ system: true }, { boot: true }, { swap: true }, { pageFile: true }, { readOnly: true }]) {
    const sata = plan({ device: over });
    for (const id of SATA) assert.equal(row(sata, id).available, false, `${JSON.stringify(over)} ${id}`);
    const sas = planErase({ platform: 'linux', device: disk({ bus: 'SAS', path: '/dev/sdz', ...over }) });
    for (const id of SAS) assert.equal(row(sas, id).available, false, `${JSON.stringify(over)} ${id}`);
  }
  assert.equal(row(plan({ identity: { result: 'mismatch' } }), 'ata-sanitize-block').available, false);
});

test('an unread IDENTIFY blocks with that reason; a drive without the action says so', () => {
  const unread = row(plan({ ataErase: null }), 'ata-sanitize-block');
  assert.equal(unread.available, false);
  assert.match(unread.blockers.join(' '), /IDENTIFY DEVICE not read.*Read the drive again/);
  assert.match(row(plan({ ataErase: ata(0b1, 0) }), 'ata-sanitize-block').blockers.join(' '), /word 59/);
});

test('a SATA drive behind USB gets the SATA routes once its IDENTIFY came through', () => {
  const p = plan({ device: { bus: 'USB' } });
  for (const id of SATA) {
    assert.equal(row(p, id).available, true, row(p, id).blockers.join());
    assert.match(row(p, id).warnings.join(' '), /USB adapter/);
  }
  assert.ok(!p.methods.some((m) => m.method.startsWith('sanitize-')));
  assert.equal(row(plan({ device: { bus: 'USB' }, ataErase: null }), 'ata-sanitize-block'), undefined);
});

test('SAS routes: reported and unreported support are selectable, a reported "no" is not', () => {
  const support = { 'scsi-sanitize-crypto': 'yes', 'scsi-sanitize-block': 'unknown', 'scsi-sanitize-overwrite': 'no' };
  const p = planErase({ platform: 'win32', osBuild: 26300, device: disk({ bus: 'SAS' }), scsiErase: { support } });
  assert.deepEqual(SAS.map((id) => row(p, id).available), [true, true, false]);
  assert.match(row(p, 'scsi-sanitize-block').warnings.join(' '), /refuses the command/);
  assert.equal(row(p, 'scsi-sanitize-crypto').experimental, 'Experimental: not yet proven on a real SAS drive');
  assert.equal(p.recommended, 'scsi-sanitize-crypto');
  assert.equal(p.ataSecurity, undefined);
});

test('SAS overwrite has a class only on a drive known to be a hard disk', () => {
  const cls = (media) => row(planErase({ platform: 'linux', device: disk({ bus: 'SAS' }), scsiErase: { media, support: { 'scsi-sanitize-overwrite': 'yes' } } }), 'scsi-sanitize-overwrite').assurance;
  assert.deepEqual([cls('hdd'), cls('ssd'), cls(undefined)], ['purge', null, null]);
});

test('SAS claims: verified only with a passed read-back, Purge only with the end of the sanitize on record', () => {
  const method = 'scsi-sanitize-block', planEvidence = { assurance: 'purge' };
  const verify = { passed: true, expect: 'any', markersLeft: 0, signatures: [], samples: 19, samplesOff: 0, dataSamples: 4, dataSurvived: 0, notReturned: 0 };
  const done = { ok: true, sent: true, commandState: 'sent', markersWritten: true, sanitize: { final: { completedOk: true, failed: false }, seenInProgress: true }, verify };
  const claim = (result, evidence = planEvidence) => claimFromResult({ method, result, planEvidence: evidence });
  assert.equal(routeOf(method), 'scsi-sanitize');
  assert.deepEqual([claim(done).outcome, claim(done).methodClass], ['logical-verified', 'Purge']);
  assert.equal(claim(done, { assurance: null }).methodClass, null);
  const some = claim({ ...done, ok: false, verify: { ...verify, passed: false, samples: 12, samplesPlanned: 19, samplesNoData: 7, notReturned: 9 } });
  assert.deepEqual([some.outcome, some.tone, some.methodClass], ['partly-checked', 'warn', null]); assert.match(some.evidence.join(' '), /partly checked: 12 of 19 samples read as erased, 7 returned no data/);
  assert.equal(claim({ ...done, ok: false, error: 'the end was not observed', sanitize: { final: { completedOk: null, failed: false, endObserved: false } }, verify: { ...verify, passed: false, samples: 12, samplesPlanned: 19, samplesNoData: 7, notReturned: 9 } }).outcome, 'unknown', 'an end nobody saw stays unknown');
  const none = claim({ ...done, ok: false, verify: { ...verify, passed: false, samples: 0, samplesPlanned: 19, samplesNoData: 19, notReturned: 25 } });
  assert.deepEqual([none.outcome, none.tone, none.methodClass], ['not-checked', 'warn', null]); assert.match(none.evidence.join(' '), /not checked: none of the 19 samples/);
  assert.equal(claim({ ...done, ok: false, verify: { ...verify, passed: false, markersLeft: 1, samples: 12, samplesPlanned: 19, samplesNoData: 7, notReturned: 9 } }).outcome, 'failed', 'a test block that is still there is a failure');
  assert.equal(claim({ ...done, verify: undefined }).outcome, 'completed-unverified');
  assert.equal(claim({ ...done, verify: undefined }).methodClass, null);
  assert.equal(claim({ ...done, ok: false, verify: { ...verify, passed: false, markersLeft: 1 } }).outcome, 'failed');
  assert.equal(claim({ ...done, ok: false, sanitize: { final: { completedOk: false, failed: true } }, verify: undefined }).outcome, 'failed');
  assert.equal(claim({ ...done, sanitize: { seenInProgress: true } }).outcome, 'unknown', 'no end on record');
  assert.equal(claim({ ...done, sanitize: undefined }).outcome, 'unknown');
  assert.match(claim({ ...done, ok: false, stillRunning: true, sanitize: { final: null } }).banner, /still running/);
  assert.equal(claim({ ok: false, sent: true, commandState: 'unknown', markersWritten: true }).outcome, 'unknown');
  assert.equal(claim({ ok: false, sent: false, commandState: 'not-sent', markersWritten: false }).outcome, 'not-started');
});
