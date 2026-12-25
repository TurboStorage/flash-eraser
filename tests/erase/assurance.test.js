import test from 'node:test';
import assert from 'node:assert/strict';
import { assessSanitization, assessMethodEvidence, claimFromResult, routeOf } from '../../src/erase/assurance.js';

test('method evidence requires method-specific observations and never certifies', () => {
  const base = { schemaVersion: 1, method: 'overwrite', scope: 'fixture', execution: 'completed' };
  const missing = assessMethodEvidence(base);
  assert.ok(missing.missing.includes('complete-logical-coverage'));
  const observation = { state: 'observed', source: 'fixture' };
  const complete = assessMethodEvidence({ ...base, completion: observation, verification: observation, validation: observation, coverage: { expectedBytes: 8, verifiedBytes: 8 } });
  assert.equal(complete.successful, false); assert.equal(complete.status, 'unverified');
  assert.deepEqual(complete.missing, []);
  const nvme = assessMethodEvidence({ ...base, method: 'nvme-sanitize', completion: observation, verification: observation, validation: observation });
  assert.ok(nvme.missing.includes('protocol-status-observation'));
  assert.equal(assessMethodEvidence({ ...base, verification: { state: 'failed' } }).status, 'failed');
  assert.equal(assessMethodEvidence({ ...base, execution: 'interrupted' }).status, 'interrupted');
  assert.throws(() => assessMethodEvidence({ ...base, method: 'unknown' }), /Invalid/);
});

test('no combination of placeholder evidence can claim success', () => {
  for (const execution of ['completed', 'failed', 'incomplete', 'interrupted']) {
    for (const verification of ['passed', 'failed', 'not_performed']) {
      for (const validation of ['passed', 'failed', 'not_performed']) {
        for (const completionEvidence of [true, false]) {
          assert.equal(assessSanitization({ execution, verification, validation, completionEvidence }).successful, false);
        }
      }
    }
  }
});
test('invalid or missing evidence is rejected', () => {
  assert.throws(() => assessSanitization({ execution: 'completed' }), TypeError);
  assert.throws(() => assessSanitization(null), TypeError);
});

// An ATA Sanitize gets the Purge class only with drive-side evidence that this
// run's sanitize ran (the completed bit went 0 to 1, or an in-progress reading was followed by completion, ACS-4
// 4.19.10.4) plus a passing read-back. A sanitize whose completed bit was already 1 before the run gets no class.
const ataSan = (sanitize, over = {}) => ({ sent: true, commandState: 'sent', ok: true,
  verify: { passed: true, markersLeft: 0, signatures: [], samples: 4, expect: 'any' }, sanitize, ...over });
const doneNow = { armed: { completedOk: false, inProgress: false }, seenInProgress: false, final: { completedOk: true, inProgress: false, abrt: false } };
const sanitizeClaim = (result, assurance = 'purge') => claimFromResult({ method: 'ata-sanitize-block', result, planEvidence: { method: 'ata-sanitize-block', assurance } });

test('ATA Sanitize: the completed bit going 0 to 1 in this run gives the Purge class', () => {
  const c = sanitizeClaim(ataSan(doneNow));
  assert.equal(c.outcome, 'logical-verified'); assert.equal(c.methodClass, 'Purge');
  assert.match(c.evidence.join(' '), /SANITIZE STATUS EXT: completed without error 1; in progress seen no; armed completed bit 0/);
});

test('ATA Sanitize: an in-progress reading followed by completion gives the Purge class (SD2 to SD4)', () => {
  const c = sanitizeClaim(ataSan({ armed: { completedOk: false, inProgress: false }, seenInProgress: true, final: { completedOk: true, inProgress: false, abrt: false } }));
  assert.equal(c.methodClass, 'Purge');
});

test('ATA Sanitize: a fast sanitize whose completed bit was already 1 before the run gets no class; the logical result stands', () => {
  const c = sanitizeClaim(ataSan({ armed: { completedOk: true, inProgress: false }, seenInProgress: false, final: { completedOk: true, inProgress: false, abrt: false } }));
  assert.equal(c.outcome, 'logical-verified'); assert.equal(c.methodClass, null);
  assert.ok(c.missing.includes('drive-side evidence this sanitize ran (completed bit was already 1 and no in-progress reading)'));
});

test('ATA Sanitize: no class when the plan lists none for this media (SSD overwrite), even with evidence', () => {
  const c = sanitizeClaim(ataSan(doneNow), null);
  assert.equal(c.methodClass, null); assert.ok(c.missing.includes("a Purge class listed for this drive's media (planner assurance: none)"));
});

test('ATA Sanitize: a final status read with ABRT, or still in progress, gets no class', () => {
  const abrt = sanitizeClaim(ataSan({ ...doneNow, final: { completedOk: false, inProgress: false, abrt: true } }));
  assert.equal(abrt.methodClass, null); assert.ok(abrt.missing.includes('a SANITIZE STATUS read at the end without ABRT'));
  const running = sanitizeClaim(ataSan({ ...doneNow, final: { completedOk: false, inProgress: true, abrt: false } }));
  assert.equal(running.methodClass, null); assert.ok(running.missing.some((m) => /completed-without-error bit 1 and in-progress bit 0/.test(m)));
});

test('ATA Sanitize: a failed read-back is a failed result, never a class', () => {
  const c = sanitizeClaim(ataSan(doneNow, { verify: { passed: false, markersLeft: 2, signatures: [], samples: 4, samplesOff: 1 } }));
  assert.equal(c.outcome, 'failed'); assert.equal(c.methodClass, null);
});

// The overwrite route withholds the Clear class when the hidden-area check finds hidden
// sectors, or when the check could not run. The rule applies only where the planner gives a hiddenArea (ATA rows).
const overwriteResult = { sent: true, commandState: 'sent', ok: true, passes: 1, passesDone: 1, verified: 'full', mismatches: 0 };
const overwriteClaim = (hiddenArea) => claimFromResult({ method: 'overwrite', result: overwriteResult, planEvidence: { method: 'overwrite', assurance: 'clear', ...(hiddenArea ? { hiddenArea } : {}) } });

test('overwrite on ATA: hidden area not checked withholds the Clear class with the exact need text', () => {
  const c = overwriteClaim({ checked: false, sectors: null, reason: 'native max not read' });
  assert.equal(c.outcome, 'logical-verified'); assert.equal(c.methodClass, null);
  assert.ok(c.missing.includes('hidden area not checked'));
});

test('overwrite on ATA: hidden sectors withhold Clear and name the count', () => {
  const c = overwriteClaim({ checked: true, sectors: 8 });
  assert.equal(c.methodClass, null); assert.ok(c.missing.includes('every sector written (8 hidden sectors not reachable)'));
});

test('overwrite on ATA: a checked drive with no hidden sectors keeps Clear; NVMe rows without hiddenArea are unchanged', () => {
  assert.equal(overwriteClaim({ checked: true, sectors: 0 }).methodClass, 'Clear');
  assert.equal(overwriteClaim(null).methodClass, 'Clear');
});

// ATA Security Erase: the class needs ERASE UNIT's own completion (no timeout, no possible host reset), a
// fresh IDENTIFY with word 128 bit 1 = 0 afterwards (ACS-4 7.35.2), and a passing read-back. The class is the
// planner's (Clear on SSD, Purge for enhanced on HDD). A missing word 128 reading is not "disabled".
const secOk = { sent: true, commandState: 'sent', ok: true, verify: { passed: true, markersLeft: 0, signatures: [], samples: 4, expect: 'zeros' },
  eraseUnit: { commandState: 'sent', status: 0x50, timedOut: false, possibleReset: false, minutes: 12 }, securityAfter: { enabled: false } };
const secClaim = (result, assurance = 'clear', method = 'ata-security-erase') => claimFromResult({ method, result, planEvidence: { method, assurance } });

test('routeOf maps both ATA security ids to ata-security, and the sanitize ids keep ata-sanitize', () => {
  assert.equal(routeOf('ata-security-erase'), 'ata-security');
  assert.equal(routeOf('ata-security-erase-enhanced'), 'ata-security');
  assert.equal(routeOf('ata-sanitize-block'), 'ata-sanitize');
  assert.equal(routeOf('ata-sanitize-overwrite'), 'ata-sanitize');
});

test('ATA Security Erase on SSD (planner Clear): ERASE UNIT completed, security disabled after, read-back passed gives Clear with the drive evidence', () => {
  const c = secClaim(secOk, 'clear');
  assert.equal(c.outcome, 'logical-verified'); assert.equal(c.methodClass, 'Clear');
  assert.match(c.evidence.join(' '), /ERASE UNIT completed \(status 50h\) in 12 min; security enabled after: 0/);
});

test('ATA enhanced Security Erase on HDD (planner Purge) gets Purge only with the same evidence', () => {
  const c = secClaim(secOk, 'purge', 'ata-security-erase-enhanced');
  assert.equal(c.methodClass, 'Purge');
});

test('ATA Security Erase never gets Purge from an SSD plan that says Clear', () => {
  assert.notEqual(secClaim(secOk, 'clear').methodClass, 'Purge');
});

test('ATA Security Erase: security still enabled, or the word 128 reading missing, gets no class', () => {
  const enabled = secClaim({ ...secOk, securityAfter: { enabled: true } });
  assert.equal(enabled.methodClass, null); assert.ok(enabled.missing.some((m) => /security disabled \(word 128 bit 1 = 0\)/.test(m)));
  const unread = secClaim({ ...secOk, securityAfter: undefined });
  assert.equal(unread.methodClass, null);
  const nullFlag = secClaim({ ...secOk, securityAfter: { enabled: null } });
  assert.equal(nullFlag.methodClass, null, 'null is not false');
  assert.equal(secClaim({ ...secOk, securityAfter: { enabled: 0 } }).methodClass, null, 'the number 0 is not false');
});

test('ATA Security Erase: a timed-out ERASE UNIT keeps the logical result and withholds the class', () => {
  const c = secClaim({ ...secOk, eraseUnit: { ...secOk.eraseUnit, timedOut: true } });
  assert.equal(c.outcome, 'logical-verified'); assert.equal(c.methodClass, null);
  assert.ok(c.missing.some((m) => /without a timeout or a possible host reset/.test(m)));
});

test('ATA Security Erase: a possible host reset (50h with 01h) withholds the class even when security is disabled afterwards', () => {
  const c = secClaim({ ...secOk, eraseUnit: { ...secOk.eraseUnit, possibleReset: true } });
  assert.equal(c.methodClass, null);
});

test('ATA Security Erase: ERASE UNIT not sent or unknown gives no class and no logical-verified claim', () => {
  const notSent = secClaim({ ...secOk, commandState: 'unknown', sent: null, eraseUnit: { commandState: 'unknown' } });
  assert.equal(notSent.outcome, 'unknown');
  const eraseUnknown = secClaim({ ...secOk, eraseUnit: { commandState: 'unknown' } });
  assert.equal(eraseUnknown.methodClass, null);
});

test('ATA Security Erase with no planner class (assurance null) gets no class', () => {
  const c = secClaim(secOk, null);
  assert.equal(c.methodClass, null); assert.ok(c.missing.some((m) => /planner assurance: none/.test(m)));
});

test('ATA Security Erase: a failed read-back is failed, never a class; no read-back is completed-unverified', () => {
  assert.equal(secClaim({ ...secOk, verify: { ...secOk.verify, passed: false, markersLeft: 1 } }).outcome, 'failed');
  const noRead = secClaim({ ...secOk, verify: undefined });
  assert.equal(noRead.outcome, 'completed-unverified'); assert.equal(noRead.methodClass, null);
});

test('ATA Security Erase: the completion text names the recorded status (or says it was not recorded) and the security state after', () => {
  const c = secClaim({ ...secOk, eraseUnit: { commandState: 'sent', timedOut: false, possibleReset: false }, securityAfter: { enabled: true } });
  assert.match(c.evidence.join(' '), /ERASE UNIT completed \(status not recorded\); security enabled after: 1/);
  const forty = secClaim({ ...secOk, eraseUnit: { ...secOk.eraseUnit, status: 0x40 } });
  assert.match(forty.evidence.join(' '), /ERASE UNIT completed \(status 40h\) in 12 min/);
});

test('ATA Security Erase: missing timedOut or possibleReset (not recorded as false) gives no class, and the reading is named', () => {
  const noTimeout = secClaim({ ...secOk, eraseUnit: { commandState: 'sent', status: 0x50, possibleReset: false } });
  assert.equal(noTimeout.methodClass, null); assert.ok(noTimeout.missing.some((m) => /without a timeout or a possible host reset/.test(m)));
  const noReset = secClaim({ ...secOk, eraseUnit: { commandState: 'sent', status: 0x50, timedOut: false } });
  assert.equal(noReset.methodClass, null);
  const stringFlag = secClaim({ ...secOk, eraseUnit: { ...secOk.eraseUnit, timedOut: 'false' } });
  assert.equal(stringFlag.methodClass, null, 'a string is not false');
});

// ATA Sanitize: strict reads of the drive's own bits, and an unknown final status is unknown, not failed.
test('ATA Sanitize: a final reading with no in-progress field does not give a class (the field must read false)', () => {
  const c = sanitizeClaim(ataSan({ armed: { completedOk: false, inProgress: false }, seenInProgress: true, final: { completedOk: true, abrt: false } }));
  assert.equal(c.methodClass, null);
});

test('ATA Sanitize: a timed-out sanitize with no final reading is unknown, not failed', () => {
  const c = sanitizeClaim({ sent: true, commandState: 'sent', ok: false, timedOut: true, sanitize: { armed: { completedOk: false } } });
  assert.equal(c.outcome, 'unknown'); assert.equal(c.methodClass, null);
});

test('ATA Sanitize: a sanitize with no final reading and no timeout is unknown too, never logical-verified', () => {
  const c = sanitizeClaim(ataSan({ armed: { completedOk: false, inProgress: false }, seenInProgress: true }));
  assert.equal(c.outcome, 'unknown');
});

test('ATA Sanitize: an SD3 (failed) final reading is still a failure, not unknown', () => {
  const c = sanitizeClaim({ sent: true, commandState: 'sent', ok: false, sanitize: { armed: { completedOk: false }, final: { completedOk: false, abrt: true } } });
  assert.equal(c.outcome, 'failed');
});
