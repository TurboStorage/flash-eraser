import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { buildCertificate, checksumMatches, verifyCertificate, signCertificate, signatureMatches, certificateHtml, CERT_SCHEMA } from '../../src/erase/certificate.js';
import { GUIDED } from '../../src/erase/erase-jobs.js';

const FORMAT = 'format-user-data';
const device = { model: 'Test SSD 2TB', serial: '0000_0000_0000_0001.', firmware: 'TESTFW12', size: 2000398934016, bus: 'NVMe', path: '\\\\.\\PhysicalDrive1' };
const method = { method: FORMAT, label: 'NVMe secure erase: user data', assurance: 'purge', deviceSupport: true, scope: 'namespace 1', warnings: ['note <b>'] };
const job = { id: 'job-1', startedAt: '2026-11-22T05:00:00.000Z', finishedAt: '2026-11-22T05:00:04.000Z' };
const verify = { passed: true, samples: 67, samplesOff: 0, markersLeft: 0, signatures: [], expect: 'zeros' };

test('certificate schema 2: identity, command block, claim, read-back and checksum', () => {
  const c = buildCertificate({ job, device, method, operator: 'tester', now: () => new Date('2026-11-22T05:00:05Z'),
    result: { sent: true, commandState: 'sent', ok: true, verify, markersWritten: true, markersRestored: false, savedBlocks: 'C:\\data\\jobs\\job-1.markers.json', identifySerial: 'SSDTEST0000000000001', command: 'nvme format --ses=1', steps: ['a', 'b'] } });
  assert.equal(c.schema, 2); assert.equal(CERT_SCHEMA, 2);
  assert.equal(c.outcome, 'logical-verified'); assert.equal(c.timeline.seconds, 4);
  assert.equal(c.drive.identifySerial, 'SSDTEST0000000000001'); assert.deepEqual(c.steps, ['a', 'b']);
  assert.deepEqual(c.command, { state: 'sent', sent: true, markersWritten: true, markersRestored: false, savedBlocks: 'C:\\data\\jobs\\job-1.markers.json', restoreError: null, protocol: null, scsi: null, tcgStatus: null });
  assert.equal(c.claim.banner, 'Logical erase verified (sampled)'); assert.equal(c.claim.methodClass, null);
  assert.equal(c.claim.intended, 'Intended method class (planner): Purge');
  assert.equal(c.method.assurance, undefined, 'the planner level is no longer printed as the result');
  assert.equal(c.verification.passed, true); assert.equal(c.verification.coverage, 'sampled');
  assert.equal(c.integrity, undefined); assert.equal(c.checksum.algorithm, 'SHA-256'); assert.match(c.checksum.note, /^checksum \(not a signature\)/);
  assert.equal(checksumMatches(c), true); assert.equal(verifyCertificate(c), true, 'deprecated alias');
  assert.equal(checksumMatches({ ...c, outcome: 'unknown' }), false, 'any edit breaks the checksum');
});

test('protocol, SCSI and TCG status reach the command block', () => {
  const protocol = { issued: true, ioctlOk: true, win32Error: 0, returnStatus: 3 };
  const c = buildCertificate({ job, device, method: { method: 'sanitize-block', assurance: 'purge' }, result: { sent: false, commandState: 'refused', markersWritten: true, markersRestored: true, protocol, scsi: { ioctlOk: false }, tcgStatus: 1, ok: false } });
  assert.deepEqual(c.command.protocol, protocol); assert.deepEqual(c.command.scsi, { ioctlOk: false }); assert.equal(c.command.tcgStatus, 1);
  assert.equal(c.outcome, 'not-started'); assert.equal(c.claim.banner, 'Erase not started; test blocks were written and restored');
});

test('completions alone: "Verification passed" is not true and the banner says not verified', () => {
  const c = buildCertificate({ job, device, method, result: { sent: true, commandState: 'sent', ok: true } });
  assert.equal(c.outcome, 'completed-unverified'); assert.equal(c.verification.passed, null);
  const h = certificateHtml(c); assert.match(h, /Command completed; not verified/); assert.ok(!/Verification passed<\/th><td>true/.test(h));
});

test('Ed25519 certificate signing and tamper detection', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const c = buildCertificate({ job, device, method, result: { sent: true, commandState: 'sent', ok: true, verify } });
  const signed = signCertificate(c, privateKey, publicKey);
  assert.equal(checksumMatches(signed), true);
  assert.equal(signatureMatches(signed), true);
  assert.equal(signatureMatches(signed, publicKey), true);
  assert.equal(signatureMatches({ ...signed, outcome: 'tampered' }), false);
});

test('HTML: escapes everything, tone from the claim, checksum heading, never "not started" for changed blocks', () => {
  const c = buildCertificate({ job, device: { ...device, model: '<script>x</script>‮' }, method, result: { sent: true, commandState: 'sent', ok: false, error: 'bad & worse' } });
  const h = certificateHtml(c);
  assert.ok(!h.includes('<script>x')); assert.match(h, /&lt;script&gt;/); assert.match(h, /ERASE FAILED/); assert.match(h, /bad &amp; worse/); assert.match(h, /note &lt;b&gt;/);
  assert.match(h, /Checksum \(not a signature\)/); assert.match(h, /default-src 'none'/); assert.match(h, /#b3261e/);
  const changed = certificateHtml(buildCertificate({ job, device, method, result: { commandState: 'not-sent', sent: false, ok: false, markersWritten: true, markersRestored: false, savedBlocks: 'C:\\s.json', restoreError: 'write failed' } }));
  assert.match(changed, /WAS CHANGED/); assert.ok(!/Erase not started; the drive was not changed/.test(changed));
  assert.match(changed, /Saved original blocks<\/th><td>C:\\s\.json/); assert.match(changed, /Test blocks restored<\/th><td>false/);
  const ok = certificateHtml(buildCertificate({ job, device, method, result: { sent: true, commandState: 'sent', ok: true, verify } }));
  assert.match(ok, /#0b7a0b/); assert.match(ok, /Logical erase verified \(sampled\)/); assert.match(ok, /Executor message/);
});

test('schema 1 records still read: checksum check and HTML without a verified banner', () => {
  const body = { schema: 1, certificateId: 'old', issuedAt: '2026-11-21T00:00:00.000Z', tool: { name: 'Flash Eraser', version: null }, host: null, operator: null, outcome: 'pass',
    drive: { model: 'M', serial: 'S' }, method: { id: 'overwrite', label: 'Overwrite', assurance: 'NIST SP 800-88 Clear', scope: null, command: null }, timeline: { started: null, finished: null, seconds: null },
    steps: [], verification: { performed: 'full', mismatches: 0, passed: true }, result: 'done', error: null, conditions: null, warnings: [], references: [] };
  const canonical = (v) => (Array.isArray(v) ? `[${v.map(canonical).join(',')}]` : v && typeof v === 'object' ? `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}` : JSON.stringify(v ?? null));
  const old = { ...body, integrity: { algorithm: 'SHA-256', of: 'x', value: createHash('sha256').update(canonical(body)).digest('hex'), note: 'n' } };
  assert.equal(checksumMatches(old), true); assert.equal(checksumMatches({ ...old, outcome: 'fail' }), false);
  const h = certificateHtml(old);
  assert.match(h, /Older certificate \(schema 1\)/); assert.ok(!/completed and verified/i.test(h)); assert.match(h, /#b26a00/);
  assert.equal(checksumMatches(null), false); assert.equal(checksumMatches({ schema: 2 }), false);
});

test('certificate notes include warnings the run itself returned (e.g. no write cache), once each', () => {
  const c = buildCertificate({ job: { id: 'j' }, device: { model: 'M', serial: 'S' }, method: { method: 'overwrite', warnings: ['plan note', 'same'] }, result: { ok: true, warnings: ['run note', 'same'] }, now: () => new Date(0) });
  assert.deepEqual(c.warnings, ['plan note', 'same', 'run note']);
});

test('references: Rev. 1 marked superseded; IEEE 2883 not cited until reviewed', () => {
  const c = buildCertificate({ job, device, method, result: null });
  assert.deepEqual(c.references, ['NIST SP 800-88 Rev. 1 (2014, superseded) Table A-8; NIST SP 800-88 Rev. 2 (2025)']);
  assert.equal(c.outcome, 'not-run');
});
