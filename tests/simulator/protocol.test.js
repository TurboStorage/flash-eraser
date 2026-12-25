import test from 'node:test';
import assert from 'node:assert/strict';
import { ProtocolFixture } from '../../simulator/protocol.js';
const eligible = { eligibleForSimulation: true };

test('each protocol fixture requires matching scope and supported capability', () => {
  for (const protocol of ['ata', 'nvme', 'scsi']) {
    const fixture = new ProtocolFixture({ protocol, action: 'sanitize', scope: 'fixture-scope', capability: 'supported-accessible' });
    assert.throws(() => fixture.issue({ protocol, action:'sanitize', scope: 'other', preflight: eligible }), /blocked/);
    assert.throws(() => fixture.issue({ protocol, action: protocol === 'ata' ? 'security-erase' : 'format', scope: 'fixture-scope', preflight: eligible }), /blocked/);
    fixture.issue({ protocol, action:'sanitize', scope: 'fixture-scope', preflight: eligible });
    fixture.advance('completed'); assert.equal(fixture.observe().assurance, 'unverified');
    assert.throws(() => fixture.issue({ protocol, action:'sanitize', scope: 'fixture-scope', preflight: eligible }), /blocked/);
  }
});
test('unsupported, inaccessible and unknown capabilities fail closed', () => {
  for (const capability of ['unsupported', 'inaccessible', 'unknown']) {
    const fixture = new ProtocolFixture({ protocol: 'nvme', action:'sanitize', scope: 'subsystem', capability });
    assert.throws(() => fixture.issue({ protocol: 'nvme', action:'sanitize', scope: 'subsystem', preflight: eligible }), /blocked/);
    assert.equal(fixture.observe().issued, 0);
  }
});
test('offline status is unknown until reconnection; no automatic reissue', () => {
  const fixture = new ProtocolFixture({ protocol: 'scsi', action:'sanitize', scope: 'lun', capability: 'supported-accessible' });
  fixture.issue({ protocol: 'scsi', action:'sanitize', scope: 'lun', preflight: eligible }); fixture.setOnline(false);
  fixture.advance('failed'); assert.equal(fixture.observe().status, 'unknown'); fixture.setOnline(true);
  assert.deepEqual([fixture.observe().status, fixture.observe().issued], ['failed', 1]);
});
