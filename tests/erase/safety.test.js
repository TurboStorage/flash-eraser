import test from 'node:test';
import assert from 'node:assert/strict';
import { assessOperationReadiness } from '../../src/erase/safety.js';
const identity = { model: 'fixture', serial: 'serial', stableId: 'stable', size: 4096 };
const request = { schemaVersion: 1, identity, scope: 'device', method: 'overwrite', confirmation: 'serial device overwrite' };
const target = { ...identity, scope: 'device', system: false, boot: false, mounted: false, inUse: false, readOnly: false, shared: false, pagingActive:false, firmwareBusy: false, unaddressableRanges: false, scopeUncertain: false, capabilities: { overwrite: {state:'supported-accessible',scope:'device',source:'fixture',observedAt:1000} } };
const assess = (devices = [target], observedAt = 1000) => assessOperationReadiness(request, { observedAt, devices }, { now: 1000 });

test('even complete fixture evidence cannot authorize a native operation', () => {
  assert.deepEqual(assess(), { authorized: false, reasons: ['authenticated-service-and-interlocks-not-implemented'] });
});
test('stale, future, missing and ambiguous observations are blocked', () => {
  assert.ok(assess([target], 1001).reasons.includes('inventory-stale-or-invalid'));
  assert.ok(assess([], 1000).reasons.includes('device-missing'));
  assert.ok(assess([target, target], 1000).reasons.includes('ambiguous-identity'));
  assert.ok(assessOperationReadiness(request, { observedAt: 1, devices: [target] }, { now: 50000 }).reasons.includes('inventory-stale-or-invalid'));
});
test('protected, unknown, changed and unsupported targets are blocked', () => {
  for (const flag of ['system', 'boot', 'mounted', 'inUse', 'readOnly', 'shared', 'pagingActive', 'firmwareBusy', 'unaddressableRanges', 'scopeUncertain']) {
    assert.ok(assess([{ ...target, [flag]: true }]).reasons.includes(`${flag}-blocked`));
    assert.ok(assess([{ ...target, [flag]: null }]).reasons.includes(`${flag}-unknown`));
  }
  assert.ok(assess([{ ...target, size: 8192 }]).reasons.includes('identity-changed'));
  assert.ok(assess([{ ...target, capabilities: {} }]).reasons.includes('method-not-confirmed'));
  assert.ok(assess([{ ...target, capabilities: {overwrite:{state:'supported-accessible',scope:'other'}} }]).reasons.includes('capability-scope-mismatch'));
  assert.ok(assess([{ ...target, capabilities: {overwrite:{state:'supported-accessible',scope:'device'}} }]).reasons.includes('capability-stale-or-unattributed'));
  assert.ok(assess([{ ...target, scope: 'other' }]).reasons.includes('scope-changed-or-unknown'));
});
test('unrecognized schema, method and confirmation fail closed', () => {
  assert.deepEqual(assessOperationReadiness({ ...request, method: 'arbitrary' }, {}), { authorized: false, reasons: ['invalid-request'] });
  assert.deepEqual(assessOperationReadiness({ ...request, scope: 'arbitrary' }, {}), { authorized: false, reasons: ['invalid-request'] });
  assert.ok(assessOperationReadiness({ ...request, confirmation: 'yes' }, { observedAt: 1000, devices: [target] }, { now: 1000 }).reasons.includes('confirmation-mismatch'));
});
