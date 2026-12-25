import test from 'node:test';
import assert from 'node:assert/strict';
import { runSimulation, simulationReport } from '../../simulator/workflow.js';

const device = { serial: 'fixture-1', model: 'fixture', stableId: 'id-1', size: 4096, scope: 'device', system: false, boot: false, mounted: false, inUse: false, readOnly: false, shared: false, pagingActive:false, firmwareBusy: false, unaddressableRanges: false, scopeUncertain: false, capabilities: { 'simulated-overwrite': {state:'supported-accessible',scope:'device'} } };
const plan = { identity: { serial: device.serial, model: device.model, stableId: device.stableId, size: device.size }, scope: device.scope, method: 'simulated-overwrite', confirmation: 'fixture-1 device simulated-overwrite' };
const run = options => runSimulation({ plan, inventory: [device], ...options });

test('fixture completion remains unverified and reports cannot claim sanitization', () => {
  const result = run({ blocks: 8 });
  assert.equal(result.status, 'unverified');
  assert.deepEqual(result.coverage, { requested: 8, written: 8, read: 8, mismatched: 0 });
  assert.match(simulationReport(result).title, /NOT A SANITIZATION CERTIFICATE/);
  assert.throws(() => simulationReport({ ...result, status: 'completed' }), /Invalid/);
});
test('aliasing and corruption fail verification with coverage', () => {
  const alias = run({ blocks: 8, physicalBlocks: 4 });
  assert.equal(alias.status, 'failed'); assert.equal(alias.coverage.mismatched, 4);
  assert.equal(run({ blocks: 8, fault: 'corruption' }).coverage.mismatched, 1);
});
test('faults never produce completion and preserve partial coverage', () => {
  for (const fault of ['write-error', 'read-error', 'disconnect', 'timeout']) {
    const result = run({ blocks: 8, fault });
    assert.ok(['failed', 'interrupted'].includes(result.status));
    assert.ok(result.coverage.read < 8);
  }
});
test('unknown safety state and duplicate identities block all simulated writes', () => {
  for (const inventory of [[{ ...device, mounted: null }], [device, device], []]) {
    const result = runSimulation({ plan, inventory });
    assert.equal(result.status, 'blocked'); assert.equal(result.coverage.written, 0);
  }
});
test('a changed or missing target at the last fixture check blocks writes', () => {
  for (const beforeStartInventory of [[], [{ ...device, mounted: true }], [{ ...device, size: 8192 }]]) {
    const result = run({ beforeStartInventory });
    assert.equal(result.status, 'blocked'); assert.equal(result.coverage.written, 0);
    assert.equal(result.events.at(-1).stage, 'pre-start-recheck');
  }
});
test('invalid fixtures fail before execution', () => {
  assert.throws(() => run({ blocks: 10001 }), /fixture/);
  assert.throws(() => run({ fault: 'unknown' }), /fixture/);
});
