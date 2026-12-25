import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluatePreflight } from '../../simulator/preflight.js';
import { SimulatedInventory } from '../../simulator/device.js';

const device = () => ({ stableId: 'fixture-1', serial: 'serial-1', model: 'fixture', size: 4096, scope: 'whole-device', system: false, boot: false, mounted: false, inUse: false, readOnly: false, shared: false, pagingActive:false, firmwareBusy: false, unaddressableRanges: false, scopeUncertain: false, capabilities: { 'simulated-overwrite': {state:'supported-accessible',scope:'whole-device'} } });
const plan = d => ({ identity: { stableId: d.stableId, serial: d.serial, model: d.model, size: d.size }, scope: d.scope, method: 'simulated-overwrite', confirmation: `${d.serial} ${d.scope} simulated-overwrite` });

test('a complete consistent fixture passes only the simulated preflight', () => {
  const d = device(); assert.deepEqual(evaluatePreflight(plan(d), [d]), { eligibleForSimulation: true, reasons: [] });
});
test('hotplug and duplicate identifiers cannot select a replacement', () => {
  const d = device(), p = plan(d), inventory = new SimulatedInventory([d]);
  inventory.disconnect(d.stableId);
  assert.deepEqual(evaluatePreflight(p, inventory.snapshot()).reasons, ['device-missing']);
  inventory.replace([{ ...d, serial: 'different' }]);
  assert.ok(evaluatePreflight(p, inventory.snapshot()).reasons.includes('identity-changed'));
  inventory.replace([d, { ...d, stableId: 'fixture-2' }]);
  assert.deepEqual(evaluatePreflight(p, inventory.snapshot()).reasons, ['ambiguous-identity']);
  inventory.replace([d, { ...d, stableId: 'fixture-2', serial: 'SERIAL-1' }]);
  assert.deepEqual(evaluatePreflight(p, inventory.snapshot()).reasons, ['ambiguous-identity']);
});
test('protected and unknown states fail closed', () => {
  const d = device(), p = plan(d);
  for (const key of ['system', 'boot', 'mounted', 'inUse', 'readOnly', 'shared', 'pagingActive', 'firmwareBusy', 'unaddressableRanges', 'scopeUncertain']) {
    for (const value of [true, null, undefined]) {
      const result = evaluatePreflight(p, [{ ...d, [key]: value }]);
      assert.equal(result.eligibleForSimulation, false, `${key}: ${value}`);
    }
  }
});
test('scope, method, and confirmation cannot silently change', () => {
  const d = device(), p = plan(d);
  assert.ok(evaluatePreflight(p, [{ ...d, scope: 'subsystem' }]).reasons.includes('scope-changed-or-unknown'));
  assert.ok(evaluatePreflight(p, [{ ...d, capabilities: {} }]).reasons.includes('method-not-confirmed'));
  assert.ok(evaluatePreflight(p, [{ ...d, capabilities: {'simulated-overwrite':{state:'supported-accessible',scope:'other'}} }]).reasons.includes('capability-scope-mismatch'));
  assert.ok(evaluatePreflight({ ...p, confirmation: 'yes' }, [d]).reasons.includes('confirmation-mismatch'));
  assert.equal(evaluatePreflight({ ...p, method: 'nvme-sanitize' }, [d]).eligibleForSimulation, false);
});
test('invalid plans and unavailable inventory fail closed', () => {
  const d = device();
  assert.deepEqual(evaluatePreflight(null, [d]).reasons, ['invalid-plan']);
  assert.deepEqual(evaluatePreflight(plan(d), null).reasons, ['inventory-unavailable']);
  assert.equal(evaluatePreflight({ ...plan(d), identity: { ...plan(d).identity, serial: '' } }, [d]).eligibleForSimulation, false);
});
