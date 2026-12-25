import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectReadFixture } from '../../simulator/diagnostics.js';

test('read fixture records errors and bounded retry counts without repairing data', () => {
  const blocks = ['a', 'b', 'c'];
  const result = inspectReadFixture({ blocks, unreadable: [1], maxRetries: 2 });
  assert.deepEqual(blocks, ['a', 'b', 'c']);
  assert.deepEqual([result.status, result.readBlocks, result.failedBlocks, result.retries, result.untestedBlocks], ['errors', 2, 1, 2, 0]);
});
test('disconnect stops the scan and marks the remaining range untested', () => {
  const result = inspectReadFixture({ blocks: ['a', 'b', 'c'], disconnectAt: 1 });
  assert.deepEqual([result.status, result.readBlocks, result.untestedBlocks], ['interrupted', 1, 2]);
});
test('diagnostic fixture rejects paths, excessive retries and invalid ranges', () => {
  assert.throws(() => inspectReadFixture({ blocks: '/dev/example' }), /fixture/);
  assert.throws(() => inspectReadFixture({ blocks: ['a'], maxRetries: 4 }), /fixture/);
  assert.throws(() => inspectReadFixture({ blocks: ['a'], unreadable: [1] }), /fixture/);
});
test('transient errors are recorded even when a bounded retry recovers data', () => {
  const recovered = inspectReadFixture({ blocks: ['a', 'b'], transientFailures: { 0: 1 }, maxRetries: 1 });
  assert.equal(recovered.status, 'complete'); assert.equal(recovered.readBlocks, 2); assert.equal(recovered.retries, 1);
  assert.equal(recovered.errors[0].type, 'recovered-read-error');
  const failed = inspectReadFixture({ blocks: ['a'], transientFailures: { 0: 2 }, maxRetries: 1 });
  assert.equal(failed.status, 'errors'); assert.equal(failed.failedBlocks, 1);
});
