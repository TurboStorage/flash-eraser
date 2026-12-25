import test from 'node:test';
import assert from 'node:assert/strict';
import { SimulatedBlocks, inspectFixtureCapacity, inspectSampledFixtureCapacity } from '../../simulator/capacity.js';

test('fixture reports consistent mapping when all blocks are distinct', () => {
  assert.deepEqual(inspectFixtureCapacity(new SimulatedBlocks(8)), { testedBlocks: 8, mismatches: [], status: 'fixture-consistent' });
});
test('fixture detects wraparound when later writes alias earlier positions', () => {
  const result = inspectFixtureCapacity(new SimulatedBlocks(8, 4));
  assert.equal(result.status, 'mapping-inconsistent');
  assert.deepEqual(result.mismatches, [0, 1, 2, 3]);
});
test('fixture bounds addresses and memory work', () => {
  assert.throws(() => new SimulatedBlocks(100001), RangeError);
  assert.throws(() => new SimulatedBlocks(3, 4), RangeError);
  assert.throws(() => new SimulatedBlocks(2).read(2), RangeError);
});
test('sampled fixture distinguishes sampled coverage from untested space', () => {
  const result = inspectSampledFixtureCapacity(8, 4, [0, 4, 7]);
  assert.deepEqual(result.mismatches, [0]);
  assert.equal(result.untestedBlocks, 5);
  const missed = inspectSampledFixtureCapacity(8, 4, [0, 1]);
  assert.equal(missed.status, 'sample-consistent'); assert.equal(missed.untestedBlocks, 6);
  assert.throws(() => inspectSampledFixtureCapacity(8, 4, [0, 0]), /sample/);
});
