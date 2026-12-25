import test from 'node:test';
import assert from 'node:assert/strict';
import { FixtureLeases } from '../../simulator/leases.js';

test('fixture leases exclude overlapping controller or device scopes', () => {
  const leases = new FixtureLeases(() => 1000); const token = leases.acquire('first', ['controller','disk-a']);
  assert.throws(() => leases.acquire('second', ['controller','disk-b']), /busy/);
  assert.equal(leases.valid(token,'first',['disk-a','controller']),true);
  assert.equal(leases.valid(token,'second',['disk-a','controller']),false);
  assert.equal(leases.release(token,'second'),false); assert.equal(leases.release(token,'first'),true);
  assert.ok(leases.acquire('second',['controller','disk-b']));
});
test('expiry and clock rollback invalidate fixture leases', () => {
  let now=100; const leases=new FixtureLeases(()=>now); let token=leases.acquire('a',['disk'],10);
  now=110; assert.equal(leases.valid(token,'a',['disk']),false); token=leases.acquire('b',['disk'],10);
  now=109; assert.equal(leases.valid(token,'b',['disk']),false);
});
