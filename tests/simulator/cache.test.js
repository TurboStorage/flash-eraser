import test from 'node:test';
import assert from 'node:assert/strict';
import { CachedFixture } from '../../simulator/cache.js';

test('a read from volatile cache can pass before power loss and fail afterward', () => {
  const fixture = new CachedFixture(2); fixture.write(0, 'pattern');
  assert.equal(fixture.read(0), 'pattern'); fixture.powerLoss(); assert.equal(fixture.read(0), undefined);
});
test('failed flush is not evidence of persistence; a modeled successful flush survives loss', () => {
  const fixture = new CachedFixture(2); fixture.write(0, 'pattern');
  assert.equal(fixture.flush({ fail: true }).status, 'failed'); fixture.powerLoss(); assert.equal(fixture.read(0), undefined);
  fixture.write(0, 'pattern'); assert.equal(fixture.flush().persisted, 1); fixture.powerLoss(); assert.equal(fixture.read(0), 'pattern');
  assert.throws(() => fixture.read(2), RangeError);
});
