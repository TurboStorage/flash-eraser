import test from 'node:test';
import assert from 'node:assert/strict';
import { runDemo } from '../../src/server/simulation-demo.js';
test('fixed demonstrations stay simulated and report inconsistent and interrupted outcomes', () => {
  assert.equal(runDemo('consistent').status, 'unverified');
  assert.equal(runDemo('aliasing').status, 'failed');
  assert.equal(runDemo('corruption').status, 'failed');
  assert.equal(runDemo('interruption').status, 'interrupted');
  assert.equal(runDemo('firmware-completion').status, 'unverified');
  assert.equal(runDemo('firmware-disconnect').status, 'interrupted');
  assert.match(runDemo('consistent').title, /SIMULATION/);
  assert.throws(() => runDemo('/dev/example'), /Unknown/);
});
