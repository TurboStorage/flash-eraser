import test from 'node:test';
import assert from 'node:assert/strict';
import { makeFixtureJournal, validateFixtureJournal } from '../../simulator/audit.js';

test('fixture journal detects modified, reordered or removed events when the head is retained', () => {
  const journal = makeFixtureJournal({ simulated: true, status: 'unverified', events: [
    { sequence: 0, stage: 'preflight', outcome: 'passed' }, { sequence: 1, stage: 'execution', outcome: 'completed' }
  ] });
  assert.equal(validateFixtureJournal(journal), true);
  for (const mutate of [j => { j.entries[0].outcome = 'blocked'; }, j => j.entries.reverse(), j => j.entries.pop()]) {
    const altered = structuredClone(journal); mutate(altered); assert.equal(validateFixtureJournal(altered), false);
  }
  assert.equal(validateFixtureJournal({ ...journal, terminalStatus: 'completed' }), false);
  assert.equal(validateFixtureJournal({ ...journal, terminalStatus: 'failed' }), false);
});
test('fixture journal refuses non-simulated and malformed records', () => {
  assert.throws(() => makeFixtureJournal({ simulated: false, status: 'unverified', events: [] }), /Invalid/);
  assert.throws(() => makeFixtureJournal({ simulated: true, status: 'unverified', events: [{ sequence: 1 }] }), /Invalid/);
});
