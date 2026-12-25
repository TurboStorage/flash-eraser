// What a job says about an offline disk and a password in doubt reaches the job answer, the record and the next action.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createJobRunner, driveStates } from '../../src/erase/erase-jobs.js';
import { driveIdentity } from '../../src/erase/erase-confirm.js';

const device = { path: '/dev/sdz', serial: 'SIM1', model: 'Simulated SATA SSD', size: 1000, bus: 'sata' };
const doubtful = { ok: false, sent: false, commandState: 'not-sent', jobId: 'flow-1', diskOffline: true, passwordMayBeSet: true, nextActions: ['unlock-disable', 'enter-password'], result: 'in doubt' };

test('a password in doubt is the one offered beside typing a password', () => {
  assert.equal(driveStates(doubtful).passwordInDoubt, true);
  assert.equal(driveStates({ nextActions: ['unlock-disable', 'erase-again'] }).passwordInDoubt, false);
  assert.equal(driveStates({ nextActions: ['enter-password'] }).passwordInDoubt, false);
});

test('the job keeps the states, and unlocking after a password in doubt names its job', async () => {
  const saved = new Map(), asked = [];
  const runner = createJobRunner({
    platform: 'linux', isAdmin: async () => true, query: async () => ({}), plan: () => ({ methods: [] }),
    store: { save: async (r) => { saved.set(r.id, structuredClone(r)); }, list: async () => [...saved.values()] },
    executors: { ata: async (request) => { asked.push(request); return structuredClone(doubtful); } },
  });
  const expected = driveIdentity(device);
  const run = async (action) => {
    const started = await runner.recover({ device, family: 'ata', action, expected });
    assert.ok(started.jobId, JSON.stringify(started));
    for (let i = 0; i < 200; i++) { const s = await runner.status(started.jobId); if (s.state !== 'running') return s; await new Promise((r) => setTimeout(r, 5)); }
    throw new Error('the job did not end');
  };
  const first = await run('settle');
  assert.deepEqual([first.result.diskOffline, first.result.passwordMayBeSet, first.result.passwordInDoubt], [true, true, true]);
  assert.equal([...saved.values()][0].result.passwordInDoubt, true);
  await run('unlock-disable');
  assert.equal(asked.at(-1).jobId, 'flow-1');
});
